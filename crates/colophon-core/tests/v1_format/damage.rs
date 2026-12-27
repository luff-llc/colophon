//! The signed cases with something in them changed at random and signed again, each with the
//! core's answer. `scripts/fuzz-format.sh` asks the second reader the same.
use super::cases::{calls, everyone, low, records::drawn};
use super::kit::*;
use super::{answer, call_answers, envelopes, files, founds, home};
use colophon_core::v05::encoding::parse_date;
use colophon_core::v05::history::{verify_history, Objects, Persisted};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write as _;

/// xorshift64*: the same seed makes the same histories.
pub struct Dice(u64);
impl Dice {
    fn roll(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16
    }
    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.roll()).unwrap() % n
    }
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    pub fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

/// Where every value in `v` stands, `v` itself left out.
fn places(v: &Value, at: &str, out: &mut Vec<String>) {
    let inner: Vec<(String, &Value)> = match v {
        Value::Object(fields) => fields.iter().map(|(k, x)| (k.replace('~', "~0").replace('/', "~1"), x)).collect(),
        Value::Array(items) => items.iter().enumerate().map(|(i, x)| (i.to_string(), x)).collect(),
        _ => vec![],
    };
    for (step, x) in inner {
        let place = format!("{at}/{step}");
        places(x, &place, out);
        out.push(place);
    }
}

const HEX_DIGEST: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

/// Values of the kinds the format has, and of none.
fn odd(dice: &mut Dice) -> Value {
    let all = [
        json!(null), json!(true), json!(false), json!(0), json!(1), json!(2), json!(7), json!(-1),
        json!(4_000_000_000_u64), json!(9_007_199_254_740_991_u64), json!(""), json!("x"), json!("home"), json!("*"),
        json!("nobody"), json!("anyone"), json!("use"), json!("sensitive"), json!("amend"), json!("member"),
        json!("member.add"), json!("read"), json!("write"), json!("rekey"), json!("renew"), json!("sign"),
        json!("0000-01-01T00:00:00Z"), json!("2026-11-11T08:02:05Z"), json!("2027-02-30T00:00:00Z"), json!([]), json!({}),
        json!(1.5), json!(1e16), json!(-9_007_199_254_740_992_i64), json!([HEX_DIGEST]),
        json!([null]), json!({"some": 1}), json!([{}]), json!([{"all": []}]), json!(["home"]), json!(["member"]),
    ];
    dice.pick(&all).clone()
}

/// One change somewhere in `v`. `others` are values that stand elsewhere in the same history.
fn change(v: &mut Value, others: &[Value], dice: &mut Dice) {
    let mut all = Vec::new();
    places(v, "", &mut all);
    if all.is_empty() {
        return;
    }
    let place = dice.pick(&all).clone();
    let (parent, step) = place.rsplit_once('/').unwrap();
    match dice.below(8) {
        0 => match v.pointer_mut(parent).unwrap() {
            Value::Object(fields) => drop(fields.remove(&step.replace("~1", "/").replace("~0", "~"))),
            Value::Array(items) => drop(items.remove(step.parse().unwrap())),
            _ => {}
        },
        1 => match v.pointer_mut(&place).unwrap() {
            Value::Object(fields) => {
                let names = ["note", "expires", "kinds", "conditions", "audiences", "agreement", "label", "verification",
                    "writes", "depth", "import", "serves", "removed", "members", "founded", "proveNewKeys", "budget", "cap"];
                fields.insert((*dice.pick(&names)).into(), if dice.one_in(2) { odd(dice) } else { dice.pick(others).clone() });
            }
            Value::Array(items) if !items.is_empty() => {
                let again = dice.pick(items).clone();
                items.insert(dice.below(items.len() + 1), again);
            }
            Value::Number(n) if n.as_u64().is_some() => {
                *v.pointer_mut(&place).unwrap() = json!(n.as_u64().unwrap().wrapping_add(1).min(1 << 53));
            }
            x => *x = odd(dice),
        },
        2 => match v.pointer_mut(&place).unwrap() {
            Value::Array(items) if items.len() > 1 => items.reverse(),
            x => *x = dice.pick(others).clone(),
        },
        3 | 4 => *v.pointer_mut(&place).unwrap() = odd(dice),
        // Of the same type, which gets furthest.
        _ => {
            let x = v.pointer_mut(&place).unwrap();
            let like: Vec<&Value> =
                others.iter().filter(|o| std::mem::discriminant(*o) == std::mem::discriminant(x) && *o != x).collect();
            *x = if like.is_empty() { odd(dice) } else { (*dice.pick(&like)).clone() };
        }
    }
}

struct Signers(BTreeMap<String, Box<dyn Signer>>);
impl Signers {
    fn proof(&self, id: &str, over: &Value, was: &Value) -> Value {
        let Some(k) = self.0.get(id) else { return was.clone() };
        let item = k.sig_item(&canonical(over), None, 0x05);
        let mut proof = item.get("assertion").cloned().unwrap_or_else(|| item["signature"].clone());
        if proof.is_object() {
            proof["signature"] = item["signature"].clone();
        }
        proof
    }
    /// Whoever signed `env` signs `body` instead.
    fn seal(&self, env: &Value, body: &Value) -> Value {
        let raw = canonical(body);
        let mut out = env.clone();
        let was = body_json(env)["by"].as_str().unwrap_or_default().to_owned();
        let by = body["by"].as_str().filter(|by| self.0.contains_key(*by)).unwrap_or(&was);
        out["body"] = json!(b64(&raw));
        if let (Some(_), Some(k)) = (env.get("signature"), self.0.get(by)) {
            let item = k.sig_item(&raw, None, 0x05);
            out.as_object_mut().unwrap().remove("assertion");
            for (field, x) in item.as_object().unwrap().iter().filter(|(f, _)| *f != "signer") {
                out[field] = x.clone();
            }
        }
        for list in ["cosignatures", "additions"] {
            for item in out.get_mut(list).and_then(Value::as_array_mut).into_iter().flatten() {
                if let Some(k) = item["signer"].as_str().and_then(|id| self.0.get(id)) {
                    let origin = k.descriptor()["authorityOrigins"][0].as_str().map(str::to_owned);
                    *item = k.sig_item(&raw, origin.as_deref(), 0x05);
                }
            }
        }
        out
    }
}

/// Change one entry, in its body or in a request it carries, and make whole again what follows
/// from the change, mostly: a check that fails early hides the ones after it.
fn damage(body: &mut Value, library: &str, signers: &Signers, others: &[Value], dice: &mut Dice) {
    let readable = |item: &Value| {
        let env = item["request"].as_str().and_then(|s| serde_json::from_slice::<Value>(&unb64(s)).ok());
        env.is_some_and(|env| env["body"].is_string() && serde_json::from_slice::<Value>(&body_of(&env)).is_ok())
    };
    let requests = body.get("members").and_then(Value::as_array).filter(|m| m.iter().all(readable)).map_or(0, Vec::len);
    let inside = ["law", "statement", "members", "keys", "removed", "accounts", "epochs", "shares"];
    let part = inside.iter().filter(|f| body.get(**f).is_some_and(|x| x.is_object() || x.is_array())).collect::<Vec<_>>();
    if requests > 0 && dice.one_in(2) {
        let item = &mut body["members"][dice.below(requests)];
        let env: Value = serde_json::from_slice(&unb64(item["request"].as_str().unwrap())).unwrap();
        let mut asked = body_json(&env);
        change(&mut asked, others, dice);
        let raw = canonical(&asked);
        let signing = asked["member"]["signing"].as_str().and_then(|s| {
            signers.0.values().find(|k| k.descriptor()["signing"] == json!(s))
        });
        let signature = signing.filter(|_| !dice.one_in(12)).map(|k| k.sig_item(&raw, None, 0x05)["signature"].clone());
        item["request"] = json!(emb(&json!({"body": b64(&raw), "signature": signature.unwrap_or(env["signature"].clone())})));
    } else if !part.is_empty() && !dice.one_in(5) {
        change(&mut body[**dice.pick(&part)], others, dice);
    } else {
        change(body, others, dice);
    }
    if dice.one_in(4) {
        change(body, others, dice);
    }
    if body.get("law").is_some() && body["statement"].get("amend").is_some() && !dice.one_in(20) {
        body["statement"]["amend"] = json!(sha(&canonical(&body["law"])));
    }
    sign_inside(body, library, signers);
}

/// The signatures an entry carries in its body.
fn sign_inside(body: &mut Value, library: &str, signers: &Signers) {
    let over = body["statement"].clone();
    for (id, proof) in body.get_mut("evidence").and_then(Value::as_object_mut).into_iter().flatten() {
        *proof = signers.proof(id, &over, proof);
    }
    let keys = body["keys"].clone();
    for (id, proof) in body.get_mut("proofs").and_then(Value::as_object_mut).into_iter().flatten() {
        let Some(k) = signers.0.get(id) else { continue };
        let mine = keys.as_array().into_iter().flatten().find(|d| d["key"]["signing"] == k.descriptor()["signing"]);
        let over = json!({"domain": "colophon-law/key/v1", "target": library, "key": mine});
        *proof = signers.proof(id, &over, proof);
    }
}

/// Every digest that names something that changed.
fn rename(v: &mut Value, names: &BTreeMap<String, String>) {
    match v {
        Value::String(s) => {
            if let Some(new) = names.get(s) {
                *s = new.clone();
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|x| rename(x, names)),
        Value::Object(fields) => fields.values_mut().for_each(|x| rename(x, names)),
        _ => {}
    }
}

fn damaged(case: &Value, signers: &Signers, dice: &mut Dice) -> Option<Value> {
    let entries = case["entries"].as_array().unwrap();
    let read = |env| serde_json::from_slice::<Value>(&body_of(env)).is_ok();
    if entries.len() < 2 || !entries.iter().all(read) {
        return None;
    }
    let library = sha(&body_of(&entries[0]));
    let mut others = Vec::new();
    for body in entries.iter().map(body_json) {
        let mut all = Vec::new();
        places(&body, "", &mut all);
        others.extend(all.iter().map(|at| body.pointer(at).unwrap().clone()));
    }
    let target = 1 + dice.below(entries.len() - 1);
    let mut names = BTreeMap::new();
    let mut out = vec![entries[0].clone()];
    for (i, env) in entries.iter().enumerate().skip(1) {
        let old = body_json(env);
        let mut body = old.clone();
        rename(&mut body, &names);
        // The receipt an enactment carries names the proposal, which may have changed.
        if let Some(receipt) = body["receipt"].as_str() {
            let env: Value = serde_json::from_slice(&unb64(receipt)).unwrap();
            let said = body_json(&env);
            let mut receipt = said.clone();
            rename(&mut receipt, &names);
            if i == target && dice.one_in(2) {
                change(&mut receipt, &others, dice);
            }
            if receipt != said {
                body["receipt"] = json!(emb(&low(&signers.seal(&env, &receipt))));
            }
        }
        if i == target {
            damage(&mut body, &library, signers, &others, dice);
        }
        if body == old {
            out.push(env.clone());
            continue;
        }
        let env = signers.seal(env, &body);
        // The first of two entries in one place is the one the branch goes on from.
        names.entry(sha(&canonical(&old))).or_insert(sha(&canonical(&body)));
        out.push(env);
    }
    let mut case = case.clone();
    // Its records would all be of another library now. Records are drawn at random by themselves.
    case.as_object_mut().unwrap().remove("records");
    case["entries"] = json!(out);
    for list in ["receipts", "heads"] {
        for env in case.get_mut(list).and_then(Value::as_array_mut).into_iter().flatten() {
            let mut body = body_json(env);
            rename(&mut body, &names);
            if dice.one_in(8) {
                change(&mut body, &others, dice);
            }
            *env = signers.seal(env, &body);
        }
    }
    let ids: Vec<Value> = signers.0.keys().map(|id| json!(id)).collect();
    let acts = ["read", "publish", "member", "member.add", "change", "rekey", "notes.read", "other"];
    let ask = |dice: &mut Dice| {
        json!({"keys": [dice.pick(&ids)], "act": dice.pick(&acts), "at": ts(dice.below(400) as i64)})
    };
    case["expect"] = json!({"answers": (0..8).map(|_| ask(dice)).collect::<Vec<_>>()});
    Some(case)
}

/// The first entry of a case with something in it changed, and signed again by whoever signed it, or
/// with something in what is around its body changed. Nothing if no reader takes it for a first entry.
fn damaged_start(case: &Value, signers: &Signers, dice: &mut Dice) -> Option<Value> {
    let first = &case["entries"][0];
    let mut body = body_json(first);
    let mut others = Vec::new();
    places(&body, "", &mut others);
    let others: Vec<Value> = others.iter().map(|at| body.pointer(at).unwrap().clone()).collect();
    let mut entry = first.clone();
    if dice.one_in(6) {
        change(&mut entry, &others, dice);
    } else {
        change(&mut body, &others, dice);
        if dice.one_in(4) {
            change(&mut body["keyring"], &others, dice);
        }
        entry = signers.seal(first, &body);
    }
    let got = founds(&entry, parse_date(case["now"].as_str().unwrap()).unwrap());
    (got != "nothing read").then(|| json!({"start": entry, "now": case["now"], "expect": got}))
}

/// The core's own words for what it refuses, for whoever looks into a difference.
/// Nothing for a history that has no single beginning.
fn why(case: &Value) -> Option<Value> {
    let objects = Objects { entries: envelopes(case.get("entries")), ..Objects::default() };
    let now = parse_date(case["now"].as_str().unwrap()).unwrap();
    let verdict = verify_history(&objects, &Persisted::default(), now);
    verdict.state.as_ref()?;
    Some(verdict.set_aside.iter().map(|(id, f)| (id.clone(), json!(f.detail()))).collect())
}

#[test]
#[ignore = "run by scripts/fuzz-format.sh"]
fn damaged_histories_and_the_answers_of_the_core() {
    let set = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let signers = Signers(everyone().into_iter().map(|k| (k.id(), k)).collect());
    let mut dice = Dice(set("COLOPHON_FUZZ_SEED").parse::<u64>().unwrap().wrapping_mul(2) + 1);
    let rounds: usize = set("COLOPHON_FUZZ_ROUNDS").parse().unwrap();
    let mut paths = Vec::new();
    files(&home().join("law"), &mut paths);
    let cases: Vec<Value> =
        paths.iter().map(|p| serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()).collect();
    let mut out = std::io::BufWriter::new(std::fs::File::create(set("COLOPHON_FUZZ_OUT")).unwrap());
    for _ in 0..rounds {
        for (case, path) in cases.iter().zip(&paths) {
            if let Some(mut start) = damaged_start(case, &signers, &mut dice) {
                start["name"] = json!(path.file_stem().unwrap().to_str());
                writeln!(out, "{}", serde_json::to_string(&start).unwrap()).unwrap();
            }
            let Some(mut case) = damaged(case, &signers, &mut dice) else { continue };
            let Some(why) = why(&case) else { continue };
            let mut got = answer(&case);
            // What is empty is not written, as in the cases.
            got.as_object_mut().unwrap().retain(|field, v| match field.as_str() {
                "ended" => *v != json!([]),
                "epochs" | "newerKinds" => *v != json!({}),
                "readers" => false,
                _ => true,
            });
            case["expect"] = got;
            case["name"] = json!(path.file_stem().unwrap().to_str());
            case["why"] = why;
            writeln!(out, "{}", serde_json::to_string(&case).unwrap()).unwrap();
        }
        for _ in 0..20 {
            let mut case = drawn(&mut dice);
            let records = answer(&case)["records"].clone();
            case["expect"]["records"] = records;
            case["name"] = json!("records drawn at random");
            writeln!(out, "{}", serde_json::to_string(&case).unwrap()).unwrap();
        }
    }
}

/// The calls of `second/calls` with something in a call or in one of its links changed and signed
/// again by whoever the change leaves to sign it, each with the core's answer.
#[test]
#[ignore = "run by scripts/fuzz-format.sh"]
fn damaged_calls_and_the_answers_of_the_core() {
    let set = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let mut dice = Dice(set("COLOPHON_FUZZ_SEED").parse::<u64>().unwrap().wrapping_mul(2) + 1);
    let rounds: usize = set("COLOPHON_FUZZ_ROUNDS").parse().unwrap();
    let keys = calls::signers();
    let mut out = std::io::BufWriter::new(std::fs::File::create(set("COLOPHON_FUZZ_OUT")).unwrap());
    for _ in 0..rounds {
        for (name, bytes) in calls::build() {
            let mut case: Value = serde_json::from_slice(&bytes).unwrap();
            let mut moments = case["moments"].take();
            for moment in moments.as_array_mut().unwrap() {
                let bodies: Vec<Value> = moment["calls"].as_array().unwrap().iter().filter_map(|c| read(&c["call"])).collect();
                let mut others = calls::others();
                let links = bodies.iter().flat_map(|b| b["links"].as_array().into_iter().flatten()).filter_map(read_link);
                for body in links.collect::<Vec<_>>().iter().chain(&bodies) {
                    let mut at = Vec::new();
                    places(body, "", &mut at);
                    others.extend(at.iter().map(|p| (field(p), body.pointer(p).unwrap().clone())));
                }
                for c in moment["calls"].as_array_mut().unwrap() {
                    if let Some(body) = read(&c["call"]) {
                        c["call"] = damaged_call(body, &others, &keys, &mut dice);
                    }
                }
                let says = call_answers(&case, moment);
                for (c, (is, _)) in moment["calls"].as_array_mut().unwrap().iter_mut().zip(says) {
                    c["says"] = json!(is);
                }
            }
            case["moments"] = moments;
            case["name"] = json!(name);
            writeln!(out, "{}", serde_json::to_string(&case).unwrap()).unwrap();
        }
    }
}
/// The last name on the way to a place.
fn field(place: &str) -> String {
    place.rsplit('/').find(|step| step.parse::<usize>().is_err()).unwrap_or_default().to_owned()
}
/// Mostly another value that stands in the same field elsewhere, which gets furthest.
fn swap(v: &mut Value, others: &[(String, Value)], dice: &mut Dice) {
    let mut all = Vec::new();
    places(v, "", &mut all);
    if all.is_empty() || dice.one_in(12) {
        return change(v, &others.iter().map(|(_, x)| x.clone()).collect::<Vec<_>>(), dice);
    }
    let place = dice.pick(&all).clone();
    let like: Vec<&Value> = others.iter().filter(|(name, _)| *name == field(&place)).map(|(_, x)| x).collect();
    if !like.is_empty() {
        *v.pointer_mut(&place).unwrap() = (*dice.pick(&like)).clone();
    }
}
fn read_link(link: &Value) -> Option<Value> {
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, link.as_str()?).ok()?;
    read(&serde_json::from_slice(&raw).ok()?)
}
/// What an envelope says, if it is JSON in the one spelling.
fn read(env: &Value) -> Option<Value> {
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, env["body"].as_str()?).ok()?;
    serde_json::from_slice(&raw).ok().filter(|v| canonical(v) == raw)
}
fn damaged_call(mut body: Value, others: &[(String, Value)], keys: &[Key], dice: &mut Dice) -> Value {
    let held = |id: &Value| keys.iter().find(|k| *id == k.id.as_str() || *id == b64(&k.point).as_str());
    let links = body["links"].as_array().map_or(0, Vec::len);
    for _ in 0..=dice.below(2) {
        if links > 0 && body["links"].as_array().is_some_and(|l| l.len() == links) && !dice.one_in(3) {
            let at = dice.below(links);
            let Some(mut link) = read_link(&body["links"][at]) else { continue };
            // Mostly in what it allows, where most of the rules are.
            if dice.one_in(2) { swap(&mut link, others, dice) } else { swap(&mut link["terms"], others, dice) }
            let by = held(&link["from"]).unwrap_or(&keys[0]);
            body["links"][at] = json!(emb(&envelope(&link, by)));
        } else if dice.one_in(3) && body["args"].as_object().is_some_and(|a| !a.is_empty()) {
            swap(&mut body["args"], others, dice);
        } else {
            swap(&mut body, others, dice);
        }
    }
    // What a library's own key may call for is no part of these cases.
    if body["signer"]["member"].is_null() {
        body["signer"] = json!({});
    }
    let by = held(&body["key"]).unwrap_or(&keys[0]);
    envelope(&body, by)
}
