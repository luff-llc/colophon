//! The checker for a web page, with no JavaScript glue generator: JSON in, JSON out.
//!
//! ```js
//! const p = law_alloc(bytes.length); new Uint8Array(memory.buffer, p, bytes.length).set(bytes);
//! const out = law_call(p, bytes.length);      // frees the input
//! const text = decode(new Uint8Array(memory.buffer, out, law_result_len()));
//! ```

use serde_json::{json, Map, Value};

use crate::exact::Speakers;
use crate::file::{law_json, parse_accounts, parse_json, parse_law, read_law, validator_json, FileError};
use crate::model::{self, AccountId, Because, KeyId, Level, World};
use crate::show::{mermaid, validator_text, Names};

static mut RESULT: Vec<u8> = Vec::new();

#[no_mangle]
pub extern "C" fn law_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

#[no_mangle]
pub extern "C" fn law_result_len() -> usize {
    // SAFETY: wasm32 here is single-threaded; RESULT is only touched by law_call and this.
    unsafe { (*std::ptr::addr_of!(RESULT)).len() }
}

/// # Safety
/// `ptr` must come from `law_alloc(len)` with `len` bytes written. It is freed here.
#[no_mangle]
pub unsafe extern "C" fn law_call(ptr: *mut u8, len: usize) -> *const u8 {
    let input = Vec::from_raw_parts(ptr, len, len);
    let text = String::from_utf8_lossy(&input).into_owned();
    let out = match handle(&text) {
        Ok(v) => v,
        Err(e) => json!({"error": e.0}),
    };
    let r = &mut *std::ptr::addr_of_mut!(RESULT);
    *r = out.to_string().into_bytes();
    r.as_ptr()
}

/// Display names the page may pass; an id without one is shown as itself.
struct JsonNames<'a>(&'a Value);

impl Names for JsonNames<'_> {
    fn account(&self, a: &str) -> String {
        self.0["accounts"][a].as_str().map_or_else(|| a.to_owned(), str::to_owned)
    }
    fn key(&self, k: &str) -> String {
        self.0["keys"][k].as_str().map_or_else(|| k.to_owned(), str::to_owned)
    }
}

fn u(j: &Value, k: &str) -> Result<AccountId, FileError> {
    j[k].as_str().map(str::to_owned).ok_or_else(|| FileError(format!("\"{k}\" must be a name")))
}

fn keys(j: &Value, k: &str) -> Result<Vec<KeyId>, FileError> {
    j[k].as_array()
        .ok_or_else(|| FileError(format!("\"{k}\" must be a list of keys")))?
        .iter()
        .map(|x| x.as_str().map(str::to_owned).ok_or_else(|| FileError("a key must be a name".into())))
        .collect()
}

/// The time to answer at (seconds since 1970): the page has the clock, so it must say.
fn now(j: &Value) -> Result<u64, FileError> {
    j["now"].as_u64().ok_or_else(|| FileError("\"now\" must be a whole number of seconds".into()))
}

fn world(j: &Value) -> Result<World, FileError> {
    parse_accounts(&j["world"])
}

fn world_json(w: &World) -> Value {
    Value::Object(w.accounts.iter().map(|(id, l)| (id.clone(), law_json(l))).collect::<Map<_, _>>())
}

fn proposal_json(p: &model::Proposal) -> Value {
    json!({"target": p.target, "law": law_json(&p.new_law), "keys": p.keys, "madeAt": p.made_at, "revision": p.revision})
}

fn parse_proposal(j: &Value) -> Result<model::Proposal, FileError> {
    Ok(model::Proposal {
        target: u(j, "target")?,
        new_law: parse_law(&j["law"])?,
        keys: keys(j, "keys")?,
        made_at: j["madeAt"].as_u64().ok_or_else(|| FileError("\"madeAt\" must be a whole number of seconds".into()))?,
        revision: j["revision"].as_u64().ok_or_else(|| FileError("\"revision\" must be a whole number".into()))?,
    })
}

fn handle(text: &str) -> Result<Value, FileError> {
    let j = parse_json(text)?;
    let names = JsonNames(&j["names"]);
    match j["op"].as_str().unwrap_or_default() {
        "permit" => {
            let w = world(&j)?.at(now(&j)?);
            let t = u(&j, "target")?;
            let act = j["act"].as_str().unwrap_or_default();
            let ks = keys(&j, "keys")?;
            let Some(law) = w.law(&t) else { return Ok(json!({"permit": false, "why": "no such account"})) };
            let lvl = law.level_of(act);
            let (permit, why) = match model::permits_because(&w, &ks, &t, act) {
                Some(Because::Level(l)) => (true, format!("speaks at the {} level: {}", l.name(), validator_text(law.validator(l), &names))),
                Some(Because::Grant(i)) => (true, format!("holds grant {}: {}", law.grants[i].id, validator_text(&law.grants[i].holder, &names))),
                None => (false, format!(
                    "{act} is at the {} level, which asks for {}{}",
                    lvl.name(),
                    validator_text(law.validator(lvl), &names),
                    if lvl == Level::Amend { "; grants never reach the amend level" } else { ", and no grant for it is held" }
                )),
            };
            Ok(json!({"permit": permit, "level": lvl.name(), "why": why}))
        }
        "matrix" => {
            let w = world(&j)?.at(now(&j)?);
            let ks = keys(&j, "keys")?;
            let acts: Vec<String> = j["acts"].as_array().into_iter().flatten().filter_map(|a| a.as_str().map(str::to_owned)).collect();
            let rows: Vec<Value> = w
                .accounts
                .keys()
                .map(|t| json!({"target": t, "permits": acts.iter().map(|a| model::permits(&w, &ks, t, a)).collect::<Vec<_>>(),
                    "amend": model::amend(&w, &ks, t, w.accounts[t].clone()).is_some()}))
                .collect();
            Ok(json!({"rows": rows}))
        }
        "readLaw" => match read_law(j["text"].as_str().unwrap_or_default()) {
            Ok(l) => Ok(json!({"ok": true, "law": law_json(&l)})),
            Err(e) => Ok(json!({"ok": false, "error": e.0})),
        },
        "preview" => {
            let before = world(&j)?;
            let t = u(&j, "target")?;
            let new_law = parse_law(&j["law"])?;
            let mut after = before.clone();
            after.accounts.insert(t.clone(), new_law.clone());
            let mut acts = before.law(&t).map(model::Law::named_acts).unwrap_or_default();
            for a in new_law.named_acts() {
                if !acts.contains(&a) {
                    acts.push(a);
                }
            }
            let mut out = vec![];
            for k in keys(&j, "speakers")? {
                let ks = [k.clone()];
                let allowed = model::newly_allowed(&before, &after, &ks, &t, &acts);
                let refused = model::newly_refused(&before, &after, &ks, &t, &acts);
                let old_amend = before.law(&t).map(|l| l.amend.clone()).unwrap_or(model::Validator::Nobody);
                let a0 = Speakers::compute(&before, &ks).speaks(&ks, &old_amend);
                let a1 = Speakers::compute(&after, &ks).speaks(&ks, &new_law.amend);
                if !allowed.is_empty() || !refused.is_empty() || a0 != a1 {
                    out.push(json!({"key": k, "name": names.key(&k), "allowed": allowed, "refused": refused, "amendBefore": a0, "amendAfter": a1}));
                }
            }
            let asks = before.law(&t).map(|l| validator_text(&l.amend, &names)).unwrap_or_default();
            Ok(json!({"changes": out, "acts": acts, "adoptionAsks": asks}))
        }
        "amend" => {
            let w = world(&j)?;
            let t = u(&j, "target")?;
            let new_law = parse_law(&j["law"])?;
            if let Some(l) = w.law(&t).filter(|l| l.amend_delay > 0) {
                return Ok(json!({"ok": false, "why": format!("this law makes changes wait {}s: propose it, then enact it after the wait", l.amend_delay)}));
            }
            match crate::exact::amend(&w, &keys(&j, "keys")?, &t, new_law) {
                Ok(next) => Ok(json!({"ok": true, "world": world_json(&next)})),
                Err(model::Refusal::NotAtAmendLevel(v)) => Ok(json!({"ok": false, "why": format!("changing this law asks for {}", validator_text(&v, &names)), "asks": validator_json(&v)})),
                Err(model::Refusal::NoSuchAccount(a)) => Ok(json!({"ok": false, "why": format!("no account {a}")})),
            }
        }
        "describe" => {
            let w = world(&j)?;
            let accts: Vec<Value> = w
                .accounts
                .iter()
                .map(|(id, l)| json!({
                    "id": id, "name": names.account(id),
                    "use": validator_text(&l.use_, &names),
                    "sensitive": validator_text(&l.sensitive, &names),
                    "amend": validator_text(&l.amend, &names),
                    "grants": l.grants.iter().map(|g| json!({"id": g.id, "holder": validator_text(&g.holder, &names), "acts": g.acts, "passOn": g.pass_on})).collect::<Vec<_>>(),
                }))
                .collect();
            Ok(json!({"accounts": accts}))
        }
        // What an owner may want to know about a law: never a refusal (Lean `Tools`: `warnings`).
        "warnings" => {
            let w = world(&j)?;
            let t = u(&j, "target")?;
            let list: Vec<Value> = model::warnings(&w, &t).into_iter().map(|x| match x {
                model::Warning::GrantToBareKey { grant, key } => json!({"warning": "grantToBareKey", "grant": grant, "key": key}),
                model::Warning::LawFrozen => json!({"warning": "lawFrozen"}),
                model::Warning::LawOpen => json!({"warning": "lawOpen"}),
                model::Warning::NamesMissingAccount(a) => json!({"warning": "namesMissingAccount", "account": a}),
                model::Warning::VetoOpen => json!({"warning": "vetoOpen"}),
                model::Warning::LockedOut => json!({"warning": "lockedOut"}),
            }).collect();
            Ok(json!({"warnings": list}))
        }
        // A change of law that waits (Lean `Guards.lean`: `propose`). The caller keeps the proposal
        // it gets back and passes it to "enact" after the law's delay.
        "propose" => {
            let w = world(&j)?;
            let t = u(&j, "target")?;
            let new_law = parse_law(&j["law"])?;
            let ks = keys(&j, "keys")?;
            match model::propose(&w, now(&j)?, &ks, &t, new_law) {
                Some(p) => {
                    let delay = w.law(&t).map_or(0, |l| l.amend_delay);
                    Ok(json!({"ok": true, "proposal": proposal_json(&p), "enactFrom": p.made_at.saturating_add(delay)}))
                }
                None => Ok(json!({"ok": false, "why": w.law(&t).map_or_else(|| format!("no account {t}"), |l| format!("changing this law asks for {}", validator_text(&l.amend, &names)))})),
            }
        }
        // Lean `Guards.lean`: `enact`: the delay has passed, the law has not moved, the proposers still speak.
        "enact" => {
            let w = world(&j)?;
            let p = parse_proposal(&j["proposal"])?;
            match model::enact(&w, now(&j)?, &p) {
                Some(next) => Ok(json!({"ok": true, "world": world_json(&next)})),
                None => Ok(json!({"ok": false, "why": "not yet, or the law moved since it was proposed, or the proposers no longer speak"})),
            }
        }
        // Lean `Guards.lean`: `cancel`: the law moves to its next revision unchanged.
        "cancel" => {
            let w = world(&j)?;
            let t = u(&j, "target")?;
            match model::cancel(&w, &keys(&j, "keys")?, &t) {
                Some(next) => Ok(json!({"ok": true, "world": world_json(&next)})),
                None => Ok(json!({"ok": false, "why": "only those who may change this law, or veto it, can cancel"})),
            }
        }
        "graph" => Ok(json!({"mermaid": mermaid(&world(&j)?, &names)})),
        other => Err(FileError(format!("unknown op \"{other}\""))),
    }
}
