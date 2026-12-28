//! The signed law cases: entries built by hand from the rules, and what a reader must answer.
//!
//! Nothing here calls the verifier or the law crate. The expected law after each accepted entry
//! is computed by [`install`] below, from the rule alone.
mod bringing;
mod clocks;
mod closing;
mod combined;
mod ending;
mod epochs;
mod forks;
mod founding;
mod going;
mod kinds;
mod own;
mod recording;
pub mod records;
mod rules;
pub mod second;
mod vault;
pub mod limits;

use crate::kit::*;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

const DOMAIN: &str = "colophon-law/v1";
const PLAIN: u8 = 0x05;
/// Present, and its user not verified.
const PRESENT: u8 = 0x01;

pub fn key(id: &dyn Signer) -> Value {
    json!({"key": id.id()})
}
fn account(id: &str, level: &str) -> Value {
    json!({"account": id, "level": level})
}
fn at_least(k: u64, of: &[Value]) -> Value {
    json!({"atLeast": k, "of": of})
}
/// A law with every field written. `amend` holds every level until the case says otherwise.
fn law(amend: Value) -> Value {
    json!({"use": amend, "sensitive": amend, "amend": amend, "defaultLevel": "use",
           "levels": {"change": "amend", "publish": "sensitive"}, "grants": [], "revision": 0,
           "amendDelay": 0, "veto": "nobody", "recovery": "nobody", "recoveryDelay": 0, "version": 1})
}
fn grant(id: &str, holder: Value, acts: &[&str]) -> Value {
    json!({"id": id, "holder": holder, "acts": acts, "passOn": false, "reach": "use", "since": 0})
}
/// The grant that says a key is a member.
fn member_grant(k: &Key) -> Value {
    with(
        &grant(&k.id, key(k), &["member"]),
        json!({"reach": "sensitive"}),
    )
}
/// Names nobody is shown: more than a line, one that turns the writing, and two that show nothing.
pub(super) const NOT_SHOWN: [&str; 6] = ["a\nb", "a\u{1b}[2Jb", "\u{202e}a", "\u{2028}", " \u{a0}", "\u{200b}\u{2060}"];
fn with(v: &Value, fields: Value) -> Value {
    let mut v = v.clone();
    for (k, x) in fields.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

/// What is in force once `next` replaces `old`: the next revision, and every grant that is not
/// exactly the one before stamped with it.
fn install(old: &Value, next: &Value) -> Value {
    let revision = old["revision"].as_u64().unwrap() + 1;
    let mut out = next.clone();
    out["revision"] = json!(revision);
    for g in out["grants"].as_array_mut().unwrap() {
        let before = old["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["id"] == g["id"]);
        g["since"] = match before {
            Some(o) if with(g, json!({"since": o["since"]})) == *o => o["since"].clone(),
            _ => json!(revision),
        };
    }
    out
}

/// The law a library has from its first entry on, read off the keys it is founded with.
fn first_law(ring: &Value) -> Value {
    let having = |roles: &[&str]| -> Vec<Value> {
        let of = ring["controllers"].as_array().unwrap().iter();
        of.filter(|c| c["roles"].as_array().unwrap().iter().any(|r| roles.contains(&r.as_str().unwrap())))
            .map(|c| json!({"key": cid(c)}))
            .collect()
    };
    let any = |of: Vec<Value>| match of.as_slice() {
        [] => json!("nobody"),
        [one] => one.clone(),
        _ => at_least(1, &of),
    };
    let mut levels = Map::new();
    for act in [
        "rekey",
        "renew",
        "endSessions",
        "member.add",
        "member.access",
    ] {
        levels.insert(act.into(), json!("sensitive"));
    }
    levels.insert("read".into(), json!("use"));
    levels.insert("member".into(), json!("use"));
    let mut law = json!({"use": any(having(&["approve", "control", "recover"])), "sensitive": any(having(&["approve"])),
           "amend": at_least(ring["threshold"].as_u64().unwrap(), &having(&["control"])),
           "defaultLevel": "amend", "levels": levels,
           "grants": [{"id": "colophon.rekey", "holder": any(having(&["control", "recover"])), "acts": ["rekey"], "passOn": false,
                       "reach": "sensitive", "since": 0}],
           "revision": 0, "amendDelay": 0, "veto": "nobody", "recovery": "nobody",
           "recoveryDelay": 0, "version": 1});
    let recover = having(&["recover"]);
    if !recover.is_empty() {
        law["recovery"] = at_least(ring["recoverThreshold"].as_u64().unwrap(), &recover);
        law["recoveryDelay"] = ring["policy"]["recoveryDelay"].clone();
    }
    law
}

pub fn law_digest(law: &Value) -> String {
    sha(&canonical(law))
}

/// A library founded in 1.0: its genesis has the marker every later entry has.
pub fn found(chain: &mut Chain, ring: &Value, owner: &Key) {
    genesis(
        chain,
        ring,
        &[owner as &dyn Signer],
        Gen {
            label: "Library",
            ..Gen::default()
        },
    );
    let body = with(
        &body_json(&chain.envs[0]),
        json!({"protocol": "colophon/authority/6"}),
    );
    chain.envs[0] = seal(&body, owner, Opt::default());
}

/// Every key the cases bring into a library.
fn cast() -> Vec<Box<dyn Signer>> {
    vec![
        Box::new(A.clone()),
        Box::new(B.clone()),
        Box::new(K1.clone()),
        Box::new(K2.clone()),
        Box::new(derived("v1/session")),
        Box::new(derived("v1/app")),
        Box::new(passkey()),
    ]
}
/// Whoever signs anything in the cases.
pub fn everyone() -> Vec<Box<dyn Signer>> {
    let names = ["home", "other-home", "late", "stranger", "app/next", "hands/first", "hands/second"];
    let mut all = cast();
    all.push(Box::new(AGENT_K.clone()));
    all.push(Box::new(passkey_kit()));
    all.extend(names.map(|name| Box::new(derived(&format!("v1/{name}"))) as Box<dyn Signer>));
    all
}
fn passkey() -> Authenticator {
    Authenticator::new("v1/passkey", "id.example", json!({}))
}

/// A passkey that signs for its library at an address of its own.
fn passkey_kit() -> Authenticator {
    Authenticator::new("v1/kit", "id.example", json!({"authorityOrigins": ["https://keys.id.example"]}))
}

/// What a new key signs to prove it is held.
fn key_statement(library: &str, descriptor: &Value) -> Value {
    json!({"domain": "colophon-law/key/v1", "target": library, "key": descriptor})
}
/// A signature as `evidence` and `proofs` carry it.
fn proof(k: &dyn Signer, over: &Value, flags: u8) -> Value {
    let item = k.sig_item(&canonical(over), None, flags);
    match item.get("assertion") {
        None => item["signature"].clone(),
        Some(a) => with(a, json!({"signature": item["signature"]})),
    }
}

/// One law entry before it is signed. `edit` changes the body the envelope signs.
struct Entry<'a> {
    operation: &'a str,
    fields: Value,
    keys: Vec<Value>,
    statement: Value,
    /// Signed as evidence instead of `statement`, by signer ID.
    evidence_over: BTreeMap<String, Value>,
    signers: Vec<&'a dyn Signer>,
    issued: i64,
    flags: u8,
    edit: Box<dyn Fn(&mut Value) + 'a>,
}

fn seen_list(seen: &[(&str, u64)]) -> Value {
    let mut seen = seen.to_vec();
    seen.sort();
    seen.iter().map(|(account, revision)| json!({"account": account, "revision": revision})).collect()
}
/// What is kept of a member that wrote nothing.
fn nothing_kept(member: &Key) -> Value {
    json!({"member": member.id, "kept": [], "heads": []})
}

#[derive(Clone)]
struct Case {
    title: &'static str,
    rule: &'static str,
    chain: Chain,
    aside: Vec<(Value, &'static str)>,
    /// Entries of another history: neither in the branch nor set aside.
    unjudged: Vec<Value>,
    /// The entry the history stops at, and what that is called.
    stops: Option<(Value, &'static str)>,
    receipts: Vec<Value>,
    heads: Vec<Value>,
    /// The home that records every entry of the case at the entry's own time, unless the case has
    /// a receipt for it already.
    recorder: Option<Key>,
    /// The keys that may sign an entry for a time or by a rule only, so that a home records it.
    timed: Vec<String>,
    libraries: BTreeMap<String, Vec<Value>>,
    now: i64,
    law: Value,
    owned: Map<String, Value>,
    waiting: Vec<String>,
    members: Vec<String>,
    /// The grants that ended without a change of law: account, id and `since`.
    ended: Vec<(String, String, u64)>,
    answers: Vec<Value>,
    /// Each epoch, and the entry's own name for its key.
    epochs: BTreeMap<String, Vec<String>>,
    /// The kinds this reader can't read, by namespace.
    newer_kinds: BTreeMap<String, Vec<String>>,
    /// Who can open which epoch with what it was sent.
    readers: Vec<Value>,
    /// What the engine says to each question a reader has to ask it.
    engine: Vec<Value>,
    /// Signed records, in the order they arrive, and what each is and they make together.
    records: Vec<Value>,
    made: Value,
    /// What only one reader judges in it, by its name in `oneReader.parts`.
    one_reader: Option<&'static str>,
}

fn fstr_in(value: &Value, field: &str) -> String {
    value[field].as_str().unwrap().to_owned()
}

impl Case {
    fn new(title: &'static str, rule: &'static str, owner: &Key) -> Case {
        Self::founded(title, rule, owner, &["approve", "control"], Kr::default())
    }
    fn founded(title: &'static str, rule: &'static str, owner: &Key, roles: &[&str], ring: Kr) -> Case {
        let mut chain = Chain::new();
        let mut ring = keyring(vec![ctrl(owner, roles, Some("Owner"), json!({}))], ring);
        ring["slots"][0]["controllers"] = json!([owner.id]);
        found(&mut chain, &ring, owner);
        Self::starting(title, rule, chain, &ring)
    }
    /// The library whose one entry `chain` holds, founded with the keys of `ring`.
    fn starting(title: &'static str, rule: &'static str, chain: Chain, ring: &Value) -> Case {
        Case {
            title,
            rule,
            chain,
            aside: vec![],
            unjudged: vec![],
            stops: None,
            receipts: vec![],
            heads: vec![],
            recorder: None,
            timed: vec![],
            libraries: BTreeMap::new(),
            now: 86_400,
            law: first_law(ring),
            owned: Map::new(),
            waiting: vec![],
            members: vec![],
            ended: vec![],
            answers: vec![],
            epochs: BTreeMap::new(),
            newer_kinds: BTreeMap::new(),
            readers: vec![],
            engine: vec![],
            records: vec![],
            made: Value::Null,
            one_reader: None,
        }
    }
    fn id(&self) -> String {
        account_id(&self.chain)
    }
    fn revision(&self) -> u64 {
        self.law["revision"].as_u64().unwrap()
    }
    fn statement(&self, what: Value) -> Value {
        with(
            &json!({"domain": DOMAIN, "target": self.id(),
                    "seen": [{"account": self.id(), "revision": self.revision()}]}),
            what,
        )
    }
    /// A change of law: the statement names its digest.
    fn change<'a>(
        &self,
        operation: &'a str,
        law: &Value,
        signers: &[&'a dyn Signer],
        at: i64,
    ) -> Entry<'a> {
        Entry {
            operation,
            fields: json!({"law": law}),
            keys: vec![],
            statement: self.statement(json!({"amend": law_digest(law)})),
            evidence_over: BTreeMap::new(),
            signers: signers.to_vec(),
            issued: at,
            flags: PLAIN,
            edit: Box::new(|_| {}),
        }
    }
    fn act<'a>(
        &self,
        operation: &'a str,
        act: &str,
        signers: &[&'a dyn Signer],
        at: i64,
    ) -> Entry<'a> {
        Entry {
            fields: json!({}),
            statement: self.statement(json!({"act": act})),
            ..self.change(operation, &json!(null), signers, at)
        }
    }
    /// The holder of `grant` in the law of `account` ends it, having seen these accounts.
    fn leave<'a>(&self, account: &str, grant: &str, since: u64, seen: &[(&str, u64)], signers: &[&'a dyn Signer], at: i64) -> Entry<'a> {
        Entry {
            fields: json!({}),
            statement: json!({"domain": DOMAIN, "target": account,
                              "leave": {"grant": grant, "since": since}, "seen": seen_list(seen)}),
            ..self.change("leave", &json!(null), signers, at)
        }
    }
    /// One act of several accounts.
    fn together<'a>(&self, parts: &[(&str, &str)], seen: &[(&str, u64)], signers: &[&'a dyn Signer], at: i64) -> Entry<'a> {
        let mut parts = parts.to_vec();
        parts.sort();
        let parts: Vec<Value> =
            parts.iter().map(|(account, act)| json!({"target": account, "act": act})).collect();
        Entry {
            fields: json!({}),
            statement: json!({"domain": DOMAIN, "parts": parts, "seen": seen_list(seen)}),
            ..self.change("act", &json!(null), signers, at)
        }
    }
    /// The entry joins the history and a grant ends. The law's text stays as it is.
    fn left(&mut self, env: Value, account: &str, grant: &str, since: u64) {
        self.accept(env);
        self.ended.push((account.into(), grant.into(), since));
        self.members.retain(|id| id != grant);
    }
    fn header(&self, by: &str, at: i64) -> Value {
        let mut header = json!({"protocol": "colophon/authority/6", "kind": "law", "seq": self.chain.envs.len() + 1,
               "previous": sha(&self.chain.last()), "issued": ts(at), "by": by,
               "revision": self.revision()});
        if let Some(recorded) = self.recording() {
            header["recorded"] = json!(recorded);
        }
        header
    }
    /// The recording that the next entry carries, where the last entry needs one: it is an act, or by
    /// keys that may sign for a time or by a rule only. It is the first that the home made.
    fn recording(&self) -> Option<String> {
        let last = self.chain.envs.last().filter(|env| self.chain.envs.len() > 1 && env.get("signature").is_some())?;
        let body = body_json(last);
        let others = last["cosignatures"].as_array().into_iter().flatten().map(|one| fstr_in(one, "signer"));
        let timed = others.chain([fstr_in(&body, "by")]).all(|id| self.timed.contains(&id));
        // A holder gives its grant up whether it still has it or not.
        if body["operation"] == "leave" || body["operation"] != "act" && !timed {
            return None;
        }
        let object = sha(&body_of(last));
        let known = self.receipts.iter().filter(|r| fstr(r, "object") == object).min_by_key(|r| fstr(r, "received"));
        let made = || self.recorder.as_ref().map(|home| self.received(home, last, &fstr_in(&body, "issued")));
        let receipt = known.cloned().or_else(made).expect("a receipt for the last entry");
        Some(carried(&receipt))
    }
    fn sign(&self, e: &Entry) -> Value {
        let mut body = with(&self.header(&e.signers[0].id(), e.issued), e.fields.clone());
        body["operation"] = json!(e.operation);
        body["keys"] = json!(e.keys);
        body["statement"] = e.statement.clone();
        let mut evidence = Map::new();
        for s in &e.signers {
            let signed = e.evidence_over.get(&s.id()).unwrap_or(&e.statement);
            evidence.insert(s.id(), proof(*s, signed, e.flags));
        }
        body["evidence"] = Value::Object(evidence);
        // Each key it brings in proves it is held, unless it signs the entry itself.
        let mut proofs = Map::new();
        for d in &e.keys {
            let held = cast().into_iter().find(|k| d["key"] == k.descriptor());
            if let Some(k) = held.filter(|k| e.signers.iter().all(|s| s.id() != k.id())) {
                let flags = if d["verification"] == true {
                    PLAIN
                } else {
                    PRESENT
                };
                proofs.insert(k.id(), proof(&*k, &key_statement(&self.id(), d), flags));
            }
        }
        if !proofs.is_empty() {
            body["proofs"] = Value::Object(proofs);
        }
        (e.edit)(&mut body);
        self.seal(&body, &e.signers, e.flags)
    }
    fn seal(&self, body: &Value, signers: &[&dyn Signer], flags: u8) -> Value {
        let bytes = canonical(body);
        let primary = signers[0].sig_item(&bytes, None, flags);
        let mut env = json!({"body": b64(&bytes), "signature": primary["signature"]});
        if let Some(a) = primary.get("assertion") {
            env["assertion"] = a.clone();
        }
        let mut others: Vec<Value> = signers[1..]
            .iter()
            .map(|s| s.sig_item(&bytes, None, flags))
            .collect();
        if !others.is_empty() {
            others.sort_by_key(|i| i["signer"].as_str().unwrap().to_owned());
            env["cosignatures"] = json!(others);
        }
        env
    }
    /// The unsigned entry that puts a waiting proposal in force, with the first of the receipts
    /// held for it.
    fn enact(&self, proposal: &Value, at: i64) -> Value {
        let id = json!(sha(&body_of(proposal)));
        let receipts = self.receipts.iter().filter(|r| body_json(r)["object"] == id);
        let first = receipts.min_by_key(|r| fstr(r, "received"));
        self.enact_with(proposal, first.expect("a receipt for the proposal"), at)
    }
    /// The same with this receipt, whatever it says.
    fn enact_with(&self, proposal: &Value, receipt: &Value, at: i64) -> Value {
        let body = with(
            &self.header(&fstr(proposal, "by"), at),
            json!({"operation": "enact", "proposal": sha(&body_of(proposal)),
                   "receipt": b64(&env_bytes(&low(receipt)))}),
        );
        json!({"body": b64(&canonical(&body))})
    }

    fn accept(&mut self, env: Value) {
        self.asks_for_its_ports(&env);
        self.chain.envs.push(env);
    }
    /// An entry that names an https address with a port asks for a reader that takes one, wherever it stands and however
    /// it is written there: found here by opening every text there is, in either base64, instead of the few `needs` opens.
    fn asks_for_its_ports(&self, env: &Value) {
        fn named(v: &Value) -> bool {
            use base64::engine::{general_purpose::{GeneralPurpose, GeneralPurposeConfig}, DecodePaddingMode};
            use base64::{alphabet, Engine as _};
            let any = GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
            let ported = |text: &str| {
                let lower = text.to_lowercase();
                lower.match_indices("https://").any(|(i, _)| lower[i + 8..].split(['/', ' ']).next().is_some_and(|h| h.contains(':')))
            };
            match v {
                Value::String(text) => {
                    ported(text)
                        || serde_json::from_str::<Value>(text).is_ok_and(|v| !v.is_string() && named(&v))
                        || text.split('.').any(|part| {
                            [&alphabet::STANDARD, &alphabet::URL_SAFE].into_iter().any(|a| {
                                let bytes = GeneralPurpose::new(a, any).decode(part).unwrap_or_default();
                                serde_json::from_slice::<Value>(&bytes).is_ok_and(|v| named(&v))
                            })
                        })
                }
                Value::Array(items) => items.iter().any(named),
                Value::Object(fields) => fields.iter().any(|(name, v)| ported(name) || named(v)),
                _ => false,
            }
        }
        let body: Value = serde_json::from_slice(&colophon_core::v05::encoding::decode_base64(env["body"].as_str().unwrap(), 1 << 24).unwrap()).unwrap();
        assert_eq!(colophon_core::v05::readers::needs(&body) >= 7, named(env), "{body}");
    }
    /// The entry joins the history and `law` is in force.
    fn installed(&mut self, env: Value, law: &Value) {
        assert!(
            self.answers.is_empty(),
            "questions are asked of the last law"
        );
        self.accept(env);
        self.law = install(&self.law, law);
        self.waiting.clear();
    }
    /// The entry joins the history and `member` is in. The law's revision and whatever waits stay.
    fn admitted(&mut self, env: Value, member: &Key) {
        self.accept(env);
        let grant = with(&member_grant(member), json!({"since": self.revision()}));
        self.law["grants"].as_array_mut().unwrap().push(grant);
        self.members.push(member.id.clone());
    }
    fn amend(&mut self, law: &Value, signers: &[&dyn Signer], at: i64) {
        self.amend_with(law, vec![], signers, at);
    }
    fn amend_with(&mut self, law: &Value, keys: Vec<Value>, signers: &[&dyn Signer], at: i64) {
        let env = self.sign(&Entry {
            keys,
            ..self.change("amend", law, signers, at)
        });
        self.installed(env, law);
    }
    fn propose(&mut self, operation: &str, law: &Value, signers: &[&dyn Signer], at: i64) -> Value {
        let env = self.sign(&self.change(operation, law, signers, at));
        self.accept(env.clone());
        self.waiting.push(sha(&body_of(&env)));
        env
    }
    fn refuse(&mut self, env: Value, code: &'static str) {
        self.aside.push((env, code));
    }
    fn answer(&mut self, keys: &[&dyn Signer], act: &str, at: i64, allowed: bool) {
        self.answers.push(
            json!({"keys": keys.iter().map(|k| k.id()).collect::<Vec<_>>(),
                                 "act": act, "at": ts(at), "allowed": allowed}),
        );
    }
    /// A home that orders the library's entries: a member with its place in the law.
    fn home(&mut self, owner: &Key, at: i64) -> Key {
        self.home_by(&[owner], at)
    }
    /// The same, where several change the law together.
    fn home_by(&mut self, owners: &[&dyn Signer], at: i64) -> Key {
        let (home, law, item) = self.homed(&self.law, json!({"serves": ["home"]}));
        let mut e = self.change("amend", &law, owners, at);
        e.fields["members"] = json!([item]);
        let env = self.sign(&e);
        self.installed(env, &law);
        self.members.push(home.id.clone());
        home
    }
    /// The library's home, `law` with its two grants, and its item with these terms.
    fn homed(&self, law: &Value, terms: Value) -> (Key, Value, Value) {
        let address = format!("https://home.example/v1/accounts/{}", self.id());
        self.homed_at(law, terms, json!([address]))
    }
    /// The same, for a home at these addresses.
    fn homed_at(&self, law: &Value, terms: Value, endpoints: Value) -> (Key, Value, Value) {
        let (home, agree) = (derived("v1/home"), derived("v1/home/agreement"));
        let request = request(
            &self.id(),
            &home,
            &agree,
            "server",
            terms.clone(),
            "Home",
            Some(json!({"endpoints": endpoints})),
        );
        let mut law = law.clone();
        let grants = law["grants"].as_array_mut().unwrap();
        grants.push(grant(
            &format!("home:{}", home.id),
            key(&home),
            &["home.carry", "home.order"],
        ));
        grants.push(member_grant(&home));
        (home, law, json!({"request": request, "terms": terms, "shares": []}))
    }
    fn receipt(&self, home: &Key, entry: &Value, at: i64) -> Value {
        self.received(home, entry, &ts(at))
    }
    fn received(&self, home: &Key, entry: &Value, at: &str) -> Value {
        envelope(
            &json!({"protocol": "colophon/receipt/5", "account": self.id(),
                    "object": sha(&body_of(entry)), "received": at, "by": home.id}),
            home,
        )
    }
    /// The home's head over the last entry.
    fn head(&self, home: &Key, at: i64) -> Value {
        envelope(
            &json!({"protocol": "colophon/head/5", "account": self.id(),
                    "authority": {"seq": self.chain.envs.len(), "digest": sha(&self.chain.last())},
                    "issued": ts(at), "by": home.id}),
            home,
        )
    }
    /// The law in force with other fields, keeping its grants (a home's among them).
    fn next(&self, fields: Value) -> Value {
        with(&self.law, fields)
    }

    fn write(mut self, out: &mut Out, name: &str) {
        let mut entries = self.chain.envs.clone();
        entries.extend(self.aside.iter().map(|(e, _)| e.clone()));
        entries.extend(self.unjudged.iter().cloned().chain(self.stops.iter().map(|(e, _)| e.clone())));
        if let Some(home) = self.recorder.clone() {
            let mut known: BTreeSet<String> = self.receipts.iter().map(|r| fstr(r, "object")).collect();
            for env in entries.iter().skip(1).filter(|e| e.get("signature").is_some()) {
                if known.insert(sha(&body_of(env))) {
                    let received = fstr(env, "issued");
                    self.receipts.push(self.received(&home, env, &received));
                }
            }
        }
        let aside: Map<String, Value> = self
            .aside
            .iter()
            .map(|(e, code)| (sha(&env_bytes(e)), json!(code)))
            .collect();
        assert_eq!(
            aside.len(),
            self.aside.len(),
            "{name}: two refused entries are the same"
        );
        self.waiting.sort();
        self.members.sort();
        let mut case = json!({
            "title": self.title, "rule": self.rule, "now": ts(self.now), "entries": entries,
            "expect": {
                "result": self.stops.as_ref().map_or("ok", |(_, code)| code),
                "library": self.id(),
                "branch": self.chain.envs.iter().map(|e| sha(&body_of(e))).collect::<Vec<_>>(),
                "setAside": aside, "law": self.law, "lawDigest": law_digest(&self.law),
                "waiting": self.waiting, "owned": self.owned, "members": self.members,
                "answers": self.answers,
            },
        });
        if let Some(part) = self.one_reader {
            case["oneReader"] = json!(part);
        }
        if !self.epochs.is_empty() {
            case["expect"]["epochs"] = json!(self.epochs);
            case["expect"]["readers"] = json!(self.readers);
        }
        if !self.newer_kinds.is_empty() {
            case["expect"]["newerKinds"] = json!(self.newer_kinds);
        }
        if !self.records.is_empty() {
            case["records"] = json!(self.records);
            case["reader"] = if self.members.contains(&records::PHONE.id) { records::reader() } else { records::other_reader() };
            case["expect"]["records"] = self.made;
        }
        self.ended.sort();
        if !self.ended.is_empty() {
            case["expect"]["ended"] = self
                .ended
                .iter()
                .map(|(account, grant, since)| json!({"account": account, "grant": grant, "since": since}))
                .collect();
        }
        for (field, list) in [("receipts", &self.receipts), ("heads", &self.heads), ("engine", &self.engine)] {
            if !list.is_empty() {
                case[field] = json!(list);
            }
        }
        if !self.libraries.is_empty() {
            case["libraries"] = json!(self.libraries);
        }
        assert!(
            out.insert(format!("{name}.json"), pretty(&case)).is_none(),
            "{name} twice"
        );
    }
}

/// The receipt with the lower of the two forms of its signature, or `other` the higher.
pub fn form(receipt: &Value, other: bool) -> Value {
    let raw = p256::ecdsa::Signature::from_slice(&unb64(receipt["signature"].as_str().unwrap()));
    let Ok(raw) = raw else { return receipt.clone() };
    let low = raw.normalize_s().unwrap_or(raw);
    let (r, s) = low.split_scalars();
    let s = if other { -s } else { s };
    let wanted = p256::ecdsa::Signature::from_scalars(r, s).unwrap();
    with(receipt, json!({"signature": b64(&wanted.to_bytes())}))
}
pub fn low(receipt: &Value) -> Value {
    form(receipt, false)
}
/// The receipt as the entry after the one it records carries it.
pub fn carried(receipt: &Value) -> String {
    b64(&canonical(&low(receipt)))
}

fn pretty(v: &Value) -> Vec<u8> {
    // Through the canonical writer first, so the order of names never depends on a feature.
    let sorted: BTreeMap<String, Value> = serde_json::from_slice(&canonical(v)).unwrap();
    let mut bytes = serde_json::to_vec_pretty(&sorted).unwrap();
    bytes.push(b'\n');
    bytes
}

fn descriptor(k: &dyn Signer, label: &str) -> Value {
    ctrl(k, &["control"], Some(label), json!({}))
}

pub fn build(format: &Value) -> Out {
    let mut out = Out::new();
    amendments(&mut out);
    statements(&mut out);
    laws(&mut out);
    grants(&mut out);
    choices(&mut out);
    keys(&mut out);
    key_proofs(&mut out);
    session_keys(&mut out);
    markers(&mut out);
    libraries(&mut out);
    delays(&mut out);
    acts(&mut out);
    owned_accounts(&mut out);
    joint_acts(&mut out);
    departures(&mut out);
    departures_while_waiting(&mut out);
    bringing::cases(&mut out);
    closing::cases(&mut out);
    combined::cases(&mut out);
    ending::cases(&mut out);
    own::cases(&mut out);
    epochs::cases(&mut out);
    forks::cases(&mut out);
    founding::cases(&mut out);
    going::cases(&mut out);
    kinds::cases(&mut out);
    recording::cases(&mut out);
    records::cases(&mut out);
    rules::cases(&mut out);
    vault::cases(&mut out);
    clocks::cases(&mut out);
    limits::cases(&mut out);
    members(&mut out);
    approvers(&mut out);
    links(&mut out);
    fields(&mut out, format);
    out
}

fn amendments(out: &mut Out) {
    let (a, b, stranger) = (A.clone(), B.clone(), derived("v1/stranger"));

    let mut c = Case::new(
        "The owner's first law entry",
        "The amend level of the law in force changes the law; the revision rises by one.",
        &a,
    );
    c.amend(&law(key(&a)), sg![a], 60);
    c.answer(sg![a], "publish", 60, true);
    c.answer(sg![b], "publish", 60, false);
    c.answer(sg![], "publish", 60, false);
    c.write(out, "amend");

    let mut c = Case::new(
        "A key that cannot amend signs a change of law",
        "The signers must speak for the amend level of the law in force; a refused law entry is set aside and the history goes on.",
        &a,
    );
    c.amend_with(
        &with(
            &law(key(&a)),
            json!({"use": at_least(1, &[key(&a), key(&b)])}),
        ),
        vec![descriptor(&b, "Reader")],
        sg![a],
        60,
    );
    let wanted = law(key(&b));
    c.refuse(
        c.sign(&c.change("amend", &wanted, sg![b], 120)),
        "badSignature",
    );
    c.refuse(
        c.sign(&c.change("amend", &wanted, sg![stranger], 120)),
        "badSignature",
    );
    let same = c.law.clone();
    c.amend(&same, sg![a], 180);
    c.answer(sg![b], "note", 180, true);
    c.answer(sg![b], "publish", 180, false);
    c.answer(sg![b], "change", 180, false);
    c.write(out, "amend-not-permitted");

    let two = at_least(2, &[key(&a), key(&b)]);
    let mut c = Case::new(
        "Two keys together",
        "Every signer signs the entry and the same statement; a threshold counts the ones that did.",
        &a,
    );
    c.amend_with(
        &law(two.clone()),
        vec![descriptor(&b, "Second")],
        sg![a],
        60,
    );
    let wanted = law(key(&a));
    c.refuse(
        c.sign(&c.change("amend", &wanted, sg![a], 120)),
        "badSignature",
    );
    let mut mixed = c.change("amend", &wanted, sg![a, b], 120);
    mixed.evidence_over.insert(
        b.id.clone(),
        c.statement(json!({"amend": law_digest(&c.law)})),
    );
    c.refuse(c.sign(&mixed), "badSignature");
    let mut unsigned_vote = c.change("amend", &wanted, sg![a], 120);
    let vote = b.sig_item(&canonical(&unsigned_vote.statement), None, PLAIN)["signature"].clone();
    let id = b.id.clone();
    unsigned_vote.edit = Box::new(move |body| body["evidence"][&id] = vote.clone());
    c.refuse(c.sign(&unsigned_vote), "malformed");
    c.amend(&with(&wanted, json!({"sensitive": two})), sg![b, a], 180);
    c.answer(sg![a], "publish", 180, false);
    c.answer(sg![a, b], "publish", 180, true);
    c.write(out, "quorum");

    let mut c = Case::new(
        "Where a law entry stands",
        "A law entry follows the entry it names, is not earlier than it, names the revision in force and is signed by the key it names; its marker is the one the genesis has. An entry that names a predecessor this history does not have belongs to another history: it is not judged here.",
        &a,
    );
    let wanted = law(key(&a));
    let edits: Vec<(&str, Value, &'static str)> = vec![
        ("issued", json!("2026-11-11T07:59:59Z"), "malformed"),
        ("revision", json!(1), "malformed"),
        ("by", json!(b.id), "malformed"),
        ("protocol", json!("colophon/authority/5"), "malformed"),
        ("protocol", json!("colophon/authority/7"), "malformed"),
        ("operation", json!("replace"), "malformed"),
        ("operation", json!(1), "malformed"),
    ];
    for (field, value, code) in edits {
        let mut e = c.change("amend", &wanted, sg![a], 60);
        e.edit = Box::new(move |body| body[field] = value.clone());
        c.refuse(c.sign(&e), code);
    }
    let mut elsewhere = c.change("amend", &wanted, sg![a], 60);
    elsewhere.edit = Box::new(|body| body["previous"] = json!("0".repeat(64)));
    c.unjudged.push(c.sign(&elsewhere));
    let body = c.sign(&c.change("amend", &wanted, sg![a], 60));
    c.refuse(json!({"body": body["body"]}), "malformed");
    let mut forged = body.clone();
    forged["signature"] = json!(b64(&b.sign(&body_of(&body))));
    c.refuse(forged, "badSignature");
    let mut proven = body.clone();
    proven["additions"] = json!([b.sig_item(&body_of(&body), None, PLAIN)]);
    c.refuse(proven, "malformed");
    let mut unordered = json!({"body": b64(&reverse_top_level(&body_json(&body)))});
    unordered["signature"] = json!(b64(&a.sign(&body_of(&unordered))));
    c.refuse(unordered, "malformed");
    c.write(out, "placement");
}

fn statements(out: &mut Out) {
    let (a, b) = (A.clone(), B.clone());
    let mut c = Case::new(
        "What the signers say",
        "The evidence is a signature over the canonical statement: this domain, this library, exactly this law, and every revision relied on, in rising order of account, each once and current.",
        &a,
    );
    let wanted = law(key(&a));
    let me = c.id();
    let seen = |list: &[(&str, u64)]| json!({"seen": list.iter().map(|(a, r)| json!({"account": a, "revision": r})).collect::<Vec<_>>()});
    for change in [
        json!({"domain": "colophon-law/v2"}),
        json!({"target": "0".repeat(64)}),
        json!({"amend": law_digest(&c.law)}),
        seen(&[]),
        seen(&[(&me, 1)]),
        seen(&[("0", 0), (&me, 0)]),
        seen(&[(&me, 0), (&me, 0)]),
        json!({"act": "publish"}),
        json!({"note": "more"}),
    ] {
        let mut e = c.change("amend", &wanted, sg![a], 60);
        e.statement = with(&e.statement, change);
        c.refuse(c.sign(&e), "malformed");
    }
    let mut e = c.change("amend", &wanted, sg![a], 60);
    let mut act = c.statement(json!({"act": "publish"}));
    act.as_object_mut().unwrap().remove("amend");
    e.statement = act;
    c.refuse(c.sign(&e), "malformed");

    let mut e = c.change("amend", &wanted, sg![a], 60);
    e.evidence_over
        .insert(a.id.clone(), c.statement(json!({"act": "cancel"})));
    c.refuse(c.sign(&e), "badSignature");
    let evidence: Vec<(Value, &'static str)> = vec![
        (json!({}), "malformed"),
        (json!([]), "malformed"),
        (json!({b.id.clone(): "AA=="}), "malformed"),
        (json!({a.id.clone(): 1}), "malformed"),
        (json!({a.id.clone(): "not base64"}), "badSignature"),
        (json!({a.id.clone(): b64(&[0; 64])}), "badSignature"),
    ];
    for (value, code) in evidence {
        let mut e = c.change("amend", &wanted, sg![a], 60);
        e.edit = Box::new(move |body| body["evidence"] = value.clone());
        c.refuse(c.sign(&e), code);
    }
    c.amend(&wanted, sg![a], 120);
    c.write(out, "statement");
}

/// A name in a law has one form, so that another form can be given a meaning later.
fn names_in_laws(out: &mut Out) {
    let (a, b) = (A.clone(), B.clone());
    let mut c = Case::new(
        "The names in a law",
        "A key is named by its ID, 32 hex digits, and an account by its own, 64 hex digits or those of an owned account after an a. An act, in a law or a statement, is 1 to 1024 visible ASCII characters. A grant's id is 1 to 200 bytes on one plain line that show something; after home: it is a member's ID. What starts with colophon. is for a later version, but for the grant colophon.rekey.",
        &a,
    );
    let good = law(key(&a));
    let open = |rule: Value| with(&good, json!({"use": {"either": [key(&a), rule]}}));
    let act = |act: &str| with(&good, json!({"grants": [grant("reader", key(&b), &[act])]}));
    let level = |act: &str| with(&good, json!({"levels": {act: "use"}}));
    let id = |id: &str| with(&good, json!({"grants": [grant(id, key(&b), &["read"])]}));
    let hex = |n: usize| "a".repeat(n);
    let keys = ["", "rule:x", "constructor", &hex(31), &hex(33), &"A".repeat(32), &hex(64)].map(|k| open(json!({"key": k})));
    let accounts = ["", "constructor", &hex(63), &format!("b{}", hex(64)), &hex(66), &"A".repeat(64)].map(|x| open(account(x, "use")));
    let acts = ["", "a b", "\u{e9}", "a\nb", "colophon.accept", "colophon.", &"x".repeat(1_025)];
    let ids = ["", " ", "a\nb", "\u{202e}a", "\u{200b}", "colophon.", "colophon.rekeys", "home:", "home:x", &format!("home:{}", "A".repeat(32)), &"x".repeat(201)];
    let bad = keys.into_iter().chain(accounts).chain(acts.map(act)).chain(acts.map(level)).chain(ids.map(id));
    for l in bad {
        c.refuse(c.sign(&c.change("amend", &l, sg![a], 60)), "malformed");
    }
    // The law of an account the library owns is held to the same.
    let mut owned = law(json!({"key": "constructor"}));
    owned["amend"] = account(&c.id(), "amend");
    let mut e = c.change("amend", &good, sg![a], 60);
    let named = account_of(&owned, "app");
    e.fields["accounts"] = json!({named.clone(): owned});
    e.fields["founded"] = json!({named: "app"});
    c.refuse(c.sign(&e), "malformed");
    for l in [open(json!({"key": hex(32)})), open(account(&hex(64), "use")), open(account(&hex(65), "use"))] {
        c.amend(&l, sg![a], 90);
    }
    let longest = "~".repeat(1_024);
    for l in [act(&longest), level(&longest), id("Ada\u{2019}s notes"), id("agent:\u{1f4d6}"), id(&"x".repeat(200)), id("rekey.colophon.")] {
        c.amend(&l, sg![a], 90);
    }
    let (home, l, item) = c.homed(&good, json!({"serves": ["home"]}));
    let mut e = c.change("amend", &l, sg![a], 100);
    e.fields["members"] = json!([item]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.push(home.id.clone());
    for name in ["", "a b", "\u{e9}", &"x".repeat(1_025)] {
        c.refuse(c.sign(&c.act("act", name, sg![a], 110)), "malformed");
    }
    // A statement may name an act that no law can: it is only ever the default level's.
    let env = c.sign(&c.act("act", "colophon.accept", sg![a], 110));
    c.receipts.push(c.receipt(&home, &env, 110));
    c.accept(env);
    c.write(out, "names-in-a-law");
}

fn laws(out: &mut Out) {
    let (a, b) = (A.clone(), B.clone());
    let mut c = Case::new(
        "The law file an entry carries",
        "The law is written in its normal form: every field, nothing else, in version 1 of the language.",
        &a,
    );
    let good = law(key(&a));
    let mut bad: Vec<Value> = vec![];
    let fields: BTreeSet<&String> = good.as_object().unwrap().keys().collect();
    for field in fields {
        let mut l = good.clone();
        l.as_object_mut().unwrap().remove(field);
        bad.push(l);
    }
    let g = grant("reader", key(&b), &["read"]);
    for change in [
        json!({"note": "more"}),
        json!({"version": 0}),
        json!({"amend": {"future": true}}),
        json!({"amend": {"both": [key(&a)]}}),
        json!({"amend": {"account": c.id()}}),
        json!({"defaultLevel": "always"}),
        json!({"levels": {"read": "always"}}),
        json!({"amendDelay": -1}),
        json!({"grants": [with(&g, json!({"since": 1}))]}),
        json!({"grants": [g, g]}),
        json!({"grants": [with(&g, json!({"note": "more"}))]}),
        json!({"grants": [{"id": "reader", "holder": key(&b), "acts": ["read"]}]}),
        // An act can always be given a level, and a level's name stands before a colon.
        json!({"grants": [with(&g, json!({"acts": ["read \"all\""]}))]}),
        json!({"veto": at_least(9_007_199_254_740_992, &[key(&b)])}),
        // More than there are is nobody, and none of them is anyone: each has its own word.
        json!({"veto": at_least(2, &[key(&b)])}),
        json!({"use": at_least(0, &[key(&b)])}),
        json!({"use": at_least(1, &[])}),
        json!({"use": at_least(2, &[key(&a), key(&a)])}),
        json!({"sensitive": {"both": [key(&a), at_least(1, &[key(&b), key(&b)])]}}),
        // Everyone may use a library, and nobody at all may not change its law.
        json!({"amend": "anyone"}),
        json!({"veto": "anyone"}),
        json!({"recovery": {"either": [key(&b), "anyone"]}}),
    ] {
        bad.push(with(&good, change));
    }
    // A body is 64 objects and lists deep and no deeper, itself counted, whatever version of the
    // language its law is in. Each count of a list is two of them, and so are the body and the law.
    let deep = |inner: Value| {
        let rule = (0..31).fold(inner, |inner, _| at_least(1, &[inner, json!("nobody")]));
        with(&good, json!({"use": rule}))
    };
    bad.extend([deep(key(&a)), with(&good, json!({"version": 2, "later": deep(json!("anyone"))["use"], "more": deep(key(&a))["use"]}))]);
    for l in bad {
        c.refuse(c.sign(&c.change("amend", &l, sg![a], 60)), "malformed");
    }
    c.amend(&deep(json!("anyone")), sg![a], 90);
    c.amend(&good, sg![a], 120);
    c.write(out, "law-file");
    names_in_laws(out);

    let mut c = Case::new(
        "A law in a later version of the language",
        "A later version is newerFormat only when the signers could have made the change; the history stops there, for past it the law this reader has is not the law.",
        &a,
    );
    let later = with(&law(key(&a)), json!({"version": 2, "somethingNew": true}));
    c.stops = Some((c.sign(&c.change("amend", &later, sg![a], 60)), "newerFormat"));
    let mut e = c.change("amend", &later, sg![a], 60);
    e.statement = c.statement(json!({"amend": law_digest(&law(key(&a)))}));
    c.refuse(c.sign(&e), "malformed");
    let mut e = c.change("amend", &later, sg![b], 60);
    e.keys = vec![descriptor(&b, "Other")];
    c.refuse(c.sign(&e), "badSignature");
    c.answer(sg![a], "read", 60, true);
    c.write(out, "law-later-version");
}

/// Two choices of a list may be open to one key. The list counts choices, not keys.
fn choices(out: &mut Out) {
    let mut c = Case::new(
        "One key that meets two choices",
        "`atLeast` counts the choices that are met. No choice is given twice, but two may be open to one key, which then meets both by itself: whoever writes the rule says so.",
        &A,
    );
    let l = c.next(json!({"use": at_least(2, &[key(&*A), json!({"either": [key(&*A), key(&*B)]})])}));
    c.amend_with(&l, vec![descriptor(&*B, "Second")], sg![A], 60);
    c.answer(sg![A], "publish", 70, true);
    c.answer(sg![B], "publish", 70, false);
    c.answer(sg![A, B], "publish", 70, true);
    c.write(out, "choices-one-key-meets");
}

fn grants(out: &mut Out) {
    let (a, b, k1) = (A.clone(), B.clone(), K1.clone());
    let mut c = Case::new(
        "What a grant lets its holder do",
        "A grant covers the acts it lists, up to its reach and through its last second. It never reaches the amend level, and an act nobody listed is judged at the default level.",
        &a,
    );
    let l = with(
        &law(key(&a)),
        json!({"grants": [
            with(&grant("b", key(&b), &["note", "publish", "change"]), json!({"expires": 1794391200u64})),
            with(&grant("k", key(&k1), &["publish", "change"]), json!({"reach": "sensitive"})),
        ]}),
    );
    c.amend(&l, sg![a], 60);
    let end = 7200;
    assert_eq!(ts(end), "2026-11-11T10:00:00Z");
    // Unchanged keeps its stamp; changed or new takes the new revision.
    let l = with(
        &c.law,
        json!({"grants": [
            c.law["grants"][0],
            with(&c.law["grants"][1], json!({"acts": ["publish"]})),
            grant("new", key(&k1), &["note"]),
        ]}),
    );
    c.amend(&l, sg![a], 120);
    assert_eq!(
        c.law["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["since"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [1, 2, 2]
    );
    c.answer(sg![b], "note", end, true);
    c.answer(sg![b], "note", end + 1, false);
    c.answer(sg![b], "publish", end, false);
    c.answer(sg![b], "change", end, false);
    c.answer(sg![b], "unlisted", end, false);
    c.answer(sg![k1], "publish", end + 1, true);
    c.answer(sg![k1], "change", end, false);
    c.answer(sg![a], "unlisted", end + 1, true);
    c.answer(sg![k1], "note", end, true);
    c.write(out, "grants");
}

fn keys(out: &mut Out) {
    let (a, b) = (A.clone(), B.clone());
    let passkey = passkey();

    let mut c = Case::new(
        "A change of law brings the keys it names",
        "keys carries the public half of each key new to the library. It gives no right by itself, and no key or public point comes in twice.",
        &a,
    );
    let wanted = law(at_least(1, &[key(&a), key(&b)]));
    let good = descriptor(&b, "Second");
    let pass = descriptor(&passkey, "Passkey");
    let with_key = |d: &Value, fields: Value| with(d, json!({"key": with(&d["key"], fields)}));
    for keys in [
        vec![descriptor(&a, "Again")],
        vec![good.clone(), good.clone()],
        vec![with(&good, json!({"note": "more"}))],
        vec![json!({"label": "No key", "roles": ["control"]})],
        vec![json!("not a descriptor")],
        vec![with(&good, json!({"label": ""}))],
        vec![with(&good, json!({"label": "x".repeat(201)}))],
        vec![with(&good, json!({"roles": []}))],
        vec![with(&good, json!({"roles": ["owner"]}))],
        vec![with(&good, json!({"roles": ["control", "approve"]}))],
        vec![with(&good, json!({"roles": ["sign"]}))],
        vec![with(&good, json!({"roles": ["sign"], "audiences": [AUD]}))],
        vec![with(&good, json!({"audiences": [AUD]}))],
        vec![with(&good, json!({"verification": true}))],
        vec![with(&good, json!({"holder": ""}))],
        vec![with_key(&good, json!({"agreement": good["key"]["signing"]}))],
        vec![with_key(&good, json!({"agreement": ""}))],
        vec![with_key(&pass, json!({"rp": "ID.example"}))],
        vec![with_key(&pass, json!({"credential": ""}))],
        vec![with_key(&pass, json!({"origins": []}))],
        vec![with_key(&pass, json!({"origins": ["http://id.example"]}))],
        vec![with_key(&pass, json!({"authorityOrigins": ["https://other.example"]}))],
        vec![with(&pass, json!({"verification": false}))],
    ] {
        let mut e = c.change("amend", &wanted, sg![a], 60);
        e.keys = keys;
        c.refuse(c.sign(&e), "malformed");
    }
    for name in NOT_SHOWN {
        for field in ["label", "holder"] {
            let mut e = c.change("amend", &wanted, sg![a], 60);
            e.keys = vec![with(&good, json!({field: name}))];
            c.refuse(c.sign(&e), "malformed");
        }
    }
    // Here a key of another form is malformed: such a key comes with a law of a later version.
    let mut e = c.change("amend", &wanted, sg![a], 60);
    e.keys = vec![with(&good, json!({"key": {"form": "lattice", "signing": "AA=="}}))];
    c.refuse(c.sign(&e), "malformed");
    let shown = json!({"label": "Ada\u{2019}s \u{1f511}\u{fe0f}", "holder": "Ada \u{5d0}"});
    c.amend_with(&wanted, vec![with(&good, shown)], sg![a], 60);
    c.amend(&law(key(&b)), sg![b], 120);
    c.answer(sg![a], "publish", 120, false);
    c.answer(sg![b], "publish", 120, true);
    c.write(out, "new-key");

    let mut c = Case::new(
        "A passkey changes the law",
        "A passkey signs the entry and the statement as two assertions, both with its user verified; the evidence is an object with the signature, authenticatorData and clientData.",
        &a,
    );
    c.amend_with(
        &law(at_least(1, &[key(&a), key(&passkey)])),
        vec![descriptor(&passkey, "Passkey")],
        sg![a],
        60,
    );
    let wanted = law(key(&passkey));
    let mut e = c.change("amend", &wanted, sg![passkey], 120);
    e.flags = 0x01;
    c.refuse(c.sign(&e), "badSignature");
    let mut e = c.change("amend", &wanted, sg![passkey], 120);
    e.evidence_over.insert(
        passkey.id.clone(),
        c.statement(json!({"amend": law_digest(&c.law)})),
    );
    c.refuse(c.sign(&e), "badSignature");
    let id = passkey.id.clone();
    let mut e = c.change("amend", &wanted, sg![passkey], 120);
    e.edit = Box::new(move |body| {
        body["evidence"][&id] = body["evidence"][&id]["signature"].clone();
    });
    c.refuse(c.sign(&e), "badSignature");
    for field in ["signature", "authenticatorData", "clientData", "+"] {
        let id = passkey.id.clone();
        let mut e = c.change("amend", &wanted, sg![passkey], 120);
        e.edit = Box::new(move |body| {
            let proof = body["evidence"][&id].as_object_mut().unwrap();
            if field == "+" {
                proof.insert("note".into(), json!("more"));
            } else {
                proof.remove(field);
            }
        });
        c.refuse(c.sign(&e), "malformed");
    }
    for field in ["signature", "authenticatorData", "clientData"] {
        let id = passkey.id.clone();
        let mut e = c.change("amend", &wanted, sg![passkey], 120);
        e.edit = Box::new(move |body| body["evidence"][&id][field] = json!("not base64"));
        c.refuse(c.sign(&e), "badSignature");
    }
    c.amend(&wanted, sg![passkey], 180);
    c.write(out, "passkey");
    client_data(out);
}

/// What a passkey signs is JSON that a browser wrote: read strictly, in whatever spelling.
fn client_data(out: &mut Out) {
    let pass = passkey();
    let mut c = Case::new(
        "What a passkey signs is read strictly",
        "clientData is one JSON object in UTF-8 of at most 8,192 bytes, with no name twice at any depth, no half of a surrogate pair, no number too large for a double and at most 64 levels. crossOrigin is false or left out. Its spelling is free, and so are fields nobody knows. An envelope whose assertion is longer is malformed.",
        &A,
    );
    c.amend_with(&law(key(&pass)), vec![descriptor(&pass, "Passkey")], sg![A], 60);
    let client = |over: &[u8], tail: &[u8]| {
        let mut text = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://id.example""#,
            b64url(&sha_raw(over))
        )
        .into_bytes();
        text.extend(tail);
        text
    };
    let filled = |most: usize, tail: &str| {
        let short = client(b"", tail.replace('~', "").as_bytes()).len();
        tail.replace('~', &"x".repeat(most - short)).into_bytes()
    };
    let deep = |levels: usize| format!(r#","a":{}{}"#, "[".repeat(levels - 1), "]".repeat(levels - 1));
    let wanted = law(at_least(1, &[key(&pass)]));
    // Both assertions of the entry, or one of them, over a `clientData` that ends this way.
    let signs = |c: &Case, tail: &[u8], inside: bool, outside: bool| {
        let mut e = c.change("amend", &wanted, sg![pass], 120);
        let (der, assertion) = pass.sign_client(&client(&canonical(&e.statement), tail), PLAIN);
        let (id, odd) = (pass.id.clone(), with(&assertion, json!({"signature": b64(&der)})));
        if inside {
            e.edit = Box::new(move |body| body["evidence"][&id] = odd.clone());
        }
        let mut env = c.sign(&e);
        if outside {
            let (der, assertion) = pass.sign_client(&client(&body_of(&env), tail), PLAIN);
            env["signature"] = json!(b64(&der));
            env["assertion"] = assertion;
        }
        env
    };
    let refused: Vec<Vec<u8>> = vec![
        br#","crossOrigin":true}"#.to_vec(),
        br#","crossOrigin":null}"#.to_vec(),
        br#","crossOrigin":0}"#.to_vec(),
        br#","origin":"https://id.example"}"#.to_vec(),
        br#","a":[{"b":1,"\u0062":2}]}"#.to_vec(),
        br#","a":"\ud800"}"#.to_vec(),
        br#","\udc00":1}"#.to_vec(),
        br#","a":1e999}"#.to_vec(),
        b",\"a\":\"\xff\"}".to_vec(),
        br#","a":1} {}"#.to_vec(),
        format!("{}}}", deep(65)).into_bytes(),
    ];
    for tail in &refused {
        for inside in [true, false] {
            c.refuse(signs(&c, tail, inside, !inside), "badSignature");
        }
    }
    let long = filled(8_193, r#","a":"~"}"#);
    c.refuse(signs(&c, &long, true, false), "badSignature");
    c.refuse(signs(&c, &long, false, true), "malformed");
    let free = format!("{} , \"crossOrigin\" : false,\n\"b\":[1.5e300,\"\\ud83d\\ude00 é\",{{\"a\":{{\"b\":null}}}}],\"c\":\"~\"}}", deep(64));
    let env = signs(&c, &filled(8_192, &free), true, true);
    c.installed(env, &wanted);
    c.write(out, "passkey-client-data");
}

fn key_proofs(out: &mut Out) {
    let (a, b, pass) = (A.clone(), B.clone(), passkey());
    let title = "A new key proves it is held";
    let mut c = Case::new(
        title,
        "Each key an entry brings in signs it, or signs its own descriptor for this library: proofs, by key ID, over {domain colophon-law/key/v1, target, key}. A passkey need only be present. The proof gives the key no say in the change.",
        &a,
    );
    let me = c.id();
    let good = descriptor(&b, "Second");
    let wanted = law(at_least(1, &[key(&a), key(&b)]));
    let brings = |c: &Case, proofs: Option<Value>| {
        let mut e = c.change("amend", &wanted, sg![A], 60);
        e.keys = vec![good.clone()];
        e.edit = Box::new(move |body| match &proofs {
            Some(p) => body["proofs"] = p.clone(),
            None => {
                body.as_object_mut().unwrap().remove("proofs");
            }
        });
        c.sign(&e)
    };
    let of = |k: &dyn Signer, over: &Value| json!({b.id.clone(): proof(k, over, PLAIN)});
    let right = key_statement(&me, &good);
    c.refuse(brings(&c, None), "badSignature");
    for (proofs, code) in [
        (of(&a, &right), "badSignature"),
        (
            of(&b, &key_statement(&"0".repeat(64), &good)),
            "badSignature",
        ),
        (
            of(&b, &key_statement(&me, &descriptor(&b, "Another name"))),
            "badSignature",
        ),
        (
            of(&b, &with(&right, json!({"domain": DOMAIN}))),
            "badSignature",
        ),
        (
            of(&b, &c.statement(json!({"amend": law_digest(&wanted)}))),
            "badSignature",
        ),
        (json!({b.id.clone(): "not base64"}), "badSignature"),
        (json!({b.id.clone(): 1}), "malformed"),
        (json!({}), "malformed"),
        (json!([]), "malformed"),
        (
            with(
                &of(&b, &right),
                json!({a.id.clone(): proof(&a, &right, PLAIN)}),
            ),
            "malformed",
        ),
        (
            with(
                &of(&b, &right),
                json!({K1.id.clone(): proof(&*K1, &right, PLAIN)}),
            ),
            "malformed",
        ),
    ] {
        c.refuse(brings(&c, Some(proofs)), code);
    }
    // A key that signs the entry has proved itself: a second proof is one too many.
    let mut e = c.change("amend", &wanted, sg![A, B], 60);
    e.keys = vec![good.clone()];
    let twice = of(&b, &right);
    e.edit = Box::new(move |body| body["proofs"] = twice.clone());
    c.refuse(c.sign(&e), "malformed");
    // Its proof is not a vote.
    let mut e = c.change("amend", &law(key(&b)), sg![B], 60);
    e.keys = vec![good.clone()];
    c.refuse(c.sign(&e), "badSignature");
    c.amend_with(&wanted, vec![good.clone()], sg![a], 120);
    c.answer(sg![b], "publish", 120, true);
    c.write(out, "key-proof");

    let mut c = Case::new(
        title,
        "A new key that signs the entry beside the owner needs no proof of its own.",
        &a,
    );
    c.amend_with(&wanted, vec![good.clone()], sg![a, b], 60);
    c.answer(sg![b], "publish", 60, true);
    c.write(out, "key-proof-by-signing");

    let mut c = Case::new(
        "A passkey proves it is held",
        "A passkey's or security key's proof is an assertion with its user present. Its user is verified only when its descriptor asks for that every time.",
        &a,
    );
    let wanted = law(at_least(1, &[key(&a), key(&pass)]));
    let d = descriptor(&pass, "Security key");
    let id = pass.id.clone();
    let over = key_statement(&c.id(), &d);
    for (p, code) in [
        (proof(&pass, &over, 0x04), "badSignature"),
        (
            proof(&pass, &over, PRESENT)["signature"].clone(),
            "badSignature",
        ),
        (
            with(&proof(&pass, &over, PRESENT), json!({"note": "more"})),
            "malformed",
        ),
    ] {
        let mut e = c.change("amend", &wanted, sg![a], 60);
        e.keys = vec![d.clone()];
        let id = id.clone();
        e.edit = Box::new(move |body| body["proofs"][&id] = p.clone());
        c.refuse(c.sign(&e), code);
    }
    let strict = with(&d, json!({"verification": true}));
    let present = proof(&pass, &key_statement(&c.id(), &strict), PRESENT);
    let mut e = c.change("amend", &wanted, sg![a], 60);
    e.keys = vec![strict];
    e.edit = Box::new(move |body| body["proofs"][&id] = present.clone());
    c.refuse(c.sign(&e), "badSignature");
    c.amend_with(&wanted, vec![d], sg![a], 60);
    c.answer(sg![pass], "publish", 60, true);
    c.write(out, "key-proof-passkey");

    let mut c = Case::new(
        "A library that asks for no proof",
        "proveNewKeys is true unless the law says false, and is written only then. The law in force decides, not the one proposed, so turning it off and bringing an unproven key take two changes. A proof that is given is still checked.",
        &a,
    );
    let off = |l: &Value| with(l, json!({"proveNewKeys": false}));
    let both = law(at_least(1, &[key(&a), key(&b)]));
    let unproven = |c: &Case, l: &Value, at| {
        let mut e = c.change("amend", l, sg![A], at);
        e.keys = vec![good.clone()];
        e.edit = Box::new(|body| {
            body.as_object_mut().unwrap().remove("proofs");
        });
        c.sign(&e)
    };
    for value in [json!(true), json!(0), json!("no"), json!(null)] {
        let l = with(&both, json!({"proveNewKeys": value}));
        c.refuse(c.sign(&c.change("amend", &l, sg![a], 60)), "malformed");
    }
    c.refuse(unproven(&c, &off(&both), 60), "badSignature");
    c.amend(&off(&law(key(&a))), sg![a], 60);
    let mut e = c.change("amend", &both, sg![a], 120);
    e.keys = vec![good.clone()];
    let wrong = of(&a, &key_statement(&c.id(), &good));
    e.edit = Box::new(move |body| body["proofs"] = wrong.clone());
    c.refuse(c.sign(&e), "badSignature");
    let env = unproven(&c, &both, 120);
    c.installed(env, &both);
    let mut e = c.change("amend", &both, sg![a], 180);
    e.keys = vec![descriptor(&*K1, "Third")];
    e.edit = Box::new(|body| {
        body.as_object_mut().unwrap().remove("proofs");
    });
    c.refuse(c.sign(&e), "badSignature");
    c.answer(sg![b], "publish", 120, true);
    c.write(out, "key-proof-off");
}

/// Sign once with the key that is a trouble to reach, then work with one that is not.
fn session_keys(out: &mut Out) {
    let (pass, session) = (passkey(), derived("v1/session"));
    let mut c = Case::new(
        "A session key works for the owner",
        "One change of law, signed once by the owner's passkey, lets a session key do everyday acts until a date. It proves itself like any new key, signs each act itself, and never reaches a sensitive act, the law or a day past its end. Dropping its grant ends it at once.",
        &A,
    );
    c.amend_with(
        &law(key(&pass)),
        vec![descriptor(&pass, "Passkey")],
        sg![A],
        30,
    );
    let grants = json!([with(
        &grant(
            "session:phone",
            key(&session),
            &["note", "publish", "change"]
        ),
        json!({"expires": 1794391200u64})
    )]);
    let open = with(&c.law, json!({"grants": grants}));
    let end = 7200;
    assert_eq!(ts(end), "2026-11-11T10:00:00Z");
    // The owner signs exactly this session: another key, act, end or grant is not what was signed.
    let changed = |edit: Value| with(&c.law, json!({"grants": [with(&grants[0], edit)]}));
    for other in [
        changed(json!({"holder": key(&*B)})),
        changed(json!({"acts": ["note", "publish", "change", "delete"]})),
        changed(json!({"expires": 1794391201u64})),
        changed(json!({"id": "session:other"})),
        with(
            &c.law,
            json!({"grants": [grant("session:phone", key(&session), &["note", "publish", "change"])]}),
        ),
    ] {
        let mut e = c.change("amend", &open, sg![pass], 60);
        e.keys = vec![descriptor(&session, "Phone session")];
        e.fields["law"] = other;
        c.refuse(c.sign(&e), "malformed");
    }
    // Nor does the session's own word let it in.
    let mut e = c.change("amend", &open, sg![session], 60);
    e.keys = vec![descriptor(&session, "Phone session")];
    c.refuse(c.sign(&e), "badSignature");
    c.amend_with(
        &open,
        vec![descriptor(&session, "Phone session")],
        sg![pass],
        60,
    );
    let wanted = law(key(&session));
    c.refuse(
        c.sign(&c.change("amend", &wanted, sg![session], 90)),
        "badSignature",
    );
    let mut closed = Case {
        title: "The owner ends a session",
        chain: c.chain.clone(),
        law: c.law.clone(),
        ..Case::new("", c.rule, &A)
    };
    c.answer(sg![session], "note", end, true);
    c.answer(sg![session], "note", end + 1, false);
    c.answer(sg![session], "publish", end, false);
    c.answer(sg![session], "change", end, false);
    c.answer(sg![pass], "publish", end + 1, true);
    c.write(out, "session-key");
    let shut = with(&closed.law, json!({"grants": []}));
    closed.amend(&shut, sg![pass], 120);
    closed.answer(sg![session], "note", 120, false);
    closed.write(out, "session-key-ended");
}

fn markers(out: &mut Out) {
    let mut c = Case::new(
        "Every entry has its library's marker",
        "A library founded in 1.0 has colophon/authority/6 on every entry. Its owner's signature does not make an entry with another marker part of it.",
        &A,
    );
    for (marker, kind) in [
        ("colophon/authority/5", "vault"),
        ("colophon/authority/5", "somethingNew"),
        ("colophon/authority/4", "law"),
    ] {
        let mut chain = c.chain.clone();
        let env = chain.add(
            kind,
            &*A,
            &ts(60),
            &*A,
            Opt::default(),
            json!({"protocol": marker}),
        );
        c.refuse(env, "malformed");
    }
    c.amend(&law(key(&*A)), sg![A], 120);
    c.write(out, "marker");
}

fn libraries(out: &mut Out) {
    let (a, b) = (A.clone(), B.clone());
    let other = |second: bool| {
        let mut c = Case::new("", "", &B);
        if second {
            c.amend(&law(key(&*B)), sg![B], 30);
        }
        (c.id(), c.chain.envs.clone())
    };
    let (theirs, first) = other(false);
    let (_, later) = other(true);
    let setup = |title, rule| {
        let mut c = Case::new(title, rule, &A);
        c.amend_with(
            &with(&law(account(&theirs, "amend")), json!({"use": key(&*A)})),
            vec![descriptor(&*B, "Their key")],
            sg![A],
            60,
        );
        c
    };
    let both = |c: &Case, revision: u64| {
        let mut list = vec![
            json!({"account": theirs, "revision": revision}),
            json!({"account": c.id(), "revision": c.revision()}),
        ];
        list.sort_by_key(|s| s["account"].as_str().unwrap().to_owned());
        json!({"seen": list})
    };
    let wanted = law(key(&a));

    let mut c = setup(
        "Another library holds the amend level",
        "An account in a law speaks through its own law, as this reader verified it. The statement must have seen it at its current revision.",
    );
    c.libraries.insert(theirs.clone(), first.clone());
    c.refuse(
        c.sign(&c.change("amend", &wanted, sg![b], 120)),
        "badSignature",
    );
    let mut e = c.change("amend", &wanted, sg![b], 120);
    e.statement = with(&e.statement, both(&c, 0));
    e.statement["seen"].as_array_mut().unwrap().reverse();
    c.refuse(c.sign(&e), "malformed");
    c.refuse(
        c.sign(&c.change("amend", &wanted, sg![a], 120)),
        "badSignature",
    );
    let mut e = c.change("amend", &wanted, sg![b], 180);
    e.statement = with(&e.statement, both(&c, 0));
    let env = c.sign(&e);
    c.installed(env, &wanted);
    c.answer(sg![b], "change", 180, false);
    c.write(out, "other-library");

    let mut c = setup(
        "The other library's law has moved on",
        "A statement that saw an older revision of any account is refused.",
    );
    c.libraries.insert(theirs.clone(), later);
    let mut e = c.change("amend", &wanted, sg![b], 120);
    e.statement = with(&e.statement, both(&c, 0));
    c.refuse(c.sign(&e), "malformed");
    c.answer(sg![b], "change", 120, true);
    c.write(out, "other-library-moved-on");

    let mut c = setup(
        "A library this reader has not verified",
        "An account this reader holds no law for speaks for nobody, and a statement cannot have seen it.",
    );
    let mut e = c.change("amend", &wanted, sg![b], 120);
    e.statement = with(&e.statement, both(&c, 0));
    c.refuse(c.sign(&e), "malformed");
    c.answer(sg![b], "change", 120, false);
    c.write(out, "other-library-unknown");
}

fn delays(out: &mut Out) {
    let (a, b, veto) = (A.clone(), B.clone(), K1.clone());
    // A law with a wait: A amends after 100 s, B recovers after 200 s, `veto` may cancel.
    let setup = |title, rule| {
        let mut c = Case::new(title, rule, &A);
        let home = c.home(&A, 10);
        let guarded = c.next(json!({
            "use": key(&*A), "sensitive": key(&*A), "amend": key(&*A), "amendDelay": 100,
            "recovery": key(&*B), "recoveryDelay": 200, "veto": key(&*K1),
        }));
        c.amend_with(
            &guarded,
            vec![descriptor(&*B, "Recovery"), descriptor(&*K1, "Watcher")],
            sg![A],
            60,
        );
        (c, home)
    };
    const SENT: i64 = 120;
    const SEEN: i64 = 150;
    const DATED: &str = "A change waits from the moment the ordering home recorded it, not from the time its author wrote. Its enactment carries the home's receipt, so the history says by itself when the wait was over, and the receipt determines the enactment's one time: when the wait ends, or the time of the entry before it if that is later. Any other is malformed, before its time it is set aside, and nobody signs one, so none stops anything.";

    let (mut c, _) = setup(
        "A law with a wait refuses a direct change",
        "While amendDelay is not zero a change is proposed and then enacted; amend is refused. A waiting proposal changes nothing.",
    );
    let wanted = c.next(json!({"sensitive": key(&b)}));
    c.refuse(
        c.sign(&c.change("amend", &wanted, sg![a], SENT)),
        "badSignature",
    );
    c.refuse(
        c.sign(&c.change("propose", &wanted, sg![b], SENT)),
        "badSignature",
    );
    let mut unproven = c.change("propose", &wanted, sg![a], SENT);
    unproven.keys = vec![descriptor(&*K2, "Another")];
    unproven.edit = Box::new(|body| {
        body.as_object_mut().unwrap().remove("proofs");
    });
    c.refuse(c.sign(&unproven), "badSignature");
    c.refuse(
        c.sign(&c.change("proposeRecovery", &wanted, sg![a], SENT)),
        "badSignature",
    );
    c.propose("propose", &wanted, sg![a], SENT);
    c.answer(sg![b], "publish", SENT, false);
    c.write(out, "delay-waiting");

    for (name, title, recovery) in [
        ("delay-enacted", "A proposal takes effect after its wait", false),
        ("recovery-enacted", "Recovery has its own signers and its own wait", true),
    ] {
        let (mut c, home) = setup(title, DATED);
        let wanted = c.next(json!({"amend": key(&b)}));
        let (p, delay) = if recovery {
            (c.propose("proposeRecovery", &wanted, sg![b], SENT), 200)
        } else {
            (c.propose("propose", &wanted, sg![a], SENT), 100)
        };
        c.receipts.push(c.receipt(&home, &p, SEEN));
        let due = SEEN + delay;
        for at in [due - 1, due + 1, due + 500] {
            c.refuse(c.enact(&p, at), "malformed");
        }
        let done = c.enact(&p, due);
        let by = if recovery { &a } else { &b };
        let edited = |fields: Value| json!({"body": b64(&canonical(&with(&body_json(&done), fields)))});
        c.refuse(edited(json!({"by": by.id})), "malformed");
        c.refuse(
            with(&done, json!({"signature": b64(&a.sign(&body_of(&done)))})),
            "malformed",
        );
        // The other form of the receipt's signature verifies too, and anyone can make it.
        let high = form(&c.receipts[0], true);
        c.refuse(edited(json!({"receipt": emb(&high)})), "malformed");
        // So does another way to write its time, which nobody signs.
        for part in [".0Z", ".000Z"] {
            let issued = fstr(&done, "issued").replace('Z', part);
            c.refuse(edited(json!({"issued": issued})), "malformed");
        }
        c.installed(done, &wanted);
        // Nothing beside the entries: they are the whole history.
        c.receipts.clear();
        c.write(out, name);
    }

    type Prepare = fn(&Case, &Key, &Value) -> Value;
    let held: [(&str, &str, i64, &str, Prepare); 7] = [
        ("delay-recorded-by-another", "A key that is not the ordering home recorded it", 86_400, "malformed",
            |c, _, p| c.enact_with(p, &c.receipt(&B, p, SEEN), SEEN + 100)),
        ("delay-recorded-in-the-homes-name", "Another key signed the receipt in the home's name", 86_400, "badSignature",
            |c, home, p| {
                let theirs = envelope(&body_json(&c.receipt(home, p, SEEN)), &B);
                c.enact_with(p, &theirs, SEEN + 100)
            }),
        ("delay-recorded-too-late", "The home recorded it after the window", 86_400, "malformed",
            |c, home, p| c.enact_with(p, &c.receipt(home, p, SENT + 301), SENT + 401)),
        ("delay-recorded-too-early", "The home recorded it before it was made", 86_400, "malformed",
            |c, home, p| c.enact_with(p, &c.receipt(home, p, SENT - 1), SENT + 99)),
        ("delay-recorded-elsewhere", "The home's receipt names another entry", 86_400, "malformed",
            |c, home, p| c.enact_with(p, &c.receipt(home, &c.chain.envs[0], SEEN), SEEN + 100)),
        ("delay-recorded-by-head", "The home's head covers it, and there is no receipt", 86_400, "malformed",
            |c, home, p| c.enact_with(p, &c.head(home, SEEN), SEEN + 100)),
        ("delay-not-yet", "The wait is over only at a later clock", SEEN + 99, "malformed",
            |c, home, p| c.enact_with(p, &c.receipt(home, p, SEEN), SEEN + 100)),
    ];
    for (name, title, now, code, prepare) in held {
        let (mut c, home) = setup(title, DATED);
        let wanted = c.next(json!({"amend": key(&b)}));
        let p = c.propose("propose", &wanted, sg![a], SENT);
        c.refuse(prepare(&c, &home, &p), code);
        if name == "delay-recorded-by-head" {
            c.heads.push(c.head(&home, SEEN));
        }
        c.now = now;
        c.write(out, name);
    }

    let (mut c, home) = setup("An enactment without the receipt", DATED);
    let wanted = c.next(json!({"amend": key(&b)}));
    let p = c.propose("propose", &wanted, sg![a], SENT);
    // The receipt is there, beside the entries. That is not enough: another reader may not have it.
    c.receipts.push(c.receipt(&home, &p, SEEN));
    let mut body = body_json(&c.enact(&p, SEEN + 100));
    body.as_object_mut().unwrap().remove("receipt");
    c.refuse(json!({"body": b64(&canonical(&body))}), "malformed");
    c.write(out, "delay-unrecorded");

    // Anyone can write an enactment, and hand it to a device.
    let rule = "Nobody signs an enactment, so none can stop the library: beside a signed entry it counts only where a home's head covers it.";
    let (mut c, home) = setup("A change is cancelled though an enactment dated a year ahead is there", rule);
    let wanted = c.next(json!({"amend": key(&b)}));
    let p = c.propose("propose", &wanted, sg![a], SENT);
    c.receipts.push(c.receipt(&home, &p, SEEN));
    c.refuse(c.enact(&p, 31_536_000), "malformed");
    let env = c.sign(&c.act("cancel", "cancel", sg![a], SEEN + 50));
    c.accept(env);
    c.law["revision"] = json!(c.revision() + 1);
    c.waiting.clear();
    c.write(out, "enactment-a-year-ahead");

    let (mut c, home) = setup("An enactment beside a signed entry, and one after it", rule);
    let wanted = c.next(json!({"amend": key(&b)}));
    let p = c.propose("propose", &wanted, sg![a], SENT);
    c.receipts.push(c.receipt(&home, &p, SEEN));
    c.unjudged.push(c.enact(&p, SEEN + 100));
    let act = c.sign(&c.act("act", "publish", sg![a], SEEN + 110));
    c.receipts.push(c.receipt(&home, &act, SEEN + 111));
    c.accept(act);
    // The wait was over before the act was made: the enactment has the act's time.
    c.refuse(c.enact(&p, SEEN + 100), "malformed");
    c.refuse(c.enact(&p, SEEN + 120), "malformed");
    let env = c.enact(&p, SEEN + 110);
    c.installed(env, &wanted);
    c.write(out, "enactment-beside-a-signed-entry");

    // A home that signed two receipts for one proposal, at different times.
    for (name, title, act_at) in [
        ("enactment-of-two-receipts", "A home recorded one change at two times", None),
        ("enactment-of-two-receipts-later", "Two receipts, and an entry later than both waits", Some(SEEN + 200)),
    ] {
        let (mut c, home) = setup(
            title,
            "One change has one enactment at one place, for a home signs one receipt for it. A home that signs two, with different times, makes a second enactment possible: the earlier stands, and of two at one time the lower digest, whatever heads a reader holds. Such a home can so put another enactment in the place of one that stood, and what was built on that is no longer in the history.",
        );
        let wanted = c.next(json!({"amend": key(&b)}));
        let p = c.propose("propose", &wanted, sg![a], SENT);
        if let Some(at) = act_at {
            let act = c.sign(&c.act("act", "publish", sg![a], at));
            c.receipts.push(c.receipt(&home, &act, at));
            c.accept(act);
        }
        let mut two: Vec<Value> = [SEEN, SEEN + 1]
            .into_iter()
            .map(|seen| c.enact_with(&p, &c.receipt(&home, &p, seen), act_at.unwrap_or(seen + 100)))
            .collect();
        two.sort_by_key(|e| (fstr(e, "issued"), sha(&body_of(e))));
        let other = two.pop().unwrap();
        c.installed(two.pop().unwrap(), &wanted);
        // The home's head is over the other one.
        c.heads.push(envelope(
            &json!({"protocol": "colophon/head/5", "account": c.id(),
                    "authority": {"seq": c.chain.envs.len(), "digest": sha(&body_of(&other))},
                    "issued": ts(SEEN + 210), "by": home.id}),
            &home,
        ));
        c.unjudged.push(other);
        c.write(out, name);
    }

    let (mut c, home) = setup(
        "The watcher cancels a waiting change",
        "The amend level or the veto cancels everything that waits by raising the revision. What was cancelled can neither be enacted nor sent again.",
    );
    let wanted = c.next(json!({"amend": key(&b)}));
    let p = c.propose("propose", &wanted, sg![a], SENT);
    c.receipts.push(c.receipt(&home, &p, SEEN));
    c.refuse(
        c.sign(&c.act("cancel", "cancel", sg![b], SEEN)),
        "badSignature",
    );
    c.refuse(
        c.sign(&c.act("cancel", "publish", sg![veto], SEEN)),
        "malformed",
    );
    let again = c.change("propose", &wanted, sg![a], SEEN + 200).statement;
    let env = c.sign(&c.act("cancel", "cancel", sg![veto], SEEN));
    let same = c.law.clone();
    c.installed(env, &same);
    c.refuse(c.enact(&p, SEEN + 200), "malformed");
    let mut e = c.change("propose", &wanted, sg![a], SEEN + 200);
    e.statement = again;
    c.refuse(c.sign(&e), "malformed");
    c.write(out, "delay-cancelled");

    let (mut c, home) = setup(
        "Two proposals wait and one takes effect",
        "Every change of law ends the proposals made under the law before it.",
    );
    let first = c.next(json!({"amend": key(&b)}));
    let second = c.next(json!({"use": key(&b)}));
    let p1 = c.propose("propose", &first, sg![a], SENT);
    let p2 = c.propose("propose", &second, sg![a], SENT);
    c.receipts = vec![c.receipt(&home, &p1, SEEN), c.receipt(&home, &p2, SEEN)];
    let done = c.enact(&p2, SEEN + 100);
    c.installed(done, &second);
    c.refuse(c.enact(&p1, SEEN + 100), "malformed");
    c.write(out, "delay-one-of-two");

    let mut c = Case::new(
        "A recovery with no wait still needs the recording",
        "propose and proposeRecovery always wait for the ordering home's recording, whatever the delay.",
        &a,
    );
    let home = c.home(&a, 10);
    let l = c.next(json!({"recovery": key(&b)}));
    c.amend_with(&l, vec![descriptor(&b, "Recovery")], sg![a], 60);
    let wanted = c.next(json!({"amend": key(&b)}));
    let p = c.propose("proposeRecovery", &wanted, sg![b], SENT);
    c.receipts.push(c.receipt(&home, &p, SEEN));
    let done = c.enact(&p, SEEN);
    c.installed(done, &wanted);
    c.write(out, "recovery-no-wait");
}

fn acts(out: &mut Out) {
    let (a, b) = (A.clone(), B.clone());
    let setup = |title| {
        let mut c = Case::new(
            title,
            "A recorded act is judged under the law in force when the ordering home recorded it. An everyday act may have seen an older revision; a sensitive one may not.",
            &A,
        );
        let home = c.home(&A, 10);
        let mut l = c.next(json!({"use": key(&*A), "sensitive": key(&*A), "amend": key(&*A),
            "defaultLevel": "use", "levels": {"note": "use", "publish": "sensitive", "change": "amend"}}));
        l["grants"].as_array_mut().unwrap().push(with(
            &grant("b", key(&*B), &["note", "publish"]),
            json!({"reach": "sensitive", "expires": 1794384200u64}),
        ));
        c.amend_with(&l, vec![descriptor(&*B, "Helper")], sg![A], 60);
        (c, home)
    };
    // The grant's last second.
    const END: i64 = 200;
    assert_eq!(ts(END), "2026-11-11T08:03:20Z");

    let (mut c, home) = setup("Acts recorded in time");
    let old = c.statement(json!({"act": "note"}));
    let first = c.sign(&c.act("act", "note", sg![b], 120));
    c.receipts.push(c.receipt(&home, &first, END));
    c.accept(first);
    let second = c.sign(&c.act("act", "publish", sg![b], 130));
    c.receipts.push(c.receipt(&home, &second, END));
    c.accept(second);
    let l = c.next(json!({"amendDelay": 0, "veto": key(&a)}));
    c.amend(&l, sg![a], 140);
    // Seen one revision ago: still good for an everyday act.
    let mut late = c.act("act", "note", sg![b], 150);
    late.statement = old.clone();
    let third = c.sign(&late);
    c.receipts.push(c.receipt(&home, &third, 160));
    c.accept(third);
    let mut stale = c.act("act", "publish", sg![b], 170);
    stale.statement = with(&old, json!({"act": "publish"}));
    let stale = c.sign(&stale);
    c.receipts.push(c.receipt(&home, &stale, 180));
    c.refuse(stale, "badSignature");
    c.write(out, "acts");

    let (mut c, home) = setup("Acts that are refused");
    let expired = c.sign(&c.act("act", "note", sg![b], 120));
    c.receipts.push(c.receipt(&home, &expired, END + 1));
    c.refuse(expired, "badSignature");
    let change = c.sign(&c.act("act", "change", sg![b], 120));
    c.receipts.push(c.receipt(&home, &change, END));
    c.refuse(change, "badSignature");
    c.refuse(c.sign(&c.act("act", "cancel", sg![a], 120)), "malformed");
    let mut keys = c.act("act", "note", sg![a], 120);
    keys.keys = vec![descriptor(&*K2, "More")];
    c.refuse(c.sign(&keys), "malformed");
    let mut amend = c.act("act", "note", sg![a], 120);
    amend.statement = json!({"domain": DOMAIN, "target": c.id(), "amend": law_digest(&c.law),
                             "seen": amend.statement["seen"]});
    c.refuse(c.sign(&amend), "malformed");
    c.write(out, "acts-refused");

    let (mut c, _) = setup("An act nobody recorded");
    c.stops = Some((c.sign(&c.act("act", "note", sg![b], 120)), "held"));
    c.write(out, "act-unrecorded");

    let mut c = Case::new(
        "The home's head covers an act, and there is no receipt",
        "Only the ordering home's receipt says when an act was recorded. A head does not: readers that hold different heads would judge the act at different times. So the receipt of an act belongs to the history and is kept and passed on with it. Without it the act waits.",
        &a,
    );
    let home = c.home(&a, 10);
    let l = c.next(json!({"defaultLevel": "use"}));
    c.amend(&l, sg![a], 60);
    let act = c.sign(&c.act("act", "note", sg![a], 120));
    c.heads.push(envelope(
        &json!({"protocol": "colophon/head/5", "account": c.id(),
                "authority": {"seq": c.chain.envs.len() + 1, "digest": sha(&body_of(&act))},
                "issued": ts(130), "by": home.id}),
        &home,
    ));
    c.stops = Some((act, "held"));
    c.write(out, "act-recorded-by-head");
}

/// The ID of an account from its founding law and nonce.
fn account_of(founding: &Value, nonce: &str) -> String {
    format!(
        "a{}",
        sha(&canonical(
            &json!({"domain": "colophon-law/account/v1", "law": founding, "nonce": nonce})
        ))
    )
}

fn owned_accounts(out: &mut Out) {
    let (a, app_key, next_key) = (A.clone(), derived("v1/app"), derived("v1/app/next"));
    let mut c = Case::new(
        "An app is an account the library owns",
        "accounts carries the laws of accounts this library founds or replaces, by ID. Each is amended by this library alone and has no recovery; it lives while the library's law names it. founded gives the nonce of each account the entry founds, and no other: the ID is a and the digest of its founding law and that nonce, so nobody chooses an ID.",
        &a,
    );
    let me = c.id();
    let owned = |keys: &Key| {
        with(
            &law(key(keys)),
            json!({"amend": account(&me, "amend"), "levels": {}}),
        )
    };
    let founding = owned(&app_key);
    let app = account_of(&founding, "notes");
    let l = with(
        &law(key(&a)),
        json!({"grants": [grant("app:notes", account(&app, "use"), &["notes.write"])]}),
    );
    let carry = |c: &Case, l: &Value, accounts: Value, founded: Value, at| {
        let mut e = c.change("amend", l, sg![A], at);
        e.fields["accounts"] = accounts;
        if !founded.is_null() {
            e.fields["founded"] = founded;
        }
        c.sign(&e)
    };
    let nonce = json!({app.clone(): "notes"});
    for accounts in [json!({}), json!([])] {
        c.refuse(carry(&c, &l, accounts, json!(null), 60), "malformed");
    }
    // Each law below is wrong in itself: its ID is the one it gives.
    for wrong in [
        with(&founding, json!({"amend": key(&app_key)})),
        with(&founding, json!({"recovery": key(&app_key)})),
        with(&founding, json!({"amend": account(&me, "use")})),
    ] {
        let id = account_of(&wrong, "notes");
        c.refuse(
            carry(&c, &l, json!({id.clone(): wrong}), json!({id: "notes"}), 60),
            "malformed",
        );
    }
    c.refuse(
        carry(
            &c,
            &l,
            json!({me.clone(): founding}),
            json!({me.clone(): "notes"}),
            60,
        ),
        "malformed",
    );
    let accounts = json!({app.clone(): founding});
    for founded in [
        json!(null),
        json!({}),
        json!([]),
        json!({app.clone(): "other"}),
        json!({app.clone(): ""}),
        json!({app.clone(): 1}),
        json!({app.clone(): "notes", me.clone(): "notes"}),
    ] {
        c.refuse(carry(&c, &l, accounts.clone(), founded, 60), "malformed");
    }
    let long = "n".repeat(129);
    let id = account_of(&founding, &long);
    c.refuse(
        carry(&c, &l, json!({id.clone(): founding}), json!({id: long}), 60),
        "malformed",
    );
    // An ID that someone chose.
    c.refuse(
        carry(
            &c,
            &l,
            json!({"notes": founding}),
            json!({"notes": "notes"}),
            60,
        ),
        "malformed",
    );
    let env = carry(&c, &l, json!({app.clone(): founding}), nonce.clone(), 60);
    c.installed(env, &l);
    c.owned.insert(app.clone(), founding.clone());
    c.answer(sg![app_key], "notes.write", 60, true);
    c.answer(sg![app_key], "notes.read", 60, false);
    c.answer(sg![app_key], "publish", 60, false);
    c.write(out, "owned-account");

    let mut c = Case::new(
        "An app gets a new key, then goes",
        "Replacing an owned law raises its own revision. When the library's law no longer names the account, the account is gone.",
        &a,
    );
    let env = carry(&c, &l, json!({app.clone(): founding}), nonce.clone(), 60);
    c.installed(env, &l);
    let replaced = owned(&next_key);
    let same = c.law.clone();
    c.refuse(
        carry(
            &c,
            &same,
            json!({app.clone(): replaced}),
            nonce.clone(),
            120,
        ),
        "malformed",
    );
    let env = carry(&c, &same, json!({app.clone(): replaced}), json!(null), 120);
    c.installed(env, &same);
    c.owned.insert(app.clone(), install(&founding, &replaced));
    c.answer(sg![app_key], "notes.write", 120, false);
    c.answer(sg![next_key], "notes.write", 120, true);
    let mut gone = Case {
        title: "An app is removed",
        chain: c.chain.clone(),
        law: c.law.clone(),
        ..Case::new("", c.rule, &a)
    };
    c.write(out, "owned-account-new-key");
    gone.amend(&law(key(&a)), sg![a], 180);
    gone.answer(sg![next_key], "notes.write", 180, false);
    gone.write(out, "owned-account-removed");

    let mut c = Case::new(
        "An app whose law has no revision left",
        "A revision is a whole number up to 2^53 - 1. A law that has the last one stays as it is, for the next would be a law no file holds; the library can still let the account go.",
        &a,
    );
    let last = with(&founding, json!({"revision": 9_007_199_254_740_991_u64}));
    let id = account_of(&last, "notes");
    let named = with(
        &law(key(&a)),
        json!({"grants": [grant("app:notes", account(&id, "use"), &["notes.write"])]}),
    );
    let env = carry(&c, &named, json!({id.clone(): last}), json!({id.clone(): "notes"}), 60);
    c.installed(env, &named);
    c.owned.insert(id.clone(), last);
    let same = c.law.clone();
    c.refuse(carry(&c, &same, json!({id.clone(): replaced}), json!(null), 120), "malformed");
    c.answer(sg![app_key], "notes.write", 120, true);
    c.write(out, "owned-account-last-revision");

    let mut c = Case::new(
        "An app whose law is in a later version of the language",
        "A later version of an owned account's law is newerFormat as one of the library's own is: only when the signers could have made the change, and the history stops there. What is wrong whatever the version is still malformed.",
        &a,
    );
    let later = with(&founding, json!({"version": 2, "somethingNew": true}));
    let id = account_of(&later, "notes");
    let named = with(&l, json!({"grants": [grant("app:notes", account(&id, "use"), &["notes.write"])]}));
    let founds = |c: &Case, founded: Value| carry(c, &named, json!({id.clone(): later}), founded, 60);
    c.refuse(founds(&c, json!({me.clone(): "notes"})), "malformed");
    c.refuse(founds(&c, json!({id.clone(): ""})), "malformed");
    let mut e = c.change("amend", &named, sg![B], 60);
    e.keys = vec![descriptor(&*B, "Other")];
    e.fields["accounts"] = json!({id.clone(): later});
    e.fields["founded"] = json!({id.clone(): "notes"});
    c.refuse(c.sign(&e), "badSignature");
    c.stops = Some((founds(&c, json!({id.clone(): "notes"})), "newerFormat"));
    c.write(out, "owned-account-later-version");
}

/// A library with a home, an app it owns, and a helper in the app's own law. The app may write
/// notes and publish; the owner alone publishes for the library otherwise.
struct Shared {
    case: Case,
    home: Key,
    app: String,
    app_key: Key,
}
fn shared(title: &'static str, rule: &'static str) -> Shared {
    let app_key = derived("v1/app");
    let mut c = Case::new(title, rule, &A);
    let home = c.home(&A, 10);
    let founding = with(&law(key(&app_key)), json!({
        "amend": account(&c.id(), "amend"),
        "levels": {"open": "use", "share": "sensitive", "change": "amend"},
        "grants": [with(&grant("helper", key(&*B), &["open"]), json!({}))],
    }));
    let app = account_of(&founding, "notes");
    let mut l = c.next(json!({"use": key(&*A), "sensitive": key(&*A), "amend": key(&*A),
        "defaultLevel": "use", "levels": {"publish": "sensitive", "change": "amend"}}));
    l["grants"].as_array_mut().unwrap().push(grant("app:notes", account(&app, "use"), &["notes.write"]));
    let mut e = c.change("amend", &l, sg![A], 60);
    e.keys = vec![descriptor(&app_key, "Notes"), descriptor(&*B, "Helper")];
    e.fields["accounts"] = json!({app.clone(): founding});
    e.fields["founded"] = json!({app.clone(): "notes"});
    let env = c.sign(&e);
    c.installed(env, &l);
    c.owned.insert(app.clone(), founding);
    Shared { case: c, home, app, app_key }
}

fn joint_acts(out: &mut Out) {
    const RULE: &str = "An act of several accounts is one statement with a part for each, in rising order of account ID. Each part is judged under its own account's law by the keys that signed the whole; one part refused refuses all. No part may be at the amend level, and only an act with every part at the use level may have seen older revisions. Every account named is the library or one it owns.";
    let a = A.clone();
    let Shared { case: mut c, home, app, app_key } = shared("One act of a library and its app", RULE);
    let me = c.id();
    let now = c.revision();
    let seen = [(me.as_str(), now), (app.as_str(), 0)];
    let parts = [(me.as_str(), "publish"), (app.as_str(), "share")];
    let env = c.sign(&c.together(&parts, &seen, sg![a, app_key], 120));
    c.receipts.push(c.receipt(&home, &env, 130));
    c.accept(env);
    // One account is enough for the shape.
    let env = c.sign(&c.together(&[(&me, "notes.write")], &seen, sg![app_key], 140));
    c.receipts.push(c.receipt(&home, &env, 150));
    c.accept(env);
    // Every part everyday: seen one revision ago is good enough.
    let l = c.next(json!({"veto": key(&a)}));
    c.amend(&l, sg![a], 160);
    let env = c.sign(&c.together(&[(&me, "notes.write"), (&app, "open")], &seen, sg![app_key], 170));
    c.receipts.push(c.receipt(&home, &env, 180));
    c.accept(env);
    let env = c.sign(&c.together(&parts, &seen, sg![a, app_key], 190));
    c.receipts.push(c.receipt(&home, &env, 200));
    c.refuse(env, "badSignature");
    c.write(out, "joint-act");

    let Shared { case: mut c, home, app, app_key } = shared("Joint acts that are refused", RULE);
    let me = c.id();
    let seen = [(me.as_str(), c.revision()), (app.as_str(), 0)];
    let parts = [(me.as_str(), "publish"), (app.as_str(), "share")];
    let elsewhere = "0".repeat(64);
    let good = c.together(&parts, &seen, sg![a, app_key], 120).statement;
    let backwards = |list: &str| {
        let mut s = good.clone();
        s[list].as_array_mut().unwrap().reverse();
        s
    };
    let twice = with(&good, json!({"parts": [good["parts"][0], good["parts"][0]]}));
    for (statement, code) in [
        (with(&good, json!({"parts": []})), "badSignature"),
        (backwards("parts"), "badSignature"),
        (backwards("seen"), "badSignature"),
        (twice, "badSignature"),
        // No law can name an act that needs an escape, so nobody states one.
        (c.together(&[(&me, "say \"yes\""), (&app, "share")], &seen, sg![a], 0).statement, "malformed"),
        (with(&good, json!({"seen": seen_list(&seen[..1])})), "badSignature"),
        (with(&good, json!({"domain": "colophon-law/v2"})), "badSignature"),
        (with(&good, json!({"target": me})), "malformed"),
        (with(&good, json!({"parts": [with(&good["parts"][0], json!({"note": "more"}))]})), "malformed"),
        (c.together(&[(&me, "publish"), (&elsewhere, "share")], &seen, sg![a], 0).statement, "malformed"),
        (c.together(&parts, &[seen[0], seen[1], (&elsewhere, 0)], sg![a], 0).statement, "malformed"),
        (c.together(&[(&me, "cancel"), (&app, "share")], &seen, sg![a], 0).statement, "malformed"),
        (c.together(&[(&me, "change"), (&app, "share")], &seen, sg![a], 0).statement, "badSignature"),
        (c.together(&[(&me, "publish"), (&app, "change")], &seen, sg![a], 0).statement, "badSignature"),
    ] {
        let env = c.sign(&Entry { statement, ..c.together(&parts, &seen, sg![a, app_key], 120) });
        c.receipts.push(c.receipt(&home, &env, 130));
        c.refuse(env, code);
    }
    // Each account's own key is needed.
    for signers in [sg![a], sg![app_key]] {
        let env = c.sign(&c.together(&parts, &seen, signers, 120));
        c.receipts.push(c.receipt(&home, &env, 130));
        c.refuse(env, "badSignature");
    }
    let mut keys = c.together(&parts, &seen, sg![a, app_key], 120);
    keys.keys = vec![descriptor(&*K2, "More")];
    c.refuse(c.sign(&keys), "malformed");
    // The two shapes belong to their own operations.
    let mut wrong = c.together(&parts, &seen, sg![a, app_key], 120);
    wrong.operation = "leave";
    c.refuse(c.sign(&wrong), "malformed");
    let mut wrong = c.leave(&me, "app:notes", 1, &seen, sg![app_key], 120);
    wrong.operation = "act";
    c.refuse(c.sign(&wrong), "malformed");
    c.stops = Some((c.sign(&c.together(&parts, &seen, sg![a, app_key], 120)), "held"));
    c.write(out, "joint-act-refused");
}

fn departures(out: &mut Out) {
    let (a, b, agent) = (A.clone(), B.clone(), AGENT_K.clone());
    let mut c = Case::new(
        "A member ends its own access",
        "The holder of a grant ends it by its own word: leave names the grant and its since. Nobody else can, and nobody's permission is needed; a grant that anyone holds is nobody's to end. The law and its revision stay; the grant no longer counts, though the text still has it. A member's own membership is the grant with its ID, and removed says what is kept of it.",
        &a,
    );
    let open = [grant("open", json!("anyone"), &["read"]), grant("wide", json!({"either": [key(&a), "anyone"]}), &["read"])];
    let l = with(&law(key(&a)), json!({"grants": [member_grant(&agent), open[0], open[1]]}));
    let mut e = c.change("amend", &l, sg![a], 60);
    e.fields["members"] = json!([agent_item(&c.id(), &agent)]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.push(agent.id.clone());
    let me = c.id();
    for id in ["open", "wide"] {
        for by in [&a, &agent] {
            let mut e = c.leave(&me, id, 1, &[(&me, 1)], &[by], 65);
            e.fields = json!({});
            c.refuse(c.sign(&e), "badSignature");
        }
    }
    // What it signed holds whatever changed since: the revision it saw may be old.
    let same = c.law.clone();
    c.amend(&same, sg![a], 70);
    let kept = json!({"removed": [nothing_kept(&agent)]});
    let leaves = |c: &Case, edit: &dyn Fn(&mut Entry)| {
        let mut e = c.leave(&me, &AGENT_K.id, 1, &[(&me, 1)], sg![AGENT_K], 120);
        e.fields = kept.clone();
        edit(&mut e);
        c.sign(&e)
    };
    let agent_id = agent.id.clone();
    type Edit = Box<dyn Fn(&mut Entry)>;
    let refused: Vec<(Edit, &str)> = vec![
        (Box::new(|e| e.signers = sg![A].to_vec()), "badSignature"),
        (Box::new(|e| e.signers = sg![B].to_vec()), "badSignature"),
        (Box::new(|e| e.statement["leave"]["since"] = json!(2)), "badSignature"),
        (Box::new(|e| e.statement["leave"]["grant"] = json!("other")), "badSignature"),
        (Box::new(|e| e.statement["seen"] = json!([])), "badSignature"),
        (Box::new(|e| e.statement["domain"] = json!("colophon-law/v2")), "badSignature"),
        (Box::new(|e| e.statement["leave"]["note"] = json!("more")), "malformed"),
        (Box::new(|e| e.statement["target"] = json!("0".repeat(64))), "malformed"),
        (Box::new(|e| e.keys = vec![descriptor(&*K2, "More")]), "malformed"),
        (Box::new(|e| e.fields = json!({})), "malformed"),
        (Box::new(|e| e.fields = json!({"removed": [nothing_kept(&A)]})), "malformed"),
        (Box::new(|e| e.operation = "act"), "malformed"),
    ];
    for (edit, code) in &refused {
        let env = leaves(&c, edit);
        c.refuse(env, code);
    }
    let env = leaves(&c, &|_| {});
    c.left(env, &me, &agent_id, 1);
    let mut again = Case { title: "Writing the grant again brings nobody back", chain: c.chain.clone(), law: c.law.clone(),
        ended: c.ended.clone(),
        ..Case::new("", "A later law that repeats the grant as it was leaves it ended, and removed has nobody to name. Written anew it is another grant, but a member that ended stays out.", &a) };
    c.answer(sg![agent], "member", 120, false);
    let env = leaves(&c, &|e| e.issued = 130);
    c.refuse(env, "badSignature");
    c.write(out, "leave");
    let same = again.law.clone();
    let mut named = again.change("amend", &same, sg![a], 180);
    named.fields = with(&named.fields, kept.clone());
    again.refuse(again.sign(&named), "malformed");
    again.amend(&same, sg![a], 180);
    let mut widened = again.law.clone();
    widened["grants"][0]["passOn"] = json!(true);
    let mut anew = Case { title: "The grant is written anew", chain: again.chain.clone(), law: again.law.clone(),
        ended: again.ended.clone(), ..Case::new("", again.rule, &a) };
    again.answer(sg![agent], "member", 180, false);
    again.write(out, "leave-repeated");
    anew.amend(&widened, sg![a], 240);
    anew.answer(sg![agent], "member", 240, true);
    anew.write(out, "leave-written-anew");

    let mut c = Case::new("A home does not leave", "The home that orders the entries goes by a change of law, which can name another.", &a);
    let home = c.home(&a, 10);
    let me = c.id();
    let mut e = c.leave(&me, &home.id, 1, &[(&me, 1)], sg![home], 120);
    e.fields = json!({"removed": [nothing_kept(&home)]});
    c.refuse(c.sign(&e), "malformed");
    // Nor does it give up its place alone.
    let place = format!("home:{}", home.id);
    c.refuse(c.sign(&c.leave(&me, &place, 1, &[(&me, 1)], sg![home], 120)), "malformed");
    c.write(out, "leave-home");

    const RULE: &str = "A grant held by an account is ended by whoever speaks for that account at the level the grant names. seen lists the account whose law has the grant and each account its holder relies on. The law may be the library's or that of an account it owns.";
    let Shared { case: mut c, app, app_key, .. } = shared("An account ends what it was given", RULE);
    let me = c.id();
    let now = c.revision();
    let all = [(me.as_str(), now), (app.as_str(), 0)];
    c.refuse(c.sign(&c.leave(&me, "app:notes", now, &all, sg![a], 120)), "badSignature");
    // It has not seen the law it speaks through.
    c.refuse(c.sign(&c.leave(&me, "app:notes", now, &all[..1], sg![app_key], 120)), "badSignature");
    let env = c.sign(&c.leave(&me, "app:notes", now, &all, sg![app_key], 120));
    c.left(env, &me, "app:notes", now);
    // A grant in the app's own law, by the key that holds it.
    c.refuse(c.sign(&c.leave(&app, "helper", 0, &[(&app, 0)], sg![app_key], 130)), "badSignature");
    let env = c.sign(&c.leave(&app, "helper", 0, &[(&app, 0)], sg![b], 130));
    c.left(env, &app, "helper", 0);
    c.answer(sg![app_key], "notes.write", 130, false);
    c.write(out, "leave-account");

    let mut c = Case::new("A grant that anyone reaches through an account", "Whether anyone at all speaks for a holder is read from every law in force, and not only from what the statement lists: leaving the open account out of seen ends nothing.", &a);
    let me = c.id();
    let founding = with(&law(key(&a)), json!({"use": "anyone", "amend": account(&me, "amend")}));
    let app = account_of(&founding, "door");
    let mut l = c.next(json!({"defaultLevel": "use"}));
    l["grants"].as_array_mut().unwrap().push(grant("door", at_least(1, &[key(&b), account(&app, "use")]), &["read"]));
    let mut e = c.change("amend", &l, sg![a], 60);
    e.keys = vec![descriptor(&*B, "Helper")];
    e.fields["accounts"] = json!({app.clone(): founding});
    e.fields["founded"] = json!({app.clone(): "door"});
    let env = c.sign(&e);
    c.installed(env, &l);
    c.owned.insert(app.clone(), founding);
    let all = [(me.as_str(), 1), (app.as_str(), 0)];
    for seen in [&all[..], &all[..1]] {
        let mut e = c.leave(&me, "door", 1, &[(&me, 1)], sg![b], 120);
        e.statement["seen"] = json!(seen_list(seen));
        c.refuse(c.sign(&e), "badSignature");
    }
    c.write(out, "leave-open-account");

    let mut c = Case::new(
        "A grant that several hold is left by all of them",
        "A grant is left only by keys that together are all who may ever hold it, themselves or through an account the library owns. One of several cannot end it for the others, though it uses the grant alone: that takes an end or a change of law.",
        &a,
    );
    let me = c.id();
    let founding = with(&law(at_least(1, &[key(&b), key(&*K2)])), json!({"amend": account(&me, "amend")}));
    let app = account_of(&founding, "desk");
    let (one, two) = (key(&b), key(&*K1));
    let mut l = c.next(json!({"defaultLevel": "use"}));
    l["grants"].as_array_mut().unwrap().extend([
        grant("either", at_least(1, &[one.clone(), two.clone()]), &["notes.write"]),
        grant("both", at_least(2, &[one, two]), &["notes.write"]),
        grant("desk", account(&app, "use"), &["notes.write"]),
    ]);
    let mut e = c.change("amend", &l, sg![a], 60);
    e.keys = vec![descriptor(&b, "Two"), descriptor(&*K1, "Desk"), descriptor(&*K2, "Tablet")];
    e.fields["accounts"] = json!({app.clone(): founding});
    e.fields["founded"] = json!({app.clone(): "desk"});
    let env = c.sign(&e);
    c.installed(env, &l);
    c.owned.insert(app.clone(), founding);
    let seen = [(me.as_str(), 1), (app.as_str(), 0)];
    for (id, some, all) in [("either", sg![b], sg![b, K1]), ("both", sg![K1], sg![K1, b]), ("desk", sg![K2], sg![K2, b])] {
        for signers in [some, sg![a]] {
            c.refuse(c.sign(&c.leave(&me, id, 1, &seen, signers, 120)), "badSignature");
        }
        let env = c.sign(&c.leave(&me, id, 1, &seen, all, 120));
        c.left(env, &me, id, 1);
    }
    c.answer(sg![b], "notes.write", 130, false);
    c.write(out, "leave-shared");
}

/// A change waits that writes a grant anew, in the library's law and in its app's, and the
/// holder of both ends them before it takes effect.
fn departures_while_waiting(out: &mut Out) {
    const RULE: &str = "A grant that ended after a change was signed stays ended when that change writes it anew for the same holder, whatever else it changes. A change that gives the ID to another holder makes another grant, and nobody has ended that one.";
    let (a, b, k1) = (A.clone(), B.clone(), K1.clone());
    for (name, title, holder, acts) in [
        ("leave-then-other-holder", "The change that waited gives the ended grant to someone else",
            key(&k1), &["notes.write"][..]),
        ("leave-then-other-acts", "The change that waited gives the same holder other acts",
            key(&b), &["notes.write", "notes.read"][..]),
    ] {
        let mut c = Case::new(title, RULE, &a);
        let home = c.home(&a, 10);
        let me = c.id();
        let founding = with(&law(key(&a)), json!({
            "amend": account(&me, "amend"), "grants": [grant("helper", key(&b), &["notes.write"])],
        }));
        let app = account_of(&founding, "notes");
        let mut l = c.next(json!({"use": at_least(1, &[key(&a), account(&app, "sensitive")]),
            "sensitive": key(&a), "amend": key(&a), "defaultLevel": "use", "amendDelay": 100}));
        l["grants"].as_array_mut().unwrap().push(grant("helper", key(&b), &["notes.write"]));
        let mut e = c.change("amend", &l, sg![a], 60);
        e.keys = vec![descriptor(&b, "Helper"), descriptor(&k1, "Other")];
        e.fields["accounts"] = json!({app.clone(): founding});
        e.fields["founded"] = json!({app.clone(): "notes"});
        let env = c.sign(&e);
        c.installed(env, &l);
        c.owned.insert(app.clone(), founding.clone());

        let anew = |law: &Value| {
            let mut law = law.clone();
            for g in law["grants"].as_array_mut().unwrap() {
                if g["id"] == "helper" {
                    *g = grant("helper", holder.clone(), acts);
                }
            }
            law
        };
        let (wanted, replaced) = (anew(&c.law), anew(&founding));
        let mut e = c.change("propose", &wanted, sg![a], 120);
        e.fields["accounts"] = json!({app.clone(): replaced});
        let p = c.sign(&e);
        c.accept(p.clone());
        c.receipts.push(c.receipt(&home, &p, 130));
        let env = c.sign(&c.leave(&me, "helper", 2, &[(&me, 2)], sg![b], 140));
        c.left(env, &me, "helper", 2);
        let env = c.sign(&c.leave(&app, "helper", 0, &[(&app, 0)], sg![b], 150));
        c.left(env, &app, "helper", 0);

        let env = c.enact(&p, 230);
        c.installed(env, &wanted);
        c.owned.insert(app.clone(), install(&founding, &replaced));
        let same = holder == key(&b);
        if same {
            c.ended.extend([(me, "helper".into(), 3), (app, "helper".into(), 1)]);
        }
        c.answer(sg![k1], "notes.write", 300, !same);
        c.answer(sg![b], "notes.write", 300, false);
        c.answer(sg![b], "notes.read", 300, false);
        c.write(out, name);
    }
}

/// An agent as an entry lets it in: its request to `library`, its terms and no shares.
fn agent_item(library: &str, signed_by: &Key) -> Value {
    let terms = json!({"services": [{"audience": AUD, "purposes": ["task.read"]}]});
    let body = json!({"protocol": "colophon/request/5", "account": library,
        "member": {"agreement": b64(&AGENT_A.point), "signing": b64(&AGENT_K.point)},
        "label": "Agent", "kind": "agent", "terms": terms, "created": T0});
    json!({"request": emb(&envelope(&body, signed_by)),
           "terms": with(&terms, json!({"expires": "2026-11-18T08:00:00Z"})), "shares": []})
}

fn members(out: &mut Out) {
    let (a, agent) = (A.clone(), AGENT_K.clone());
    let mut c = Case::new(
        "A change of law lets a member in",
        "members carries the key's own signed request, the terms it is given and its shares. The same law must grant it the act member.",
        &a,
    );
    let item = agent_item;
    let good = item(&c.id(), &agent);
    let bare = law(key(&a));
    let l = with(&bare, json!({"grants": [member_grant(&agent)]}));
    let carry = |c: &Case, l: &Value, field: &str, items: Value, at| {
        let mut e = c.change("amend", l, sg![A], at);
        e.fields[field] = items;
        c.sign(&e)
    };
    c.refuse(carry(&c, &bare, "members", json!([good]), 60), "malformed");
    c.refuse(carry(&c, &l, "members", json!([]), 60), "malformed");
    c.refuse(
        carry(&c, &l, "members", json!([good, good]), 60),
        "malformed",
    );
    let mut later = Case::new(
        "A member written in a later version",
        "A field of a member this reader does not know is newerFormat, and the history stops there, only when the signers could have let a member in.",
        &a,
    );
    let more = json!([with(&good, json!({"note": "more"}))]);
    later.stops = Some((carry(&later, &l, "members", more.clone(), 60), "newerFormat"));
    let mut e = later.change("amend", &l, sg![B], 60);
    e.keys = vec![descriptor(&*B, "Other")];
    e.fields["members"] = more;
    later.refuse(later.sign(&e), "badSignature");
    later.write(out, "member-later-version");
    c.refuse(
        carry(
            &c,
            &l,
            "members",
            json!([item(&"0".repeat(64), &agent)]),
            60,
        ),
        "malformed",
    );
    c.refuse(
        carry(&c, &l, "members", json!([item(&c.id(), &B)]), 60),
        "badSignature",
    );
    let env = carry(&c, &l, "members", json!([good]), 60);
    c.installed(env, &l);
    c.members.push(agent.id.clone());
    c.refuse(
        carry(&c, &c.law, "members", json!([good]), 120),
        "malformed",
    );

    let mut gone = Case { title: "A change of law ends a member", chain: c.chain.clone(), law: c.law.clone(),
        ..Case::new("", "removed says, for a member whose grant this change ends, what is kept of what it wrote. It names nobody else.", &a) };
    c.write(out, "member");
    let removed = json!({"member": agent.id, "kept": [], "heads": []});
    let same = gone.law.clone();
    gone.refuse(
        carry(&gone, &same, "removed", json!([removed]), 120),
        "malformed",
    );
    gone.refuse(carry(&gone, &bare, "removed", json!([]), 120), "malformed");
    gone.refuse(
        carry(&gone, &bare, "removed", json!([removed, removed]), 120),
        "malformed",
    );
    gone.refuse(
        carry(
            &gone,
            &bare,
            "removed",
            json!([with(&removed, json!({"epochs": []}))]),
            120,
        ),
        "malformed",
    );
    // Left out, everything the member wrote would go with it.
    gone.refuse(
        gone.sign(&gone.change("amend", &bare, sg![A], 120)),
        "malformed",
    );
    // So does a change that leaves the grant and takes only its act member away.
    let mut idle = gone.law.clone();
    for g in idle["grants"].as_array_mut().unwrap() {
        if g["id"] == agent.id.as_str() {
            g["acts"] = json!(["publish"]);
        }
    }
    gone.refuse(gone.sign(&gone.change("amend", &idle, sg![A], 120)), "malformed");
    let env = carry(&gone, &idle, "removed", json!([removed]), 120);
    gone.installed(env, &idle);
    gone.refuse(carry(&gone, &bare, "removed", json!([removed]), 130), "malformed");
    let env = gone.sign(&gone.change("amend", &bare, sg![A], 130));
    gone.installed(env, &bare);
    gone.write(out, "member-removed");
}

/// `member` asks for every purpose at one service and one at another, and is given `terms`.
fn asks(library: &str, member: &Key, agreement: &Key, terms: Value) -> Value {
    let wide = json!({"services": [{"audience": AUD, "purposes": ["*"]},
                                  {"audience": OTHER_AUD, "purposes": ["task.read"]}]});
    json!({"request": request(library, member, agreement, "agent", wide, "Agent", None),
           "terms": terms, "shares": []})
}
const OTHER_AUD: &str = "https://other.example";
/// `T0` in seconds since the Unix epoch, as a grant's `expires` counts them.
const T0_SECONDS: i64 = 1_794_384_000;

fn approvers(out: &mut Out) {
    let (a, b, ci) = (A.clone(), B.clone(), K1.clone());
    let (late, late_agree) = (derived("v1/late"), derived("v1/late/agreement"));
    let approver = json!({"id": format!("approver:{}", ci.id), "holder": key(&ci),
        "acts": ["member.add", "member.access", format!("{AUD}#task.read")],
        "passOn": true, "reach": "sensitive", "since": 0, "expires": T0_SECONDS + 7_200, "cap": 3_600});
    // The owner amends, B recovers after 200 s, and `ci` lets agents in for an hour at most.
    let setup = |title, rule| {
        let mut c = Case::new(title, rule, &A);
        let home = c.home(&A, 10);
        let mut l = c.next(json!({
            "use": key(&*A), "sensitive": key(&*A), "amend": key(&*A), "defaultLevel": "sensitive",
            "recovery": key(&*B), "recoveryDelay": 200,
        }));
        l["grants"].as_array_mut().unwrap().push(approver.clone());
        c.amend_with(&l, vec![descriptor(&*B, "Recovery"), descriptor(&*K1, "CI")], sg![A], 60);
        // The approver's grant has an end, so what it lets in is judged when the home records it.
        c.recorder = Some(home.clone());
        c.timed = vec![K1.id.clone()];
        (c, home)
    };
    let reads = |at: i64| json!({"services": [{"audience": AUD, "purposes": ["task.read"]}], "expires": ts(at)});
    let lets_in = |c: &Case, by: &dyn Signer, item: Value, at: i64| {
        let mut e = c.act("admit", "member.add", &[by], at);
        e.fields["members"] = json!([item]);
        c.sign(&e)
    };

    let (mut c, _) = setup(
        "An approver lets a member in, inside its own grant",
        "A key that may let members in only by a grant gives no more than that one grant: its services, an end no later than its own, and no longer than its cap. The member is in only while that grant stands unchanged.",
    );
    let agent = |c: &Case, terms: Value| asks(&c.id(), &AGENT_K, &AGENT_A, terms);
    for (by, terms) in [
        (&b, reads(300)),
        (&ci, with(&reads(300), json!({"services": [{"audience": AUD, "purposes": ["task.write"]}]}))),
        (&ci, with(&reads(300), json!({"services": [{"audience": AUD, "purposes": ["*"]}]}))),
        (&ci, with(&reads(300), json!({"services": [{"audience": OTHER_AUD, "purposes": ["task.read"]}]}))),
        (&ci, json!({"services": [{"audience": AUD, "purposes": ["task.read"]}]})),
        (&ci, reads(120 + 3_601)),
    ] {
        let env = lets_in(&c, by, agent(&c, terms), 120);
        c.refuse(env, "badSignature");
    }
    for services in [
        json!([{"audience": AUD}]),
        json!([{"audience": AUD, "purposes": []}]),
        json!([{"audience": AUD, "purposes": ["*", "task.read"]}]),
        // More than the member's own request asks for.
        json!([{"audience": OTHER_AUD, "purposes": ["*"]}]),
        json!([{"audience": "https://third.example", "purposes": ["task.read"]}]),
        // An address with a last slash is another address.
        json!([{"audience": format!("{AUD}/"), "purposes": ["task.read"]}]),
    ] {
        let env = lets_in(&c, &a, agent(&c, with(&reads(300), json!({"services": services}))), 120);
        c.refuse(env, "malformed");
    }
    let env = lets_in(&c, &ci, agent(&c, reads(120 + 3_600)), 120);
    c.admitted(env, &AGENT_K);
    // Within its cap, and past the end of the grant.
    let env = lets_in(&c, &ci, asks(&c.id(), &late, &late_agree, reads(7_201)), 3_700);
    c.refuse(env, "badSignature");
    // The owner stands for itself and gives what it likes.
    let env = lets_in(&c, &a, asks(&c.id(), &late, &late_agree, reads(90_000)), 3_700);
    c.admitted(env, &late);
    c.write(out, "approver");
    whole_service(out);

    let (mut c, _) = setup(
        "Dropping an approver's grant ends whoever it let in",
        "A member let in under a grant ends when that grant is dropped or changed, though its own grant is still in the new law. removed names it.",
    );
    let env = lets_in(&c, &ci, agent(&c, reads(3_000)), 120);
    c.admitted(env, &AGENT_K);
    let env = lets_in(&c, &a, asks(&c.id(), &late, &late_agree, reads(90_000)), 130);
    c.admitted(env, &late);
    let mut next = c.law.clone();
    for g in next["grants"].as_array_mut().unwrap() {
        if g["id"] == approver["id"] {
            g["cap"] = json!(1_800);
        }
    }
    c.refuse(c.sign(&c.change("amend", &next, sg![a], 180)), "malformed");
    let mut e = c.change("amend", &next, sg![a], 180);
    e.fields["removed"] = json!([{"member": AGENT_K.id, "kept": [], "heads": []}]);
    let env = c.sign(&e);
    c.installed(env, &next);
    c.law["grants"].as_array_mut().unwrap().retain(|g| g["id"] != json!(AGENT_K.id));
    c.members.retain(|id| *id != AGENT_K.id);
    c.write(out, "approver-changed");

    let (mut c, home) = setup(
        "Letting a member in does not touch a change that waits",
        "An admission is not a change of law: the revision stays and what waits goes on waiting. It may not use a key that a waiting change brings in. Whoever came in after the change was signed ends when it takes effect, and removed cannot name them.",
    );
    let new_owner = derived("v1/session");
    let mut wanted = c.next(json!({"use": key(&new_owner), "sensitive": key(&new_owner), "amend": key(&new_owner)}));
    let grants = wanted["grants"].as_array_mut().unwrap();
    grants.retain(|g| g["id"] != approver["id"]);
    grants.push(member_grant(&late));
    let mut e = c.change("proposeRecovery", &wanted, sg![b], 120);
    e.keys = vec![descriptor(&new_owner, "New phone")];
    // The same member twice, and two members with one agreement key: it could never take effect.
    let brings = asks(&c.id(), &late, &late_agree, reads(90_000));
    for other in [brings.clone(), asks(&c.id(), &AGENT_K, &late_agree, reads(90_000))] {
        e.fields["members"] = json!([brings, other]);
        c.refuse(c.sign(&e), "malformed");
    }
    // Nor can a change that brings one key in as an owner's and as a member's.
    e.fields["members"] = json!([asks(&c.id(), &late, &new_owner, reads(90_000))]);
    c.refuse(c.sign(&e), "malformed");
    e.fields["members"] = json!([brings]);
    let p = c.sign(&e);
    c.accept(p.clone());
    c.waiting.push(sha(&body_of(&p)));
    c.receipts.push(c.receipt(&home, &p, 150));
    // The request in the waiting change, taken by the approver first.
    let env = lets_in(&c, &ci, asks(&c.id(), &late, &late_agree, reads(3_000)), 160);
    c.refuse(env, "malformed");
    // The new owner's key, put forward as an agent's agreement key, which signs nothing.
    let env = lets_in(&c, &ci, asks(&c.id(), &AGENT_K, &new_owner, reads(3_000)), 160);
    c.refuse(env, "malformed");
    let env = lets_in(&c, &ci, agent(&c, reads(3_000)), 160);
    c.admitted(env, &AGENT_K);
    let mut done = Case {
        title: "A recovery takes effect though a member came in meanwhile",
        rule: c.rule,
        chain: c.chain.clone(),
        law: c.law.clone(),
        receipts: c.receipts.clone(),
        recorder: Some(home.clone()),
        timed: c.timed.clone(),
        ..Case::new("", "", &a)
    };
    c.write(out, "admit-while-waiting");
    let env = done.enact(&p, 350);
    done.installed(env, &wanted);
    done.members = vec![home.id.clone(), late.id.clone()];
    done.write(out, "admit-then-recovery");

    let (mut c, home) = setup(
        "An approver gives up its grant while a change waits",
        "Whoever came in under a grant ends with it, and removed says what is kept of them. A change that was waiting still takes effect: what it says of a member that is already out is passed over, and it does not bring back a grant that ended after it was signed, not even by writing it anew.",
    );
    let me = c.id();
    let env = lets_in(&c, &ci, agent(&c, reads(3_000)), 70);
    c.admitted(env, &AGENT_K);
    let mut wanted = c.next(json!({"use": key(&b)}));
    for g in wanted["grants"].as_array_mut().unwrap() {
        if g["id"] == approver["id"] {
            g["cap"] = json!(1_800);
        }
    }
    let mut e = c.change("proposeRecovery", &wanted, sg![b], 80);
    e.fields["removed"] = json!([nothing_kept(&AGENT_K)]);
    let p = c.sign(&e);
    c.accept(p.clone());
    c.waiting.push(sha(&body_of(&p)));
    c.receipts.push(c.receipt(&home, &p, 90));
    let id = approver["id"].as_str().unwrap().to_owned();
    let mut e = c.leave(&me, &id, 2, &[(&me, 2)], sg![ci], 120);
    c.refuse(c.sign(&e), "malformed");
    e.fields = json!({"removed": [nothing_kept(&AGENT_K)]});
    let env = c.sign(&e);
    c.left(env, &me, &id, 2);
    c.ended.push((me.clone(), AGENT_K.id.clone(), 2));
    c.members.retain(|member| *member != AGENT_K.id);
    let mut done = Case {
        title: "The change that waited does not bring the approver back",
        rule: c.rule,
        chain: c.chain.clone(),
        law: c.law.clone(),
        receipts: c.receipts.clone(),
        members: c.members.clone(),
        ended: c.ended.clone(),
        recorder: Some(home),
        timed: c.timed.clone(),
        ..Case::new("", "", &a)
    };
    let env = lets_in(&c, &ci, asks(&c.id(), &late, &late_agree, reads(3_000)), 130);
    c.refuse(env, "badSignature");
    c.write(out, "leave-while-waiting");
    let env = done.enact(&p, 290);
    done.installed(env, &wanted);
    // Written anew by the change, at the revision it brings, and ended all the same.
    done.ended.push((me, id, 3));
    let env = lets_in(&done, &ci, asks(&done.id(), &late, &late_agree, reads(3_000)), 400);
    done.refuse(env, "badSignature");
    done.write(out, "leave-then-recovery");
}

/// An approver that holds every purpose at a service, but for what the law names there.
fn whole_service(out: &mut Out) {
    let (ci, late, late_agree) = (K1.clone(), derived("v1/late"), derived("v1/late/agreement"));
    let mut c = Case::new(
        "A purpose the law names is not given under the whole service",
        "A grant of every purpose at a service gives each of them, but one the law names a level for only where the grant reaches that level, and never one kept for whoever changes the law. It gives every purpose at once only where it gives each that is named.",
        &A,
    );
    let mut l = c.next(json!({
        "use": key(&*A), "sensitive": key(&*A), "amend": key(&*A), "defaultLevel": "use",
        "levels": {"member": "use", "member.add": "use", format!("{AUD}#task.write"): "amend",
                   format!("{AUD}#task.admin"): "sensitive", format!("{AUD}#task.list"): "use"},
    }));
    l["grants"].as_array_mut().unwrap().push(json!({"id": format!("approver:{}", ci.id), "holder": key(&ci),
        "acts": ["member.add", format!("{AUD}#*")], "passOn": true, "reach": "use", "since": 0}));
    c.amend_with(&l, vec![descriptor(&*K1, "CI")], sg![A], 60);
    let lets_in = |c: &Case, (member, agreement): (&Key, &Key), purposes: &[&str], at: i64| {
        let terms = json!({"services": [{"audience": AUD, "purposes": purposes}], "expires": ts(at + 100)});
        let mut e = c.act("admit", "member.add", sg![K1], at);
        e.fields["members"] = json!([asks(&c.id(), member, agreement, terms)]);
        c.sign(&e)
    };
    let (first, second) = ((&*AGENT_K, &*AGENT_A), (&late, &late_agree));
    for purposes in [&["task.write"][..], &["task.admin"], &["*"], &["task.read", "task.write"]] {
        c.refuse(lets_in(&c, first, purposes, 120), "badSignature");
    }
    let env = lets_in(&c, first, &["task.list", "task.read"], 120);
    c.admitted(env, &AGENT_K);
    // The law no longer keeps anything back that the grant does not reach.
    let mut l = c.law.clone();
    let levels = l["levels"].as_object_mut().unwrap();
    levels.retain(|act, level| act.starts_with("member") || level == "use");
    c.amend(&l, sg![A], 130);
    let env = lets_in(&c, second, &["*"], 140);
    c.admitted(env, &late);
    c.write(out, "approver-of-a-whole-service");
}

fn links(out: &mut Out) {
    let (a, b, stranger) = (A.clone(), B.clone(), derived("v1/stranger"));
    let mut c = Case::new(
        "A change of law says which person a member is",
        "links carries colophon/member.link/1 proofs, each signed by a controller of the person's library and naming a current member here that is not a home. A person's own library checks the signature, the key and the place in the history it cites; a link into another library is judged with that library, and names a home it can be found at.",
        &a,
    );
    let home = c.home(&a, 10);
    let mut l = c.next(json!({"use": at_least(1, &[key(&a), key(&b)]), "sensitive": key(&a),
                              "amend": key(&a), "defaultLevel": "use"}));
    l["grants"].as_array_mut().unwrap().push(member_grant(&AGENT_K));
    let mut e = c.change("amend", &l, sg![a], 60);
    e.keys = vec![descriptor(&b, "Reader")];
    e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.push(AGENT_K.id.clone());

    let good = json!({"protocol": "colophon/member.link/1", "person": c.id(), "project": c.id(),
        "member": AGENT_K.id, "home": "https://home.example/v1", "by": a.id,
        "seq": c.chain.envs.len(), "head": sha(&c.chain.last())});
    let same = c.law.clone();
    let carry = |c: &Case, items: Value, at| {
        let mut e = c.change("amend", &same, sg![A], at);
        e.fields["links"] = items;
        c.sign(&e)
    };
    let malformed = [
        json!({"protocol": "colophon/member.link/2"}),
        json!({"project": "0".repeat(64)}),
        json!({"member": home.id}),
        json!({"member": stranger.id}),
        json!({"home": "http://home.example"}),
        json!({"home": "https://home.example/"}),
        json!({"home": "https://home.example/v1?x"}),
        json!({"seq": 0}),
        json!({"seq": 2}),
        json!({"seq": 9}),
        json!({"seq": 4_294_967_297_u64, "head": c.id()}),
        json!({"head": [good["head"]]}),
        json!({"head": "0".repeat(64)}),
        json!({"note": "more"}),
    ];
    for fields in malformed {
        let env = carry(&c, json!([envelope(&with(&good, fields), &a)]), 120);
        c.refuse(env, "malformed");
    }
    let env = carry(&c, json!([]), 120);
    c.refuse(env, "malformed");
    // Another key's signature, and a key that is no controller.
    let env = carry(&c, json!([envelope(&good, &b)]), 120);
    c.refuse(env, "badSignature");
    let env = carry(&c, json!([envelope(&with(&good, json!({"by": b.id})), &b)]), 120);
    c.refuse(env, "badSignature");
    let env = carry(&c, json!([envelope(&good, &a)]), 120);
    c.installed(env, &same);
    // Another person's library is not here to ask.
    let theirs = with(&good, json!({"person": "1".repeat(64), "by": stranger.id, "seq": 40}));
    let next = c.law.clone();
    let mut e = c.change("amend", &next, sg![a], 180);
    e.fields["links"] = json!([envelope(&theirs, &stranger)]);
    let env = c.sign(&e);
    c.installed(env, &next);
    // Only a library's link to its own member needs no address: it is judged right here.
    let nowhere = json!({"home": ""});
    let env = carry(&c, json!([envelope(&with(&theirs, nowhere.clone()), &stranger)]), 240);
    c.refuse(env, "malformed");
    let same = c.law.clone();
    let mut e = c.change("amend", &same, sg![a], 240);
    e.fields["links"] = json!([envelope(&with(&good, nowhere), &a)]);
    let env = c.sign(&e);
    c.installed(env, &same);
    c.write(out, "member-link");

    let mut c = Case::new(
        "A key links from when it speaks for the library",
        "A key that signs a link was one of those the law's use, sensitive or amend rule names at the entry the link cites. One that came earlier, for recovery alone, was not yet.",
        &a,
    );
    let mut l = c.next(json!({"use": key(&a), "sensitive": key(&a), "amend": key(&a),
                              "defaultLevel": "use", "recovery": key(&b)}));
    l["grants"].as_array_mut().unwrap().push(member_grant(&AGENT_K));
    let mut e = c.change("amend", &l, sg![a], 60);
    e.keys = vec![descriptor(&b, "Recovery")];
    e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.push(AGENT_K.id.clone());
    // The law may name a key that nobody described yet, and such a key signs nothing.
    let l = c.next(json!({"amend": at_least(1, &[key(&a), key(&b), key(&stranger)])}));
    c.amend(&l, sg![a], 120);
    let link = |c: &Case, by: &Key, seq: usize| {
        let link = json!({"protocol": "colophon/member.link/1", "person": c.id(), "project": c.id(),
            "member": AGENT_K.id, "home": "https://home.example/v1", "by": by.id,
            "seq": seq, "head": sha(&body_of(&c.chain.envs[seq - 1]))});
        let mut e = c.change("amend", &l, sg![A], 180);
        e.fields["links"] = json!([envelope(&link, by)]);
        c.sign(&e)
    };
    c.refuse(link(&c, &b, 2), "malformed");
    c.refuse(link(&c, &stranger, 3), "badSignature");
    let env = link(&c, &b, 3);
    c.installed(env, &l);
    c.write(out, "member-link-by-a-key-that-came-to-speak");
}

/// For every operation: each required field left out, and every field that is not its own put in.
/// Driven by `format.json`, so the list and the reader cannot part.
fn fields(out: &mut Out, format: &Value) {
    let (a, b) = (A.clone(), B.clone());
    let entry = &format["lawEntry"];
    let names = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect()
    };
    let operations = entry["operations"].as_object().unwrap();
    let mut all: Vec<String> = operations
        .values()
        .flat_map(|o| [names(&o["required"]), names(&o["optional"])].concat())
        .collect();
    all.sort();
    all.dedup();
    all.push("note".into());
    for (operation, own) in operations {
        let title = "The fields of a law entry";
        let rule = "Each operation has its own closed set of fields: one missing or one more is malformed.";
        let mut c = Case::new(title, rule, &a);
        let home = c.home(&a, 10);
        let l = c.next(json!({"recovery": key(&b), "amend": key(&a), "use": key(&a), "sensitive": key(&a),
                              "defaultLevel": "use"}));
        let mut l = l;
        match operation.as_str() {
            "leave" => l["grants"].as_array_mut().unwrap().push(grant("own", key(&a), &["note"])),
            "end" => l["grants"].as_array_mut().unwrap().push(member_grant(&AGENT_K)),
            _ => {}
        }
        let mut e = c.change("amend", &l, sg![a], 60);
        e.keys = vec![descriptor(&b, "Recovery")];
        if operation == "end" {
            e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
            c.members.push(AGENT_K.id.clone());
        }
        let env = c.sign(&e);
        c.installed(env, &l);
        let wanted = c.next(json!({"sensitive": key(&b)}));
        let proposal = c.sign(&c.change("propose", &wanted, sg![a], 70));
        if operation == "enact" {
            c.accept(proposal.clone());
            c.waiting.push(sha(&body_of(&proposal)));
            c.receipts.push(c.receipt(&home, &proposal, 80));
        }
        let sign = |c: &Case, edit: Box<dyn Fn(&mut Value)>| {
            if operation == "enact" {
                let mut body = body_json(&c.enact(&proposal, 80));
                edit(&mut body);
                return json!({"body": b64(&canonical(&body))});
            }
            let signer: &dyn Signer = if operation == "proposeRecovery" {
                &*B
            } else {
                &*A
            };
            let signers = &[signer];
            let mut e = match operation.as_str() {
                "cancel" | "act" => c.act(operation, if operation == "act" { "note" } else { "cancel" }, signers, 120),
                "settle" => c.settling(3, signers, 120),
                "leave" => c.leave(&c.id(), "own", 2, &[(&c.id(), 2)], signers, 120),
                "end" => {
                    let mut e = c.act(operation, "member.remove", signers, 120);
                    e.fields["removed"] = json!([nothing_kept(&AGENT_K)]);
                    e
                }
                "admit" => {
                    let mut e = c.act(operation, "member.add", signers, 120);
                    e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
                    e
                }
                _ => c.change(operation, &wanted, signers, 120),
            };
            e.edit = edit;
            c.sign(&e)
        };
        let required = names(&own["required"]);
        for field in names(&entry["header"]).into_iter().chain(required.clone()) {
            let env = sign(
                &c,
                Box::new(move |body| {
                    assert!(body.as_object_mut().unwrap().remove(&field).is_some());
                }),
            );
            c.refuse(env, "malformed");
        }
        for field in &all {
            if required.contains(field) || names(&own["optional"]).contains(field) {
                continue;
            }
            let value = match field.as_str() {
                "law" => wanted.clone(),
                "accounts" => json!({"x": wanted}),
                "founded" => json!({"x": "notes"}),
                "proposal" => json!(sha(&body_of(&proposal))),
                "keys" => json!([]),
                "proofs" => json!({b.id.clone(): "AA=="}),
                "evidence" | "statement" => json!({}),
                "note" => json!("more"),
                _ => json!([{"member": b.id}]),
            };
            let field = field.clone();
            let env = sign(&c, Box::new(move |body| body[&field] = value.clone()));
            c.refuse(env, "malformed");
        }
        // Nothing else was wrong: the entry with exactly its own fields is good.
        let env = sign(&c, Box::new(|_| {}));
        match operation.as_str() {
            "amend" | "enact" => c.installed(env, &wanted),
            "cancel" | "settle" => {
                let same = c.law.clone();
                c.installed(env, &same);
            }
            "act" => {
                c.receipts.push(c.receipt(&home, &env, 130));
                c.accept(env);
            }
            "admit" => c.admitted(env, &AGENT_K),
            "leave" => c.left(env, &c.id(), "own", 2),
            "end" => c.left(env, &c.id(), &AGENT_K.id, 2),
            _ => {
                c.waiting.push(sha(&body_of(&env)));
                c.accept(env);
            }
        }
        c.write(out, &format!("fields-{operation}"));
    }
}
