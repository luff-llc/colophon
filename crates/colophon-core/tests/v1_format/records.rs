//! Signed and sealed records of a section with declared kinds: what each one is, and what they
//! make together. They arrive in the order the case lists them, which is never the one they fold in.

use super::bringing::{batch, library_of, MOVER, OTHER};
use super::epochs::{check, epoch, epoch_key, plain, sealed, NS};
use super::closing::{GUEST, GUEST_A};
use super::*;
use crate::damage::Dice;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use std::sync::LazyLock;

/// The owner's own device, linked as one.
pub(super) static PHONE: LazyLock<Key> = LazyLock::new(|| derived("v1/records/phone"));
static PHONE_A: LazyLock<Key> = LazyLock::new(|| derived("v1/records/phone/agreement"));
/// Someone else's device, which writes.
pub(super) static ANN: LazyLock<Key> = LazyLock::new(|| derived("v1/records/ann"));
static ANN_A: LazyLock<Key> = LazyLock::new(|| derived("v1/records/ann/agreement"));
/// An agent that writes, and one that only suggests.
pub(super) static HELPER: LazyLock<Key> = LazyLock::new(|| derived("v1/records/helper"));
static HELPER_A: LazyLock<Key> = LazyLock::new(|| derived("v1/records/helper/agreement"));

const FORMAT: &str = "A record is a header its author signs, whose ciphertext opens with the key of the epoch to a plaintext of exactly id, kind, v, clock, authority, created and payload. The plaintext is the canonical bytes of its value. Every number in it is a double, spelled as JavaScript spells it (RFC 8785, 3.2.2.3): 15 and not 15.0, 0.000001 and not 1e-6, 1e+21, no -0, and no whole number that a double doesn't hold. Its ID is the first 32 hex digits of the SHA-256 over the canonical JSON of the purpose colophon/operation-id/3, the namespace, the author, the epoch, the nonce's twelve octets and the plaintext with an empty id. A plaintext that says anything another way is refused as an invalid payload.";
const LATER: &str = "A record with a field in its header or in live that this version does not know, with another v than 1, or of a colophon kind that this version does not have, is newerFormat: it is kept, shown as needing an update, and has no effect here. Nothing else waits for it: the other records read on.";
const OWN: &str = "The kinds whose names start with colophon are the engine's own, and their payloads are closed: a field more or less, or a value of another type, is an invalid payload. A suggestion is never a write, and an import never a suggestion.";
const ORDER: &str = "Records fold by clock, then author, ID and the digest of the header, compared as text, in whatever order they arrive. The earliest place wins whenever it arrives: a write that arrives late with a lower clock is the one that made the record, that set a field written once, or that a later write had to name as its basis. A writer picks its own clock, so this is no proof of who was first.";
const ANSWERS: &str = "Whoever may write in a section may answer a suggestion in it; where a rule says who writes a field it holds, only they may. Of the answers, in the order of the fold, the first that may settle the suggestion stands, whichever arrived first, and later ones change nothing. An answer counts only with a higher clock than the suggestion. Who made the suggestion may take it back until someone who may settles it, which then stands instead.";
const ACCEPTED: &str = "An accepted suggestion takes effect where the yes to it stands: at its clock, author and ID, then by the digest of the suggestion, and the records of one suggestion after each other. That holds for every version of a kind. It is made by who suggested it, which is what maker and the rules of a kind ask, and whoever said yes stands behind it too.";

/// Who reads the records of these cases.
pub fn reader() -> Value {
    json!({"member": PHONE.id, "agreement": b64(&PHONE_A.scalar)})
}

/// The same where the phone is out.
pub fn other_reader() -> Value {
    json!({"member": ANN.id, "agreement": b64(&ANN_A.scalar)})
}

fn lets_in(c: &mut Case, who: (&Key, &Key), kind: &str, access: &str, at: i64) {
    lets_in_until(c, who, kind, access, at, json!({}));
}
/// The same with more in the terms.
pub(super) fn lets_in_until(c: &mut Case, who: (&Key, &Key), kind: &str, access: &str, at: i64, more: Value) {
    let (key, agreement) = who;
    let seal = sealed(c, NS, 1, &key.id, &agreement.point, epoch_key(1, false));
    let terms = with(&json!({"records": [{"namespace": NS, "access": access}]}), more);
    let item = json!({"request": request(&c.id(), key, agreement, kind, terms.clone(), kind, None), "terms": terms,
        "shares": [{"namespace": NS, "epoch": 1, "seals": {key.id.clone(): seal}}]});
    let mut e = c.act("admit", "member.add", sg![A], at);
    e.fields["members"] = json!([item]);
    let env = c.sign(&e);
    c.admitted(env, key);
}

/// A library with one section of these kinds, and four who write or suggest in it.
fn library(title: &'static str, rule: &'static str, kinds: Value) -> Case {
    let mut c = Case::new(title, rule, &A);
    c.amend(&law(key(&*A)), sg![A], 60);
    let added = json!({"namespaces": [{"namespace": NS, "kinds": kinds}], "epochs": [epoch(&c, 1)]});
    let env = plain(&c, "namespace.add", added, sg![A], 70);
    c.accept(env);
    c.epochs.insert(NS.into(), vec![check(&c, 1)]);
    lets_in(&mut c, (&PHONE, &PHONE_A), "device", "write", 80);
    lets_in(&mut c, (&ANN, &ANN_A), "device", "write", 81);
    lets_in(&mut c, (&HELPER, &HELPER_A), "agent", "write", 82);
    lets_in(&mut c, (&AGENT_K, &AGENT_A), "agent", "propose", 83);
    let link = json!({"protocol": "colophon/member.link/1", "person": c.id(), "project": c.id(), "member": PHONE.id,
        "home": "", "by": A.id, "seq": c.chain.envs.len(), "head": sha(&c.chain.last())});
    let same = c.next(json!({}));
    let mut e = c.change("amend", &same, sg![A], 90);
    e.fields["links"] = json!([envelope(&link, &A)]);
    let env = c.sign(&e);
    c.installed(env, &same);
    c
}

pub(super) fn text(payload: &Value) -> String {
    String::from_utf8(canonical(payload)).unwrap()
}

/// One record before it is signed. `payload` and `more` are JSON text, spelled as the case wants it.
pub(super) struct Draft<'a> {
    pub by: &'a Key,
    pub level: &'a str,
    pub clock: u64,
    pub kind: &'a str,
    pub payload: String,
    pub v: u64,
    pub epoch: u64,
    /// More fields of the plaintext, each with a comma after it.
    pub more: &'a str,
    pub header: Value,
    /// The entry it cites and its date, where they aren't the last one and the first the case has
    /// for a record that cites that.
    pub authority: Option<usize>,
    pub at: Option<i64>,
    /// The digest of the writer's record before it.
    pub previous: Option<String>,
}
pub(super) fn draft<'a>(by: &'a Key, clock: u64, kind: &'a str, payload: impl Into<String>) -> Draft<'a> {
    let level = if by.id == AGENT_K.id { "propose" } else { "write" };
    Draft { by, level, clock, kind, payload: payload.into(), v: 1, epoch: 1, more: "", header: json!({}), authority: None, at: None, previous: None }
}
impl Draft<'_> {
    /// The envelope, and the record's ID.
    fn seal(&self, c: &Case) -> (Value, String) {
        let authority = self.authority.unwrap_or(c.chain.envs.len());
        let cited = fstr(&c.chain.envs[authority.min(c.chain.envs.len()) - 1], "issued");
        let created = self.at.map_or_else(|| ts(100).max(cited), ts);
        let nonce = &sha_raw(format!("{} {} {} {}{}", self.by.id, self.clock, self.kind, self.payload, self.header).as_bytes())[..12];
        let plaintext = |id: &str| {
            format!(
                r#"{{"authority":{authority},"clock":{},"created":"{created}","id":"{id}","kind":"{}",{}"payload":{},"v":{}}}"#,
                self.clock, self.kind, self.more, self.payload, self.v
            )
        };
        let over = format!(
            r#"{{"author":"{}","epoch":{},"namespace":"{NS}","nonce":{},"operation":{},"purpose":"colophon/operation-id/3"}}"#,
            self.by.id, self.epoch, serde_json::to_string(nonce).unwrap(), plaintext("")
        );
        let id = sha(over.as_bytes())[..32].to_owned();
        let aad = json!({"protocol": "colophon/operation/5", "account": c.id(), "namespace": NS, "author": self.by.id, "epoch": self.epoch,
            "id": id, "clock": self.clock, "authority": authority, "created": created, "level": self.level, "previous": self.previous});
        let nonce: [u8; 12] = nonce.try_into().unwrap();
        let plaintext = plaintext(&id);
        let sealed = Aes256Gcm::new(&epoch_key(self.epoch, false).into())
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext.as_bytes(), aad: &canonical(&aad) })
            .unwrap();
        let mut header = with(&with(&aad, json!({"nonce": b64(&nonce), "ciphertext": b64(&sealed)})), self.header.clone());
        // The stamp of a live value names the record it is on.
        if header["live"].is_object() {
            header["live"]["operationID"] = json!(id);
        }
        (envelope(&header, self.by), id)
    }
}

/// The records of a case, and what it says of them.
pub(super) struct Records {
    pub c: Case,
    verdicts: Vec<&'static str>,
    pub proposals: Map<String, Value>,
}
impl Records {
    pub(super) fn new(title: &'static str, rule: &'static str, kinds: Value) -> Self {
        Self { c: library(title, rule, kinds), verdicts: vec![], proposals: Map::new() }
    }
    pub(super) fn add(&mut self, record: &Draft<'_>, verdict: &'static str) -> String {
        let (env, id) = record.seal(&self.c);
        self.c.records.push(env);
        self.verdicts.push(verdict);
        id
    }
    /// One with a signature that isn't its writer's.
    pub(super) fn forged(&mut self, record: &Draft<'_>) {
        let (env, _) = record.seal(&self.c);
        self.c.records.push(with(&env, json!({"signature": b64(&[1; 64])})));
        self.verdicts.push("badSignature");
    }
    /// The digest of the header this record will have.
    pub(super) fn digest(&self, record: &Draft<'_>) -> String {
        sha(&body_of(&record.seal(&self.c).0))
    }
    pub(super) fn write(&mut self, by: &Key, clock: u64, kind: &str, payload: Value) -> String {
        self.add(&draft(by, clock, kind, text(&payload)), "admitted")
    }
    /// The agent's suggestion, and what becomes of it.
    pub(super) fn suggest(&mut self, clock: u64, kind: &str, payload: Value, becomes: &str) -> String {
        let id = self.write(&AGENT_K, clock, kind, payload);
        self.proposals.insert(id.clone(), json!(becomes));
        id
    }
    pub(super) fn answer(&mut self, by: &Key, clock: u64, yes: bool, ids: &[&String]) -> String {
        self.write(by, clock, if yes { "colophon.accept" } else { "colophon.decline" }, json!({"proposals": ids}))
    }
    /// `records` by kind, and how many admitted ones had no effect.
    pub(super) fn done(mut self, out: &mut Out, name: &str, records: Value, without_effect: usize) {
        self.c.made = json!({"verdicts": self.verdicts, "sections": {NS: {
            "records": records, "proposals": self.proposals, "withoutEffect": without_effect}}});
        self.c.write(out, name);
    }
}
pub(super) fn row(id: &str, operation: &str, value: Value) -> Value {
    json!({"id": id, "operation": operation, "value": value})
}

pub fn cases(out: &mut Out) {
    spelling(out);
    later(out);
    own_kinds(out);
    order(out);
    answers(out);
    accepted(out);
    many_at_once(out);
    versions(out);
    named(out);
    a_second_epoch(out);
    nobody(out);
    not_admitted(out);
    beyond_its_terms(out);
}

fn beyond_its_terms(out: &mut Out) {
    const TERMS: &str = "A member's terms may let it write only records of some kinds, only those that meet conditions, or only so many. A record outside them is refused: outOfScope for its kind or what it says, budgetSpent once the number is reached.";
    for (name, title, terms, verdict) in [
        ("record-of-another-kind", "A record of a kind its writer's terms leave out", json!({"records": [{"namespace": NS, "access": "write", "kinds": ["other"]}]}), "refused:outOfScope"),
        ("record-against-its-conditions", "A record that a condition of its writer's terms refuses", json!({"conditions": [{"eq": ["title", "yes"]}]}), "refused:outOfScope"),
        ("record-over-its-number", "A record more than its writer's terms allow", json!({"writes": 0}), "refused:budgetSpent"),
    ] {
        let mut r = Records::new(title, TERMS, json!([card()]));
        lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "agent", "write", 95, terms);
        r.c.one_reader = Some("terms");
        r.add(&draft(&GUEST, 1, "card", text(&json!({"id": "a", "title": "no"}))), verdict);
        let id = r.write(&PHONE, 2, "card", json!({"id": "b", "title": "no"}));
        r.done(out, name, json!({"card": [row("b", &id, json!({"title": "no"}))]}), 0);
    }
}

fn not_admitted(out: &mut Out) {
    const WHY: &str = "A record dated after the end of its writer's terms is expired. One that cites an entry not held here waits for it. Of two of one writer with one ID, the first in the order of the fold counts and the other is refused.";
    let titled = |id: &str| text(&json!({"id": id, "title": id}));
    let mut r = Records::new("Expired, from ahead, and an ID used twice", WHY, json!([card()]));
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "agent", "write", 95, json!({"expires": ts(150)}));
    let held = r.c.chain.envs.len();
    let named = r.add(&Draft { at: Some(150), ..draft(&GUEST, 1, "card", titled("in time")) }, "admitted");
    r.add(&Draft { at: Some(151), ..draft(&GUEST, 2, "card", titled("late")) }, "refused:expired");
    r.add(&Draft { authority: Some(held + 1), ..draft(&PHONE, 3, "card", titled("ahead")) }, "held:authorityBehind");
    // The digest of the header decides between the two, and only `previous` differs.
    let twice = [None, Some(sha(b"another record"))].map(|previous| Draft { previous, ..draft(&PHONE, 4, "card", titled("twice")) });
    let digests = twice.each_ref().map(|d| sha(&body_of(&d.seal(&r.c).0)));
    let first = usize::from(digests[1] < digests[0]);
    let mut same = String::new();
    for (i, d) in twice.iter().enumerate() {
        same = r.add(d, if i == first { "admitted" } else { "refused:duplicateID" });
    }
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    r.done(out, "record-not-admitted", json!({"card": [shown("in time", &named), shown("twice", &same)]}), 0);
}

fn nobody(out: &mut Out) {
    const NOBODY: &str = "A record by a key that was never in the library is refused, whoever signed it and whatever it holds. It is said before the signature is looked at, for there is no key to look with.";
    let mut r = Records::new("A record by nobody of the library", NOBODY, json!([card()]));
    let titled = |id: &str| text(&json!({"id": id, "title": id}));
    r.add(&draft(&derived("v1/records/stranger"), 1, "card", titled("a")), "refused:notGranted");
    let id = r.write(&PHONE, 2, "card", json!({"id": "b", "title": "b"}));
    // Someone else's signature on the record of one who is in.
    r.forged(&draft(&ANN, 3, "card", titled("c")));
    r.done(out, "record-by-nobody", json!({"card": [row("b", &id, json!({"title": "b"}))]}), 0);
}

pub(super) fn card() -> Value {
    json!({"name": "card", "version": 1, "merge": "fields", "required": [], "maxBytes": 4096,
        "fields": {"title": {"type": "string", "max": 200}, "note": {"type": "string"}, "data": {"type": "json"}}})
}

fn spelling(out: &mut Out) {
    let mut r = Records::new("How a record spells what it says", FORMAT, json!([card()]));
    let data = |n: &str| format!(r#"{{"data":{{"n":{n}}},"id":"a"}}"#);
    let mut last = String::new();
    let good = ["0", "15", "-15", "0.5", "-0.25", "0.000001", "1.5e-7", "100000000000000000000", "1e+21", "9007199254740992",
        "18446744073709552000", "5e-324", "1.7976931348623157e+308", "0.1"];
    for (i, n) in good.iter().enumerate() {
        last = r.add(&draft(&PHONE, i as u64 + 1, "card", data(n)), "admitted");
    }
    for n in ["15.0", "-0", "-0.0", "0.50", "1e-6", "0.00000015", "1e20", "1e21", "1E+21", "9007199254740993", "18446744073709551615"] {
        r.add(&draft(&PHONE, 100, "card", data(n)), "refused:invalidPayload");
    }
    for payload in [
        r#"{"id":"a","data":{}}"#, r#"{"data":{}, "id":"a"}"#, r#"{"id":"a","id":"a"}"#, r#"{"id":"a","title":"\u0041"}"#, r#"{"id":"a","title":"\/"}"#,
    ] {
        r.add(&draft(&PHONE, 100, "card", payload), "refused:invalidPayload");
    }
    let more = Draft { more: r#""note":1,"#, ..draft(&PHONE, 100, "card", r#"{"id":"a"}"#) };
    r.add(&more, "refused:invalidPayload");
    r.done(out, "record-spelling", json!({"card": [row("a", &last, json!({"data": {"n": 0.1}}))]}), 0);
}

fn later(out: &mut Out) {
    let tally = json!({"name": "tally", "version": 1, "language": 2, "merge": "counter"});
    let mut r = Records::new("A record from a later version holds up nothing else", LATER, json!([card(), tally]));
    r.c.newer_kinds.insert(NS.into(), vec!["tally".into()]);
    let later = r#"{"id":"a","title":"later"}"#;
    let agent = |header: Value| Draft { header, ..draft(&AGENT_K, 2, "card", later) };
    let first = r.write(&PHONE, 1, "card", json!({"id": "a", "title": "One"}));
    r.add(&agent(json!({"note": "more"})), "newerFormat");
    r.add(&agent(json!({"note": 1.5})), "malformed");
    r.add(&Draft { v: 2, ..draft(&AGENT_K, 3, "card", r#"{"any":"thing"}"#) }, "newerFormat");
    r.add(&draft(&AGENT_K, 4, "colophon.later", "[]"), "newerFormat");
    r.add(&Draft { v: 2, ..draft(&AGENT_K, 5, "colophon.accept", r#"{"some":1}"#) }, "newerFormat");
    r.add(&Draft { v: 2, ..draft(&AGENT_K, 6, "colophon.suggest", r#"{"some":1}"#) }, "newerFormat");
    r.add(&draft(&HELPER, 7, "tally", r#"{"by":1}"#), "newerFormat");
    let children = json!({"children": [{"kind": "card", "payload": {"id": "b"}}, {"kind": "tally", "payload": {}}]});
    r.add(&draft(&AGENT_K, 8, "colophon.suggest", text(&children)), "newerFormat");
    let live = |clock: u64, more: Value| {
        let stamp = with(&json!({"account": r.c.id(), "slot": "a", "generation": clock}), more);
        Draft { header: json!({"live": stamp}), ..draft(&PHONE, clock, "card", later) }
    };
    let (stamped, more) = (live(9, json!({})), live(10, json!({"note": "more"})));
    r.add(&stamped, "refused:invalidPayload");
    r.add(&more, "newerFormat");
    let last = r.write(&PHONE, 11, "card", json!({"id": "a", "note": "Two"}));
    r.add(&Draft { v: 2, ..draft(&PHONE, 12, "card", later) }, "newerFormat");
    assert_ne!(first, last);
    r.done(out, "record-later", json!({"card": [row("a", &last, json!({"title": "One", "note": "Two"}))]}), 0);
}

fn own_kinds(out: &mut Out) {
    let mut r = Records::new("The engine's own kinds are closed", OWN, json!([card()]));
    let digest = "4".repeat(64);
    let ids = |n: usize| vec!["1".repeat(32); n];
    let reference = json!({"reference": "a", "digest": digest, "retain": true});
    let manifest = json!({"descriptor": {"digest": digest, "size": 5, "mediaType": "text/plain"}, "epoch": 1, "upload": digest,
        "chunks": [{"path": format!("blobs/{digest}"), "digest": digest, "size": 5, "nonce": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 255]}]});
    let publish = json!({"reference": "a", "manifest": manifest});
    let inside = |at: &str, more: Value| {
        let mut payload = publish.clone();
        *payload.pointer_mut(at).unwrap() = with(payload.pointer(at).unwrap(), more);
        payload
    };
    let mut clock = 0;
    let mut say = |r: &mut Records, by: &Key, level: &str, kind: &str, payload: Value, verdict| {
        clock += 1;
        r.add(&Draft { level, ..draft(by, clock, kind, text(&payload)) }, verdict)
    };
    for (kind, payload) in [
        ("colophon.blobPublish", publish.clone()),
        ("colophon.blobPublish", with(&publish, json!({"required": true}))),
        ("colophon.blobReference", reference.clone()),
        ("colophon.blobReference", with(&reference, json!({"retain": false, "required": false}))),
        ("colophon.accept", json!({"proposals": ids(1)})),
        ("colophon.decline", json!({"proposals": ids(64)})),
    ] {
        say(&mut r, &PHONE, "write", kind, payload, "admitted");
    }
    let taken = json!({"sourceLibrary": digest, "publications": [digest]});
    let asked = json!({"children": [{"kind": "card", "payload": {"id": "a"}}]});
    for (kind, payload) in [
        ("colophon.accept", json!({"proposals": ids(1), "note": "more"})),
        ("colophon.accept", json!({"proposals": ids(65)})),
        ("colophon.accept", json!({"proposals": []})),
        ("colophon.accept", json!({"proposals": ["1"]})),
        ("colophon.decline", json!({"proposals": ids(1), "why": "no"})),
        ("colophon.decline", json!([])),
        ("colophon.takeBack", with(&taken, json!({"note": "more"}))),
        ("colophon.takeBack", with(&taken, json!({"publications": vec![digest.clone(); 257]}))),
        ("colophon.takeBack", with(&taken, json!({"sourceLibrary": "mine"}))),
        ("colophon.blobReference", with(&reference, json!({"note": "more"}))),
        ("colophon.blobReference", with(&reference, json!({"required": "yes"}))),
        ("colophon.blobReference", json!({"reference": "a", "digest": digest})),
        ("colophon.blobPublish", with(&publish, json!({"digest": digest}))),
        ("colophon.blobPublish", inside("/manifest", json!({"note": "more"}))),
        ("colophon.blobPublish", inside("/manifest/descriptor", json!({"size": 6}))),
        ("colophon.blobPublish", inside("/manifest/chunks/0", json!({"path": digest}))),
        ("colophon.importBatch", json!({"key": "k", "evidence": {}, "children": []})),
        ("colophon.suggest", asked.clone()),
        ("colophon.resolveHistorical", json!({})),
    ] {
        say(&mut r, &PHONE, "write", kind, payload, "refused:invalidPayload");
    }
    say(&mut r, &AGENT_K, "propose", "colophon.suggest", with(&asked, json!({"note": "more"})), "refused:invalidPayload");
    let id = say(&mut r, &AGENT_K, "propose", "colophon.suggest", asked, "admitted");
    r.proposals.insert(id, json!("pending"));
    r.done(out, "record-own-kinds", json!({}), 0);
}

fn order(out: &mut Out) {
    let job = json!({"name": "job", "version": 2, "merge": "fields", "required": [], "maxBytes": 4096,
        "fields": {"owner": {"type": "string"}, "state": {"type": "string"}, "note": {"type": "string"}, "seen": {"type": "id"}},
        "rules": {"once": ["owner"], "writers": {"note": ["maker"]}, "basis": "seen", "basisFree": ["owner", "note"]}});
    let mut r = Records::new("The earliest place wins whenever it arrives", ORDER, json!([card(), job]));
    // Ann's claim is the first to arrive, and the phone's has the lower clock.
    let ann = r.write(&ANN, 5, "job", json!({"id": "claimed", "owner": "ann"}));
    let phone = r.write(&PHONE, 4, "job", json!({"id": "claimed", "owner": "phone"}));
    r.write(&ANN, 6, "job", json!({"id": "claimed", "note": "mine"}));
    let noted = r.write(&PHONE, 7, "job", json!({"id": "claimed", "note": "made here"}));
    // Two writes name the same basis: the earlier place has it, and the other is out of date.
    let start = r.write(&PHONE, 1, "job", json!({"id": "based", "state": "open"}));
    r.write(&HELPER, 9, "job", json!({"id": "based", "state": "late", "seen": start}));
    let taken = r.write(&PHONE, 8, "job", json!({"id": "based", "state": "taken", "seen": start}));
    // At one clock the author decides, whoever it is, and then the ID.
    let mut same: Vec<(String, String, &str)> = Vec::new();
    for (by, title) in [(&*PHONE, "phone"), (&*ANN, "ann"), (&*HELPER, "helper"), (&*HELPER, "helper again")] {
        let id = r.write(by, 20, "card", json!({"id": "tie", "title": title}));
        same.push((by.id.clone(), id, title));
    }
    same.sort();
    let (_, last, title) = same.last().unwrap().clone();
    // More than 1,024 past what was there before it, no clock counts.
    r.add(&draft(&HELPER, 20 + 1025, "card", r#"{"id":"far"}"#), "refused:clockJump");
    assert_ne!(ann, phone);
    r.done(out, "record-order", json!({
        "card": [row("tie", &last, json!({"title": title}))],
        "job": [row("based", &taken, json!({"state": "taken", "seen": start})),
            row("claimed", &noted, json!({"owner": "phone", "note": "made here"}))],
    }), 3);
}

fn answers(out: &mut Out) {
    let ruled = json!({"name": "ruled", "version": 2, "merge": "fields", "required": [], "maxBytes": 4096,
        "fields": {"title": {"type": "string"}, "state": {"type": "string"}}, "rules": {"writers": {"state": ["controllers"]}}});
    let mut r = Records::new("Which answer to a suggestion stands", ANSWERS, json!([card(), ruled]));
    let titled = |id: &str| json!({"id": id, "title": id});
    // The yes arrives first, and the no sorts before it.
    let declined = r.suggest(1, "card", titled("declined"), "declined");
    r.answer(&PHONE, 11, true, &[&declined]);
    r.answer(&ANN, 10, false, &[&declined]);
    // Answered twice, and any writer may: an agent that writes too.
    let twice = r.suggest(2, "card", titled("twice"), "accepted");
    r.answer(&PHONE, 13, false, &[&twice]);
    r.answer(&HELPER, 12, true, &[&twice]);
    // An answer that does not come after the suggestion counts for nothing.
    let early = r.suggest(30, "card", titled("early"), "pending");
    r.answer(&PHONE, 30, true, &[&early]);
    // Only the owner's own settle a field that is theirs to write.
    let stated = |id: &str| json!({"id": id, "state": "done"});
    let ruled = r.suggest(3, "ruled", stated("ruled"), "accepted");
    r.answer(&ANN, 14, false, &[&ruled]);
    r.answer(&HELPER, 15, true, &[&ruled]);
    r.answer(&PHONE, 16, true, &[&ruled]);
    let not_theirs = r.suggest(4, "ruled", stated("not theirs"), "pending");
    r.answer(&ANN, 17, true, &[&not_theirs]);
    // Whoever suggested it takes it back, until someone who may settles it.
    let own = |r: &mut Records, clock, id: &str, becomes: &str| {
        let made = Draft { level: "propose", ..draft(&ANN, clock, "ruled", text(&stated(id))) };
        let made = r.add(&made, "admitted");
        r.proposals.insert(made.clone(), json!(becomes));
        made
    };
    let back = own(&mut r, 5, "taken back", "declined");
    r.answer(&ANN, 18, false, &[&back]);
    let kept = own(&mut r, 6, "taken back in vain", "accepted");
    r.answer(&ANN, 19, false, &[&kept]);
    r.answer(&PHONE, 20, true, &[&kept]);
    let settled = own(&mut r, 7, "taken back too late", "accepted");
    r.answer(&PHONE, 21, true, &[&settled]);
    r.answer(&ANN, 22, false, &[&settled]);
    // Who may only suggest answers nothing.
    let alone = r.suggest(8, "card", titled("alone"), "pending");
    let by_agent = r.write(&AGENT_K, 23, "colophon.accept", json!({"proposals": [alone]}));
    r.proposals.insert(by_agent, json!("pending"));
    r.done(out, "record-answers", json!({
        "card": [row("twice", &twice, json!({"title": "twice"}))],
        "ruled": [row("ruled", &ruled, json!({"state": "done"})), row("taken back in vain", &kept, json!({"state": "done"})),
            row("taken back too late", &settled, json!({"state": "done"}))],
    }), 0);
}

fn accepted(out: &mut Out) {
    let own = json!({"name": "own", "version": 2, "merge": "fields", "required": [], "maxBytes": 4096,
        "fields": {"title": {"type": "string"}, "made": {"type": "string"}}, "rules": {"writers": {"made": ["maker"]}}});
    let mut r = Records::new("Where an accepted suggestion takes effect, and who made it", ACCEPTED, json!([card(), own]));
    // A kind in version 1: what was written before the yes is there before it, and what came after is not undone.
    r.write(&PHONE, 5, "card", json!({"id": "a", "title": "before the yes"}));
    let after = r.write(&PHONE, 9, "card", json!({"id": "a", "note": "after the yes"}));
    let one = r.suggest(2, "card", json!({"id": "a", "title": "suggested", "note": "suggested"}), "accepted");
    // Several records at once, two of them the same record: the later child has the last word in its place.
    let several = json!({"children": [
        {"kind": "card", "payload": {"id": "b", "title": "first", "note": "first"}},
        {"kind": "card", "payload": {"id": "b", "title": "second"}},
        {"kind": "own", "payload": {"id": "mine", "made": "suggested"}},
        {"kind": "card", "payload": {"id": "a", "title": "never"}, "ifThere": "skip"},
    ]});
    let several = r.suggest(3, "colophon.suggest", several, "accepted");
    r.answer(&PHONE, 7, true, &[&one, &several]);
    r.write(&PHONE, 6, "card", json!({"id": "b", "title": "before the yes"}));
    // The agent made the record, so its next suggestion may write what is the maker's, whoever says
    // yes; the phone, that said yes to the first, did not make it.
    r.write(&PHONE, 10, "own", json!({"id": "mine", "made": "phone"}));
    let again = r.suggest(4, "own", json!({"id": "mine", "made": "again"}), "accepted");
    r.answer(&ANN, 11, true, &[&again]);
    let child = |at: usize| format!("{}{at:02x}", &sha(format!("colophon/suggest-child/1\n{several}").as_bytes())[..30]);
    r.done(out, "record-accepted", json!({
        "card": [row("a", &after, json!({"title": "suggested", "note": "after the yes"})),
            row("b", &child(1), json!({"title": "second", "note": "first"}))],
        "own": [row("mine", &again, json!({"made": "again"}))],
    }), 1);
}

fn many_at_once(out: &mut Out) {
    let line = json!({"name": "line", "version": 1, "merge": "append", "required": ["n"], "maxBytes": 4096, "fields": {"n": {"type": "integer"}}});
    let mut r = Records::new("64 suggestions accepted at once", ACCEPTED, json!([line]));
    let mut all = Vec::new();
    for n in 0..64 {
        let id = r.suggest(64 - n, "line", json!({"n": n}), "accepted");
        all.push((sha(&body_of(r.c.records.last().unwrap())), id, n));
    }
    let ids: Vec<&String> = all.iter().map(|(_, id, _)| id).collect();
    let before = r.write(&PHONE, 99, "line", json!({"n": 99}));
    r.answer(&PHONE, 100, true, &ids);
    let after = r.write(&PHONE, 101, "line", json!({"n": 101}));
    // One yes puts them all in one place, where the digests of their headers decide.
    all.sort();
    let rows: Vec<Value> = std::iter::once(row(&before, &before, json!({"n": 99})))
        .chain(all.iter().map(|(_, id, n)| row(id, id, json!({"n": n}))))
        .chain([row(&after, &after, json!({"n": 101}))])
        .collect();
    r.done(out, "record-many-at-once", json!({"line": rows}), 0);
}

fn versions(out: &mut Out) {
    let mut r = Records::new(
        "A record is held to its kind as it was where it was written",
        "A record cites the history it was written under, and is read by the documents its kind and the kinds of a suggestion's children had there.",
        json!([card()]),
    );
    let early = r.write(&HELPER, 1, "card", json!({"id": "a", "more": "not yet"}));
    r.write(&HELPER, 2, "stamp", json!({"id": "a", "title": "no such kind yet"}));
    let mut next = with(&card(), json!({"version": 2}));
    next["fields"]["more"] = json!({"type": "string"});
    let stamp = with(&card(), json!({"name": "stamp"}));
    for (document, at) in [(next, 110), (stamp, 111)] {
        let env = plain(&r.c, "kind.update", json!({"namespace": NS, "document": document}), sg![A], at);
        r.c.accept(env);
    }
    let more = r.write(&PHONE, 3, "card", json!({"id": "a", "more": "now"}));
    let stamped = r.write(&PHONE, 4, "stamp", json!({"id": "a", "title": "now"}));
    assert_ne!(early, more);
    r.done(out, "record-kind-versions", json!({
        "card": [row("a", &more, json!({"more": "now"}))], "stamp": [row("a", &stamped, json!({"title": "now"}))],
    }), 2);
}

fn named(out: &mut Out) {
    let called = |name: &str| with(&card(), json!({"name": name}));
    let names = ["__proto__", "_view", "constructor"];
    let mut r = Records::new(
        "Records of kinds with unusual names",
        "A record belongs to the kind it names, whatever that name means to the language a reader is written in.",
        json!(names.map(called)),
    );
    let mut records = json!({});
    for (i, kind) in names.into_iter().enumerate() {
        let id = r.write(&PHONE, i as u64 + 1, kind, json!({"id": "a", "title": kind}));
        records[kind] = json!([row("a", &id, json!({"title": kind}))]);
    }
    r.done(out, "record-kind-names", records, 0);
}

/// Records of a few writers at random, in no order: writes, suggestions, and answers to any of them,
/// at clocks that are often the same or, in some cases, far apart, before and after the kinds change. `scripts/fuzz-format.sh`
/// asks both readers what they make.
pub fn drawn(dice: &mut Dice) -> Value {
    let fields = json!({"title": {"type": "string", "max": 4}, "state": {"type": "string"}, "owner": {"type": "string"},
        "seen": {"type": "id"}, "data": {"type": "json"}});
    let kind = |name: &str, version: u64, merge: &str, rules: Value| {
        let kind = json!({"name": name, "version": version, "merge": merge, "required": [], "maxBytes": 200, "fields": fields});
        if rules.is_null() { kind } else { with(&kind, json!({"rules": rules})) }
    };
    let rules = json!({"transitions": {"state": {"": ["open"], "open": ["done"]}}, "writers": {"title": ["maker", "controllers"]},
        "once": ["owner"], "requiredWhen": {"state=done": ["title"]}});
    let based = json!({"basis": "seen", "basisFree": ["title"], "writers": {"owner": ["controllers"]}});
    let kinds = json!([
        kind("based", 2, "fields", based), kind("card", 1, "fields", json!(null)), kind("line", 1, "append", json!(null)),
        kind("ruled", 2, "fields", rules.clone()),
        json!({"name": "tally", "version": 1, "language": 2, "merge": "counter"}),
        kind("whole", 2, "replace", rules),
    ]);
    let mut c = library_of("Records drawn at random", ORDER, kinds).c;
    let (then, mut digests) = (c.chain.envs.len(), vec!["9".repeat(64)]);
    let mut ids: Vec<String> = vec!["0".repeat(32)];
    let (apart, clocks) = if dice.one_in(3) { (400, 40) } else { (1, 12) };
    for n in 0..60 {
        // The owner's key goes, and with it what any of the owner's devices is. Some of what they
        // wrote is named, some by a chain that may go anywhere, and some isn't.
        if n == 45 {
            let next = c.next(json!({"use": key(&*B), "sensitive": key(&*B), "amend": key(&*B)}));
            let mut e = c.change("amend", &next, sg![A], 120);
            e.keys = vec![descriptor(&*B, "New key")];
            let mut some = |most: usize| {
                let named: BTreeSet<&String> = (0..dice.below(most + 1)).map(|_| dice.pick(&digests)).collect();
                json!(named)
            };
            let mut rows: Vec<Value> = [&*PHONE, &*MOVER].iter().map(|k| json!({"member": k.id, "namespace": NS,
                "level": "owner", "digests": some(5), "heads": some(4)})).collect();
            rows.sort_by_key(|row| row["member"].as_str().unwrap().to_owned());
            e.fields["retained"] = json!(rows);
            let env = c.sign(&e);
            c.installed(env, &next);
        }
        if n == 30 {
            let mut next = kind("card", 2, "fields", json!(null));
            next["fields"]["more"] = json!({"type": "integer"});
            let env = plain(&c, "kind.update", json!({"namespace": NS, "document": next}), sg![A], 110);
            c.accept(env);
        }
        let write = |dice: &mut Dice, ids: &[String]| {
            let kind = *dice.pick(&["based", "card", "card", "line", "ruled", "ruled", "whole", "nobody"]);
            let mut payload = json!({});
            if kind != "line" || dice.one_in(20) {
                payload["id"] = json!(dice.pick(&["a", "b"]));
            }
            let value = |dice: &mut Dice, of: &[Value]| if dice.one_in(8) { json!(null) } else { dice.pick(of).clone() };
            for (field, of) in [
                ("title", vec![json!("One"), json!("Two"), json!("longer")]),
                ("state", vec![json!("open"), json!("done")]),
                ("owner", vec![json!("ann"), json!("phone")]),
                ("data", vec![json!({"n": 0.5}), json!({"n": 1})]),
                ("more", vec![json!(1), json!(2.5)]),
            ] {
                if dice.one_in(if field == "more" { 12 } else { 3 }) {
                    payload[field] = value(dice, &of);
                }
            }
            if dice.one_in(if kind == "based" { 2 } else { 12 }) {
                payload["seen"] = json!(dice.pick(ids));
            }
            (kind, payload)
        };
        let by = *dice.pick(&[&*PHONE, &*ANN, &*HELPER, &*AGENT_K, &*MOVER, &*OTHER]);
        let imports = dice.one_in(if [&MOVER.id, &OTHER.id].contains(&&by.id) { 2 } else { 20 });
        let suggests = !imports && (by.id == AGENT_K.id || dice.one_in(3));
        let (kind, payload) = if imports {
            let (kind, payload) = write(dice, &ids);
            let first = *dice.pick(&[&*PHONE, &*ANN, &*HELPER]);
            ("colophon.importBatch", batch(&c, dice.below(8) as u64, kind, first, payload).0)
        } else if suggests && dice.one_in(3) {
            let children = (0..=dice.below(3)).map(|_| {
                let (kind, payload) = write(dice, &ids);
                let mut child = json!({"kind": kind, "payload": payload});
                match dice.below(8) {
                    0 if child["payload"].get("id").is_some() => child["ifThere"] = json!("skip"),
                    1 if child["payload"].get("title").is_some() => child["was"] = json!({"title": "One"}),
                    2 => child["was"] = json!(null),
                    _ => {}
                }
                child
            });
            ("colophon.suggest", json!({"children": children.collect::<Vec<_>>()}))
        } else if by.id != AGENT_K.id && dice.one_in(3) {
            let answered: Vec<&String> = (0..=dice.below(4)).map(|_| dice.pick(&ids)).collect();
            (*dice.pick(&["colophon.accept", "colophon.accept", "colophon.decline"]), json!({"proposals": answered}))
        } else {
            write(dice, &ids)
        };
        let level = if suggests { "propose" } else { "write" };
        let v = if dice.one_in(40) { 2 } else { 1 };
        let made = draft(by, 1 + apart * dice.below(clocks) as u64, kind, text(&payload));
        let authority = dice.one_in(3).then_some(then);
        let previous = dice.one_in(2).then(|| dice.pick(&digests).clone());
        let (env, id) = Draft { level, v, authority, previous, ..made }.seal(&c);
        if !ids.contains(&id) {
            digests.push(sha(&body_of(&env)));
            c.records.push(env);
            ids.push(id);
        }
    }
    for i in (1..c.records.len()).rev() {
        c.records.swap(i, dice.below(i + 1));
    }
    c.made = json!({});
    let mut out = Out::new();
    c.write(&mut out, "drawn");
    serde_json::from_slice(&out["drawn.json"]).unwrap()
}

/// A member goes, and the section gets a new key.
fn a_second_epoch(out: &mut Out) {
    const EPOCHS: &str = "A record is under the newest epoch of its section at the entry it cites. After a member is removed the rest write under the epoch there is until an entry makes the next. Whoever is out keeps what the entry that ended them names, by digests and by heads that keep every record they reach back to. What cites that entry or a later one is refused, and any other record of theirs is held for good, or until a header between a head and it arrives.";
    let digest = |r: &Records| sha(&body_of(r.c.records.last().unwrap()));
    for (name, title, whole) in [
        ("record-second-epoch", "Records before and after a member is removed", true),
        ("record-second-epoch-missing", "A kept record that is not here holds up what is before it", false),
    ] {
        let mut r = Records::new(title, EPOCHS, json!([card()]));
        let then = Some(r.c.chain.envs.len());
        let titled = |id: &str| text(&json!({"id": id, "title": id}));
        let old = |by, clock, id: &str| Draft { authority: then, ..draft(by, clock, "card", titled(id)) };
        let mut rows = vec![];
        let mut shown = |id: &str, operation: String| rows.push(row(id, &operation, json!({"title": id})));
        let reaches = |yes: &'static str| if whole { yes } else { "held:unavailable" };
        let first = r.add(&old(&HELPER, 1, "a first"), reaches("admitted"));
        let second = Draft { previous: Some(digest(&r)), ..old(&HELPER, 2, "b second") };
        let second = if whole { Some(r.add(&second, "admitted")) } else { None };
        let head = match whole {
            true => digest(&r),
            false => "5".repeat(64),
        };
        let named = r.add(&old(&HELPER, 3, "c named"), "admitted");
        let kept = digest(&r);
        r.add(&old(&HELPER, 4, "d not named"), reaches("held:revokedBackdated"));
        let theirs = r.add(&old(&ANN, 5, "e another's"), "admitted");
        if whole {
            shown("a first", first);
            shown("b second", second.unwrap());
        }
        shown("c named", named);
        shown("e another's", theirs);

        let mut e = r.c.act("end", "member.remove", sg![A], 120);
        e.fields = json!({"removed": [{"member": HELPER.id, "kept": [kept], "heads": [{"namespace": NS, "digest": head}]}]});
        let env = r.c.sign(&e);
        let me = r.c.id();
        r.c.left(env, &me, &HELPER.id, 1);
        let between = Draft { at: Some(125), ..draft(&ANN, 6, "card", titled("f between")) };
        shown("f between", r.add(&between, "admitted"));
        r.add(&Draft { at: Some(125), ..draft(&HELPER, 7, "card", titled("g after")) }, "refused:revoked");
        r.add(&Draft { epoch: 2, at: Some(125), ..draft(&ANN, 7, "card", titled("g too soon")) }, "refused:wrongEpoch");
        let before = Some(r.c.chain.envs.len());

        let mut made = epoch(&r.c, 2);
        for (key, agreement) in [(&*PHONE, &*PHONE_A), (&*ANN, &*ANN_A), (&*AGENT_K, &*AGENT_A)] {
            made["seals"][&key.id] = sealed(&r.c, NS, 2, &key.id, &agreement.point, epoch_key(2, false));
        }
        let env = plain(&r.c, "rekey", json!({"epochs": [made]}), sg![A], 130);
        r.c.accept(env);
        let second = check(&r.c, 2);
        r.c.epochs.get_mut(NS).unwrap().push(second);
        r.add(&Draft { at: Some(140), ..draft(&ANN, 8, "card", titled("h old key")) }, "refused:wrongEpoch");
        let late = Draft { authority: before, at: Some(128), ..draft(&ANN, 8, "card", titled("h late")) };
        shown("h late", r.add(&late, "admitted"));
        let new = Draft { epoch: 2, at: Some(140), ..draft(&PHONE, 9, "card", titled("i new key")) };
        shown("i new key", r.add(&new, "admitted"));
        r.add(&Draft { epoch: 3, at: Some(140), ..draft(&PHONE, 10, "card", titled("j no such")) }, "refused:wrongEpoch");
        r.done(out, name, json!({"card": rows}), 0);
    }
}
