//! What an import makes of a record of another library: whose it is, when it takes effect, and which
//! batch has a key.

use super::epochs::{epoch_key, sealed, NS};
use super::records::{card, draft, row, text, Draft, Records, ANN, HELPER, PHONE};
use super::*;
use std::sync::LazyLock;

/// One of the owner's devices, and an app: both may import.
pub(super) static MOVER: LazyLock<Key> = LazyLock::new(|| derived("v1/imports/mover"));
static MOVER_A: LazyLock<Key> = LazyLock::new(|| derived("v1/imports/mover/agreement"));
pub(super) static OTHER: LazyLock<Key> = LazyLock::new(|| derived("v1/imports/other"));
static OTHER_A: LazyLock<Key> = LazyLock::new(|| derived("v1/imports/other/agreement"));

pub(super) const JUDGED: &str = "An import by a member whose terms do not have import, or hold it to conditions, is refused as notGranted. One whose key is not the one its source gives, and so any key over 8,192 bytes, or whose record is of a kind the section does not have at the entry cited or not of that kind's shape, is refused as an invalid payload, before it has any key. Nothing of a refused import has effect.";
const WHOSE: &str = "What an import makes has an ID of its own: the first 32 hex digits of the SHA-256 over the canonical JSON of colophon/import-output/1, the first 32 digits of the library's ID, the section, the batch's key and the child's. It is made by who wrote it first, as written says, which is what maker and a member named in writers ask. Whether it may write what is the controllers' turns on the importer: it counts as from one of the owner's devices if the import does, whoever wrote it first.";
const PLACE: &str = "An import takes effect at the importer's clock, author and ID, as any write does, over what was written before that place, though it shows the date of its first writer. That date may be before the library was made: only the import's own date is held to the entry it cites.";
const BOUND: &str = "The first batch with a key, in the order of the fold and not of arrival, has the key. The same batch again does nothing. Another with that key has no effect, whoever wrote it.";

/// A library with these kinds and both importers.
fn library(title: &'static str, rule: &'static str) -> Records {
    library_of(title, rule, json!([card(), {"name": "own", "version": 2, "merge": "fields", "required": [], "maxBytes": 4096,
        "fields": {"title": {"type": "string"}, "made": {"type": "string"}, "state": {"type": "string"}, "ann": {"type": "string"}},
        "rules": {"writers": {"made": ["maker"], "state": ["controllers"], "ann": [ANN.id]}}},
        {"name": "tally", "version": 1, "language": 2, "merge": "counter"}]))
}
pub(super) fn library_of(title: &'static str, rule: &'static str, kinds: Value) -> Records {
    library_held(title, rule, kinds, json!({}))
}
/// The same, with more in the terms of the second importer.
pub(super) fn library_held(title: &'static str, rule: &'static str, kinds: Value, held: Value) -> Records {
    let mut r = Records::new(title, rule, kinds);
    r.c.newer_kinds.insert(NS.into(), vec!["tally".into()]);
    let c = &mut r.c;
    let item = |c: &Case, key: &Key, agreement: &Key, more: Value| {
        let seal = sealed(c, NS, 1, &key.id, &agreement.point, epoch_key(1, false));
        let asked = json!({"records": [{"namespace": NS, "access": "write"}]});
        json!({"request": request(&c.id(), key, agreement, "app", asked.clone(), "Importer", None),
            "terms": with(&with(&asked, json!({"import": true, "expires": ts(9_000)})), more),
            "shares": [{"namespace": NS, "epoch": 1, "seals": {key.id.clone(): seal}}]})
    };
    let mut l = c.next(json!({}));
    l["grants"].as_array_mut().unwrap().extend([member_grant(&MOVER), member_grant(&OTHER)]);
    let sign = |c: &Case, more: Value| {
        let mut e = c.change("amend", &l, sg![A], 91);
        e.fields["members"] = json!([item(c, &MOVER, &MOVER_A, json!({})), item(c, &OTHER, &OTHER_A, more)]);
        c.sign(&e)
    };
    // An importer writes, and until some time.
    c.refuse(sign(c, json!({"expires": ts(91)})), "malformed");
    c.refuse(sign(c, json!({"records": [{"namespace": NS, "access": "propose"}]})), "malformed");
    // It comes in by a change of law, not by an act.
    let mut act = c.act("admit", "member.add", sg![A], 91);
    act.fields["members"] = json!([item(c, &OTHER, &OTHER_A, json!({}))]);
    c.refuse(c.sign(&act), "malformed");
    // Whatever a later version says beside that.
    act.fields["members"] = json!([item(c, &OTHER, &OTHER_A, json!({"later": 1}))]);
    c.refuse(c.sign(&act), "malformed");
    let env = sign(c, held);
    c.installed(env, &l);
    c.members.extend([MOVER.id.clone(), OTHER.id.clone()]);
    let link = json!({"protocol": "colophon/member.link/1", "person": c.id(), "project": c.id(), "member": MOVER.id,
        "home": "", "by": A.id, "seq": c.chain.envs.len(), "head": sha(&c.chain.last())});
    let same = c.next(json!({}));
    let mut e = c.change("amend", &same, sg![A], 92);
    e.fields["links"] = json!([envelope(&link, &A)]);
    let env = c.sign(&e);
    c.installed(env, &same);
    r
}

/// Operation `n` of another library, which `by` wrote there, as a batch, and the ID of what it makes.
pub(super) fn batch(c: &Case, n: u64, kind: &str, by: &Key, payload: Value) -> (Value, String) {
    let (library, operation, digest) = ("a".repeat(64), format!("{n:032x}"), "b".repeat(64));
    let key = json!(["colophon/combine/1", library, operation, digest]).to_string();
    let made = json!(["colophon/import-output/1", c.id()[..32], NS, key, "0"]);
    let evidence = json!({"sourceLibrary": library, "authorID": by.id, "operationID": operation, "signedBodyDigest": digest,
        "namespace": NS, "kind": kind,
        "written": {"author": by.id, "label": "Before", "kind": "device", "created": "2019-03-04T05:06:07.890Z"}});
    (json!({"key": key, "evidence": evidence, "children": [{"key": "0", "kind": kind, "payload": payload}]}),
        sha(&canonical(&made))[..32].to_owned())
}
fn brings<'a>(by: &'a Key, clock: u64, batch: &Value) -> Draft<'a> {
    draft(by, clock, "colophon.importBatch", text(batch))
}

pub fn cases(out: &mut Out) {
    judged(out);
    whose(out);
    place(out);
    bound(out);
}

fn judged(out: &mut Out) {
    let mut r = library("An import that brings nothing is refused", JUDGED);
    let titled = json!({"id": "a", "title": "One"});
    let (good, made) = batch(&r.c, 1, "card", &ANN, titled.clone());
    for by in [&*HELPER, &*PHONE] {
        r.add(&brings(by, 1, &good), "refused:notGranted");
    }
    for (kind, payload) in [
        ("nobody", titled.clone()),
        ("card", json!({"id": "a", "title": 1})),
        ("card", json!({"id": "a", "other": "One"})),
        ("card", json!({"title": "no ID"})),
        ("card", json!({"id": "a", "note": "x".repeat(4096)})),
    ] {
        let (wrong, _) = batch(&r.c, 1, kind, &ANN, payload);
        r.add(&brings(&OTHER, 2, &wrong), "refused:invalidPayload");
    }
    let mut long = good.clone();
    long["evidence"]["sourceOutput"] = json!("x".repeat(8_192));
    let mut names: Value = serde_json::from_str(good["key"].as_str().unwrap()).unwrap();
    names.as_array_mut().unwrap().push(long["evidence"]["sourceOutput"].clone());
    long["key"] = json!(names.to_string());
    r.add(&brings(&OTHER, 3, &long), "refused:invalidPayload");
    r.add(&brings(&OTHER, 4, &batch(&r.c, 1, "tally", &ANN, json!({"by": 1})).0), "newerFormat");
    r.add(&Draft { level: "propose", ..brings(&OTHER, 5, &good) }, "refused:invalidPayload");
    // None of them had the key.
    r.add(&brings(&OTHER, 9, &good), "admitted");
    r.done(out, "record-import-refused", json!({"card": [row("a", &made, json!({"title": "One"}))]}), 0);
}

fn whose(out: &mut Out) {
    let mut r = library("Whose an imported record is", WHOSE);
    let bring = |r: &mut Records, by: &Key, clock, payload: Value| {
        let (batch, made) = batch(&r.c, clock, "own", &ANN, payload);
        r.add(&brings(by, clock, &batch), "admitted");
        made
    };
    // Ann wrote it there, so she made it here: the importer did not.
    bring(&mut r, &OTHER, 1, json!({"id": "a", "made": "there"}));
    r.write(&ANN, 2, "own", json!({"id": "a", "made": "here"}));
    r.write(&OTHER, 3, "own", json!({"id": "a", "made": "by the importer"}));
    let last = bring(&mut r, &OTHER, 4, json!({"id": "a", "ann": "hers"}));
    r.write(&OTHER, 5, "own", json!({"id": "a", "ann": "not theirs"}));
    // The owner's fields are written by an import of the owner's device, and by no other.
    let owners = bring(&mut r, &MOVER, 6, json!({"id": "b", "state": "open"}));
    bring(&mut r, &OTHER, 7, json!({"id": "b", "state": "done"}));
    r.done(out, "record-import-whose", json!({"own": [
        row("a", &last, json!({"made": "here", "ann": "hers"})), row("b", &owners, json!({"state": "open"}))]}), 3);
}

fn place(out: &mut Out) {
    let mut r = library("When an import takes effect", PLACE);
    let (first, _) = batch(&r.c, 1, "card", &ANN, json!({"id": "a", "title": "imported", "note": "imported"}));
    r.write(&PHONE, 21, "card", json!({"id": "a", "title": "after"}));
    r.add(&brings(&OTHER, 20, &first), "admitted");
    let last = r.write(&HELPER, 22, "card", json!({"id": "a", "data": {"n": 1}}));
    r.write(&PHONE, 19, "card", json!({"id": "a", "title": "before", "note": "before"}));
    r.done(out, "record-import-place", json!({"card": [
        row("a", &last, json!({"title": "after", "note": "imported", "data": {"n": 1}}))]}), 0);
}

fn bound(out: &mut Out) {
    let mut r = library("Which import has a key", BOUND);
    let mut rows = Vec::new();
    for (n, id, clocks) in [(1, "earlier arrives last", [11, 10]), (2, "earlier arrives first", [12, 13])] {
        let titles = if clocks[0] < clocks[1] { ["first", "second"] } else { ["second", "first"] };
        for (clock, title) in clocks.iter().zip(titles) {
            let (batch, made) = batch(&r.c, n, "card", &ANN, json!({"id": id, "title": title}));
            r.add(&brings(if *clock % 2 == 0 { &MOVER } else { &OTHER }, *clock, &batch), "admitted");
            // The same again does nothing.
            if title == "first" {
                r.add(&brings(&OTHER, 30 + n, &batch), "admitted");
                rows.push(row(id, &made, json!({"title": title})));
            }
        }
    }
    // It is one key also for a record of another writer or kind.
    let (other, _) = batch(&r.c, 1, "own", &HELPER, json!({"id": "a", "title": "third"}));
    r.add(&brings(&MOVER, 40, &other), "admitted");
    rows.reverse();
    r.done(out, "record-import-key", json!({"card": rows}), 0);
}
