//! What a change of law says of records written before it, by a member that stays: under a
//! permission it takes away or that ran out, and as one of the owner's devices.

use super::epochs::NS;
use super::records::{card, draft, lets_in_until, row, text, Draft, Records, ANN, HELPER, PHONE};
use super::*;
use std::sync::LazyLock;

/// Someone let in for a time.
pub(super) static GUEST: LazyLock<Key> = LazyLock::new(|| derived("v1/records/guest"));
pub(super) static GUEST_A: LazyLock<Key> = LazyLock::new(|| derived("v1/records/guest/agreement"));

const OWNER: &str = "A member linked by a key that the law's sensitive or amend rule names is one of the owner's devices, and a record counts as from one if its author was one at the entry it cites. An entry after which that no longer holds for a member that stays, for the key left the law or the member is linked to someone else, closes it: retained has a row of level owner for each section the member's terms let it write or suggest in, after the rows of its write and propose there. The row names records by their digests, and heads that keep every record they reach back to. A record, an answer or a taking back that cites an earlier entry and isn't named is read as one by a member that is no owner's device. It isn't refused.";
const CLOSED: &str = "A permission to write or suggest that a member loses while it stays is closed by the entry that takes it away: retained has a row for it, in the order of member, section and level, and the row names what is kept, by digests and by heads that keep every record they reach back to. A record that cites an earlier entry and isn't named is refused, and held while a header between a head and it may be missing. A chain is of one author in one section and of no live value: at a header of another it ends, and nothing is missing.";
const RAN_OUT: &str = "Until an entry closes a permission that only ran out, by the end of a grant or of the member's terms, a record that cites an earlier entry and is dated before the end stands, whenever it arrives. Its date is its writer's word: in that time an end holds a writer off only as far as the homes refuse what arrives late. The next change of law closes the permission as one it takes away, and names what is kept. One that gives it back closes nothing.";
const DATED: &str = "A record's date is its writer's word. It may be older than the entry the record cites, for an app keeps the dates of what it had before, and a date ahead of the reader's clock holds up no record: it changes neither its place nor what others may do. So the end of a permission holds a writer off only as far as the homes refuse what arrives late, until an entry closes it.";

/// The kinds of these cases: in one of them, a field is the owner's to write.
fn kinds() -> Value {
    json!([card(), {"name": "ruled", "version": 2, "merge": "fields", "required": [], "maxBytes": 4096,
        "fields": {"title": {"type": "string"}, "state": {"type": "string"}}, "rules": {"writers": {"state": ["controllers"]}}}])
}
/// A record, and the digest of its header.
fn put(r: &mut Records, record: Draft<'_>, verdict: &'static str) -> (String, String) {
    let id = r.add(&record, verdict);
    (id, sha(&body_of(r.c.records.last().unwrap())))
}
fn titled(id: &str) -> String {
    text(&json!({"id": id, "title": id}))
}
fn stated(id: &str) -> String {
    text(&json!({"id": id, "state": "open"}))
}
fn retained(member: &Key, level: &str, digests: &[&String], heads: &[&String]) -> Value {
    let mut digests = digests.to_vec();
    digests.sort();
    json!({"member": member.id, "namespace": NS, "level": level, "digests": digests, "heads": heads})
}
/// The rows in the order an entry has them.
fn rows(mut rows: Vec<Value>) -> Value {
    let place = |r: &Value| (r["member"].as_str().unwrap().to_owned(), ["write", "propose", "owner"].iter().position(|l| r["level"] == *l));
    rows.sort_by_key(place);
    json!(rows)
}
fn change(c: &Case, law: &Value, retained: Value, at: i64) -> Value {
    let mut e = c.change("amend", law, sg![A], at);
    if law["amend"] == key(&*B) {
        e.keys = vec![descriptor(&*B, "New key")];
    }
    if !retained.is_null() {
        e.fields["retained"] = retained;
    }
    c.sign(&e)
}
/// The change of law goes in with these rows, and with no others.
fn closes(c: &mut Case, law: &Value, kept: Vec<Value>, at: i64) {
    let good = rows(kept.clone());
    let less = if kept.len() == 1 { Value::Null } else { json!(good.as_array().unwrap()[1..]) };
    let mut more = good.as_array().unwrap().clone();
    more.push(retained(&PHONE, "write", &[], &[]));
    let mut other = good.clone();
    other[0]["level"] = json!("read");
    let noted = with(&good[0], json!({"note": "more"}));
    for wrong in [less, json!(more), other, json!([noted]), json!([]), json!({})] {
        c.refuse(change(c, law, wrong, at), "malformed");
    }
    for (field, value) in [
        ("digests", json!(["2".repeat(64), "1".repeat(64)])),
        ("digests", json!(["1"])),
        ("heads", json!(["1".repeat(64), "1".repeat(64)])),
        ("heads", json!((0..17).map(|n| format!("{n:064x}")).collect::<Vec<_>>())),
        ("heads", Value::Null),
    ] {
        let mut wrong = good.clone();
        wrong[0][field] = value;
        c.refuse(change(c, law, wrong, at), "malformed");
    }
    let env = change(c, law, good, at);
    c.installed(env, law);
}
/// The law with these fields in the grant of a member.
fn granted(c: &Case, member: &Key, fields: Value) -> Value {
    let mut next = c.next(json!({}));
    let grants = next["grants"].as_array_mut().unwrap();
    let theirs = grants.iter_mut().find(|g| g["id"] == json!(member.id)).unwrap();
    *theirs = with(theirs, fields);
    next
}

pub fn cases(out: &mut Out) {
    owners_device(out);
    owners_device_removed(out);
    linked_again(out);
    taken_away(out);
    ran_out(out);
    given_back(out);
    terms_ran_out(out);
    waits(out);
    dated(out);
}

fn new_key(c: &Case) -> Value {
    c.next(json!({"use": key(&*B), "sensitive": key(&*B), "amend": key(&*B)}))
}

fn owners_device(out: &mut Out) {
    let mut r = Records::new("What an owner's device wrote is closed when it stops being one", OWNER, kinds());
    let then = Some(r.c.chain.envs.len());
    let old = |clock, kind, payload: String| Draft { authority: then, ..draft(&PHONE, clock, kind, payload) };
    let asked: Vec<String> = [("yes in time", "accepted"), ("yes too late", "pending"), ("no too late", "pending")]
        .iter()
        .enumerate()
        .map(|(n, (id, becomes))| r.suggest(n as u64 + 1, "ruled", json!({"id": id, "state": "open"}), becomes))
        .collect();
    let answer = |n: usize| text(&json!({"proposals": [asked[n]]}));
    let (first, digest) = put(&mut r, old(11, "ruled", stated("reached")), "admitted");
    let (_, digest) = put(&mut r, Draft { previous: Some(digest), ..old(12, "colophon.accept", answer(0)) }, "admitted");
    let (card_id, head) = put(&mut r, Draft { previous: Some(digest), ..old(13, "card", titled("reached")) }, "admitted");
    let (listed, listed_digest) = put(&mut r, old(14, "ruled", stated("listed")), "admitted");
    // Nobody named these, whatever chain they say they continue.
    put(&mut r, Draft { previous: Some(head.clone()), ..old(15, "ruled", stated("not named")) }, "admitted");
    put(&mut r, old(16, "colophon.accept", answer(1)), "admitted");
    put(&mut r, old(17, "colophon.decline", answer(2)), "admitted");
    // What any member may write counts as before.
    let (plain, _) = put(&mut r, old(18, "card", titled("not named")), "admitted");

    let next = new_key(&r.c);
    closes(&mut r.c, &next, vec![retained(&PHONE, "owner", &[&listed_digest], &[&head])], 120);
    // It is one no longer.
    put(&mut r, Draft { at: Some(130), ..draft(&PHONE, 19, "ruled", stated("after")) }, "admitted");
    // Linked by the new key it is one again, from that entry on.
    let link = json!({"protocol": "colophon/member.link/1", "person": r.c.id(), "project": r.c.id(), "member": PHONE.id,
        "home": "", "by": B.id, "seq": r.c.chain.envs.len(), "head": sha(&r.c.chain.last())});
    let same = r.c.next(json!({}));
    let mut e = r.c.change("amend", &same, sg![B], 140);
    e.fields["links"] = json!([envelope(&link, &B)]);
    let env = r.c.sign(&e);
    r.c.installed(env, &same);
    let (again, _) = put(&mut r, Draft { at: Some(150), ..draft(&PHONE, 20, "ruled", stated("again")) }, "admitted");
    let state = json!({"state": "open"});
    r.done(out, "record-owner-ends", json!({
        "card": [row("not named", &plain, json!({"title": "not named"})), row("reached", &card_id, json!({"title": "reached"}))],
        "ruled": [row("again", &again, state.clone()), row("listed", &listed, state.clone()), row("reached", &first, state.clone()),
            row("yes in time", &asked[0], state)],
    }), 2);
}

/// Another key of the owner's vouches for the device in the entry that ends the first one's.
/// What an owner's device wrote counts as an owner's after it is out, as far as it is kept.
fn owners_device_removed(out: &mut Out) {
    const REMOVED: &str = "What is kept of a member that was one of the owner's devices goes on counting as from one, at the entries where it was one. The rest is held, as any other member's is.";
    let mut r = Records::new("An owner's device is removed", REMOVED, kinds());
    let asked = r.suggest(1, "ruled", json!({"id": "asked", "state": "open"}), "accepted");
    let more = r.suggest(2, "ruled", json!({"id": "more", "state": "open"}), "pending");
    let (kept, digest) = put(&mut r, draft(&PHONE, 3, "ruled", stated("kept")), "admitted");
    let yes = Draft { previous: Some(digest), ..draft(&PHONE, 4, "colophon.accept", text(&json!({"proposals": [asked]}))) };
    let (_, head) = put(&mut r, yes, "admitted");
    put(&mut r, draft(&PHONE, 5, "ruled", stated("not named")), "held:revokedBackdated");
    put(&mut r, draft(&PHONE, 6, "colophon.accept", text(&json!({"proposals": [more]}))), "held:revokedBackdated");
    let mut e = r.c.act("end", "member.remove", sg![A], 120);
    e.fields = json!({"removed": [{"member": PHONE.id, "kept": [], "heads": [{"namespace": NS, "digest": head}]}]});
    let env = r.c.sign(&e);
    let me = r.c.id();
    r.c.left(env, &me, &PHONE.id, 1);
    let state = json!({"state": "open"});
    r.done(out, "record-owner-removed", json!({"ruled": [row("asked", &asked, state.clone()), row("kept", &kept, state)]}), 0);
}

fn linked_again(out: &mut Out) {
    let mut r = Records::new("A device linked again in the same change stays the owner's", OWNER, kinds());
    let then = Some(r.c.chain.envs.len());
    let either = at_least(1, &[key(&*A), key(&*B)]);
    let both = r.c.next(json!({"use": either, "sensitive": either, "amend": either}));
    let mut e = r.c.change("amend", &both, sg![A], 110);
    e.keys = vec![descriptor(&*B, "New key")];
    let env = r.c.sign(&e);
    r.c.installed(env, &both);
    let link = json!({"protocol": "colophon/member.link/1", "person": r.c.id(), "project": r.c.id(), "member": PHONE.id,
        "home": "", "by": B.id, "seq": r.c.chain.envs.len(), "head": sha(&r.c.chain.last())});
    let next = new_key(&r.c);
    let sign = |c: &Case, retained: Value, linked: bool| {
        let mut e = c.change("amend", &next, sg![A], 120);
        if linked {
            e.fields["links"] = json!([envelope(&link, &B)]);
        }
        if !retained.is_null() {
            e.fields["retained"] = retained;
        }
        c.sign(&e)
    };
    let row_of = json!([retained(&PHONE, "owner", &[], &[])]);
    r.c.refuse(sign(&r.c, row_of, true), "malformed");
    r.c.refuse(sign(&r.c, Value::Null, false), "malformed");
    let env = sign(&r.c, Value::Null, true);
    r.c.installed(env, &next);
    let (late, _) = put(&mut r, Draft { authority: then, ..draft(&PHONE, 1, "ruled", stated("late")) }, "admitted");
    r.done(out, "record-owner-linked-again", json!({"ruled": [row("late", &late, json!({"state": "open"}))]}), 0);
}

fn taken_away(out: &mut Out) {
    let mut r = Records::new("What a member wrote before it lost the permission", CLOSED, kinds());
    let then = Some(r.c.chain.envs.len());
    let old = |clock, id: &str, previous: Option<&String>| {
        Draft { authority: then, previous: previous.cloned(), ..draft(&ANN, clock, "card", titled(id)) }
    };
    let (first, digest) = put(&mut r, old(1, "first", None), "admitted");
    let (second, chain) = put(&mut r, old(2, "second", Some(&digest)), "admitted");
    let (listed, listed_digest) = put(&mut r, old(3, "listed", None), "admitted");
    let asks = Draft { level: "propose", ..old(4, "asked", None) };
    let (asked, asked_digest) = put(&mut r, asks, "admitted");
    r.proposals.insert(asked, json!("pending"));
    // This chain goes on in another writer's record: what it had before that isn't reached.
    let (_, before) = put(&mut r, old(5, "before", None), "refused:notGranted");
    let theirs = Draft { authority: then, previous: Some(before), ..draft(&HELPER, 6, "card", titled("theirs")) };
    let (other, across) = put(&mut r, theirs, "admitted");
    let (last, astray) = put(&mut r, old(7, "last", Some(&across)), "admitted");
    put(&mut r, old(8, "not named", Some(&chain)), "refused:notGranted");
    let next = granted(&r.c, &ANN, json!({"acts": ["member", format!("{NS}.read")]}));
    let mut heads = [chain, astray];
    heads.sort();
    let kept = vec![retained(&ANN, "write", &[&listed_digest], &[&heads[0], &heads[1]]), retained(&ANN, "propose", &[&asked_digest], &[])];
    closes(&mut r.c, &next, kept, 120);
    put(&mut r, Draft { at: Some(130), ..draft(&ANN, 9, "card", titled("after")) }, "refused:notGranted");
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    r.done(out, "record-permission-ends", json!({"card": [shown("first", &first), shown("last", &last), shown("listed", &listed),
        shown("second", &second), shown("theirs", &other)]}), 0);

    let mut r = Records::new("A chain that names a header nobody holds yet", CLOSED, kinds());
    let then = Some(r.c.chain.envs.len());
    let old = |clock, id: &str, previous: Option<&String>| {
        Draft { authority: then, previous: previous.cloned(), ..draft(&ANN, clock, "card", titled(id)) }
    };
    put(&mut r, old(1, "maybe reached", None), "held:unavailable");
    let (named, head) = put(&mut r, old(3, "named", Some(&"9".repeat(64))), "admitted");
    let next = granted(&r.c, &ANN, json!({"acts": ["member", format!("{NS}.read")]}));
    closes(&mut r.c, &next, vec![retained(&ANN, "write", &[], &[&head]), retained(&ANN, "propose", &[], &[])], 120);
    r.done(out, "record-permission-ends-incomplete", json!({"card": [shown("named", &named)]}), 0);
}

/// The helper's grant ends at 150.
fn until(title: &'static str, rule: &'static str) -> Records {
    let mut r = Records::new(title, rule, kinds());
    let next = granted(&r.c, &HELPER, json!({"expires": T0_SECONDS + 150}));
    let env = change(&r.c, &next, Value::Null, 95);
    r.c.installed(env, &next);
    r
}

fn ran_out(out: &mut Out) {
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    let mut r = until("A permission that ran out, and no change of law since", RAN_OUT);
    let dated = |at, clock, id: &str| Draft { at: Some(at), ..draft(&HELPER, clock, "card", titled(id)) };
    let (first, _) = put(&mut r, dated(100, 1, "first"), "admitted");
    let (last, _) = put(&mut r, dated(150, 2, "last"), "admitted");
    put(&mut r, dated(151, 3, "after"), "refused:notGranted");
    r.done(out, "record-ran-out", json!({"card": [shown("first", &first), shown("last", &last)]}), 0);

    let mut r = until("A permission that ran out is closed by the next change of law", RAN_OUT);
    let then = Some(r.c.chain.envs.len());
    let dated = |at, clock, id: &str| Draft { at: Some(at), authority: then, ..draft(&HELPER, clock, "card", titled(id)) };
    let (named, digest) = put(&mut r, dated(150, 1, "named"), "admitted");
    put(&mut r, dated(150, 2, "not named"), "refused:notGranted");
    let (_, over) = put(&mut r, dated(151, 3, "named, and after the end"), "refused:notGranted");
    // While it had not ended, a change says nothing of it.
    let next = r.c.next(json!({"defaultLevel": "use"}));
    r.c.refuse(change(&r.c, &next, rows(vec![retained(&HELPER, "write", &[], &[]), retained(&HELPER, "propose", &[], &[])]), 150), "malformed");
    let kept = vec![retained(&HELPER, "write", &[&digest, &over], &[]), retained(&HELPER, "propose", &[], &[])];
    closes(&mut r.c, &next, kept, 160);
    // It is closed once: the next change says nothing more.
    let same = r.c.next(json!({}));
    let env = change(&r.c, &same, Value::Null, 170);
    r.c.installed(env, &same);
    r.c.members.retain(|id| *id != HELPER.id);
    r.done(out, "record-ran-out-closed", json!({"card": [shown("named", &named)]}), 0);
}

fn waits(out: &mut Out) {
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    let mut r = Records::new("A change that waits closes what its signer knew of", OWNER, kinds());
    let home = r.c.home(&A, 91);
    let slow = r.c.next(json!({"amendDelay": 100}));
    r.c.amend(&slow, sg![A], 95);
    let then = Some(r.c.chain.envs.len());
    let old = |clock, id: &str| Draft { authority: then, ..draft(&PHONE, clock, "ruled", stated(id)) };
    let (named, digest) = put(&mut r, old(1, "named"), "admitted");
    let next = new_key(&r.c);
    let sign = |c: &Case, kept: Value| {
        let mut e = c.change("propose", &next, sg![A], 120);
        e.keys = vec![descriptor(&*B, "New key")];
        if !kept.is_null() {
            e.fields["retained"] = kept;
        }
        c.sign(&e)
    };
    r.c.refuse(sign(&r.c, Value::Null), "malformed");
    let env = sign(&r.c, json!([retained(&PHONE, "owner", &[&digest], &[])]));
    r.c.receipts.push(r.c.receipt(&home, &env, 130));
    r.c.accept(env.clone());
    // The device is the owner's while the change waits, and what it writes then is named by nobody.
    let written = Draft { at: Some(140), ..draft(&PHONE, 2, "ruled", stated("while it waited")) };
    put(&mut r, written, "admitted");
    let last = Draft { at: Some(141), ..draft(&PHONE, 3, "card", titled("while it waited")) };
    let (last, _) = put(&mut r, last, "admitted");
    let enacted = r.c.enact(&env, 230);
    r.c.installed(enacted, &next);
    r.done(out, "record-owner-ends-after-a-wait", json!({"card": [shown("while it waited", &last)],
        "ruled": [row("named", &named, json!({"state": "open"}))]}), 1);
}

fn given_back(out: &mut Out) {
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    let mut r = until("A permission that ran out is given back", RAN_OUT);
    let then = Some(r.c.chain.envs.len());
    let dated = |at, clock, id: &str| Draft { at: Some(at), authority: then, ..draft(&HELPER, clock, "card", titled(id)) };
    let (first, _) = put(&mut r, dated(150, 1, "in time"), "admitted");
    put(&mut r, dated(155, 2, "between"), "refused:notGranted");
    let next = granted(&r.c, &HELPER, json!({"expires": T0_SECONDS + 300}));
    r.c.refuse(change(&r.c, &next, rows(vec![retained(&HELPER, "write", &[], &[]), retained(&HELPER, "propose", &[], &[])]), 160), "malformed");
    let env = change(&r.c, &next, Value::Null, 160);
    r.c.installed(env, &next);
    let (again, _) = put(&mut r, Draft { at: Some(170), ..draft(&HELPER, 3, "card", titled("again")) }, "admitted");
    r.done(out, "record-ran-out-given-back", json!({"card": [shown("again", &again), shown("in time", &first)]}), 0);
}

/// The end is one of the member's own terms, and its grant has none.
fn terms_ran_out(out: &mut Out) {
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    let mut r = Records::new("The end of a member's terms is closed the same", RAN_OUT, kinds());
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "agent", "write", 95, json!({"expires": ts(150)}));
    let then = Some(r.c.chain.envs.len());
    let dated = |at, clock, id: &str| Draft { at: Some(at), authority: then, ..draft(&GUEST, clock, "card", titled(id)) };
    let (named, digest) = put(&mut r, dated(150, 1, "named"), "admitted");
    put(&mut r, dated(150, 2, "not named"), "refused:notGranted");
    let next = r.c.next(json!({}));
    closes(&mut r.c, &next, vec![retained(&GUEST, "write", &[&digest], &[]), retained(&GUEST, "propose", &[], &[])], 160);
    put(&mut r, Draft { at: Some(170), ..draft(&GUEST, 3, "card", titled("after")) }, "refused:notGranted");
    r.done(out, "record-terms-ran-out", json!({"card": [shown("named", &named)]}), 0);
}

fn dated(out: &mut Out) {
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    let mut r = Records::new("A record is dated by who writes it", DATED, kinds());
    let at = |at, clock, id: &str| Draft { at: Some(at), ..draft(&PHONE, clock, "card", titled(id)) };
    let (older, _) = put(&mut r, at(-86_400, 1, "older than the library"), "admitted");
    let (same, _) = put(&mut r, at(90, 2, "as old"), "admitted");
    let (ahead, _) = put(&mut r, at(365 * 86_400, 3, "a year ahead"), "admitted");
    r.done(out, "record-dates", json!({"card": [shown("a year ahead", &ahead), shown("as old", &same), shown("older than the library", &older)]}), 0);
}
