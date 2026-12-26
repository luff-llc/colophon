//! What a change of law says of records written before it, by a member that stays: under a
//! permission it takes away or that ran out, and as one of the owner's devices.

use super::epochs::NS;
use super::rules::{both, digest, documents, foreign, hours, unknown};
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

const OTHER_RULES: &str = "A change of the rules a permission is used under takes it from nobody, so it closes nothing. What was written before is asked about under the rules in force now, at its own date, but for what the change keeps: its retained may have a row, in its place among the others, for a permission that stays and that the new law gives only where a rule says yes. The row names records as any other does, and what it names stays, whatever a later change says. What it doesn't name is refused only if the rules now say no, and then held while a header between a head and it may be missing. A row for a permission the law gives without a rule is malformed, and so is one in an entry that only ends a grant.";

const OWN_WORD: &str = "Only a change of law keeps what the law refused. What another entry keeps of a writer, one that gives up a grant or ends a member, stays only if the law before that entry allowed it, rules and all, asked at the record's own date. So does what was written before a permission ran out that a later change gives again, for nobody named it.";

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
    other_rules(out);
    by_its_own_word(out);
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

/// The helper runs an app of the library, which may write between these hours.
struct Desk {
    r: Records,
    app: String,
    at: Option<usize>,
}
impl Desk {
    /// The app is there all day at first.
    fn new(title: &'static str) -> Self {
        Self::by(title, OTHER_RULES)
    }
    fn by(title: &'static str, rule: &'static str) -> Self {
        let r = Records::new(title, rule, kinds());
        let founding = with(&law(key(&*HELPER)), json!({"amend": {"account": r.c.id(), "level": "amend"}, "levels": {}}));
        let app = account_of(&founding, "desk");
        let mut desk = Self { r, app: app.clone(), at: None };
        let next = desk.law("0h", "24h");
        let mut e = desk.r.c.change("amend", &next, sg![A], 95);
        e.fields["accounts"] = json!({app.clone(): founding});
        e.fields["founded"] = json!({app.clone(): "desk"});
        e.fields["rules"] = documents(&[hours()]);
        let env = desk.r.c.sign(&e);
        desk.r.c.installed(env, &next);
        desk.r.c.owned.insert(app, founding);
        desk.at = Some(desk.r.c.chain.envs.len());
        desk
    }
    fn asks(from: &str, to: &str) -> Value {
        json!({"rule": digest(&hours()), "with": {"from": from, "offset": "0h", "to": to}})
    }
    fn law(&self, from: &str, to: &str) -> Value {
        let app = json!({"account": self.app, "level": "use"});
        let mut next = self.r.c.next(json!({}));
        let grants = next["grants"].as_array_mut().unwrap();
        grants.retain(|g| !g["id"].as_str().unwrap().starts_with("desk:"));
        grants.push(grant("desk:read", app.clone(), &[&format!("{NS}.read")]));
        grants.push(grant("desk:write", both(app, Self::asks(from, to)), &[&format!("{NS}.propose"), &format!("{NS}.write")]));
        next
    }
    /// What the engine says of a time of day. The cases begin at eight.
    fn says(&mut self, from: &str, to: &str, at: &[i64]) {
        let hour = |h: &str| h.trim_end_matches('h').parse::<i64>().unwrap() * 3_600 - 8 * 3_600;
        for at in at {
            for act in ["propose", "write"] {
                let said = if (hour(from)..hour(to)).contains(at) { "yes" } else { "no" };
                let q = json!({"account": self.r.c.id(), "act": format!("{NS}.{act}"), "at": T0_SECONDS + at, "says": said});
                self.r.c.engine.push(with(&Self::asks(from, to), q));
            }
        }
    }
    fn draft(&self, at: i64, clock: u64, id: &str, previous: Option<&String>) -> Draft<'static> {
        Draft { at: Some(at), authority: self.at, previous: previous.cloned(), ..draft(&HELPER, clock, "card", titled(id)) }
    }
    fn change(&mut self, next: &Value, kept: Value, at: i64) {
        let env = change(&self.r.c, next, kept, at);
        self.r.c.installed(env, next);
        self.at = Some(self.r.c.chain.envs.len());
    }
    fn since(&self, id: &str) -> u64 {
        let grants = self.r.c.law["grants"].as_array().unwrap();
        grants.iter().find(|g| g["id"] == id).unwrap()["since"].as_u64().unwrap()
    }
    fn end(&mut self, along: &[&str]) {
        for id in along {
            let end = (self.r.c.id(), (*id).to_owned(), self.since(id));
            self.r.c.ended.push(end);
        }
    }
    /// The helper gives up this grant, which takes those along.
    fn leaves(&mut self, id: &str, fields: Value, along: &[&str], at: i64) {
        let (me, since) = (self.r.c.id(), self.since(id));
        let mut seen = [(me.as_str(), self.r.c.revision()), (self.app.as_str(), 0)];
        seen.sort_unstable();
        let mut e = self.r.c.leave(&me, id, since, &seen, sg![HELPER], at);
        e.fields = fields;
        let env = self.r.c.sign(&e);
        self.r.c.left(env, &me, id, since);
        self.end(along);
    }
    /// The law with the end of the right to write, and with these hours, or none that count.
    fn until(&self, hours: Option<(&str, &str)>, at: i64) -> Value {
        let (from, to) = hours.unwrap_or(("0h", "24h"));
        let mut law = self.law(from, to);
        let app = json!({"account": self.app, "level": "use"});
        let write = law["grants"].as_array_mut().unwrap().iter_mut().find(|g| g["id"] == "desk:write").unwrap();
        write["expires"] = json!(T0_SECONDS + at);
        if hours.is_none() {
            write["holder"] = app;
        }
        law
    }
}

/// Nine o'clock and ten, in the seconds of a case.
const NINE: i64 = 3_600;
const TEN: i64 = 7_200;

fn other_rules(out: &mut Out) {
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    let mut d = Desk::new("A rule leaves less time, and the change keeps what was written before");
    let before = d.at;
    let (first, digest) = { let x = d.draft(100, 1, "first", None); put(&mut d.r, x, "admitted") };
    let (second, chain) = { let x = d.draft(101, 2, "second", Some(&digest)); put(&mut d.r, x, "admitted") };
    let (listed, listed_digest) = { let x = d.draft(102, 3, "listed", None); put(&mut d.r, x, "admitted") };
    let x = Draft { level: "propose", ..d.draft(103, 4, "asked", None) };
    let (asked, asked_digest) = put(&mut d.r, x, "admitted");
    d.r.proposals.insert(asked, json!("pending"));
    let x = d.draft(104, 5, "not named", Some(&chain));
    put(&mut d.r, x, "refused:notGranted");
    // Dated in the hours there are now, and named by nobody.
    let x = d.draft(NINE + 10, 6, "in time", None);
    let (in_time, in_time_digest) = put(&mut d.r, x, "admitted");

    let next = d.law("9h", "17h");
    let write = retained(&HELPER, "write", &[&listed_digest], &[&chain]);
    let propose = retained(&HELPER, "propose", &[&asked_digest], &[]);
    let phone = retained(&PHONE, "write", &[], &[]);
    for wrong in [
        json!([]),
        rows(vec![write.clone(), propose.clone(), phone]),
        json!([propose, write]),
        json!([write, write]),
        json!([retained(&HELPER, "owner", &[], &[]), write]),
        json!([with(&write, json!({"note": "more"}))]),
        json!([with(&write, json!({"heads": null}))]),
        json!([with(&write, json!({"digests": ["2".repeat(64), "1".repeat(64)]}))]),
        json!([with(&write, json!({"namespace": "elsewhere"}))]),
    ] {
        d.r.c.refuse(change(&d.r.c, &next, wrong, 120), "malformed");
    }
    d.change(&next, json!([write, propose]), 120);
    let x = d.draft(130, 7, "too early", None);
    put(&mut d.r, x, "refused:notGranted");
    let x = Draft { authority: before, ..d.draft(131, 8, "too early, by an older entry", None) };
    put(&mut d.r, x, "refused:notGranted");
    let x = d.draft(NINE + 20, 9, "after nine", None);
    let (after, after_digest) = put(&mut d.r, x, "admitted");

    // Later still. What was kept needs no word again, and this one names the rest.
    let next = d.law("10h", "17h");
    d.change(&next, json!([retained(&HELPER, "write", &[&after_digest, &in_time_digest], &[])]), NINE + 100);
    // The permission ends: what is kept so far stays.
    let mut ends = d.r.c.next(json!({}));
    ends["grants"].as_array_mut().unwrap().retain(|g| g["id"] != "desk:write");
    let none = vec![retained(&HELPER, "write", &[], &[]), retained(&HELPER, "propose", &[], &[])];
    let x = d.draft(TEN + 10, 10, "after ten", None);
    put(&mut d.r, x, "refused:notGranted");
    closes(&mut d.r.c, &ends, none, TEN + 100);
    let times = [100, 101, 102, 103, 104, 130, 131, NINE + 10, NINE + 20, TEN + 10];
    for from in ["0h", "9h", "10h"] {
        d.says(from, if from == "0h" { "24h" } else { "17h" }, &times);
    }
    d.r.done(out, "record-other-rules", json!({"card": [shown("after nine", &after), shown("first", &first), shown("in time", &in_time),
        shown("listed", &listed), shown("second", &second)]}), 0);

    let mut d = Desk::new("A rule leaves less time, and the change says nothing of it");
    let x = d.draft(100, 1, "early", None);
    put(&mut d.r, x, "refused:notGranted");
    let x = d.draft(NINE + 10, 2, "in time", None);
    let (in_time, _) = put(&mut d.r, x, "admitted");
    let next = d.law("9h", "17h");
    d.change(&next, Value::Null, NINE + 20);
    d.says("9h", "17h", &[100, NINE + 10]);
    d.r.done(out, "record-other-rules-unsaid", json!({"card": [shown("in time", &in_time)]}), 0);

    let mut d = Desk::new("A rule leaves less time, and a header of a kept chain isn't held");
    let x = d.draft(100, 1, "maybe reached", None);
    put(&mut d.r, x, "held:unavailable");
    let x = d.draft(NINE + 10, 2, "in time", None);
    let (in_time, _) = put(&mut d.r, x, "admitted");
    let x = d.draft(101, 3, "named", Some(&"9".repeat(64)));
    let (named, head) = put(&mut d.r, x, "admitted");
    let next = d.law("9h", "17h");
    d.change(&next, json!([retained(&HELPER, "write", &[], &[&head])]), NINE + 20);
    d.says("9h", "17h", &[100, 101, NINE + 10]);
    d.r.done(out, "record-other-rules-incomplete", json!({"card": [shown("in time", &in_time), shown("named", &named)]}), 0);

    let mut d = Desk::new("A change of the rules that waits keeps what its signer knew of");
    let home = d.r.c.home(&A, 96);
    let slow = d.r.c.next(json!({"amendDelay": 100}));
    d.r.c.amend(&slow, sg![A], 97);
    d.at = Some(d.r.c.chain.envs.len());
    let x = d.draft(100, 1, "named", None);
    let (named, digest) = put(&mut d.r, x, "admitted");
    let x = d.draft(101, 2, "not named", None);
    put(&mut d.r, x, "refused:notGranted");
    let next = d.law("9h", "17h");
    let mut e = d.r.c.change("propose", &next, sg![A], 120);
    e.fields["retained"] = json!([retained(&HELPER, "write", &[&digest], &[])]);
    let env = d.r.c.sign(&e);
    d.r.c.receipts.push(d.r.c.receipt(&home, &env, 130));
    d.r.c.accept(env.clone());
    d.at = Some(d.r.c.chain.envs.len());
    let x = d.draft(140, 3, "while it waited", None);
    put(&mut d.r, x, "refused:notGranted");
    let enacted = d.r.c.enact(&env, 230);
    d.r.c.installed(enacted, &next);
    d.says("9h", "17h", &[100, 101, 140]);
    d.r.done(out, "record-other-rules-after-a-wait", json!({"card": [shown("named", &named)]}), 0);

    let mut d = Desk::new("Who gives up a grant keeps nothing that the rules refuse");
    // It writes at night by a second grant, which it gives up.
    let night = grant("night", json!({"account": d.app, "level": "use"}), &[&format!("{NS}.write")]);
    let mut next = d.law("9h", "17h");
    next["grants"].as_array_mut().unwrap().push(night);
    d.change(&next, Value::Null, 96);
    let x = d.draft(100, 1, "at night", None);
    let (_, digest) = put(&mut d.r, x, "refused:notGranted");
    let since = d.r.c.law["grants"].as_array().unwrap().iter().find(|g| g["id"] == "night").unwrap()["since"].as_u64().unwrap();
    let (me, app, revision) = (d.r.c.id(), d.app.clone(), d.r.c.revision());
    let mut seen = [(me.as_str(), revision), (app.as_str(), 0)];
    seen.sort_unstable();
    let mut e = d.r.c.leave(&me, "night", since, &seen, sg![HELPER], 120);
    let good = d.r.c.sign(&e);
    e.fields["retained"] = json!([retained(&HELPER, "write", &[&digest], &[])]);
    d.r.c.refuse(d.r.c.sign(&e), "malformed");
    d.r.c.left(good, &me, "night", since);
    d.says("9h", "17h", &[100]);
    d.r.done(out, "record-other-rules-left", json!({}), 0);

    let mut d = Desk::new("A row says what stays, and only of its own member and level, up to the change");
    // The rules in force refuse the night, and the owner may still name what was written then.
    let next = d.law("6h", "9h");
    d.change(&next, Value::Null, 96);
    let x = d.draft(NINE + 5, 1, "refused before", None);
    let (let_in, let_in_digest) = put(&mut d.r, x, "admitted");
    let x = d.draft(100, 2, "asked by another row", None);
    let (_, across) = put(&mut d.r, x, "refused:notGranted");
    let x = d.draft(NINE + 60, 3, "dated after the change", None);
    let (_, later) = put(&mut d.r, x, "refused:notGranted");
    // A member whose grant ran out, named in the row of the helper alone.
    let by_ann = Draft { at: Some(NINE + 5), ..draft(&ANN, 4, "card", titled("another's")) };
    let ann_until = granted(&d.r.c, &ANN, json!({"expires": T0_SECONDS + 100}));
    d.change(&ann_until, Value::Null, 97);
    let (_, anothers) = put(&mut d.r, Draft { authority: d.at, ..by_ann }, "refused:notGranted");
    let next = d.law("10h", "17h");
    let mut named = [&let_in_digest, &later, &anothers];
    named.sort();
    let write = retained(&HELPER, "write", &named, &[]);
    let propose = retained(&HELPER, "propose", &[&across], &[]);
    let ann = |level| retained(&ANN, level, &[], &[]);
    let kept = rows(vec![write.clone(), propose.clone(), ann("write"), ann("propose")]);
    let place = kept.as_array().unwrap().iter().position(|r| *r == write).unwrap();
    let long = |n: usize| (0..n).map(|n| format!("{n:064x}")).collect::<Vec<_>>();
    let mut wrong = kept.clone();
    wrong[place]["heads"] = json!(long(17));
    d.r.c.refuse(change(&d.r.c, &next, wrong, NINE + 20), "malformed");
    // An entry's rows together name no more than one may.
    let mut wrong = kept.clone();
    for row in &mut wrong.as_array_mut().unwrap()[..2] {
        row["digests"] = json!(long(7_703));
    }
    d.r.c.refuse(change(&d.r.c, &next, wrong, NINE + 20), "malformed");
    // Who may not change the law keeps nothing either.
    let mut e = d.r.c.change("amend", &next, sg![HELPER], NINE + 20);
    e.fields["retained"] = kept.clone();
    d.r.c.refuse(d.r.c.sign(&e), "badSignature");
    d.change(&next, kept, NINE + 20);
    for (from, to) in [("0h", "24h"), ("6h", "9h"), ("10h", "17h")] {
        d.says(from, to, &[100, NINE + 5, NINE + 20, NINE + 60]);
    }
    d.r.c.members.retain(|id| *id != ANN.id);
    d.r.done(out, "record-other-rules-named", json!({"card": [shown("refused before", &let_in)]}), 0);

    let mut d = Desk::new("A rule this version can't run, and what the change keeps");
    let x = d.draft(100, 1, "named", None);
    let (named, digest) = put(&mut d.r, x, "admitted");
    let x = d.draft(101, 2, "not named", None);
    put(&mut d.r, x, "held:unavailable");
    let x = d.draft(102, 3, "a kept head", Some(&"9".repeat(64)));
    let (head, head_digest) = put(&mut d.r, x, "admitted");
    let mut next = d.law("0h", "24h");
    let app = json!({"account": d.app, "level": "use"});
    let grants = next["grants"].as_array_mut().unwrap();
    grants.iter_mut().find(|g| g["id"] == "desk:write").unwrap()["holder"] = both(app, unknown());
    let mut e = d.r.c.change("amend", &next, sg![A], 120);
    e.fields["rules"] = documents(&[foreign()]);
    e.fields["retained"] = json!([retained(&HELPER, "write", &[&digest], &[&head_digest])]);
    let env = d.r.c.sign(&e);
    d.r.c.installed(env, &next);
    let since = Some(d.r.c.chain.envs.len());
    let x = Draft { authority: since, ..d.draft(130, 4, "since", None) };
    put(&mut d.r, x, "newerFormat");
    d.says("0h", "24h", &[100, 101, 102, 120, 130]);
    d.r.done(out, "record-other-rules-unknown", json!({"card": [shown("a kept head", &head), shown("named", &named)]}), 0);
}

fn by_its_own_word(out: &mut Out) {
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    let office = |title| {
        let mut d = Desk::by(title, OWN_WORD);
        let next = d.law("9h", "17h");
        d.change(&next, Value::Null, 96);
        let x = d.draft(100, 1, "at night", None);
        let (_, night) = put(&mut d.r, x, "refused:notGranted");
        let x = d.draft(NINE + 10, 2, "at work", Some(&night));
        let (work, digest) = put(&mut d.r, x, "admitted");
        d.says("9h", "17h", &[100, NINE + 10]);
        (d, night, work, digest)
    };
    let (mut d, night, work, digest) = office("Who gives up the right to write keeps what the rules allowed");
    let rows = json!([retained(&HELPER, "write", &[&night], &[&digest]), retained(&HELPER, "propose", &[], &[])]);
    d.leaves("desk:write", json!({"retained": rows}), &[], NINE + 100);
    d.r.done(out, "record-own-word", json!({"card": [shown("at work", &work)]}), 0);

    let (mut d, night, work, digest) = office("Who leaves keeps what the rules allowed");
    let removed = json!([{"member": HELPER.id, "kept": [night], "heads": [{"namespace": NS, "digest": digest}]}]);
    // What it alone holds goes along.
    d.leaves(&HELPER.id, json!({"removed": removed}), &["desk:read", "desk:write"], NINE + 100);
    d.r.done(out, "record-own-word-out", json!({"card": [shown("at work", &work)]}), 0);

    let (mut d, night, work, digest) = office("Who is put out keeps what the rules allowed");
    let removed = json!([{"member": HELPER.id, "kept": [night], "heads": [{"namespace": NS, "digest": digest}]}]);
    let mut e = d.r.c.act("end", "member.remove", sg![A], NINE + 100);
    e.fields["removed"] = removed;
    let good = d.r.c.sign(&e);
    e.fields["retained"] = json!([retained(&HELPER, "write", &[&digest], &[])]);
    d.r.c.refuse(d.r.c.sign(&e), "malformed");
    let (me, at) = (d.r.c.id(), d.since(&HELPER.id));
    d.r.c.left(good, &me, &HELPER.id, at);
    d.end(&["desk:read", "desk:write"]);
    d.r.done(out, "record-own-word-put-out", json!({"card": [shown("at work", &work)]}), 0);

    let mut d = Desk::by("A permission that ran out is given again under other rules", OWN_WORD);
    let next = d.until(Some(("9h", "17h")), NINE + 50);
    d.change(&next, Value::Null, 96);
    let x = d.draft(100, 1, "at night", None);
    put(&mut d.r, x, "refused:notGranted");
    let x = d.draft(NINE + 10, 2, "at work", None);
    let (work, _) = put(&mut d.r, x, "admitted");
    let next = d.law("10h", "17h");
    d.change(&next, Value::Null, NINE + 100);
    let x = d.draft(NINE + 110, 3, "too early now", None);
    put(&mut d.r, x, "refused:notGranted");
    for from in ["9h", "10h"] {
        d.says(from, "17h", &[100, NINE + 10, NINE + 110]);
    }
    d.r.done(out, "record-own-word-again", json!({"card": [shown("at work", &work)]}), 0);

    // Written in time, then given again, then named by the owner or by who leaves.
    let times = [100, 101, NINE + 10, NINE + 110];
    let again = |title, first: Option<(&str, &str)>, then: (&str, &str), [at_night, at_work]: [&'static str; 2]| {
        let mut d = Desk::by(title, OWN_WORD);
        let next = d.until(first, NINE + 50);
        d.change(&next, Value::Null, 96);
        let x = d.draft(100, 1, "at night", None);
        let night = put(&mut d.r, x, at_night);
        let x = d.draft(NINE + 10, 2, "at work", None);
        let work = put(&mut d.r, x, at_work);
        let next = d.law(then.0, then.1);
        d.change(&next, Value::Null, NINE + 100);
        for (from, to) in first.into_iter().chain([then]) {
            d.says(from, to, &times);
        }
        (d, night, work)
    };
    let (mut d, (night, digest), _) =
        again("The owner names what the rules refused before the right ran out", Some(("9h", "17h")), ("10h", "17h"), ["admitted", "refused:notGranted"]);
    let next = d.law("11h", "17h");
    d.change(&next, json!([retained(&HELPER, "write", &[&digest], &[])]), NINE + 120);
    d.says("11h", "17h", &times);
    // What the owner named stays when the helper gives the right up and doesn't name it.
    let rows = json!([retained(&HELPER, "write", &[], &[]), retained(&HELPER, "propose", &[], &[])]);
    d.leaves("desk:write", json!({"retained": rows}), &[], NINE + 130);
    // Nor is it asked about when the helper is out.
    let removed = json!([{"member": HELPER.id, "kept": [digest], "heads": []}]);
    d.leaves(&HELPER.id, json!({"removed": removed}), &["desk:read"], NINE + 140);
    d.r.done(out, "record-own-word-named-before", json!({"card": [shown("at night", &night)]}), 0);

    let (mut d, (night, night_digest), (work, work_digest)) =
        again("Who leaves wrote under no rule, before the right ran out", None, ("10h", "17h"), ["admitted", "admitted"]);
    let mut kept = [night_digest, work_digest];
    kept.sort();
    let removed = json!([{"member": HELPER.id, "kept": kept, "heads": []}]);
    d.leaves(&HELPER.id, json!({"removed": removed}), &["desk:read", "desk:write"], NINE + 130);
    d.r.done(out, "record-own-word-no-rule-before", json!({"card": [shown("at night", &night), shown("at work", &work)]}), 0);

    let (mut d, (_, digest), (work, work_digest)) =
        again("Who gives up a right given again keeps what the first rules allowed", Some(("9h", "17h")), ("10h", "17h"), ["refused:notGranted", "admitted"]);
    let rows = json!([retained(&HELPER, "write", &[&digest, &work_digest], &[]), retained(&HELPER, "propose", &[], &[])]);
    d.leaves("desk:write", json!({"retained": rows}), &[], NINE + 130);
    d.r.done(out, "record-own-word-first-rules", json!({"card": [shown("at work", &work)]}), 0);

    let (mut d, night, work, digest) = office("Who gives up the right to write, and a header of a kept chain isn't held");
    let x = d.draft(NINE + 11, 3, "maybe reached", None);
    put(&mut d.r, x, "held:unavailable");
    let x = d.draft(NINE + 12, 4, "a kept head", Some(&"9".repeat(64)));
    let (head, head_digest) = put(&mut d.r, x, "admitted");
    let rows = json!([retained(&HELPER, "write", &[&night, &digest], &[&head_digest]), retained(&HELPER, "propose", &[], &[])]);
    d.leaves("desk:write", json!({"retained": rows}), &[], NINE + 100);
    d.says("9h", "17h", &[NINE + 11, NINE + 12]);
    d.r.done(out, "record-own-word-incomplete", json!({"card": [shown("a kept head", &head), shown("at work", &work)]}), 0);

    let mut d = Desk::by("Who leaves wrote under a rule this version can't run", OWN_WORD);
    let mut next = d.law("0h", "24h");
    let app = json!({"account": d.app, "level": "use"});
    let grants = next["grants"].as_array_mut().unwrap();
    grants.iter_mut().find(|g| g["id"] == "desk:write").unwrap()["holder"] = both(app, unknown());
    let mut e = d.r.c.change("amend", &next, sg![A], 96);
    e.fields["rules"] = documents(&[foreign()]);
    let env = d.r.c.sign(&e);
    d.r.c.installed(env, &next);
    d.at = Some(d.r.c.chain.envs.len());
    let x = d.draft(100, 1, "named", None);
    let (_, digest) = put(&mut d.r, x, "newerFormat");
    let removed = json!([{"member": HELPER.id, "kept": [digest], "heads": []}]);
    d.leaves(&HELPER.id, json!({"removed": removed}), &["desk:read", "desk:write"], NINE + 100);
    d.says("0h", "24h", &[100]);
    d.r.done(out, "record-own-word-unknown", json!({}), 0);

    // One entry ends two, and a rule has a say in what only one of them wrote.
    let (mut d, night, work, digest) = office("Two are put out together, one of them under a rule");
    let x = Draft { at: Some(100), ..draft(&ANN, 3, "card", titled("by another")) };
    let (other, other_digest) = put(&mut d.r, x, "admitted");
    let mut kept = [night, digest];
    kept.sort();
    let mut removed = [json!({"member": HELPER.id, "kept": kept, "heads": []}), json!({"member": ANN.id, "kept": [other_digest], "heads": []})];
    removed.sort_by_key(|row| row["member"].as_str().unwrap().to_owned());
    let mut e = d.r.c.act("end", "member.remove", sg![A], NINE + 100);
    e.fields["removed"] = json!(removed);
    let env = d.r.c.sign(&e);
    let (me, at) = (d.r.c.id(), d.since(&HELPER.id));
    d.r.c.left(env, &me, &HELPER.id, at);
    d.r.c.members.retain(|id| *id != ANN.id);
    d.end(&[&ANN.id, "desk:read", "desk:write"]);
    d.r.done(out, "record-own-word-two", json!({"card": [shown("at work", &work), shown("by another", &other)]}), 0);
}
