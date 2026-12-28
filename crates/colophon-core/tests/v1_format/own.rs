//! An approver ends whom it let in, and nobody else.

use super::rules::{both, digest, documents, foreign, hours, unknown};
use super::*;

const OWN: &str = "Signers whom the law does not permit member.remove may still sign an end of members they let in. All of them came in through one grant, which stands as it was and which the signers hold now. No owner has given them a later end since, they never could suggest or write, and the law gives them nothing beside their membership.";

/// Whoever is let in here: its key and its agreement key.
struct Guest(Key, Key);
fn guest(name: &str) -> Guest {
    Guest(derived(&format!("v1/own/{name}")), derived(&format!("v1/own/{name}/agreement")))
}

fn approves(holder: Value, id: &str) -> Value {
    json!({"id": id, "holder": holder, "acts": ["member.access", "member.add", format!("{AUD}#task.read")],
           "passOn": true, "reach": "sensitive", "since": 0, "expires": T0_SECONDS + 7_200})
}
/// The owner decides alone, and K1 and K2 may each let agents in for two hours.
fn library(title: &'static str, fields: Value) -> (Case, Key) {
    with_first(title, fields, key(&*K1), json!({}))
}
fn with_first(title: &'static str, fields: Value, first: Value, rules: Value) -> (Case, Key) {
    let mut c = Case::new(title, OWN, &A);
    let home = c.home(&A, 10);
    let rest = json!({"use": key(&*A), "sensitive": key(&*A), "amend": key(&*A), "defaultLevel": "sensitive"});
    let mut l = c.next(with(&rest, fields));
    l["grants"].as_array_mut().unwrap().extend([approves(first, "first"), approves(key(&*K2), "second")]);
    let mut e = c.change("amend", &l, sg![A], 60);
    e.keys = vec![descriptor(&*K1, "First"), descriptor(&*K2, "Second")];
    if rules == documents(&[foreign()]) {
        e.keys.insert(0, descriptor(&*B, "Third"));
    }
    if rules != json!({}) {
        e.fields["rules"] = rules;
    }
    let env = c.sign(&e);
    c.installed(env, &l);
    c.recorder = Some(home.clone());
    c.timed = vec![K1.id.clone(), K2.id.clone()];
    (c, home)
}
fn until(at: i64) -> Value {
    json!({"services": [{"audience": AUD, "purposes": ["task.read"]}], "expires": ts(at)})
}
fn comes_in(c: &mut Case, who: &Guest, by: &Key, at: i64) {
    let mut e = c.act("admit", "member.add", &[by], at);
    e.fields["members"] = json!([asks(&c.id(), &who.0, &who.1, until(7_000))]);
    let env = c.sign(&e);
    c.admitted(env, &who.0);
}
fn ends(c: &Case, who: &[&Guest], by: &[&dyn Signer], at: i64) -> Value {
    let mut ids: Vec<&Key> = who.iter().map(|g| &g.0).collect();
    ids.sort_by(|a, b| a.id.cmp(&b.id));
    c.sign(&ending::end(c, ids.into_iter().map(nothing_kept).collect(), by, at))
}
fn out_goes(c: &mut Case, who: &Guest, by: &Key, at: i64) {
    let env = ends(c, &[who], &[by], at);
    let (me, since) = (c.id(), c.revision());
    c.left(env, &me, &who.0.id, since);
}

pub fn cases(out: &mut Out) {
    let (mine, too, theirs, owners) = (guest("mine"), guest("mine too"), guest("theirs"), guest("the owner's"));

    let (mut c, home) = library("An approver ends whom it let in, and nobody else", json!({}));
    for (who, by, at) in [(&mine, &*K1, 100), (&too, &*K1, 101), (&theirs, &*K2, 102), (&owners, &*A, 103)] {
        comes_in(&mut c, who, by, at);
    }
    let turns: Vec<(Vec<&Guest>, Vec<&Key>)> = vec![
        (vec![&mine], vec![&*K2]), (vec![&theirs], vec![&*K1]), (vec![&owners], vec![&*K1]), (vec![&mine, &theirs], vec![&*K1]),
        // Both hold a grant each, and no one grant let in both.
        (vec![&mine, &theirs], vec![&*K1, &*K2]), (vec![&mine, &owners], vec![&*K1]), (vec![&mine], vec![&mine.0]),
    ];
    for (who, by) in turns {
        let by: Vec<&dyn Signer> = by.into_iter().map(|k| k as &dyn Signer).collect();
        c.refuse(ends(&c, &who, &by, 120), "badSignature");
    }
    let mut kept = |fields: Value| {
        let removed = json!([with(&nothing_kept(&mine.0), fields)]);
        c.refuse(c.sign(&ending::end(&c, removed, sg![K1], 121)), "badSignature");
    };
    kept(json!({"kept": ["a".repeat(64)]}));
    kept(json!({"heads": [{"namespace": "notes", "digest": "a".repeat(64)}]}));
    c.refuse(c.sign(&ending::end(&c, json!([nothing_kept(&home)]), sg![K1], 122)), "badSignature");
    // Nor by another act.
    let mut e = ending::end(&c, json!([nothing_kept(&mine.0)]), sg![K1], 123);
    e.statement = c.act("end", "member.add", sg![K1], 123).statement;
    c.refuse(c.sign(&e), "malformed");
    out_goes(&mut c, &mine, &K1, 130);
    c.refuse(ends(&c, &[&mine], sg![K1], 140), "badSignature");
    c.answer(sg![mine.0], "member", 150, false);
    c.answer(sg![too.0], "member", 150, true);
    c.write(out, "own-end");

    let (mut c, _) = library("An approver ends two it let in with one entry", json!({}));
    comes_in(&mut c, &mine, &K1, 100);
    comes_in(&mut c, &too, &K1, 101);
    let env = ends(&c, &[&mine, &too], sg![K1], 120);
    let (me, since) = (c.id(), c.revision());
    c.left(env, &me, &mine.0.id, since);
    c.ended.push((me, too.0.id.clone(), since));
    c.members.retain(|id| *id != too.0.id);
    c.write(out, "own-end-two");

    // Dated in time, and recorded when the grant was over.
    let (mut c, home) = library("An approver whose grant is over ends nobody", json!({}));
    comes_in(&mut c, &mine, &K1, 100);
    let late = ends(&c, &[&mine], sg![K1], 7_100);
    c.receipts.push(c.receipt(&home, &late, 7_201));
    c.refuse(late, "badSignature");
    c.refuse(ends(&c, &[&mine], sg![K1], 7_201), "badSignature");
    // At the place of the owner's next change it is no fork.
    let same = c.law.clone();
    c.amend(&same, sg![A], 7_250);
    // Its own terms ended before that.
    c.members.retain(|id| *id != mine.0.id);
    c.write(out, "own-end-too-late");

    let (mut c, _) = library("An owner gave the member a later end", json!({}));
    comes_in(&mut c, &mine, &K1, 100);
    let mut e = c.act("admit", "member.access", sg![A], 110);
    e.fields["access"] = json!([{"member": mine.0.id, "expires": ts(90_000), "shares": []}]);
    let env = c.sign(&e);
    c.accept(env);
    c.refuse(ends(&c, &[&mine], sg![K1], 120), "badSignature");
    c.one_reader = Some("access");
    c.write(out, "own-end-renewed-by-an-owner");

    let (mut c, _) = library("A law that keeps the act for the amend level by name", json!({}));
    comes_in(&mut c, &mine, &K1, 100);
    let mut l = c.next(json!({}));
    l["levels"]["member.remove"] = json!("amend");
    c.amend(&l, sg![A], 110);
    c.refuse(ends(&c, &[&mine], sg![K1], 120), "badSignature");
    c.write(out, "own-end-kept-by-the-law");

    // The grant stands as it was, and gives nothing at that level.
    let (mut c, _) = library("A law that keeps letting members in for the amend level", json!({}));
    comes_in(&mut c, &mine, &K1, 100);
    let mut l = c.next(json!({}));
    l["levels"]["member.add"] = json!("amend");
    c.amend(&l, sg![A], 110);
    c.refuse(ends(&c, &[&mine], sg![K1], 120), "badSignature");
    c.write(out, "own-end-when-letting-in-is-kept");

    let (mut c, _) = library("An approver's end signed before another change of law", json!({}));
    comes_in(&mut c, &mine, &K1, 100);
    let before = ending::end(&c, json!([nothing_kept(&mine.0)]), sg![K1], 120).statement;
    let same = c.law.clone();
    c.amend(&same, sg![A], 110);
    let mut e = ending::end(&c, json!([nothing_kept(&mine.0)]), sg![K1], 120);
    e.statement = before;
    c.refuse(c.sign(&e), "malformed");
    out_goes_at(&mut c, &mine, 130);
    c.write(out, "own-end-signed-before-a-change");

    // As a change of law leaves the grant, it goes on; the member's key gets a second part in the law.
    let hands = |more: Value| with(&grant("hands", more, &["publish"]), json!({"reach": "sensitive"}));
    for (name, title, part) in [
        ("own-end-with-a-grant", "The member holds another grant", 0),
        ("own-end-with-a-share", "The member holds another grant with others", 1),
        ("own-end-in-a-rule", "A rule of the library names the member", 2),
        ("own-end-in-an-apps-rule", "A rule of an account the library owns names the member", 3),
        ("own-end-with-an-apps-grant", "The member holds a grant of an account the library owns", 4),
    ] {
        let (mut c, _) = library(title, json!({}));
        comes_in(&mut c, &mine, &K1, 100);
        comes_in(&mut c, &too, &K1, 101);
        let me = key(&mine.0);
        let mut l = c.next(json!({}));
        match part {
            0 => l["grants"].as_array_mut().unwrap().push(hands(me)),
            1 => l["grants"].as_array_mut().unwrap().push(hands(at_least(1, &[key(&*A), me]))),
            2 => l["veto"] = me,
            _ => {
                let mut app = with(&law(key(&*A)), json!({"amend": account(&c.id(), "amend")}));
                if part == 3 {
                    app["veto"] = me;
                } else {
                    app["grants"] = json!([hands(me)]);
                }
                let id = account_of(&app, "notes");
                l["grants"].as_array_mut().unwrap().push(grant("app", account(&id, "use"), &["publish"]));
                super::going::founds(&mut c, &l, &id, &app, vec![], 110);
            }
        }
        if part < 3 {
            c.amend(&l, sg![A], 110);
        }
        c.refuse(ends(&c, &[&mine], sg![K1], 120), "badSignature");
        out_goes_at(&mut c, &too, 130);
        c.write(out, name);
    }
    more_than_a_member(out);
    beside_an_owner(out);
    one_that_writes(out);
    asked_of_a_rule(out);
}

/// It came in one revision before the one in force.
fn out_goes_at(c: &mut Case, who: &Guest, at: i64) {
    let env = ends(c, &[who], sg![K1], at);
    let (me, since) = (c.id(), c.revision() - 1);
    c.left(env, &me, &who.0.id, since);
}

/// What a member wrote is kept only as far as the entry says, so an owner ends one that could write.
fn one_that_writes(out: &mut Out) {
    use super::epochs::{epoch_key, sealed, NS};
    let mut c = super::records::Records::new("An approver ends a member that only reads, and none that writes", OWN, json!([super::records::card()])).c;
    let acts = ["accept", "propose", "read", "write"].map(|act| format!("{NS}.{act}"));
    let acts = [&["member.access".to_owned(), "member.add".to_owned()][..], &acts].concat();
    let mut l = c.next(json!({}));
    l["grants"].as_array_mut().unwrap().push(
        json!({"id": "first", "holder": key(&*K1), "acts": acts, "passOn": true, "reach": "sensitive", "since": 0}));
    c.amend_with(&l, vec![descriptor(&*K1, "First")], sg![A], 100);
    let who = ["reads", "suggests", "writes", "given more"].map(guest);
    for (guest, access) in who.iter().zip(["read", "propose", "write", "read"]) {
        let seal = sealed(&c, NS, 1, &guest.0.id, &guest.1.point, epoch_key(1, false));
        let terms = json!({"records": [{"namespace": NS, "access": access}], "expires": ts(9_000)});
        let mut e = c.act("admit", "member.add", sg![K1], 110);
        e.fields["members"] = json!([{"request": request(&c.id(), &guest.0, &guest.1, "agent", terms.clone(), "Agent", None),
            "terms": terms, "shares": [{"namespace": NS, "epoch": 1, "seals": {guest.0.id.clone(): seal}}]}]);
        let env = c.sign(&e);
        c.admitted(env, &guest.0);
    }
    let mut e = c.act("admit", "member.access", sg![K1], 120);
    e.fields["access"] = json!([{"member": who[3].0.id, "records": [{"namespace": NS, "access": "propose"}], "shares": []}]);
    let env = c.sign(&e);
    c.accept(env);
    for guest in &who[1..] {
        c.refuse(ends(&c, &[guest], sg![K1], 130), "badSignature");
    }
    c.refuse(ends(&c, &[&who[0], &who[1]], sg![K1], 130), "badSignature");
    out_goes(&mut c, &who[0], &K1, 140);
    // The section's key is the one it was. The owner ends the others.
    for guest in &who[1..] {
        out_goes(&mut c, guest, &A, 150);
    }
    c.one_reader = Some("recordsUnderAGrant");
    c.write(out, "own-end-of-a-reader");
}

/// Such an end and an owner's change at one place are a fork like any other.
fn beside_an_owner(out: &mut Out) {
    let mine = guest("mine");
    let sides = |title| {
        let (mut c, _) = library(title, json!({}));
        comes_in(&mut c, &mine, &K1, 100);
        let (mut one, mut other) = (c.clone(), c.clone());
        let same = one.law.clone();
        one.amend(&same, sg![A], 120);
        out_goes(&mut other, &mine, &K1, 110);
        (c, one, other)
    };
    let (c, one, other) = sides("An owner's change beside an approver's end");
    c.forks(&[&one, &other], out, "own-end-fork");
    let (_, mut one, other) = sides("An owner goes on without an approver's end");
    let settle = one.sign(&one.settling(5, sg![A], 130));
    let same = one.law.clone();
    one.installed(settle, &same);
    one.beside(&[&other]).write(out, "own-end-fork-settled");
}

/// The approver's grant is open only while a rule says so, which is asked about letting members in.
fn asked_of_a_rule(out: &mut Out) {
    let mine = guest("mine");
    let office = json!({"rule": digest(&hours()), "with": {"from": "9h", "offset": "0h", "to": "9h30m"}});
    let (mut c, _) = with_first("The approver's grant is open at some hours only", json!({}), both(key(&*K1), office.clone()), documents(&[hours()]));
    for at in [3_700, 3_800] {
        let q = with(&office, json!({"account": c.id(), "act": "member.add", "at": T0_SECONDS + at, "says": "yes"}));
        c.engine.push(q);
    }
    let late = with(&office, json!({"account": c.id(), "act": "member.add", "at": T0_SECONDS + 5_500, "says": "no"}));
    c.engine.push(late);
    for (act, at, says) in [("member", 3_700, "yes"), ("member", 3_800, "yes"), ("member.remove", 5_500, "no"), ("member.remove", 3_800, "yes")] {
        c.engine.push(with(&office, json!({"account": c.id(), "act": act, "at": T0_SECONDS + at, "says": says})));
    }
    comes_in(&mut c, &mine, &K1, 3_700);
    c.refuse(ends(&c, &[&mine], sg![K1], 5_500), "badSignature");
    out_goes(&mut c, &mine, &K1, 3_800);
    c.write(out, "own-end-by-a-rule");

    // B holds the grant without a rule, and lets the member in. K1 holds it by a rule nobody here runs.
    let either = json!({"either": [key(&*B), both(key(&*K1), unknown())]});
    let (mut c, _) = with_first("The approver's grant turns on a rule this reader cannot run", json!({}), either, documents(&[foreign()]));
    c.timed.push(B.id.clone());
    comes_in(&mut c, &mine, &B, 100);
    c.refuse(ends(&c, &[&mine], sg![K2], 110), "badSignature");
    c.stops = Some((ends(&c, &[&mine], sg![K1], 120), "newerFormat"));
    c.write(out, "own-end-by-an-unknown-rule");
}


/// What the law says of the member beside its membership, now or once a change that waits is in force.
fn more_than_a_member(out: &mut Out) {
    let (mine, too) = (guest("mine"), guest("mine too"));
    let own = |c: &Case, fields: Value| {
        let mut l = c.next(json!({}));
        l["grants"].as_array_mut().unwrap().iter_mut().filter(|g| g["id"] == json!(mine.0.id)).for_each(|g| *g = with(g, fields.clone()));
        l
    };
    for (name, title, fields, may) in [
        ("own-end-with-another-act", "The member's own grant lists another act", json!({"acts": ["member", "publish"]}), false),
        ("own-end-held-with-others", "The member's own grant can be held by another key", json!({"holder": at_least(1, &[key(&*A), key(&mine.0)])}), false),
        ("own-end-with-record-acts", "The member's own grant limits its records", json!({"acts": ["member", "notes.read"]}), true),
    ] {
        let (mut c, _) = library(title, json!({}));
        comes_in(&mut c, &mine, &K1, 100);
        comes_in(&mut c, &too, &K1, 101);
        let l = own(&c, fields);
        c.amend(&l, sg![A], 110);
        if may {
            let env = ends(&c, &[&mine], sg![K1], 120);
            // A grant written anew dates from the change.
            let (me, since) = (c.id(), c.revision());
            c.left(env, &me, &mine.0.id, since);
        } else {
            c.refuse(ends(&c, &[&mine], sg![K1], 120), "badSignature");
        }
        out_goes_at(&mut c, &too, 130);
        c.write(out, name);
    }

    for (name, title, part) in [
        ("own-end-before-a-grant", "A change that waits gives the member a grant", 0),
        ("own-end-before-a-rule", "A change that waits names the member in a rule", 1),
        ("own-end-while-nobody-comes-in", "A law whose changes wait lets nobody in, and an approver still ends", 2),
    ] {
        let (mut c, home) = library(title, json!({}));
        comes_in(&mut c, &mine, &K1, 100);
        let slow = c.next(json!({"amendDelay": 100}));
        c.amend(&slow, sg![A], 105);
        if part == 2 {
            out_goes_at(&mut c, &mine, 120);
            c.write(out, name);
            continue;
        }
        let mut wanted = c.next(json!({}));
        if part == 0 {
            wanted["grants"].as_array_mut().unwrap().push(with(&grant("hands", key(&mine.0), &["publish"]), json!({"reach": "sensitive"})));
        } else {
            wanted["veto"] = key(&mine.0);
        }
        let p = c.sign(&c.change("propose", &wanted, sg![A], 110));
        c.accept(p.clone());
        c.receipts.push(c.receipt(&home, &p, 110));
        c.waiting.push(sha(&body_of(&p)));
        out_goes_at(&mut c, &mine, 120);
        let env = c.enact(&p, 210);
        c.installed(env, &wanted);
        if part == 0 {
            c.ended.push((c.id(), "hands".into(), c.revision()));
        }
        c.answer(sg![mine.0], "publish", 240, false);
        c.write(out, name);
    }
}
