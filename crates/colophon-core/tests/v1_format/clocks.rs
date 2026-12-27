//! How far ahead a record's clock may be, and which records that is measured from.

use super::closing::{GUEST, GUEST_A};
use super::records::{card, draft, lets_in_until, row, text, Draft, Records, ANN, HELPER, PHONE};
use super::*;

const RULE: &str = "A record's clock is at most 1,024 above the highest one before it that counts in its section. A record counts if someone who is or was a member signed it, it cites the entry that let its writer in or a later one, and it is not itself too far ahead. Whether it is refused, held or has an effect makes no difference, and neither does the order in which records arrive.";

fn titled(id: &str) -> String {
    text(&json!({"id": id, "title": id}))
}
fn shown(id: &str, operation: &str) -> Value {
    row(id, operation, json!({"title": id}))
}

pub fn cases(out: &mut Out) {
    whoever_left(out);
    every_answer(out);
    whoever_may_not_write(out);
    not_counted(out);
    a_record_not_here(out);
}

/// What someone wrote stops having an effect. What others wrote after it goes on.
fn whoever_left(out: &mut Out) {
    for (name, title, by, clocks) in [
        ("clock-of-one-who-left", "Records written after those of a member that is out", &*HELPER, &[1025, 2049][..]),
        ("clock-of-a-suggestion", "Records written after a suggestion of an agent that is out", &*AGENT_K, &[1025][..]),
    ] {
        let mut r = Records::new(title, RULE, json!([card()]));
        let then = Some(r.c.chain.envs.len());
        let old = |by, clock, id: &str| Draft { authority: then, ..draft(by, clock, "card", titled(id)) };
        let before = r.add(&old(&PHONE, 1, "before"), "admitted");
        for clock in clocks {
            r.add(&old(by, *clock, "theirs"), "held:revokedBackdated");
        }
        let last = clocks.last().unwrap();
        let phone = r.add(&old(&PHONE, last + 1, "phone"), "admitted");
        let ann = r.add(&old(&ANN, last + 2, "ann"), "admitted");
        let mut e = r.c.act("end", "member.remove", sg![A], 120);
        e.fields = json!({"removed": [{"member": by.id, "kept": [], "heads": []}]});
        let env = r.c.sign(&e);
        let me = r.c.id();
        r.c.left(env, &me, &by.id, 1);
        // One of theirs that cites its own end has none either, and the next is measured from it too.
        r.add(&Draft { at: Some(125), ..draft(by, last + 1000, "card", titled("after")) }, "refused:revoked");
        let far = r.add(&Draft { at: Some(125), ..draft(&PHONE, last + 2024, "card", titled("on")) }, "admitted");
        r.add(&Draft { at: Some(125), ..draft(&PHONE, last + 2024 + 1025, "card", titled("too far")) }, "refused:clockJump");
        r.done(out, name, json!({"card": [shown("ann", &ann), shown("before", &before), shown("on", &far), shown("phone", &phone)]}), 0);
    }
}

/// Each step is 1,000 above the one before it, so a step that didn't count would leave all after it too far ahead.
fn every_answer(out: &mut Out) {
    let mut r = Records::new("A record counts whatever is said of it", RULE, json!([card()]));
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "agent", "write", 95, json!({"expires": ts(150)}));
    let held = r.c.chain.envs.len();
    let mut clock = 0;
    let mut next = || {
        clock += 1000;
        clock
    };
    r.add(&Draft { at: Some(151), ..draft(&GUEST, next(), "card", titled("late")) }, "refused:expired");
    r.add(&Draft { level: "write", ..draft(&AGENT_K, next(), "card", titled("level")) }, "refused:notGranted");
    r.add(&Draft { authority: Some(held + 1), ..draft(&PHONE, next(), "card", titled("ahead")) }, "held:authorityBehind");
    r.add(&Draft { epoch: 2, ..draft(&PHONE, next(), "card", titled("epoch")) }, "refused:wrongEpoch");
    r.add(&draft(&PHONE, next(), "card", r#"{"id":"a","title":"\u0041"}"#), "refused:invalidPayload");
    r.add(&Draft { header: json!({"later": 1}), ..draft(&PHONE, next(), "card", titled("later")) }, "newerFormat");
    let last = r.write(&ANN, next(), "card", json!({"id": "last", "title": "last"}));
    r.done(out, "clock-whatever-is-said", json!({"card": [shown("last", &last)]}), 0);

    let mut r = Records::new("A record beyond its writer's terms counts too", RULE, json!([card()]));
    r.c.one_reader = Some("terms");
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "agent", "write", 95, json!({"writes": 1}));
    let first = r.write(&GUEST, 1000, "card", json!({"id": "first", "title": "first"}));
    r.add(&draft(&GUEST, 2000, "card", titled("second")), "refused:budgetSpent");
    let last = r.write(&ANN, 3000, "card", json!({"id": "last", "title": "last"}));
    r.done(out, "clock-beyond-its-terms", json!({"card": [shown("first", &first), shown("last", &last)]}), 0);
}

/// The library's home and a member with nothing of the section have no say in it, and their records
/// count. So do those of whom the last entry lets in, also where that entry comes after them.
fn whoever_may_not_write(out: &mut Out) {
    let mut r = Records::new("The records of a home, and of a member that may not write there, count too", RULE, json!([card()]));
    let (home, l, item) = r.c.homed(&r.c.next(json!({})), json!({"serves": ["home"]}));
    let mut e = r.c.change("amend", &l, sg![A], 91);
    e.fields["members"] = json!([item]);
    let env = r.c.sign(&e);
    r.c.installed(env, &l);
    r.c.members.push(home.id.clone());
    let terms = json!({"services": [{"audience": AUD, "purposes": ["task.read"]}]});
    let caller = derived("v1/records/caller");
    let asks = request(&r.c.id(), &caller, &derived("v1/records/caller/agreement"), "agent", terms.clone(), "Caller", None);
    let mut e = r.c.act("admit", "member.add", sg![A], 92);
    e.fields["members"] = json!([{"request": asks, "terms": terms, "shares": []}]);
    let env = r.c.sign(&e);
    r.c.admitted(env, &caller);
    let known = Some(r.c.chain.envs.len());
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "agent", "write", 95, json!({}));
    r.add(&draft(&home, 1000, "card", titled("home")), "refused:notGranted");
    r.add(&draft(&caller, 2000, "card", titled("caller")), "refused:notGranted");
    let guest = r.write(&GUEST, 3000, "card", json!({"id": "guest", "title": "guest"}));
    let last = r.add(&Draft { authority: known, ..draft(&PHONE, 4000, "card", titled("last")) }, "admitted");
    r.done(out, "clock-of-who-may-not-write", json!({"card": [shown("guest", &guest), shown("last", &last)]}), 0);
}

fn not_counted(out: &mut Out) {
    let mut r = Records::new("What no clock is measured from", RULE, json!([card()]));
    let before = Some(r.c.chain.envs.len());
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "device", "write", 95, json!({}));
    let stranger = derived("v1/records/stranger");
    r.add(&draft(&stranger, 1000, "card", titled("stranger")), "refused:notGranted");
    r.add(&Draft { authority: before, ..draft(&GUEST, 1001, "card", titled("before it was in")) }, "refused:notGranted");
    r.forged(&draft(&ANN, 1002, "card", titled("forged")));
    r.add(&draft(&PHONE, 1500, "card", titled("on those")), "refused:clockJump");
    // Nor from one that is too far ahead itself.
    r.add(&draft(&PHONE, 2000, "card", titled("on that")), "refused:clockJump");
    let first = r.write(&GUEST, 1, "card", json!({"id": "first", "title": "first"}));
    let most = r.write(&ANN, 2, "card", json!({"id": "most", "title": "most"}));
    r.done(out, "clock-not-counted", json!({"card": [shown("first", &first), shown("most", &most)]}), 0);
}

/// Two readers of one section, of whom one lacks a record. Once it has it, they say the same.
fn a_record_not_here(out: &mut Out) {
    for (name, title, whole) in [
        ("clock-record-missing", "Records after one that is not here yet", false),
        ("clock-record-arrived", "The same once it is here", true),
    ] {
        let mut r = Records::new(title, RULE, json!([card()]));
        let says = if whole { "admitted" } else { "refused:clockJump" };
        let later = r.add(&draft(&ANN, 2000, "card", titled("later")), says);
        let latest = r.add(&draft(&PHONE, 2001, "card", titled("latest")), says);
        let mut rows = vec![shown("first", &r.write(&PHONE, 1, "card", json!({"id": "first", "title": "first"})))];
        if whole {
            rows.push(shown("later", &later));
            rows.push(shown("latest", &latest));
            rows.push(shown("missing", &r.write(&HELPER, 1000, "card", json!({"id": "missing", "title": "missing"}))));
            rows.sort_by_key(|row| row["id"].as_str().unwrap().to_owned());
        }
        r.done(out, name, json!({"card": rows}), 0);
    }
}
