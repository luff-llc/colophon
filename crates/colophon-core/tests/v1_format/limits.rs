//! How much a library takes in: in a day, and over its life.

use super::epochs::{adds, epoch_in, plain};
use super::*;

const DAY: i64 = 86_400;

pub fn cases(out: &mut Out) {
    keys_without_end(out);
    a_day_of_a_key(out);
    an_enactment_on_a_full_day(out);
    a_day_of_a_library(out);
    a_day_a_device_fills(out);
    a_day_while_changes_wait(out);
    a_second_home_ends_in_the_wait(out);
}

fn founded_with(title: &'static str, rule: &'static str, signer: u64, account: u64) -> Case {
    let rate = |entries: u64, bytes: u64| json!({"entries": entries, "bytes": bytes});
    let rates = json!({"signer": rate(signer, 4_194_304), "account": rate(account, 16_777_216)});
    let ring = Kr { policy: Some(policy_with(&[("rate", rates)])), ..Kr::default() };
    let mut c = Case::founded(title, rule, &A, &["approve", "control"], ring);
    c.now = 3 * DAY;
    c
}

fn keys_without_end(out: &mut Out) {
    let mut c = founded_with(
        "A library whose only key was replaced seventy times",
        "How many keys a library has had is never a reason to refuse the next one.",
        1_024,
        4_096,
    );
    let mut last = A.clone();
    for n in 0..70 {
        let new = derived(&format!("v1/again/{n}"));
        let l = c.next(json!({"use": key(&new), "sensitive": key(&new), "amend": key(&new)}));
        c.amend_with(&l, vec![descriptor(&new, "Next")], sg![last, new], 60 + n);
        last = new;
    }
    c.answer(sg![last], "publish", 200, true);
    c.answer(sg![A], "publish", 200, false);
    c.write(out, "key-replaced-seventy-times");
}

const DAILY: &str = "In any 24 hours a key signs first at most as many entries, of at most as many bytes in all, as the policy the library was founded with says for a signer. The law entries and renewals of all keys together stay within what it says for the account. One more is malformed; it may be signed again later.";

/// A change of law that says what the law says already.
fn again(c: &Case, signers: &[&dyn Signer], at: i64) -> Value {
    c.sign(&c.change("amend", &c.law.clone(), signers, at))
}
fn passes(c: &mut Case, signers: &[&dyn Signer], at: i64) {
    let env = again(c, signers, at);
    c.installed(env, &c.law.clone());
}

/// Either of two keys changes the law.
fn of_two(c: &mut Case) {
    let either = at_least(1, &[key(&*A), key(&*B)]);
    let l = c.next(json!({"use": either, "sensitive": either, "amend": either}));
    c.amend_with(&l, vec![descriptor(&B, "Other")], sg![A, B], 60);
}

fn a_day_of_a_key(out: &mut Out) {
    let mut c = founded_with("A key signs as many entries as it may in a day", DAILY, 16, 256);
    of_two(&mut c);
    for n in 0..15 {
        passes(&mut c, sg![A], 61 + n);
    }
    c.refuse(again(&c, sg![A], 80), "malformed");
    c.refuse(plain(&c, "namespace.add", adds(epoch_in(&c, "notes", 1)), sg![A], 81), "malformed");
    // Who signs beside another is not counted, and neither is the other key.
    passes(&mut c, sg![B, A], 80);
    c.refuse(again(&c, sg![A], 59 + DAY), "malformed");
    // The first of them is a day old.
    passes(&mut c, sg![A], 60 + DAY);
    c.refuse(again(&c, sg![A], 60 + DAY), "malformed");
    passes(&mut c, sg![A], 61 + DAY);
    c.write(out, "a-day-of-a-key");
}

fn a_day_of_a_library(out: &mut Out) {
    let mut c = founded_with("A library takes as many entries as it may in a day", DAILY, 40, 64);
    of_two(&mut c);
    for n in 0..63 {
        let by: &dyn Signer = if n % 2 == 0 { &*A } else { &*B };
        passes(&mut c, &[by], 61 + n);
    }
    c.refuse(again(&c, sg![B], 130), "malformed");
    // Epoch keys count for their signer alone.
    let made = epoch_in(&c, "notes", 1);
    let check = made["check"].as_str().unwrap().to_owned();
    let env = plain(&c, "namespace.add", adds(made), sg![B], 131);
    c.accept(env);
    c.epochs.insert("notes".into(), vec![check]);
    c.refuse(again(&c, sg![B], 132), "malformed");
    passes(&mut c, sg![B], 60 + DAY);
    c.write(out, "a-day-of-a-library");
}

/// The proposer signs all it may in a day while its change waits.
fn an_enactment_on_a_full_day(out: &mut Out) {
    let mut c = founded_with(
        "A change takes effect on a day that is full",
        "An enactment is not counted in anybody's day. It has one time, so it could not wait for a day with room, and its proposal was counted.",
        16,
        64,
    );
    let home = c.home(&A, 10);
    let slow = c.next(json!({"amendDelay": 100}));
    c.amend(&slow, sg![A], 20);
    let wanted = c.next(json!({"defaultLevel": "use"}));
    let p = c.propose("propose", &wanted, sg![A], 60);
    c.receipts.push(c.receipt(&home, &p, 60));
    for n in c.chain.envs.len()..17 {
        let name = format!("notes{n}");
        let made = epoch_in(&c, &name, 1);
        c.epochs.insert(name, vec![made["check"].as_str().unwrap().to_owned()]);
        let env = plain(&c, "namespace.add", adds(made), sg![A], 70);
        c.accept(env);
    }
    let env = plain(&c, "namespace.add", adds(epoch_in(&c, "more", 1)), sg![A], 70);
    c.refuse(env, "malformed");
    let env = c.enact(&p, 160);
    c.installed(env, &wanted);
    c.write(out, "enactment-on-a-full-day");
}

const SHARED: &str = "No key can fill the library's day and hold off what is done against it. An act, a member let in, a grant given up, a renew and a cancellation while nothing waits may use half of what the policy says for the account; an end and a proposed recovery five eighths; a proposal three quarters; a change of law and a cancellation of what waits all of it. Beyond its part an entry is malformed.";

fn a_day_a_device_fills(out: &mut Out) {
    let mut c = founded_with("A device fills its part of the day and is still taken out", SHARED, 64, 64);
    let home = c.home(&A, 10);
    let mut l = c.next(json!({}));
    l["levels"]["notes.write"] = json!("use");
    l["grants"].as_array_mut().unwrap().push(grant("device", key(&*K1), &["notes.write"]));
    c.amend_with(&l, vec![descriptor(&K1, "Device")], sg![A], 60);
    for n in 0..30 {
        let env = c.sign(&c.act("act", "notes.write", sg![K1], 61 + n));
        c.receipts.push(c.receipt(&home, &env, 61 + n));
        c.accept(env);
    }
    // An owner's own acts are held to the same.
    for by in [&*K1, &*A] {
        let env = c.sign(&c.act("act", "notes.write", &[by], 100));
        c.receipts.push(c.receipt(&home, &env, 100));
        c.refuse(env, "malformed");
    }
    // Nothing waits, so there is nothing to hold off.
    c.refuse(c.sign(&c.act("cancel", "cancel", sg![A], 110)), "malformed");
    let mut without = c.law.clone();
    without["grants"].as_array_mut().unwrap().retain(|g| g["id"] != "device");
    c.amend(&without, sg![A], 111);
    for n in 0..31 {
        passes(&mut c, sg![A], 112 + n);
    }
    c.refuse(again(&c, sg![A], 145), "malformed");
    c.answer(sg![K1], "notes.write", 150, false);
    c.write(out, "a-day-a-device-fills");
}

fn a_day_while_changes_wait(out: &mut Out) {
    let mut c = founded_with("Proposals fill their part of the day and can still be cancelled", SHARED, 64, 64);
    let home = c.home(&A, 10);
    let mut l = c.next(json!({"recovery": key(&*B), "amendDelay": 100, "recoveryDelay": 200}));
    l["levels"]["notes.write"] = json!("use");
    l["levels"]["member.remove"] = json!("sensitive");
    l["grants"].as_array_mut().unwrap().push(grant("device", key(&*K1), &["notes.write"]));
    l["grants"].as_array_mut().unwrap().push(member_grant(&AGENT_K));
    let mut e = c.change("amend", &l, sg![A], 60);
    e.keys = vec![descriptor(&*B, "Recovery"), descriptor(&*K1, "Device")];
    e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.push(AGENT_K.id.clone());
    for n in 0..30 {
        let env = c.sign(&c.act("act", "notes.write", sg![K1], 61 + n));
        c.receipts.push(c.receipt(&home, &env, 61 + n));
        c.accept(env);
    }
    let env = c.sign(&c.act("act", "notes.write", sg![K1], 95));
    c.receipts.push(c.receipt(&home, &env, 95));
    c.refuse(env, "malformed");
    let ends = Entry {
        fields: json!({"removed": [nothing_kept(&AGENT_K)]}),
        ..c.act("end", "member.remove", sg![A], 96)
    };
    let me = c.id();
    c.left(c.sign(&ends), &me, &AGENT_K.id, 2);
    let wanted = c.next(json!({"amendDelay": 90}));
    for n in 0..7 {
        c.propose("proposeRecovery", &wanted, sg![B], 100 + n);
    }
    c.refuse(c.sign(&c.change("proposeRecovery", &wanted, sg![B], 110)), "malformed");
    for n in 0..8 {
        c.propose("propose", &wanted, sg![A], 111 + n);
    }
    c.refuse(c.sign(&c.change("propose", &wanted, sg![A], 120)), "malformed");
    let env = c.sign(&c.act("cancel", "cancel", sg![A], 121));
    c.accept(env);
    c.law["revision"] = json!(c.revision() + 1);
    c.waiting.clear();
    // Nothing waits any more, so there is nothing to hold off.
    c.refuse(c.sign(&c.act("cancel", "cancel", sg![A], 122)), "malformed");
    c.write(out, "a-day-while-changes-wait");
}

/// First entries, and whether a library may start with each.
pub fn founding(format: &Value) -> Vec<u8> {
    let now = 86_400;
    let rule = "A library starts with one entry its first key signs. What it says of the library's policy stays for good, each number within its range. A field or a word this version does not have asks for a newer reader, and so does the marker of a later format, whatever else the entry holds. One dated more than 60 seconds ahead of the reader's clock is held.";
    let mut chain = Chain::new();
    let mut ring = keyring(vec![ctrl(&*A, &["approve", "control"], Some("Owner"), json!({}))], Kr::default());
    ring["slots"][0]["controllers"] = json!([A.id]);
    found(&mut chain, &ring, &A);
    let good = body_json(&chain.envs[0]);
    let mut cases = Vec::new();
    let mut add = |why: &str, body: &Value, signer: &dyn Signer, expect: &str| {
        let raw = canonical(body);
        let entry = json!({"body": b64(&raw), "signature": signer.sig_item(&raw, None, PLAIN)["signature"]});
        cases.push(json!({"why": why, "entry": entry, "expect": expect}));
    };
    let edit = |at: &str, v: Value| {
        let mut body = good.clone();
        let (parent, field) = at.rsplit_once('/').unwrap();
        let parent = body.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        if v.is_null() { drop(parent.remove(field)) } else { drop(parent.insert(field.into(), v)) }
        body
    };
    add("as every case founds one", &good, &*A, "ok");
    add("another key signs", &good, &*B, "badSignature");
    add("dated 60 seconds ahead", &edit("/issued", json!(ts(now + 60))), &*A, "ok");
    add("dated 61 seconds ahead", &edit("/issued", json!(ts(now + 61))), &*A, "held");
    add("dated as 1970 starts", &edit("/issued", json!("1970-01-01T00:00:00Z")), &*A, "ok");
    add("dated before 1970, from when the law counts its seconds", &edit("/issued", json!("1969-12-31T23:59:59.999Z")), &*A, "malformed");
    let ranges = format["founding"]["policy"].as_object().unwrap().iter().map(|(f, r)| (format!("/{f}"), r));
    let rates = format["founding"]["rate"].as_object().unwrap().iter().flat_map(|(who, limits)| {
        limits.as_object().unwrap().iter().map(move |(f, r)| (format!("/rate/{who}/{f}"), r))
    });
    // Sorted here, so that the file is the same however serde_json was built.
    let every: std::collections::BTreeMap<_, _> = ranges.chain(rates).collect();
    for (field, range) in every {
        let [least, most] = [0, 1].map(|i| range[i].as_u64().unwrap());
        let at = format!("/keyring/policy{field}");
        add(&format!("{field} at its least"), &edit(&at, json!(least)), &*A, "ok");
        add(&format!("{field} at its most"), &edit(&at, json!(most)), &*A, "ok");
        add(&format!("{field} above its most"), &edit(&at, json!(most + 1)), &*A, "malformed");
        if least > 0 {
            add(&format!("{field} below its least"), &edit(&at, json!(least - 1)), &*A, "malformed");
        }
        add(&format!("{field} left out"), &edit(&at, json!(null)), &*A, "malformed");
    }
    for (at, v, expect) in [
        ("/label", json!(""), "malformed"),
        ("/label", json!("x".repeat(201)), "malformed"),
        ("/label", json!(null), "malformed"),
        ("/note", json!("more"), "newerFormat"),
        ("/keyring/note", json!("more"), "newerFormat"),
        ("/keyring/policy/note", json!("more"), "newerFormat"),
        ("/keyring/policy/rate/note", json!("more"), "newerFormat"),
        ("/keyring/policy/rate/signer/note", json!("more"), "newerFormat"),
        ("/keyring/policy/history", json!("nobody"), "newerFormat"),
        ("/keyring/policy/history", json!("public"), "ok"),
        ("/keyring/policy/memberRule", json!("two"), "newerFormat"),
        ("/keyring/policy/primaryHome", json!(B.id), "malformed"),
        ("/keyring/countBy", json!("hands"), "newerFormat"),
        ("/keyring/threshold", json!(0), "malformed"),
        ("/keyring/threshold", json!(2), "malformed"),
        ("/keyring/addThreshold", json!(0), "malformed"),
        ("/keyring/recoverThreshold", json!(1), "malformed"),
        ("/keyring/vault/note", json!("more"), "malformed"),
        ("/keyring/vault/agreement", good["keyring"]["vault"]["signing"].clone(), "malformed"),
        ("/keyring/vault/signing", A.descriptor()["signing"].clone(), "malformed"),
        ("/by", json!(B.id), "badSignature"),
        ("/protocol", json!("colophon/authority/7"), "newerFormat"),
        ("/protocol", json!("colophon/authority/10"), "newerFormat"),
        ("/protocol", json!("colophon/authority/07"), "malformed"),
        ("/protocol", json!("colophon/authority/4"), "malformed"),
        ("/protocol", json!("colophon/authority/seven"), "malformed"),
        ("/protocol", json!(7), "malformed"),
    ] {
        add(&format!("{at} is {v}").chars().take(80).collect::<String>(), &edit(at, v), &*A, expect);
    }
    // What a newer version may have added is said first, whatever else is wrong.
    let mut body = good.clone();
    body["keyring"]["controllers"][0]["note"] = json!("more");
    add("a controller has a field more", &body, &*A, "newerFormat");
    let mut body = good.clone();
    body["keyring"]["controllers"][0]["key"]["note"] = json!("more");
    add("a controller's key has a field more", &body, &*A, "newerFormat");
    let mut body = good.clone();
    body["keyring"]["controllers"][0]["roles"].as_array_mut().unwrap().push(json!("zeal"));
    add("a controller has a role nobody knows", &body, &*A, "newerFormat");
    let slot = good["keyring"]["slots"][0].clone();
    for (why, slots) in [
        ("no slot", json!([])),
        ("a slot that is nothing", json!([null])),
        ("a slot of a kind nobody knows", json!([with(&slot, json!({"kind": "written"}))])),
        ("a slot of another key", json!([with(&slot, json!({"controllers": [B.id]}))])),
        ("a slot without a label", json!([with(&slot, json!({"label": ""}))])),
        ("a slot with a field more", json!([with(&slot, json!({"note": "more"}))])),
        ("too many slots", Value::Array(vec![slot.clone(); 257])),
    ] {
        add(why, &edit("/keyring/slots", slots), &*A, "malformed");
    }
    for (why, number) in [("whole", json!(9_007_199_254_740_991_u64)), ("negative", json!(-1))] {
        add(&format!("a field more, a {why} number"), &with(&good, json!({"note": number})), &*A, "newerFormat");
    }
    let mut body = good.clone();
    body["keyring"]["controllers"][0]["key"]["rp"] = json!("a.example");
    add("a raw key has a passkey's field", &body, &*A, "malformed");
    let body = with(&good, json!({"label": "", "note": "more"}));
    add("no label, and a field more", &body, &*A, "newerFormat");
    let later = json!({"protocol": "colophon/authority/7", "seq": 1, "starts": "otherwise"});
    add("a later format that starts otherwise", &later, &*A, "newerFormat");
    pretty(&json!({"rule": rule, "now": ts(now), "cases": cases}))
}

/// The time of another home, of its terms or its member grant, is over before the change is due.
fn a_second_home_ends_in_the_wait(out: &mut Out) {
    const ENDS: i64 = 90;
    let other = derived("v1/other-home");
    let place = grant(&format!("home:{}", other.id), key(&other), &["home.carry", "home.order"]);
    let joins = |c: &Case, by_grant: bool| {
        let mut terms = json!({"serves": ["home"]});
        let mut member = member_grant(&other);
        if by_grant {
            member["expires"] = json!(T0_SECONDS + ENDS);
        } else {
            terms["expires"] = json!(ts(ENDS));
        }
        let service = json!({"endpoints": ["https://other.example/v1"]});
        let agree = derived("v1/other-home/agreement");
        let request = request(&c.id(), &other, &agree, "server", terms.clone(), "Home", Some(service));
        ([place.clone(), member], json!({"request": request, "terms": terms, "shares": []}))
    };
    for (name, by_grant) in [("second-home-over-in-a-wait", false), ("second-homes-grant-over-in-a-wait", true)] {
        let mut c = Case::new(
            "A second home's time ends while a change waits",
            "A wait turns on the ordering home alone. Another home whose time runs out meanwhile holds nothing up, whether the change keeps it or takes it out.",
            &A,
        );
        let (home, mut l, item) = c.homed(&c.law.clone(), json!({"serves": ["home"]}));
        let (grants, theirs) = joins(&c, by_grant);
        l["grants"].as_array_mut().unwrap().extend(grants);
        let mut e = c.change("amend", &l, sg![A], 10);
        e.fields["members"] = json!([item, theirs]);
        let env = c.sign(&e);
        c.installed(env, &l);
        let slow = c.next(json!({"amendDelay": 100}));
        c.amend(&slow, sg![A], 20);
        for (at, keeps) in [(60, true), (162, false)] {
            let mut wanted = c.next(json!({"defaultLevel": if keeps { "sensitive" } else { "amend" }}));
            if !keeps {
                wanted["grants"].as_array_mut().unwrap().retain(|g| !g["id"].as_str().unwrap().contains(&other.id));
            }
            let env = c.propose("propose", &wanted, sg![A], at);
            c.receipts.push(c.receipt(&home, &env, at + 1));
            // The home that does not order the entries recorded it too.
            c.refuse(c.enact_with(&env, &c.receipt(&other, &env, at + 1), at + 101), "malformed");
            c.installed(c.enact(&env, at + 101), &wanted);
        }
        c.members.push(home.id.clone());
        c.write(out, name);
    }
    let mut c = Case::new(
        "A change that waits brings a home whose grant is over by then",
        "Whoever a change lets in is a member by its grant when the change takes effect. Where that grant is over by then the change never does: it waits until it is called off, and nothing else is held up.",
        &A,
    );
    let home = c.home(&A, 10);
    let slow = c.next(json!({"amendDelay": 100}));
    c.amend(&slow, sg![A], 20);
    let (grants, theirs) = joins(&c, true);
    let mut wanted = c.next(json!({}));
    wanted["grants"].as_array_mut().unwrap().extend(grants);
    let mut e = c.change("propose", &wanted, sg![A], 60);
    e.fields["members"] = json!([theirs]);
    let env = c.sign(&e);
    c.receipts.push(c.receipt(&home, &env, 61));
    c.accept(env.clone());
    c.refuse(c.enact(&env, 161), "malformed");
    let next = c.next(json!({"defaultLevel": "sensitive"}));
    let env = c.propose("propose", &next, sg![A], 170);
    c.receipts.push(c.receipt(&home, &env, 171));
    c.installed(c.enact(&env, 271), &next);
    c.write(out, "a-home-over-before-it-is-in");
}
