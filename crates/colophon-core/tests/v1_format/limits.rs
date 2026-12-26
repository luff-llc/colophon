//! How much a library takes in: in a day, and over its life.

use super::epochs::{adds, epoch_in, plain};
use super::*;

const DAY: i64 = 86_400;

pub fn cases(out: &mut Out) {
    keys_without_end(out);
    a_day_of_a_key(out);
    an_enactment_on_a_full_day(out);
    a_day_of_a_library(out);
    a_day_of_own_sessions(out);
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

/// A member ends its own sessions, which every reader keeps for good, whatever the law says.
fn a_day_of_own_sessions(out: &mut Out) {
    const OWN: &str = "A member ends its own sessions at most twice within 24 hours, and only while a quarter of the library's day is not used. Signers the law lets end sessions are not held to this.";
    let setup = |title, day| {
        let mut c = founded_with(title, OWN, day, day);
        let mut l = c.next(json!({}));
        l["grants"].as_array_mut().unwrap().push(member_grant(&AGENT_K));
        let mut e = c.change("amend", &l, sg![A], 60);
        e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
        let env = c.sign(&e);
        c.installed(env, &l);
        c.members.push(AGENT_K.id.clone());
        c
    };
    let ends = |c: &Case, by: &dyn Signer, at: i64| plain(c, "endSessions", json!({"member": AGENT_K.id}), &[by], at);
    let mut c = setup("A member ends its own sessions twice a day", 64);
    c.accept(ends(&c, &*AGENT_K, 70));
    c.accept(ends(&c, &*AGENT_K, 80));
    c.refuse(ends(&c, &*AGENT_K, 90), "malformed");
    c.accept(ends(&c, &*A, 90));
    c.accept(ends(&c, &*A, 91));
    c.refuse(ends(&c, &*AGENT_K, 69 + DAY), "malformed");
    // The first of them is a day old.
    c.accept(ends(&c, &*AGENT_K, 70 + DAY));
    c.refuse(ends(&c, &*AGENT_K, 71 + DAY), "malformed");
    c.write(out, "own-sessions-twice-a-day");
    let mut c = setup("A member's own sessions on a day that is a quarter full", 64);
    for n in 0..14 {
        passes(&mut c, sg![A], 61 + n);
    }
    let mut full = c.clone();
    c.accept(ends(&c, &*AGENT_K, 80));
    c.refuse(ends(&c, &*AGENT_K, 81), "malformed");
    c.write(out, "own-sessions-in-the-last-place");
    full.title = "A member's own sessions past a quarter of the day";
    passes(&mut full, sg![A], 79);
    full.refuse(ends(&full, &*AGENT_K, 80), "malformed");
    full.accept(ends(&full, &*A, 80));
    full.write(out, "own-sessions-past-a-quarter");
}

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
    let rule = "A library starts with one entry that names one to 64 keys and what each may do. As many keys with control as threshold says sign it, no other signs it, and every key but the first signer proves in its additions that it is held. Keys count one for one, one key with approve lets members in, and no other way of counting is in this version. addThreshold is 1. What it says of the library's policy stays for good, each number within its range. A field or a word this version does not have asks for a newer reader, and so does the marker of a later format, whatever else the entry holds. One dated more than 60 seconds ahead of the reader's clock is held.";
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
        ("/keyring/policy/memberRule", json!("control"), "newerFormat"),
        ("/keyring/policy/primaryHome", json!(B.id), "malformed"),
        ("/keyring/countBy", json!("hands"), "newerFormat"),
        ("/keyring/countBy", json!("holders"), "newerFormat"),
        ("/keyring/threshold", json!(0), "malformed"),
        ("/keyring/threshold", json!(2), "malformed"),
        ("/keyring/addThreshold", json!(0), "malformed"),
        ("/keyring/addThreshold", json!(2), "malformed"),
        ("/namespaces", json!(["notes", "reading"]), "ok"),
        ("/namespaces", json!(["reading", "notes"]), "malformed"),
        ("/namespaces", json!(["notes", "notes"]), "malformed"),
        ("/namespaces", json!(["Notes"]), "malformed"),
        ("/namespaces", json!(["colophon.notes"]), "malformed"),
        ("/namespaces", json!([1]), "malformed"),
        ("/namespaces", json!([".."]), "malformed"),
        ("/namespaces", json!(["notes."]), "malformed"),
        ("/namespaces", json!([".notes"]), "malformed"),
        ("/namespaces", json!(["a..b"]), "malformed"),
        ("/namespaces", json!(["_notes"]), "malformed"),
        ("/namespaces", json!(["a_.b"]), "malformed"),
        ("/namespaces", json!(["a_"]), "malformed"),
        ("/namespaces", json!(["a__b"]), "malformed"),
        ("/namespaces", json!(["0", "a_b.c0", "n".repeat(128)]), "ok"),
        ("/namespaces", json!(["n".repeat(129)]), "malformed"),
        ("/label", json!(NOT_SHOWN[0]), "malformed"),
        ("/label", json!(NOT_SHOWN[1]), "malformed"),
        ("/label", json!(NOT_SHOWN[2]), "malformed"),
        ("/label", json!(NOT_SHOWN[3]), "malformed"),
        ("/label", json!(NOT_SHOWN[4]), "malformed"),
        ("/label", json!(NOT_SHOWN[5]), "malformed"),
        ("/label", json!("Ada\u{2019}s \u{1f4d6}\u{fe0f}"), "ok"),
        ("/namespaces", (10..74).map(|n| format!("n{n}")).collect(), "ok"),
        ("/namespaces", (10..75).map(|n| format!("n{n}")).collect(), "malformed"),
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
        ("a slot whose label shows nothing", json!([with(&slot, json!({"label": NOT_SHOWN[5]}))])),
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
    add("an empty label, and a field more", &body, &*A, "newerFormat");
    for lacks in ["label", "namespaces"] {
        let mut body = with(&good, json!({"note": "more"}));
        body.as_object_mut().unwrap().remove(lacks);
        add(&format!("no {lacks}, and a field more"), &body, &*A, "newerFormat");
    }
    let later = json!({"protocol": "colophon/authority/7", "seq": 1, "starts": "otherwise"});
    add("a later format that starts otherwise", &later, &*A, "newerFormat");
    let mut body = good.clone();
    body["keyring"]["controllers"][0]["roles"] = json!(["approve"]);
    add("no key has control", &body, &*A, "malformed");
    with_several(&mut cases);
    pretty(&json!({"rule": rule, "now": ts(now), "cases": cases}))
}

/// First entries over more than one key.
fn with_several(cases: &mut Vec<Value>) {
    use super::founding::{first_body, ring_of};
    const BOTH: &[&str] = &["approve", "control"];
    let (kit, phone) = (passkey_kit(), passkey());
    // Every signature over the body: who signs first, who signs with it, and the proofs.
    let entry = |body: &Value, signers: &[&dyn Signer], proofs: &[&dyn Signer]| {
        seal(body, signers[0], Opt { cos: &signers[1..], adds: proofs, origin: None })
    };
    let mut add = |why: &str, entry: Value, expect: &str| cases.push(json!({"why": why, "entry": entry, "expect": expect}));
    let raw = |ring: Kr| ring_of(&[(&*A, "Owner", BOTH), (&*B, "Second owner", BOTH), (&*K1, "Recovery kit", &["recover"])], ring);
    let ring = raw(Kr { rt: 1, ..Kr::default() });
    let body = first_body(&ring, &[], &*A);
    let edit = |at: &str, v: Value| {
        let mut body = body.clone();
        *body.pointer_mut(at).unwrap() = v;
        body
    };
    let good = entry(&body, sg![A], sg![B, K1]);
    add("two owners and a recovery kit", good.clone(), "ok");
    add("no key but the first proves that it is held", entry(&body, sg![A], &[]), "badSignature");
    add("one key does not prove that it is held", entry(&body, sg![A], sg![B]), "badSignature");
    let mut other = good.clone();
    let at = other["additions"].as_array().unwrap().iter().position(|i| i["signer"] == json!(K1.id)).unwrap();
    other["additions"][at]["signature"] = K2.sig_item(&canonical(&body), None, PLAIN)["signature"].clone();
    add("another key made the proof", other, "badSignature");
    let mut turned = good.clone();
    turned["additions"].as_array_mut().unwrap().reverse();
    add("the proofs are not in rising order", turned, "malformed");
    let proven = good["additions"].as_array().unwrap();
    let twice = with(&good, json!({"additions": [proven[0], proven[0], proven[1]]}));
    add("one key proves twice", twice, "malformed");
    add("a proof of a key the library does not have", entry(&body, sg![A], sg![B, K1, K2]), "badSignature");
    add("who signs first proves it too", entry(&body, sg![A], sg![A, B, K1]), "malformed");
    add("both owners sign", entry(&body, sg![A, B], sg![B, K1]), "ok");
    add("an owner who signs too has no proof", entry(&body, sg![A, B], sg![K1]), "badSignature");
    add("the recovery kit signs too", entry(&body, sg![A, K1], sg![B, K1]), "badSignature");
    add("the recovery kit signs first", entry(&first_body(&ring, &[], &*K1), sg![K1, A], sg![A, B]), "badSignature");
    add("a key from elsewhere signs too", entry(&body, sg![A, K2], sg![B, K1]), "badSignature");

    let keys = ring["controllers"].as_array().unwrap();
    let every = |keys: Value| entry(&edit("/keyring/controllers", keys), sg![A], sg![B, K1]);
    add("a key is there twice", every(json!([keys[0], keys[0], keys[1], keys[2]])), "malformed");
    add("the keys are not in rising order", every(json!([keys[1], keys[0], keys[2]])), "malformed");
    let of_a = keys.iter().position(|k| cid(k) == A.id).unwrap();
    let mut shared = body.clone();
    let of_b = keys.iter().position(|k| cid(k) == B.id).unwrap();
    shared["keyring"]["controllers"][of_b]["key"]["agreement"] = keys[of_a]["key"]["agreement"].clone();
    add("two keys share a point", entry(&shared, sg![A], sg![B, K1]), "malformed");
    let mut later = body.clone();
    later["keyring"]["controllers"][of_b]["key"] = json!({"form": "lattice", "signing": b64(&B.point), "more": 1});
    let slots = later["keyring"]["slots"].as_array_mut().unwrap();
    slots.retain(|s| s["controllers"] != json!([B.id]));
    add("a key of a form nobody knows", entry(&later, sg![A], sg![B, K1]), "newerFormat");
    // Another algorithm has other points and other signatures, so nothing else is looked at first.
    for (why, key) in [
        ("with points of another length", json!({"form": "lattice", "signing": "AA=="})),
        ("with no signing point", json!({"form": "lattice", "public": {"seed": [1]}})),
    ] {
        later["keyring"]["controllers"][of_b]["key"] = key;
        add(&format!("a key of a form nobody knows, {why}"), entry(&later, sg![A], sg![K1]), "newerFormat");
    }
    later["keyring"]["controllers"][of_b]["key"] = json!({"form": 7, "signing": b64(&B.point)});
    add("a key whose form is no text", entry(&later, sg![A], sg![B, K1]), "malformed");
    for field in ["label", "holder"] {
        let mut shown = body.clone();
        shown["keyring"]["controllers"][of_b][field] = json!(NOT_SHOWN[2]);
        add(&format!("the {field} of a key turns the writing"), entry(&shown, sg![A], sg![B, K1]), "malformed");
    }
    let mut signs = body.clone();
    signs["keyring"]["controllers"][of_b]["roles"] = json!(["sign"]);
    signs["keyring"]["controllers"][of_b]["audiences"] = json!(["https://a.example"]);
    signs["keyring"]["slots"].as_array_mut().unwrap().retain(|s| s["controllers"] != json!([B.id]));
    add("a key that signs calls alone", entry(&signs, sg![A], sg![B, K1]), "malformed");
    let mut held = body.clone();
    held["keyring"]["controllers"][of_b]["holder"] = json!("me");
    add("a key says who holds it, which counts for nothing", entry(&held, sg![A], sg![B, K1]), "ok");
    let counted = first_body(&with(&held["keyring"], json!({"countBy": "holders"})), &[], &*A);
    add("people count, not keys", entry(&counted, sg![A], sg![B, K1]), "newerFormat");

    for (why, field, n, expect) in [
        ("both owners must agree, and one signs", "threshold", 2, "badSignature"),
        ("three must agree, and two have control", "threshold", 3, "malformed"),
        ("nobody recovers it, though a key may", "recoverThreshold", 0, "malformed"),
        ("two must recover it, and one may", "recoverThreshold", 2, "malformed"),
    ] {
        add(why, entry(&edit(&format!("/keyring/{field}"), json!(n)), sg![A], sg![B, K1]), expect);
    }
    let two = edit("/keyring/threshold", json!(2));
    add("both owners must agree, and both sign", entry(&two, sg![A, B], sg![B, K1]), "ok");
    add("both must agree, and one signs with the kit", entry(&two, sg![A, K1], sg![B, K1]), "badSignature");
    let adds = with(&two["keyring"], json!({"addThreshold": 2}));
    add("both must agree to add a key", entry(&first_body(&adds, &[], &*A), sg![A, B], sg![B, K1]), "malformed");

    // Passkeys: who signs has its user verified, and a proof takes their presence unless the key asks for more.
    let quick = |asked: bool, by: u8, proof: u8| {
        let mut ring = ring_of(&[(&phone, "Owner", BOTH), (&kit, "Recovery kit", &["recover"])], Kr { rt: 1, ..Kr::default() });
        if !asked {
            ring["controllers"].as_array_mut().unwrap().iter_mut().for_each(|k| drop(k.as_object_mut().unwrap().remove("verification")));
        }
        let raw = canonical(&first_body(&ring, &[], &phone));
        let first = phone.sig_item(&raw, None, by);
        let proof = kit.sig_item(&raw, Some("https://keys.id.example"), proof);
        json!({"body": b64(&raw), "signature": first["signature"], "assertion": first["assertion"], "additions": [proof]})
    };
    add("passkeys, their users verified", quick(true, PLAIN, PLAIN), "ok");
    add("a passkey that asks for its user proves with presence alone", quick(true, PLAIN, PRESENT), "badSignature");
    add("a passkey proves with its user present", quick(false, PLAIN, PRESENT), "ok");
    add("a passkey signs with its user present alone", quick(false, PRESENT, PLAIN), "badSignature");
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
