//! How a library starts, and entries a reader is given in an unusual way.

use super::epochs::{adds, epoch_in, epoch_key, plain, sealed};
use super::*;

pub fn cases(out: &mut Out) {
    recovers(out);
    with_a_kit(out);
    with_a_second_owner(out);
    by_two_together(out);
    with_an_approver(out);
    with_passkeys(out);
    with_sections(out);
    before_any_change(out);
    given_twice(out);
    named_like_code(out);
    waits_need_a_home(out);
    not_unicode(out);
    nested(out);
}

/// Who a library is founded with: a key, what it is called, and its roles.
type Founder<'a> = (&'a dyn Signer, &'a str, &'a [&'a str]);

/// The keys a library is founded with, each with its own way into the vault, as the apps make them.
pub(super) fn ring_of(founders: &[Founder], ring: Kr) -> Value {
    let controllers = founders.iter().map(|(k, label, roles)| {
        let asked = if k.is_authenticator() { json!({"verification": true}) } else { json!({}) };
        ctrl(*k, roles, Some(label), asked)
    });
    let mut ring = keyring(controllers.collect(), ring);
    let sealed = ring["slots"][0].clone();
    let slots = founders.iter().map(|(k, label, _)| {
        let named = json!({"controllers": [k.id()], "label": label});
        if k.is_authenticator() {
            with(&named, json!({"kind": "prf", "salt": b64(&[7; 32]), "box": b64(&[9; 60])}))
        } else {
            with(&sealed, named)
        }
    });
    ring["slots"] = slots.collect();
    ring
}
/// The first entry over these keys and sections, before it is signed.
pub(super) fn first_body(ring: &Value, sections: &[&str], by: &dyn Signer) -> Value {
    json!({"protocol": "colophon/authority/6", "kind": "genesis", "seq": 1, "previous": null, "issued": ts(0),
           "by": by.id(), "label": "Library", "namespaces": sections, "keyring": ring})
}
/// A library founded by `signers`, where every key but the first of them proves that it is held.
fn founded(title: &'static str, rule: &'static str, founders: &[Founder], ring: Kr, sections: &[&str], signers: &[&dyn Signer]) -> Case {
    let ring = ring_of(founders, ring);
    let body = first_body(&ring, sections, signers[0]);
    let others: Vec<&dyn Signer> = founders.iter().map(|(k, ..)| *k).filter(|k| k.id() != signers[0].id()).collect();
    let mut chain = Chain::new();
    chain.envs.push(seal(&body, signers[0], Opt { cos: &signers[1..], adds: &others, origin: None }));
    Case::starting(title, rule, chain, &ring)
}
const OWNER: &[&str] = &["approve", "control", "recover"];
const TOGETHER: &[&str] = &["approve", "control"];

fn agent_comes(c: &Case, by: &dyn Signer, at: i64) -> Value {
    let mut e = c.act("admit", "member.add", &[by], at);
    e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
    c.sign(&e)
}

fn with_a_kit(out: &mut Out) {
    let policy = policy_with(&[("recoveryDelay", json!(3_600))]);
    let mut c = founded(
        "Founded with a recovery kit",
        "A key with the role recover alone gives the library a new law after the wait the policy names, as many of those keys as recoverThreshold says. The owner here has that role too, and either is enough. From the first entry on the kit may also read, and make new keys for the sections, so that nothing is lost with the owner. It lets nobody in, and nothing it signs changes the law at once.",
        &[(&*A, "Owner", OWNER), (&*K1, "Recovery kit", &["recover"])],
        Kr { rt: 1, policy: Some(policy), ..Kr::default() },
        &[],
        sg![A],
    );
    c.refuse(agent_comes(&c, &*K1, 5), "badSignature");
    c.refuse(c.sign(&c.change("amend", &c.law.clone(), sg![K1], 5)), "badSignature");
    c.refuse(c.sign(&c.change("propose", &c.law.clone(), sg![K1], 5)), "badSignature");
    let home = c.home(&A, 10);
    let replaced = |k: &Key| json!({"use": key(k), "sensitive": key(k), "amend": key(k), "recovery": key(&*K1)});
    let mut next = c.next(replaced(&B));
    next["grants"].as_array_mut().unwrap().retain(|g| g["id"] != "colophon.rekey");
    let mut asks = c.change("proposeRecovery", &next, sg![K1], 60);
    asks.keys = vec![descriptor(&*B, "New owner")];
    let env = c.sign(&asks);
    c.receipts.push(c.receipt(&home, &env, 60));
    c.accept(env.clone());
    c.refuse(c.enact(&env, 3_659), "malformed");
    let due = c.enact(&env, 3_660);
    c.installed(due, &next);
    c.refuse(c.sign(&c.change("amend", &next, sg![A], 4_000)), "badSignature");
    c.amend(&c.next(json!({"defaultLevel": "sensitive"})), sg![B], 4_000);
    c.write(out, "founded-with-a-recovery-kit");
}

fn with_a_second_owner(out: &mut Out) {
    let mut c = founded(
        "Founded with a second owner key",
        "Each key with the role control changes the law alone while threshold is 1, and each with approve lets members in. The first key signs the first entry, and the other proves in its additions that it is held.",
        &[(&*A, "Owner", OWNER), (&*B, "Second owner", TOGETHER)],
        Kr { rt: 1, ..Kr::default() },
        &[],
        sg![A],
    );
    c.refuse(c.sign(&c.change("proposeRecovery", &c.law.clone(), sg![B], 5)), "badSignature");
    c.refuse(c.sign(&c.change("amend", &c.law.clone(), sg![K1], 5)), "badSignature");
    let env = agent_comes(&c, &*B, 10);
    c.admitted(env, &AGENT_K);
    let next = c.next(json!({"defaultLevel": "sensitive"}));
    c.amend(&next, sg![B], 60);
    c.answer(sg![A], "anything", 60, true);
    c.answer(sg![B], "anything", 60, true);
    c.write(out, "founded-with-a-second-owner-key");
}

fn by_two_together(out: &mut Out) {
    let mut c = founded(
        "Founded by two who change the law together",
        "As many keys with control as threshold says sign the first entry, and as many change the law from then on. Every one of them but the first also proves that it is held. Each alone still does what is sensitive, as letting a member in.",
        &[(&*A, "Owner", TOGETHER), (&*B, "Second owner", TOGETHER), (&*K2, "Third owner", TOGETHER)],
        Kr { threshold: 2, ..Kr::default() },
        &[],
        sg![B, A],
    );
    let next = c.next(json!({"defaultLevel": "sensitive"}));
    c.refuse(c.sign(&c.change("amend", &next, sg![A], 5)), "badSignature");
    c.refuse(c.sign(&c.change("amend", &next, sg![A, K1], 5)), "badSignature");
    let env = agent_comes(&c, &*K2, 10);
    c.admitted(env, &AGENT_K);
    let next = c.next(json!({"defaultLevel": "sensitive"}));
    c.amend(&next, sg![K2, A], 60);
    c.write(out, "founded-by-two-together");
}

fn with_an_approver(out: &mut Out) {
    let mut c = founded(
        "Founded with a key that only lets others in",
        "A key with the role approve alone lets members in and makes no change of law. An owner without that role changes the law and lets nobody in.",
        &[(&*A, "Owner", &["control"]), (&*K1, "Approver", &["approve"])],
        Kr::default(),
        &[],
        sg![A],
    );
    c.refuse(agent_comes(&c, &*A, 5), "badSignature");
    c.refuse(c.sign(&c.change("amend", &c.law.clone(), sg![K1], 5)), "badSignature");
    let env = agent_comes(&c, &*K1, 10);
    c.admitted(env, &AGENT_K);
    c.amend(&c.next(json!({"sensitive": key(&*A)})), sg![A], 60);
    c.answer(sg![K1], "member.add", 60, false);
    c.answer(sg![A], "member.add", 60, true);
    c.write(out, "founded-with-an-approver");
}

fn with_passkeys(out: &mut Out) {
    let (owner, kit) = (passkey(), passkey_kit());
    let at = |origin| Opt { origin, ..Opt::default() };
    let ring = ring_of(&[(&owner, "Owner", OWNER), (&kit, "Recovery kit", &["recover"]), (&*B, "Laptop", TOGETHER)], Kr { rt: 1, ..Kr::default() });
    let body = first_body(&ring, &[], &owner);
    let mut env = seal(&body, &owner, at(None));
    let from = |origin| {
        let mut items = [kit.sig_item(&canonical(&body), Some(origin), PLAIN), B.sig_item(&canonical(&body), None, PLAIN)];
        items.sort_by_key(|i| i["signer"].as_str().unwrap().to_owned());
        json!(items)
    };
    env["additions"] = from("https://keys.id.example");
    let mut chain = Chain::new();
    chain.envs.push(env.clone());
    let mut c = Case::starting(
        "Founded with a passkey",
        "A passkey signs the first entry, and proves that it is held, in an assertion whose challenge is the digest of the entry. It is made at the passkey's own address, or, where the key lists authorityOrigins, at one of those and nowhere else.",
        chain,
        &ring,
    );
    // The same entry with a proof made elsewhere. It comes first where its text does.
    let elsewhere = with(&env, json!({"additions": from("https://id.example")}));
    if env_bytes(&elsewhere) < env_bytes(&env) {
        c.refuse(elsewhere, "badSignature");
    } else {
        c.unjudged.push(elsewhere);
    }
    let home = c.home_by(sg![owner], 10);
    c.amend(&c.next(json!({"defaultLevel": "sensitive"})), sg![B], 60);
    c.refuse(c.sign(&c.change("proposeRecovery", &c.law.clone(), sg![B], 70)), "badSignature");
    let env = c.sign(&c.change("proposeRecovery", &c.law.clone(), sg![owner], 70));
    c.receipts.push(c.receipt(&home, &env, 70));
    c.waiting.push(sha(&body_of(&env)));
    c.accept(env);
    c.write(out, "founded-with-a-passkey");
}

/// The first epochs of these sections, in one entry.
fn first_epochs(c: &Case, sections: &[&str], signers: &[&dyn Signer], at: i64) -> Value {
    plain(c, "rekey", json!({"epochs": sections.iter().map(|ns| epoch_in(c, ns, 1)).collect::<Vec<_>>()}), signers, at)
}
fn keyed(c: &mut Case, env: Value) {
    for made in body_json(&env)["epochs"].as_array().unwrap() {
        let check = made["check"].as_str().unwrap().to_owned();
        c.epochs.entry(made["namespace"].as_str().unwrap().into()).or_default().push(check);
    }
    c.accept(env);
}

fn with_sections(out: &mut Out) {
    let mut c = founded(
        "Founded with sections",
        "The sections named in the first entry have no kinds, and no key yet: the second entry is a rekey that makes the first epoch of each of them, all at once, sealed to the vault alone. Nothing else may stand there. From then on they are as sections that were added.",
        &[(&*A, "Owner", OWNER), (&*K1, "Recovery kit", &["recover"])],
        Kr { rt: 1, ..Kr::default() },
        &["notes", "reading"],
        sg![A],
    );
    c.refuse(c.sign(&c.change("amend", &c.law.clone(), sg![A], 5)), "malformed");
    c.refuse(agent_comes(&c, &*A, 5), "malformed");
    c.refuse(plain(&c, "namespace.add", adds(epoch_in(&c, "later", 1)), sg![A], 5), "malformed");
    c.refuse(plain(&c, "of.a.later.version", json!({}), sg![A], 5), "malformed");
    c.refuse(first_epochs(&c, &["notes"], sg![A], 5), "malformed");
    c.refuse(first_epochs(&c, &["notes", "later"], sg![A], 5), "malformed");
    c.refuse(first_epochs(&c, &["notes", "reading"], sg![B], 5), "badSignature");
    let mut also = [epoch_in(&c, "notes", 1), epoch_in(&c, "reading", 1)];
    also[1]["seals"][&AGENT_K.id] = sealed(&c, "reading", 1, &AGENT_K.id, &AGENT_A.point, epoch_key(1, false));
    c.refuse(plain(&c, "rekey", json!({"epochs": also}), sg![A], 5), "malformed");
    let made = first_epochs(&c, &["notes", "reading"], sg![A], 5);
    keyed(&mut c, made);
    // The kit may make keys, as the grant colophon.rekey says.
    let again = plain(&c, "rekey", json!({"epochs": [epoch_in(&c, "notes", 2)]}), sg![K1], 10);
    keyed(&mut c, again);
    c.refuse(plain(&c, "namespace.add", adds(epoch_in(&c, "notes", 1)), sg![A], 20), "malformed");
    let shares = [1, 2].map(|n| {
        let seal = sealed(&c, "notes", n, &AGENT_K.id, &AGENT_A.point, epoch_key(n, false));
        json!({"namespace": "notes", "epoch": n, "seals": {AGENT_K.id.clone(): seal}})
    });
    let env = super::epochs::lets_in(&c, json!(shares), 30);
    c.admitted(env, &AGENT_K);
    for epoch in [1, 2] {
        super::epochs::reads(&mut c, epoch, true);
    }
    c.amend(&c.next(json!({"defaultLevel": "sensitive"})), sg![A], 60);
    c.write(out, "founded-with-sections");
}

fn before_any_change(out: &mut Out) {
    let mut c = founded(
        "Used before any change of law",
        "A library has its law from the first entry on, so every kind of entry is judged by it at once: a section is added by whoever may change the law, and a member's sessions are ended by whoever may let one in.",
        &[(&*A, "Owner", TOGETHER), (&*B, "Second owner", TOGETHER), (&*K1, "Approver", &["approve"])],
        Kr::default(),
        &[],
        sg![A],
    );
    c.refuse(plain(&c, "namespace.add", adds(epoch_in(&c, "notes", 1)), sg![K1], 5), "badSignature");
    c.refuse(plain(&c, "of.a.later.version", json!({}), sg![K1], 5), "badSignature");
    let env = plain(&c, "namespace.add", adds(epoch_in(&c, "notes", 1)), sg![A], 5);
    keyed(&mut c, env);
    // One key is enough for it, and a second that signs too does no harm.
    let env = plain(&c, "rekey", json!({"epochs": [epoch_in(&c, "notes", 2)]}), sg![K1, B], 10);
    keyed(&mut c, env);
    let share = |c: &Case, n| json!([{"namespace": "notes", "epoch": n,
        "seals": {AGENT_K.id.clone(): sealed(c, "notes", n, &AGENT_K.id, &AGENT_A.point, epoch_key(n, false))}}]);
    let env = super::epochs::lets_in(&c, share(&c, 2), 20);
    c.admitted(env, &AGENT_K);
    let more = json!({"member": AGENT_K.id, "shares": share(&c, 1)});
    c.accept(plain(&c, "renew", more, sg![K1], 30));
    let ends = json!({"member": AGENT_K.id});
    c.refuse(plain(&c, "endSessions", ends.clone(), sg![K2], 40), "badSignature");
    c.accept(plain(&c, "endSessions", ends, sg![K1], 40));
    for epoch in [1, 2] {
        super::epochs::reads(&mut c, epoch, true);
    }
    c.write(out, "used-before-any-change");
}

fn nested(out: &mut Out) {
    let mut c = Case::new(
        "Rules inside rules",
        "A body holds objects and lists at most 64 deep, the outermost counted.",
        &A,
    );
    // The body and its law are two; each "both" adds an object and a list, and a key one more.
    let deep = |inside: Value| (0..31).fold(inside, |rule, _| json!({"both": [rule, "anyone"]}));
    let too_deep = c.next(json!({"use": deep(key(&*A))}));
    c.refuse(c.sign(&c.change("amend", &too_deep, sg![A], 60)), "malformed");
    c.amend(&c.next(json!({"use": deep(json!("anyone"))})), sg![A], 60);
    c.write(out, "rules-nested-deep");
}

fn not_unicode(out: &mut Out) {
    let mut c = Case::new(
        "Text that is not Unicode",
        "Half a surrogate pair, escaped, is text to some JSON parsers and to others nothing they can hold. A body with one, in a name or a value, is malformed.",
        &A,
    );
    let good = c.sign(&c.change("amend", &c.law.clone(), sg![A], 60));
    let text = String::from_utf8(body_of(&good)).unwrap();
    for half in [r#""note":"\ud83d","operation":"#, r#""note\ude00":"","operation":"#] {
        let raw = text.replacen("\"operation\":", half, 1);
        assert_ne!(raw, text);
        let env = json!({"body": b64(raw.as_bytes()), "signature": A.sig_item(raw.as_bytes(), None, PLAIN)["signature"]});
        c.refuse(env, "malformed");
    }
    c.write(out, "text-not-unicode");
}

fn recovers(out: &mut Out) {
    let policy = policy_with(&[("recoveryDelay", json!(200))]);
    let mut c = Case::founded(
        "A library founded with a key that may recover it",
        "The founding law's recovery rule is the keys with the role recover, as many of them as recoverThreshold says, after the wait the policy gives.",
        &A,
        &["approve", "control", "recover"],
        Kr { rt: 1, policy: Some(policy), ..Kr::default() },
    );
    let home = c.home(&A, 10);
    let wanted = c.next(json!({"use": key(&*B)}));
    c.refuse(c.sign(&c.change("proposeRecovery", &wanted, sg![B], 60)), "badSignature");
    let waits = c.change("proposeRecovery", &c.law.clone(), sg![A], 60);
    let env = c.sign(&waits);
    c.receipts.push(c.receipt(&home, &env, 60));
    c.waiting.push(sha(&body_of(&env)));
    c.accept(env);
    c.write(out, "founded-with-recovery");

    let mut c = Case::founded(
        "A recovery before any other change",
        "The recovery keys of the first entry are heard from the second one on, while the library has no home yet.",
        &A,
        &["approve", "control", "recover"],
        Kr { rt: 1, policy: Some(policy_with(&[("recoveryDelay", json!(200))])), ..Kr::default() },
    );
    let waits = c.change("proposeRecovery", &c.law.clone(), sg![A], 60);
    let env = c.sign(&waits);
    c.waiting.push(sha(&body_of(&env)));
    c.accept(env);
    c.write(out, "founded-then-recovered");
}

fn given_twice(out: &mut Out) {
    let mut c = Case::new(
        "An entry given twice is one entry",
        "Copies of an envelope, and other envelopes over the same body, are one entry and never a fork. The first that verifies, in the order of their text, stands for it; one that fails before that is set aside.",
        &A,
    );
    let l = c.next(json!({"defaultLevel": "sensitive"}));
    let good = c.sign(&c.change("amend", &l, sg![A], 60));
    let mut bad = good.clone();
    bad["signature"] = c.sign(&c.change("amend", &l, sg![A], 61))["signature"].clone();
    if env_bytes(&bad) < env_bytes(&good) {
        c.refuse(bad, "badSignature");
    } else {
        c.unjudged.push(bad);
    }
    c.installed(good.clone(), &l);
    c.unjudged.extend([good, c.chain.envs[0].clone()]);
    // An envelope over the genesis with another entry's signature, read before the good one.
    let genesis = c.chain.envs[0].clone();
    let bad = (100..200)
        .map(|at| c.sign(&c.change("amend", &l, sg![A], at))["signature"].clone())
        .map(|signature| with(&genesis, json!({"signature": signature})))
        .find(|bad| env_bytes(bad) < env_bytes(&genesis))
        .unwrap();
    c.refuse(bad, "badSignature");
    // And one that somebody else signed too.
    let over = body_json(&genesis);
    let both = (0..200)
        .map(|n| c.seal(&over, &[&*A, &derived(&format!("v1/nobody/{n}"))], PLAIN))
        .find(|both| env_bytes(both) < env_bytes(&genesis));
    c.refuse(both.unwrap(), "badSignature");
    c.write(out, "entry-given-twice");
}

fn named_like_code(out: &mut Out) {
    let mut c = Case::new(
        "Names a program may have uses of its own for",
        "A namespace and an act are only text: a reader never finds more under a name than the history put there.",
        &A,
    );
    let mut l = c.next(json!({}));
    l["levels"]["constructor"] = json!("sensitive");
    c.amend(&l, sg![A], 60);
    let mut e = c.change("amend", &l, sg![A], 70);
    e.statement["seen"] = seen_list(&[(&c.id(), c.revision()), ("constructor", 1)]);
    c.refuse(c.sign(&e), "malformed");
    c.answer(sg![B], "constructor", 70, false);
    c.answer(sg![A], "constructor", 70, true);
    // This one is no namespace's name, for any reader.
    let name = "__proto__";
    c.refuse(plain(&c, "namespace.add", adds(epoch_in(&c, name, 1)), sg![A], 75), "malformed");
    // One entry adds a namespace, and the next makes its second epoch.
    {
        let (name, at) = ("constructor", 80);
        let (first, second) = (epoch_in(&c, name, 1), epoch_in(&c, name, 2));
        let checks = [&first, &second].map(|e| e["check"].as_str().unwrap().to_owned());
        let env = plain(&c, "namespace.add", adds(first), sg![A], at);
        c.accept(env);
        let env = plain(&c, "rekey", json!({"epochs": [second]}), sg![A], at + 5);
        c.accept(env);
        c.epochs.insert(name.into(), checks.to_vec());
    }
    c.write(out, "plain-names");
}

fn waits_need_a_home(out: &mut Out) {
    let mut c = Case::new(
        "Changes wait only while a home that stays records them",
        "While amendDelay is above zero the home that orders entries is in: a member with a grant home: and its ID, which lists home.carry and home.order. Neither its terms nor its member grant has an end: a wait counts from when that home recorded the change, so without it nothing would ever come due. Every change of law is held to this when it takes effect, and a change that waits when it is proposed too.",
        &A,
    );
    let ends = |mut law: Value, home: &Key| {
        for g in law["grants"].as_array_mut().unwrap() {
            if g["id"] == home.id.as_str() {
                g["expires"] = json!(T0_SECONDS + 90_000);
            }
        }
        law
    };
    let slow = c.next(json!({"amendDelay": 100}));
    c.refuse(c.sign(&c.change("amend", &slow, sg![A], 60)), "malformed");
    let serves = json!({"serves": ["home"]});
    let (home, law, item) = c.homed(&slow, serves.clone());
    let lets_in = |c: &Case, law: &Value, item: &Value| {
        let mut e = c.change("amend", law, sg![A], 60);
        e.fields["members"] = json!([item]);
        c.sign(&e)
    };
    let (_, _, passing) = c.homed(&slow, with(&serves, json!({"expires": ts(90_000)})));
    c.refuse(lets_in(&c, &law, &passing), "malformed");
    c.refuse(lets_in(&c, &ends(law.clone(), &home), &item), "malformed");
    let carries = |mut law: Value, home: &Key| {
        for g in law["grants"].as_array_mut().unwrap() {
            if g["id"] == format!("home:{}", home.id) {
                g["acts"] = json!(["home.carry"]);
            }
        }
        law
    };
    // One that orders nothing, one that nobody holds as a member, one whose membership takes a
    // change of law to use, and one whose place is another's.
    c.refuse(lets_in(&c, &carries(law.clone(), &home), &item), "malformed");
    let edit = |to: &dyn Fn(&mut Value)| {
        let mut law = law.clone();
        law["grants"].as_array_mut().unwrap().iter_mut().for_each(to);
        law
    };
    let held_by_nobody = edit(&|g| if g["id"] == home.id.as_str() { g["holder"] = json!("nobody") });
    c.refuse(lets_in(&c, &held_by_nobody, &item), "malformed");
    let mut at_amend = law.clone();
    at_amend["levels"]["member"] = json!("amend");
    c.refuse(lets_in(&c, &at_amend, &item), "malformed");
    let elsewhere = edit(&|g| if g["id"] == format!("home:{}", home.id) { g["id"] = json!("orders") });
    c.refuse(lets_in(&c, &elsewhere, &item), "malformed");
    // Its member grant reaches less than the level the law gives membership.
    let mut short = edit(&|g| if g["id"] == home.id.as_str() { g["reach"] = json!("use") });
    short["levels"]["member"] = json!("sensitive");
    c.refuse(lets_in(&c, &short, &item), "malformed");
    // The wait and the home it needs may come together.
    let env = lets_in(&c, &law, &item);
    c.installed(env, &law);
    c.members.push(home.id.clone());

    let gone = slow["grants"].clone();
    c.refuse(c.sign(&c.change("propose", &ends(c.law.clone(), &home), sg![A], 120)), "malformed");
    c.refuse(c.sign(&c.change("propose", &c.next(json!({"grants": gone})), sg![A], 120)), "malformed");
    // Nor may a change take the home's membership out of reach while it stays.
    let mut out_of_reach = c.law.clone();
    out_of_reach["levels"]["member"] = json!("amend");
    c.refuse(c.sign(&c.change("propose", &out_of_reach, sg![A], 121)), "malformed");
    // Another home may take its place, if it is one that stays.
    let swaps = |c: &Case, terms: Value, edit: &dyn Fn(Value, &Key) -> Value| {
        let (other, agree) = (derived("v1/other-home"), derived("v1/other-home/agreement"));
        let service = json!({"endpoints": ["https://other.example/v1"]});
        let request = request(&c.id(), &other, &agree, "server", terms.clone(), "Home", Some(service));
        let place = grant(&format!("home:{}", other.id), key(&other), &["home.carry", "home.order"]);
        let mut grants = gone.clone();
        grants.as_array_mut().unwrap().extend([place, member_grant(&other)]);
        let law = edit(c.next(json!({"grants": grants})), &other);
        let mut e = c.change("propose", &law, sg![A], 120);
        e.fields["members"] = json!([{"request": request, "terms": terms, "shares": []}]);
        c.sign(&e)
    };
    c.refuse(swaps(&c, serves.clone(), &ends), "malformed");
    c.refuse(swaps(&c, serves.clone(), &carries), "malformed");
    // Who comes in has its member grant in the same law, though the home before it stays.
    c.refuse(
        swaps(&c, serves.clone(), &|mut law, other| {
            let grants = law["grants"].as_array_mut().unwrap();
            grants.retain(|g| g["id"] != other.id.as_str());
            grants.extend([grant(&format!("home:{}", home.id), key(&home), &["home.carry", "home.order"]), member_grant(&home)]);
            law
        }),
        "malformed",
    );
    c.refuse(swaps(&c, with(&serves, json!({"expires": ts(90_000)})), &|law, _| law), "malformed");
    c.accept(swaps(&c, serves.clone(), &|law, _| law));
    // Without a wait the home may go.
    let bare = c.next(json!({"grants": gone, "amendDelay": 0}));
    let proposal = c.propose("propose", &bare, sg![A], 120);
    c.receipts.push(c.receipt(&home, &proposal, 130));
    let env = c.enact(&proposal, 230);
    c.installed(env, &bare);
    c.members.retain(|id| *id != home.id);
    c.write(out, "wait-needs-a-home");
}
