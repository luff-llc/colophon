//! How a library starts, and entries a reader is given in an unusual way.

use super::epochs::{adds, epoch_in, plain};
use super::*;

pub fn cases(out: &mut Out) {
    recovers(out);
    given_twice(out);
    named_like_code(out);
    waits_need_a_home(out);
    not_unicode(out);
    nested(out);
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
    c.law["recovery"] = at_least(1, &[key(&*A)]);
    c.law["recoveryDelay"] = json!(200);
    let home = c.home(&A, 10);
    let wanted = c.next(json!({"use": key(&*B)}));
    c.refuse(c.sign(&c.change("proposeRecovery", &wanted, sg![B], 60)), "badSignature");
    let waits = c.change("proposeRecovery", &c.law.clone(), sg![A], 60);
    let env = c.sign(&waits);
    c.receipts.push(c.receipt(&home, &env, 60));
    c.waiting.push(sha(&body_of(&env)));
    c.accept(env);
    c.write(out, "founded-with-recovery");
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
        "A namespace, an account and an act are only text: a reader never finds more under a name than the history put there.",
        &A,
    );
    let l = c.next(json!({"sensitive": {"either": [key(&*A), account("constructor", "use")]}}));
    c.amend(&l, sg![A], 60);
    let mut e = c.change("amend", &l, sg![A], 70);
    e.statement["seen"] = seen_list(&[(&c.id(), c.revision()), ("constructor", 1)]);
    c.refuse(c.sign(&e), "malformed");
    c.answer(sg![B], "constructor", 70, false);
    c.answer(sg![A], "constructor", 70, true);
    // One entry adds a namespace, and the next makes its second epoch.
    for (n, name) in ["__proto__", "constructor"].into_iter().enumerate() {
        let at = 80 + 10 * n as i64;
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
