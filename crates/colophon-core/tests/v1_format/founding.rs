//! How a library starts, and entries a reader is given in an unusual way.

use super::epochs::{adds, epoch, plain};
use super::*;

pub fn cases(out: &mut Out) {
    recovers(out);
    given_twice(out);
    named_like_code(out);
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
    let made = with(&epoch(&c, 1), json!({"namespace": "constructor"}));
    c.epochs.insert("constructor".into(), vec![made["check"].as_str().unwrap().into()]);
    let mut fields = adds(made);
    fields["namespaces"][0]["namespace"] = json!("constructor");
    let env = plain(&c, "namespace.add", fields, sg![A], 80);
    c.accept(env);
    c.write(out, "plain-names");
}
