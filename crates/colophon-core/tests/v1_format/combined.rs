//! The entry with which a library names the one that keeps its records.

use super::epochs::plain;
use super::*;

const NAMES: &str = "Whoever may change the law may name one other library that keeps this one's records from here on: its ID, the https address of its home, the entry's own time and, if wanted, a label of 1 to 200 bytes. It is said once, and never in a library whose changes wait, because its homes take no more records from then on.";
const ENDS: &str = "A library that named another one ends with the law under which nobody may do anything. Nothing follows that entry.";
const CLOSES: &str = "Once a library has named the one that keeps its records, no change of its law may make later changes wait, whoever makes the change and whenever it was signed: nobody could hold off the end that others already rely on. A recovery may still have to wait, because the amend level can end the library meanwhile.";
const OPEN: &str = "Until its law ends, a library that named another one goes on as before: its members get keys and shares, and its law can change.";
const TEXT: &str = "The address is read as text: after https:// come one or more characters up to the first slash, none of them @, and nowhere a question mark, a number sign, a backslash, a space or a control character. Whether a home answers there is for the device that opens it.";

/// Two owners, of whom two together change the law.
fn library(title: &'static str, rule: &'static str) -> Case {
    let mut c = Case::new(title, rule, &A);
    let (a, b) = (key(&*A), key(&*B));
    let either = at_least(1, &[a.clone(), b.clone()]);
    let l = c.next(json!({
        "use": either, "sensitive": either, "amend": at_least(2, &[a, b]), "defaultLevel": "amend",
        "recovery": key(&*B), "recoveryDelay": 100,
    }));
    c.amend_with(&l, vec![descriptor(&*B, "Owner")], sg![A], 60);
    c
}
fn names(at: i64) -> Value {
    json!({"into": "a".repeat(64), "address": "https://home.example/v1/libraries/kept", "at": ts(at)})
}
const KIND: &str = "library.combined";

pub fn cases(out: &mut Out) {
    let mut c = library("A library names the one that keeps its records", NAMES);
    let env = plain(&c, KIND, names(120), sg![A], 120);
    c.refuse(env, "badSignature");
    // The recovery level changes the law on its own, after its wait. It names no other library.
    let env = plain(&c, KIND, names(120), sg![B], 120);
    c.refuse(env, "badSignature");
    let env = plain(&c, KIND, with(&names(120), json!({"label": "Kept"})), sg![A, B], 120);
    c.accept(env);
    let other = with(&names(130), json!({"into": "b".repeat(64)}));
    let env = plain(&c, KIND, other, sg![A, B], 130);
    c.refuse(env, "malformed");
    // The law stays as it was until a change of law ends it.
    c.answer(sg![A, B], "publish", 140, true);
    c.write(out, "combined");

    let mut c = library("What names no library that could keep the records", NAMES);
    let own = c.id();
    let long = format!("https://home.example/{}", "x".repeat(492));
    let without = |field: &str| {
        let mut v = names(120);
        v.as_object_mut().unwrap().remove(field);
        v
    };
    let wrong = [
        with(&names(120), json!({"into": own})),
        with(&names(120), json!({"into": "a".repeat(63)})),
        with(&names(120), json!({"into": "A".repeat(64)})),
        with(&names(120), json!({"at": ts(119)})),
        with(&names(120), json!({"label": ""})),
        with(&names(120), json!({"label": "é".repeat(101)})),
        with(&names(120), json!({"note": "more"})),
        without("into"),
        without("address"),
        without("at"),
    ];
    let addresses = [
        "http://home.example/kept", "https://", "https:///kept", "https://user@home.example/kept",
        "https://home.example/kept?x=1", "https://home.example/kept#x", "https://home.example\\kept",
        "https://home.example/a b", "https://home.example/a\u{a0}b", "https://home.example/a\u{7f}b", &long,
    ];
    let addressed = addresses.iter().map(|a| with(&names(120), json!({"address": a})));
    for fields in wrong.into_iter().chain(addressed) {
        let env = plain(&c, KIND, fields, sg![A, B], 120);
        c.refuse(env, "malformed");
    }
    let most = with(&names(120), json!({"address": &long[..512], "label": "é".repeat(100)}));
    let env = plain(&c, KIND, most, sg![A, B], 120);
    c.accept(env);
    c.write(out, "combined-fields");

    let texts = [
        ("a-port", "https://home.example:8443/kept"), ("an-empty-port", "https://home.example:/kept"),
        ("an-at-sign-in-the-path", "https://home.example/@kept"), ("capitals", "https://HOME.example/kept"),
        ("other-letters", "https://bücher.example/kept"), ("a-percent-sign", "https://home%2e.example/%zz"),
        ("only-dots", "https://../kept"), ("no-path", "https://home.example"), ("two-slashes", "https://home.example//kept"),
    ];
    for (name, address) in texts {
        let mut c = library("An address is read as text", TEXT);
        let env = plain(&c, KIND, with(&names(120), json!({"address": address})), sg![A, B], 120);
        c.accept(env);
        c.write(out, &format!("combined-address-{name}"));
    }
    let mut c = library("An address that is no plain https address", TEXT);
    for address in ["HTTPS://home.example/kept", "https:/home.example/kept", " https://home.example/kept",
                    "https://home.example/kept\n", "https://home.example/a\u{2028}b", "https://home.example\u{85}/kept"] {
        let env = plain(&c, KIND, with(&names(120), json!({"address": address})), sg![A, B], 120);
        c.refuse(env, "malformed");
    }
    // Neither a control character nor a space, though nobody sees it.
    let env = plain(&c, KIND, with(&names(120), json!({"address": "https://home.example/a\u{feff}\u{200b}b"})), sg![A, B], 120);
    c.accept(env);
    c.write(out, "combined-address-refused");

    let mut c = Case::new("A library names the one that keeps its records before its first change of law", NAMES, &A);
    let env = plain(&c, KIND, names(60), sg![A], 60);
    c.accept(env);
    let waits = c.next(json!({"amendDelay": 100}));
    let env = c.sign(&c.change("amend", &waits, sg![A], 70));
    c.refuse(env, "malformed");
    c.write(out, "combined-at-once");

    let mut c = epochs::library("What a library does between naming another one and its end", OPEN);
    epochs::made(&mut c, "namespace.add", sg![A], 120);
    let env = epochs::lets_in(&c, json!([]), 130);
    c.admitted(env, &AGENT_K);
    let env = plain(&c, KIND, names(140), sg![A, B], 140);
    c.accept(env);
    epochs::made(&mut c, "rekey", sg![A], 150);
    let env = epochs::sends(&c, 2, 160);
    c.accept(env);
    epochs::reads(&mut c, 2, true);
    let other = epochs::epoch_in(&c, "other", 1);
    c.epochs.insert("other".into(), vec![epochs::fstr_of(&other, "check")]);
    let env = plain(&c, "namespace.add", epochs::adds(other), sg![A], 170);
    c.accept(env);
    let l = c.next(json!({"recovery": key(&*B), "recoveryDelay": 100}));
    c.amend(&l, sg![A, B], 180);
    c.write(out, "combined-goes-on");

    let mut c = library("A library whose changes wait names none", NAMES);
    c.home_by(sg![A, B], 70);
    let l = c.next(json!({"amendDelay": 100}));
    c.amend(&l, sg![A, B], 100);
    let env = plain(&c, KIND, names(120), sg![A, B], 120);
    c.refuse(env, "malformed");
    c.write(out, "combined-while-changes-wait");

    // A recovery was proposed before the library named the other one, and its law makes changes wait.
    let mut c = library("After it, no law makes changes wait", CLOSES);
    let home = c.home_by(sg![A, B], 70);
    let waits = c.next(json!({"amendDelay": 100}));
    let p = c.propose("proposeRecovery", &waits, sg![B], 80);
    c.receipts.push(c.receipt(&home, &p, 90));
    let env = plain(&c, KIND, names(120), sg![A, B], 120);
    c.accept(env);
    let env = c.sign(&c.change("amend", &waits, sg![A, B], 130));
    c.refuse(env, "malformed");
    let env = c.sign(&c.change("proposeRecovery", &waits, sg![B], 140));
    c.refuse(env, "malformed");
    let env = c.enact(&p, 200);
    c.refuse(env, "malformed");
    c.write(out, "combined-then-no-wait");

    let mut c = library("After it, the library's law ends", ENDS);
    let env = plain(&c, KIND, names(120), sg![A, B], 120);
    c.accept(env);
    let ended = json!({"use": "nobody", "sensitive": "nobody", "amend": "nobody", "defaultLevel": "use", "levels": {},
                       "grants": [], "revision": c.revision(), "amendDelay": 0, "veto": "nobody", "recovery": "nobody",
                       "recoveryDelay": 0, "version": 1});
    let before = c.law.clone();
    c.amend(&ended, sg![A, B], 130);
    let env = c.sign(&c.change("amend", &before, sg![A, B], 140));
    c.refuse(env, "refused:notGranted");
    c.answer(sg![A, B], "publish", 150, false);
    c.write(out, "combined-closed");
}
