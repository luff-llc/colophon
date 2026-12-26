//! The entry with which a library names the one that keeps its records.

use super::epochs::plain;
use super::*;

const NAMES: &str = "Whoever may change the law may name one other library that keeps this one's records from here on: its ID, the https address of its home, the entry's own time and, if wanted, a label of 1 to 200 bytes. It is said once, and never in a library whose changes wait, because its homes take no more records from then on.";
const ENDS: &str = "A library that named another one ends with the law under which nobody may do anything. Nothing follows that entry.";
const CLOSES: &str = "Once a library has named the one that keeps its records, no change of its law may make later changes wait, whoever makes the change and whenever it was signed: nobody could hold off the end that others already rely on. A recovery may still have to wait, because the amend level can end the library meanwhile.";
const OPEN: &str = "Until its law ends, a library that named another one goes on as before: its members get keys and shares, and its law can change.";
const TEXT: &str = "The address of a home is an audience that begins with https://, because its signed calls name it: 1 to 512 printable ASCII bytes, a host in lowercase letters, digits, dots and hyphens with no port and no user, and a path without a question mark, a number sign, an at sign or a backslash. People are shown it as the place that keeps their records, and it holds nothing they cannot see or could take for another letter; a host in other letters is written in its ASCII form.";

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
        with(&names(120), json!({"label": NOT_SHOWN[0]})),
        with(&names(120), json!({"label": NOT_SHOWN[2]})),
        with(&names(120), json!({"label": NOT_SHOWN[5]})),
        with(&names(120), json!({"note": "more"})),
        without("into"),
        without("address"),
        without("at"),
    ];
    for fields in wrong {
        let env = plain(&c, KIND, fields, sg![A, B], 120);
        c.refuse(env, "malformed");
    }
    let most = with(&names(120), json!({"address": &long[..512], "label": "é".repeat(100)}));
    let env = plain(&c, KIND, most, sg![A, B], 120);
    c.accept(env);
    c.write(out, "combined-fields");

    addresses_of_homes(out);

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
    let env = c.enact(&p, 190);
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

/// One rule for the address a home gives when it asks to come in and for the one a library names.
fn addresses_of_homes(out: &mut Out) {
    let good = [
        ("other-letters-in-ascii", "https://xn--bcher-kva.example/kept"), ("no-path", "https://home.example"),
        ("last-slash", "https://home.example/kept/"), ("every-sign-in-the-path", "https://home.example/Kept_1/~a.b-c/..."),
    ];
    for (name, address) in good {
        let mut c = library("The address of a home", TEXT);
        let (home, law, item) = c.homed_at(&c.law, json!({"serves": ["home"]}), json!([address]));
        let mut e = c.change("amend", &law, sg![A, B], 70);
        e.fields["members"] = json!([item]);
        let env = c.sign(&e);
        c.installed(env, &law);
        c.members.push(home.id.clone());
        let env = plain(&c, KIND, with(&names(120), json!({"address": address})), sg![A, B], 120);
        c.accept(env);
        c.write(out, &format!("address-{name}"));
    }

    let long = format!("https://home.example/{}", "x".repeat(492));
    let bad = [
        "", "http://home.example/kept", "HTTPS://home.example/kept", "https:/home.example/kept", "https://", "https:///kept",
        "https://user@home.example/kept", "https://home.example/kept?x=1", "https://home.example/kept#x",
        "https://home.example//kept", "https://home.example/%2e", "https://home.example/a/../kept", "https://home.example/.",
        "https://home.example/kept//", "https://home.example/a;b",
        "https://home.example\\kept", " https://home.example/kept", "https://home.example/a b", "https://home.example/kept\n",
        "https://home.example/a\u{7f}b", "https://home.example\u{85}/kept", "https://home.example/a\u{a0}b",
        "https://home.example/a\u{200b}b", "https://home.example/a\u{202e}b", "https://home.example/a\u{2028}b",
        "https://home.example/a\u{feff}b", "https://bücher.example/kept", "https://home.example/bücher", "https://HOME.example/kept",
        "https://home.example:8443/kept", "https://home.example:/kept", "https://home.example/@kept", "https://../kept",
        "https://home%2e.example/kept", "https://home.example./kept", "https://-home.example/kept", &long,
    ];
    let refused = [("address-refused", &bad[..24]), ("address-refused-host", &bad[24..])];
    for (name, bad) in refused {
        refuses_addresses(out, name, bad, &long[..512]);
    }
}

/// None of the bad addresses is taken, from a home or for the library that keeps the records. The longest is.
fn refuses_addresses(out: &mut Out, name: &str, bad: &[&str], longest: &str) {
    let mut c = library("What is no address of a home", TEXT);
    for address in bad {
        let (_, law, item) = c.homed_at(&c.law, json!({"serves": ["home"]}), json!([address]));
        let mut e = c.change("amend", &law, sg![A, B], 120);
        e.fields["members"] = json!([item]);
        let env = c.sign(&e);
        c.refuse(env, "malformed");
        let env = plain(&c, KIND, with(&names(120), json!({"address": address})), sg![A, B], 120);
        c.refuse(env, "malformed");
    }
    let most = json!([longest]);
    let (home, law, item) = c.homed_at(&c.law, json!({"serves": ["home"]}), most);
    let mut e = c.change("amend", &law, sg![A, B], 120);
    e.fields["members"] = json!([item]);
    let env = c.sign(&e);
    c.installed(env, &law);
    c.members.push(home.id.clone());
    c.write(out, name);
}
