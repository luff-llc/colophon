//! The entry with which a library names the one that keeps its records.

use super::epochs::plain;
use super::*;

const NAMES: &str = "Whoever may change the law may name one other library that keeps this one's records from here on: its ID, the https address of its home, the entry's own time and, if wanted, a label of 1 to 200 bytes. It is said once, and never in a library whose changes wait, because its homes take no more records from then on.";
const ENDS: &str = "A library that named another one ends with the law under which nobody may do anything. Nothing follows that entry.";
const CLOSES: &str = "Once a library has named the one that keeps its records, no change of its law may make later changes wait, whoever makes the change and whenever it was signed: nobody could hold off the end that others already rely on. A recovery may still have to wait, because the amend level can end the library meanwhile.";
const OPEN: &str = "Until its law ends, a library that named another one goes on as before: its members get keys and shares, and its law can change.";
const TEXT: &str = "The address of a home is an audience that begins with https://, because its signed calls name it: 1 to 512 printable ASCII bytes, a host in lowercase letters, digits, dots and hyphens with no user, a port from 1 to 65535 with no leading zero that is written only where it is not 443, and a path of segments of letters, digits, hyphens, dots, underscores and tildes, none of them empty, one dot or two, with a last slash or none. People are shown it as the place that keeps their records, and it holds nothing they cannot see or could take for another letter; a host in other letters is written in its ASCII form.";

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
    addresses_elsewhere(out);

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
    let host = |last: usize| format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(last));
    let (long_host, too_long) = (format!("https://{}:8443", host(61)), format!("https://{}:8443", host(62)));
    let good = [
        ("other-letters-in-ascii", "https://xn--bcher-kva.example/kept"), ("no-path", "https://home.example"),
        ("port", "https://home.example:8443/kept"), ("lowest-port", "https://home.example:1"),
        ("port-80", "https://home.example:80/"), ("port-444", "https://home.example:444"), ("port-4430", "https://home.example:4430"),
        ("only-a-last-slash", "https://home.example/"), ("longest-host-and-port", long_host.as_str()), ("highest-port", "https://home.example:65535"),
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
        "https://home.example:443/kept", "https://home.example:443", "https://home.example:/kept", "https://home.example:0/kept",
        "https://home.example:08443/kept", "https://home.example:65536/kept", "https://home.example:+80/kept",
        "https://home.example:80:80/kept", "https://:8443/kept", "https://home.example/@kept", "https://../kept",
        "https://home%2e.example/kept", "https://home.example./kept", "https://-home.example/kept", &long,
    ];
    // Numbers that a reader could cut down to 443 or 8443, or read in another way.
    let ports = [
        "https://home.example:65979", "https://home.example:4294967739", "https://home.example:4294975739", "https://home.example:99999999999",
        "https://home.example:18446744073709551616", "https://home.example:0443", "https://home.example:00", "https://home.example:000080",
        "https://home.example:\u{664}\u{664}\u{663}", "https://home.example:\u{ff18}\u{ff14}", "https://home.example: 80",
        "https://home.example:80 ", "https://home.example:-1", "https://home.example:0x50", "https://home.example:1e3",
        "https://home.example:80.0", "https://home.example:8_0", "https://a:80@home.example", "https://[::1]:8443",
        "https://home.example:443/", "https://home.example::8443", "https://home.example:8443:", "https://home.example:80\t",
        "https://home.example:80\r", "https://home.example:80@evil.example", &too_long, "https://home.example:80?x", "https://home.example:80#x", "https://home.example:80\n",
    ];
    let refused = [("address-refused", &bad[..24]), ("address-refused-host", &bad[24..]), ("address-refused-port", &ports[..])];
    for (name, bad) in refused {
        refuses_addresses(out, name, bad, &long[..512]);
    }
}

/// A service a member may call, and the home that a link of a device names, follow the same rule.
fn addresses_elsewhere(out: &mut Out) {
    const RULE: &str = "The address of a service has the grammar of a home's, or is a urn:. So has the home that a member link names, which ends in no slash. Two texts are two addresses, compared letter for letter: with and without the last slash are two.";
    let (agent, agree) = (derived("v1/member/agent"), derived("v1/member/agent/agreement"));
    let mut c = library("The address of a service, and of a home in a link", RULE);
    let lets_in = |c: &Case, audience: &str| {
        let terms = json!({"services": [{"audience": audience, "purposes": ["task.read"]}]});
        let mut law = c.law.clone();
        law["grants"].as_array_mut().unwrap().push(member_grant(&agent));
        let mut e = c.change("amend", &law, sg![A, B], 70);
        let request = request(&c.id(), &agent, &agree, "agent", terms.clone(), "Agent", None);
        e.fields["members"] = json!([{"request": request, "terms": terms, "shares": []}]);
        (c.sign(&e), law)
    };
    for bad in ["https://service.example:443/x", "https://service.example:0/x", "https://service.example:/x",
        "https://service.example:08443/x", "https://service.example:65536/x", "https://service.example:x/x",
        "https://service.example:80:80/x", "https://service.example/%2e", "https://SERVICE.example/x", "urn:"] {
        c.refuse(lets_in(&c, bad).0, "malformed");
    }
    // It asks for one address too many, whatever it is given.
    let asked = json!({"services": [{"audience": "https://service.example:443/x", "purposes": ["task.read"]},
        {"audience": "https://service.example:8443/x", "purposes": ["task.read"]}]});
    let given = json!({"services": [{"audience": "https://service.example:8443/x", "purposes": ["task.read"]}]});
    let (_, law) = lets_in(&c, "https://service.example:8443/x");
    let mut e = c.change("amend", &law, sg![A, B], 70);
    let raw = request(&c.id(), &agent, &agree, "agent", asked, "Agent", None);
    e.fields["members"] = json!([{"request": raw, "terms": given, "shares": []}]);
    c.refuse(c.sign(&e), "malformed");
    let (env, law) = lets_in(&c, "https://service.example:8443/x");
    c.installed(env, &law);
    c.members.push(agent.id.clone());

    let links = |c: &Case, home: &str| {
        let link = json!({"protocol": "colophon/member.link/1", "person": c.id(), "project": c.id(), "member": agent.id,
            "home": home, "by": A.id, "seq": c.chain.envs.len(), "head": sha(&c.chain.last())});
        let mut e = c.change("amend", &c.law, sg![A, B], 120);
        e.fields["links"] = json!([envelope(&link, &A)]);
        c.sign(&e)
    };
    for bad in ["https://home.example:443/kept", "https://home.example:0", "https://home.example:65536", "https://home.example:8443/",
        "https://home.example/kept/", "https://home.example/%2e", "https://home.example/a//b", "https://home.example/a;b", "urn:home"] {
        c.refuse(links(&c, bad), "malformed");
    }
    let (env, law) = (links(&c, "https://home.example:8443/kept"), c.law.clone());
    c.installed(env, &law);
    c.write(out, "address-elsewhere");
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
