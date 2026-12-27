//! The third part of the Lean model's conformance, `rules.jsonl`: rules and modules.

use std::collections::BTreeMap;

use colophon_law::admission::{admitted_may, permits_outside, Admission, OutsideToken};
use colophon_law::evidence::law_digest;
use colophon_law::file::{
    check_law, law_json, open_law, parse_accounts, parse_grant, parse_json, parse_law, parse_link,
    resolve_texts, Reading,
};
use colophon_law::leaving::{permits_joint, Departure, LeaveStatement};
use colophon_law::model::{
    amend_checked, edges_into, enact, paying_grant, permits_amount, permits_statement, permits_via,
    requirements, warnings, Law, Level, Link, Proposal, Reason, Refusal, Signed, Source, Statement,
    Validator, Warning, What, World,
};
use colophon_law::modules::installed::{with_module, without_module};
use colophon_law::modules::Refused;
use colophon_law::rules::{
    ask, decided_anew, ruled_at, ruled_leave, ruled_speaks, ruled_via, rules_moved, turned,
    turns_on, Answer, Question, RuleUse, Says,
};
use colophon_law::sealing::readers;
use colophon_law::show::{acts_text, validator_text, Plain};
use colophon_law::signed::{new_keys_proven, Signable};
use serde_json::{json, Value};

fn text(v: &Value) -> String {
    v.as_str().expect("text").to_owned()
}
fn texts(v: &Value) -> Vec<String> {
    v.as_array().expect("list").iter().map(text).collect()
}
fn says(v: &Value) -> Says {
    let row = |r: &Value| {
        let used = RuleUse::new(&text(&r["rule"]), r.get("with").unwrap_or(&json!({})))
            .expect("rule reads");
        let answer = match text(&r["says"]).as_str() {
            "yes" => Answer::Yes,
            "no" => Answer::No,
            "unknown" => Answer::Unknown,
            other => panic!("no answer of a rule: {other}"),
        };
        (used.voice().to_owned(), answer)
    };
    v.as_array().expect("says").iter().map(row).collect()
}
fn answer_json(a: Answer) -> Value {
    json!(match a {
        Answer::Yes => "yes",
        Answer::No => "no",
        Answer::Unknown => "unknown",
    })
}
fn reason_json(r: &Reason) -> Value {
    match r {
        Reason::Level(l) => json!({ "level": l.name() }),
        Reason::Grant { acts, pass_on } => json!({ "grant": acts, "passOn": pass_on }),
        Reason::Recovery => json!("recovery"),
        Reason::Veto => json!("veto"),
    }
}
fn warning_json(w: Warning) -> Value {
    match w {
        Warning::GrantToBareKey { grant, key } => {
            json!({ "grantToBareKey": { "grant": grant, "key": key } })
        }
        Warning::NamesMissingAccount(account) => json!({ "namesMissingAccount": account }),
        Warning::ChangeWaitsOnRule => json!("changeWaitsOnRule"),
        Warning::LawFrozen => json!("lawFrozen"),
        Warning::LawOpen => json!("lawOpen"),
        Warning::VetoOpen => json!("vetoOpen"),
        Warning::LockedOut => json!("lockedOut"),
    }
}

fn left(v: &Value) -> Vec<Departure> {
    let one = |d: &Value| Departure {
        account: text(&d["account"]),
        grant: text(&d["grant"]),
        since: d["since"].as_u64().expect("since"),
    };
    v.as_array().expect("left").iter().map(one).collect()
}
fn drafted(law: Result<Law, Refused>) -> Value {
    law.map_or(Value::Null, |law| law_json(&law))
}
/// The text a rule speaks under, read from a law that names it.
fn rule_text(rule: &str) -> String {
    let law =
        format!(r#"{{"use":{rule},"sensitive":"nobody","amend":"nobody","defaultLevel":"use"}}"#);
    let Reading::Law(law) = open_law(&law) else {
        panic!("reads: {rule}")
    };
    let voice = law.rules()[0].voice().to_owned();
    voice.strip_prefix("rule:").expect("a rule").to_owned()
}

/// A draft may hold a grant copied from a later law, so its stamps are not checked against it.
fn draft(v: &Value) -> Law {
    let mut v = v.clone();
    v["revision"] = json!(9_007_199_254_740_991_u64);
    parse_law(&v).expect("law reads")
}

fn installed(old: &Law, new: &Law) -> Value {
    if old.can_change() {
        law_json(&old.install(new))
    } else {
        Value::Null
    }
}

fn answer(world: &World, v: &Value) -> Value {
    let target = v["target"].as_str().unwrap_or_default().to_owned();
    let keys = || texts(&v["keys"]);
    let law = || world.law(&target).expect("target exists");
    let now = || v["now"].as_u64().expect("a time");
    match text(&v["kind"]).as_str() {
        "ruled" => answer_json(ruled_at(world, now(), &says(&v["says"]), &keys(), &target, &text(&v["act"]))),
        "ruledVia" => {
            let link = parse_link(&v["link"]).expect("link reads");
            let says = says(&v["says"]);
            answer_json(ruled_via(world, now(), &says, &keys(), &link, &target, &text(&v["act"])))
        }
        "ruledAmend" => {
            let nobody = Validator::Nobody;
            let door = world.law(&target).map_or(&nobody, |l| &l.amend);
            answer_json(ruled_speaks(world, &says(&v["says"]), &keys(), door))
        }
        "ruledLeave" => {
            let s = &v["statement"];
            let statement = LeaveStatement {
                domain: text(&s["domain"]),
                target: text(&s["target"]),
                grant: text(&s["leave"]["grant"]),
                since: s["leave"]["since"].as_u64().expect("since"),
                seen: s["seen"]
                    .as_array()
                    .expect("seen")
                    .iter()
                    .map(|x| (text(&x["account"]), x["revision"].as_u64().expect("revision")))
                    .collect(),
            };
            json!(ruled_leave(world, &left(&v["left"]), &text(&v["domain"]), &keys(), &statement))
        }
        "statement" => {
            // one that does not read, for an act no law could name, is nobody's
            let Ok(Signable::Single(statement)) = Signable::parse(&v["statement"]) else {
                return json!(false);
            };
            let row = |e: &Value| {
                let Ok(Signable::Single(statement)) = Signable::parse(&e["statement"]) else {
                    return None;
                };
                Some(Signed { key: text(&e["key"]), statement })
            };
            let rows: Vec<Signed> = v["evidence"].as_array().expect("rows").iter().filter_map(row).collect();
            json!(permits_statement(world, now(), &text(&v["domain"]), &rows, &statement))
        }
        "joint" => {
            let Ok(Signable::Joint(s)) = Signable::parse(&v["statement"]) else {
                return json!(false);
            };
            json!(permits_joint(world, now(), &text(&v["domain"]), &keys(), &s))
        }
        "admitted" => {
            let m = &v["admission"];
            let number = |name: &str| m[name].as_u64().expect("a number");
            let admission = Admission {
                target: text(&m["target"]),
                grant: text(&m["grant"]),
                since: number("since"),
                issuer: texts(&m["issuer"]),
                member: text(&m["member"]),
                acts: texts(&m["acts"]),
                issued: number("issued"),
                ends: number("ends"),
            };
            let (door, act) = (text(&v["letIn"]), text(&v["act"]));
            let left = left(&v["left"]);
            let later = v.get("later").map(|l| parse_accounts(l).expect("world reads"));
            let then = later.as_ref().unwrap_or(world);
            json!(admitted_may(world, then, &left, now(), &door, &keys(), &admission, &target, &act))
        }
        "outside" => {
            let t = &v["token"];
            let token = OutsideToken {
                target: text(&t["target"]),
                carrier: text(&t["carrier"]),
                acts: texts(&t["acts"]),
                expires: t.get("expires").map(|e| e.as_u64().expect("a time")),
            };
            let world = world.after(&left(&v["left"]));
            json!(permits_outside(&world, now(), &token, &target, &text(&v["act"])))
        }
        "readers" => json!(readers(world, &left(&v["left"]), now(), &target, &text(&v["act"]))),
        "requirements" => requirements(world, &target)
            .iter()
            .map(|(r, held)| json!({ "reason": reason_json(r), "requires": colophon_law::file::validator_json(held) }))
            .collect(),
        "edges" => edges_into(world, &target)
            .iter()
            .map(|e| {
                let source = match &e.source {
                    Source::Key(k) => json!({ "key": k }),
                    Source::Rule(r) => r.to_json(),
                    Source::Account(a, l) => json!({ "account": a, "level": l.name() }),
                };
                json!({ "source": source, "reason": reason_json(&e.reason) })
            })
            .collect(),
        "moved" => {
            let mut after = world.clone();
            let changed = parse_law(&v["law"]).expect("law reads");
            after.accounts.insert(target, changed);
            let told = |all: Vec<(String, String)>| {
                let all = all.into_iter().map(|(a, what)| format!("{a} {what}"));
                let mut all: Vec<String> = all.collect();
                all.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                json!(all)
            };
            assert_eq!(told(decided_anew(world, &after)), v["anew"], "{v}");
            told(rules_moved(world, &after))
        }
        "warnings" => warnings(world, &target).into_iter().map(warning_json).collect(),
        "newKeys" => {
            let next = draft(&v["law"]);
            json!(new_keys_proven(world, &target, &next, &texts(&v["proven"])))
        }
        "install" => installed(law(), &draft(&v["law"])),
        "installOver" => installed(
            &parse_law(&v["old"]).expect("law reads"),
            &draft(&v["law"]),
        ),
        "resolve" => {
            let layers = texts(&v["layers"]);
            json!(resolve_texts(&layers.iter().map(String::as_str).collect::<Vec<_>>()).is_some())
        }
        "withModule" => {
            let grants = v["grants"].as_array().expect("grants").iter();
            // a grant no law could hold is no grant
            match grants.map(parse_grant).collect() {
                Ok(grants) => drafted(with_module(law(), &text(&v["mark"]), grants)),
                Err(_) => Value::Null,
            }
        }
        "withoutModule" => drafted(without_module(law(), &text(&v["mark"]))),
        other => panic!("unknown kind {other}: this crate is behind the model"),
    }
}

fn sorted(v: Value) -> Value {
    let mut rows: Vec<String> = v
        .as_array()
        .expect("list")
        .iter()
        .map(colophon_law::evidence::canonical)
        .collect();
    rows.sort();
    rows.dedup();
    json!(rows)
}

#[test]
fn every_vector_about_rules_and_modules_matches_the_lean_model() {
    let file = parse_json(include_str!("../conformance/rules-worlds.json")).expect("worlds read");
    let worlds: BTreeMap<String, World> = file["worlds"]
        .as_object()
        .expect("worlds")
        .iter()
        .map(|(n, w)| (n.clone(), parse_accounts(w).expect("world reads")))
        .collect();
    let count = check(include_str!("../conformance/rules.jsonl"), Some(&worlds));
    assert!(count >= 3_252, "expected the full set, read {count}");
}

/// Questions no one chose, answered by other readers, and what they make of each law: a few are kept
/// here, and `node tools/attack.mjs --write FILE` beside the model writes more.
#[test]
fn random_worlds_and_broken_files_get_the_answers_of_the_other_readers() {
    let kept = check(include_str!("../conformance/attack.jsonl"), None);
    assert!(kept >= 1_000, "expected the kept ones, read {kept}");
    if let Some(file) = std::env::var_os("COLOPHON_LAW_ATTACK") {
        let lines = std::fs::read_to_string(file).expect("the lines");
        let read = check(&lines, None);
        assert!(read > kept, "only {read} lines");
        println!("{read} lines agree");
    }
}

/// Read from a value and not from text, a law may hold what no file can. Then it is refused.
#[test]
fn whatever_is_read_as_a_law_can_be_read_again() {
    let law = |door: &Value| json!({ "use": door, "sensitive": "nobody", "amend": "nobody", "defaultLevel": "use" });
    let wrapped = |n: usize, mut v: Value| {
        for _ in 0..n {
            v = json!({ "either": ["nobody", v] });
        }
        v
    };
    let (mut read, mut refused) = (0, 0);
    for n in 28..34 {
        for inside in [
            json!("anyone"),
            json!({ "atLeast": 0, "of": [] }),
            json!({ "atLeast": 1, "of": ["anyone"] }),
            json!({ "rule": "a".repeat(64) }),
            json!({ "rule": "a".repeat(64), "with": { "a": [[]] } }),
            json!({ "account": "a", "level": "use" }),
        ] {
            let door = wrapped(n, inside);
            let mut granted = law(&json!("nobody"));
            granted["grants"] = json!([{ "id": "g", "holder": door, "acts": [] }]);
            for law in [law(&door), granted] {
                match parse_law(&law) {
                    Ok(law) => {
                        check_law(&law).expect("reads again");
                        read += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
        }
    }
    assert!(read > 20 && refused > 20, "{read} read, {refused} refused");
    for name in ["a\"b", "a\\b", "a\nb", "\0"] {
        let mut named = law(&json!("nobody"));
        named["levels"][name] = json!("use");
        assert!(parse_law(&named).is_err(), "{name:?}");
        assert!(parse_accounts(&json!({ name: law(&json!("nobody")) })).is_err());
    }
}

/// This law and what it becomes once installed are what the other readers wrote, and read again.
fn same_law(law: &Law, old: &Law, v: &Value) {
    check_law(law).expect("a law that was read can be read again");
    assert_eq!(law_digest(law), text(&v["digest"]), "{v}");
    let installed = old.can_change().then(|| law_digest(&old.install(law)));
    assert_eq!(Some(&json!(installed)), v.get("installed"), "{v}");
}

fn check(lines: &str, worlds: Option<&BTreeMap<String, World>>) -> usize {
    let (mut count, mut wrong, mut laws) = (0, vec![], None);
    for line in lines.lines() {
        let v: Value = serde_json::from_str(line).expect("line reads");
        if v["kind"] == "laws" {
            laws = Some(parse_accounts(&v["laws"]).expect("world reads"));
            continue;
        }
        // a file without worlds beside it holds each before the lines about it
        assert_eq!(worlds.is_none(), laws.is_some(), "{v}");
        let got = if v["kind"] == "ruleText" {
            json!(rule_text(&text(&v["text"])))
        } else if v["kind"] == "lawread" {
            json!(match open_law(&text(&v["text"])) {
                Reading::Law(law) => {
                    // the model's own lines stand in no world and say no more than "law"
                    assert_eq!(laws.is_none(), v.get("digest").is_none(), "{v}");
                    if let Some(world) = &laws {
                        same_law(&law, world.law(&text(&v["over"])).expect("the old law"), &v);
                    }
                    "law"
                }
                Reading::UpdateRequired(n) => {
                    assert!(laws.is_none() || v["version"] == n, "{v}");
                    "update"
                }
                Reading::Malformed(_) => "malformed",
            })
        } else if let Some(world) = &laws {
            answer(world, &v)
        } else {
            answer(
                worlds
                    .expect("worlds")
                    .get(v["world"].as_str().unwrap_or_default())
                    .unwrap_or(&World::default()),
                &v,
            )
        };
        assert!(v.get("expect").is_some(), "no answer to compare with: {v}");
        let as_set = v["kind"] == "edges" || v["kind"] == "readers";
        let same = if as_set {
            sorted(got.clone()) == sorted(v["expect"].clone())
        } else {
            got == v["expect"]
        };
        count += 1;
        if !same {
            wrong.push(format!("{line}\n  got {got}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {count}:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(3)].join("\n")
    );
    count
}

#[test]
fn a_change_of_rules_is_told_wherever_it_reaches() {
    let rule = |n: u8| json!({ "rule": format!("{n:x}").repeat(64) });
    let world = |n: u8, reach: &str| {
        let holder = json!({ "both": [{ "key": "k" }, rule(3)] });
        parse_accounts(&json!({
            "far": { "use": rule(n), "sensitive": "nobody", "amend": "nobody", "defaultLevel": "use" },
            "near": { "use": { "account": "far", "level": "use" }, "sensitive": "nobody", "amend": "nobody",
                "defaultLevel": "sensitive", "levels": { "read": "use" },
                "grants": [{ "id": "g", "holder": holder, "acts": ["write"], "reach": reach }] },
        }))
        .expect("a world")
    };
    let moved = |a: &World, b: &World| -> Vec<String> {
        let told = rules_moved(a, b).into_iter();
        told.map(|(account, what)| format!("{account} {what}"))
            .collect()
    };
    let same = world(1, "use");
    assert_eq!(moved(&same, &same), [""; 0]);
    let read = moved(&same, &world(2, "use"));
    assert!(
        read.contains(&"near read".to_owned()) && !read.contains(&"near write".to_owned()),
        "{read:?}"
    );
    assert_eq!(moved(&same, &world(1, "amend")), ["near write"]);
}

#[test]
fn why_nobody_can_tell_names_only_the_rules_that_matter() {
    let used = |n: u8| RuleUse::new(&n.to_string().repeat(64), &json!({})).expect("a rule");
    let (a, b, c) = (used(1), used(2), used(3));
    let holds = |yes: &[String]| [&a, &b].iter().all(|r| yes.iter().any(|y| y == r.voice()));
    let all = || [a.clone(), b.clone(), c.clone()];
    assert_eq!(turns_on(all(), &vec![], holds), [a.voice(), b.voice()]);
    let says = vec![(a.voice().to_owned(), Answer::Yes)];
    assert_eq!(turns_on(all(), &says, holds), [b.voice()]);
}

#[test]
fn a_law_at_the_last_revision_offers_nothing_and_says_so() {
    let mut last = Law::single(Validator::Key("k".into()));
    last.revision = 9_007_199_254_740_991;
    let mut next = last.clone();
    next.grants = vec![
        parse_grant(&json!({ "id": "g", "holder": "anyone", "acts": ["read"] })).expect("a grant"),
    ];
    last.grants = vec![
        parse_grant(&json!({ "id": "g", "holder": "anyone", "acts": ["write"] })).expect("a grant"),
    ];
    let left = Departure {
        account: "a".into(),
        grant: "g".into(),
        since: 0,
    };
    assert_eq!(last.restamped(&next), [""; 0]);
    assert_eq!(last.still_left(&next, "a", &[left]), []);
}

#[test]
fn a_key_named_like_a_rule_is_let_in_by_no_act() {
    let law = Law::single(Validator::Key("k".into()));
    let args = json!({ "key": "rule:x", "standing": "use" });
    assert!(colophon_law::modules::named::build(&law, "a", "device.add", &args).is_err());
    let args = json!({ "key": "k2", "standing": "use" });
    assert!(colophon_law::modules::named::build(&law, "a", "device.add", &args).is_ok());
}

#[test]
fn a_preview_tells_what_is_felt_elsewhere_by_several_and_for_acts_no_law_names() {
    let world = |doors: &Value, revision: u64| {
        parse_accounts(&json!({
            "me": { "use": doors, "sensitive": "nobody", "amend": doors, "defaultLevel": "use", "revision": revision },
            "far": { "use": "nobody", "sensitive": "nobody", "amend": { "account": "me", "level": "use" }, "defaultLevel": "amend" },
        }))
        .expect("a world")
    };
    let told = |a: &World, b: &World, keys: &[&str]| -> Vec<String> {
        let keys: Vec<String> = keys.iter().map(ToString::to_string).collect();
        let turned = turned(a, b, &keys).into_iter();
        turned
            .map(|(account, what, is)| format!("{account} {what}: {is:?}"))
            .collect()
    };
    let both = json!({ "both": [{ "key": "k1" }, { "key": "k2" }] });
    let (nobody, two) = (world(&json!("nobody"), 0), world(&both, 1));
    assert_eq!(told(&nobody, &two, &["k1"]), [""; 0]);
    assert_eq!(
        told(&nobody, &two, &["k1", "k2"]),
        [
            "far any act not listed: Yes",
            "far changing its law: Yes",
            "far cancelling a change: Yes",
            "me any act not listed: Yes",
            "me changing its law: Yes",
            "me cancelling a change: Yes",
        ]
    );
    // At the last revision nobody changes the law, whoever it names.
    let last = world(&both, 9_007_199_254_740_991);
    assert_eq!(
        told(&two, &last, &["k1", "k2"]),
        ["me changing its law: No", "me cancelling a change: No"]
    );
}

#[test]
fn a_module_that_says_when_it_began_elsewhere_goes_into_a_young_law() {
    let old = Law::single(Validator::Key("k".into()));
    let grant = parse_grant(
        &json!({ "id": "module:m/g", "holder": "anyone", "acts": ["read"], "since": 7 }),
    );
    let next = with_module(&old, "module:m/", vec![grant.expect("a grant")]).expect("goes in");
    assert_eq!(next.grants[0].since, 0);
    assert_eq!(parse_law(&law_json(&next)).expect("a file holds it"), next);
}

#[test]
fn a_preview_names_what_no_question_about_who_may_shows() {
    let g = |id: &str, more: Value| {
        let mut g =
            json!({ "id": id, "holder": { "account": "far", "level": "use" }, "acts": ["pay"] });
        g.as_object_mut()
            .expect("fields")
            .extend(more.as_object().expect("fields").clone());
        g
    };
    let world = |far: &str, delay: u64, levels: Value, grants: Value| {
        parse_accounts(&json!({
            "far": { "use": far, "sensitive": "nobody", "amend": "nobody", "defaultLevel": "sensitive" },
            "me": { "use": "nobody", "sensitive": "nobody", "amend": { "key": "k" }, "defaultLevel": "use",
                "levels": levels, "grants": grants, "amendDelay": delay },
        }))
        .expect("a world")
    };
    let (none, a, b) = (
        json!({}),
        g("a", json!({ "budget": 10, "acts": ["pay", "read"] })),
        g("b", json!({})),
    );
    let old = world("nobody", 0, none.clone(), json!([a, b]));
    let told = |new: &World| -> Vec<String> {
        let told = decided_anew(&old, new).into_iter();
        told.map(|(account, what)| format!("{account} {what}"))
            .collect()
    };
    assert_eq!(told(&old), [""; 0]);
    let capped = g("b", json!({ "cap": 20 }));
    let turned_round = g("a", json!({ "budget": 10, "acts": ["read", "pay"] }));
    for (new, expect) in [
        // a grant that pays before another decides what is left for its other acts
        (
            world("nobody", 0, none.clone(), json!([b, a])),
            vec!["me pay", "me read"],
        ),
        (
            world("nobody", 0, none.clone(), json!([a, capped])),
            vec!["me pay", "me read"],
        ),
        (
            world("nobody", 0, none.clone(), json!([turned_round, b])),
            vec!["me pay", "me read"],
        ),
        (
            world("nobody", 0, json!({ "sing": "sensitive" }), json!([a, b])),
            vec!["me sing"],
        ),
        (
            world("nobody", 9, none.clone(), json!([a, b])),
            vec!["me changing its law"],
        ),
        // who holds it is decided in another account
        (
            world("anyone", 0, none.clone(), json!([a, b])),
            vec!["me pay", "me read", "me leaving a grant"],
        ),
    ] {
        assert_eq!(told(&new), expect);
    }
}

#[test]
fn a_layer_of_another_version_is_read_from_no_object_either() {
    for (version, fine) in [(0, false), (1, true), (2, false)] {
        let layer = json!({ "version": version, "use": "nobody" });
        assert_eq!(colophon_law::file::parse_layer(&layer).is_ok(), fine);
    }
}

#[test]
fn a_rule_that_is_given_two_answers_is_unknown_and_each_is_asked_once() {
    let rule = RuleUse::new(&"1".repeat(64), &json!({})).expect("a rule");
    let mut law = Law::single(Validator::Rule(rule.clone()));
    law.amend = Validator::Nobody;
    let world = World {
        accounts: [("a".to_owned(), law)].into(),
    };
    let said = |answers: &[Answer]| {
        let says = answers.iter().map(|a| (rule.voice().to_owned(), *a));
        ruled_at(&world, 0, &says.collect(), &[], "a", "read")
    };
    let (yes, no) = (Answer::Yes, Answer::No);
    assert_eq!([said(&[yes]), said(&[no])], [yes, no]);
    for twice in [[yes, no], [no, yes], [yes, yes], [no, no]] {
        assert_eq!(said(&twice), Answer::Unknown);
    }
    let question = Question {
        act: "read".into(),
        account: "a".into(),
        at: 0,
    };
    assert_eq!(ask([rule.clone(), rule], |_| None, &question).len(), 1);
}

#[test]
fn no_way_to_change_a_law_leaves_one_that_nobody_can_read() {
    let mut deep = Validator::Key("k".into());
    for _ in 0..80 {
        deep = Validator::Either(Box::new(Validator::Nobody), Box::new(deep));
    }
    let old = Law::single(Validator::Key("k".into()));
    let mut new = old.clone();
    new.veto = deep;
    let world = World {
        accounts: [("a".to_owned(), old.clone())].into(),
    };
    let keys = ["k".to_owned()];
    let refused = amend_checked(&world, &keys, "a", new.clone());
    assert!(matches!(refused, Err(Refusal::Unreadable(_))));
    let mut proposal = Proposal {
        target: "a".into(),
        new_law: new,
        keys: keys.to_vec(),
        made_at: 0,
        revision: 0,
    };
    assert!(enact(&world, 0, &proposal).is_none());
    proposal.new_law = old;
    assert!(enact(&world, 0, &proposal).is_some());
}

#[test]
fn what_no_file_can_hold_is_neither_an_act_nor_a_time() {
    let world = World {
        accounts: [("a".to_owned(), Law::single(Validator::Anyone))].into(),
    };
    let at = |now, act| ruled_at(&world, now, &vec![], &[], "a", act);
    assert_eq!(at(9_007_199_254_740_991, "read"), Answer::Yes);
    assert_eq!(at(9_007_199_254_740_992, "read"), Answer::Unknown);
    for act in ["a\"b", "a\\b", "a\nb", "a\0b"] {
        assert_eq!(at(0, act), Answer::No);
        let link = Link {
            target: "a".into(),
            grant: "g".into(),
            issuer: vec![],
            to: "k".into(),
            acts: vec![act.into()],
            since: 0,
            pass_on: false,
            expires: None,
        };
        assert!(!permits_via(&world, &["k".into()], &link, "a", act));
        assert!(!permits_amount(
            &world,
            0,
            &[],
            "a",
            act,
            1,
            &BTreeMap::new()
        ));
        assert!(paying_grant(&world, 0, &[], "a", act, 1, &BTreeMap::new()).is_none());
        let statement = Statement {
            domain: "d".into(),
            target: "a".into(),
            what: What::Act(act.into()),
            seen: vec![("a".into(), 0)],
        };
        assert!(!permits_statement(&world, 0, "d", &[], &statement));
        let seen = json!([{ "account": "a", "revision": 0 }]);
        let one = json!({ "domain": "d", "target": "a", "act": act, "seen": seen });
        assert!(Signable::parse(&one).is_err());
        let parts = json!([{ "target": "a", "act": act }]);
        assert!(Signable::parse(&json!({ "domain": "d", "parts": parts, "seen": seen })).is_err());
    }
}

#[test]
fn a_name_is_never_shown_as_something_else() {
    let key = |k: &str| validator_text(&Validator::Key(k.into()), &Plain);
    assert_eq!(key("phoneKey"), "key phoneKey");
    assert_eq!(key("Mike's phone"), "key \"Mike's phone\"");
    assert_eq!(key("anyone"), "key anyone");
    assert_eq!(key("both(a, b)"), "key \"both(a, b)\"");
    let account = |a: &str| validator_text(&Validator::Account(a.into(), Level::Use), &Plain);
    assert_eq!(account("phoneKey"), "phoneKey");
    assert_eq!(account("mike at amend"), "account \"mike at amend\"");
    let acts = |acts: &[&str]| acts_text(&acts.iter().map(|a| a.to_string()).collect::<Vec<_>>());
    let told = [
        acts(&["read, pay"]),
        acts(&["read", "pay"]),
        acts(&[""]),
        acts(&[]),
    ];
    assert_eq!(told, ["\"read, pay\"", "read, pay", "\"\"", "nothing"]);
    assert_eq!(acts(&["nothing"]), "\"nothing\"");
    assert_eq!(
        acts(&["read (may pass it on)"]),
        "\"read (may pass it on)\""
    );
}
