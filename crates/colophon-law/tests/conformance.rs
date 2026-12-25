//! Every line of the Lean model's conformance vectors, answered by this crate.
//! Source of the files: `conformance/SOURCE`.

use std::collections::BTreeMap;

use colophon_law::file::{open_law, Reading};
use colophon_law::file::{
    parse_accounts, parse_json, parse_law, parse_link, parse_statement, read_law, validator_json,
};
use colophon_law::model::{
    amend_now, amend_statement_at, cancel, edges_into, enact, newly_allowed, newly_refused,
    permits, permits_amount, permits_at, permits_chain, permits_statement, permits_via,
    preview_all, propose, propose_recovery, recover, requirements, spend, warnings, KeyId, Law,
    Ledger, Proposal, Reason, Signed, Source, Warning, World,
};
use serde_json::{json, Value};

fn load() -> (BTreeMap<String, World>, Vec<Value>) {
    let worlds_text = include_str!("../conformance/worlds.json");
    let j = parse_json(worlds_text).expect("worlds.json reads");
    let mut worlds = BTreeMap::new();
    for (name, accts) in j["worlds"].as_object().expect("worlds") {
        worlds.insert(name.clone(), parse_accounts(accts).expect("world reads"));
    }
    let vectors = include_str!("../conformance/vectors.jsonl")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("vector line"))
        .collect();
    (worlds, vectors)
}

fn keys(v: &Value) -> Vec<KeyId> {
    strs(v)
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .expect("list")
        .iter()
        .map(|a| a.as_str().expect("name").to_owned())
        .collect()
}

fn source_json(s: &Source) -> Value {
    match s {
        Source::Key(k) => json!({"key": k}),
        Source::Rule(r) => r.to_json(),
        Source::Account(a, l) => json!({"account": a, "level": l.name()}),
    }
}

fn reason_json(r: &Reason) -> Value {
    match r {
        Reason::Level(l) => json!({"level": l.name()}),
        Reason::Grant { acts, pass_on } => json!({"grant": acts, "passOn": pass_on}),
        Reason::Recovery => json!("recovery"),
        Reason::Veto => json!("veto"),
    }
}

fn dedup(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v.dedup();
    v
}

#[test]
fn every_vector_matches_the_lean_model() {
    let (worlds, vectors) = load();
    assert!(vectors.len() > 10_000, "expected the full vector set");
    let w = |v: &Value, k: &str| {
        worlds
            .get(v[k].as_str().expect("world name"))
            .expect("known world")
    };
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures = vec![];
    for (i, v) in vectors.iter().enumerate() {
        let kind = v["kind"].as_str().expect("kind").to_owned();
        let ok = match kind.as_str() {
            "permit" => {
                let world = w(v, "world");
                let target = v["target"].as_str().expect("target");
                let act = v["act"].as_str().expect("act");
                permits(world, &keys(&v["keys"]), target, act)
                    == v["expect"].as_bool().expect("expect")
            }
            "link" => {
                let link = parse_link(&v["link"]).expect("link reads");
                permits_via(
                    w(v, "world"),
                    &keys(&v["keys"]),
                    &link,
                    v["target"].as_str().expect("target"),
                    v["act"].as_str().expect("act"),
                ) == v["expect"].as_bool().expect("expect")
            }
            "amend" => {
                let law = parse_law(&v["law"]).expect("law reads");
                amend_now(
                    w(v, "world"),
                    0,
                    &keys(&v["keys"]),
                    v["target"].as_str().expect("target"),
                    law,
                )
                .is_some()
                    == v["expect"].as_bool().expect("expect")
            }
            "edges" => {
                let got: Vec<String> = edges_into(
                    w(v, "world"),
                    v["target"].as_str().expect("target"),
                )
                .iter()
                .map(|e| {
                    json!({"source": source_json(&e.source), "reason": reason_json(&e.reason)})
                        .to_string()
                })
                .collect();
                let want: Vec<String> = v["expect"]
                    .as_array()
                    .expect("edges")
                    .iter()
                    .map(|e| json!({"source": e["source"], "reason": e["reason"]}).to_string())
                    .collect();
                // compared as a set: expanding atLeast repeats sources
                dedup(got) == dedup(want)
            }
            "preview" => {
                let (b, a) = (w(v, "before"), w(v, "after"));
                let ks = keys(&v["keys"]);
                let t = v["target"].as_str().expect("target");
                let acts = strs(&v["acts"]);
                newly_allowed(b, a, &ks, t, &acts) == strs(&v["allowed"])
                    && newly_refused(b, a, &ks, t, &acts) == strs(&v["refused"])
            }
            "permitAt" => {
                permits_at(
                    w(v, "world"),
                    v["now"].as_u64().expect("now"),
                    &keys(&v["keys"]),
                    v["target"].as_str().expect("target"),
                    v["act"].as_str().expect("act"),
                ) == v["expect"].as_bool().expect("expect")
            }
            "permitAmount" => {
                let mut ledger = Ledger::new();
                for x in v["spent"].as_array().expect("spent") {
                    spend(
                        &mut ledger,
                        x["grant"].as_str().expect("grant"),
                        x["since"].as_u64().expect("since"),
                        x["amount"].as_u64().expect("amount"),
                    );
                }
                permits_amount(
                    w(v, "world"),
                    v["now"].as_u64().expect("now"),
                    &keys(&v["keys"]),
                    v["target"].as_str().expect("target"),
                    v["act"].as_str().expect("act"),
                    v["amount"].as_u64().expect("amount"),
                    &ledger,
                ) == v["expect"].as_bool().expect("expect")
            }
            "chain" => {
                let chain: Vec<_> = v["chain"]
                    .as_array()
                    .expect("chain")
                    .iter()
                    .map(|l| parse_link(l).expect("link reads"))
                    .collect();
                permits_chain(
                    w(v, "world"),
                    v["now"].as_u64().expect("now"),
                    &keys(&v["keys"]),
                    &chain,
                    v["target"].as_str().expect("target"),
                    v["act"].as_str().expect("act"),
                ) == v["expect"].as_bool().expect("expect")
            }
            "install" => {
                let world = w(v, "world");
                let old = world
                    .law(v["target"].as_str().expect("target"))
                    .expect("target exists");
                let installed: Law = old.install(&parse_law(&v["law"]).expect("law reads"));
                installed == parse_law(&v["expect"]).expect("expected law reads")
            }
            "propose" => {
                let world = w(v, "world");
                let t = v["target"].as_str().expect("target");
                let law = world
                    .law(t)
                    .cloned()
                    .unwrap_or_else(|| Law::single(colophon_law::Validator::Nobody));
                propose(world, 0, &keys(&v["keys"]), t, law).is_some()
                    == v["expect"].as_bool().expect("expect")
            }
            "cancel" => {
                cancel(
                    w(v, "world"),
                    &keys(&v["keys"]),
                    v["target"].as_str().expect("target"),
                )
                .is_some()
                    == v["expect"].as_bool().expect("expect")
            }
            "enact" => {
                let p = &v["proposal"];
                let prop = Proposal {
                    target: p["target"].as_str().expect("target").to_owned(),
                    new_law: parse_law(&p["law"]).expect("law reads"),
                    keys: keys(&p["keys"]),
                    made_at: p["madeAt"].as_u64().expect("madeAt"),
                    revision: p["revision"].as_u64().expect("revision"),
                };
                enact(w(v, "world"), v["now"].as_u64().expect("now"), &prop).is_some()
                    == v["expect"].as_bool().expect("expect")
            }
            "statement" => {
                let ev: Vec<Signed> = v["evidence"]
                    .as_array()
                    .expect("evidence")
                    .iter()
                    .map(|e| Signed {
                        key: e["key"].as_str().expect("key").to_owned(),
                        statement: parse_statement(&e["statement"]).expect("statement reads"),
                    })
                    .collect();
                let st = parse_statement(&v["statement"]).expect("statement reads");
                permits_statement(
                    w(v, "world"),
                    v["now"].as_u64().expect("now"),
                    v["domain"].as_str().expect("domain"),
                    &ev,
                    &st,
                ) == v["expect"].as_bool().expect("expect")
            }
            "requirements" => {
                let got: Vec<Value> = requirements(
                    w(v, "world"),
                    v["target"].as_str().expect("target"),
                )
                .iter()
                .map(|(r, val)| json!({"reason": reason_json(r), "requires": validator_json(val)}))
                .collect();
                Value::Array(got) == v["expect"]
            }
            "warnings" => {
                let got: Vec<Value> =
                    warnings(w(v, "world"), v["target"].as_str().expect("target"))
                        .into_iter()
                        .map(|x| match x {
                            Warning::GrantToBareKey { grant, key } => {
                                json!({"grantToBareKey": {"grant": grant, "key": key}})
                            }
                            Warning::LawFrozen => json!("lawFrozen"),
                            Warning::LawOpen => json!("lawOpen"),
                            Warning::NamesMissingAccount(a) => json!({"namesMissingAccount": a}),
                            Warning::LockedOut => json!("lockedOut"),
                            Warning::VetoOpen => json!("vetoOpen"),
                            Warning::ChangeWaitsOnRule => json!("changeWaitsOnRule"),
                        })
                        .collect();
                Value::Array(got) == v["expect"]
            }
            "previewAll" => {
                let got: Vec<String> = preview_all(
                    w(v, "before"),
                    w(v, "after"),
                    &keys(&v["keys"]),
                    &strs(&v["acts"]),
                )
                .into_iter()
                .map(|(a, al, re)| json!({"account": a, "allowed": al, "refused": re}).to_string())
                .collect();
                let want: Vec<String> = v["expect"].as_array().expect("expect").iter()
                    .map(|e| json!({"account": e["account"], "allowed": e["allowed"], "refused": e["refused"]}).to_string()).collect();
                dedup(got) == dedup(want)
            }
            "amendStatement" => {
                let law = parse_law(&v["law"]).expect("law reads");
                let d = colophon_law::evidence::law_digest(&law);
                let fix = |st: &Value| {
                    let mut st = st.clone();
                    if st["amend"] == "$LAW" {
                        st["amend"] = json!(d);
                    }
                    parse_statement(&st).expect("statement reads")
                };
                let ev: Vec<Signed> = v["evidence"]
                    .as_array()
                    .expect("evidence")
                    .iter()
                    .map(|e| Signed {
                        key: e["key"].as_str().expect("key").to_owned(),
                        statement: fix(&e["statement"]),
                    })
                    .collect();
                amend_statement_at(
                    w(v, "world"),
                    v["now"].as_u64().expect("now"),
                    v["madeAt"].as_u64().expect("madeAt"),
                    v["domain"].as_str().expect("domain"),
                    &ev,
                    &fix(&v["statement"]),
                    &law,
                    &d,
                )
                .is_some()
                    == v["expect"].as_bool().expect("expect")
            }
            "lawcheck" => {
                let law = read_law(v["text"].as_str().expect("text")).expect("lawcheck text reads");
                let mut world = World::default();
                let acct = v["account"].as_str().expect("account").to_owned();
                world.accounts.insert(acct.clone(), law);
                permits(
                    &world,
                    &keys(&v["keys"]),
                    &acct,
                    v["act"].as_str().expect("act"),
                ) == v["expect"].as_bool().expect("expect")
            }
            "resolve" | "resolvecheck" => {
                let texts: Vec<&str> = v["layers"]
                    .as_array()
                    .expect("layers")
                    .iter()
                    .map(|t| t.as_str().expect("text"))
                    .collect();
                let law = colophon_law::file::resolve_texts(&texts);
                let got = match (kind.as_str(), law) {
                    ("resolve", l) => l.is_some(),
                    (_, None) => false,
                    (_, Some(law)) => {
                        let mut world = World::default();
                        let acct = v["account"].as_str().expect("account").to_owned();
                        world.accounts.insert(acct.clone(), law);
                        permits(
                            &world,
                            &keys(&v["keys"]),
                            &acct,
                            v["act"].as_str().expect("act"),
                        )
                    }
                };
                got == v["expect"].as_bool().expect("expect")
            }
            "restamped" => {
                let world = w(v, "world");
                let old = world
                    .law(v["target"].as_str().expect("target"))
                    .expect("target exists");
                let got = old.restamped(&parse_law(&v["law"]).expect("law reads"));
                json!(got) == v["expect"]
            }
            "lawread" => {
                let got = match open_law(v["text"].as_str().expect("text")) {
                    Reading::Law(_) => "law",
                    Reading::UpdateRequired(_) => "update",
                    Reading::Malformed(_) => "malformed",
                };
                got == v["expect"].as_str().expect("expect")
            }
            "proposeRecovery" => {
                let world = w(v, "world");
                let t = v["target"].as_str().expect("target");
                let law = world
                    .law(t)
                    .cloned()
                    .unwrap_or_else(|| Law::single(colophon_law::Validator::Nobody));
                propose_recovery(world, 0, &keys(&v["keys"]), t, law).is_some()
                    == v["expect"].as_bool().expect("expect")
            }
            "recover" => {
                let p = &v["proposal"];
                let prop = Proposal {
                    target: p["target"].as_str().expect("target").to_owned(),
                    new_law: parse_law(&p["law"]).expect("law reads"),
                    keys: keys(&p["keys"]),
                    made_at: p["madeAt"].as_u64().expect("madeAt"),
                    revision: p["revision"].as_u64().expect("revision"),
                };
                recover(w(v, "world"), v["now"].as_u64().expect("now"), &prop).is_some()
                    == v["expect"].as_bool().expect("expect")
            }
            "law" => {
                read_law(v["text"].as_str().expect("text")).is_ok()
                    == v["expect"].as_bool().expect("expect")
            }
            other => panic!(
                "line {}: unknown kind {other}: this crate is behind the model",
                i + 1
            ),
        };
        *counts.entry(kind.clone()).or_default() += 1;
        if !ok {
            failures.push(format!("line {}: {}", i + 1, v));
        }
    }
    eprintln!("vectors by kind: {counts:?}");
    assert!(
        failures.is_empty(),
        "{} of {} vectors disagree:\n{}",
        failures.len(),
        vectors.len(),
        failures[..failures.len().min(20)].join("\n")
    );
}

#[test]
fn duplicate_keys_are_refused() {
    // The rule in LawFile.lean; the Lean reader cannot detect it, so there is no generated vector.
    assert!(read_law(r#"{"use":"anyone","use":"nobody","sensitive":"anyone","amend":"anyone","defaultLevel":"use"}"#).is_err());
    assert!(read_law(r#"{"use":"anyone","sensitive":"anyone","amend":"anyone","defaultLevel":"use","levels":{"a":"use","a":"amend"}}"#).is_err());
}

#[test]
fn the_three_functions_match_the_models_bindings() {
    use colophon_law::evidence::{digest, law_digest, statement_bytes};
    use colophon_law::{evidence::canonical, file::law_json_normal};
    let mut n = 0;
    for line in include_str!("../conformance/bindings.jsonl")
        .lines()
        .filter(|l| !l.trim().is_empty())
    {
        let b: Value = serde_json::from_str(line).expect("binding line");
        match b["kind"].as_str().expect("kind") {
            "lawDigest" => {
                let law = parse_law(&b["law"]).expect("law");
                assert_eq!(
                    canonical(&law_json_normal(&law)),
                    b["text"].as_str().expect("text"),
                    "canonical text"
                );
                assert_eq!(law_digest(&law), b["digest"].as_str().expect("digest"));
            }
            "accountId" => {
                let law = parse_law(&b["law"]).expect("law");
                assert_eq!(
                    colophon_law::store::account_id(&law, b["nonce"].as_str().expect("nonce")),
                    b["id"].as_str().expect("id")
                );
            }
            "statementBytes" => {
                let st = parse_statement(&b["statement"]).expect("statement");
                let bytes = statement_bytes(&st);
                assert_eq!(
                    String::from_utf8_lossy(&bytes),
                    b["text"].as_str().expect("text")
                );
                assert_eq!(digest(&bytes), b["sha256"].as_str().expect("sha256"));
            }
            other => panic!("unknown binding {other}"),
        }
        n += 1;
    }
    assert!(n >= 30);
}

/// A big threshold is counted, never spelled out: 32 of 64 would be ~1.8e18 branches expanded.
#[test]
fn a_big_threshold_stays_small() {
    let of: Vec<Value> = (0..64).map(|i| json!({"key": format!("k{i}")})).collect();
    let v = json!({"atLeast": 32, "of": of});
    let text = json!({"use": v, "sensitive": v, "amend": v, "defaultLevel": "use", "levels": {},
        "grants": [{"id": "g", "holder": v, "acts": ["read"]}]})
    .to_string();
    let law = read_law(&text).expect("reads");
    let mut world = World::default();
    world.accounts.insert("me".into(), law.clone());
    let keys: Vec<String> = (0..32).map(|i| format!("k{i}")).collect();
    let t = std::time::Instant::now();
    assert!(colophon_law::evidence::law_digest(&law).len() == 64);
    assert!(permits(&world, &keys, "me", "read"));
    assert!(!permits(&world, &keys[1..], "me", "read"));
    assert_eq!(requirements(&world, "me").len(), 6);
    let _ = warnings(&world, "me");
    let _ = colophon_law::show::mermaid(&world, &colophon_law::show::Plain);
    assert!(t.elapsed().as_secs() < 2, "took {:?}", t.elapsed());
}

/// `seen` rises by code point (UTF-8 byte order), as Lean orders strings, not by UTF-16 units.
#[test]
fn seen_order_is_code_point_order() {
    let mut world = World::default();
    let (bmp, astral) = ("\u{FF5E}".to_owned(), "\u{1F600}".to_owned());
    world
        .accounts
        .insert(bmp.clone(), Law::single(colophon_law::Validator::Anyone));
    world
        .accounts
        .insert(astral.clone(), Law::single(colophon_law::Validator::Anyone));
    assert!(world.fresh(&[(bmp.clone(), 0), (astral.clone(), 0)]));
    assert!(!world.fresh(&[(astral, 0), (bmp, 0)]));
}
