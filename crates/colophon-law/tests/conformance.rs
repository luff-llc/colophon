//! Every line of the Lean model's conformance vectors, answered by this crate.
//! Source of the files: `conformance/SOURCE`.

use std::collections::BTreeMap;

use colophon_law::file::{parse_accounts, parse_json, parse_law, parse_link, read_law};
use colophon_law::model::{
    amend, edges_into, newly_allowed, newly_refused, permits, permits_via, KeyId, Level, Reason,
    Source, World,
};
use serde_json::{json, Value};

fn load() -> (u32, BTreeMap<String, World>, Vec<Value>) {
    let worlds_text = include_str!("../conformance/worlds.json");
    let j = parse_json(worlds_text).expect("worlds.json reads");
    let depth = u32::try_from(j["depth"].as_u64().expect("depth")).expect("depth fits");
    let mut worlds = BTreeMap::new();
    for (name, accts) in j["worlds"].as_object().expect("worlds") {
        worlds.insert(name.clone(), parse_accounts(accts).expect("world reads"));
    }
    let vectors = include_str!("../conformance/vectors.jsonl")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("vector line"))
        .collect();
    (depth, worlds, vectors)
}

fn keys(v: &Value) -> Vec<KeyId> {
    v.as_array().expect("keys").iter().map(|k| k.as_u64().expect("key")).collect()
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array().expect("list").iter().map(|a| a.as_str().expect("name").to_owned()).collect()
}

fn source_json(s: &Source) -> Value {
    match s {
        Source::Key(k) => json!({"key": k}),
        Source::Account(a, l) => json!({"account": a, "level": l.name()}),
    }
}

fn reason_json(r: &Reason) -> Value {
    match r {
        Reason::Level(l) => json!({"level": l.name()}),
        Reason::Grant { acts, pass_on } => json!({"grant": acts, "passOn": pass_on}),
    }
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

#[test]
fn every_vector_matches_the_lean_model() {
    let (depth, worlds, vectors) = load();
    assert!(vectors.len() > 10_000, "expected the full vector set");
    let w = |v: &Value, k: &str| worlds.get(v[k].as_str().expect("world name")).expect("known world");
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut exact_agrees = 0usize;
    let mut failures = vec![];
    for (i, v) in vectors.iter().enumerate() {
        let kind = v["kind"].as_str().expect("kind").to_owned();
        let ok = match kind.as_str() {
            "permit" => {
                let world = w(v, "world");
                let target = v["target"].as_u64().expect("target");
                let act = v["act"].as_str().expect("act");
                let got = permits(world, depth, &keys(&v["keys"]), target, act);
                if colophon_law::exact::permits(world, &keys(&v["keys"]), target, act) == got {
                    exact_agrees += 1;
                }
                got == v["expect"].as_bool().expect("expect")
            }
            "link" => {
                let link = parse_link(&v["link"]).expect("link reads");
                permits_via(
                    w(v, "world"),
                    depth,
                    &keys(&v["keys"]),
                    &link,
                    v["target"].as_u64().expect("target"),
                    v["act"].as_str().expect("act"),
                ) == v["expect"].as_bool().expect("expect")
            }
            "amend" => {
                let law = parse_law(&v["law"]).expect("law reads");
                amend(w(v, "world"), depth, &keys(&v["keys"]), v["target"].as_u64().expect("target"), law)
                    .is_some()
                    == v["expect"].as_bool().expect("expect")
            }
            "edges" => {
                let got: Vec<String> = edges_into(w(v, "world"), v["target"].as_u64().expect("target"))
                    .iter()
                    .map(|e| json!({"source": source_json(&e.source), "reason": reason_json(&e.reason)}).to_string())
                    .collect();
                let want: Vec<String> = v["expect"]
                    .as_array()
                    .expect("edges")
                    .iter()
                    .map(|e| json!({"source": e["source"], "reason": e["reason"]}).to_string())
                    .collect();
                sorted(got) == sorted(want)
            }
            "preview" => {
                let (b, a) = (w(v, "before"), w(v, "after"));
                let ks = keys(&v["keys"]);
                let t = v["target"].as_u64().expect("target");
                let acts = strs(&v["acts"]);
                newly_allowed(b, a, depth, &ks, t, &acts) == strs(&v["allowed"])
                    && newly_refused(b, a, depth, &ks, t, &acts) == strs(&v["refused"])
            }
            "law" => read_law(v["text"].as_str().expect("text")).is_ok() == v["expect"].as_bool().expect("expect"),
            other => panic!("line {}: unknown kind {other}: this crate is behind the model", i + 1),
        };
        *counts.entry(kind.clone()).or_default() += 1;
        if !ok {
            failures.push(format!("line {}: {}", i + 1, v));
        }
    }
    eprintln!("vectors by kind: {counts:?}; exact evaluator agrees on {exact_agrees} permit lines");
    assert!(failures.is_empty(), "{} of {} vectors disagree:\n{}", failures.len(), vectors.len(), failures[..failures.len().min(20)].join("\n"));
    assert_eq!(exact_agrees, counts["permit"], "the depth-free evaluator disagrees with depth {depth}");
    let _ = Level::ALL;
}

#[test]
fn duplicate_keys_are_refused() {
    // The rule in LawFile.lean; the Lean reader cannot detect it, so there is no generated vector.
    assert!(read_law(r#"{"use":"anyone","use":"nobody","sensitive":"anyone","amend":"anyone","defaultLevel":"use"}"#).is_err());
    assert!(read_law(r#"{"use":"anyone","sensitive":"anyone","amend":"anyone","defaultLevel":"use","levels":{"a":"use","a":"amend"}}"#).is_err());
}
