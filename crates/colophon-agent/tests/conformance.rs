//! The cases an implementation in any language is held to (`conformance/agent.json`), and the four
//! kinds as the library's core reads them.
#![allow(clippy::unwrap_used)]

use colophon_agent::{apply, kinds, rule, Brief, OWN_KINDS};
use colophon_core::v05::kinds::Kinds;
use serde_json::{json, Value};

fn cases() -> Value {
    serde_json::from_str(include_str!("../conformance/agent.json")).unwrap()
}

fn each(section: &str, run: impl Fn(&Value) -> (Value, Value)) {
    let all = cases();
    let list = all[section].as_array().unwrap();
    assert!(!list.is_empty());
    for case in list {
        let (got, expected) = run(case);
        assert_eq!(got, expected, "{section}: {}", case["name"]);
    }
}

#[test]
fn briefs() {
    each("briefs", |c| (json!(Brief::read(&c["brief"]).is_ok()), c["ok"].clone()));
}

#[test]
fn whose_request_it_is() {
    each("takes", |c| (rule("takes", c).unwrap(), c["expect"].clone()));
}

#[test]
fn judging() {
    let all = cases();
    let core = Kinds::parse(kinds()).unwrap();
    each("judge", |c| {
        let input = json!({"brief": all["brief"], "records": all["records"], "ground": c["ground"], "answer": c["answer"]});
        let got = match rule("judge", &input) {
            Err(why) => json!({"refused": why}),
            Ok(j) => {
                let record = json!({"id": "r", "reply": j["reply"], "changes": j["changes"]});
                core.get("request").unwrap().check(&record).unwrap();
                // Every record afterwards, not only the ones that were meant to change.
                let mut after = all["records"].clone();
                for change in j["changes"].as_object().unwrap().values().filter(|c| c["form"] == "done") {
                    let (kind, id) = (change["kind"].as_str().unwrap(), change["id"].as_str().unwrap());
                    if let Some(Value::Object(mut fields)) = apply(change, all["records"][kind].get(id), "removed") {
                        fields.remove("id");
                        for (f, v) in fields {
                            after[kind][id][f] = v;
                        }
                    }
                }
                assert_eq!(after, c["after"], "after: {}", c["name"]);
                j
            }
        };
        (got, c["expect"].clone())
    });
}

#[test]
fn the_rest_of_the_rules() {
    for name in ["covers", "serves", "take", "putBack", "apply", "stands", "undo", "outcome", "standing"] {
        each(name, |c| (rule(name, c).unwrap(), c["expect"].clone()));
    }
    assert!(rule("sudo", &json!({})).is_err());
}

/// The core takes the documents, and they are the ones the rules speak of.
#[test]
fn the_kinds() {
    let kinds = kinds();
    let names: Vec<_> = kinds.iter().map(|k| k["name"].as_str().unwrap().to_string()).collect();
    assert_eq!(names, OWN_KINDS);
    Kinds::parse(kinds).unwrap();
}
