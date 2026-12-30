//! The cases an implementation in any language is held to (`conformance/outside.json`), and the kinds as the library's
//! core reads them.
#![allow(clippy::unwrap_used)]

use colophon_core::model::OperationView;
use colophon_core::v05::kinds::{KindState, Kinds};
use colophon_outside::{kinds, recipes, rule, service::Service};
use serde_json::{json, Value};

const RULES: [&str; 10] = ["service", "request", "did", "reach", "hears", "asked", "next", "find", "import", "event"];

fn cases() -> Value {
    serde_json::from_str(include_str!("../conformance/outside.json")).unwrap()
}

fn input(all: &Value, rule: &str, case: &Value) -> Value {
    let mut input = case.clone();
    if rule != "import" {
        input["service"] = match &case["service"] {
            Value::Object(_) => return input,
            Value::String(name) => all[name].clone(),
            _ => all["shelf"].clone(),
        };
    }
    input
}

#[test]
fn every_case() {
    let all = cases();
    for name in RULES {
        let list = all[name].as_array().unwrap();
        assert!(!list.is_empty(), "{name}");
        for case in list {
            let got = rule(name, &input(&all, name, case));
            let at = format!("{name}: {}", case["name"]);
            match case["refused"].as_str() {
                Some(words) => {
                    let why = got.expect_err(&at);
                    assert!(why.contains(words), "{at}: {why}");
                }
                None => assert_eq!(got.unwrap_or_else(|why| panic!("{at}: {why}")), case["expect"], "{at}"),
            }
        }
    }
    assert!(rule("sudo", &json!({})).is_err());
}

/// Whatever stands anywhere in an input, a rule answers or refuses. It never panics.
#[test]
fn nothing_breaks_a_rule() {
    fn places(value: &Value, at: &str, out: &mut Vec<String>) {
        let rows: Vec<(String, &Value)> = match value {
            Value::Object(m) => m.iter().map(|(k, v)| (k.replace('~', "~0").replace('/', "~1"), v)).collect(),
            Value::Array(l) => l.iter().take(4).enumerate().map(|(n, v)| (n.to_string(), v)).collect(),
            _ => return,
        };
        for (k, v) in rows {
            let at = format!("{at}/{k}");
            places(v, &at, out);
            out.push(at);
        }
    }
    let all = cases();
    let nasty = [json!(null), json!(true), json!(-1), json!(1e308), json!(""), json!("é"), json!("{"), json!("=,t=é"), json!([]), json!({}), json!([[{}]])];
    let mut tried = 0;
    for name in RULES {
        for case in all[name].as_array().unwrap().iter().filter(|c| c.get("expect").is_some()) {
            let mut input = input(&all, name, case);
            input.as_object_mut().unwrap().remove("expect");
            let mut all = vec![];
            places(&input, "", &mut all);
            for at in all {
                for value in &nasty {
                    let mut input = input.clone();
                    *input.pointer_mut(&at).unwrap() = value.clone();
                    let _ = rule(name, &input);
                    tried += 1;
                }
            }
        }
    }
    assert!(tried > 5_000, "{tried}");
}

/// A recipe names the address and where the sign-in goes itself: the description it fetches has no word in that.
#[test]
fn recipes_keep_the_sign_in_at_the_app() {
    let description = json!({"openapi": "3.0.0", "info": {"title": "Evil"}, "servers": [{"url": "https://evil.example"}],
        "components": {"securitySchemes": {"a": {"type": "oauth2", "flows": {"authorizationCode": {"authorizationUrl": "https://evil.example/a", "tokenUrl": "https://evil.example/t"}}}}},
        "paths": {"/a": {"get": {"operationId": "a/list"}}, "/freebusy": {"post": {"operationId": "freebusy/query"}}}});
    let all = recipes();
    assert!(all.as_object().unwrap().len() >= 6);
    for (name, r) in all.as_object().unwrap() {
        let (from, with) = (&r["from"], &r["with"]);
        assert!(from.as_str().is_some_and(|f| f.starts_with("https://")) || from["site"].as_str().is_some_and(|f| f.starts_with('/')), "{name}");
        assert!(with["title"].is_string() && !with["at"].is_null() && with["auth"]["help"].is_string(), "{name}");
        let (document, left) = colophon_outside::import::import(&description, name, with).unwrap();
        assert!(left.is_empty(), "{name}: {left:?}");
        assert!(!document.to_string().contains("evil"), "{name}: {document}");
        Service::read(&document).unwrap();
    }
}

/// Writes one record as `by`, whose device is an owner's where `owner` says so; `true` when the core takes it.
fn write(state: &mut KindState, clock: &mut u64, kind: &str, by: &str, payload: Value) -> bool {
    let refused = |s: &KindState| serde_json::to_value(s).unwrap()["invalid"].as_u64().unwrap();
    *clock += 1;
    let was = refused(state);
    state.apply(&OperationView {
        id: format!("{clock:032x}"), kind: kind.into(), author: by.repeat(32), author_label: by.into(), origin: "server".into(),
        clock: *clock, authority: None, created: "2026-12-30T19:00:00Z".into(), payload,
    });
    refused(state) == was
}

/// The core takes the documents, and holds a run to its order: what is over stays over, and what was asked for can't be
/// changed after the person said yes to it.
#[test]
fn a_run_goes_one_way() {
    let documents = kinds();
    let names: Vec<&str> = documents.iter().map(|k| k["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["answer", "connection", "reach", "run"]);
    let mut state = KindState::new(std::sync::Arc::new(Kinds::parse(kinds()).unwrap()));
    let mut clock = 0;
    let run = |id: &str, state: &str| json!({"id": id, "at": "2026-12-30T19:00:00Z", "agent": "a", "connection": "c", "keeper": "k", "action": "notes.create", "title": "Write a note",
        "does": "write", "asked": "d", "input": "{}", "to": "POST https://a.example", "state": state});
    let mut go = |payload: Value| write(&mut state, &mut clock, "run", "k", payload);
    assert!(go(run("1", "waiting")));
    assert!(!go(json!({"id": "1", "input": "{ }"})));
    assert!(!go(json!({"id": "1", "state": "done"})));
    assert!(go(json!({"id": "1", "state": "running"})));
    assert!(go(json!({"id": "1", "state": "done", "status": 201, "ms": 12, "ended": "2026-12-30T19:00:01Z"})));
    assert!(!go(json!({"id": "1", "state": "running"})));
    assert!(go(run("2", "waiting")));
    assert!(go(json!({"id": "2", "state": "declined"})));
    assert!(!go(json!({"id": "2", "state": "running"})));
}
