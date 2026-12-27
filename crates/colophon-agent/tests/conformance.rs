//! The cases an implementation in any language is held to (`conformance/agent.json` and `conformance/area.json`), and
//! the four kinds as the library's core reads them.
#![allow(clippy::unwrap_used)]

use colophon_agent::{apply, kinds, rule, Brief, OWN_KINDS};
use colophon_core::model::OperationView;
use colophon_core::v05::kinds::{KindState, Kinds};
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
        // A case may bring its own brief, kinds and records.
        let of = |k: &str| c.get(k).unwrap_or(&all[k]).clone();
        let input = json!({"brief": of("brief"), "kinds": of("kinds"), "records": of("records"), "ground": c["ground"], "answer": c["answer"]});
        let got = match rule("judge", &input) {
            Err(why) => json!({"refused": why}),
            Ok(j) => {
                let record = json!({"id": "r", "reply": j["reply"], "changes": j["changes"]});
                core.get("request").unwrap().check(&record).unwrap();
                // Every record afterwards, not only the ones that were meant to change.
                let mut after = of("records");
                for change in j["changes"].as_object().unwrap().values().filter(|c| c["form"] == "done") {
                    let (kind, id) = (change["kind"].as_str().unwrap(), change["id"].as_str().unwrap());
                    if let Some(Value::Object(mut fields)) = apply(change, of("records")[kind].get(id), "removed") {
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
        each(name, |c| {
            // A case may bring its own kinds.
            let mut input = c.clone();
            if input.get("kinds").is_none() {
                input["kinds"] = cases()["kinds"].clone();
            }
            (rule(name, &input).unwrap(), c["expect"].clone())
        });
    }
    // Without the kinds nobody can say what can't be undone, so none of these answers.
    for name in ["take", "putBack", "undo"] {
        assert!(rule(name, &json!({"changes": {}, "place": "0", "change": {}, "now": {}})).is_err_and(|e| e.contains("kinds")), "{name}");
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
    // The cases' own app is one the core takes too.
    Kinds::parse(cases()["kinds"].as_array().unwrap().clone()).unwrap();
}

/// `lasting` is said of a change exactly when the library's core refuses its undo.
#[test]
fn what_lasts_is_what_the_core_refuses_to_undo() {
    let app = |rules: Value| {
        vec![json!({"name": "thing", "version": 2, "merge": "fields", "maxBytes": 4096, "required": [], "rules": rules,
            "fields": {"n": {"type": "integer"}, "on": {"type": "boolean"}, "other": {"type": "string", "max": 9}, "s": {"type": "string", "max": 9}}})]
    };
    let brief = json!({"format": "colophon/agent/1", "name": "x", "about": "x", "namespace": "x", "instructions": "x", "see": ["thing"], "touch": {"thing": ["n", "on", "s"]}});
    let steps = |from: &str, to: &str| json!({"": [from, to], from: [to]});
    let both = |from: &str, to: &str| json!({"": [from, to], from: [to], to: [from]});
    let (mut lasted, mut undone) = (0, 0);
    for (field, a, b) in [("s", json!("a"), json!("b")), ("n", json!(1), json!(2)), ("on", json!(false), json!(true))] {
        let word = |v: &Value| v.as_str().map_or(v.to_string(), str::to_string);
        for rules in [json!({}), json!({"once": [field]}), json!({"transitions": {field: steps(&word(&a), &word(&b))}}), json!({"transitions": {field: both(&word(&a), &word(&b))}})] {
            for before in [None, Some(a.clone())].into_iter().chain((field == "s").then(|| Some(json!("")))) {
                let kinds = app(rules.clone());
                let mut first = json!({"id": "t", "other": "o"});
                if let Some(v) = &before {
                    first[field] = v.clone();
                }
                let mut state = KindState::new(std::sync::Arc::new(Kinds::parse(kinds.clone()).unwrap()));
                let mut clock = 0;
                let mut write = |state: &mut KindState, payload: &Value| {
                    clock += 1;
                    let refused = |s: &KindState| serde_json::to_value(s).unwrap()["invalid"].as_u64().unwrap();
                    let was = refused(state);
                    state.apply(&OperationView {
                        id: format!("{clock:032x}"), kind: "thing".into(), author: "a".repeat(32), author_label: "A".into(), origin: "person".into(),
                        clock, authority: None, created: "2026-12-26T00:00:00Z".into(), payload: payload.clone(),
                    });
                    refused(state) == was
                };
                let input = json!({"brief": brief, "kinds": kinds, "records": {"thing": {"t": first}},
                    "ground": {"job": "r", "agent": "a", "text": "do it", "now": "2026-12-26T00:00:00Z", "offersOnly": false},
                    "answer": {"reply": "", "changes": [{"kind": "thing", "record": "t", "is": {"other": "o"}, "set": {field: b}, "label": "x", "quote": "do it"}]}});
                let change = rule("judge", &input).unwrap()["changes"]["0"].clone();
                // Only what the core takes in the first place says anything about its undo.
                if !write(&mut state, &first) || !write(&mut state, &json!({"id": "t", field: b})) {
                    continue;
                }
                let back = json!({"id": "t", field: before.clone().unwrap_or(Value::Null)});
                let taken = write(&mut state, &back);
                assert_eq!(change["lasting"] == true, !taken, "{field} {rules} {before:?}: {change}");
                assert_eq!(change["form"], if taken { "done" } else { "offer" });
                if taken { undone += 1 } else { lasted += 1 }
            }
        }
    }
    assert!(lasted > 5 && undone > 5, "{lasted} {undone}");
}

fn file(name: &str) -> Option<Value> {
    let text = match name {
        "area-links" => include_str!("../conformance/area-links.json"),
        "area-list" => include_str!("../conformance/area-list.json"),
        "area-reading" => include_str!("../conformance/area-reading.json"),
        "showcase-links" => include_str!("../conformance/showcase-links.json"),
        "showcase-list" => include_str!("../conformance/showcase-list.json"),
        _ => return None,
    };
    Some(serde_json::from_str(text).unwrap())
}

/// Puts a value at a pointer, or takes it away.
fn put(input: &mut Value, pointer: &str, value: Option<Value>) {
    let (parent, last) = pointer.rsplit_once('/').unwrap();
    match input.pointer_mut(parent).unwrap_or_else(|| panic!("{pointer}")) {
        Value::Array(list) => list[last.parse::<usize>().unwrap()] = value.unwrap(),
        parent => match value {
            Some(value) => drop(parent.as_object_mut().unwrap().insert(last.into(), value)),
            None => assert!(parent.as_object_mut().unwrap().remove(last).is_some(), "{pointer}"),
        },
    }
}

/// Every input of `conformance/area.json`, with its rule, its case and where it stands.
fn area_inputs() -> Vec<(String, Value, String, Value)> {
    let all: Value = serde_json::from_str(include_str!("../conformance/area.json")).unwrap();
    let mut out = vec![];
    for (rule, cases) in all.as_object().unwrap().iter().filter(|(_, cases)| cases.is_array()) {
        for case in cases.as_array().unwrap() {
            let mut input = case.clone();
            for field in ["area", "showcase", "changes", "kinds", "records", "card"] {
                let named = case[field].as_str().and_then(|name| file(name).or_else(|| all["given"].get(name).cloned()));
                if let Some(value) = named {
                    input[field] = value;
                }
            }
            for (pointer, value) in case["but"].as_object().into_iter().flatten() {
                put(&mut input, pointer, Some(value.clone()));
            }
            for (pointer, fill) in case["fill"].as_object().into_iter().flatten() {
                put(&mut input, pointer, Some(json!(fill[0].as_str().unwrap().repeat(fill[1].as_u64().unwrap() as usize))));
            }
            for pointer in case["without"].as_array().into_iter().flatten() {
                put(&mut input, pointer.as_str().unwrap(), None);
            }
            let name = format!("{rule}: {}", case["name"].as_str().unwrap());
            match case["each"]["values"].as_array() {
                None => out.push((rule.clone(), case.clone(), name, input)),
                Some(values) => out.extend(values.iter().map(|value| {
                    let mut input = input.clone();
                    put(&mut input, case["each"]["pointer"].as_str().unwrap(), Some(value.clone()));
                    (rule.clone(), case.clone(), format!("{name}: {:.80}", value.to_string()), input)
                })),
            }
        }
    }
    out
}

#[test]
fn areas_cards_and_showcases() {
    let all = area_inputs();
    for (name, case, at, input) in &all {
        let got = rule(name, input);
        if let Some(words) = case["refused"].as_str() {
            let why = got.expect_err(at);
            assert!(why.contains(words), "{at}: {why}");
            continue;
        }
        let got = got.unwrap_or_else(|why| panic!("{at}: {why}"));
        if let Some(expected) = case.get("expect") {
            assert_eq!(&got, expected, "{at}");
        } else {
            for (pointer, expected) in case["at"].as_object().unwrap_or_else(|| panic!("{at}: expects nothing")) {
                assert_eq!(got.pointer(pointer).unwrap_or(&Value::Null), expected, "{at}: {pointer}");
            }
        }
        // What a rule makes is something the next rule takes.
        if name == "changesCard" && got["ok"] == true {
            assert_eq!(rule("card", &json!({"card": got["card"], "from": "host"})).unwrap()["ok"], true, "{at}");
        }
    }
    let cards: Value = serde_json::from_str(include_str!("../cards.json")).unwrap();
    assert_eq!(rule("cards", &Value::Null).unwrap(), cards);
}

/// Whatever stands anywhere in an input, a rule answers or refuses. It never panics.
#[test]
fn nothing_breaks_a_rule() {
    fn places(value: &Value, at: &str, out: &mut Vec<String>) {
        let mut go = |key: &str, v: &Value| {
            let at = format!("{at}/{}", key.replace('~', "~0").replace('/', "~1"));
            places(v, &at, out);
            out.push(at);
        };
        match value {
            Value::Object(m) => m.iter().for_each(|(k, v)| go(k, v)),
            Value::Array(l) => l.iter().take(5).enumerate().for_each(|(n, v)| go(&n.to_string(), v)),
            _ => {}
        }
    }
    let deep = (0..100).fold(json!(1), |v, n| if n % 2 == 0 { json!([v]) } else { json!({"with": v}) });
    let nasty = [json!(null), json!(true), json!(-1), json!(1e308), json!(u64::MAX), json!("01"), json!("\u{202e}"), json!([]), json!({}),
        json!({"0": {"with": 0}, "01": {"with": 1}, "-1": [], "1": {"form": "offer", "set": 5}}), deep];
    let mut seen = std::collections::BTreeSet::new();
    for (name, _, _, input) in area_inputs().into_iter().filter(|(_, case, ..)| case.get("each").is_none() && case.get("refused").is_none()) {
        let mut all = vec![];
        places(&input, "", &mut all);
        for pointer in all.iter().filter(|p| !p.starts_with("/expect") && !p.starts_with("/at")) {
            if !seen.insert(format!("{name}{pointer}")) {
                continue;
            }
            for value in &nasty {
                let mut input = input.clone();
                *input.pointer_mut(pointer).unwrap() = value.clone();
                let _ = rule(&name, &input);
            }
        }
    }
    assert!(seen.len() > 500, "{}", seen.len());
}
