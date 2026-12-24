//! The cases an implementation in any language is held to (`conformance/agent.json`), and the four
//! kinds as the library's core reads them.
#![allow(clippy::unwrap_used)]

use colophon_agent::{apply, judge, kinds, outcome, standing, stands, undo, Brief, Ground, OWN_KINDS};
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
    each("takes", |c| (json!(Brief::read(&c["brief"]).unwrap().is_for(&c["request"])), c["expect"].clone()));
}

#[test]
fn judging() {
    let all = cases();
    let brief = Brief::read(&all["brief"]).unwrap();
    let core = Kinds::parse(kinds()).unwrap();
    each("judge", |c| {
        let g = &c["ground"];
        let list = |k: &str| g[k].as_array().unwrap().clone();
        let ground = Ground {
            job: g["job"].as_str().unwrap(),
            agent: g["agent"].as_str().unwrap(),
            text: g["text"].as_str(),
            record: &|kind, id| all["records"][kind].get(id).cloned(),
            allows: &list("allows"),
            earlier: &list("earlier"),
            now: g["now"].as_str().unwrap(),
            offers_only: g["offersOnly"].as_bool().unwrap(),
        };
        let got = match judge(&brief, &ground, &c["answer"]) {
            Err(why) => json!({"refused": why}),
            Ok(j) => {
                let record = json!({"id": "r", "reply": j.reply, "changes": j.changes});
                core.get("request").unwrap().check(&record).unwrap();
                // Every record afterwards, not only the ones that were meant to change.
                let mut after = all["records"].clone();
                for change in j.changes.values().filter(|c| c["form"] == "done") {
                    let (kind, id) = (change["kind"].as_str().unwrap(), change["id"].as_str().unwrap());
                    if let Some(Value::Object(mut fields)) = apply(change, all["records"][kind].get(id), "removed") {
                        fields.remove("id");
                        for (f, v) in fields {
                            after[kind][id][f] = v;
                        }
                    }
                }
                assert_eq!(after, c["after"], "after: {}", c["name"]);
                json!({"reply": j.reply, "unsaid": j.unsaid, "changes": j.changes, "dropped": j.dropped})
            }
        };
        (got, c["expect"].clone())
    });
}

#[test]
fn doing_and_undoing() {
    let now = |c: &Value| c.get("now").filter(|n| !n.is_null()).cloned();
    each("apply", |c| (json!(apply(&c["change"], now(c).as_ref(), "removed")), c["expect"].clone()));
    each("stands", |c| (json!(stands(&c["change"], now(c).as_ref(), "removed")), c["expect"].clone()));
    each("undo", |c| (json!(undo(&c["change"], &c["now"], "removed")), c["expect"].clone()));
}

#[test]
fn what_came_of_it() {
    each("outcome", |c| (json!(outcome(&c["changes"])), c["expect"].clone()));
}

#[test]
fn how_a_request_stands() {
    each("standing", |c| {
        (json!(standing(c["status"].as_str(), c["waitedMs"].as_i64(), c["looks"].as_i64())), c["expect"].clone())
    });
}

/// The core takes the documents, and they are the ones the rules speak of.
#[test]
fn the_kinds() {
    let kinds = kinds();
    let names: Vec<_> = kinds.iter().map(|k| k["name"].as_str().unwrap().to_string()).collect();
    assert_eq!(names, OWN_KINDS);
    Kinds::parse(kinds).unwrap();
}
