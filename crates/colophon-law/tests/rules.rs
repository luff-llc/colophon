//! The third part of the Lean model's conformance, `rules.jsonl`: rules and modules.

use std::collections::BTreeMap;

use colophon_law::file::{
    law_json, open_law, parse_accounts, parse_grant, parse_json, parse_law, parse_link, Reading,
};
use colophon_law::leaving::LeaveStatement;
use colophon_law::model::{edges_into, requirements, warnings, Reason, Source, Warning, World};
use colophon_law::modules::installed::{with_module, without_module};
use colophon_law::rules::{ruled_at, ruled_leave, ruled_speaks, ruled_via, Answer, RuleUse, Says};
use colophon_law::sealing::readers;
use colophon_law::signed::new_keys_proven;
use serde_json::{json, Value};

fn text(v: &Value) -> String {
    v.as_str().expect("text").to_owned()
}
fn texts(v: &Value) -> Vec<String> {
    v.as_array().expect("list").iter().map(text).collect()
}
fn says(v: &Value) -> Says {
    let row = |r: &Value| {
        let used = RuleUse::new(&text(&r["rule"]), &r["with"]).expect("rule reads");
        let answer = match text(&r["says"]).as_str() {
            "yes" => Answer::Yes,
            "no" => Answer::No,
            _ => Answer::Unknown,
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
        Warning::ChangeWaitsOnRule => json!("changeWaitsOnRule"),
        other => panic!("not in these worlds: {other:?}"),
    }
}

fn answer(world: &World, v: &Value) -> Value {
    let target = v["target"].as_str().unwrap_or_default().to_owned();
    let keys = || texts(&v["keys"]);
    let law = || world.law(&target).expect("target exists");
    let now = v["now"].as_u64().unwrap_or(0);
    match text(&v["kind"]).as_str() {
        "ruled" => answer_json(ruled_at(world, now, &says(&v["says"]), &keys(), &target, &text(&v["act"]))),
        "ruledVia" => {
            let link = parse_link(&v["link"]).expect("link reads");
            let says = says(&v["says"]);
            answer_json(ruled_via(world, now, &says, &keys(), &link, &target, &text(&v["act"])))
        }
        "ruledAmend" => answer_json(ruled_speaks(world, &says(&v["says"]), &keys(), &law().amend)),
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
            assert_eq!(v["left"], json!([]));
            json!(ruled_leave(world, &[], &text(&v["domain"]), &keys(), &statement))
        }
        "readers" => json!(readers(world, &[], now, &target, &text(&v["act"]))),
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
        "warnings" => warnings(world, &target).into_iter().map(warning_json).collect(),
        "newKeys" => {
            let next = parse_law(&v["law"]).expect("law reads");
            json!(new_keys_proven(world, &target, &next, &texts(&v["proven"])))
        }
        "install" => law_json(&law().install(&parse_law(&v["law"]).expect("law reads"))),
        "withModule" => {
            let grants = v["grants"].as_array().expect("grants").iter();
            let grants = grants.map(|g| parse_grant(g).expect("grant reads")).collect();
            law_json(&with_module(law(), &text(&v["mark"]), grants).expect("marked"))
        }
        "withoutModule" => law_json(&without_module(law(), &text(&v["mark"]))),
        other => panic!("unknown kind {other}: this crate is behind the model"),
    }
}

fn sorted(v: Value) -> Value {
    let mut rows: Vec<String> = v
        .as_array()
        .expect("list")
        .iter()
        .map(colophon_law::file::canonical)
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
    let (mut count, mut wrong) = (0, vec![]);
    for line in include_str!("../conformance/rules.jsonl").lines() {
        let v: Value = serde_json::from_str(line).expect("line reads");
        let got = if v["kind"] == "lawread" {
            json!(match open_law(&text(&v["text"])) {
                Reading::Law(_) => "law",
                Reading::UpdateRequired(_) => "update",
                Reading::Malformed(_) => "malformed",
            })
        } else {
            answer(&worlds[&text(&v["world"])], &v)
        };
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
    assert!(count > 2_000, "expected the full set, read {count}");
    assert!(
        wrong.is_empty(),
        "{} of {count}:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(3)].join("\n")
    );
}
