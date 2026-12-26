//! Two agents and one request, against the reference relay: one gets it, and the other is told.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked: see
//! `grants_relay.rs` for the two commands.
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, strs, ORIGIN, TOKEN};

use colophon_cli::args;
use colophon_cli::commands::Reply;
use colophon_cli::error::{CliError, CliResult};
use serde_json::{json, Value};
use std::path::Path;

fn try_run(root: &Path, port: u16, argv: &[&str]) -> CliResult<Reply> {
    for _ in 0..10 {
        match colophon_cli::commands::run(&mut env(root, port), &args::parse(&strs(argv))?) {
            Err(CliError::Transport {
                retry_after: Some(s),
                ..
            }) => std::thread::sleep(std::time::Duration::from_secs(s)),
            r => return r,
        }
    }
    panic!("{argv:?}: the home kept asking to wait");
}

fn run(root: &Path, port: u16, argv: &[&str]) -> Value {
    try_run(root, port, argv)
        .unwrap_or_else(|e| panic!("{argv:?}: {e:?}"))
        .value
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn two_agents_race_for_a_request_and_the_loser_is_told() {
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-basis-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let owner = tmp.join("owner");
    let made = run(
        &owner,
        p,
        &["create", "--home", ORIGIN, "--namespaces", "notes"],
    );
    let account = made["account"].as_str().unwrap().to_string();
    let home = format!("{ORIGIN}/v1/libraries/{account}");

    let kinds = tmp.join("kinds.json");
    let text = json!({"type": "string", "max": 40});
    std::fs::write(&kinds, json!([{
        "name": "request", "version": 2, "merge": "fields", "maxBytes": 400, "required": ["text"],
        "fields": {"text": text, "taker": text, "basis": {"type": "id"}, "removed": {"type": "boolean"}, "note": text},
        "rules": {"basis": "basis", "basisFree": ["removed", "note"], "once": ["note"]},
    }]).to_string()).unwrap();
    // Whatever is signed is what was read: a name given twice is refused wherever JSON is handed over.
    let twice = tmp.join("twice.json");
    let text = std::fs::read_to_string(&kinds).unwrap();
    std::fs::write(&twice, text.replacen('{', r#"{"maxBytes":9,"#, 1)).unwrap();
    for asked in [
        vec![
            "namespace",
            "add",
            "work",
            "--kinds",
            twice.to_str().unwrap(),
        ],
        vec![
            "sign",
            "--audience",
            "https://a.example",
            "--purpose",
            "test",
            "--args",
            r#"{"a":1,"a":2}"#,
        ],
    ] {
        let refused = try_run(&owner, p, &asked).unwrap_err();
        assert_eq!(refused.reason(), "usage", "{asked:?} {refused:?}");
    }
    run(
        &owner,
        p,
        &[
            "namespace",
            "add",
            "work",
            "--kinds",
            kinds.to_str().unwrap(),
        ],
    );

    let agents = [tmp.join("one"), tmp.join("two")];
    for agent in &agents {
        let asked = run(
            agent,
            p,
            &[
                "request",
                "--account",
                &account,
                "--home",
                &home,
                "--label",
                "Agent",
                "--write",
                "work",
            ],
        );
        run(
            &owner,
            p,
            &["approve", asked["request"].as_str().unwrap(), "--yes"],
        );
        run(agent, p, &["sync"]);
    }
    let write = |root: &Path, id: &str, fields: Value| {
        let mut input = fields;
        input["id"] = json!(id);
        try_run(
            root,
            p,
            &["call", "work__request", "--input", &input.to_string()],
        )
    };
    let shown = |root: &Path, id: &str| {
        let got = run(
            root,
            p,
            &[
                "query",
                "work__get",
                "--input",
                &json!({"kind": "request", "id": id}).to_string(),
            ],
        );
        got["result"]["value"].clone()
    };

    for round in 0..3 {
        let id = format!("r{round}");
        let first = write(&owner, &id, json!({"text": "Buy milk"})).unwrap();
        assert_eq!(first.value["ok"], true, "{}", first.value);
        let basis = first.value["result"]["operation"]
            .as_str()
            .unwrap()
            .to_string();
        for agent in &agents {
            run(agent, p, &["sync"]);
        }

        // Both have read the request, and both take it at the same moment.
        let answers: Vec<_> = std::thread::scope(|s| {
            let takes: Vec<_> = agents
                .iter()
                .enumerate()
                .map(|(i, agent)| {
                    let (write, id, basis) = (&write, &id, &basis);
                    s.spawn(move || {
                        write(
                            agent,
                            id,
                            json!({"taker": format!("agent {i}"), "basis": basis}),
                        )
                    })
                })
                .collect();
            takes.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let took = |a: &CliResult<Reply>| matches!(a, Ok(r) if r.value["ok"] == true);
        assert_eq!(answers.iter().filter(|a| took(a)).count(), 1, "{answers:?}");
        for (i, answer) in answers.iter().enumerate() {
            run(&agents[i], p, &["sync"]);
            let holder = shown(&agents[i], &id);
            assert_eq!(
                holder.to_string().contains(&format!("agent {i}")),
                took(answer),
                "{holder}"
            );
            match answer {
                Ok(r) if r.value["ok"] == true => assert_eq!(r.exit, 0),
                Ok(r) => {
                    assert_eq!(
                        (&r.value["reason"], r.exit),
                        (&json!("outdated"), 2),
                        "{}",
                        r.value
                    );
                    assert_eq!(r.value["published"], true, "{}", r.value);
                }
                Err(e) => assert_eq!(e.reason(), "outdated", "{e:?}"),
            }
        }

        // Kept on this computer, a write says that it is not known yet whether it counts.
        let kept = run(
            &agents[1],
            p,
            &[
                "call",
                "work__request",
                "--no-sync",
                "--input",
                &format!(r#"{{"id":"k{round}","text":"Tea"}}"#),
            ],
        );
        assert_eq!(kept["published"], false, "{kept}");
        assert!(
            kept["detail"]
                .as_str()
                .unwrap()
                .contains("invalidOperations"),
            "{kept}"
        );

        // An agent that decides on the first state again is told before anything is signed.
        let late = write(&agents[0], &id, json!({"taker": "late", "basis": basis})).unwrap_err();
        assert_eq!(late.reason(), "outdated", "{late:?}");

        // The owner cancels without having read who took it, and that counts.
        let cancelled = write(&owner, &id, json!({"removed": true})).unwrap();
        assert_eq!(cancelled.value["ok"], true, "{}", cancelled.value);
        assert!(shown(&owner, &id).to_string().contains("\"removed\":true"));
    }

    // The first agent's change was signed earlier and arrives after the second one's was published. The second agent has
    // written since, so its change stands after the first one's and doesn't count.
    let put = |root: &Path, fields: Value| run(root, p, &["write", "work", "request", &fields.to_string()]);
    for (i, reason) in ["outdated", "rule"].into_iter().enumerate() {
        let made = put(&owner, json!({"id": format!("w{i}"), "text": "Milk"}));
        for agent in &agents {
            run(agent, p, &["sync"]);
        }
        let change = |by: &str| match reason {
            "rule" => json!({"id": format!("w{i}"), "note": by}),
            _ => json!({"id": format!("w{i}"), "taker": by, "basis": made["operation"]}),
        };
        let first = change("one").to_string();
        run(&agents[0], p, &["call", "work__request", "--no-sync", "--input", &first]);
        put(&agents[1], json!({"id": format!("own{i}"), "text": "Tea"}));

        let mut host = env(&agents[1], p);
        let other = agents[0].clone();
        host.sleep = Box::new(move |_| {
            run(&other, p, &["sync"]);
        });
        let second = change("two").to_string();
        let argv = args::parse(&strs(&["call", "work__request", "--input", &second])).unwrap();
        let late = colophon_cli::commands::run(&mut host, &argv).unwrap();
        let said = (&late.value["ok"], &late.value["published"], &late.value["reason"], late.exit);
        assert_eq!(said, (&json!(false), &json!(true), &json!(reason), 2), "{}", late.value);

        // Whoever has seen the other change is told before anything is signed.
        let again = change("again").to_string();
        let known = try_run(&agents[1], p, &["write", "work", "request", &again]).unwrap_err();
        assert_eq!(known.reason(), reason, "{known:?}");
        assert!(known.detail().contains(' '), "{known:?}");
    }
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn an_agent_suggests_several_records_and_the_owner_answers_once() {
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-suggest-{tag}"));
    let relay = start(&tmp.join("relay"));
    let (p, owner, agent) = (relay.port, tmp.join("owner"), tmp.join("agent"));
    let made = run(&owner, p, &["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let account = made["account"].as_str().unwrap().to_string();
    let kinds = tmp.join("kinds.json");
    let text = json!({"type": "string", "max": 40});
    std::fs::write(&kinds, json!([{
        "name": "item", "version": 1, "merge": "fields", "maxBytes": 400, "required": ["name"],
        "fields": {"name": text, "left": {"type": "integer"}},
    }]).to_string()).unwrap();
    run(&owner, p, &["namespace", "add", "kitchen", "--kinds", kinds.to_str().unwrap()]);
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let asked = run(&agent, p, &["request", "--account", &account, "--home", &home, "--label", "Agent", "--propose", "kitchen"]);
    run(&owner, p, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    run(&agent, p, &["sync"]);
    run(&owner, p, &["write", "kitchen", "item", r#"{"id":"eggs","name":"Eggs","left":6}"#]);
    run(&agent, p, &["sync"]);

    let suggestion = |left: i64, new: &str, app: &str, list: &str| {
        json!({
            "from": {"pairing": "ab".repeat(16), "name": app}, "list": {"id": "cd".repeat(16), "title": list},
            "children": [
                {"kind": "item", "payload": {"id": "eggs", "left": left}, "was": {"left": 6}},
                {"kind": "item", "payload": {"id": new, "name": "Two\nlines"}, "ifThere": "skip"},
            ]}).to_string()
    };
    // What turns the writing direction is in no name.
    for (app, list) in [("Ch\u{202e}at", "Cooked dinner"), ("Chat", "Cooked\u{202e}dinner")] {
        let hidden = suggestion(4, "rice", app, list);
        let refused = try_run(&agent, p, &["write", "kitchen", "colophon.suggest", &hidden, "--propose"]).unwrap_err();
        assert_eq!(refused.reason(), "malformed", "{refused:?}");
    }
    let suggest = |left: i64, new: &str| {
        let payload = suggestion(left, new, "Chat", "Cooked dinner");
        run(&agent, p, &["write", "kitchen", "colophon.suggest", &payload, "--propose"]);
    };
    suggest(4, "rice");
    suggest(5, "salt");
    let waiting = || {
        let said = try_run(&owner, p, &["proposals", "--namespace", "kitchen"]).unwrap();
        let rows = said.value["proposals"].as_array().unwrap().clone();
        (said.text.unwrap(), rows.into_iter().filter(|r| r["state"] == "pending").collect::<Vec<_>>())
    };
    let (said, rows) = waiting();
    assert_eq!(rows.len(), 2, "{said}");
    assert_eq!(rows[0]["chatApp"], json!({"id": "ab".repeat(16), "callsItself": "Chat"}));
    assert_eq!(rows[0]["list"], json!({"id": "cd".repeat(16), "title": "Cooked dinner"}));
    for line in [r#"from a chat app that calls itself "Chat" (abab"#, "list: Cooked dinner", r#"1. item  {"id":"eggs","left":4}  was {"left":6,"name":"Eggs"}"#, "2. item  "] {
        assert!(said.contains(line), "{line}: {said}");
    }
    assert_eq!(said.lines().count(), 8, "{said}");
    let id = |left: i64| {
        let of = |r: &&Value| r["payload"]["children"][0]["payload"]["left"] == left;
        rows.iter().find(of).unwrap()["id"].as_str().unwrap().to_owned()
    };
    run(&owner, p, &["accept", "--namespace", "kitchen", &id(4)]);
    let (said, rows) = waiting();
    assert!(rows.len() == 1 && said.contains("stops it all: outdated was: left"), "{said}");
    let late = try_run(&owner, p, &["accept", "--namespace", "kitchen", &id(5)]).unwrap_err();
    assert_eq!(late.reason(), "outdated", "{late:?}");
    run(&agent, p, &["sync"]);
    for (id, value) in [("eggs", json!({"name": "Eggs", "left": 4})), ("rice", json!({"name": "Two\nlines"}))] {
        let input = json!({"kind": "item", "id": id}).to_string();
        let got = run(&agent, p, &["query", "kitchen__get", "--input", &input]);
        assert_eq!(got["result"]["value"]["value"], value, "{got}");
    }
}
