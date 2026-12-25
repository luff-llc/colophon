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
        "fields": {"text": text, "taker": text, "basis": {"type": "id"}, "removed": {"type": "boolean"}},
        "rules": {"basis": "basis", "basisFree": ["removed"]},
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
}
