//! A kind updated in place and a member linked to a person, against the reference relay: two
//! libraries on one home (a project, and a person's library whose history is public), an agent
//! let into the project, `kinds update`, then `members link` in both directions and `members`
//! showing the person, checked against their history.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test links_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, strs, ORIGIN, TOKEN};

use colophon_cli::args;
use colophon_cli::error::{CliError, CliResult};
use serde_json::{json, Value};
use std::path::Path;

/// One command; a home's `Retry-After` is honoured, as a person running it again would.
fn run(root: &Path, port: u16, argv: &[&str]) -> CliResult<Value> {
    for _ in 0..10 {
        match colophon_cli::commands::run(&mut env(root, port), &args::parse(&strs(argv))?) {
            Err(CliError::Transport {
                retry_after: Some(s),
                ..
            }) => {
                std::thread::sleep(std::time::Duration::from_secs(s));
            }
            r => {
                let r = r?;
                assert_eq!(r.exit, 0, "{argv:?}: {}", r.value);
                return Ok(r.value);
            }
        }
    }
    panic!("{argv:?}: the home kept asking to wait");
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn kinds_update_and_a_linked_person() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-links-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let (project, person, agent) = (tmp.join("project"), tmp.join("person"), tmp.join("agent"));

    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(
        &project,
        p,
        &[
            "create",
            "--home",
            &format!("{ORIGIN}/v1/libraries/project01"),
        ],
    );
    let mine = run(
        &person,
        p,
        &[
            "create",
            "--home",
            &format!("{ORIGIN}/v1/libraries/person001"),
            "--history",
            "public",
        ],
    );
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let made = made.unwrap();
    let account = made["account"].as_str().unwrap().to_string();
    let device = made["device"].as_str().unwrap().to_string();
    let personal = mine.unwrap()["account"].as_str().unwrap().to_string();

    // An agent in the project, writing notes.
    let asked = run(
        &agent,
        p,
        &[
            "request",
            "--account",
            &account,
            "--home",
            &format!("{ORIGIN}/v1/libraries/project01"),
            "--role",
            "agent",
            "--label",
            "Writer",
            "--write",
            "notes",
        ],
    )
    .unwrap();
    let line = asked["request"].as_str().unwrap().to_string();
    let approved = run(&project, p, &["approve", &line, "--yes"]).unwrap();
    let member = approved["approved"].as_str().unwrap().to_string();

    // A namespace with a kind, then that kind replaced in place.
    let kind = json!({"name": "task", "version": 2, "merge": "fields", "maxBytes": 120,
                      "required": ["status"],
                      "fields": {"status": {"type": "string"}, "summary": {"type": "string"}}});
    let kinds = tmp.join("kinds.json");
    std::fs::write(&kinds, json!([kind]).to_string()).unwrap();
    run(
        &project,
        p,
        &[
            "namespace",
            "add",
            "work",
            "--kinds",
            kinds.to_str().unwrap(),
        ],
    )
    .unwrap();
    let mut next = kind.clone();
    next["version"] = json!(3);
    next["maxBytes"] = json!(200);
    let next_file = tmp.join("next.json");
    std::fs::write(&next_file, next.to_string()).unwrap();
    let updated = run(
        &project,
        p,
        &["kinds", "update", "work", next_file.to_str().unwrap()],
    )
    .unwrap();
    assert_eq!(updated["kind"], "task");
    let listed = run(&project, p, &["namespaces"]).unwrap();
    let work = listed["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["namespace"] == "work")
        .cloned()
        .unwrap();
    assert_eq!(work["kinds"][0]["version"], 3, "{work}");

    // The person signs that the agent is them; the project checks it at their home and keeps it.
    let proof = run(
        &person,
        p,
        &["members", "link", &member, "--project", &account],
    )
    .unwrap();
    let proof = proof["proof"].as_str().unwrap().to_string();
    let wrong = colophon_cli::commands::run(
        &mut env(&project, p),
        &args::parse(&strs(&["members", "link", "Owner", "--proof", &proof])).unwrap(),
    );
    assert!(wrong.is_err(), "a proof for another member is refused");
    let linked = run(
        &project,
        p,
        &["members", "link", &member, "--proof", &proof],
    )
    .unwrap();
    assert_eq!(
        linked["linkedPerson"]["account"],
        personal.as_str(),
        "{linked}"
    );
    let members = run(&project, p, &["members", "list"]).unwrap();
    let entry = members["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["member"]["id"] == member.as_str())
        .cloned()
        .unwrap();
    assert_eq!(
        entry["linkedPerson"]["account"],
        personal.as_str(),
        "{entry}"
    );

    // The owner's own computer, once it is linked to that person, sets no tier here and keeps the link, until the
    // owner signs a new one.
    let sign = |by: &std::path::Path| {
        let proof = run(by, p, &["members", "link", &device, "--project", &account]).unwrap();
        run(&project, p, &["members", "link", &device, "--proof", proof["proof"].as_str().unwrap()]).unwrap()
    };
    let tier = || {
        let argv = strs(&["tier", "notes", "tunnel", "--yes"]);
        colophon_cli::commands::run(&mut env(&project, p), &args::parse(&argv).unwrap())
    };
    sign(&person);
    let Err(refused) = tier() else { panic!("a device linked to someone's own library set a tier") };
    assert!(refused.to_string().contains("linked to a person's own library"), "{refused}");
    let members = run(&project, p, &["members", "list"]).unwrap();
    let mine = members["members"].as_array().unwrap().iter().find(|m| m["member"]["id"] == device.as_str()).unwrap();
    assert_eq!(mine["linkedPerson"]["account"], personal.as_str(), "the link is kept: {mine}");
    sign(&project);
    assert_eq!(tier().unwrap().value["tier"], "tunnel");

    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}
