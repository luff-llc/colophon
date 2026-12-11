//! `colophon law` against the reference relay: a library is made, its law in force is shown
//! and drawn, a draft that would lock everyone out is checked and previewed, and a draft is
//! adopted and recorded at the home. It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test law_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, strs, ORIGIN, TOKEN};

use colophon_cli::args;
use serde_json::{json, Value};
use std::path::Path;

fn run(root: &Path, port: u16, argv: &[&str]) -> Value {
    let r = colophon_cli::commands::run(&mut env(root, port), &args::parse(&strs(argv)).unwrap())
        .unwrap();
    assert_eq!(r.exit, 0, "{argv:?}: {}", r.value);
    r.value
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn the_law_in_force_is_shown_drawn_checked_and_previewed() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-law-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let owner = tmp.join("owner");
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    run(
        &owner,
        p,
        &[
            "create",
            "--home",
            &format!("{ORIGIN}/v1/libraries/lawlib01"),
        ],
    );
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");

    let shown = run(&owner, p, &["law", "show"]);
    let law = shown["law"].clone();
    assert!(
        law["amend"].is_object() || law["amend"].is_string(),
        "{law}"
    );
    let graph = run(&owner, p, &["law", "graph"]);
    assert!(
        graph["mermaid"].as_str().unwrap().contains("flowchart"),
        "{graph}"
    );

    // The same law: nothing changes. (A 0.6 library's law is derived from its keyring, so
    // each member's grant is held by its bare key, which the drafting tool points out.)
    let same = tmp.join("same.json");
    std::fs::write(&same, law.to_string()).unwrap();
    let plain = run(&owner, p, &["law", "check", same.to_str().unwrap()])["warnings"].to_string();
    assert!(!plain.contains("nobody could ever change"), "{plain}");
    assert_eq!(
        run(&owner, p, &["law", "preview", same.to_str().unwrap()])["changes"],
        json!([])
    );

    // Nobody may change it: frozen and locked out, and every key loses the amend level.
    let mut frozen = law.clone();
    frozen["amend"] = json!("nobody");
    let file = tmp.join("frozen.json");
    std::fs::write(&file, frozen.to_string()).unwrap();
    let warned = run(&owner, p, &["law", "check", file.to_str().unwrap()]);
    let text = warned["warnings"].to_string();
    assert!(text.contains("nobody could ever change"), "{text}");
    let preview = run(&owner, p, &["law", "preview", file.to_str().unwrap()]);
    assert!(
        !preview["adoptionNeeds"].as_str().unwrap().is_empty(),
        "{preview}"
    );

    // Adopt the same law with a level for reading notes: signed here, recorded at the home.
    let mut adopted = law.clone();
    adopted["levels"]["notes.read"] = json!("use");
    let file = tmp.join("adopted.json");
    std::fs::write(&file, adopted.to_string()).unwrap();
    let done = run(&owner, p, &["law", "adopt", file.to_str().unwrap()]);
    assert_eq!(
        done["revision"],
        json!(done["was"].as_u64().unwrap() + 1),
        "{done}"
    );
    let shown = run(&owner, p, &["law", "show"]);
    assert_eq!(
        shown["law"]["levels"]["notes.read"],
        json!("use"),
        "{shown}"
    );

    // A named act: listed, tried (nothing changes), done, and undone, each recorded at the home.
    let acts = run(&owner, p, &["law", "acts"]);
    assert!(acts["acts"].as_array().unwrap().contains(&json!("agent.add")), "{acts}");
    let agent = r#"{"name": "reader", "holder": {"key": "k-agent"}, "scope": {"notes": "read"},
                    "expires": 4102444800, "sessions": false}"#;
    let tried = run(&owner, p, &["law", "try", "agent.add", agent]);
    assert!(tried["changes"].to_string().contains("notes.read"), "{tried}");
    assert_eq!(tried["endsReading"], json!([]));
    let before = run(&owner, p, &["law", "show"])["law"]["revision"].clone();
    let done = run(&owner, p, &["law", "do", "agent.add", agent]);
    assert_eq!(done["was"], before, "{done}");
    assert_eq!(done["held"], json!(false), "{done}");
    let shown = run(&owner, p, &["law", "show"]);
    assert!(shown["law"]["grants"].to_string().contains("agent:reader"), "{shown}");
    let gone = r#"{"name": "reader"}"#;
    // Taking the reader away is named, so the host starts a new key for those notes.
    assert_eq!(
        run(&owner, p, &["law", "try", "agent.remove", gone])["endsReading"],
        json!(["notes"])
    );
    let removed = run(&owner, p, &["law", "do", "agent.remove", gone]);
    assert_eq!(removed["rekeyed"], json!(true), "{removed}");
    let shown = run(&owner, p, &["law", "show"]);
    assert!(!shown["law"]["grants"].to_string().contains("agent:reader"), "{shown}");

    // An app is an account the library owns. This machine's device key runs it, and from then
    // on writes only what the library grants the app.
    let device = run(&owner, p, &["members"])["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["member"]["kind"] == json!("device"))
        .unwrap()["member"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let write = |expect: i32| {
        let argv = strs(&["write", "notes", "note", r#"{"text": "from the app"}"#]);
        let r = colophon_cli::commands::run(&mut env(&owner, p), &args::parse(&argv).unwrap());
        let exit = r.as_ref().map_or_else(|e| e.exit_code(), |r| r.exit);
        assert_eq!(exit, expect, "write notes");
    };
    write(0);
    let add = json!({"keys": [device], "nonce": "notes-app", "scope": {"notes": "write"}});
    let tried = run(&owner, p, &["law", "try", "app.add", &add.to_string()]);
    assert!(tried["changes"].to_string().contains("notes.write"), "{tried}");
    let added = run(&owner, p, &["law", "do", "app.add", &add.to_string()]);
    // The device read every namespace before; as this app it reads notes only, so the
    // others get a new key.
    assert_eq!(added["rekeyed"], json!(true), "{added}");
    assert!(!added["endsReading"].to_string().contains("\"notes\""), "{added}");
    write(0);
    let shown = run(&owner, p, &["law", "show"]);
    let app = shown["law"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|g| g["id"].as_str().and_then(|id| id.strip_prefix("app:")))
        .unwrap()
        .to_owned();
    let narrow = json!({"account": app, "scope": {"notes": "read"}});
    run(&owner, p, &["law", "do", "app.access", &narrow.to_string()]);
    write(2);
    let widen = json!({"account": app, "scope": {"notes": "write"}});
    run(&owner, p, &["law", "do", "app.access", &widen.to_string()]);
    write(0);
    let _ = std::fs::remove_dir_all(&tmp);
}
