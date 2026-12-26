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

use colophon_cli::{args, commands, dir, error::CliResult};
use serde_json::{json, Value};
use std::path::Path;

fn invoke(root: &Path, port: u16, argv: &[&str]) -> CliResult<commands::Reply> {
    commands::run(&mut env(root, port), &args::parse(&strs(argv)).unwrap())
}

fn run(root: &Path, port: u16, argv: &[&str]) -> Value {
    let r = invoke(root, port, argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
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
    let library = run(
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
    // Nobody is let in this way: their request says nothing of whether it was compared.
    for act in ["member.add", "home.add"] {
        let asked = r#"{"request": "e30=", "terms": {"serves": ["home"]}}"#;
        let refused = invoke(&owner, p, &["law", "do", act, asked, "--yes"]).unwrap_err();
        assert!(refused.detail().contains("their own request"), "{refused:?}");
    }
    let agent = r#"{"name": "reader", "holder": {"key": "a9e11700000000000000000000000000"}, "scope": {"notes": "read"},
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
    // Taking the reader away is named. Its key never came in, so it holds nothing a new epoch
    // would close.
    assert_eq!(
        run(&owner, p, &["law", "try", "agent.remove", gone])["endsReading"],
        json!(["notes"])
    );
    let removed = run(&owner, p, &["law", "do", "agent.remove", gone]);
    assert_eq!(removed["rekeyed"], json!(false), "{removed}");
    let shown = run(&owner, p, &["law", "show"]);
    assert!(!shown["law"]["grants"].to_string().contains("agent:reader"), "{shown}");

    // Nor does adopting the earlier draft, which removes the same reader, change the notes key.
    let reads = || {
        run(&owner, p, &["law", "show"])["law"]["grants"]
            .to_string()
            .contains("agent:reader")
    };
    let notes_epoch = || {
        let controller = dir::select_member(&owner, Some("owner")).unwrap();
        let session = colophon_cli::host::Session::open(&env(&owner, p), controller).unwrap();
        session.engine.account().latest_epoch("notes")
    };
    run(&owner, p, &["law", "do", "agent.add", agent]);
    let epoch = notes_epoch();
    run(&owner, p, &["law", "adopt", file.to_str().unwrap()]);
    assert_eq!(notes_epoch(), epoch);
    assert!(!reads());

    // The very same draft, held this time, takes the reader away only at enactment.
    run(&owner, p, &["law", "do", "agent.add", agent]);
    let epoch = notes_epoch();
    let held = run(&owner, p, &["law", "propose", file.to_str().unwrap()]);
    assert_eq!(notes_epoch(), epoch);
    assert!(reads());
    run(
        &owner,
        p,
        &["law", "enact", held["proposal"].as_str().unwrap()],
    );
    assert_eq!(notes_epoch(), epoch);
    assert!(!reads());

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
    let notebook = |id: &str| json!({"id": id, "title": id}).to_string();
    let write = |id: &str| {
        let payload = notebook(id);
        invoke(&owner, p, &["write", "notes", "createNotebook", &payload])
    };
    let notebooks = |root: &Path| {
        run(root, p, &["read", "notes", "notebooks"])["value"]["value"]["rows"].clone()
    };
    assert_eq!(write("device").unwrap().value["published"], true);
    let add = json!({"keys": [device], "nonce": "notes-app", "scope": {"notes": "write"}});
    let tried = run(&owner, p, &["law", "try", "app.add", &add.to_string()]);
    assert!(tried["changes"].to_string().contains("notes.write"), "{tried}");
    let added = run(
        &owner,
        p,
        &["law", "do", "app.add", &add.to_string(), "--yes"],
    );
    // The device read every namespace before; as this app it reads notes only, so the
    // others get a new key.
    assert_eq!(added["rekeyed"], json!(true), "{added}");
    assert!(!added["endsReading"].to_string().contains("\"notes\""), "{added}");
    assert_eq!(write("app").unwrap().value["published"], true);
    let shown = run(&owner, p, &["law", "show"]);
    let app = shown["law"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|g| g["id"].as_str().and_then(|id| id.strip_prefix("app:")))
        .unwrap()
        .to_owned();
    let narrow = json!({"account": app, "scope": {"notes": "read"}}).to_string();
    let offline = |id: &str| {
        let payload = notebook(id);
        let command = [
            "call",
            "notes__createNotebook",
            "--input",
            &payload,
            "--no-sync",
        ];
        let result = run(&owner, p, &command);
        assert_eq!(result["result"]["effect"], "written", "{result}");
        result["result"]["operation"].as_str().unwrap().to_owned()
    };
    offline("last");
    let page = run(&owner, p, &["query", "notes__notebooks", "--no-sync"]);
    let accepted = &page["result"]["value"]["value"]["rows"];
    let rows = accepted.as_array().unwrap();
    assert_eq!(rows.len(), 3, "{accepted}");
    for id in ["device", "app", "last"] {
        assert!(
            rows.iter().any(|row| {
                row["id"] == id && row["title"] == id && row["revision"].is_string()
            }),
            "{accepted}"
        );
    }

    // Only the first offline edit reaches the final sync. Deliver the other signed
    // record directly to a new reader later, with its original authority intact.
    let late = offline("late");
    let suffix = format!("-{late}.json");
    let member = dir::select_member(&owner, None).unwrap();
    let path = dir::Replica::open(&member)
        .unwrap()
        .listing()
        .unwrap()
        .into_iter()
        .find(|path| path.starts_with("ops/") && path.ends_with(&suffix))
        .unwrap();
    let withheld = tmp.join("withheld.json");
    std::fs::rename(member.path.join("replica").join(&path), &withheld).unwrap();
    let before = run(&owner, p, &["status"]);
    let preview = run(&owner, p, &["law", "try", "app.access", &narrow]);
    assert!(!preview["endsWriting"].as_array().unwrap().is_empty());
    let declined = invoke(&owner, p, &["law", "do", "app.access", &narrow]).unwrap_err();
    assert_eq!((declined.exit_code(), declined.reason()), (1, "usage"));
    assert!(declined.detail().contains("--yes"), "{declined}");
    assert_eq!(
        run(&owner, p, &["status"]),
        before,
        "no sync before approval"
    );
    // Approval cannot stand in for a read of every local edit. Leave the
    // withheld bytes untouched and put an unreadable file at the listed path.
    let unreadable = member.path.join("replica").join(&path);
    std::fs::File::create_new(&unreadable)
        .unwrap()
        .set_len(colophon_core::v05::engine::MAX_RECORD as u64 + 1)
        .unwrap();
    let incomplete = invoke(&owner, p, &["law", "do", "app.access", &narrow, "--yes"]).unwrap_err();
    assert_eq!(incomplete.reason(), "unavailable", "{incomplete}");
    assert!(
        incomplete.detail().contains("complete local read"),
        "{incomplete}"
    );
    std::fs::remove_file(unreadable).unwrap();
    run(&owner, p, &["law", "do", "app.access", &narrow, "--yes"]);
    assert_eq!(&notebooks(&owner), accepted);
    let check_scope = |writes: bool| {
        let members = run(&owner, p, &["members"]);
        let row = members["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["member"]["id"] == device)
            .unwrap();
        assert_eq!(row["readable"], json!(["notes"]));
        assert!(row["declared_writable"].as_array().unwrap().contains(&json!("notes")));
        assert_eq!(
            row["writable"],
            if writes { json!(["notes"]) } else { json!([]) }
        );
    };
    check_scope(false);
    let denied = write("blocked").unwrap_err();
    assert_eq!((denied.exit_code(), denied.reason()), (2, "notGranted"));
    assert_eq!(&notebooks(&owner), accepted);

    let reader = tmp.join("reader");
    let request = run(
        &reader,
        p,
        &[
            "request",
            "--account",
            library["account"].as_str().unwrap(),
            "--home",
            library["home"].as_str().unwrap(),
            "--role",
            "device",
            "--label",
            "Reader",
            "--read",
            "notes",
        ],
    );
    let line = request["request"].as_str().unwrap();
    run(&owner, p, &["approve", line, "--read", "notes", "--yes"]);
    assert_eq!(&notebooks(&reader), accepted);
    let replica = dir::Replica::open(&dir::select_member(&reader, None).unwrap()).unwrap();
    replica
        .store(&[(path, std::fs::read(withheld).unwrap())])
        .unwrap();
    let check_late = || {
        let view = run(&reader, p, &["read", "notes"]);
        assert_eq!(
            view["value"]["refused"],
            json!([{"id": late, "author": device, "reason": "notGranted"}])
        );
        assert_eq!(&notebooks(&reader), accepted);
    };
    check_late();

    // Reuse this read-only draft for the proposal and cancellation below.
    let readonly = tmp.join("readonly.json");
    std::fs::write(&readonly, run(&owner, p, &["law", "show"])["law"].to_string()).unwrap();
    let widen = json!({"account": app, "scope": {"notes": "write"}});
    run(&owner, p, &["law", "do", "app.access", &widen.to_string()]);
    check_late();
    check_scope(true);
    assert_eq!(write("later").unwrap().value["published"], true);
    let restored = notebooks(&reader);
    let rows = restored.as_array().unwrap();
    assert_eq!(rows.len(), 4, "{restored}");
    assert!(rows.iter().any(|row| row["id"] == "later"), "{restored}");
    assert!(rows.iter().all(|row| row["id"] != "late"), "{restored}");

    // The proposal fixes the approved work. A decline must leave local work
    // offline, and consent must discover a later edit before enactment.
    let propose = || {
        let held = run(&owner, p, &["law", "propose", readonly.to_str().unwrap(), "--yes"]);
        held["proposal"].as_str().unwrap().to_owned()
    };
    let proposal = propose();
    offline("during");
    let declined = invoke(&owner, p, &["law", "enact", &proposal]).unwrap_err();
    assert_eq!((declined.exit_code(), declined.reason()), (1, "usage"));
    assert_eq!(notebooks(&reader), restored);
    let changed = invoke(&owner, p, &["law", "enact", &proposal, "--yes"]).unwrap_err();
    assert!(changed.detail().contains("wrote during the delay"), "{changed}");
    assert!(changed.detail().contains("--drop-late-writes"), "{changed}");
    let early = invoke(&owner, p, &["law", "enact", "nothing", "--drop-late-writes"]).unwrap_err();
    assert_ne!(early.reason(), "usage", "{early}");
    let misplaced = invoke(&owner, p, &["law", "cancel", "--drop-late-writes"]).unwrap_err();
    assert_eq!(misplaced.reason(), "usage", "{misplaced}");
    run(&owner, p, &["law", "cancel"]);
    let proposal = propose();
    run(&owner, p, &["law", "enact", &proposal, "--yes"]);
    let restored = notebooks(&reader);
    let rows = restored.as_array().unwrap();
    assert_eq!(rows.len(), 5, "{restored}");
    assert!(rows.iter().any(|row| row["id"] == "during"));
    assert!(rows.iter().all(|row| row["id"] != "late"));
    assert_eq!(write("after").unwrap_err().reason(), "notGranted");

    // Revocation still has its own kept set. It must not admit the late record.
    let remove = json!({"account": app}).to_string();
    run(&owner, p, &["law", "do", "app.remove", &remove]);
    assert_eq!(notebooks(&reader), restored);
    assert!(write("revoked").is_err());
    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}
