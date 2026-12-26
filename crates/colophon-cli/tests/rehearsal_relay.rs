//! The rehearsal against the reference relay itself (`relay/server.js` with the home module),
//! not a simulation: the owner provisions a slot at the token-gated door, appoints the home and
//! makes the first upload; an agent joins with the invite and is approved; the agent's tools are
//! then called over MCP. The HTTPS base the account names is mapped to the relay's loopback
//! port, as the relay's own tests do.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test rehearsal_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]
use colophon_cli::args;
use colophon_cli::commands::Reply;
use colophon_cli::error::CliResult;
use colophon_cli::host::Session;
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::engine::exchange::{Method, Response};
use colophon_cli::mcp::{MemberTools, Server};
use serde_json::{json, Value};
use std::path::Path;

mod relay_support;
use relay_support::{env, start, strs, ORIGIN, TOKEN};

/// The token is read from the process's environment, which every test here shares.
static TOKEN_ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn ops_held(dir: &Path) -> usize {
    fn walk(d: &Path, n: &mut usize) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, n);
            } else if p.components().any(|c| c.as_os_str() == "ops") {
                *n += 1;
            }
        }
    }
    let mut n = 0;
    walk(&dir.join("data"), &mut n);
    n
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_rehearsal_against_the_reference_relay() {
    let _token = TOKEN_ENV.lock().unwrap_or_else(|e| e.into_inner());
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-rehearsal-{tag}"));
    let relay = start(&tmp.join("relay"));
    let (owner_root, agent_root) = (tmp.join("owner"), tmp.join("agent"));
    let cli = |root: &Path, argv: &[&str]| -> CliResult<Reply> {
        colophon_cli::commands::run(&mut env(root, relay.port), &args::parse(&strs(argv))?)
    };

    // Without the token the door refuses; with it, the account is made and uploaded.
    let home = format!("{ORIGIN}/v1/libraries/rehearsal-relay");
    let create = ["create", "--home", &home, "--namespaces", "reading.books"];
    let e = cli(&owner_root, &create).unwrap_err();
    assert_eq!(e.reason(), "noEntitlement", "{e}");
    assert!(
        !owner_root.exists(),
        "a refused provision leaves nothing behind"
    );
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let invite = cli(&owner_root, &create);
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let invite = invite.unwrap().value;
    assert!(!invite.to_string().contains(TOKEN));
    assert_eq!(invite["home"], home);

    let join = [
        "join",
        &invite.to_string(),
        "--label",
        "Assistant",
        "--ask",
        "reading.books:write",
        "--as",
        "helper",
    ];
    let r = cli(&agent_root, &join).unwrap();
    assert_eq!(r.exit, 3, "{}", r.value);
    let request = r.value["request"].as_str().unwrap().to_string();
    let approved = cli(
        &owner_root,
        &["approve", &request, "--write", "reading.books", "--yes"],
    )
    .unwrap();
    assert_eq!(approved.value["approved"], r.value["memberId"]);
    let joined = cli(&agent_root, &join).unwrap();
    assert_eq!(joined.exit, 0, "{}", joined.value);

    // The agent writes over MCP, then replays the request from the CLI.
    let mut e = env(&agent_root, relay.port);
    let dir = colophon_cli::dir::select_member(&agent_root, Some("helper")).unwrap();
    let session = Session::open(&e, dir).unwrap();
    let mut server = Server::new(MemberTools {
        env: &mut e,
        session,
        synced_ms: None,
        agent: None, hears: false,
    });
    let mut ask = |v: Value| server.handle(v.to_string().as_bytes()).unwrap();
    ask(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18"}}));
    let book = json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert"});
    let first = ask(
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "reading.books__addBook",
        "arguments": book,
        "_meta": {"colophon/requestId": "relay-1"}}}),
    );
    assert_eq!(first["result"]["isError"], false, "{first}");
    let receipt = &first["result"]["structuredContent"];
    assert_eq!(receipt["published"], true);
    let refused = ask(
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "reading.books__addBook", "arguments": {"id": 7}}}),
    );
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    drop(server);
    let again = cli(
        &agent_root,
        &[
            "--as",
            "helper",
            "call",
            "reading.books__addBook",
            "--input",
            &book.to_string(),
            "--request-id",
            "relay-1",
        ],
    )
    .unwrap();
    assert_eq!(again.exit, 0, "{}", again.value);
    assert_eq!(&again.value, receipt);
    assert_eq!(ops_held(&relay.dir), 1, "the home holds one record");

    // The owner's device reads it as the person; the agent is listed with its kind.
    let books = cli(&owner_root, &["query", "reading.books__books"])
        .unwrap()
        .value;
    assert!(books.to_string().contains("Dune"), "{books}");
    let members = cli(&owner_root, &["members"]).unwrap().value;
    assert!(
        members["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["member"]["kind"] == "agent"),
        "{members}"
    );
    // A second edit arrives after listing but before the person chooses the first.
    let write = |kind: &str, input: Value| {
        let reply = cli(
            &owner_root,
            &["write", "reading.books", kind, &input.to_string()],
        )
        .unwrap();
        assert_eq!(reply.value["published"], true, "{}", reply.value);
    };
    let conflicts = || cli(&owner_root, &["conflicts"]).unwrap().value["conflicts"].clone();
    write(
        "setPlan",
        json!({"id":"b1","status":"paused","expect":"earlier"}),
    );
    let displayed = conflicts();
    assert_eq!(displayed[0]["resolves"].as_array().unwrap().len(), 1);
    let choice = displayed[0]["resolves"][0].as_str().unwrap();
    write(
        "setPlan",
        json!({"id":"b1","status":"finished","expect":"earlier"}),
    );
    let changed = conflicts();
    assert_eq!(changed[0]["resolves"].as_array().unwrap().len(), 2);
    // The read-only MCP listing and the CLI must name the same decision.
    let input = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"journey","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"library_conflicts","arguments":{}}}),
    ].map(|v| v.to_string()).join("\n");
    let mut replies = Vec::new();
    colophon_cli::mcp::serve(
        &mut env(&owner_root, relay.port),
        None,
        input.as_bytes(),
        &mut replies,
    )
    .unwrap();
    let mcp = serde_json::Deserializer::from_slice(&replies)
        .into_iter::<Value>()
        .nth(1)
        .unwrap()
        .unwrap();
    assert_eq!(
        mcp["result"]["structuredContent"]["conflicts"], changed,
        "{mcp}"
    );
    let count = ops_held(&relay.dir);
    let keep = |choice: &str, row: &Value| {
        cli(
            &owner_root,
            &[
                "conflicts",
                "keep",
                choice,
                "--review",
                row["review"].as_str().unwrap(),
                "--yes",
            ],
        )
    };
    assert!(cli(&owner_root, &["conflicts", "keep", choice, "--yes"]).is_err());
    assert_eq!(
        keep(choice, &displayed[0]).unwrap_err().reason(),
        "conflict"
    );
    assert_eq!(ops_held(&relay.dir), count);
    assert_eq!(conflicts(), changed);
    // A note may share its book's ID. The two reviews must select distinct parts.
    write("addNote", json!({"id":"b1","book":"b1","text":"original"}));
    write("deleteNote", json!({"id":"b1","expect":"earlier"}));
    let both = conflicts();
    assert_eq!(both.as_array().unwrap().len(), 2);
    let note = both
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["component"] == "text")
        .unwrap();
    let delete = note["resolves"][0].as_str().unwrap();
    assert!(keep(delete, note).is_err());
    assert_eq!(note["current"], "original");
    assert_eq!(keep(choice, &changed[0]).unwrap().value["settled"], true);
    let remaining = conflicts();
    assert_eq!(remaining, json!([note]));
    assert_eq!(keep("current", note).unwrap().value["settled"], true);
    assert_eq!(conflicts(), json!([]));
    // Keeping only the text of a session correction would discard its duration.
    write(
        "editNote",
        json!({"id":"b1","expect":"earlier","text":"Read for 12 minutes",
               "org.luff.sepia.readingSession":{"minutes":12}}),
    );
    let structured = conflicts();
    assert_eq!(structured[0]["current"], "original");
    assert!(structured[0]["resolve"].is_null());
    assert!(structured[0].get("review").is_none());
    let count = ops_held(&relay.dir);
    assert!(keep(structured[0]["resolves"][0].as_str().unwrap(), note).is_err());
    assert_eq!(ops_held(&relay.dir), count);
    assert_eq!(conflicts(), structured);
    let detail = cli(
        &owner_root,
        &["query", "reading.books__book", "--input", r#"{"id":"b1"}"#],
    )
    .unwrap();
    assert_eq!(
        detail.value["result"]["value"]["value"]["currentReading"]["status"],
        "paused"
    );
    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The upgrade against the home itself: the new library gets its place at the token door, and is
/// compared as that home returns it.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn an_upgrade_against_the_reference_relay() {
    let _token = TOKEN_ENV.lock().unwrap_or_else(|e| e.into_inner());
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-upgrade-relay-{tag}"));
    let relay = start(&tmp.join("relay"));
    let root = tmp.join("owner");
    let cli = |argv: &[&str]| {
        colophon_cli::commands::run(&mut env(&root, relay.port), &args::parse(&strs(argv)).unwrap())
    };
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = cli(&["create", "--home", ORIGIN, "--namespaces", "notes,reading.books"]).unwrap().value;
    let old = made["account"].as_str().unwrap();
    let device = format!("{old}/device");
    for i in 0..5 {
        cli(&["--as", &device, "write", "reading.books", "addBook",
            &json!({"id": format!("b{i}"), "title": format!("Book {i}"), "creator": "A"}).to_string()]).unwrap();
    }
    cli(&["--as", &device, "sync"]).unwrap();
    let held = ops_held(&tmp.join("relay"));
    let rehearsal = cli(&["upgrade", "--from", old, "--rehearse"]).unwrap();
    assert_eq!((rehearsal.exit, held), (0, ops_held(&tmp.join("relay"))), "{:#}", rehearsal.value);
    let preview = cli(&["upgrade", "--from", old]).unwrap().value;
    let moved = cli(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()]).unwrap();
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    assert_eq!((moved.exit, &moved.value["ok"]), (0, &json!(true)), "{:#}", moved.value);
    assert_eq!(moved.value["check"]["namespaces"]["reading.books"]["operations"], 5);
    assert_eq!(ops_held(&tmp.join("relay")), held + 5);

    // A close that is cut off after the old library named the new one: its home takes no more.
    let importer = format!("{}/importer", moved.value["into"].as_str().unwrap());
    let approve = |argv: &[&str], cut: Option<usize>| {
        let preview = cli(argv)?.value;
        let mut env = env(&root, relay.port);
        let net = std::mem::replace(&mut env.transport, Box::new(Gone));
        env.transport = Box::new(CutAtEntry { net, after: cut });
        colophon_cli::commands::run(&mut env, &args::parse(&strs(&[argv, &["--yes", "--review", preview["review"].as_str().unwrap()]].concat()))?)
    };
    let close = ["combine", "--from", old, "--into", &importer, "--close"];
    assert_eq!(approve(&close, Some(1)).unwrap_err().reason(), "transport");
    let held = ops_held(&tmp.join("relay"));
    let late = cli(&["--as", &device, "write", "reading.books", "addBook", r#"{"id": "late", "title": "Late", "creator": "A"}"#]);
    assert_eq!(late.unwrap_err().reason(), "notGranted");
    let books = tmp.join("books.csv");
    std::fs::write(&books, "index,Title,Author,Format,Status,Ownership,Added date,Started date,Finished date,Archived\n1,Emma,Jane Austen,,,,,,,\n").unwrap();
    let import = cli(&["--as", &device, "import", "books", books.to_str().unwrap()]).unwrap().value;
    assert_eq!((&import["ok"], &import["refusals"][0]["reason"], ops_held(&tmp.join("relay"))), (&json!(false), &json!("notGranted"), held), "{import:#}");
    // A second computer of the same person, which was last here before the close.
    let other = tmp.join("other");
    assert!(std::process::Command::new("cp").arg("-R").args([&root, &other]).status().unwrap().success());
    // Nothing was kept that could go nowhere, so the close goes on. The home takes it and its answer is lost.
    let mut losing = env(&root, relay.port);
    let net = std::mem::replace(&mut losing.transport, Box::new(Gone));
    losing.transport = Box::new(LoseAnswer { net, lost: false });
    let preview = cli(&close).unwrap().value;
    let argv = strs(&[&close[..], &["--yes", "--review", preview["review"].as_str().unwrap()]].concat());
    let lost = colophon_cli::commands::run(&mut losing, &args::parse(&argv).unwrap());
    assert_eq!(lost.unwrap_err().reason(), "transport");
    // The next try finds the close at the home, which is news to look at, and signs nothing again.
    assert_eq!(approve(&close, None).unwrap_err().reason(), "conflict");
    let closed = approve(&close, None).unwrap().value;
    assert_eq!(closed["combinedInto"]["into"], moved.value["into"], "{closed:#}");
    // The other computer learns of it from the home.
    let there = |argv: &[&str]| {
        colophon_cli::commands::run(&mut env(&other, relay.port), &args::parse(&strs(argv)).unwrap())
    };
    let synced = there(&["--as", &device, "sync"]).unwrap().value;
    assert_eq!(synced["closedInto"]["into"], moved.value["into"], "{synced:#}");
    assert_eq!(synced["standing"]["writable"], json!([]), "{synced:#}");
    let law = there(&["--as", &format!("{old}/owner"), "law", "show"]).unwrap().value;
    assert_eq!(law["combinedFrozen"], true, "{law:#}");
    let _ = std::fs::remove_dir_all(&tmp);
}

struct Gone;
impl Transport for Gone {
    fn send(&mut self, _: &HttpRequest) -> Result<Response, String> {
        Err("no connection".into())
    }
}

/// Loses the answer to the first upload of entries, which the home took.
struct LoseAnswer {
    net: Box<dyn Transport>,
    lost: bool,
}
impl Transport for LoseAnswer {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        let answer = self.net.send(req);
        if !self.lost && req.method == Method::Post && req.url.ends_with("/authority") {
            self.lost = true;
            return Err("no connection".into());
        }
        answer
    }
}

/// Loses the connection once so many uploads of entries went through.
struct CutAtEntry {
    net: Box<dyn Transport>,
    after: Option<usize>,
}
impl Transport for CutAtEntry {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        if req.method == Method::Post && req.url.ends_with("/authority") {
            match &mut self.after {
                Some(0) => return Gone.send(req),
                Some(left) => *left -= 1,
                None => {}
            }
        }
        self.net.send(req)
    }
}
