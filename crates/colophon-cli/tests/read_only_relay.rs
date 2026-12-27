//! A command that only reads leaves the library as it is (issue 212): it catches up, and never
//! renews a key, takes up a key that was let in or signs anything into the library, even when
//! that is due (here: a member whose access has ended still holds a books key). `sync` does
//! those and says what it did. So does a server, which stays open.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test read_only_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{start_at, strs, ORIGIN, TOKEN};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_cli::args;
use colophon_cli::error::{CliError, CliResult};
use colophon_cli::host::Env;
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::account::UPKEEP_TURN_MS;
use colophon_core::v05::engine::exchange::{Method, Response};
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

thread_local! {
    /// The time for every command here and, through a file, for the home.
    static NOW: Cell<i64> = const { Cell::new(0) };
    static CLOCK: RefCell<PathBuf> = RefCell::default();
}

/// Set the time to `ms`.
fn set_clock(ms: i64) {
    NOW.set(ms);
    // Replaced whole, because the home reads it while it changes.
    let clock = CLOCK.with_borrow(Clone::clone);
    let next = clock.with_extension("next");
    std::fs::write(&next, ms.to_string()).unwrap();
    std::fs::rename(next, &clock).unwrap();
}

fn env(root: &Path, port: u16) -> Env {
    let mut env = relay_support::env(root, port);
    env.clock = Box::new(|| NOW.get());
    let inner = std::mem::replace(&mut env.transport, Box::new(Nowhere));
    env.transport = Box::new(Ticking(inner));
    env
}

/// Each request takes a second of that time, so that the home's limits see it pass.
struct Ticking(Box<dyn Transport>);

impl Transport for Ticking {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        set_clock(NOW.get() + 1_000);
        self.0.send(req)
    }
}

fn run_in(env: &mut Env, argv: &[&str]) -> CliResult<Value> {
    for _ in 0..10 {
        match colophon_cli::commands::run(env, &args::parse(&strs(argv))?) {
            Err(CliError::Transport {
                retry_after: Some(s),
                ..
            }) => set_clock(NOW.get() + 1_000 * i64::try_from(s).unwrap()),
            r => {
                let r = r?;
                assert_eq!(r.exit, 0, "{argv:?}: {}", r.value);
                return Ok(r.value);
            }
        }
    }
    panic!("{argv:?}: the home kept asking to wait");
}

fn run(root: &Path, port: u16, argv: &[&str]) -> CliResult<Value> {
    run_in(&mut env(root, port), argv)
}

/// Every request a command sends, by method.
struct Recording {
    inner: Box<dyn Transport>,
    sent: Rc<RefCell<Vec<String>>>,
}

impl Transport for Recording {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        self.sent
            .borrow_mut()
            .push(format!("{:?} {}", req.method, req.url));
        self.inner.send(req)
    }
}

/// A stand-in while the real transport is moved into the recording one.
struct Nowhere;

impl Transport for Nowhere {
    fn send(&mut self, _: &HttpRequest) -> Result<Response, String> {
        Err("no transport".into())
    }
}

/// The library's own files kept under `dir`: its history and records, not what a sync notes.
fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.components().any(|c| c.as_os_str() == "replica") {
                out.insert(
                    p.strip_prefix(dir).unwrap().display().to_string(),
                    std::fs::read(&p).unwrap(),
                );
            }
        }
    }
    out
}

/// Run `argv`, and check that it sent the home nothing but reads and changed no record or entry
/// here or there.
fn only_reads(env: &mut Env, sent: &RefCell<Vec<String>>, kept: &[&Path], argv: &[&str]) -> Value {
    let before: Vec<_> = kept.iter().map(|d| files(d)).collect();
    sent.borrow_mut().clear();
    let answer = run_in(env, argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    let after: Vec<_> = kept.iter().map(|d| files(d)).collect();
    let writes: Vec<_> = sent
        .borrow()
        .iter()
        .filter(|r| !r.starts_with("Get ") && !r.ends_with("/records/batch") && !r.ends_with("/decline"))
        .cloned()
        .collect();
    assert!(writes.is_empty(), "{argv:?} sent {writes:?}");
    assert!(before == after, "{argv:?} changed the library's files");
    answer
}

fn recorded(root: &Path, port: u16) -> (Env, Rc<RefCell<Vec<String>>>) {
    let sent = Rc::new(RefCell::new(Vec::new()));
    let mut env = env(root, port);
    let inner = std::mem::replace(&mut env.transport, Box::new(Nowhere));
    env.transport = Box::new(Recording { inner, sent: sent.clone() });
    (env, sent)
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_command_that_reads_leaves_the_library_as_it_is() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-read-only-{tag}"));
    std::fs::create_dir_all(&tmp).unwrap();
    CLOCK.set(tmp.join("clock"));
    set_clock(std::time::UNIX_EPOCH.elapsed().unwrap().as_millis() as i64);
    let relay = start_at(&tmp.join("relay"), ORIGIN, Some(&tmp.join("clock")));
    let p = relay.port;
    let (owner, second, agent, tablet) =
        (tmp.join("owner"), tmp.join("second"), tmp.join("agent"), tmp.join("tablet"));

    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(&owner, p, &["create", "--home", ORIGIN]);
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let account = made.unwrap()["account"].as_str().unwrap().to_string();
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let ask = |dir: &Path, label: &str, role: &str, level: &str| {
        run(dir, p, &[
            "request", "--account", &account, "--home", &home, "--role", role, "--label", label, level,
            "reading.books",
        ])
        .unwrap()
    };

    // A second computer whose key is let in, and has taken nothing up yet.
    let address = format!("{account} {ORIGIN}");
    let asked = run(&second, p, &["keys", "request", &address, "--label", "Second"]).unwrap();
    run(&owner, p, &["keys", "add", asked["request"].as_str().unwrap(), "--yes"]).unwrap();
    // An agent whose access ends in a minute.
    let asked = ask(&agent, "Agent", "agent", "--read");
    let line = asked["request"].as_str().unwrap();
    run(&owner, p, &["approve", line, "--read", "reading.books", "--expires", "1m", "--yes"]).unwrap();
    run(&owner, p, &["sync"]).unwrap();
    set_clock(NOW.get() + 65_000);
    // A device waiting to be let in.
    let waits = ask(&tablet, "Tablet", "device", "--write");
    let waits = waits["memberId"].as_str().unwrap();

    let (mut here, sent) = recorded(&owner, p);
    let head = |env: &mut Env| {
        let url = format!("{home}/head");
        let get = HttpRequest { method: Method::Get, url, headers: Vec::new(), body: Vec::new() };
        let head: Value = serde_json::from_slice(&env.transport.send(&get).unwrap().body).unwrap();
        let body = STANDARD.decode(head["body"].as_str().unwrap()).unwrap();
        serde_json::from_slice::<Value>(&body).unwrap()["authority"].clone()
    };
    let at = head(&mut here);
    let due = Rc::new(RefCell::new(0));
    let (counted, count) = (due.clone(), "`colophon sync` does that");
    here.diag = Box::new(move |l| *counted.borrow_mut() += usize::from(l.contains(count)));
    let both = [owner.as_path(), second.as_path()];
    let commands: &[&[&str]] = &[
        &["status"],
        &["tools"],
        &["log"],
        &["members"],
        &["members", "list"],
        &["namespaces"],
        &["homes"],
        &["homes", "list"],
        &["keys"],
        &["requests"],
        &["requests", "decline", waits],
        &["purchases"],
        &["address"],
        &["proposals"],
        &["changes"],
        &["conflicts"],
        &["tier"],
        &["cosign"],
        &["inbox"],
        &["read", "reading.books"],
        &["query", "reading.books__books"],
        &["call", "reading.books__books"],
        &["law", "show"],
        &["law", "graph"],
        &["law", "acts"],
        &["lookup", "covers", "--check"],
    ];
    let as_owner = format!("{account}/owner");
    for argv in commands {
        only_reads(&mut here, &sent, &both, argv);
        // The library's own key is the one with work due.
        if !matches!(argv[0], "status" | "lookup" | "tier" | "conflicts" | "proposals" | "inbox") {
            only_reads(&mut here, &sent, &both, &[&["--as", as_owner.as_str()], *argv].concat());
        }
        assert_eq!(head(&mut here), at, "{argv:?} moved the library on");
    }
    assert!(*due.borrow() > 0, "a command that sees work due names sync");

    // The second computer: status says what sync will do, and does none of it.
    let (mut there, sent) = recorded(&second, p);
    let status = only_reads(&mut there, &sent, &both, &["status"]);
    assert_eq!(status["members"].as_array().unwrap().len(), 1, "{status}");
    assert_eq!(status["members"][0]["state"], "letIn", "{status}");
    let refused = run_in(&mut there, &["members"]).unwrap_err();
    assert!(refused.detail().contains("`colophon sync`"), "{refused}");
    assert_eq!(head(&mut there), at);

    // Sync does what is due, says so, and only once. The two keys take turns at it by the clock.
    let mut synced = run_in(&mut here, &["--as", &as_owner, "sync"]).unwrap();
    for _ in 0..40 {
        if !synced["upkeep"].to_string().contains("next turn starts at") {
            break;
        }
        assert_eq!(head(&mut here), at, "not its turn: {synced}");
        set_clock((NOW.get() / UPKEEP_TURN_MS + 1) * UPKEEP_TURN_MS);
        synced = run_in(&mut here, &["--as", &as_owner, "sync"]).unwrap();
    }
    assert_eq!(
        synced["upkeep"][0], "Renewed the books key: 1 member whose access ended no longer reads new books.",
        "{synced}"
    );
    assert_ne!(head(&mut here), at);
    assert_eq!(run_in(&mut here, &["--as", &as_owner, "sync"]).unwrap()["upkeep"], serde_json::json!([]));
    run_in(&mut there, &["sync"]).unwrap();
    let members = run_in(&mut there, &["members"]).unwrap();
    assert!(members.to_string().contains("Second's device"), "{members}");
    // The home noted who called, and lists it to a key of the library.
    let members = run_in(&mut here, &["--as", &as_owner, "members"]).unwrap();
    let seen: Vec<_> = members["members"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|m| m["seen"].as_array().cloned().unwrap_or_default())
        .collect();
    let fine = |s: &Value| s["follows"] == "current" || s["follows"] == "away";
    assert!(seen.iter().any(|s| s["app"] == "colophon CLI") && seen.iter().all(fine), "{members}");

    // A server isn't a command that reads and is gone: open with the library's key, it renews the
    // key after a member's access ended, though all it is ever asked for is a read.
    let asked = ask(&tmp.join("helper"), "Helper", "agent", "--read");
    let line = asked["request"].as_str().unwrap();
    run(&owner, p, &["approve", line, "--read", "reading.books", "--expires", "1m", "--yes"]).unwrap();
    run(&owner, p, &["sync"]).unwrap();
    set_clock(NOW.get() + 65_000);
    let at = head(&mut here);
    let asks = [
        serde_json::json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "reading.books__books", "arguments": {}}}),
    ];
    let asks = asks.map(|m| format!("{m}\n")).concat();
    // When that work fails, a read is answered all the same, and the server says once what failed.
    let held_off = owner.join(&account).join("owner").join(colophon_cli::dir::HELD_OFF_FILE);
    let kept = std::fs::read(&held_off).ok();
    std::fs::write(&held_off, vec![b' '; (1 << 16) + 1]).unwrap();
    let said = Rc::new(RefCell::new(Vec::new()));
    let heard = said.clone();
    here.diag = Box::new(move |l| heard.borrow_mut().push(l.to_owned()));
    let twice = format!("{asks}{}\n", asks.lines().last().unwrap());
    let mut answers = Vec::new();
    colophon_cli::mcp::serve(&mut here, Some(&as_owner), twice.as_bytes(), &mut answers).unwrap();
    let answers = String::from_utf8(answers).unwrap();
    assert_eq!(answers.matches("\"isError\":false").count(), 2, "{answers}");
    let failed = said.borrow().iter().filter(|l| l.contains("keeping the library's keys up to date failed")).count();
    assert_eq!(failed, 1, "{:?}", said.borrow());
    assert_eq!(head(&mut here), at);
    match kept {
        Some(bytes) => std::fs::write(&held_off, bytes).unwrap(),
        None => std::fs::remove_file(&held_off).unwrap(),
    }
    for _ in 0..40 {
        let mut answers = Vec::new();
        colophon_cli::mcp::serve(&mut here, Some(&as_owner), asks.as_bytes(), &mut answers).unwrap();
        let answers = String::from_utf8(answers).unwrap();
        assert!(answers.lines().last().unwrap().contains("\"isError\":false"), "{answers}");
        if head(&mut here) != at {
            break;
        }
        set_clock((NOW.get() / UPKEEP_TURN_MS + 1) * UPKEEP_TURN_MS);
    }
    assert_ne!(head(&mut here), at, "the server never renewed the key");
    assert_eq!(run_in(&mut here, &["--as", &as_owner, "sync"]).unwrap()["upkeep"], serde_json::json!([]));
}
