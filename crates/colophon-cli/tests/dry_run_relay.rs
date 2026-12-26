//! A `--dry-run` previews and changes nothing: no sync, no signature, nothing sent to a home
//! and nothing stored on this computer, even when a key of the library has work due that a
//! sync would do (here: a member whose access has ended still holds a books key, so a catch-up
//! by the owner would renew that key and publish it).
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test dry_run_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, strs, ORIGIN, TOKEN};

use colophon_cli::args;
use colophon_cli::error::{CliError, CliResult};
use colophon_cli::dir::MemberDir;
use colophon_cli::host::{Env, Preview, Session};
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::engine::exchange::Response;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;
use std::rc::Rc;

fn run_in(env: &mut Env, argv: &[&str]) -> CliResult<Value> {
    for _ in 0..10 {
        match colophon_cli::commands::run(env, &args::parse(&strs(argv))?) {
            Err(CliError::Transport {
                retry_after: Some(s),
                ..
            }) => std::thread::sleep(std::time::Duration::from_secs(s)),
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

/// Every file under `dir` with its contents' length and bytes.
fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if !p.file_name().unwrap().to_string_lossy().contains("lock") {
                out.insert(
                    p.strip_prefix(dir).unwrap().display().to_string(),
                    std::fs::read(&p).unwrap(),
                );
            }
        }
    }
    out
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_dry_run_syncs_signs_and_sends_nothing() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-dry-run-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let (owner, phone, agent) = (tmp.join("owner"), tmp.join("phone"), tmp.join("agent"));

    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(&owner, p, &["create", "--home", ORIGIN]);
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let made = made.unwrap();
    let account = made["account"].as_str().unwrap().to_string();
    let home = format!("{ORIGIN}/v1/libraries/{account}");

    // A phone that writes books, and an agent that reads them for a minute.
    let join = |dir: &Path, label: &str, role: &str, asks: &[&str], grant: &[&str]| {
        let mut argv = vec![
            "request",
            "--account",
            &account,
            "--home",
            &home,
            "--role",
            role,
            "--label",
            label,
        ];
        argv.extend_from_slice(asks);
        let asked = run(dir, p, &argv).unwrap();
        let line = asked["request"].as_str().unwrap().to_string();
        let mut approve = vec!["approve", line.as_str()];
        approve.extend_from_slice(grant);
        approve.push("--yes");
        run(&owner, p, &approve).unwrap();
        run(dir, p, &["sync"]).unwrap()["standing"]["member"]["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let phone_id = join(
        &phone,
        "Phone",
        "device",
        &["--write", "reading.books"],
        &["--write", "reading.books"],
    );
    join(
        &agent,
        "Agent",
        "agent",
        &["--read", "reading.books"],
        &["--read", "reading.books", "--expires", "1m"],
    );
    run(&owner, p, &["sync"]).unwrap();

    // Once the agent's access has ended, a sync by the owner renews the books key.
    std::thread::sleep(std::time::Duration::from_secs(65));
    let before = files(&owner);
    let sent = Rc::new(RefCell::new(Vec::new()));
    let mut later = env(&owner, p);
    let inner = std::mem::replace(&mut later.transport, Box::new(Nowhere));
    later.transport = Box::new(Recording {
        inner,
        sent: sent.clone(),
    });

    let preview = run_in(
        &mut later,
        &[
            "access",
            &phone_id,
            "--write",
            "reading.books,notes",
            "--dry-run",
        ],
    )
    .unwrap();
    assert_eq!(preview["dryRun"], true, "{preview}");
    assert!(
        sent.borrow().is_empty(),
        "a dry run sent {:?}",
        sent.borrow()
    );
    let after = files(&owner);
    let changed: Vec<&String> = before
        .keys()
        .chain(after.keys())
        .filter(|k| before.get(*k) != after.get(*k))
        .collect();
    assert!(changed.is_empty(), "a dry run changed {changed:?}");

    // A request waiting at the home, previewed by its ID: the preview reads the home's inbox
    // (a signed read), and still writes nothing anywhere and keeps nothing here.
    let tablet = tmp.join("tablet");
    let asked = run(
        &tablet,
        p,
        &[
            "request",
            "--account",
            &account,
            "--home",
            &home,
            "--role",
            "device",
            "--label",
            "Tablet",
            "--write",
            "reading.books",
        ],
    )
    .unwrap();
    let tablet_id = asked["memberId"].as_str().unwrap().to_string();
    sent.borrow_mut().clear();
    let before = files(&owner);
    let preview = run_in(&mut later, &["approve", &tablet_id, "--dry-run"]).unwrap();
    assert_eq!(preview["dryRun"], true, "{preview}");
    let posted: Vec<String> = sent
        .borrow()
        .iter()
        .filter(|r| !r.starts_with("Get "))
        .cloned()
        .collect();
    assert!(posted.is_empty(), "a dry run sent {posted:?}");
    let after = files(&owner);
    let changed: Vec<&String> = before
        .keys()
        .chain(after.keys())
        .filter(|k| before.get(*k) != after.get(*k))
        .collect();
    assert!(changed.is_empty(), "a dry run changed {changed:?}");

    // Under a preview the owner's key signs a read of its home, and nothing else.
    {
        let _preview = Preview::begin(true);
        let mut s = Session::open(&later, MemberDir::new(&owner, &account, "owner").unwrap()).unwrap();
        let now = later.now();
        s.sign_home_call("GET", "/requests", b"", now).unwrap();
        for refused in [
            s.sign_home_call("POST", "/requests", b"", now),
            s.sign_call("https://service.example", "sessions", serde_json::json!({})),
            s.sign_raw(b"statement"),
        ] {
            assert_eq!(refused.unwrap_err().reason(), "preview");
        }
    }

    // A device that was let in and has not opened the library yet: a dry run there takes nothing up.
    let asked = asked["request"].as_str().unwrap();
    run(&owner, p, &["approve", asked, "--write", "reading.books", "--yes"]).unwrap();
    let export = tmp.join("books.csv");
    std::fs::write(&export, "").unwrap();
    let waiting = files(&tablet);
    let dry = run(&tablet, p, &["import", "books", export.to_str().unwrap(), "--dry-run"]);
    assert_eq!(dry.unwrap_err().reason(), "preview");
    assert!(waiting == files(&tablet), "a dry run took up the library");

    // The same command without --dry-run syncs and does the work that is due.
    run_in(
        &mut later,
        &[
            "access",
            &phone_id,
            "--write",
            "reading.books,notes",
            "--yes",
        ],
    )
    .unwrap();
    assert!(
        sent.borrow().iter().any(|r| !r.starts_with("Get ")),
        "{:?}",
        sent.borrow()
    );
}
