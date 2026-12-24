//! `colophon tier` against the reference relay: every part starts on this computer, the owner lets
//! one reach further, a member allowed to read the tiers sees it, and neither that member nor the
//! tier itself changes who has access.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test tier_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, strs, ORIGIN, TOKEN};

use colophon_cli::args;
use colophon_cli::error::{CliError, CliResult};
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::engine::exchange::{Method, Response};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn run(root: &Path, port: u16, argv: &[&str]) -> CliResult<Value> {
    for _ in 0..10 {
        match colophon_cli::commands::run(&mut env(root, port), &args::parse(&strs(argv))?) {
            Err(CliError::Transport { retry_after: Some(s), .. }) => {
                std::thread::sleep(std::time::Duration::from_secs(s))
            }
            r => return r.map(|r| r.value),
        }
    }
    panic!("{argv:?}: the home kept asking to wait");
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn the_owner_says_how_far_a_part_reaches_and_no_one_gains_access() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-tier-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let (owner, server, phone) = (tmp.join("owner"), tmp.join("server"), tmp.join("phone"));

    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(&owner, p, &["create", "--home", ORIGIN, "--namespaces", "notes,reading.saved"]);
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let made = made.unwrap();
    let account = made["account"].as_str().unwrap().to_string();
    let home = made["home"].as_str().unwrap().to_string();

    let listed = run(&owner, p, &["tier"]).unwrap();
    assert!(!listed["tiers"].as_array().unwrap().is_empty());
    // The first tier marks the device as the owner's, and says so before it does.
    let first = run(&owner, p, &["tier", "notes", "tailnet", "--dry-run"]).unwrap();
    assert_eq!((&first["linksDevice"], &first["published"]), (&json!(true), &json!(false)));
    assert!(listed["tiers"].as_array().unwrap().iter().all(|t| t["tier"] == "local"), "{listed}");

    // Reaching further needs a yes; a dry run and a missing yes change nothing.
    assert!(run(&owner, p, &["tier", "notes", "tailnet"]).is_err());
    run(&owner, p, &["tier", "notes", "tailnet", "--dry-run"]).unwrap();
    assert_eq!(run(&owner, p, &["tier", "notes"]).unwrap()["tier"], "local");
    assert!(run(&owner, p, &["tier", "notes", "everyone", "--yes"]).is_err());
    assert!(run(&owner, p, &["tier", "nothing.here", "public", "--yes"]).is_err());

    // A page server is let in to write notes, before any tier is set.
    let ask = |root: &Path, label: &str, more: &[&str]| {
        let mut argv = vec!["request", "--account", &account, "--home", &home, "--label", label];
        argv.extend(more);
        run(root, p, &argv).unwrap()["request"].as_str().unwrap().to_string()
    };
    let request = ask(&server, "Pages", &["--write", "notes"]);
    run(&owner, p, &["approve", &request, "--yes"]).unwrap();
    let held = run(&owner, p, &["members"]).unwrap();

    let set = run(&owner, p, &["tier", "notes", "tunnel", "--yes"]).unwrap();
    assert_eq!((&set["from"], &set["tier"], &set["published"]), (&"local".into(), &"tunnel".into(), &true.into()));
    assert_eq!(run(&owner, p, &["tier", "notes"]).unwrap()["tier"], "tunnel");
    assert_eq!(run(&owner, p, &["tier", "reading.saved"]).unwrap()["tier"], "local");

    // The tier moved; the server's own access did not.
    let pages = |members: &Value| {
        let all = members["members"].as_array().unwrap();
        all.iter().find(|m| m["member"]["label"] == "Pages").unwrap()["member"]["grant"].clone()
    };
    let now = run(&owner, p, &["members"]).unwrap();
    assert_eq!(pages(&held), pages(&now));

    // Without a grant on the tiers the server is refused, and is not told `local`.
    let refused = run(&server, p, &["tier", "notes"]).unwrap_err();
    assert!(!refused.to_string().is_empty());
    // Write on the namespace is still not enough to set a tier: only the owner's device may.
    let request = ask(&phone, "Phone", &["--role", "device", "--write", "library.tiers"]);
    run(&owner, p, &["approve", &request, "--yes"]).unwrap();
    let forged = run(&phone, p, &["write", "library.tiers", "tier", r#"{"id":"notes","tier":"public"}"#]);
    assert!(forged.unwrap_err().to_string().contains("writers: tier"));
    // It reads the tier it may not set.
    assert_eq!(run(&phone, p, &["read", "library.tiers", "get", r#"{"kind":"tier","id":"notes"}"#]).unwrap()["value"]["value"]["tier"], "tunnel");

    // The owner's own device is not listed as someone else's, checked or not.
    assert!(!now.to_string().contains("linkedPerson"), "{now}");
    assert_eq!(run(&owner, p, &["tier", "notes"]).unwrap()["tier"], "tunnel");

    // The device is marked once, not each time.
    assert_eq!(run(&owner, p, &["tier", "notes", "public", "--dry-run"]).unwrap()["linksDevice"], false);

    // Nearer needs no yes, and a member that reads the tiers sees it.
    run(&owner, p, &["tier", "notes", "local"]).unwrap();
    let seen = run(&phone, p, &["read", "library.tiers", "get", r#"{"kind":"tier","id":"notes"}"#]).unwrap();
    assert_eq!(seen["value"]["value"]["tier"], "local", "{seen}");
}

/// A home that cannot be reached for writing.
struct NoUploads(Box<dyn Transport>);
impl Transport for NoUploads {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        if req.method == Method::Put {
            return Err("the connection was lost".into());
        }
        self.0.send(req)
    }
}

fn library(name: &str, namespaces: &str) -> (relay_support::Relay, PathBuf, String) {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-{name}-{tag}"));
    let relay = start(&tmp.join("relay"));
    let owner = tmp.join("owner");
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(&owner, relay.port, &["create", "--home", ORIGIN, "--namespaces", namespaces]).unwrap();
    (relay, owner, made["account"].as_str().unwrap().into())
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn the_last_tier_the_owner_set_wins_even_when_an_earlier_one_was_not_published() {
    let (relay, owner, _) = library("tier-pending", "notes");
    let p = relay.port;
    run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).unwrap();
    run(&owner, p, &["tier", "notes", "local"]).unwrap();

    let mut cut = env(&owner, p);
    let real = std::mem::replace(&mut cut.transport, colophon_cli::transport::local_home(ORIGIN, p.try_into().unwrap()));
    cut.transport = Box::new(NoUploads(real));
    let kept = colophon_cli::commands::run(&mut cut, &args::parse(&strs(&["tier", "notes", "public", "--yes"])).unwrap()).unwrap();
    assert_eq!(kept.value["published"], false, "{}", kept.value);

    let back = run(&owner, p, &["tier", "notes", "local"]).unwrap();
    assert_eq!((&back["from"], &back["published"]), (&json!("public"), &json!(true)), "{back}");
    run(&owner, p, &["--as", "device", "sync"]).unwrap();
    assert_eq!(run(&owner, p, &["tier", "notes"]).unwrap()["tier"], "local");
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_law_with_a_delay_holds_the_mark_and_the_tier_waits_for_it() {
    let (relay, owner, _) = library("tier-delay", "notes");
    let p = relay.port;
    run(&owner, p, &["namespace", "add", "library.tiers"]).unwrap();
    run(&owner, p, &["law", "do", "delay.set", r#"{"seconds":3600,"veto":"nobody"}"#, "--yes"]).unwrap();
    // The device could write tiers already, so only the mark waits.
    let waits = run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).unwrap();
    assert_eq!((&waits["held"], &waits["tier"]), (&json!(true), &json!("local")), "{waits}");
    assert!(waits["proposal"].is_string(), "{waits}");
    assert_eq!(run(&owner, p, &["tier", "notes"]).unwrap()["tier"], "local");
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn tiers_move_with_a_library_that_keeps_no_display_names() {
    let (relay, owner, old) = library("tier-upgrade", "notes");
    let p = relay.port;
    run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).unwrap();
    let rehearsal = run(&owner, p, &["upgrade", "--from", &old, "--rehearse"]).unwrap();
    assert_eq!(rehearsal["ok"], true, "{rehearsal:#}");
    assert_eq!(rehearsal["check"]["namespaces"]["library.tiers"]["operations"], 1, "{rehearsal:#}");
}
