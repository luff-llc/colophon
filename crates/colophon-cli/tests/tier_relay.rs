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

/// A connection that is lost after this many uploads.
struct Uploads(usize, Box<dyn Transport>);
impl Transport for Uploads {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        if req.method == Method::Put {
            self.0 = self.0.checked_sub(1).ok_or("the connection was lost")?;
        }
        self.1.send(req)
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
fn the_tier_set_last_stands_even_when_an_earlier_one_was_not_published() {
    let (relay, owner, _) = library("tier-pending", "notes");
    let p = relay.port;
    let cut = |uploads: usize, words: &[&str]| {
        let mut cut = env(&owner, p);
        let home = colophon_cli::transport::local_home(ORIGIN, p.try_into().unwrap());
        cut.transport = Box::new(Uploads(uploads, home));
        colophon_cli::commands::run(&mut cut, &args::parse(&strs(words)).unwrap()).unwrap().value
    };
    // The library's own key keeps its own copy, so it reads what the home has.
    let at_home = || run(&owner, p, &["--as", "owner", "tier", "notes"]).unwrap()["tier"].clone();
    run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).unwrap();
    run(&owner, p, &["tier", "notes", "local"]).unwrap();
    assert_eq!(cut(0, &["tier", "notes", "public", "--yes"])["published"], false);
    assert!(run(&owner, p, &["tier", "--dry-run"]).is_err());
    assert!(run(&owner, p, &["tier", "notes", "--dry-run"]).is_err());

    // Reaching further than what this device kept is asked too.
    run(&owner, p, &["tier", "notes", "public", "--yes"]).unwrap();
    assert_eq!(cut(0, &["tier", "notes", "local"])["published"], false);
    assert!(run(&owner, p, &["tier", "notes", "tailnet"]).unwrap_err().to_string().contains("--yes"));
    run(&owner, p, &["tier", "notes", "local"]).unwrap();
    assert_eq!(cut(0, &["tier", "notes", "public", "--yes"])["published"], false);

    // Looking first publishes nothing.
    let look = run(&owner, p, &["tier", "notes", "local", "--dry-run"]).unwrap();
    assert_eq!((&look["from"], &look["published"]), (&json!("local"), &json!(false)), "{look}");
    assert_eq!(at_home(), "local");

    // A reset sends the two tiers together, and stands wherever that was cut off.
    for (uploads, published) in [(0, false), (1, false), (2, true)] {
        assert_eq!(cut(uploads, &["tier", "notes", "local"])["published"], published, "{uploads}");
        if published {
            assert_eq!(at_home(), "local");
        }
        run(&owner, p, &["--as", "device", "sync"]).unwrap();
        assert_eq!((at_home(), &run(&owner, p, &["tier", "notes"]).unwrap()["tier"]), (json!("local"), &json!("local")));
        assert_eq!(cut(0, &["tier", "notes", "public", "--yes"])["published"], false);
    }
}

fn device_of(owner: &Path, account: &str) -> String {
    let file = std::fs::read(owner.join(account).join("device/member.json")).unwrap();
    let member: Value = serde_json::from_slice(&file).unwrap();
    member["member"].as_str().unwrap().into()
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_device_already_marked_as_the_owners_or_kept_to_reading_is_known_before_anything_changes() {
    // Marked for the display names, before the library keeps any tier.
    let (relay, owner, account) = library("tier-marked", "notes");
    let p = relay.port;
    run(&owner, p, &["namespace", "add", "library.names"]).unwrap();
    let device = &device_of(&owner, &account);
    let proof = run(&owner, p, &["members", "link", device, "--project", &account]).unwrap();
    run(&owner, p, &["members", "link", device, "--proof", proof["proof"].as_str().unwrap()]).unwrap();
    let first = run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).unwrap();
    assert_eq!((&first["linksDevice"], &first["tier"]), (&json!(false), &json!("tailnet")), "{first}");

    let (relay, owner, account) = library("tier-reads", "notes");
    let p = relay.port;
    run(&owner, p, &["namespace", "add", "library.tiers"]).unwrap();
    let device = device_of(&owner, &account);
    let changes = || std::fs::read_dir(owner.join(&account).join("owner/replica/authority")).unwrap().count();
    for limit in ["--read", "--none"] {
        run(&owner, p, &["access", &device, limit, "library.tiers", "--yes"]).unwrap();
        run(&owner, p, &["--as", "owner", "sync"]).unwrap();
        let before = changes();
        let refused = run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).unwrap_err();
        assert!(refused.to_string().contains("may not change `library.tiers`"), "{refused}");
        run(&owner, p, &["--as", "owner", "sync"]).unwrap();
        assert_eq!(changes(), before, "{limit}");
    }
    // The same when this computer never heard of the access it was given and lost.
    let file = owner.join(&account).join("device/member.json");
    let mut kept: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    kept["namespaces"] = json!(["notes"]);
    std::fs::write(&file, kept.to_string()).unwrap();
    let before = changes();
    assert!(run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).is_err());
    run(&owner, p, &["--as", "owner", "sync"]).unwrap();
    assert_eq!(changes(), before);
}

/// Runs `then` once, just before request number `at`.
struct Before {
    at: usize,
    seen: std::rc::Rc<std::cell::Cell<usize>>,
    then: Option<Box<dyn FnOnce()>>,
    home: Box<dyn Transport>,
}
impl Transport for Before {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        if self.seen.get() == self.at {
            if let Some(then) = self.then.take() {
                then();
            }
        }
        self.seen.set(self.seen.get() + 1);
        self.home.send(req)
    }
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_tier_set_on_another_device_is_seen_before_this_one_changes_it() {
    let (relay, owner, account) = library("tier-two", "notes");
    let p = relay.port;
    let other = owner.with_file_name("other");
    run(&owner, p, &["namespace", "add", "library.tiers"]).unwrap();
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let request = run(&other, p, &["request", "--account", &account, "--home", &home, "--label", "Other",
        "--role", "device", "--write", "library.tiers"]).unwrap();
    run(&owner, p, &["approve", request["request"].as_str().unwrap(), "--yes"]).unwrap();
    let member = run(&other, p, &["sync"]).and_then(|_| run(&other, p, &["status"])).unwrap();
    let id = member["members"][0]["memberId"].as_str().unwrap();
    let proof = run(&owner, p, &["members", "link", id, "--project", &account]).unwrap();
    run(&owner, p, &["members", "link", id, "--proof", proof["proof"].as_str().unwrap()]).unwrap();
    let elsewhere = move |tier: &str| {
        let payload = json!({"id": "notes", "tier": tier}).to_string();
        run(&other, p, &["write", "library.tiers", "tier", &payload]).unwrap();
    };

    // This device was never marked, and last saw `local`.
    elsewhere("public");
    let set = run(&owner, p, &["tier", "notes", "local", "--yes"]).unwrap();
    assert_eq!((&set["from"], &set["tier"], &set["linksDevice"]), (&json!("public"), &json!("local"), &json!(true)), "{set}");

    // Bringing it nearer needs no yes, so a tier that moved nearer still in the meantime stands.
    run(&owner, p, &["tier", "notes", "public", "--yes"]).unwrap();
    let with = |at: usize, words: &[&str], then: Box<dyn FnOnce()>| {
        let mut e = env(&owner, p);
        let seen = std::rc::Rc::new(std::cell::Cell::new(0));
        let home = colophon_cli::transport::local_home(ORIGIN, p.try_into().unwrap());
        e.transport = Box::new(Before { at, seen: seen.clone(), then: Some(then), home });
        let answer = colophon_cli::commands::run(&mut e, &args::parse(&strs(words)).unwrap());
        (answer.map(|reply| reply.value), seen.get())
    };
    let look = &["tier", "notes", "tailnet", "--dry-run"];
    // A look asks the home only as the library's key. The second one has nothing left to fetch,
    // so the real change asks as often before it turns to the device.
    with(usize::MAX, look, Box::new(|| {})).0.unwrap();
    let (_, asked) = with(usize::MAX, look, Box::new(|| {}));
    let (answer, _) = with(asked, &["tier", "notes", "tailnet"], Box::new(move || elsewhere("local")));
    let refused = answer.expect_err("the change was not refused");
    assert!(refused.to_string().contains("someone else set this tier to local"), "{refused}");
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
