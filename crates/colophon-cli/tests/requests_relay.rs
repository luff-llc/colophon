//! `colophon requests` against the reference relay: a device's request waits at the library's
//! home; the library's key lists it, declines one (the device reads "declined" with its date),
//! and lets another in by its ID alone.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test requests_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, strs, ORIGIN, TOKEN};

use colophon_cli::args;
use colophon_cli::error::{CliError, CliResult};
use serde_json::Value;
use std::path::Path;

fn run(root: &Path, port: u16, argv: &[&str]) -> CliResult<Value> {
    for _ in 0..10 {
        match colophon_cli::commands::run(&mut env(root, port), &args::parse(&strs(argv))?) {
            Err(CliError::Transport { retry_after: Some(s), .. }) => {
                std::thread::sleep(std::time::Duration::from_secs(s))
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

fn status(port: u16, account: &str, id: &str) -> Value {
    let out = std::process::Command::new("curl")
        .arg("-s")
        .arg(format!("http://127.0.0.1:{port}/v1/libraries/{account}/requests/{id}"))
        .output()
        .unwrap();
    serde_json::from_slice(&out.stdout).unwrap_or(Value::Null)
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn requests_lists_declines_and_lets_in_by_id() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-requests-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let (owner, phone, tablet) = (tmp.join("owner"), tmp.join("phone"), tmp.join("tablet"));
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(&owner, p, &["create", "--home", ORIGIN]);
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let account = made.unwrap()["account"].as_str().unwrap().to_string();
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let ask = |dir: &Path, label: &str| {
        run(dir, p, &["request", "--account", &account, "--home", &home, "--role", "device",
                      "--label", label, "--write", "reading.books"])
        .unwrap()
    };
    let first = ask(&phone, "Phone");
    assert_eq!(first["atHome"], true, "{first}");
    let second = ask(&tablet, "Tablet");
    let (phone_id, tablet_id) = (first["memberId"].as_str().unwrap(), second["memberId"].as_str().unwrap());

    let listed = run(&owner, p, &["requests"]).unwrap();
    let ids: Vec<&str> = listed["requests"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![phone_id, tablet_id], "{listed}");
    assert_eq!(listed["requests"][0]["label"], "Phone");

    let declined = run(&owner, p, &["requests", "decline", phone_id]).unwrap();
    assert_eq!(declined["declined"], phone_id);
    assert_eq!(status(p, &account, phone_id)["state"], "declined");
    let listed = run(&owner, p, &["requests"]).unwrap();
    assert_eq!(listed["requests"].as_array().unwrap().len(), 1, "{listed}");

    // The home picks which request answers an ID: it takes the check the device itself shows.
    let check = second["check"].as_str().unwrap();
    assert_eq!(listed["requests"][0]["check"], check, "{listed}");
    let refused = |argv: &[&str]| colophon_cli::commands::run(&mut env(&owner, p), &args::parse(&strs(argv)).unwrap());
    let none = refused(&["approve", tablet_id, "--yes"]);
    assert!(matches!(&none, Err(CliError::Usage(why)) if why.contains("--check")), "{none:?}");
    let other = refused(&["approve", tablet_id, "--yes", "--check", first["check"].as_str().unwrap()]);
    assert!(matches!(&other, Err(CliError::Refused { reason, .. }) if reason == "checkDiffers"), "{other:?}");
    assert_eq!(status(p, &account, tablet_id)["state"], "waiting");
    let typed = check.replace(' ', "-").to_lowercase();
    let approved = run(&owner, p, &["approve", tablet_id, "--yes", "--check", &typed]).unwrap();
    assert_eq!(approved["approved"], tablet_id, "{approved}");
    // Let in: the tablet's next command picks it up, and the inbox forgets it.
    run(&tablet, p, &["status"]).unwrap();
    let listed = run(&owner, p, &["requests"]).unwrap();
    assert_eq!(listed["requests"], serde_json::json!([]), "{listed}");
    // An unknown ID says so.
    let none = colophon_cli::commands::run(&mut env(&owner, p), &args::parse(&strs(&["requests", "decline", &"0".repeat(32)])).unwrap());
    assert!(matches!(&none, Err(CliError::Refused { reason, .. }) if reason == "notFound"), "{none:?}");
    let _ = std::fs::remove_dir_all(&tmp);
}
