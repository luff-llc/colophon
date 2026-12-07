//! `colophon access` against the reference relay: a device let in to read one namespace for a
//! week is given write on more namespaces and no end, in place, with the same key; and a library
//! made from a home's origin has its place named by its ID, with an address that names no one.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test access_relay -- --ignored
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

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_member_is_given_more_in_place() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-access-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let (owner, phone) = (tmp.join("owner"), tmp.join("phone"));

    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(&owner, p, &["create", "--home", ORIGIN]);
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let made = made.unwrap();
    let account = made["account"].as_str().unwrap().to_string();
    assert_eq!(
        made["home"],
        format!("{ORIGIN}/v1/libraries/{account}"),
        "{made}"
    );
    assert_eq!(made["address"], format!("{account} {ORIGIN}"), "{made}");

    // A device asks for write on books and saved items, and is let in to read books for a week.
    let asked = run(
        &phone,
        p,
        &[
            "request",
            "--account",
            &account,
            "--home",
            &format!("{ORIGIN}/v1/libraries/{account}"),
            "--role",
            "device",
            "--label",
            "Phone",
            "--write",
            "reading.books,reading.saved",
        ],
    )
    .unwrap();
    let line = asked["request"].as_str().unwrap().to_string();
    let approved = run(
        &owner,
        p,
        &[
            "approve",
            &line,
            "--read",
            "reading.books",
            "--expires",
            "7d",
            "--yes",
        ],
    )
    .unwrap();
    let member = approved["approved"].as_str().unwrap().to_string();

    // Given write on both and no end, with the same key.
    let given = run(
        &owner,
        p,
        &[
            "access",
            &member,
            "--write",
            "reading.books,reading.saved",
            "--expires",
            "never",
            "--yes",
        ],
    )
    .unwrap();
    assert_eq!(given["member"], member.as_str(), "{given}");
    let members = run(&owner, p, &["members"]).unwrap();
    let row = members["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["member"]["id"] == member.as_str() || m["id"] == member.as_str())
        .cloned()
        .unwrap_or_else(|| panic!("{members}"));
    let text = row.to_string();
    assert!(text.contains("reading.saved"), "{text}");
    assert!(text.contains("write"), "{text}");
    assert!(text.contains("9999"), "{text}");

    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}
