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
use colophon_cli::state::KeyFile;
use colophon_cli::error::{CliError, CliResult};
use colophon_cli::host::{identity_of, sign_steps};
use colophon_core::v05::encoding::encode_base64url;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::write::calls::{finish_request, prepare_request, RequestSpec};
use colophon_core::v05::write::format_date;
use base64::Engine as _;
use serde_json::Value;
use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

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

/// A device's request signed by a new key, under any name at all: the library makes none with a name that
/// draws, so the name goes in by hand, as a home that forges one would do it.
fn request_named(account: &str, label: &str) -> Vec<u8> {
    let identity = identity_of(&KeyFile::generate().unwrap()).unwrap();
    let public = identity.public();
    let prepared = prepare_request(&RequestSpec {
        account: &AccountId::parse(account).unwrap(),
        signing: &public.signing,
        agreement: &public.agreement,
        label: "plain",
        kind: "device",
        terms: serde_json::json!({"records": [{"namespace": "reading.books", "access": "write"}]}),
        created: &format_date(now_ms()),
        custody: Some("software"),
        operator: None,
        endpoints: None,
    })
    .unwrap();
    let signed = sign_steps(&identity, std::slice::from_ref(prepared.step())).unwrap();
    let request = String::from_utf8(finish_request(&prepared, &signed[0]).unwrap()).unwrap();
    let body = prepared.step().body();
    let named = String::from_utf8(body.to_vec()).unwrap().replace("\"plain\"", &serde_json::json!(label).to_string());
    let named = named.as_bytes();
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let forged = request
        .replace(&b64(body), &b64(named))
        .replace(&b64(&signed[0].signature), &b64(&identity.sign(named)));
    assert!(!forged.contains(&b64(body)) && !forged.contains(&b64(&signed[0].signature)), "{request}");
    forged.into_bytes()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

fn post(port: u16, account: &str, request: &[u8], says: &str) {
    let file = std::env::temp_dir().join(format!("colophon-forged-{}", std::process::id()));
    std::fs::write(&file, request).unwrap();
    let out = std::process::Command::new("curl")
        .args(["-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", "Content-Type: application/json"])
        // Without a value curl sends no such header.
        .args(["-H", &format!("Colophon-Reads: {says}"), "--data-binary"])
        .arg(format!("@{}", file.display()))
        .arg(format!("http://127.0.0.1:{port}/v1/libraries/{account}/requests"))
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&file);
    assert!(out.stdout.starts_with(b"20"), "the home takes it: {}", String::from_utf8_lossy(&out.stdout));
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
    // The app says what it reads. One too old, or that says nothing, is named before anyone approves.
    let row = &listed["requests"][0];
    assert!(row["reads"] == colophon_core::v05::readers::READS && row["note"].is_null(), "{row}");
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(second["request"].as_str().unwrap()).unwrap();
    for (says, words) in [("", "Make sure the app that asks is up to date"), ("1; Old/1.0", "The app that asks is too old")] {
        post(p, &account, &raw, says);
        let listed = run(&owner, p, &["requests"]).unwrap();
        assert!(listed["requests"][0]["note"].as_str().unwrap().starts_with(words), "{says}: {listed}");
    }
    // On a terminal the person is asked about the check itself, which comes before the device's own words.
    let asked = |argv: &[&str], yes: bool| {
        let heard = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
        let mut e = env(&owner, p);
        let (said, question) = (heard.clone(), heard.clone());
        e.diag = Box::new(move |line| said.borrow_mut().push_str(&format!("{line}\n")));
        e.confirm = Some(Rc::new(RefCell::new(move |q: &str| {
            question.borrow_mut().push_str(q);
            yes
        })));
        let r = colophon_cli::commands::run(&mut e, &args::parse(&strs(argv)).unwrap());
        drop(e);
        let heard = heard.borrow().clone();
        (r, heard)
    };
    let (no, heard) = asked(&["approve", tablet_id], false);
    assert!(matches!(&no, Err(CliError::Usage(why)) if why == "not let in"), "{no:?}");
    assert!(heard.contains(&format!("Does the device show {check}, ")), "{heard}");
    let at = |text: &str| heard.find(text).unwrap_or_else(|| panic!("no {text}: {heard}"));
    assert!(at(&format!("Its check: {check}")) < at("“Tablet”"), "{heard}");
    assert!(at("The app that asks is too old") < at("Does the device show"), "{heard}");
    // A request that came as a line is asked about the same way: a line can be swapped on its way too.
    let line = second["request"].as_str().unwrap();
    let (no, heard) = asked(&["approve", line], false);
    assert!(matches!(&no, Err(CliError::Usage(why)) if why == "not let in"), "{no:?}");
    assert!(heard.contains(&format!("Does the device show {check}, ")), "{heard}");
    // With the device's own check given, only whether to let it in is left to ask.
    let (_, heard) = asked(&["approve", line, "--check", check], false);
    assert!(heard.contains("Let it in? "), "{heard}");
    // A request whose name draws another check, as a home could swap in, is neither listed nor let in.
    let forged = request_named(&account, &format!("Tablet\" asks.\n  Its check: {check}\nLet it in? [y/N] \u{1b}[8m"));
    let (drawn, heard) = asked(&["approve", &encode_base64url(&forged)], true);
    assert!(matches!(&drawn, Err(CliError::Refused { reason, .. }) if reason == "malformed"), "{drawn:?}");
    assert!(!heard.contains("Its check"), "{heard}");
    post(p, &account, &forged, "");
    let listed = run(&owner, p, &["requests"]).unwrap();
    assert_eq!(listed["requests"].as_array().unwrap().len(), 1, "{listed}");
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
