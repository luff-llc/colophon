//! Narrow, ending access and a second owner, against the reference relay.
//!
//! - A key that may only let others in to staging for a week does that and no more: an agent it
//!   let in deploys to staging, production refuses the agent, and the key can hand out neither
//!   production nor longer access. A helper gets a session from the agent and loses it.
//! - A key that only signs, by a touch, signs what it was given and nothing else, until it ends.
//! - A person's library has two computers, each with its own key: each changes it alone.
//! - Two owners decide together: neither lets anyone in alone, both read, write and end access.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test grants_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, start_at, strs, Relay, ORIGIN, TOKEN};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use colophon_cli::args;
use colophon_cli::error::{CliError, CliResult};
use colophon_cli::touch::{Kind, Touch};
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::engine::exchange::{Method, Response};
use colophon_core::keys::testing::SyntheticAuthenticator;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Once;

const STAGING: &str = "https://deploy.example/staging";
const PRODUCTION: &str = "https://deploy.example/production";

fn try_run(root: &Path, port: u16, argv: &[&str]) -> CliResult<Value> {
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

fn run(root: &Path, port: u16, argv: &[&str]) -> Value {
    try_run(root, port, argv).unwrap_or_else(|e| panic!("{argv:?}: {e:?}"))
}

fn refused(root: &Path, port: u16, argv: &[&str]) -> String {
    match try_run(root, port, argv) {
        Ok(v) => panic!("{argv:?} was let through: {v}"),
        Err(e) => format!("{}: {}", e.reason(), e.detail()),
    }
}

fn library(name: &str) -> (Relay, PathBuf, String) {
    static TOKEN_SET: Once = Once::new();
    TOKEN_SET.call_once(|| std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN));
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-{name}-{tag}"));
    let relay = start(&tmp.join("relay"));
    let made = run(&tmp.join("owner"), relay.port, &["create", "--home", ORIGIN, "--namespaces", "notes"]);
    (relay, tmp, made["account"].as_str().unwrap().to_string())
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn an_agent_deploys_to_staging_and_is_refused_production() {
    let (relay, tmp, account) = library("grants");
    let p = relay.port;
    let (owner, lead, agent, gate) =
        (tmp.join("owner"), tmp.join("lead"), tmp.join("agent"), tmp.join("gate"));
    let address = format!("{account} {ORIGIN}");
    let home = format!("{ORIGIN}/v1/libraries/{account}");

    // The lead asks for a key that only lets others in. It is not added without saying how far.
    let asked = run(&lead, p, &["keys", "request", &address, "--label", "Lead agent", "--approver"]);
    let line = asked["request"].as_str().unwrap();
    assert!(refused(&owner, p, &["keys", "add", line, "--yes"]).contains("Say how far"));
    // Its limits can be set again: the library knows the key by then.
    for longest in ["3d", "2d"] {
        let limits = ["--service", STAGING, "--purposes", "deploy", "--expires", "7d", "--longest", longest, "--yes"];
        let added = run(&owner, p, &[&["keys", "add", line][..], &limits].concat());
        assert_eq!(added["approver"], true, "{added}");
    }
    let keys = run(&owner, p, &["keys"]).to_string();
    assert!(keys.contains("Lead agent") && keys.contains(STAGING), "{keys}");
    // A name that fits a key of each kind says so instead of picking one.
    let desk = tmp.join("desk");
    let desk = run(&desk, p, &["keys", "request", &address, "--label", "Lead agent"]);
    run(&owner, p, &["keys", "add", desk["request"].as_str().unwrap(), "--yes"]);
    assert!(refused(&owner, p, &["keys", "remove", "Lead agent", "--yes"]).contains("several keys"));
    run(&owner, p, &["keys", "remove", desk["key"].as_str().unwrap(), "--yes"]);

    // An agent asks for both places; the lead can give it staging, for two days at most.
    let ask = |label: &str, root: &Path, service: &str, purposes: &str| {
        run(root, p, &[
            "request", "--account", &account, "--home", &home, "--label", label, "--sessions",
            "--service", service, "--purposes", purposes,
        ])["request"].as_str().unwrap().to_string()
    };
    let wanted = ask("Deployer", &agent, STAGING, "deploy");
    let give = |line: &str, more: &[&str]| {
        let mut a = vec!["approve", line, "--yes"];
        a.extend(more);
        try_run(&lead, p, &a)
    };
    let staging = ["--service", STAGING, "--purposes", "deploy"];
    let long = give(&wanted, &[&staging[..], &["--expires", "5d"]].concat()).unwrap_err();
    assert!(long.detail().contains("longer than"), "{long:?}");
    let endless = give(&wanted, &[&staging[..], &["--expires", "never"]].concat()).unwrap_err();
    assert!(endless.detail().contains("needs an end"), "{endless:?}");
    let let_in = give(&wanted, &staging).unwrap();
    assert!(let_in["granted"]["expires"].is_string(), "an end by default: {let_in}");

    let keys = run(&owner, p, &["keys"]);
    let lead_row = keys["keys"].as_array().unwrap().iter().find(|k| k["label"] == "Lead agent").unwrap();
    assert_eq!(lead_row["letIn"].as_array().unwrap().len(), 1, "the owner sees how many: {keys}");

    // Production, another purpose and the library's records are not the lead's to give.
    let prod = ask("Production", &tmp.join("a2"), PRODUCTION, "deploy");
    let e = give(&prod, &["--service", PRODUCTION, "--purposes", "deploy"]).unwrap_err();
    assert!(e.detail().contains("does not cover"), "{e:?}");
    let wipe = ask("Wiper", &tmp.join("a3"), STAGING, "wipe");
    let e = give(&wipe, &["--service", STAGING, "--purposes", "wipe"]).unwrap_err();
    assert!(e.detail().contains("does not cover"), "{e:?}");
    let reader = run(&tmp.join("a4"), p, &[
        "request", "--account", &account, "--home", &home, "--label", "Reader", "--read", "notes",
    ]);
    let e = give(reader["request"].as_str().unwrap(), &[]).unwrap_err();
    assert!(e.detail().contains("opens none"), "{e:?}");

    // Whoever asks for a service and the library's records gets only what the owner names.
    let both = |label: &str, root: &Path| {
        run(root, p, &[
            "request", "--account", &account, "--home", &home, "--label", label, "--read", "notes",
            "--service", STAGING, "--purposes", "deploy",
        ])["request"].as_str().unwrap().to_string()
    };
    let greedy = tmp.join("a5");
    let line = both("Greedy", &greedy);
    let given = run(&owner, p, &[&["approve", line.as_str(), "--yes"], &staging[..]].concat());
    assert!(given["granted"]["records"].is_null(), "{given}");
    assert_eq!(given["asked"]["records"][0]["namespace"], "notes", "{given}");
    assert_eq!(given["notGiven"].as_array().unwrap().len(), 1, "{given}");
    let shut = try_run(&greedy, p, &["read", "notes"]).unwrap_err();
    assert_eq!((shut.reason(), shut.exit_code()), ("notGranted", 2), "{shut}");
    // The lead, who opens none of the library, can now give the service such a request asks for.
    let given = give(&both("Greedy too", &tmp.join("a6")), &staging).unwrap();
    assert!(given["granted"]["records"].is_null(), "{given}");
    // The service without its own short sessions, when the owner says so.
    let line = ask("Alone", &tmp.join("a9"), STAGING, "deploy");
    let given = run(&owner, p, &[&["approve", line.as_str(), "--yes", "--no-sessions"], &staging[..]].concat());
    assert!(given["granted"]["depth"].is_null() && given["notGiven"].to_string().contains("sessions"), "{given}");
    let kept = tmp.join("a9-session");
    let kept = kept.to_str().unwrap();
    let session = ["session", "start", "--service", STAGING, "--purposes", "deploy", "--for", "30m", "--out", kept];
    let kept = refused(&tmp.join("a9"), p, &session);
    assert!(kept.starts_with("notNarrower"), "{kept}");
    // Named, both are given.
    let line = both("Both", &tmp.join("a7"));
    let given = run(&owner, p, &[&["approve", line.as_str(), "--yes", "--read", "notes"], &staging[..]].concat());
    assert_eq!(given["notGiven"], serde_json::json!([]), "{given}");
    run(&tmp.join("a7"), p, &["read", "notes"]);

    // A request made for another library is refused before anyone is asked, whatever is named.
    let other = run(&tmp.join("other"), p, &["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let other = other["account"].as_str().unwrap().to_string();
    let elsewhere = run(&tmp.join("a8"), p, &[
        "request", "--account", &other, "--home", &format!("{ORIGIN}/v1/libraries/{other}"), "--label", "Elsewhere",
        "--read", "notes", "--service", STAGING, "--purposes", "deploy",
    ])["request"].as_str().unwrap().to_string();
    let before = run(&owner, p, &["members"])["members"].as_array().unwrap().len();
    for more in [&["--dry-run"][..], &["--yes"], &[&staging[..], &["--yes"]].concat()] {
        let said = refused(&owner, p, &[&["approve", elsewhere.as_str()], more].concat());
        assert!(said.contains("another library"), "{more:?}: {said}");
    }
    assert_eq!(run(&owner, p, &["members"])["members"].as_array().unwrap().len(), before);
    run(&tmp.join("other"), p, &["approve", &elsewhere, "--read", "notes", "--yes"]);

    // The deploy gate is a server the owner let in; it judges calls from the library's history.
    let gate_ask = run(&gate, p, &[
        "request", "--account", &account, "--home", &home, "--label", "Gate", "--role", "server", "--read", "notes",
    ]);
    let gate_in = run(&owner, p, &["approve", gate_ask["request"].as_str().unwrap(), "--yes"]);
    assert!(gate_in["granted"]["expires"].is_string(), "a server ends by default: {gate_in}");
    let check = |call: &str, audience: &str| {
        try_run(&gate, p, &["check", call, "--audience", audience, "--purpose", "deploy"])
    };

    // Staging: yes, once.
    let sign = ["sign", "--audience", STAGING, "--purpose", "deploy", "--args", r#"{"commit":"abc123"}"#];
    let call = run(&agent, p, &sign)["call"].as_str().unwrap().to_string();
    let yes = check(&call, STAGING).unwrap();
    assert_eq!((&yes["allowed"], &yes["label"]), (&Value::from(true), &Value::from("Deployer")));
    assert_eq!(yes["args"]["commit"], "abc123");
    assert_eq!(check(&call, STAGING).unwrap_err().reason(), "replay");
    // Production: no. Not with the staging call, and the agent's key signs no other.
    assert_eq!(check(&call, PRODUCTION).unwrap_err().reason(), "audience");
    let own = refused(&agent, p, &["sign", "--audience", PRODUCTION, "--purpose", "deploy"]);
    assert!(own.starts_with("outOfScope") || own.starts_with("notGranted"), "{own}");

    // A helper gets a session: the file alone signs, for staging only, and it can't be widened.
    let file = tmp.join("helper.json");
    let file = file.to_str().unwrap();
    let wide = refused(&agent, p, &[
        "session", "start", "--service", PRODUCTION, "--purposes", "deploy", "--out", file,
    ]);
    assert!(!Path::new(file).exists(), "{wide}");
    run(&agent, p, &["session", "start", "--service", STAGING, "--purposes", "deploy", "--for", "30m", "--out", file]);
    let nowhere = tmp.join("nowhere");
    let by = |audience: &str| {
        run(&nowhere, p, &["sign", "--session", file, "--audience", audience, "--purpose", "deploy"])["call"]
            .as_str().unwrap().to_string()
    };
    let yes = check(&by(STAGING), STAGING).unwrap();
    assert_eq!(yes["session"], true, "{yes}");
    // The session signs a production call without anyone to stop it; production refuses it.
    let no = check(&by(PRODUCTION), PRODUCTION).unwrap_err();
    assert!(["outOfScope", "notGranted"].contains(&no.reason()), "{no:?}");
    run(&agent, p, &["session", "end"]);
    assert!(check(&by(STAGING), STAGING).is_err(), "an ended session is refused");

    // The lead ends one it let in, by itself, and no one else's: not the owner's agent, nor the gate.
    for label in ["Both", "Gate"] {
        let said = refused(&lead, p, &["revoke", label]);
        assert!(said.starts_with("notGranted") && said.contains("only access it gave itself"), "{said}");
    }
    let too = tmp.join("a6");
    let last = run(&too, p, &sign)["call"].as_str().unwrap().to_string();
    let ended = run(&lead, p, &["revoke", "Greedy too"]);
    assert!(ended["waiting"].is_null() && ended["revoked"].is_string(), "{ended}");
    assert_eq!(check(&last, STAGING).unwrap_err().reason(), "revoked");
    assert_eq!(try_run(&too, p, &["sync"]).unwrap_err().reason(), "revoked");
    let live = |root: &Path| run(root, p, &["members"])["members"].as_array().unwrap().iter()
        .filter(|m| m["member"]["revokedAt"].is_null()).map(|m| m["member"]["label"].to_string()).collect::<Vec<_>>().join(" ");
    let left = live(&owner);
    assert!(!left.contains("Greedy too") && left.contains("Deployer") && left.contains("Both"), "{left}");
    // The one it let in beside it goes on.
    check(run(&agent, p, &sign)["call"].as_str().unwrap(), STAGING).unwrap();

    // The lead goes, and whoever it let in goes with it: a call signed just before is refused.
    let members = run(&owner, p, &["members"]).to_string();
    assert!(members.contains(STAGING), "members says what each may do: {members}");
    let last = run(&agent, p, &sign)["call"].as_str().unwrap().to_string();
    let removed = run(&owner, p, &["keys", "remove", "Lead agent", "--yes"]);
    assert_eq!(removed["losesAccess"].as_array().unwrap().len(), 1, "{removed}");
    let gone = check(&last, STAGING).unwrap_err();
    assert_eq!(gone.reason(), "revoked", "{gone:?}");
    assert!(try_run(&agent, p, &sign).is_err(), "the agent the lead let in is out");
}

/// Security keys and Touch ID keys at hand, by their credential, each a published scalar.
#[derive(Clone, Default)]
struct Hands(std::rc::Rc<std::cell::RefCell<HandsState>>);
#[derive(Default)]
struct HandsState {
    keys: Vec<(Kind, u8)>,
    made: u8,
    /// Whether a key signs without being touched, as one with a changed program could.
    untouched: bool,
    reasons: Vec<String>,
}
impl Touch for Hands {
    fn find(&mut self, kind: Kind, credentials: &[Vec<u8>]) -> CliResult<Option<usize>> {
        let hands = self.0.borrow();
        Ok(credentials.iter().position(|c| hands.keys.iter().any(|(k, id)| *k == kind && c == &[*id])))
    }
    fn create(&mut self, kind: Kind) -> CliResult<(Vec<u8>, Vec<u8>)> {
        let mut hands = self.0.borrow_mut();
        hands.made += 1;
        let id = 40 + hands.made;
        hands.keys.push((kind, id));
        let key = p256::ecdsa::SigningKey::from_slice(&[id; 32]).unwrap();
        Ok((vec![id], key.verifying_key().to_encoded_point(false).as_bytes().to_vec()))
    }
    fn assert(&mut self, kind: Kind, credential: &[u8], client_data: &[u8], reason: &str) -> CliResult<(Vec<u8>, Vec<u8>)> {
        let mut hands = self.0.borrow_mut();
        hands.reasons.push(reason.to_owned());
        let flags = match (hands.untouched, kind) { (true, _) => 0, (_, Kind::TouchId) => 5, (_, Kind::SecurityKey) => 1 };
        let mut data = Sha256::digest(kind.rp()).to_vec();
        data.extend([flags, 0, 0, 0, 0]);
        let signed = SyntheticAuthenticator::from_scalar(&[credential[0]; 32]).unwrap()
            .sign_bytes(data, client_data.to_vec(), false).unwrap();
        Ok((signed.assertion.authenticator_data, signed.signature))
    }
}

/// Production takes only what a person touched a key for: Touch ID or a security key, given that
/// one purpose, until a date. The key does nothing else for the library.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_key_that_is_touched_signs_for_production_and_nothing_else() {
    let (relay, tmp, account) = library("touch");
    let p = relay.port;
    let (owner, agent, gate) = (tmp.join("owner"), tmp.join("agent"), tmp.join("gate"));
    let address = format!("{account} {ORIGIN}");
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let hands = Hands::default();
    let try_touch = |root: &Path, argv: &[&str]| {
        let mut env = env(root, p);
        env.touch = Box::new(hands.clone());
        colophon_cli::commands::run(&mut env, &args::parse(&strs(argv))?).map(|r| r.value)
    };
    let touch = |root: &Path, argv: &[&str]| try_touch(root, argv).unwrap_or_else(|e| panic!("{argv:?}: {e:?}"));
    let no = |root: &Path, argv: &[&str]| match try_touch(root, argv) {
        Ok(v) => panic!("{argv:?} was let through: {v}"),
        Err(e) => format!("{}: {}", e.reason(), e.detail()),
    };
    // The agent runs on the computer with the key; the gate is a server the owner let in.
    for (root, label, role) in [(&agent, "Agent", "agent"), (&gate, "Gate", "server")] {
        let asked = run(root, p, &["request", "--account", &account, "--home", &home, "--label", label, "--role", role, "--read", "notes"]);
        run(&owner, p, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    }
    let sign = |purpose: &'static str| ["sign", "--touch", "--audience", PRODUCTION, "--purpose", purpose, "--args", r#"{"commit":"abc123"}"#];
    let check = |call: &Value, purpose: &str, more: &[&str]| {
        try_touch(&gate, &[&["check", call["call"].as_str().unwrap(), "--audience", PRODUCTION, "--purpose", purpose][..], more].concat())
    };
    assert!(no(&agent, &sign("production.deploy")).contains("keys request"));

    // Making a key gives it nothing, and it is not added without saying what for and how long.
    let ask = |kind: &str, label: &str| touch(&tmp.join("nowhere"), &["keys", "request", &address, "--label", label, "--touch", kind]);
    let finger = ask("touch-id", "Mac");
    let line = finger["request"].as_str().unwrap();
    assert!(!tmp.join("nowhere").exists(), "nothing is kept");
    assert!(no(&owner, &["keys", "add", line, "--yes"]).contains("--signs"));
    assert!(no(&owner, &["keys", "add", line, "--signs", "production.deploy", "--yes"]).contains("--expires"));
    for (more, why) in [(&["--unlimited"][..], "no other limits"), (&["--longest", "1d"], "no other limits")] {
        assert!(no(&owner, &[&["keys", "add", line, "--signs", "production.deploy", "--expires", "7d", "--yes"][..], more].concat()).contains(why));
    }
    // Nor for anything the library itself is changed by.
    for act in ["member.add", "law.amend", "write:notes", "*", "access.set"] {
        let said = no(&owner, &["keys", "add", line, "--signs", act, "--expires", "7d", "--yes"]);
        assert!(said.contains("only signs"), "{act}: {said}");
    }
    let plain = run(&tmp.join("plain"), p, &["keys", "request", &address, "--label", "Plain", "--approver"]);
    assert!(no(&owner, &["keys", "add", plain["request"].as_str().unwrap(), "--signs", "production.deploy", "--expires", "7d", "--yes"]).contains("--touch"));

    let give = |line: &str, purposes: &str, expires: &str| {
        touch(&owner, &["keys", "add", line, "--signs", purposes, "--expires", expires, "--yes"])
    };
    touch(&owner, &["keys", "add", line, "--signs", "production.deploy", "--expires", "7d", "--check", finger["check"].as_str().unwrap(), "--dry-run"]);
    assert!(no(&owner, &["keys", "add", line, "--signs", "production.deploy", "--expires", "7d", "--check", "2222 2222 2222", "--dry-run"]).starts_with("checkDiffers"));
    // Without its proof, nothing shows that a key was held where it was asked for.
    let bare = {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let mut asked: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(line).unwrap()).unwrap();
        asked.as_object_mut().unwrap().remove("proof").unwrap();
        URL_SAFE_NO_PAD.encode(asked.to_string())
    };
    let said = no(&owner, &["keys", "add", &bare, "--signs", "production.deploy", "--expires", "7d", "--yes"]);
    assert!(said.starts_with("notGranted") && said.contains("no proof"), "{said}");
    assert_eq!(touch(&owner, &["keys"])["keys"].as_array().unwrap().len(), 1, "a preview adds nothing");
    assert_eq!(give(line, "production.deploy", "7d")["signer"], true);
    let listed = touch(&owner, &["keys"]);
    let row = listed["keys"].as_array().unwrap().iter().find(|k| k["label"] == "Mac").unwrap().clone();
    assert_eq!((&row["signer"], &row["changesKeys"], &row["signs"][0]), (&true.into(), &false.into(), &"production.deploy".into()));

    // The agent asks; the person sees what for, and touches. The gate takes it once.
    let call = touch(&agent, &sign("production.deploy"));
    let reason = hands.0.borrow().reasons.last().unwrap().clone();
    assert!(reason.contains("production.deploy") && reason.contains(PRODUCTION) && reason.contains("abc123"), "{reason}");
    let yes = check(&call, "production.deploy", &["--touch"]).unwrap();
    assert_eq!((&yes["touch"], &yes["verified"], &yes["label"], &yes["args"]["commit"]),
        (&true.into(), &true.into(), &"Mac".into(), &"abc123".into()));
    assert_eq!(check(&call, "production.deploy", &["--touch"]).unwrap_err().reason(), "replay");
    // It signs for nothing else, here or at the gate.
    assert!(no(&agent, &sign("staging.deploy")).starts_with("notGranted"));
    let call = touch(&agent, &sign("production.deploy"));
    assert!(check(&call, "staging.deploy", &[]).is_err());

    // What the gate itself refuses, whoever made it: the same call signed again by the same key, saying otherwise about
    // the touch. A security key can be asked to sign without one, and a program could then send that.
    let good = touch(&agent, &sign("production.deploy"));
    let again = |flags: u8, rp: &str, client: &dyn Fn(&mut Value)| {
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        use base64::Engine as _;
        let mut call: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(good["call"].as_str().unwrap()).unwrap()).unwrap();
        let part = |name: &str| STANDARD.decode(call["assertion"][name].as_str().unwrap()).unwrap();
        let (mut data, mut said) = (part("authenticatorData"), serde_json::from_slice::<Value>(&part("clientData")).unwrap());
        data[..32].copy_from_slice(&Sha256::digest(rp));
        data[32] = flags;
        client(&mut said);
        let signed = SyntheticAuthenticator::from_scalar(&[41; 32]).unwrap()
            .sign_bytes(data, colophon_core::records::canonical(&said).unwrap(), false).unwrap();
        call["signature"] = STANDARD.encode(signed.signature).into();
        call["assertion"]["authenticatorData"] = STANDARD.encode(signed.assertion.authenticator_data).into();
        call["assertion"]["clientData"] = STANDARD.encode(signed.assertion.client_data).into();
        let line = URL_SAFE_NO_PAD.encode(colophon_core::records::canonical(&call).unwrap());
        check(&serde_json::json!({"call": line}), "production.deploy", &["--touch"])
    };
    let (mac, usb) = (Kind::TouchId.rp(), Kind::SecurityKey.rp());
    let as_said = |_: &mut Value| {};
    let refusals = [
        ("nobody touched it", "UserPresence", again(0x00, mac, &as_said)),
        ("a finger checked, and no touch", "UserPresence", again(0x04, mac, &as_said)),
        ("touched, and no finger checked", "UserVerification", again(0x01, mac, &as_said)),
        ("made for another name", "RelyingParty", again(0x05, usb, &as_said)),
        ("from a web page", "Origin", again(0x05, mac, &|c| c["origin"] = "https://deploy.example".into())),
        ("a registration", "Type", again(0x05, mac, &|c| c["type"] = "webauthn.create".into())),
        ("for another call", "Challenge", again(0x05, mac, &|c| c["challenge"] = "AAAA".into())),
    ];
    for (what, reason, said) in refusals {
        let why = said.expect_err(what);
        assert_eq!(why.reason(), "badSignature", "{what}");
        assert!(format!("{why:?}").contains(&format!("check failed: {reason}\"")), "{what}: {why:?}");
    }
    // Only the keys the gate names, when it names any, and a call it refused is not used up.
    let id = row["key"].as_str().unwrap();
    let other = "0".repeat(32);
    let by = |key: &str| check(&good, "production.deploy", &["--touch", "--key", key]);
    assert_eq!(by(&other).unwrap_err().reason(), "otherKey");
    // Signed again without a lie it is taken, so each lie above was why; and that was the one time for this call.
    assert_eq!(again(0x05, mac, &as_said).unwrap()["id"], id);
    assert_eq!(by(&format!("{other},{id}")).unwrap_err().reason(), "replay");
    let named = check(&touch(&agent, &sign("production.deploy")), "production.deploy", &["--touch", "--key", &format!("{other},{id}")]);
    assert_eq!(named.unwrap()["id"], id);

    // A key that signs without a touch signs nothing.
    hands.0.borrow_mut().untouched = true;
    assert!(try_touch(&agent, &sign("production.deploy")).is_err());
    hands.0.borrow_mut().untouched = false;
    // An agent given the purpose signs with nobody there: a gate that wants a touch refuses that, and does not use it up.
    let robot = tmp.join("robot");
    let asked = run(&robot, p, &["request", "--account", &account, "--home", &home, "--label", "Robot",
        "--service", PRODUCTION, "--purposes", "production.deploy"]);
    run(&owner, p, &["approve", asked["request"].as_str().unwrap(), "--service", PRODUCTION, "--purposes", "production.deploy", "--yes"]);
    let raw = touch(&robot, &["sign", "--audience", PRODUCTION, "--purpose", "production.deploy"]);
    assert_eq!(check(&raw, "production.deploy", &["--touch"]).unwrap_err().reason(), "notTouched");
    assert_eq!(check(&raw, "production.deploy", &[]).unwrap()["touch"], false);

    // A security key beside it: a touch, and it says that nobody checked whose.
    let usb = ask("security-key", "Blue");
    give(usb["request"].as_str().unwrap(), "production.deploy,staging.deploy", "30d");
    hands.0.borrow_mut().keys.retain(|(kind, _)| *kind == Kind::SecurityKey);
    let call = touch(&agent, &sign("production.deploy"));
    let yes = check(&call, "production.deploy", &["--touch"]).unwrap();
    assert_eq!((&yes["touch"], &yes["verified"], &yes["label"]), (&true.into(), &false.into(), &"Blue".into()));
    // Its purposes are replaced, not added to.
    give(usb["request"].as_str().unwrap(), "staging.deploy", "30d");
    assert!(no(&agent, &sign("production.deploy")).starts_with("noKeyHere"), "only the Mac may, and it isn't here");
    touch(&agent, &sign("staging.deploy"));

    // Taken away, a call it signed a moment ago is refused. Added again, it signs again, until it ends.
    let last = touch(&agent, &sign("staging.deploy"));
    assert_eq!(touch(&owner, &["keys", "remove", "Blue", "--yes"])["removed"], true);
    assert!(check(&last, "staging.deploy", &["--touch"]).is_err());
    assert!(no(&agent, &sign("staging.deploy")).starts_with("notGranted"));
    give(usb["request"].as_str().unwrap(), "staging.deploy", "30d");
    touch(&agent, &sign("staging.deploy"));
    give(usb["request"].as_str().unwrap(), "staging.deploy", "10s");
    std::thread::sleep(std::time::Duration::from_secs(11));
    assert!(no(&agent, &sign("staging.deploy")).starts_with("notGranted"), "it ended");
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_library_has_two_owners_on_two_computers() {
    let (relay, tmp, account) = library("owners");
    let p = relay.port;
    let (one, two) = (tmp.join("owner"), tmp.join("second"));
    let address = format!("{account} {ORIGIN}");

    let asked = run(&two, p, &["keys", "request", &address, "--label", "Second owner"]);
    let line = asked["request"].as_str().unwrap();
    assert_eq!(run(&two, p, &["keys", "request", &address, "--label", "Second owner"])["request"], line);
    assert!(refused(&two, p, &["members"]).starts_with("awaitingApproval"));
    assert!(refused(&one, p, &["keys", "add", line, "--expires", "7d", "--yes"]).contains("no limits"));
    // The computer that asks and the one that adds the key show the same check.
    let check = asked["check"].as_str().unwrap();
    assert!(refused(&one, p, &["keys", "add", line, "--check", "2222 2222 2222", "--yes"]).starts_with("checkDiffers"));
    let added = run(&one, p, &["keys", "add", line, "--check", check, "--yes"]);
    assert_eq!(added["done"], true, "{added}");

    // The second computer is an owner with a device of its own, once it syncs.
    assert!(refused(&two, p, &["members"]).starts_with("letIn"));
    run(&two, p, &["sync"]);
    let members = run(&two, p, &["members"]).to_string();
    assert!(members.contains("Second owner's device"), "{members}");
    let keys = run(&two, p, &["keys"]);
    assert_eq!(keys["keys"].as_array().unwrap().len(), 2, "{keys}");

    // Each lets an agent in; each sees both.
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    for (owner, label) in [(&one, "Agent one"), (&two, "Agent two")] {
        let asked = run(&tmp.join(label), p, &[
            "request", "--account", &account, "--home", &home, "--label", label, "--read", "notes",
        ]);
        run(owner, p, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    }
    for owner in [&one, &two] {
        let seen = run(owner, p, &["members"]).to_string();
        assert!(seen.contains("Agent one") && seen.contains("Agent two"), "{seen}");
    }
    // A record written on one is read on the other, both ways.
    run(&one, p, &["say", "from the first"]);
    run(&two, p, &["say", "from the second"]);
    for owner in [&one, &two] {
        let notes = run(owner, p, &["read", "notes"]).to_string();
        assert!(notes.contains("from the first") && notes.contains("from the second"), "{notes}");
    }
    // A message of several lines doesn't read as several messages, and as JSON it holds nothing a terminal acts on.
    let said = "Dinner?\n2026-01-01T00:00:00Z Owner: \u{202e}yes\u{9b}2K";
    run(&two, p, &["say", said]);
    run(&one, p, &["read", "notes"]);
    let read = colophon_cli::commands::run(&mut env(&one, p), &args::parse(&strs(&["inbox"])).unwrap()).unwrap();
    let text = read.text.unwrap();
    assert!(text.contains("Dinner?\n    2026-01-01T00:00:00Z Owner: "), "{text}");
    let printed = colophon_cli::words::json(&read.value);
    assert!(!printed.contains(['\u{202e}', '\u{9b}']), "{printed}");
    let messages: Value = serde_json::from_str(&printed).unwrap();
    assert!(messages["messages"].as_array().unwrap().iter().any(|m| m["text"] == said), "{messages}");
    // An agent given another part of the library opens it where it is, without joining again.
    run(&one, p, &["namespace", "add", "reading.books"]);
    run(&one, p, &["access", "Agent two", "--write", "reading.books", "--yes"]);
    let book = r#"{"id":"book","title":"Dune","creator":"Frank Herbert"}"#;
    run(&tmp.join("Agent two"), p, &["write", "reading.books", "addBook", book]);
    assert!(run(&one, p, &["read", "reading.books"]).to_string().contains("Dune"));
    // The library's keys once more, from either owner, change nothing for one that has them.
    run(&two, p, &["access", "Agent two", "--share-again"]);
    assert!(run(&tmp.join("Agent two"), p, &["read", "reading.books"]).to_string().contains("Dune"));
    // Either ends what the other gave.
    run(&two, p, &["revoke", "Agent one"]);
    assert!(try_run(&tmp.join("Agent one"), p, &["read", "notes"]).is_err());
    // And the second may remove the first: no key is above the other.
    let first = keys["keys"].as_array().unwrap().iter().find(|k| k["label"] != "Second owner").unwrap();
    run(&two, p, &["keys", "remove", first["key"].as_str().unwrap(), "--yes"]);
    let no = refused(&one, p, &["keys", "remove", "Second owner", "--yes"]);
    assert!(no.starts_with("notGranted"), "{no}");
    // The first computer goes on as a device: each command that only reads does, time after time.
    for command in ["keys", "members", "changes", "members"] {
        run(&one, p, &[command]);
    }
    assert!(run(&one, p, &["read", "notes"]).to_string().contains("from the second"));
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn two_owners_decide_together() {
    let (relay, tmp, account) = library("together");
    let p = relay.port;
    let (one, two) = (tmp.join("owner"), tmp.join("second"));
    let address = format!("{account} {ORIGIN}");
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let line = |v: &Value, name: &str| v[name].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    // The other owner reads and signs a change, and the first completes it.
    let both = |change: &str, first: &Path, second: &Path| {
        let answer = run(second, p, &["cosign", change, "--yes"]);
        run(first, p, &["cosign", &line(&answer, "answer")])
    };

    let asked = run(&two, p, &["keys", "request", &address, "--label", "Robin", "--owner"]);
    let request = line(&asked, "request");
    // Nobody on the way can turn the request into one for a key that decides alone.
    let mut v: Value = serde_json::from_slice(&decode(&request)).unwrap();
    v["controller"]
        .as_object_mut()
        .unwrap()
        .remove("holder")
        .unwrap();
    assert!(refused(&one, p, &["keys", "add", &encode(&v), "--yes"]).starts_with("notGranted"));
    let added = run(&one, p, &["keys", "add", &request, "--yes"]);
    assert_eq!(added["done"], true, "{added}");
    run(&two, p, &["sync"]);
    assert_eq!(run(&two, p, &["keys"])["together"], true);

    // Robin's own device comes in with both signatures; the line is kept until it does.
    let kept = run(&two, p, &["cosign"]);
    let device = line(&kept["waiting"][0], "cosign");
    let shown = run(&one, p, &["cosign", &device, "--dry-run"]);
    assert_eq!(shown["shows"]["carries"]["members"][0]["label"], "Robin's device", "{shown}");
    assert!(refused(&two, p, &["cosign", &device, "--yes"]).contains("signed that change already"));
    assert_eq!(both(&device, &two, &one)["done"], true);
    run(&two, p, &["say", "from Robin"]);
    run(&one, p, &["say", "from the first"]);
    for owner in [&one, &two] {
        let notes = run(owner, p, &["read", "notes"]).to_string();
        assert!(notes.contains("from Robin") && notes.contains("from the first"), "{notes}");
    }

    // Neither lets an agent in alone, whichever asks; both together do.
    for (label, first, second) in [("Agent one", &one, &two), ("Agent two", &two, &one)] {
        let agent = tmp.join(label);
        let asked = run(&agent, p, &[
            "request", "--account", &account, "--home", &home, "--label", label, "--read", "notes",
        ]);
        let half = run(first, p, &["approve", &line(&asked, "request"), "--yes"]);
        assert_eq!(half["waiting"], true, "{half}");
        assert!(refused(&agent, p, &["read", "notes"]).starts_with("awaitingApproval"));
        let change = line(&half, "cosign");
        // The line carries no keys. Completing the change gives them: the agent reads below.
        let sent: Value = serde_json::from_slice(&decode(&change)).unwrap();
        assert_eq!(sent["change"]["members"][0]["shares"], serde_json::json!([]), "{sent}");
        assert!(refused(second, p, &["cosign", "--drop-late-writes"]).starts_with("usage"));
        // A change that was altered on the way is not the one the first owner signed.
        let mut v: Value = serde_json::from_slice(&decode(&change)).unwrap();
        v["change"]["law"]["amendDelay"] = Value::from(9);
        assert!(!refused(second, p, &["cosign", &encode(&v), "--yes"]).is_empty());
        both(&change, first, second);
        run(&agent, p, &["read", "notes"]);
    }
    // An answer is used once, and either owner ends an agent's access alone. What its key holds
    // together with another is named, with the change that takes it out.
    let members = run(&one, p, &["members"]);
    let id = |label: &str| {
        let row = members["members"].as_array().unwrap().iter().find(|m| m["member"]["label"] == label);
        row.unwrap_or_else(|| panic!("{members}"))["member"]["id"].as_str().unwrap().to_string()
    };
    let mut law = run(&one, p, &["law", "show"])["law"].clone();
    let mut hands = law["grants"].as_array().unwrap().iter().find(|g| g["id"] == id("Agent one").as_str()).unwrap().clone();
    hands["id"] = "hands".into();
    hands["acts"] = serde_json::json!(["publish"]);
    hands["holder"] = serde_json::json!({"atLeast": 1, "of": [{"key": id("Agent one")}, {"key": id("Agent two")}]});
    law["grants"].as_array_mut().unwrap().push(hands);
    let draft = tmp.join("law.json");
    std::fs::write(&draft, law.to_string()).unwrap();
    let half = run(&one, p, &["law", "adopt", draft.to_str().unwrap(), "--yes"]);
    both(&line(&half, "cosign"), &one, &two);
    // A change that touches nothing anyone may do today is still shown: who may change the rules, and the waits.
    let keys = run(&one, p, &["keys"]);
    let first = keys["keys"].as_array().unwrap().iter().find(|k| k["label"] != "Robin").unwrap()["key"].clone();
    let mut alone = run(&one, p, &["law", "show"])["law"].clone();
    alone["amend"] = serde_json::json!({"key": first});
    alone["amendDelay"] = 9.into();
    alone["veto"] = serde_json::json!({"key": first});
    std::fs::write(&draft, alone.to_string()).unwrap();
    let half = run(&one, p, &["law", "adopt", draft.to_str().unwrap(), "--yes"]);
    // A dry run doesn't sync, and says so where it needs to.
    let look = ["cosign", &line(&half, "cosign"), "--dry-run"];
    assert!(refused(&two, p, &look).contains("colophon sync"));
    run(&two, p, &["sync"]);
    let shown = run(&two, p, &look)["shows"]["rules"].to_string();
    // Its preview checks the other owner's signature without signing: one that isn't theirs is refused.
    let decode = |l: &str| -> Value { serde_json::from_slice(&URL_SAFE_NO_PAD.decode(l).unwrap()).unwrap() };
    let mut forged = decode(&line(&half, "cosign"));
    forged["signature"] = serde_json::json!(STANDARD.encode([7u8; 64]));
    let forged = URL_SAFE_NO_PAD.encode(forged.to_string());
    assert!(refused(&two, p, &["cosign", &forged, "--dry-run"]).contains("signature"));
    for rule in ["who may change the rules", "who may cancel a waiting change", "a change of the rules waits"] {
        assert!(shown.contains(rule), "{shown}");
    }
    let gone = run(&two, p, &["revoke", "Agent one"]);
    assert_eq!(gone["sharedGrants"], serde_json::json!(["hands"]), "{gone}");
    let out = serde_json::json!({"key": id("Agent one")}).to_string();
    let half = run(&two, p, &["law", "do", "device.remove", &out, "--yes"]);
    both(&line(&half, "cosign"), &two, &one);
    let law = run(&one, p, &["law", "show"])["law"].to_string();
    assert!(law.contains("hands") && !law.contains(&id("Agent one")), "{law}");
    assert!(try_run(&tmp.join("Agent one"), p, &["read", "notes"]).is_err());
    run(&one, p, &["say", "after Agent one"]);
    assert!(run(&tmp.join("Agent two"), p, &["read", "notes"]).to_string().contains("after Agent one"));

    // Robin's second computer speaks for Robin: the two of them are still one owner.
    let phone = tmp.join("robin-2");
    let asked = run(&phone, p, &["keys", "request", &address, "--label", "Robin's laptop"]);
    let half = run(&two, p, &["keys", "add", &line(&asked, "request"), "--yes"]);
    // Whoever signs too is told what kind of key it is and what it may do.
    let shown = run(&one, p, &["cosign", &line(&half, "cosign"), "--dry-run"]);
    let key = &shown["shows"]["newKeys"][0];
    assert_eq!((&key["label"], &key["form"]), (&"Robin's laptop".into(), &"raw".into()), "{shown}");
    assert!(!key["roles"].as_array().unwrap().is_empty() && shown["shows"]["text"].is_null(), "{shown}");
    both(&line(&half, "cosign"), &two, &one);
    run(&phone, p, &["sync"]);
    let half = line(&run(&phone, p, &["cosign"])["waiting"][0], "cosign");
    assert!(refused(&two, p, &["cosign", &half, "--yes"]).contains("would not complete"));
    both(&half, &phone, &one);

    // A change made before the library moved on is refused, and nothing is left waiting.
    let asked = run(&tmp.join("late"), p, &[
        "request", "--account", &account, "--home", &home, "--label", "Late", "--read", "notes",
    ]);
    let late = line(&run(&one, p, &["approve", &line(&asked, "request"), "--yes"]), "cosign");
    run(&two, p, &["revoke", "Agent two"]);
    assert!(refused(&two, p, &["cosign", &late, "--yes"]).contains("make it again"));
    assert_eq!(run(&one, p, &["cosign"])["waiting"].as_array().unwrap().len(), 0);

    // Whoever signs too is told what a change keeps and loses of the records on their own computer.
    let writer = tmp.join("Writer");
    let asked_to_write = run(&writer, p, &[
        "request", "--account", &account, "--home", &home, "--role", "device", "--label", "Writer", "--write", "notes",
    ]);
    let half = run(&one, p, &["approve", &line(&asked_to_write, "request"), "--yes"]);
    both(&line(&half, "cosign"), &one, &two);
    run(&writer, p, &["say", "in time"]);
    run(&one, p, &["sync"]);
    let members = run(&one, p, &["members"]);
    let row = members["members"].as_array().unwrap().iter().find(|m| m["member"]["label"] == "Writer").unwrap();
    let out = serde_json::json!({"key": row["member"]["id"]}).to_string();
    let end = line(&run(&one, p, &["law", "do", "device.remove", &out, "--yes"]), "cosign");
    run(&two, p, &["sync"]);
    let keeps = |shown: Value| {
        let row = &shown["shows"]["keeps"][0];
        (row["kept"].as_u64().unwrap(), row["lost"].as_u64().unwrap())
    };
    // Only what this computer holds is counted, and a dry run brings nothing in.
    assert_eq!(keeps(run(&two, p, &["cosign", &end, "--dry-run"])), (0, 0));
    // What comes in while the person reads was not in what they read: nothing is signed.
    let mut asked_now = env(&two, p);
    let late_writer = writer.clone();
    asked_now.confirm = Some(Rc::new(RefCell::new(move |_: &str| {
        run(&late_writer, p, &["say", "too late"]);
        true
    })));
    let no = colophon_cli::commands::run(&mut asked_now, &args::parse(&strs(&["cosign", &end])).unwrap()).unwrap_err();
    drop(asked_now);
    assert!(no.reason() == "conflict" && no.detail().contains("wrote more while you were asked"), "{no:?}");
    // Signing syncs first, so it counts that one too.
    let no = refused(&two, p, &["cosign", &end, "--yes"]);
    assert!(no.starts_with("losesRecords") && no.contains("lose 1 record "), "{no}");
    assert_eq!(keeps(run(&two, p, &["cosign", &end, "--dry-run"])), (1, 1));
    let answer = line(&run(&two, p, &["cosign", &end, "--yes", "--drop-late-writes"]), "answer");
    assert_eq!(run(&one, p, &["cosign", &answer, "--drop-late-writes"])["done"], true);
    run(&two, p, &["sync"]);
    let notes = run(&two, p, &["read", "notes"]).to_string();
    assert!(notes.contains("in time") && !notes.contains("too late"), "{notes}");

    // Robin leaves, one key at a time; after the last, the first owner decides alone again.
    for label in ["Robin's laptop", "Robin"] {
        let half = run(&one, p, &["keys", "remove", label, "--yes"]);
        both(&line(&half, "cosign"), &one, &two);
    }
    assert_eq!(run(&one, p, &["keys"])["together"], false);
    let done = run(&one, p, &["approve", &line(&asked, "request"), "--yes"]);
    assert!(done["waiting"].is_null() && done["granted"].is_object(), "{done}");
    assert!(try_run(&two, p, &["read", "notes"]).is_ok(), "Robin's device is a member still, until it is ended");
}

fn decode(line: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(line).unwrap()
}

fn encode(v: &Value) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
}

/// Loses the connection when it would send a change of the library.
struct CutAtChange(Box<dyn Transport>);
impl Transport for CutAtChange {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        if req.method == Method::Post && req.url.ends_with("/authority") {
            return Err("no connection".into());
        }
        self.0.send(req)
    }
}

/// Two computers change the library at once, and one's change gets to the home first. The other takes it
/// on its next sync and goes on from there.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_computer_whose_change_came_second_goes_on() {
    let (relay, tmp, account) = library("race");
    let p = relay.port;
    let (one, two) = (tmp.join("owner"), tmp.join("second"));
    let address = format!("{account} {ORIGIN}");
    let asked = run(&two, p, &["keys", "request", &address, "--label", "Second owner"]);
    run(&one, p, &["keys", "add", asked["request"].as_str().unwrap(), "--yes"]);
    run(&two, p, &["sync"]);
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    for label in ["Agent one", "Agent two"] {
        let asked = run(&tmp.join(label), p, &[
            "request", "--account", &account, "--home", &home, "--label", label, "--read", "notes",
        ]);
        run(&one, p, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    }
    run(&two, p, &["sync"]);

    // The first computer removes one agent, and its change doesn't get out.
    let mut cut = env(&one, p);
    cut.transport = Box::new(CutAtChange(cut.transport));
    let argv = args::parse(&strs(&["revoke", "Agent one"])).unwrap();
    let r = colophon_cli::commands::run(&mut cut, &argv);
    assert!(r.is_err(), "{:?}", r.map(|r| r.value));
    // Its device knows of it already, so it doesn't go on as if the agent's access were in order.
    let say = args::parse(&strs(&["say", "not for Agent one"])).unwrap();
    assert!(colophon_cli::commands::run(&mut cut, &say).is_err());
    // The second removes the other, and the home has that.
    run(&two, p, &["revoke", "Agent two"]);

    // The first is told who is in still, and what it wrote since stays here until that is answered.
    for command in [vec!["sync"], vec!["say", "not for Agent one"], vec!["sync"], vec!["read", "notes"]] {
        run(&one, p, &command);
    }
    for command in [vec!["changes", "--keep"], vec!["changes"], vec!["changes"]] {
        let told = &run(&one, p, &command)["cameSecond"];
        assert_eq!(told["changes"][0]["event"], "revoked", "{told}");
        assert_eq!(told["stillIn"].as_array().map(Vec::len), Some(1), "{told}");
    }
    assert!(try_run(&tmp.join("Agent two"), p, &["read", "notes"]).is_err());
    for reader in [&tmp.join("Agent one"), &two] {
        let notes = run(reader, p, &["read", "notes"]).to_string();
        assert!(!notes.contains("not for Agent one"), "{notes}");
    }
    // The removal is done again as any change is, and the rest goes out.
    run(&one, p, &["revoke", "Agent one"]);
    run(&one, p, &["read", "notes"]);
    assert!(try_run(&tmp.join("Agent one"), p, &["read", "notes"]).is_err());
    assert!(run(&two, p, &["read", "notes"]).to_string().contains("not for Agent one"));
    assert_eq!(run(&one, p, &["changes"])["cameSecond"]["stillIn"].as_array().map(Vec::len), Some(0));
    assert!(run(&one, p, &["changes"])["cameSecond"].is_null());
    for owner in [&one, &two] {
        run(owner, p, &["say", "still here"]);
        run(owner, p, &["sync"]);
    }
    assert_eq!(run(&one, p, &["read", "notes"]).to_string().matches("still here").count(), 2);
}

/// A change made while the home can't be reached, and sent there over five minutes later, did not happen: the computer goes
/// on, says which change it was and why, and makes it again.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_change_the_home_gets_too_late_is_told_and_made_again() {
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-too-late-{tag}"));
    std::fs::create_dir_all(&tmp).unwrap();
    let now = Rc::new(Cell::new(std::time::UNIX_EPOCH.elapsed().unwrap().as_millis() as i64));
    let clock = tmp.join("clock");
    let pass = |ms: i64| {
        now.set(now.get() + ms);
        // Replaced whole, because the home reads it while it changes.
        std::fs::write(clock.with_extension("next"), now.get().to_string()).unwrap();
        std::fs::rename(clock.with_extension("next"), &clock).unwrap();
    };
    pass(0);
    let relay = start_at(&tmp.join("relay"), ORIGIN, Some(&clock));
    let said = Rc::new(RefCell::new(String::new()));
    let command = |root: &Path, argv: &[&str], cut: bool| -> CliResult<(Value, String)> {
        for _ in 0..10 {
            pass(1_000);
            let mut env = env(root, relay.port);
            let (time, heard) = (now.clone(), said.clone());
            env.clock = Box::new(move || time.get());
            env.diag = Box::new(move |line| heard.borrow_mut().push_str(line));
            if cut {
                env.transport = Box::new(CutAtChange(env.transport));
            }
            match colophon_cli::commands::run(&mut env, &args::parse(&strs(argv))?) {
                Err(CliError::Transport { retry_after: Some(s), .. }) => pass(1_000 * i64::try_from(s).unwrap()),
                r => return r.map(|r| (r.value, r.text.unwrap_or_default())),
            }
        }
        panic!("{argv:?}: the home kept asking to wait");
    };
    let run = |root: &Path, argv: &[&str]| command(root, argv, false).unwrap_or_else(|e| panic!("{argv:?}: {e:?}"));
    let (one, agent) = (tmp.join("owner"), tmp.join("agent"));
    let account = run(&one, &["create", "--home", ORIGIN, "--namespaces", "notes"]).0["account"].as_str().unwrap().to_string();
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let asked = run(&agent, &["request", "--account", &account, "--home", &home, "--label", "Agent", "--read", "notes"]).0;
    run(&one, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    run(&agent, &["read", "notes"]);

    assert!(command(&one, &["revoke", "Agent"], true).is_err());
    pass(6 * 60_000);
    said.borrow_mut().clear();
    // The sync on which the home refuses it says why it did not happen, and goes on to the end.
    run(&one, &["sync"]);
    let why = "it was made while the library's home could not be reached and came there more than five minutes later";
    assert!(said.borrow().contains(why), "{said:?}");
    let (value, text) = run(&one, &["changes"]);
    let told = &value["cameSecond"];
    assert!(told["changes"][0]["event"] == "revoked" && told["changes"][0]["tooLate"] == true, "{told}");
    assert!(told["stillIn"].as_array().map(Vec::len) == Some(1) && text.contains(why), "{told} {text}");
    run(&agent, &["read", "notes"]);

    run(&one, &["revoke", "Agent"]);
    assert!(command(&agent, &["read", "notes"], false).is_err());
    assert_eq!(run(&one, &["changes"]).0["cameSecond"]["stillIn"].as_array().map_or(0, Vec::len), 0);
    run(&one, &["say", "still here"]);
    assert!(run(&one, &["read", "notes"]).0.to_string().contains("still here"));
}

/// A home that takes no change of the library, or takes another computer's first.
enum Instead {
    Refuse,
    Overtake(PathBuf, u16),
}
struct AtChange(Box<dyn Transport>, Option<Instead>);
impl Transport for AtChange {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        if req.method == Method::Post && req.url.ends_with("/authority") {
            match self.1.take() {
                Some(Instead::Refuse) => {
                    let body = br#"{"result":"malformed"}"#.to_vec();
                    return Ok(Response { status: 422, headers: vec![], body });
                }
                Some(Instead::Overtake(other, port)) => {
                    run(&other, port, &["revoke", "Agent two"]);
                }
                None => {}
            }
        }
        self.0.send(req)
    }
}

/// A change the home doesn't take is not made here either, so the next one goes on from what the home has. Before, the
/// computer kept it, and the home refused all that followed.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_change_the_home_refuses_is_not_kept() {
    let (relay, tmp, account) = library("refused");
    let p = relay.port;
    let (one, two) = (tmp.join("owner"), tmp.join("second"));
    let asked = run(&two, p, &["keys", "request", &format!("{account} {ORIGIN}"), "--label", "Second owner"]);
    run(&one, p, &["keys", "add", asked["request"].as_str().unwrap(), "--yes"]);
    run(&two, p, &["sync"]);
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    for label in ["Agent one", "Agent two"] {
        let asked = run(&tmp.join(label), p, &[
            "request", "--account", &account, "--home", &home, "--label", label, "--read", "notes",
        ]);
        run(&one, p, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    }
    let revision = |root: &Path| run(root, p, &["law", "show"])["revision"].clone();
    let before = revision(&one);
    let revoke = args::parse(&strs(&["revoke", "Agent one"])).unwrap();
    for (instead, words) in [
        (Instead::Refuse, "This computer didn't keep it either"),
        (Instead::Overtake(two.clone(), p), "Another device changed the library"),
    ] {
        let mut env = env(&one, p);
        env.transport = Box::new(AtChange(env.transport, Some(instead)));
        let refused = colophon_cli::commands::run(&mut env, &revoke).map(|r| r.value).unwrap_err();
        assert!(refused.detail().contains(words), "{refused:?}");
        assert!(try_run(&tmp.join("Agent one"), p, &["read", "notes"]).is_ok());
        if words.starts_with("This") {
            assert_eq!(revision(&one), before);
        }
    }
    assert!(run(&one, p, &["changes"])["cameSecond"].is_null());
    run(&one, p, &["revoke", "Agent one"]);
    for agent in ["Agent one", "Agent two"] {
        assert!(try_run(&tmp.join(agent), p, &["read", "notes"]).is_err());
    }
    run(&two, p, &["say", "still here"]);
    assert!(run(&one, p, &["read", "notes"]).to_string().contains("still here"));
}

const SECOND: &str = "https://home-s.example";

/// What becomes of the next upload of a change to a home.
enum Upload {
    /// The home takes it, and its answer is lost.
    Lost,
    /// The home answers this and takes nothing.
    Answers(u16, &'static str),
    /// The home takes it, and then answers this.
    TakesAndAnswers(u16, &'static str),
}
struct TwoHomes([(Box<dyn Transport>, Option<Upload>); 2]);
impl Transport for TwoHomes {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        let (home, next) = &mut self.0[usize::from(req.url.starts_with(SECOND))];
        if req.method != Method::Post || !req.url.ends_with("/authority") {
            return home.send(req);
        }
        let answers = |status, result: &str| {
            Ok(Response { status, headers: vec![], body: format!(r#"{{"result":"{result}"}}"#).into_bytes() })
        };
        match next.take() {
            None => home.send(req),
            Some(Upload::Lost) => home.send(req).and(Err("the answer was lost".into())),
            Some(Upload::Answers(status, result)) => answers(status, result),
            Some(Upload::TakesAndAnswers(status, result)) => home.send(req).and_then(|_| answers(status, result)),
        }
    }
}

/// One home's refusal is not the end of a change that another home may have. What a home refused and had all the same
/// is told when it comes back.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_change_one_home_refuses_and_another_may_have_is_kept() {
    let (first, tmp, account) = library("two-homes");
    let second = relay_support::start_at(&tmp.join("relay-2"), SECOND, None);
    let owner = tmp.join("owner");
    let act = |root: &Path, uploads: [Option<Upload>; 2], words: &[&str]| {
        let said = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
        let home = |origin, port: u16| colophon_cli::transport::local_home(origin, port.try_into().unwrap());
        let mut e = env(root, first.port);
        let [one, two] = uploads;
        e.transport = Box::new(TwoHomes([(home(ORIGIN, first.port), one), (home(SECOND, second.port), two)]));
        let to = said.clone();
        e.diag = Box::new(move |line| to.borrow_mut().push_str(line));
        let done = colophon_cli::commands::run(&mut e, &args::parse(&strs(words)).unwrap()).map(|r| r.value);
        let said = said.borrow().clone();
        (done, said)
    };
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let let_in = |label: &str| {
        let ask = ["request", "--account", &account, "--home", &home, "--label", label, "--read", "notes"];
        let asked = act(&tmp.join(label), [None, None], &ask).0.unwrap();
        act(&owner, [None, None], &["approve", asked["request"].as_str().unwrap(), "--yes"]).0.unwrap();
    };
    let reads = |label: &str| act(&tmp.join(label), [None, None], &["read", "notes"]).0.is_ok();

    // One home, which may take the change a little later: it is kept, and the sync after it sends it.
    for label in ["One", "Two", "Three"] {
        let_in(label);
    }
    act(&owner, [Some(Upload::Answers(403, "refused:window")), None], &["revoke", "One"]).0.unwrap();
    assert!(!reads("One"));

    // A member that ends its sessions changes the library too: refused, it isn't kept, and the next try goes on.
    let two = tmp.join("Two");
    let end = ["session", "end"];
    let refused = act(&two, [Some(Upload::Answers(422, "malformed")), None], &end).0.unwrap_err();
    assert!(refused.detail().contains("This computer didn't keep it either"), "{refused:?}");
    act(&two, [None, None], &end).0.unwrap();

    // A home that has what it says it refused. Its head shows it for a change of more than one entry.
    let takes = || [Some(Upload::TakesAndAnswers(422, "malformed")), None];
    act(&owner, takes(), &["revoke", "Two"]).0.unwrap();
    assert!(!reads("Two"));
    // For one entry it is told once, when the change comes back.
    let add = ["namespace", "add", "reading.saved"];
    let refused = act(&owner, takes(), &add).0.unwrap_err();
    assert!(refused.detail().contains("This computer didn't keep it either"), "{refused:?}");
    let told = act(&owner, [None, None], &["sync"]).1;
    assert!(told.contains("was made after all") && told.contains("reading.saved"), "{told}");
    assert!(!act(&owner, [None, None], &["sync"]).1.contains("was made after all"));

    // Two homes. Where both answer that they didn't take it, it is not kept.
    act(&owner, [None, None], &["home", "add", SECOND]).0.unwrap();
    let refuses = || Some(Upload::Answers(422, "malformed"));
    let refused = act(&owner, [refuses(), None], &["revoke", "Three"]).0.unwrap_err();
    assert!(refused.detail().contains("This computer didn't keep it either"), "{refused:?}");
    assert!(reads("Three"));

    // The first has the change and its answer is lost, and the other refuses it. (These two can't reach one another, so
    // the second doesn't get what the first took, and the command says that it isn't at every home yet.)
    let kept = act(&owner, [Some(Upload::Lost), refuses()], &["revoke", "Three"]).0.unwrap_err();
    assert!(kept.detail().contains("Saved locally"), "{kept:?}");
    assert!(!reads("Three"));
}

/// Loses every request.
struct Offline;
impl Transport for Offline {
    fn send(&mut self, _: &HttpRequest) -> Result<Response, String> {
        Err("no connection".into())
    }
}

/// What one folder on a computer has of the library's changes is checked before another folder there takes it: a change
/// that isn't signed right and one that lost to another are not taken, and a folder that can't be read stops nothing.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_key_takes_only_what_stands_from_another_folder_here() {
    let (relay, tmp, account) = library("folders");
    let p = relay.port;
    let one = tmp.join("owner");
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let ask = ["request", "--account", &account, "--home", &home, "--label", "Agent", "--read", "notes"];
    let asked = run(&tmp.join("agent"), p, &ask);
    run(&one, p, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    for key in ["owner", "device"] {
        run(&one, p, &["--as", key, "sync"]);
    }
    let copy = |from: &Path, to: &Path| {
        assert!(std::process::Command::new("cp").arg("-a").args([from, to]).status().unwrap().success());
    };
    let changes = |root: &Path, key: &str| root.join(&account).join(key).join("replica/authority");
    let listed = |dir: &Path| -> std::collections::BTreeMap<String, Vec<u8>> {
        let files = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap());
        files.map(|f| (f.file_name().into_string().unwrap(), std::fs::read(f.path()).unwrap())).collect()
    };
    let old = tmp.join("old");
    copy(&one, &old);
    let known = listed(&changes(&old, "owner"));

    // A change of two entries signed on a copy that never gets out, and then one here of one entry that the home has.
    let lost = tmp.join("lost");
    copy(&one, &lost);
    let mut cut = env(&lost, p);
    cut.transport = Box::new(CutAtChange(cut.transport));
    let argv = args::parse(&strs(&["revoke", "Agent"])).unwrap();
    assert!(colophon_cli::commands::run(&mut cut, &argv).is_err());
    let losing: Vec<_> = listed(&changes(&lost, "owner")).into_iter().filter(|(f, _)| !known.contains_key(f)).collect();
    run(&one, p, &["access", "Agent", "--expires", "20d", "--yes"]);
    run(&one, p, &["--as", "device", "sync"]);
    let standing: Vec<_> = listed(&changes(&one, "owner")).into_iter().filter(|(f, _)| !known.contains_key(f)).collect();
    assert!(losing.len() > standing.len() && !standing.is_empty());

    // Open the library's key with no home to ask: what it has then came from the folders here.
    let opened = |root: &Path| {
        let said = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
        let mut e = env(root, p);
        e.transport = Box::new(Offline);
        let to = said.clone();
        e.diag = Box::new(move |line| to.borrow_mut().push_str(line));
        let argv = args::parse(&strs(&["--as", "owner", "sync"])).unwrap();
        let error = colophon_cli::commands::run(&mut e, &argv).map(|r| r.value).unwrap_err();
        assert!(matches!(error, CliError::Transport { .. }), "{error:?}");
        let said = said.borrow().clone();
        (listed(&changes(root, "owner")), said)
    };
    let plant = |root: &Path, files: &[(String, Vec<u8>)]| {
        use std::os::unix::fs::PermissionsExt;
        for (file, bytes) in files {
            let path = changes(root, "device").join(file);
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    };
    let planted = |name: &str, files: &[(String, Vec<u8>)]| {
        let root = tmp.join(name);
        copy(&old, &root);
        plant(&root, files);
        root
    };

    // What stands is taken.
    let good = planted("good", &standing);
    let quiet = |root: &Path| {
        let (has, said) = opened(root);
        assert!(!said.contains("Skipping"), "{said}");
        has
    };
    assert_eq!(quiet(&good).len(), known.len() + standing.len());

    // With another signature it is not, and the key takes the change from the home after that.
    let forged: Vec<_> = standing
        .iter()
        .map(|(file, bytes)| {
            let mut entry: Value = serde_json::from_slice(bytes).unwrap();
            let other: Value = serde_json::from_slice(&losing[0].1).unwrap();
            assert_ne!(entry["signature"], other["signature"]);
            entry["signature"] = other["signature"].clone();
            (file.clone(), entry.to_string().into_bytes())
        })
        .collect();
    let bad = planted("bad", &forged);
    assert_eq!(quiet(&bad), known);
    run(&bad, p, &["--as", "owner", "sync"]);
    assert_eq!(listed(&changes(&bad, "owner")).len(), known.len() + standing.len());

    // Where this key has the change that stands, a longer history that lost to it is not taken.
    let here = tmp.join("here");
    copy(&one, &here);
    let before = listed(&changes(&here, "owner"));
    plant(&here, &losing);
    assert_eq!(quiet(&here), before);
    run(&here, p, &["--as", "owner", "sync"]);
    assert!(try_run(&tmp.join("agent"), p, &["read", "notes"]).is_ok());

    // A folder that can't be read is said and passed over.
    let broken = planted("broken", &[]);
    std::os::unix::fs::symlink("/nowhere", changes(&broken, "device").join("00000099.json")).unwrap();
    let (has, said) = opened(&broken);
    assert_eq!(has, known);
    assert!(said.contains("Skipping what \"device\""), "{said}");
}
