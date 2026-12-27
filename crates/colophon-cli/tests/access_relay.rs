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

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use colophon_cli::args;
use colophon_cli::error::{CliError, CliResult};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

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

    // A library made here declares the shared catalog, as an app's first open does: an app
    // reads `library` and joins asking for `library.purchases`.
    let declared = run(&owner, p, &["namespaces"]).unwrap();
    for ns in ["connections", "library", "library.purchases", "reading.projects"] {
        assert!(declared.to_string().contains(&format!("\"{ns}\"")), "{ns} missing: {declared}");
    }
    assert!(!declared.to_string().contains("library.names"), "{declared}");

    // Its history is not public, but the home's operator (a checker verifying a membership
    // proof) reads its authority with the operator token.
    let get = |path: &str, token: bool| -> (String, String) {
        let mut c = std::process::Command::new("curl");
        c.args(["-s", "-w", "\n%{http_code}"]);
        if token {
            c.args(["-H", &format!("Authorization: Bearer {TOKEN}")]);
        }
        let out = c.arg(format!("http://127.0.0.1:{p}{path}")).output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let (body, status) = text.rsplit_once('\n').unwrap();
        (status.to_string(), body.to_string())
    };
    let (status, _) = get(&format!("/v1/libraries/{account}/authority"), false);
    assert_eq!(status, "401", "the library's history is private");
    let op = format!("/v1/operator/slots/{account}/library");
    let (status, body) = get(&format!("{op}/authority?after=0&limit=64"), true);
    assert_eq!(status, "200", "{body}");
    let page: Value = serde_json::from_str(&body).unwrap();
    assert!(!page["entries"].as_array().unwrap().is_empty(), "{body}");
    let (status, body) = get(&format!("{op}/head"), true);
    assert_eq!(status, "200", "{body}");
    assert_eq!(get(&format!("{op}/pending"), true).0, "200");
    assert_eq!(get(&format!("{op}/authority"), false).0, "403");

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
    // A script (no terminal) is never let through by the preview alone: without --yes nothing
    // is signed, and --dry-run only shows it.
    let unasked = colophon_cli::commands::run(
        &mut env(&owner, p),
        &args::parse(&strs(&["approve", &line, "--read", "reading.books"])).unwrap(),
    );
    assert!(
        matches!(&unasked, Err(CliError::Usage(m)) if m.contains("--yes")),
        "{unasked:?}"
    );
    let dry = run(
        &owner,
        p,
        &["approve", &line, "--read", "reading.books", "--dry-run"],
    )
    .unwrap();
    assert_eq!(dry["dryRun"], true, "{dry}");
    let none = run(&owner, p, &["members"]).unwrap();
    assert!(!none.to_string().contains("Phone"), "{none}");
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
    assert_eq!(
        row["member"]["grant"],
        json!({"access":["read","write"],"namespaces":["reading.books","reading.saved"]})
    );
    // The end must be explicitly absent, regardless of digits in the member ID.
    assert_eq!(row.get("expires_ms"), Some(&Value::Null));

    // One more namespace, with the ones it has listed again and no end again (the phone getting
    // collections, Sepia, 7 December): only the new one changes.
    let more = run(
        &owner,
        p,
        &[
            "access",
            &member,
            "--write",
            "reading.books,reading.saved,notes",
            "--expires",
            "never",
            "--yes",
        ],
    )
    .unwrap();
    assert_eq!(more["member"], member.as_str(), "{more}");
    let members = run(&owner, p, &["members"]).unwrap();
    assert!(members.to_string().contains("\"notes\""), "{members}");
    // The same again changes nothing, and says so.
    let same = run(&owner, p, &["access", &member, "--write", "notes", "--yes"]).unwrap();
    assert_eq!(same["changed"], false, "{same}");

    // Less, in place: notes only read, saved articles not at all, and an end in a day. The
    // library's law holds it to that; its signed terms are unchanged.
    let row = |members: &Value| {
        members["members"].as_array().unwrap().iter()
            .find(|m| m["member"]["id"] == member.as_str() || m["id"] == member.as_str())
            .cloned()
            .unwrap_or_else(|| panic!("{members}"))
    };
    let less = run(
        &owner,
        p,
        &["access", &member, "--read", "notes", "--none", "reading.saved", "--until", "1d", "--yes"],
    )
    .unwrap();
    assert_eq!(less["narrowed"], true, "{less}");
    assert!(less["expires"].is_string(), "{less}");
    let now = row(&run(&owner, p, &["members"]).unwrap());
    let has = |field: &str, ns: &str| now[field].as_array().is_some_and(|a| a.iter().any(|v| v == ns));
    assert!(has("readable", "notes") && !has("writable", "notes"), "{now}");
    assert!(!has("readable", "reading.saved"), "{now}");
    assert!(has("writable", "reading.books"), "{now}");
    // More again, up to what its terms give: the hold lets up.
    let again = run(&owner, p, &["access", &member, "--write", "notes", "--yes"]).unwrap();
    assert_eq!(again["changed"], true, "{again}");
    let now = row(&run(&owner, p, &["members"]).unwrap());
    assert!(now["writable"].as_array().unwrap().iter().any(|v| v == "notes"), "{now}");
    // Nothing left is a removal, said as one.
    let nothing = run(&owner, p, &["access", &member, "--none", "reading.books,notes"]);
    assert!(nothing.is_err(), "{nothing:?}");

    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Another device's key becomes a key of the library: its request, the change it checks and
/// signs (pasted back), and, with the library's one key, the recovery delay before it counts.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn another_device_asks_to_become_a_key() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-keys-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let owner = tmp.join("owner");
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(&owner, p, &["create", "--home", ORIGIN]);
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let account = made.unwrap()["account"].as_str().unwrap().to_string();

    // The phone's own key, and the request its Library page shows.
    let key = colophon_cli::state::KeyFile::generate().unwrap();
    let phone = colophon_cli::host::identity_of(&key).unwrap();
    let pk = phone.public();
    let controller = json!({
        "key": {"form": "raw", "signing": STANDARD.encode(&pk.signing),
                "agreement": STANDARD.encode(&pk.agreement)},
        "label": "Phone", "roles": ["approve", "control", "recover"],
        // The phone's own member, as the app names it: this is no other person's key.
        "holder": "ab".repeat(16),
    });
    let unsigned = URL_SAFE_NO_PAD
        .encode(json!({"keyRequest": 1, "account": account, "controller": controller}).to_string());
    let proof_body = colophon_core::v05::account::new_key_statement(&account, &controller).unwrap();
    let signed_by = |who: &colophon_core::v05::vault::SoftwareIdentity| {
        URL_SAFE_NO_PAD.encode(
            json!({"keyRequest": 1, "account": account, "controller": controller,
                   "proof": STANDARD.encode(who.sign(&proof_body))})
            .to_string(),
        )
    };
    let request = signed_by(&phone);

    // The library's law is in force: a request without the device's proof is refused, and so is a proof made
    // with another key. Nothing changes either way.
    let refused = run(&owner, p, &["keys", "add", &unsigned, "--yes"]).unwrap_err();
    assert_eq!(refused.reason(), "notGranted", "{refused}");
    assert!(refused.detail().contains("Update the app"), "{refused}");
    let other = colophon_cli::host::identity_of(&colophon_cli::state::KeyFile::generate().unwrap()).unwrap();
    let refused = run(&owner, p, &["keys", "add", &signed_by(&other), "--yes"]).unwrap_err();
    assert_eq!(refused.reason(), "notGranted", "{refused}");
    assert!(refused.detail().contains("isn't signed by the key"), "{refused}");
    let keys = run(&owner, p, &["members"]).unwrap().to_string();
    assert!(!keys.contains(phone.id().as_str()), "{keys}");

    // The phone reads the change, checks it adds itself to this library, and signs it.
    let said = Rc::new(RefCell::new(Vec::<String>::new()));
    let mut e = env(&owner, p);
    let heard = said.clone();
    e.diag = Box::new(move |l| heard.borrow_mut().push(l.to_string()));
    let lines = said.clone();
    let me = phone.id();
    let check = colophon_core::v05::pairing::request_check(&URL_SAFE_NO_PAD.decode(&request).unwrap());
    e.answer = Some(Box::new(move |_| {
        let text = lines.borrow().join("\n");
        let line = text
            .split_whitespace()
            .find_map(|w| {
                let b = URL_SAFE_NO_PAD.decode(w).ok()?;
                let v: Value = serde_json::from_slice(&b).ok()?;
                (v["keyChange"] == json!(1)).then_some(v)
            })
            .expect("the change was shown");
        assert_eq!(line["account"], account.as_str());
        assert_eq!(line["signer"], me.as_str());
        let body = STANDARD.decode(line["body"].as_str().unwrap()).unwrap();
        let change: Value = serde_json::from_slice(&body).unwrap();
        assert!(
            change.to_string().contains(&STANDARD.encode(&pk.signing)),
            "{change}"
        );
        Some(
            URL_SAFE_NO_PAD.encode(
                json!({"keySignature": 1, "signer": me,
                   "signature": STANDARD.encode(phone.sign(&body))})
                .to_string(),
            ),
        )
    }));
    let preview = run(&owner, p, &["keys", "add", &request, "--dry-run"]).unwrap();
    assert_eq!(preview["dryRun"], true);
    // On a terminal the person is asked whether the device shows the same check.
    let heard = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
    let mut asking = env(&owner, p);
    let question = heard.clone();
    asking.confirm = Some(std::rc::Rc::new(std::cell::RefCell::new(move |q: &str| {
        question.borrow_mut().push_str(q);
        false
    })));
    let no = colophon_cli::commands::run(&mut asking, &args::parse(&strs(&["keys", "add", &request])).unwrap());
    drop(asking);
    assert!(matches!(&no, Err(colophon_cli::error::CliError::Usage(why)) if why == "nothing changed"), "{no:?}");
    assert!(heard.borrow().contains(&format!("Does the device show {check}, ")), "{}", heard.borrow());
    let added = colophon_cli::commands::run(
        &mut e,
        &args::parse(&strs(&["keys", "add", &request, "--yes"])).unwrap(),
    )
    .unwrap();
    assert_eq!(added.exit, 0, "{}", added.value);
    assert_eq!(added.value["waiting"], false, "{}", added.value);
    // The same command gave the key its own way into the library: nothing is left to run.
    assert_eq!(added.value["done"], true, "{}", added.value);
    let again = run(&owner, p, &["keys", "add", &request, "--yes"]).unwrap();
    assert_eq!(again["done"], true, "{again}");
    let third = run(&owner, p, &["keys", "add", &request, "--yes"]).unwrap();
    assert_eq!(third["done"], true, "{third}");

    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Access given a later end comes back to a member that was past its old one: renewed after the
/// end, and renewed before it while the member's computer was off.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn access_renewed_after_its_end_comes_back() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-access-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let owner = tmp.join("owner");
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(&owner, p, &["create", "--home", ORIGIN]);
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let made = made.unwrap();
    let address = [made["account"].as_str().unwrap()];
    let home = format!("{ORIGIN}/v1/libraries/{}", address[0]);
    let article = |id: &str| format!(r#"{{"id":"{id}","url":"https://example.com/{id}","title":"{id}"}}"#);

    // Long enough to set all of them up on a slow machine; the test waits for the end itself.
    let end = std::time::SystemTime::now() + std::time::Duration::from_secs(120);
    let left = || end.duration_since(std::time::SystemTime::now()).expect("set up before the end");
    let agents: Vec<_> = ["Late", "Off", "Gone", "Short", "Dropped"].iter().map(|name| {
        let dir = tmp.join(name);
        let line = run(&dir, p, &["request", "--account", address[0], "--home", &home, "--label", name, "--write", "reading.saved"]).unwrap();
        let line = line["request"].as_str().unwrap_or_else(|| panic!("{line}")).to_string();
        let until = if *name == "Short" { "1d".to_string() } else { format!("{}s", left().as_secs()) };
        let member = run(&owner, p, &["approve", &line, "--expires", &until, "--yes"]).unwrap()["approved"].as_str().unwrap().to_string();
        if *name == "Short" {
            // An end earlier than its terms give is the library's rule.
            run(&owner, p, &["access", &member, "--until", &format!("{}s", left().as_secs()), "--yes"]).unwrap();
        }
        run(&dir, p, &["sync"]).unwrap();
        run(&dir, p, &["write", "reading.saved", "capture", &article(name)]).unwrap();
        (dir, member)
    }).collect();
    let [late, off, gone, short, dropped] = agents.as_slice() else { unreachable!() };
    // In time, while its computer is off.
    run(&owner, p, &["access", &off.1, "--until", "90d", "--yes"]).unwrap();
    // A change of law that drops its grant while its time still runs is a removal.
    let mut law = run(&owner, p, &["law", "show"]).unwrap()["law"].clone();
    law["grants"].as_array_mut().unwrap().retain(|g| g["id"] != dropped.1.as_str());
    let file = tmp.join("dropped.json");
    std::fs::write(&file, law.to_string()).unwrap();
    run(&owner, p, &["law", "adopt", file.to_str().unwrap(), "--yes"]).unwrap();
    let told = |dir: &Path, command: &[&str]| match run(dir, p, command) {
        Err(e) => (e.reason().to_string(), e.detail().to_string()),
        Ok(v) => (v["reason"].as_str().unwrap_or_default().to_string(), v["detail"].as_str().unwrap_or_default().to_string()),
    };
    let (reason, detail) = told(&dropped.0, &["sync"]);
    assert_eq!(reason, "revoked", "{detail}");
    std::thread::sleep(left() + std::time::Duration::from_secs(2));
    // Removed after its end, which only its home knows.
    run(&owner, p, &["revoke", &gone.1]).unwrap();
    // Their home knows more than they do (the other one's renewal), but nothing of a later end for them.
    for dir in [&late.0, &short.0] {
        for command in [&["sync"][..], &["read", "reading.saved"], &["write", "reading.saved", "capture", &article("no")]] {
            let (reason, detail) = told(dir, command);
            assert_eq!(reason, "expired", "{command:?}: {detail}");
            assert!(detail.contains("--until 30d") && detail.contains("colophon sync"), "{command:?}: {detail}");
        }
    }
    let (reason, detail) = told(&gone.0, &["sync"]);
    assert_eq!(reason, "revoked", "{detail}");
    assert!(detail.contains("colophon leave"), "{detail}");
    // What it is told to do then works.
    run(&gone.0, p, &["leave", "--yes"]).unwrap();
    let anew = run(&gone.0, p, &["request", "--account", address[0], "--home", &home, "--label", "Gone", "--write", "reading.saved"]).unwrap();
    run(&owner, p, &["approve", anew["request"].as_str().unwrap(), "--yes"]).unwrap();
    run(&gone.0, p, &["sync"]).unwrap();
    assert_eq!(run(&gone.0, p, &["write", "reading.saved", "capture", &article("anew")]).unwrap()["ok"], true);
    // Asking again is not the way back in, and the owner is told what is.
    let again = run(&late.0, p, &["request", "--account", address[0], "--home", &home, "--label", "Late", "--write", "reading.saved"]).unwrap();
    let refused = run(&owner, p, &["approve", again["request"].as_str().unwrap(), "--yes"]).unwrap_err();
    assert_eq!(refused.reason(), "conflict", "{refused}");
    assert!(refused.detail().contains(&format!("colophon access {} --until 30d", &late.1[..16])), "{refused}");

    for (_, member) in [late, short] {
        let given = run(&owner, p, &["access", member, "--until", "90d", "--yes"]).unwrap();
        assert_eq!(given["changed"], true, "{given}");
    }
    for (dir, _) in [late, off, short] {
        assert_eq!(run(dir, p, &["sync"]).unwrap()["ok"], true);
        let wrote = run(dir, p, &["write", "reading.saved", "capture", &article("after")]).unwrap();
        assert_eq!(wrote["ok"], true, "{wrote}");
        let read = run(dir, p, &["read", "reading.saved"]).unwrap().to_string();
        assert!(read.contains("https://example.com/after"), "{read}");
    }

    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}
