//! `colophon migrate` of a JavaScript owner directory, against the reference relay: the library's
//! key (`owner/member-keys.bin`) and the history the old store kept (`records/`) become this
//! CLI's `owner` with a fresh `device`, and the owner then administers the library (a namespace
//! is added). A directory whose key controls no slot of the account is refused and leaves nothing.
//!
//! The old directory is laid out as the JavaScript CLI left one (cli.json with role "owner" and
//! no account, private/session.json naming it, the key files in WebCrypto's PKCS#8 layout, a
//! `memberKeys` subfolder, the store's journal file), from a library this CLI made.
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test migrate_owner_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, strs, ORIGIN, TOKEN};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_cli::args;
use colophon_cli::error::{CliError, CliResult};
use hkdf::Hkdf;
use serde_json::{json, Value};
use sha2::Sha256;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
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

const P256_OID: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
fn pkcs8(scalar: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01,
    ];
    v.extend_from_slice(&P256_OID);
    v.extend_from_slice(&[0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20]);
    v.extend_from_slice(scalar);
    v.extend_from_slice(&[0xa1, 0x44, 0x03, 0x42, 0x00, 0x04]);
    v.extend_from_slice(&[0u8; 64]);
    v
}
/// The two scalars a seed expands to (§7.5), as `SoftwareIdentity::from_seed` finds them.
fn scalars_of_seed(seed: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut found = Vec::new();
    for counter in 0u64.. {
        let mut out = [0u8; 32];
        Hkdf::<Sha256>::new(Some(b"colophon/entropy/3"), seed)
            .expand(&counter.to_be_bytes(), &mut out)
            .unwrap();
        if p256::SecretKey::from_slice(&out).is_ok() {
            found.push(out);
            if found.len() == 2 {
                break;
            }
        }
    }
    (found[0], found[1])
}
fn js_key_file(s: &[u8; 32], a: &[u8; 32]) -> Vec<u8> {
    let (ds, da) = (pkcs8(s), pkcs8(a));
    let mut keys = vec![1u8];
    keys.extend_from_slice(&(ds.len() as u16).to_be_bytes());
    keys.extend_from_slice(&ds);
    keys.extend_from_slice(&da);
    keys
}
fn seed_key(member_dir: &Path) -> Vec<u8> {
    let key: Value =
        serde_json::from_slice(&std::fs::read(member_dir.join("key.json")).unwrap()).unwrap();
    let seed = STANDARD.decode(key["seed"].as_str().unwrap()).unwrap();
    let (s, a) = scalars_of_seed(&seed);
    js_key_file(&s, &a)
}
fn private_dir(p: &Path) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .unwrap();
}
fn private_file(p: &Path, bytes: &[u8]) {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if e.file_type().unwrap().is_dir() {
            copy_tree(&src, &dst);
        } else {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

/// A JavaScript owner directory for the library this CLI made at `made` (its `owner` and
/// `device`), with `owner_key` as the library key file.
fn old_owner_dir(dir: &Path, made: &Path, account: &str, home: &str, owner_key: &[u8]) {
    let owner = made.join(account).join("owner");
    private_dir(dir);
    for sub in ["owner", "member-2", "private"] {
        private_dir(&dir.join(sub));
    }
    let spaces: Vec<Value> =
        serde_json::from_slice::<Value>(&std::fs::read(owner.join("member.json")).unwrap())
            .unwrap()["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| json!({"namespace": n, "access": "write"}))
            .collect();
    private_file(
        &dir.join("cli.json"),
        json!({"role": "owner", "label": "Studio owner", "home": home, "records": spaces,
               "memberKeys": "member-2", "retired": []})
        .to_string()
        .as_bytes(),
    );
    private_file(
        &dir.join("private/session.json"),
        json!({"account": account, "setupPending": false})
            .to_string()
            .as_bytes(),
    );
    private_file(&dir.join("owner/member-keys.bin"), owner_key);
    private_file(
        &dir.join("member-2/member-keys.bin"),
        &seed_key(&made.join(account).join("device")),
    );
    copy_tree(&owner.join("replica"), &dir.join("records"));
    std::fs::write(dir.join("records/.colophon.nosync"), b"").unwrap();
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_javascript_owner_directory_moves_and_administers_the_library() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-migrate-owner-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let (made, new, old) = (tmp.join("made"), tmp.join("new"), tmp.join("old"));
    let home = format!("{ORIGIN}/v1/libraries/studio001");
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let created = run(&made, p, &["create", "--home", &home]);
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let created = created.unwrap();
    let account = created["account"].as_str().unwrap().to_string();
    let kinds = tmp.join("kinds.json");
    std::fs::write(
        &kinds,
        json!([{"name": "task", "version": 1, "merge": "fields", "maxBytes": 200, "required": ["status"],
                "fields": {"status": {"type": "string"}}}])
        .to_string(),
    )
    .unwrap();
    let added = run(
        &made,
        p,
        &[
            "namespace",
            "add",
            "later",
            "--kinds",
            kinds.to_str().unwrap(),
        ],
    )
    .unwrap();
    let old_device = added["device"].as_str().unwrap().to_string();

    // A key that controls no slot: refused, and nothing is left behind.
    let stranger = tmp.join("stranger");
    let s: [u8; 32] = std::array::from_fn(|i| 0x31 + i as u8);
    let a: [u8; 32] = std::array::from_fn(|i| 0x52 + i as u8);
    old_owner_dir(&stranger, &made, &account, &home, &js_key_file(&s, &a));
    assert!(run(&new, p, &["migrate", stranger.to_str().unwrap()]).is_err());
    assert!(!new.join(&account).join("owner").exists());

    // The library's key moves, with a fresh device, and the old device is named.
    old_owner_dir(
        &old,
        &made,
        &account,
        &home,
        &seed_key(&made.join(&account).join("owner")),
    );
    let before = std::fs::read(old.join("owner/member-keys.bin")).unwrap();
    let moved = run(&new, p, &["migrate", old.to_str().unwrap()]).unwrap();
    assert_eq!(moved["migrated"], true, "{moved}");
    assert_eq!(moved["oldDevice"], old_device.as_str(), "{moved}");
    assert_ne!(moved["device"], old_device.as_str(), "{moved}");
    assert_eq!(
        std::fs::read(old.join("owner/member-keys.bin")).unwrap(),
        before
    );
    // A second run refuses: this directory already holds the library's key.
    assert!(run(&new, p, &["migrate", old.to_str().unwrap()]).is_err());

    // The fresh device writes every namespace the account declares, the later one included.
    let device: Value = serde_json::from_slice(
        &std::fs::read(new.join(&account).join("device/member.json")).unwrap(),
    )
    .unwrap();
    assert!(
        device["namespaces"]
            .as_array()
            .unwrap()
            .contains(&json!("later")),
        "{device}"
    );
    // Without --kinds, a declared namespace is only given to the device; an unknown one is refused.
    run(&new, p, &["namespace", "add", "later"]).unwrap();
    assert!(run(&new, p, &["namespace", "add", "nothere"]).is_err());

    // The moved owner administers the library: a namespace is added, then a second kind in it.
    let added = run(
        &new,
        p,
        &[
            "namespace",
            "add",
            "checks",
            "--kinds",
            kinds.to_str().unwrap(),
        ],
    )
    .unwrap();
    // The machine's device is given the namespace in place: the same device, not a new one.
    let members = run(&new, p, &["members"]).unwrap();
    let device = added["device"].as_str().unwrap();
    let row = members["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["member"]["id"] == device)
        .cloned()
        .unwrap_or_else(|| panic!("{members}"));
    assert!(row["member"]["revokedAt"].is_null(), "{row}");
    assert!(row.to_string().contains("\"checks\""), "{row}");
    let removed = members["members"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| !m["member"]["revokedAt"].is_null())
        .count();
    assert_eq!(removed, 0, "{members}");
    let result = tmp.join("result.json");
    std::fs::write(
        &result,
        json!({"name": "result", "version": 1, "merge": "fields", "maxBytes": 200,
               "required": ["outcome"], "fields": {"outcome": {"type": "string"}}})
        .to_string(),
    )
    .unwrap();
    run(
        &new,
        p,
        &["kinds", "update", "checks", result.to_str().unwrap()],
    )
    .unwrap();
    let listed = run(&new, p, &["namespaces"]).unwrap();
    let checks = listed["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["namespace"] == "checks")
        .cloned()
        .unwrap();
    assert_eq!(checks["kinds"].as_array().unwrap().len(), 2, "{checks}");
    assert!(
        listed["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["namespace"] == "checks"),
        "{listed}"
    );

    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}
