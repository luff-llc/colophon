//! `colophon migrate` against the reference relay: a key the JavaScript CLI kept (its
//! `cli.json`, `member-keys.bin` and its own request under `records/requests/`), approved by the
//! owner, is moved into this CLI and acts at once; a key the library has not let in waits for
//! approval, as `colophon request` does.
//!
//! Needs `bun` and the home module's wasm build, like `rehearsal_relay`:
//!
//! ```text
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test migrate_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]
use colophon_cli::args;
use colophon_cli::commands::Reply;
use colophon_cli::error::CliResult;
use colophon_core::v05::account::{finish_request, prepare_request};
use colophon_core::v05::encoding::encode_base64url;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::vault::SoftwareIdentity;
use colophon_core::v05::write::calls::RequestSpec;
use colophon_core::v05::write::format_date;
use serde_json::json;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

mod relay_support;
use relay_support::{env, start, strs, ORIGIN, TOKEN};

const P256_OID: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// A PKCS#8 P-256 private key in WebCrypto's layout (the public key part is not read).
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

fn private_dir(p: &Path) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .unwrap();
}
fn private_file(p: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .unwrap();
    f.write_all(bytes).unwrap();
}

/// A JavaScript CLI directory for `account` at `home`, with a fresh key and its signed request.
/// Returns the request line the owner approves.
fn old_directory(dir: &Path, account: &str, home: &str, seed: u8, joining: bool) -> String {
    let s: [u8; 32] = std::array::from_fn(|i| seed.wrapping_add(i as u8) | 1);
    let a: [u8; 32] = std::array::from_fn(|i| seed.wrapping_mul(3).wrapping_add(i as u8) | 1);
    let identity = SoftwareIdentity::from_scalars(&s, &a).unwrap();
    let public = identity.public();
    let account_id = AccountId::parse(account).unwrap();
    let prepared = prepare_request(&RequestSpec {
        account: &account_id,
        signing: &public.signing,
        agreement: &public.agreement,
        label: "Old agent",
        kind: "agent",
        terms: json!({"records": [{"namespace": "reading.books", "access": "read"}]}),
        created: &format_date(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64,
        ),
        custody: Some("software"),
        operator: None,
        endpoints: None,
    })
    .unwrap();
    let sig =
        colophon_cli::host::sign_steps(&identity, std::slice::from_ref(prepared.step())).unwrap();
    let request = finish_request(&prepared, &sig[0]).unwrap();
    // As the old CLI left them: the top folder private, its subfolders mode 755.
    private_dir(dir);
    for sub in ["records", "records/requests", "private"] {
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(dir.join(sub))
            .unwrap();
    }
    private_file(
        &dir.join("cli.json"),
        json!({"role": "agent", "label": "Old agent", "home": home, "account": account,
               "records": [{"namespace": "reading.books", "access": "read"}]})
        .to_string()
        .as_bytes(),
    );
    let (ds, da) = (pkcs8(&s), pkcs8(&a));
    let mut keys = vec![1u8];
    keys.extend_from_slice(&(ds.len() as u16).to_be_bytes());
    keys.extend_from_slice(&ds);
    keys.extend_from_slice(&da);
    private_file(&dir.join("member-keys.bin"), &keys);
    // A key still joining kept its request at private/join-<account>.request.
    let at = if joining {
        dir.join(format!("private/join-{account}.request"))
    } else {
        dir.join(format!("records/requests/{}.json", request.member))
    };
    private_file(&at, &request.raw);
    encode_base64url(&request.raw)
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_key_the_javascript_cli_kept_moves_and_acts_and_an_unknown_one_is_refused() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-migrate-{tag}"));
    let relay = start(&tmp.join("relay"));
    let (owner_root, new_root) = (tmp.join("owner"), tmp.join("new"));
    let cli = |root: &Path, argv: &[&str]| -> CliResult<Reply> {
        colophon_cli::commands::run(&mut env(root, relay.port), &args::parse(&strs(argv))?)
    };

    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let invite = cli(
        &owner_root,
        &["create", "--home", ORIGIN, "--namespaces", "reading.books"],
    );
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let invite = invite.unwrap().value;
    let account = invite["account"].as_str().unwrap().to_string();
    let home = invite["home"].as_str().unwrap().to_string();

    // A key the library has not let in: moved, and waiting for approval (exit 3).
    let stranger = tmp.join("stranger");
    old_directory(&stranger, &account, &home, 0x51, false);
    let e = cli(
        &new_root,
        &["migrate", stranger.to_str().unwrap(), "--as", "stranger"],
    )
    .unwrap_err();
    assert_eq!(e.exit_code(), 3, "{e}");
    let status = cli(&new_root, &["status"]).unwrap();
    assert!(
        !status.value.to_string().contains("\"joined\":true"),
        "{}",
        status.value
    );

    // An approved one moves, and reads at once.
    let old = tmp.join("old");
    let line = old_directory(&old, &account, &home, 0x23, true);
    let approved = cli(
        &owner_root,
        &["approve", &line, "--read", "reading.books", "--yes"],
    )
    .unwrap();
    assert_eq!(approved.exit, 0, "{}", approved.value);
    let before = std::fs::read(old.join("member-keys.bin")).unwrap();
    let moved = cli(
        &new_root,
        &["migrate", old.to_str().unwrap(), "--as", "moved"],
    )
    .unwrap();
    assert_eq!(moved.exit, 0, "{}", moved.value);
    assert_eq!(moved.value["migrated"], true);
    assert_eq!(
        std::fs::read(old.join("member-keys.bin")).unwrap(),
        before,
        "left unchanged"
    );
    let books = cli(
        &new_root,
        &["--as", "moved", "query", "reading.books__books"],
    )
    .unwrap();
    assert_eq!(books.exit, 0, "{}", books.value);
    // A second run names an existing member and changes nothing.
    assert!(cli(
        &new_root,
        &["migrate", old.to_str().unwrap(), "--as", "moved"]
    )
    .is_err());

    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}
