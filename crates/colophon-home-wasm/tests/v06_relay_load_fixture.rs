//! Writes the synthetic library the load driver replays (`relay/test/load/`): one home and N
//! devices with write access to `reading.saved`, whose private keys the fixture carries (test
//! keys; they protect nothing), and the library's history as the home takes it. Its history is
//! members-only, as an app's library is, so every read the driver makes is a signed call.
//!
//! `COLOPHON_LOAD_FIXTURE=<file> [COLOPHON_LOAD_DEVICES=3] (1 to 64) [COLOPHON_LOAD_LIBRARIES=1]
//! (each its own account, at its own base) cargo test -p colophon-home-wasm --test
//! v06_relay_load_fixture -- --ignored`. Without the variable the test only builds the library.
#![allow(clippy::unwrap_used, dead_code)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;
mod support_relay;
use colophon_core::v05::account::{finish_request, prepare_request, CreateProgress, Creation, Identity};
use colophon_core::v05::write::calls::RequestSpec;
use colophon_core::v05::write::format_date;
use serde_json::{json, Value};
use support::*;
use support_relay::*;

const BASE: &str = "https://load.example/v1/libraries/load";

/// Admit a device whose signing key is `keys` (so the fixture can carry its private JWK).
fn admit_keyed(f: &mut Fixture, keys: &HomeKeys, agreement: &HomeKeys, label: &str, terms: Value) {
    let created = format_date(f.account.now_ms());
    let prepared = prepare_request(&RequestSpec {
        account: f.account.id(),
        signing: &keys.point,
        agreement: &agreement.point,
        label,
        kind: "device",
        terms: terms.clone(),
        created: &created,
        custody: None,
        operator: None,
        endpoints: None,
    })
    .unwrap();
    let req = finish_request(&prepared, &keys.sign(prepared.step().body())).unwrap();
    let seed = f.host.fresh();
    let pairing = paired(f, &req);
    let action = f
        .account
        .begin_approve(&req.raw, terms, std::slice::from_ref(&f.d), seed, pairing)
        .unwrap();
    run(&mut f.account, &f.host, action);
}

/// `create_with` (members-only history, one head), created `offset` ms after T0, so each
/// library has its own genesis and so its own account ID.
fn create_at(offset: i64) -> Fixture {
    let mut host = Host::new();
    let d = host.identity(10);
    let k = host.kit(20);
    let p = host.passkey();
    let mut params = params(&mut host, &d, &p, &k, &["reading.saved"]);
    if let Some(policy) = params.policy.as_mut() {
        policy["history"] = json!("members");
        policy["headQuorum"] = json!(1);
    }
    let mut creation = Creation::begin(params, Identity::Controller(d.clone()), T0 + offset).unwrap();
    let results = host.answer_prf(creation.prf_requests());
    creation = creation.provide_prf(results).unwrap();
    let sigs = host.sign(creation.steps());
    let mut progress = creation.provide_signatures(sigs).unwrap();
    loop {
        match progress {
            CreateProgress::Continue(c) => {
                let sigs = host.sign(c.steps());
                progress = c.provide_signatures(sigs).unwrap();
            }
            CreateProgress::Done(account) => return Fixture { host, d, p, k, account: *account },
        }
    }
}

/// One library: its devices (keys 0x60 + n), its home at `base`, created `offset` ms after T0.
fn library(devices: u8, home: &HomeKeys, base: &str, offset: i64) -> (Value, Vec<Value>) {
    let mut f = create_at(offset);
    let terms = json!({"records": [{"namespace": "reading.saved", "access": "write"}]});
    let mut out = Vec::new();
    for n in 0..devices {
        let keys = HomeKeys::new(0x60 + n);
        let agreement = HomeKeys::new(0xA0 + n);
        admit_keyed(&mut f, &keys, &agreement, &format!("Device {n}"), terms.clone());
        let jwk: Value = serde_json::from_str(&keys.jwk()).unwrap();
        out.push(json!({"id": keys.id, "key": jwk}));
    }
    appoint_homes(&mut f, &[(home, base)]);
    let entries: Vec<Value> = entries_json(&f).into_iter().map(|(_, e)| e).collect();
    let last = entries.last().unwrap();
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, last["body"].as_str().unwrap()).unwrap();
    let last_body: Value = serde_json::from_slice(&bytes).unwrap();
    let digest = colophon_core::v05::encoding::digest(&bytes);
    let lib = json!({
        "account": f.account.id().as_str(),
        "base": base,
        "entries": entries,
        "asOf": {"seq": last_body["seq"], "digest": digest},
        "now": f.account.now_ms() + 2_000,
    });
    (lib, out)
}

#[test]
#[ignore = "writes the load driver's libraries; run with COLOPHON_LOAD_FIXTURE=<file>"]
fn write_load_fixture() {
    let devices: u8 = std::env::var("COLOPHON_LOAD_DEVICES").ok().and_then(|v| v.parse().ok()).unwrap_or(3);
    assert!((1..=64).contains(&devices), "COLOPHON_LOAD_DEVICES is 1 to 64 (the stream cap per library)");
    let count: usize = std::env::var("COLOPHON_LOAD_LIBRARIES").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    assert!(count >= 1, "COLOPHON_LOAD_LIBRARIES is at least 1");
    let home = HomeKeys::new(0x51);
    let mut libraries = Vec::new();
    let mut keys = Vec::new();
    for j in 0..count {
        let base = if j == 0 { BASE.to_string() } else { format!("https://load-{j}.example/v1/libraries/load") };
        let (lib, devices) = library(devices, &home, &base, j as i64 * 1_000);
        libraries.push(lib);
        keys = devices;
    }
    let accounts: std::collections::BTreeSet<&str> = libraries.iter().map(|l| l["account"].as_str().unwrap()).collect();
    assert_eq!(accounts.len(), count, "every library is its own account");
    let now = libraries.iter().map(|l| l["now"].as_i64().unwrap()).max().unwrap();
    let fixture = json!({
        "homeKey": serde_json::from_str::<Value>(&home.jwk()).unwrap(),
        "devices": keys,
        "libraries": libraries,
        "now": now,
    });
    if let Some(path) = std::env::var_os("COLOPHON_LOAD_FIXTURE") {
        std::fs::write(&path, serde_json::to_string(&fixture).unwrap() + "\n").unwrap();
        eprintln!("wrote {count} libraries of {devices} devices");
    }
}
