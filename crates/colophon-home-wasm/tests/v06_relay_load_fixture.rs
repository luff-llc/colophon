//! Writes the synthetic library the load driver replays (`relay/test/load/`): one home and N
//! devices with write access to `reading.saved`, whose private keys the fixture carries (test
//! keys; they protect nothing), and the library's history as the home takes it. Its history is
//! members-only, as an app's library is, so every read the driver makes is a signed call.
//!
//! `COLOPHON_LOAD_FIXTURE=<file> [COLOPHON_LOAD_DEVICES=3] (1 to 64) cargo test -p colophon-home-wasm --test
//! v06_relay_load_fixture -- --ignored`. Without the variable the test only builds the library.
#![allow(clippy::unwrap_used, dead_code)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;
mod support_relay;
use colophon_core::v05::account::{finish_request, prepare_request};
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

#[test]
#[ignore = "writes the load driver's library; run with COLOPHON_LOAD_FIXTURE=<file>"]
fn write_load_fixture() {
    let devices: u8 = std::env::var("COLOPHON_LOAD_DEVICES").ok().and_then(|v| v.parse().ok()).unwrap_or(3);
    assert!((1..=64).contains(&devices), "COLOPHON_LOAD_DEVICES is 1 to 64 (the stream cap per library)");
    let home = HomeKeys::new(0x51);
    let mut f = create_with(&["reading.saved"], "members", 1);
    let terms = json!({"records": [{"namespace": "reading.saved", "access": "write"}]});
    let mut out = Vec::new();
    for n in 0..devices {
        let keys = HomeKeys::new(0x60 + n);
        let agreement = HomeKeys::new(0xA0 + n);
        admit_keyed(&mut f, &keys, &agreement, &format!("Device {n}"), terms.clone());
        let jwk: Value = serde_json::from_str(&keys.jwk()).unwrap();
        out.push(json!({"id": keys.id, "key": jwk}));
    }
    appoint_homes(&mut f, &[(&home, BASE)]);
    let entries: Vec<Value> = entries_json(&f).into_iter().map(|(_, e)| e).collect();
    let last = entries.last().unwrap();
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, last["body"].as_str().unwrap()).unwrap();
    let last_body: Value = serde_json::from_slice(&bytes).unwrap();
    let digest = colophon_core::v05::encoding::digest(&bytes);
    let fixture = json!({
        "account": f.account.id().as_str(),
        "base": BASE,
        "homeKey": serde_json::from_str::<Value>(&home.jwk()).unwrap(),
        "devices": out,
        "entries": entries,
        "asOf": {"seq": last_body["seq"], "digest": digest},
        "now": f.account.now_ms() + 2_000,
    });
    if let Some(path) = std::env::var_os("COLOPHON_LOAD_FIXTURE") {
        std::fs::write(&path, serde_json::to_string(&fixture).unwrap() + "\n").unwrap();
        eprintln!("wrote a library of {devices} devices ({} entries)", entries.len());
    }
}
