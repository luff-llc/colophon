//! What a home of a 1.0 library keeps, at the real relay (`relay/server.js` on Bun, the Rust home
//! module in WebAssembly): every signed record of someone who is or was a member, whatever the law
//! says of it, for the clocks of later records are measured from it (`recordClocks` in
//! `conformance/1.0/format.json`). So whoever reads at one home says what a reader at another does.
#![allow(clippy::unwrap_used, clippy::too_many_arguments, clippy::cloned_ref_to_slice_refs)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;
mod support_relay;
use colophon_core::v05::encoding::canonical;
use colophon_core::v05::engine::Engine;
use colophon_core::v05::write::format_date;
use serde_json::{json, Value};
use sha2::Digest as _;
use support::*;
use support_relay::*;

const NS: &str = "listening.podcasts";

/// A signed record of `by` that no one can open, which is refused and counts all the same.
fn record(f: &Fixture, by: &str, level: &str, clock: u64, at: i64) -> (String, Vec<u8>) {
    let id = format!("{clock:032x}");
    let body = canonical(&json!({
        "protocol": "colophon/operation/5", "account": f.account.id().as_str(), "namespace": NS, "author": by,
        "epoch": 1, "id": id, "clock": clock, "authority": f.account.status().seq, "created": format_date(at),
        "level": level, "previous": null, "nonce": b64(&[0; 12]), "ciphertext": b64(&[0; 16]),
    }))
    .unwrap();
    let signed = json!({"body": b64(&body), "signature": b64(&f.host.ids[by].sign(&body))});
    (format!("ops/{by}/{NS}/{clock:012}-{id}.json"), canonical(&signed).unwrap())
}

/// The home's answer to `by`, who sends it a record.
fn sent(relay: &Relay, f: &Fixture, by: &str, record: &(String, Vec<u8>), at: i64) -> (u16, Value) {
    relay.set_clock(at);
    relay.tick();
    let path = format!("/records/{}", record.0);
    let digest = hex(&sha2::Sha256::digest(&record.1));
    let args = json!({"method": "PUT", "path": path, "body": digest});
    let request = fresh_request_id();
    let call = call_as(&f.host, &f.account, "member", by, &relay.base, "colophon.home.write", args, at, request);
    use base64::Engine as _;
    let call = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(call);
    let headers = [("Authorization".to_owned(), format!("Colophon {call}")), ("If-None-Match".to_owned(), "*".to_owned())];
    let (status, _, body) = http(relay.port, "PUT", &relay.url(&path), &headers, &record.1);
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// `early` reached one home and one device before its writer was `out`. The device wrote `later`
/// on it, and an owner carries both to the other home, where a laptop that knows no other reads.
fn at_the_other_home(name: &str, access: &str, out: bool) {
    if prerequisites().is_none() {
        return;
    }
    let (ka, kb) = (HomeKeys::new(0x77), HomeKeys::new(0x78));
    let mut f = create_public(&[NS]);
    appoint_homes(&mut f, &[(&ka, BASE_A), (&kb, BASE_B)]);
    let (agent, phone, laptop) = (f.host.identity(31), f.host.identity(32), f.host.identity(33));
    for (id, access) in [(&agent, access), (&phone, "write"), (&laptop, "read")] {
        admit(&mut f, id, "Device", "device", terms_for(&[(NS, access)]), terms_for(&[(NS, access)]));
    }
    let account = f.account.id().as_str().to_owned();
    let scratch = [Scratch::new(&format!("{name}-a")), Scratch::new(&format!("{name}-b"))];
    let start = f.account.now_ms();
    let a = Relay::start(&ka, &account, BASE_A, scratch[0].path(), start, &[]);
    let b = Relay::start(&kb, &account, BASE_B, scratch[1].path(), start, &[]);
    a.set_resolve(&[(BASE_B, b.port)]);
    b.set_resolve(&[(BASE_A, a.port)]);
    first_upload(&a, &f, start + SEC);
    let at = start + 60 * SEC;

    let early = record(&f, &agent, "write", 1000, at);
    let later = record(&f, &phone, "write", 2000, at);
    assert_eq!(sent(&a, &f, &agent, &early, at).0, 201);
    assert_eq!(sent(&a, &f, &phone, &later, at + SEC).0, 201);

    f.account.advance(at + 2 * SEC).unwrap();
    if out {
        act(&mut f, "device.remove", json!({"key": agent}));
    }
    let src = MemSource::new();
    src.store_account(&f.account);
    for (path, bytes) in [&early, &later] {
        src.put(path, bytes.clone());
    }
    let mut owner = controller_engine(&f, &f.host, &src, &f.d.clone(), at + 3 * SEC);
    for (relay, home, at) in [(&a, &ka.id, at), (&b, &kb.id, at + 200 * SEC)] {
        // The home that orders the history gives it to the other.
        b.set_clock(at);
        forwarded("both homes hold the history", &[&a, &b], || std::ptr::eq(relay, &a) || kinds(&b) == kinds(&a));
        let faults = relay_pass(&mut owner, &src, home, &mut RealRelay::new(relay), &f.host, at + 4 * SEC);
        assert!(faults.is_empty(), "{faults:?}");
    }

    let own = MemSource::new();
    own.store_account(&f.account);
    let mut reader: Engine<MemSource> = member_engine(&f, &f.host, &own, &laptop, at + 300 * SEC);
    let faults = relay_pass(&mut reader, &own, &kb.id, &mut RealRelay::new(&b), &f.host, at + 400 * SEC);
    assert!(faults.is_empty(), "{faults:?}");
    let says = |e: &mut Engine<MemSource>, path: &str| e.record_verdict(path).unwrap();
    for (path, _) in [&early, &later] {
        assert!(own.get(path).is_some(), "{path} isn't at the other home");
        assert_eq!(says(&mut reader, path), says(&mut owner, path));
    }
    assert_eq!(says(&mut reader, &later.0), "refused:invalidPayload");
}

#[test]
fn a_home_takes_what_someone_who_left_had_written() {
    at_the_other_home("left", "write", true);
}

#[test]
fn a_home_takes_what_goes_beyond_its_writers_terms() {
    at_the_other_home("beyond", "propose", false);
    at_the_other_home("beyond-left", "propose", true);
}
