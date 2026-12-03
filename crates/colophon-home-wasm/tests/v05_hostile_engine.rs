//! Exercise two Rust record stores against the same real relay through the loopback proxy.
#![allow(clippy::unwrap_used, dead_code)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;
mod support_hostile;
mod support_relay;

use serde_json::json;
use support::*;
use support_hostile::Proxy;
use support_relay::*;

#[test]
fn signed_record_reaches_a_second_store_through_proxy() {
    prerequisites().expect("Bun and the home wasm module are required");
    let namespace = "reading.saved";
    let keys = HomeKeys::new(0x77);
    let mut f = create_public(&[namespace]);
    let home = appoint_home_keys(&mut f, &keys, BASE_A);
    let mut ids = Vec::new();
    for seed in [41, 42] {
        let id = f.host.identity(seed);
        let terms = terms_for(&[(namespace, "write")]);
        admit(&mut f, &id, "Device", "device", terms.clone(), terms);
        ids.push(id);
    }
    let scratch = Scratch::new("hostile-engine");
    let now = T0 + 3 * HOUR;
    let mut relay = Relay::start(
        &keys,
        f.account.id().as_str(),
        BASE_A,
        scratch.path(),
        f.account.now_ms(),
        &[],
    );
    let (_proxy, port) = Proxy::start(relay.port);
    // RealRelay uses this field for HTTP only. Its clock file and tick pipe still belong to the relay.
    relay.port = port;
    first_upload(&relay, &f, f.account.now_ms() + 1_000);
    relay.set_clock(now);
    relay.tick();
    let mut wire = RealRelay::new(&relay);
    let source = || {
        let src = MemSource::new();
        src.store_account(&f.account);
        src
    };
    let a = source();
    let b = source();
    let mut sender = member_engine(&f, &f.host, &a, &ids[0], now);
    let mut receiver = member_engine(&f, &f.host, &b, &ids[1], now);
    let wrote = engine_write(
        &mut sender,
        &mut f.host,
        &a,
        namespace,
        "capture",
        json!({"id":"one","title":"One"}),
    );
    for (engine, src) in [(&mut sender, &a), (&mut receiver, &b)] {
        let faults = relay_pass(engine, src, &home, &mut wire, &f.host, now);
        assert!(faults.is_empty(), "{faults:?}");
    }
    assert!(!wrote.stores.is_empty());
    for (path, bytes) in wrote.stores {
        assert_eq!(b.get(&path), Some(bytes), "{path}");
    }
}
