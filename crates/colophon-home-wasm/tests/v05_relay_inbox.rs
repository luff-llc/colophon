//! The inbox of join requests and the meeting place over the real relay: a device posts its
//! request and reads its answer openly; the library's key lists and declines with its own call;
//! a stranger can't; a short code's meeting is answered once and carries the device's request.
#![allow(clippy::unwrap_used, dead_code)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;
mod support_relay;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use support::*;
use support_relay::*;

const NOW: i64 = T0 + 3 * HOUR;
const NS: &str = "notes";
const EMPTY_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn send(relay: &Relay, method: &str, path: &str, call: Option<&[u8]>, body: &[u8]) -> (u16, Value) {
    let mut h = vec![("Content-Type".to_string(), "application/json".to_string())];
    if let Some(c) = call {
        h.push(("Authorization".to_string(), format!("Colophon {}", URL_SAFE_NO_PAD.encode(c))));
    }
    let (s, _, b) = http(relay.port, method, path, &h, body);
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn fresh_head(relay: &Relay, after: &str) -> Vec<u8> {
    use base64::engine::general_purpose::STANDARD;
    let mut head = Vec::new();
    ticks_until("a fresh head", 3, &[relay], || {
        let (s, b) = relay.get("/head");
        s == 200 && {
            let v: Value = serde_json::from_slice(&b).unwrap();
            let h: Value = serde_json::from_slice(&STANDARD.decode(v["body"].as_str().unwrap()).unwrap()).unwrap();
            head = b;
            h["issued"].as_str().unwrap() >= after
        }
    });
    head
}
fn take_head(f: &mut Fixture, head: Vec<u8>, now: i64) {
    f.account.advance(now).unwrap();
    let incoming = colophon_core::v05::account::Incoming {
        objects: colophon_core::v05::history::Objects { heads: vec![head], ..Default::default() },
        records: vec![],
    };
    f.account.merge(incoming, now).unwrap();
}

#[test]
fn the_inbox_over_the_relay() {
    if prerequisites().is_none() {
        return;
    }
    let ka = HomeKeys::new(0x77);
    let mut f = create_with(&[NS], "members", 1);
    appoint_homes(&mut f, &[(&ka, BASE_A)]);
    let scratch = Scratch::new("inbox");
    let a = Relay::start_with(&ka, f.account.id().as_str(), BASE_A, scratch.path(), T0 + 1_000, &[], 0, json!({"requestsPerMinute": 0}));
    first_upload(&a, &f, T0 + 1_000);
    a.set_clock(NOW);
    let head = fresh_head(&a, "2026-11-11T11:00:00Z");
    take_head(&mut f, head, NOW);
    let phone = f.host.identity(70);
    let raw = request_for(&f, &f.host, &phone, "iPhone", "device", terms_for(&[(NS, "write")]), NOW - 1_000).raw;
    let (s, posted) = send(&a, "POST", &a.url("/requests"), None, &raw);
    assert_eq!(s, 201, "{posted}");
    assert_eq!(posted["state"], "waiting");
    assert_eq!(send(&a, "POST", &a.url("/requests"), None, &raw).0, 200);
    let (s, mine) = send(&a, "GET", &a.url(&format!("/requests/{phone}")), None, &[]);
    assert_eq!((s, mine["state"].clone()), (200, json!("waiting")));
    // Listing needs a call by a key of the library.
    assert_eq!(send(&a, "GET", &a.url("/requests"), None, &[]).0, 401);
    let stranger = f.host.identity(71);
    let args = json!({"method": "GET", "path": "/requests", "body": EMPTY_SHA});
    let bad = call_as(&f.host, &f.account, "member", &stranger, BASE_A, "colophon.home.read", args.clone(), NOW, fresh_request_id());
    assert_eq!(send(&a, "GET", &a.url("/requests"), Some(&bad), &[]).0, 403);
    let d = f.d.clone();
    let c = call_as(&f.host, &f.account, "controller", &d, BASE_A, "colophon.home.read", args, NOW, fresh_request_id());
    let (s, list) = send(&a, "GET", &a.url("/requests"), Some(&c), &[]);
    assert_eq!(s, 200, "{list}");
    assert_eq!(list["requests"][0]["id"], json!(phone));
    let path = format!("/requests/{phone}/decline");
    let args = json!({"method": "POST", "path": path, "body": EMPTY_SHA});
    let c = call_as(&f.host, &f.account, "controller", &d, BASE_A, "colophon.home.read", args, NOW, fresh_request_id());
    let (s, declined) = send(&a, "POST", &a.url(&path), Some(&c), &[]);
    assert_eq!((s, declined["state"].clone()), (200, json!("declined")), "{declined}");
    let (_, mine) = send(&a, "GET", &a.url(&format!("/requests/{phone}")), None, &[]);
    assert_eq!(mine["declinedMs"], NOW);
    // A request for another library is refused, by name.
    let other = create_with(&["listening.podcasts", NS], "members", 1);
    let foreign = request_for(&other, &f.host, &phone, "iPhone", "device", terms_for(&[(NS, "write")]), NOW).raw;
    let (s, r) = send(&a, "POST", &a.url("/requests"), None, &foreign);
    assert_eq!((s, r["result"].clone()), (403, json!("otherLibrary")));

    // The meeting place.
    let id = colophon_core::v05::inbox::meeting_id("K7Q4MP2X").unwrap();
    let m = format!("/v1/meetings/{id}");
    assert_eq!(send(&a, "PUT", &m, None, br#"{"label":"iPhone"}"#).0, 201);
    assert_eq!(send(&a, "PUT", &m, None, br#"{"label":"iPhone"}"#).0, 409);
    let answer = json!({"account": f.account.id().as_str(), "home": format!("{BASE_A}/v1/libraries/home"), "from": "iPad"});
    assert_eq!(send(&a, "POST", &format!("{m}/answer"), None, answer.to_string().as_bytes()).0, 200);
    assert_eq!(send(&a, "POST", &format!("{m}/answer"), None, answer.to_string().as_bytes()).0, 409);
    let other_phone = f.host.identity(72);
    let raw = request_for(&f, &f.host, &other_phone, "iPhone", "device", terms_for(&[(NS, "write")]), NOW).raw;
    assert_eq!(send(&a, "POST", &format!("{m}/request"), None, &raw).0, 200);
    let (s, read) = send(&a, "GET", &m, None, &[]);
    assert_eq!((s, read["answer"]["from"].clone()), (200, json!("iPad")));
    assert!(read["request"].is_string());
    assert_eq!(send(&a, "DELETE", &m, None, &[]).0, 204);
    assert_eq!(send(&a, "GET", &m, None, &[]).0, 404);
    assert_eq!(send(&a, "PUT", &m, None, br#"{"label":"iPhone"}"#).0, 201);
    assert_eq!(send(&a, "POST", &format!("{m}/close"), None, &[]).0, 204);
    assert_eq!(send(&a, "GET", &m, None, &[]).0, 404);
}
