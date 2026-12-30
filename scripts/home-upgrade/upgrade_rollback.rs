//! One home data directory served by an older relay and module, then by this tree's, then by the
//! older ones again, then by this tree's again. The client is the older tree's engine throughout,
//! so the journey also shows that older clients keep syncing against the newer home.
//!
//! This file is not part of any crate here. `scripts/test-home-upgrade.sh` copies it into a
//! temporary copy of the older tree (v0.7.0 by default), where it compiles against that tree's
//! engine and relay test support. OLD_RELAY / OLD_WASM and NEW_RELAY / NEW_WASM name the two
//! builds; UPGRADE_HISTORY is the account's history policy ("members" or "public").
#![allow(clippy::unwrap_used, clippy::too_many_arguments, clippy::cloned_ref_to_slice_refs, dead_code)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;
mod support_relay;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use colophon_core::model::Outcome;
use colophon_core::v05::account::Change;
use colophon_core::v05::engine::Engine;
use colophon_core::v05::write::authority::TransitionRule;
use serde_json::{json, Value};
use sha2::Digest as _;
use support::*;
use support_relay::*;

const NOW: i64 = T0 + 3 * HOUR;
const NS: &str = "listening.podcasts";

fn use_build(which: &str) {
    std::env::set_var("COLOPHON_RELAY_SCRIPT", std::env::var(format!("{which}_RELAY")).unwrap());
    std::env::set_var("COLOPHON_HOME_WASM", std::env::var(format!("{which}_WASM")).unwrap());
}
fn hexd(b: &[u8]) -> String {
    sha2::Sha256::digest(b).iter().map(|b| format!("{b:02x}")).collect()
}
/// Every file under the slot, with its size and SHA-256 (records summarised as a count).
fn slot_files(dir: &std::path::Path) -> Vec<String> {
    fn walk(d: &std::path::Path, root: &std::path::Path, out: &mut Vec<String>, records: &mut usize) {
        let mut entries: Vec<_> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path()).collect();
        entries.sort();
        for p in entries {
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().to_string();
            if p.is_dir() {
                walk(&p, root, out, records);
            } else if rel.contains("/records/") {
                *records += 1;
            } else {
                let b = std::fs::read(&p).unwrap();
                out.push(format!("{rel} {} bytes sha256:{}", b.len(), &hexd(&b)[..16]));
            }
        }
    }
    let (mut out, mut records) = (Vec::new(), 0);
    walk(&dir.join("data"), &dir.join("data"), &mut out, &mut records);
    out.push(format!("(record files: {records})"));
    out
}
fn show(title: &str, dir: &std::path::Path) {
    println!("--- files: {title}");
    for l in slot_files(dir) {
        println!("    {l}");
    }
}
fn file_hash(dir: &std::path::Path, name: &str) -> Option<String> {
    std::fs::read(dir.join("data/home").join(name)).ok().map(|b| format!("{} bytes sha256:{}", b.len(), hexd(&b)))
}
/// The notices the home keeps, one JSON line each.
fn notice_lines(dir: &std::path::Path) -> Vec<String> {
    let text = std::fs::read_to_string(dir.join("data/home/notices.jsonl")).unwrap_or_default();
    text.lines().map(str::to_string).collect()
}
/// A request with a call by the engine's principal: `purpose` None is the read/write default.
fn called(relay: &Relay, host: &Host, e: &Engine<MemSource>, method: &str, path: &str, body: &[u8], purpose: Option<&str>, now: i64) -> (u16, String) {
    relay.set_clock(now);
    let call = match purpose {
        None => home_call(host, e.account(), &relay.base, method, path, body, now, fresh_request_id()),
        Some(p) => home_call_with(host, e.account(), &relay.base, p, json!({"method": method, "path": path, "body": hexd(body)}), now, fresh_request_id()),
    };
    let mut headers = vec![("Authorization".to_string(), format!("Colophon {}", URL_SAFE_NO_PAD.encode(&call)))];
    if !body.is_empty() {
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
    }
    let (status, _, out) = http(relay.port, method, &relay.url(path), &headers, body);
    (status, String::from_utf8_lossy(&out).to_string())
}
fn q(e: &Engine<MemSource>, name: &str, args: Value) -> Value {
    match e.query(NS, name, args).unwrap() {
        Outcome::Success { value, .. } => value["value"].clone(),
        Outcome::Failure { reason, detail, .. } => panic!("{reason}: {detail}"),
    }
}
fn changes(relay: &Relay, host: &Host, e: &Engine<MemSource>, now: i64) -> usize {
    let (s, b) = called(relay, host, e, "GET", "/changes?limit=1000", b"", None, now);
    assert_eq!(s, 200, "{b}");
    let (status, _, body) = {
        relay.set_clock(now + 1);
        let call = home_call(host, e.account(), &relay.base, "GET", "/changes?limit=1000", b"", now + 1, fresh_request_id());
        http(relay.port, "GET", &relay.url("/changes?limit=1000"), &[("Authorization".to_string(), format!("Colophon {}", URL_SAFE_NO_PAD.encode(&call)))], &[])
    };
    assert_eq!(status, 200);
    serde_json::from_slice::<Value>(&body).unwrap()["entries"].as_array().unwrap().len()
}
/// The kinds of the objects the home lists as pending.
fn pending_kinds(relay: &Relay, host: &Host, e: &Engine<MemSource>, now: i64) -> Vec<String> {
    let (s, b) = called(relay, host, e, "GET", "/pending?after=0&limit=64", b"", None, now);
    assert_eq!(s, 200, "{b}");
    let v: Value = serde_json::from_str(&b).unwrap();
    v["objects"].as_array().unwrap().iter().map(|o| o["kind"].as_str().unwrap_or("?").to_string()).collect()
}
fn short(s: &str) -> String {
    s.chars().take(200).collect()
}
const ROUTE: &[u8] = br#"{"kind":"webhook","address":"https://hooks.example.org/a","reaches":"a test hook"}"#;

#[test]
fn a_home_directory_goes_to_the_newer_home_back_and_forward_again() {
    use_build("OLD");
    let Some(_) = prerequisites() else { panic!("prerequisites") };
    let history = std::env::var("UPGRADE_HISTORY").unwrap_or_else(|_| "members".to_string());
    println!("=== history policy: {history}");
    let keys = HomeKeys::new(0x77);
    let mut f = create_with(&[NS], &history, 1);
    appoint_homes(&mut f, &[(&keys, BASE_A)]);
    let home = keys.id.clone();
    let mut ids = Vec::new();
    for (label, seed) in [("Phone", 31u8), ("Laptop", 32u8)] {
        let id = f.host.identity(seed);
        admit(&mut f, &id, label, "device", terms_for(&[(NS, "write")]), terms_for(&[(NS, "write")]));
        ids.push(id);
    }
    let account = f.account.id().as_str().to_string();
    let scratch = Scratch::new("upgrade");
    let dir = scratch.path().to_path_buf();
    let authority = MemSource::new();
    authority.store_account(&f.account);
    let copy = |a: &MemSource| {
        let s = MemSource::new();
        for p in a.listing() {
            s.put(&p, a.get(&p).unwrap());
        }
        s
    };
    let (phone_src, laptop_src, ctl_src) = (copy(&authority), copy(&authority), copy(&authority));

    // ---- Phase A: the older relay and module.
    println!("=== A: older relay and module, older client");
    let mut relay = Relay::start(&keys, &account, BASE_A, &dir, T0, &[]);
    first_upload(&relay, &f, T0 + 1_000);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let mut phone = member_engine(&f, &host, &phone_src, &ids[0], NOW);
    let mut laptop = member_engine(&f, &host, &laptop_src, &ids[1], NOW);
    engine_write(&mut phone, &mut host, &phone_src, NS, "follow", json!({"id": "show", "url": "https://example.org/feed", "title": "The Show"}));
    engine_write(&mut phone, &mut host, &phone_src, NS, "queue", json!({"episodes": ["e1", "e2"]}));
    let text = "the quick brown fox ".repeat(5_000);
    let blob = engine_blob(&mut phone, &mut host, &phone_src, NS, "text/plain", text.as_bytes(), "transcript:e1", true);
    engine_live(&mut phone, &mut host, &phone_src, json!({"id": "e1", "show": "show", "seconds": 100.0}));
    {
        let mut wire = RealRelay::new(&relay);
        let faults = relay_pass(&mut phone, &phone_src, &home, &mut wire, &host, NOW);
        assert!(faults.is_empty(), "A phone: {faults:?}");
        let faults = relay_pass(&mut laptop, &laptop_src, &home, &mut wire, &host, NOW + 1_000);
        assert!(faults.is_empty(), "A laptop: {faults:?}");
    }
    let queue_a = q(&laptop, "queue", json!({}));
    assert_eq!(queue_a, q(&phone, "queue", json!({})));
    let n_a = changes(&relay, &host, &phone, NOW + 2_000);
    println!("A: both devices synced; change feed entries: {n_a}");
    let old_routes = called(&relay, &host, &phone, "POST", "/routes", ROUTE, None, NOW + 3_000);
    println!("A: POST /routes at the older home -> {} {}", old_routes.0, short(&old_routes.1));
    relay.stop();
    show("after A (older), stopped", &dir);

    // ---- Phase B: the same directory under the newer relay and module.
    println!("=== B: newer relay and module, same directory, older client");
    use_build("NEW");
    let t = NOW + 10_000;
    let mut relay = Relay::start(&keys, &account, BASE_A, &dir, t, &[]);
    assert_eq!(changes(&relay, &host, &phone, t), n_a, "B: the change feed is what the older home left");
    // A device that never synced before reads everything back from the newer home.
    let fresh_src = copy(&authority);
    let mut fresh = member_engine(&f, &host, &fresh_src, &ids[1], t);
    {
        let mut wire = RealRelay::new(&relay);
        let faults = relay_pass(&mut fresh, &fresh_src, &home, &mut wire, &host, t + 1_000);
        assert!(faults.is_empty(), "B fresh read-back: {faults:?}");
        let batch = wire.requests.iter().filter(|r| r.contains("/records/batch")).count();
        println!("B: a fresh older-client device read everything back; requests {} (batch requests: {batch})", wire.requests.len());
    }
    let fresh = member_engine(&f, &host, &fresh_src, &ids[1], t + 1_500);
    assert_eq!(q(&fresh, "queue", json!({})), queue_a, "B: read back the queue written under the older home");
    match fresh.read_blob(NS, &blob.digest).unwrap() {
        colophon_core::blobs::BlobRead::Available(b) => assert_eq!(b, text.as_bytes(), "B: the blob written under the older home"),
        other => panic!("B blob: {other:?}"),
    }
    // Writes through the newer home by older clients, both directions.
    engine_write(&mut laptop, &mut host, &laptop_src, NS, "queue", json!({"episodes": ["e2", "e1", "e3"]}));
    {
        let mut wire = RealRelay::new(&relay);
        let faults = relay_pass(&mut laptop, &laptop_src, &home, &mut wire, &host, t + 2_000);
        assert!(faults.is_empty(), "B laptop write: {faults:?}");
        let faults = relay_pass(&mut phone, &phone_src, &home, &mut wire, &host, t + 3_000);
        assert!(faults.is_empty(), "B phone read: {faults:?}");
    }
    let phone_b = member_engine(&f, &host, &phone_src, &ids[0], t + 3_500);
    let queue_b = q(&phone_b, "queue", json!({}));
    assert_ne!(queue_b, queue_a, "B: the phone sees the laptop's edit made through the newer home");
    println!("B: older clients wrote and read through the newer home with no fault");
    // What only the newer home keeps: a route, a stream ticket call (a replay row of a new purpose), a notice.
    let route = called(&relay, &host, &phone, "POST", "/routes", ROUTE, None, t + 4_000);
    println!("B: POST /routes -> {} {}", route.0, short(&route.1));
    assert!(route.0 == 201 || route.0 == 200, "B route");
    let ticket = called(&relay, &host, &phone, "POST", "/stream/ticket", b"", Some("colophon.home.stream"), t + 5_000);
    println!("B: POST /stream/ticket -> {}", ticket.0);
    assert_eq!(ticket.0, 200, "B ticket: {}", ticket.1);
    let mut ctl = controller_engine(&f, &host, &ctl_src, &f.d.clone(), t + 6_000);
    {
        let mut wire = RealRelay::new(&relay);
        let faults = relay_pass(&mut ctl, &ctl_src, &home, &mut wire, &host, t + 6_500);
        assert!(faults.is_empty(), "B controller catch-up: {faults:?}");
        let action = ctl.account().begin_transition(&Change::policy(json!({"callWindow": 600})), &[f.d.clone()], TransitionRule::Control).unwrap();
        engine_finish(&mut ctl, &host, &ctl_src, action);
        let faults = relay_pass(&mut ctl, &ctl_src, &home, &mut wire, &host, t + 7_000);
        assert!(faults.is_empty(), "B transition: {faults:?}");
    }
    let pending_b = pending_kinds(&relay, &host, &phone, t + 8_000);
    println!("B: pending at the newer home: {pending_b:?}");
    assert!(pending_b.iter().any(|k| k == "transition"), "B: the transition is pending");
    let listed_b = called(&relay, &host, &phone, "GET", "/routes", b"", None, t + 9_000);
    println!("B: GET /routes -> {} {}", listed_b.0, short(&listed_b.1));
    assert_eq!(listed_b.0, 200);
    let n_b = changes(&relay, &host, &phone, t + 9_500);
    relay.stop();
    show("after B (newer), stopped", &dir);
    let (routes_b, notices_b) = (file_hash(&dir, "routes.json"), file_hash(&dir, "notices.jsonl"));
    let notices_b_lines = notice_lines(&dir);
    println!("B: routes.json {routes_b:?}");
    println!("B: notices.jsonl {notices_b:?}");
    assert!(routes_b.is_some() && notices_b.is_some(), "B: the newer home wrote both files");

    // ---- Phase C: rollback. The older relay and module open what the newer ones wrote.
    println!("=== C: rollback to the older relay and module, same directory");
    use_build("OLD");
    let t = NOW + 30_000;
    let mut relay = Relay::start(&keys, &account, BASE_A, &dir, t, &[]);
    println!("C: the older relay started on the directory the newer one wrote");
    let n_c = changes(&relay, &host, &phone, t);
    println!("C: change feed entries {n_c} (the newer home left {n_b})");
    assert_eq!(n_c, n_b, "C: nothing lost from the change feed");
    let back_src = copy(&authority);
    let mut back = member_engine(&f, &host, &back_src, &ids[0], t);
    {
        let mut wire = RealRelay::new(&relay);
        let faults = relay_pass(&mut back, &back_src, &home, &mut wire, &host, t + 1_000);
        assert!(faults.is_empty(), "C fresh read-back: {faults:?}");
    }
    let back = member_engine(&f, &host, &back_src, &ids[0], t + 1_500);
    assert_eq!(q(&back, "queue", json!({})), queue_b, "C: a fresh device reads what was written under the newer home");
    engine_write(&mut phone, &mut host, &phone_src, NS, "queue", json!({"episodes": ["e3"]}));
    {
        let mut wire = RealRelay::new(&relay);
        let faults = relay_pass(&mut phone, &phone_src, &home, &mut wire, &host, t + 2_000);
        assert!(faults.is_empty(), "C phone write: {faults:?}");
        let faults = relay_pass(&mut laptop, &laptop_src, &home, &mut wire, &host, t + 3_000);
        assert!(faults.is_empty(), "C laptop read: {faults:?}");
        let faults = relay_pass(&mut ctl, &ctl_src, &home, &mut wire, &host, t + 3_500);
        assert!(faults.is_empty(), "C controller pass: {faults:?}");
    }
    println!("C: older clients wrote and read through the rolled-back home with no fault");
    let pending_c = pending_kinds(&relay, &host, &phone, t + 4_000);
    println!("C: pending at the older home: {pending_c:?}");
    assert!(pending_c.iter().any(|k| k == "transition"), "C: the transition submitted under the newer home is still pending");
    let routes_c = called(&relay, &host, &phone, "GET", "/routes", b"", None, t + 5_000);
    let ticket_c = called(&relay, &host, &phone, "POST", "/stream/ticket", b"", Some("colophon.home.stream"), t + 6_000);
    println!("C: GET /routes at the older home -> {}; POST /stream/ticket -> {}", routes_c.0, ticket_c.0);
    // A home from before 0.6 has neither route.
    let served = if old_routes.0 == 404 { 404 } else { 200 };
    assert_eq!((routes_c.0, ticket_c.0), (served, served), "C: the older home answers as it did before the upgrade");
    let n_c2 = changes(&relay, &host, &phone, t + 7_000);
    relay.stop();
    show("after C (older again), stopped", &dir);
    assert_eq!(file_hash(&dir, "routes.json"), routes_b, "C: the older home left routes.json as it was");
    // An older home that keeps notices of its own may add to the file; what was there stays.
    let notices_c = notice_lines(&dir);
    if served == 404 {
        assert_eq!(notices_c, notices_b_lines, "C: the older home left notices.jsonl as it was");
    }
    assert!(notices_c.starts_with(&notices_b_lines), "C: no notice is lost");
    println!("C: routes.json is byte for byte as the newer home left it; notices {} -> {}", notices_b_lines.len(), notices_c.len());

    // ---- Phase D: forward again.
    println!("=== D: the newer relay and module again, same directory");
    use_build("NEW");
    let t = NOW + 50_000;
    let mut relay = Relay::start(&keys, &account, BASE_A, &dir, t, &[]);
    assert_eq!(changes(&relay, &host, &phone, t), n_c2, "D: the change feed is what the older home left");
    let listed_d = called(&relay, &host, &phone, "GET", "/routes", b"", None, t + 1_000);
    println!("D: GET /routes -> {} {}", listed_d.0, short(&listed_d.1));
    assert_eq!(listed_d, listed_b, "D: the routes registered before the rollback are served again");
    let pending_d = pending_kinds(&relay, &host, &phone, t + 2_000);
    println!("D: pending: {pending_d:?}");
    assert!(pending_d.iter().any(|k| k == "transition"), "D: the transition is still pending");
    {
        let mut wire = RealRelay::new(&relay);
        let faults = relay_pass(&mut laptop, &laptop_src, &home, &mut wire, &host, t + 3_000);
        assert!(faults.is_empty(), "D laptop: {faults:?}");
        let faults = relay_pass(&mut ctl, &ctl_src, &home, &mut wire, &host, t + 4_000);
        assert!(faults.is_empty(), "D controller: {faults:?}");
    }
    let laptop_d = member_engine(&f, &host, &laptop_src, &ids[1], t + 5_000);
    let phone_d = member_engine(&f, &host, &phone_src, &ids[0], t + 5_000);
    assert_eq!(q(&laptop_d, "queue", json!({})), q(&phone_d, "queue", json!({})), "D: both devices agree after all four phases");
    relay.stop();
    show("after D (newer again), stopped", &dir);
    assert_eq!(file_hash(&dir, "routes.json"), routes_b, "D: routes.json");
    assert!(notice_lines(&dir).starts_with(&notices_c), "D: no notice is lost");
    println!("=== done");
}
