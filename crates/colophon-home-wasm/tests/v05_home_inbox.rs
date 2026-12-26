//! The inbox of join requests, through the home module as the relay drives it: a device posts
//! its own signed request openly and reads only its own answer; the waiting requests are listed,
//! and declined, only by the library's own keys and devices, each by its own key; a "Don't
//! Allow" reaches the asking device and survives the same request sent again.
#![allow(clippy::unwrap_used, dead_code)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;
mod support_relay;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use colophon_core::v05::calls::home_call_args;
use colophon_core::v05::encoding::digest;
use colophon_home_wasm::handle;
use serde_json::{json, Value};
use support::*;
use support_relay::{appoint_homes, call_as, create_with, entries_json, fresh_request_id, HomeKeys, BASE_A};

const NOW: i64 = T0 + 3 * HOUR;
const NS: &str = "notes";
const READ: &str = "colophon.home.read";

fn call(req: Value) -> Value {
    let v: Value = serde_json::from_slice(&handle(req.to_string().as_bytes())).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    v
}
fn b(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

struct Library {
    f: Fixture,
    state: String,
    inbox: Option<String>,
    device: String,
    app: String,
    stranger: String,
}

fn library() -> Library {
    let mut f = create_with(&[NS], "members", 1);
    let device = f.host.identity(51);
    let app = f.host.identity(52);
    let stranger = f.host.identity(53);
    let terms = terms_for(&[(NS, "write")]);
    admit(&mut f, &device, "iPad", "device", terms.clone(), terms.clone());
    admit(&mut f, &app, "Notes app", "app", terms.clone(), terms);
    let keys = HomeKeys::new(0x77);
    appoint_homes(&mut f, &[(&keys, BASE_A)]);
    let mut state = call(json!({"op": "init", "home": keys.id, "account": f.account.id().as_str()}))["state"]
        .as_str()
        .unwrap()
        .to_string();
    let entries: Vec<Value> = entries_json(&f).into_iter().map(|(_, e)| e).collect();
    let body = json!({"from": 1, "entries": entries, "receipts": []}).to_string();
    let r = call(json!({"op": "post_authority", "state": state, "now": NOW, "body": b(body.as_bytes())}));
    assert_eq!(r["appointed"], true, "{r}");
    state = r["state"].as_str().unwrap().to_string();
    // A fresh head, so calls are judged at a current history.
    let r = call(json!({"op": "head_request", "state": state, "now": NOW}));
    if let Some(s) = r["state"].as_str() { state = s.to_string(); }
    if let Some(s) = r["sign"].as_object() {
        let sig = keys.sign(&STANDARD.decode(s["body"].as_str().unwrap()).unwrap()).signature;
        let f2 = call(json!({"op": "finish_head", "state": state, "now": NOW, "seq": s["seq"], "digest": s["digest"],
                             "issued": s["issued"], "signature": b(&sig)}));
        state = f2["state"].as_str().unwrap().to_string();
    }
    Library { f, state, inbox: None, device, app, stranger }
}

impl Library {
    fn inbox(&mut self, mut req: Value) -> Value {
        req["op"] = json!("inbox");
        req["state"] = json!(self.state);
        req["inbox"] = json!(self.inbox);
        let r = call(req);
        if let Some(i) = r["inbox"].as_str() { self.inbox = Some(i.to_string()); }
        r
    }
    /// The module's `access` decision for `method path` with a call by `kind:id` (or none).
    fn access(&self, method: &str, rest: Option<&str>, signer: Option<(&str, &str)>) -> Value {
        let path = match rest { Some(r) => format!("/requests/{r}"), None => "/requests".into() };
        let credential = signer.map(|(kind, id)| {
            let args = home_call_args(method, &path, &digest(b""));
            json!(b(&call_as(&self.f.host, &self.f.account, kind, id, BASE_A, READ, args, NOW, fresh_request_id())))
        });
        call(json!({"op": "access", "state": self.state, "now": NOW, "base": BASE_A, "method": method,
                    "section": "requests", "rest": rest, "path": path, "bodySha256": digest(b""),
                    "call": credential}))
    }
    fn asking(&mut self, n: u8, created: i64) -> (String, Vec<u8>) {
        let id = self.f.host.identity(n);
        let raw = request_for(&self.f, &self.f.host, &id, "iPhone", "device", terms_for(&[(NS, "write")]), created).raw;
        (id, raw)
    }
}

#[test]
fn a_device_posts_its_request_and_only_the_librarys_keys_and_devices_list_it() {
    let mut l = library();
    let (id, raw) = l.asking(60, NOW - 1_000);
    // Posting and reading one's own answer are open: the envelope proves itself.
    assert_eq!(l.access("POST", None, None)["allowed"], true);
    assert_eq!(l.access("GET", Some(&id), None)["allowed"], true);
    let r = l.inbox(json!({"action": "post", "caller": "192.0.2.1", "now": NOW, "body": b(&raw)}));
    assert_eq!(r["allowed"], true, "{r}");
    assert_eq!(r["id"], json!(id));
    assert_eq!(r["status"]["state"], "waiting");
    // Listing needs a call.
    assert_eq!(l.access("GET", None, None)["status"], 401);
    // The library's key and a device of the library may list; an app let in to write may not, nor
    // a key the library does not name.
    let d = l.f.d.clone();
    assert_eq!(l.access("GET", None, Some(("controller", &d)))["allowed"], true);
    let device = l.device.clone();
    assert_eq!(l.access("GET", None, Some(("member", &device)))["allowed"], true);
    let app = l.app.clone();
    assert_eq!(l.access("GET", None, Some(("member", &app)))["result"], "refused:outOfScope");
    let stranger = l.stranger.clone();
    assert_eq!(l.access("GET", None, Some(("member", &stranger)))["allowed"], false);
    // The asking device itself is no member: it can't list, and can't decline its rivals.
    assert_eq!(l.access("POST", Some(&format!("{id}/decline")), Some(("member", &id)))["allowed"], false);
    let listed = l.inbox(json!({"action": "list", "now": NOW}));
    assert_eq!(listed["requests"].as_array().unwrap().len(), 1);
    assert_eq!(listed["requests"][0]["request"], json!(b(&raw)));
}

#[test]
fn dont_allow_reaches_the_asking_device_and_is_not_undone_by_a_replay() {
    let mut l = library();
    let (id, raw) = l.asking(61, NOW - 1_000);
    l.inbox(json!({"action": "post", "caller": "192.0.2.1", "now": NOW, "body": b(&raw)}));
    let device = l.device.clone();
    assert_eq!(l.access("POST", Some(&format!("{id}/decline")), Some(("member", &device)))["allowed"], true);
    let r = l.inbox(json!({"action": "decline", "now": NOW + 5, "id": id}));
    assert_eq!(r["status"]["state"], "declined");
    // The asking device reads it, with the date.
    let status = l.inbox(json!({"action": "status", "now": NOW + 10, "id": id}));
    assert_eq!(status["status"]["declinedMs"], NOW + 5);
    // The same request again changes nothing; it is no longer listed as waiting.
    let again = l.inbox(json!({"action": "post", "caller": "192.0.2.1", "now": NOW + 20, "body": b(&raw)}));
    assert_eq!(again["status"]["state"], "declined");
    assert_eq!(l.inbox(json!({"action": "list", "now": NOW + 20}))["requests"], json!([]));
    // A week after it was made, it is gone.
    let gone = l.inbox(json!({"action": "status", "now": NOW - 1_000 + 7 * 24 * HOUR, "id": id}));
    assert_eq!(gone["status"], 404);
}

#[test]
fn the_inbox_takes_an_app_request_and_refuses_another_librarys_and_an_agents() {
    let mut l = library();
    let other = create_with(&["listening.podcasts", NS], "members", 1);
    assert_ne!(other.account.id(), l.f.account.id());
    let mut host = std::mem::replace(&mut l.f.host, Host::new());
    let id = host.identity(62);
    let foreign = request_for(&other, &host, &id, "iPhone", "device", terms_for(&[(NS, "write")]), NOW).raw;
    let agent = request_for(&l.f, &host, &id, "Agent", "agent", terms_for(&[(NS, "read")]), NOW).raw;
    let app = request_for(&l.f, &host, &id, "Notes on the web", "app", terms_for(&[(NS, "write")]), NOW).raw;
    l.f.host = host;
    let r = l.inbox(json!({"action": "post", "caller": "192.0.2.1", "now": NOW, "body": b(&foreign)}));
    assert_eq!((r["status"].clone(), r["result"].clone()), (json!(403), json!("otherLibrary")));
    let r = l.inbox(json!({"action": "post", "caller": "192.0.2.1", "now": NOW, "body": b(&agent)}));
    assert_eq!(r["result"], "notADevice");
    assert!(l.inbox.is_none());
    // A browser asks as an app: its request waits, is listed, and hears a decline.
    let r = l.inbox(json!({"action": "post", "caller": "192.0.2.1", "now": NOW, "body": b(&app)}));
    assert_eq!(r["status"]["endsMs"], NOW + 7 * 24 * HOUR);
    assert_eq!(l.inbox(json!({"action": "list", "now": NOW}))["requests"][0]["id"], json!(id));
    l.inbox(json!({"action": "decline", "now": NOW + 5, "id": id}));
    assert_eq!(l.inbox(json!({"action": "status", "now": NOW + 6, "id": id}))["status"]["state"], "declined");
}

#[test]
fn a_device_let_in_leaves_the_inbox() {
    let mut l = library();
    let (id, raw) = l.asking(63, NOW - 1_000);
    l.inbox(json!({"action": "post", "caller": "192.0.2.1", "now": NOW, "body": b(&raw)}));
    // The listed request is one the library's own devices let in with an ordinary grant; once it
    // is a member, the inbox forgets it. (Here: the request of a device already admitted.)
    let device = l.device.clone();
    let held = request_for(&l.f, &l.f.host, &device, "iPad", "device", terms_for(&[(NS, "write")]), NOW).raw;
    l.inbox(json!({"action": "post", "caller": "192.0.2.1", "now": NOW, "body": b(&held)}));
    let listed = l.inbox(json!({"action": "list", "now": NOW}));
    let ids: Vec<&str> = listed["requests"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![id.as_str()]);
}

#[test]
fn meetings_go_through_the_module() {
    let id = colophon_core::v05::inbox::meeting_id("K7Q4-MP2X").unwrap();
    let r = call(json!({"op": "meeting", "action": "open", "now": NOW, "id": id, "label": "iPhone", "caller": "192.0.2.1"}));
    let meetings = r["meetings"].as_str().unwrap().to_string();
    let again = call(json!({"op": "meeting", "action": "open", "now": NOW, "id": id, "label": "iPhone", "caller": "192.0.2.1", "meetings": meetings}));
    assert_eq!(again["status"], 409);
    let read = call(json!({"op": "meeting", "action": "read", "now": NOW, "id": id, "meetings": meetings}));
    assert_eq!(read["meeting"]["label"], "iPhone");
    assert!(read.get("meetings").is_none());
    let missing = call(json!({"op": "meeting", "action": "read", "now": NOW, "id": "0".repeat(64), "meetings": meetings}));
    assert_eq!(missing["status"], 404);
}
