//! A chat app suggests a whole list in one call, against the reference relay, and the owner answers it on another device.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked: see
//! `grants_relay.rs` for the two commands.
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, strs, ORIGIN, TOKEN};

use colophon_cli::args;
use colophon_cli::commands::Reply;
use colophon_cli::error::{CliError, CliResult};
use colophon_cli::mcp::MemberTools;
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::gateway::{Allowed, GatewayCall, Paired};
use colophon_core::v05::engine::exchange::Response;
use serde_json::{json, Value};
use std::cell::Cell;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

const PAIRING: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

fn try_run(root: &Path, port: u16, argv: &[&str]) -> CliResult<Reply> {
    for _ in 0..10 {
        match colophon_cli::commands::run(&mut env(root, port), &args::parse(&strs(argv))?) {
            Err(CliError::Transport { retry_after: Some(s), .. }) => std::thread::sleep(Duration::from_secs(s)),
            r => return r,
        }
    }
    panic!("{argv:?}: the home kept asking to wait");
}

fn run(root: &Path, port: u16, argv: &[&str]) -> Value {
    try_run(root, port, argv).unwrap_or_else(|e| panic!("{argv:?}: {e:?}")).value
}

/// A way to the home that counts, can be slow, and can lose what is sent.
struct Way {
    inner: Box<dyn Transport>,
    sent: Rc<Cell<u32>>,
    slow: Rc<Cell<u64>>,
    /// Requests that still get through.
    left: Rc<Cell<u32>>,
}
impl Transport for Way {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        self.sent.set(self.sent.get() + 1);
        std::thread::sleep(Duration::from_millis(self.slow.get()));
        if self.left.get() == 0 {
            return Err("the line is down".into());
        }
        self.left.set(self.left.get() - 1);
        self.inner.send(req)
    }
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_chat_app_suggests_a_list_in_one_call() {
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-list-{tag}"));
    let relay = start(&tmp.join("relay"));
    let (p, owner, agent) = (relay.port, tmp.join("owner"), tmp.join("agent"));
    let made = run(&owner, p, &["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let account = made["account"].as_str().unwrap().to_string();
    let kinds = tmp.join("kinds.json");
    let text = json!({"type": "string", "max": 40});
    std::fs::write(&kinds, json!([{
        "name": "item", "version": 1, "merge": "fields", "maxBytes": 400, "required": ["name"],
        "fields": {"name": text, "left": {"type": "integer"}},
    }]).to_string()).unwrap();
    for section in ["kitchen", "my.garden"] {
        run(&owner, p, &["namespace", "add", section, "--kinds", kinds.to_str().unwrap()]);
    }
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let asked = run(&agent, p, &["request", "--account", &account, "--home", &home, "--label", "Server", "--propose", "kitchen,my.garden"]);
    run(&owner, p, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    run(&agent, p, &["sync"]);
    run(&owner, p, &["write", "kitchen", "item", r#"{"id":"eggs","name":"Eggs","left":6}"#]);

    let (sent, slow, left) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)), Rc::new(Cell::new(u32::MAX)));
    let mut e = env(&agent, p);
    let inner = std::mem::replace(&mut e.transport, Box::new(Way { inner: env(&agent, p).transport, sent: sent.clone(), slow: slow.clone(), left: left.clone() }));
    drop(inner);
    let session = colophon_cli::host::Session::open(&e, colophon_cli::dir::select_member(&agent, None).unwrap()).unwrap();
    let mut member = MemberTools { env: &mut e, session, synced_ms: None, agent: None, hears: false };
    let mut ask = |propose: bool, method: &str, params: Value| {
        let from = Paired { id: PAIRING.into(), name: "Chat".into(), allowed: Allowed { propose, save: Vec::new() } };
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string().into_bytes();
        colophon_cli::relay::answer_call(&mut member, &GatewayCall { call: 1, from, body }, None).unwrap()["result"].clone()
    };
    let names = |list: Value| -> Vec<String> {
        list["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_owned()).filter(|n| n.ends_with("__suggest")).collect()
    };
    assert_eq!(names(ask(true, "tools/list", json!({}))), ["kitchen__suggest", "my_garden__suggest"]);
    assert!(names(ask(false, "tools/list", json!({}))).is_empty(), "one that only reads has none");
    let mut suggest = |tool: &str, asked: Value| ask(true, "tools/call", json!({"name": tool, "arguments": asked}))["structuredContent"].clone();

    let new = |name: &str| json!({"tool": "item", "input": {"name": name}});
    let cooked = json!({"requestId": "dinner", "title": "Cooked dinner", "groups": [
        {"calls": [
            {"tool": "kitchen__item", "input": {"id": "eggs", "left": 4}, "was": {"left": 6}},
            {"tool": "item", "input": {"id": "rice", "name": "Rice"}, "ifThere": "skip"},
        ]},
        {"calls": [new("Salt")]},
        {"calls": [{"tool": "item", "input": {"id": "eggs", "left": 5}, "was": {"left": 6}}]},
    ]});
    let waiting = || -> Vec<Value> {
        let said = run(&owner, p, &["proposals", "--namespace", "kitchen"]);
        said["proposals"].as_array().unwrap().iter().filter(|r| r["state"] == "pending").cloned().collect()
    };

    // All that is wrong is named at once, and nothing is suggested.
    let wrong = suggest("kitchen__suggest", json!({"requestId": "bad", "groups": [
        {"calls": [new("Pepper")]},
        {"calls": [new("Oil"), {"tool": "item", "input": {"name": 7}}, {"tool": "get", "input": {}}, {"tool": "my.garden__item", "input": {"name": "Fern"}}]},
    ]}));
    assert_eq!(wrong["reason"], "invalidList", "{wrong}");
    let rows: Vec<_> = wrong["wrong"].as_array().unwrap().iter().map(|r| (r["group"].clone(), r["call"].clone(), r["reason"].clone())).collect();
    assert_eq!(rows, [
        (json!(1), json!(1), json!("invalidPayload")),
        (json!(1), json!(2), json!("invalidPayload")),
        (json!(1), json!(3), json!("outOfScope")),
    ], "{wrong}");
    let bare = suggest("kitchen__suggest", json!({"requestId": "bad", "groups": [{"calls": [new("Oil")]}, {"calls": [{"tool": "item", "input": {"name": "Rye"}, "was": null, "ifThere": "skip"}]}]}));
    assert_eq!((&bare["reason"], &bare["wrong"][0]["group"], &bare["wrong"][0]["call"]), (&json!("invalidList"), &json!(1), &json!(0)), "{bare}");
    assert_eq!(suggest("kitchen__suggest", json!({"groups": [{"calls": [new("Oil")]}]}))["reason"], "invalidList", "no request ID");
    assert!(waiting().is_empty());

    // The same request again makes none twice.
    let before = sent.get();
    let first = suggest("kitchen__suggest", cooked.clone());
    let cost = sent.get() - before;
    assert_eq!((&first["ok"], &first["published"], first["groups"].as_array().unwrap().len()), (&json!(true), &json!(true), 3), "{first}");
    assert_eq!(first["groups"][0]["ids"], json!(["eggs", "rice"]));
    assert!(first["groups"][0].get("alike").is_none());
    let salt = first["groups"][1]["ids"][0].as_str().unwrap().to_owned();
    let again = suggest("kitchen__suggest", cooked.clone());
    assert_eq!((&again["list"], &again["groups"]), (&first["list"], &first["groups"]), "the same answer");
    let rows = waiting();
    assert_eq!(rows.len(), 3);
    for (row, group) in rows.iter().zip(first["groups"].as_array().unwrap()) {
        assert_eq!(row["id"], group["proposal"], "in the order of the request");
        assert_eq!(row["chatApp"], json!({"id": PAIRING.replace('-', ""), "callsItself": "Chat"}), "the owner sees it on another device");
    }

    // The same ID with something else, and the same things under another ID.
    let mut other = cooked.clone();
    other["groups"][1]["calls"][0]["input"]["name"] = json!("Pepper");
    let clash = suggest("kitchen__suggest", other);
    assert_eq!((&clash["reason"], &clash["list"], clash["groups"].as_array().unwrap().len()), (&json!("conflict"), &first["list"], 3), "{clash}");
    let alike = suggest("kitchen__suggest", json!({"requestId": "other", "groups": [{"calls": [new("Salt")]}]}));
    assert_eq!(alike["groups"][0]["alike"], first["list"], "{alike}");
    run(&owner, p, &["decline", "--namespace", "kitchen", "--list", alike["list"].as_str().unwrap()]);

    // One yes to the list: what fits is done, in turn, and the rest is named. Its records before are given for an undo.
    let list = first["list"].as_str().unwrap();
    let yes = run(&owner, p, &["accept", "--namespace", "kitchen", "--list", list]);
    assert_eq!(yes["accepted"].as_array().unwrap().len(), 2, "{yes}");
    assert_eq!(yes["accepted"][0]["records"][0]["before"]["value"]["left"], 6, "{yes}");
    assert_eq!((&yes["left"][0]["proposal"], &yes["left"][0]["detail"]), (&first["groups"][2]["proposal"], &json!("was: left")), "{yes}");
    let none = try_run(&owner, p, &["accept", "--namespace", "kitchen", "--list", list]).unwrap();
    assert_eq!((none.exit, &none.value["reason"]), (2, &json!("outdated")), "{:?}", none.value);
    let held = run(&owner, p, &["query", "kitchen__get", "--input", &json!({"kind": "item", "id": salt}).to_string()]);
    assert_eq!(held["result"]["value"]["value"]["name"], "Salt", "the ID in the answer is the record's: {held}");

    // One suggestion alone says who asked, too.
    let one = ask(true, "tools/call", json!({"name": "my_garden__item", "arguments": {"name": "Fern"}}))["structuredContent"].clone();
    assert_eq!(one["result"]["effect"], "proposed", "{one}");
    let said = run(&owner, p, &["proposals", "--namespace", "my.garden"]);
    assert_eq!(said["proposals"][0]["chatApp"]["callsItself"], "Chat", "{said}");

    // The home gets one request for each group and no more for its calls, and 200 calls end in the time a message has, also far away.
    let mut suggest = |tool: &str, asked: Value| ask(true, "tools/call", json!({"name": tool, "arguments": asked}))["structuredContent"].clone();
    let many: Vec<Value> = (0..50).map(|g| json!({"calls": (0..4).map(|n| new(&format!("Thing {g} {n}"))).collect::<Vec<_>>()})).collect();
    let many = json!({"requestId": "many", "groups": many});
    slow.set(100);
    let (before, began) = (sent.get(), Instant::now());
    let full = suggest("kitchen__suggest", many.clone());
    let (took, asked) = (began.elapsed(), sent.get() - before);
    eprintln!("200 calls: {took:?}, {asked} requests (3 groups: {cost})");
    assert_eq!((&full["published"], full["groups"].as_array().unwrap().len()), (&json!(true), 50), "{full}");
    assert!(asked <= cost + 47, "{asked} requests, and {cost} for three groups");
    assert!(took < Duration::from_secs(20), "{took:?}");
    let (before, began) = (sent.get(), Instant::now());
    assert_eq!(suggest("kitchen__suggest", many)["groups"], full["groups"]);
    let asked = sent.get() - before;
    eprintln!("again: {:?}, {asked} requests", began.elapsed());
    assert!(asked < cost, "{asked} requests when nothing is left to send");
    slow.set(0);

    // Stopped between two groups, and the server ended: what was made stands, and the same request makes the rest.
    let three = json!({"requestId": "cut", "groups": [{"calls": [new("Leek")]}, {"calls": [new("Kale")]}, {"calls": [new("Beet")]}]});
    let offered = |s: &colophon_cli::host::Session| colophon_core::gateway::mcp::pairing_tools(&s.tools(), true, Some(&["kitchen".to_owned()]));
    let app = colophon_core::v05::suggest::ChatApp { pairing: PAIRING, name: Some("Chat") };
    let mut full_names = three.clone();
    for group in full_names["groups"].as_array_mut().unwrap() {
        group["calls"][0]["tool"] = json!("kitchen__item");
    }
    let mut turns = 0;
    let mut once = || {
        turns += 1;
        turns < 2
    };
    let tools = offered(&member.session);
    assert_eq!(member.session.suggest_list(&app, &full_names, &tools, &mut || false).unwrap_err().reason(), "unfinished", "nothing was made");
    let (cut, there) = member.session.suggest_list(&app, &full_names, &tools, &mut once).unwrap();
    assert_eq!((&cut["ok"], &cut["reason"], there), (&json!(false), &json!("unfinished"), true), "{cut}");
    assert!(cut["groups"][0]["proposal"].is_string() && cut["groups"][1]["proposal"].is_null(), "{cut}");
    drop(member);
    let session = colophon_cli::host::Session::open(&e, colophon_cli::dir::select_member(&agent, None).unwrap()).unwrap();
    let mut member = MemberTools { env: &mut e, session, synced_ms: None, agent: None, hears: false };
    let mut ask = |propose: bool, method: &str, params: Value| {
        let from = Paired { id: PAIRING.into(), name: "Chat".into(), allowed: Allowed { propose, save: Vec::new() } };
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string().into_bytes();
        colophon_cli::relay::answer_call(&mut member, &GatewayCall { call: 1, from, body }, None).unwrap()["result"].clone()
    };
    let mut suggest = |tool: &str, asked: Value| ask(true, "tools/call", json!({"name": tool, "arguments": asked}))["structuredContent"].clone();
    let rest = suggest("kitchen__suggest", three);
    assert_eq!((&rest["published"], &rest["groups"][0]["proposal"]), (&json!(true), &cut["groups"][0]["proposal"]), "{rest}");
    assert_eq!(waiting().iter().filter(|r| r["payload"]["list"]["id"] == rest["list"]).count(), 3);

    // Signed, and then the line went down: the next time only what is missing is done, and nothing twice.
    let late = json!({"requestId": "late", "groups": [{"calls": [new("Tea")]}, {"calls": [new("Milk")]}]});
    let before = sent.get();
    suggest("kitchen__suggest", json!({"requestId": "probe", "groups": [{"calls": [new("Probe")]}]}));
    let whole = sent.get() - before;
    let mut kept = None;
    for through in (1..whole).rev() {
        left.set(through);
        let cut = suggest("kitchen__suggest", late.clone());
        if cut["published"] == false {
            kept = Some(cut);
            break;
        }
    }
    left.set(u32::MAX);
    let cut = kept.expect("one of them fell between signing and the home");
    assert_eq!((&cut["ok"], cut["sync"].is_object()), (&json!(true), true), "{cut}");
    let done = suggest("kitchen__suggest", late);
    assert_eq!((&done["published"], &done["groups"]), (&json!(true), &cut["groups"]), "{done}");
    let there = waiting();
    let of = |list: &Value| there.iter().filter(|r| &r["payload"]["list"]["id"] == list).count();
    assert_eq!((of(&done["list"]), of(&full["list"])), (2, 50));
    assert_eq!(suggest("kitchen__suggest", json!({"requestId": "wide", "groups": vec![json!({"calls": vec![new("X"); 4]}); 51]}))["reason"], "invalidList", "204 calls");
}
