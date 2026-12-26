//! `examples/agent-area` as Colophon runs it with `--through`: one JSON message a line. It needs `bun`, so it runs only
//! when asked: `cargo test -p colophon-cli --test agent_area_example -- --ignored`.
#![allow(clippy::unwrap_used)]

use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

fn example() -> Command {
    let mut c = Command::new("bun");
    c.arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/agent-area/server.mjs")).env("AGENT_AREA_COLOPHON", env!("CARGO_BIN_EXE_colophon")).env("COLOPHON_THROUGH", "1");
    c
}

/// The answers to some messages, in order. `propose` is whether the chat app may suggest.
fn answers(propose: bool, messages: &[(&str, Value)]) -> Vec<Value> {
    let mut child = example().stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut to = child.stdin.take().unwrap();
    for (id, (method, params)) in messages.iter().enumerate() {
        let mut params = params.clone();
        params["_meta"] = json!({"colophon/caller": {"pairing": "p", "name": "Chat", "allowed": {"propose": propose}}});
        writeln!(to, "{}", json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})).unwrap();
    }
    drop(to);
    let out = child.wait_with_output().unwrap();
    let lines: Vec<Value> = String::from_utf8(out.stdout).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), messages.len());
    lines
}

#[test]
#[ignore = "needs bun: see the file's header"]
fn the_example_keeps_the_persons_controls_from_the_agent() {
    let call = |name: &str, input: Value| ("tools/call", json!({"name": format!("links__{name}"), "arguments": input}));
    let messages = [
        ("tools/list", json!({})),
        ("resources/read", json!({"uri": "ui://links/card.html"})),
        call("add_link", json!({"url": "https://example.com/a"})),
        call("show_links", json!({"links": [{"url": "https://example.com/tides", "title": "How tides work"}]})),
        call("add_link", json!({"url": "https://example.com/rain", "title": "Smell of rain"})),
        call("add_link", json!({"url": "javascript:alert(1)"})),
        call("tick_link", json!({"link": "l1", "on": false})),
        call("send", json!({})),
        call("save", json!({})),
        call("look", json!({})),
    ];
    let a = answers(true, &messages);
    let paged: Vec<_> = a[0]["result"]["tools"].as_array().unwrap().iter().filter(|t| t["_meta"]["ui"]["resourceUri"].is_string()).map(|t| &t["name"]).collect();
    assert_eq!(paged, ["links__show_links"]);
    let page = a[1]["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(page.contains("\"live\":true") && !page.contains("/*DATA*/"));
    for refused in [2, 5, 8] {
        assert_eq!(a[refused]["result"]["isError"], true, "{}", a[refused]);
    }
    let names: Vec<_> = a[0]["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["links__show_links", "links__look", "links__add_link", "links__send", "links__tick_link"], "none is the person's");
    // A call through a chat app is never the person's press, whatever the chat app says of it.
    for done in [4, 6, 7, 9] {
        assert_eq!(a[done]["result"]["structuredContent"]["last"]["by"], "agent", "{}", a[done]);
    }
    assert_eq!(a[6]["result"]["structuredContent"]["last"]["control"], "links.tick");
    assert_eq!(a[9]["result"]["structuredContent"]["sent"], 1);
    // A chat app that may not suggest sends nothing.
    let a = answers(false, &messages);
    assert_eq!((&a[7]["result"]["isError"], &a[9]["result"]["structuredContent"]["sent"]), (&json!(true), &json!(0)));

    let alone = String::from_utf8(example().arg("--page").output().unwrap().stdout).unwrap();
    let data = alone.split_once("const data = ").unwrap().1.split_once(";\n").unwrap().0;
    let data: Value = serde_json::from_str(data).unwrap();
    assert_eq!(data["live"], false);
    // The card says what can't be undone before the yes, and only the rest has an Undo after it.
    let yes = &data["yes"];
    assert_eq!((&yes["card"]["items"][2]["lasting"], &yes["card"]["items"][2]["ticked"]), (&json!(true), &json!(false)));
    let all = &yes["ways"]["0,1,2"];
    assert_eq!(all["answer"], json!({"ok": true, "places": ["0", "1", "2"], "lasting": ["2"]}));
    assert_eq!((&all["after"][0]["undo"], &all["after"][2]["undo"], &all["after"][2]["state"]), (&json!(true), &Value::Null, &json!("taken")));
}
