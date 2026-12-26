//! `colophon sync --watch` as its own process against the reference relay: it hears of a change at once, lets other
//! commands run beside it, asks on a timer where the stream doesn't get through, and ends when its access does.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked (see grants_relay.rs).
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{start_at, Relay, TOKEN};

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

/// What the program's test build calls the home behind `COLOPHON_TEST_HOME_PORT`.
const HOME: &str = "https://home.test";

fn colophon(root: &Path, port: u16, argv: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_colophon"));
    c.arg("--dir").arg(root).args(argv).env("COLOPHON_TEST_HOME_PORT", port.to_string()).env("COLOPHON_PROVISION_TOKEN", TOKEN);
    c.stdin(Stdio::null());
    c
}

struct Garden {
    relay: Relay,
    owner: PathBuf,
    agent: PathBuf,
    tmp: PathBuf,
}

impl Garden {
    fn run(&self, root: &Path, argv: &[&str]) -> Value {
        let out = colophon(root, self.relay.port, argv).output().unwrap();
        assert!(out.status.success(), "{argv:?}: {out:?}");
        serde_json::from_slice(&out.stdout).unwrap_or_else(|_| json!(String::from_utf8(out.stdout).unwrap().trim()))
    }
    fn plant(&self, root: &Path, id: &str) {
        self.run(root, &["write", "garden", "plant", &json!({"id": id, "name": "Fern"}).to_string()]);
    }
}

impl Drop for Garden {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

/// A library with one section, and an agent that writes it.
fn garden() -> Garden {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-watch-{tag}"));
    let g = Garden { relay: start_at(&tmp.join("relay"), HOME, None), owner: tmp.join("owner"), agent: tmp.join("agent"), tmp };
    let made = g.run(&g.owner, &["create", "--home", HOME, "--namespaces", "notes"]);
    let account = made["account"].as_str().unwrap();
    let kinds = format!("{}/tests/agent/app.kinds.json", env!("CARGO_MANIFEST_DIR"));
    g.run(&g.owner, &["namespace", "add", "garden", "--kinds", &kinds]);
    let home = format!("{HOME}/v1/libraries/{account}");
    let ask = ["--json", "request", "--account", account, "--home", &home, "--label", "Helper", "--read", "garden", "--write", "garden"];
    let asked = g.run(&g.agent, &ask);
    g.run(&g.owner, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    g.run(&g.agent, &["sync"]);
    g
}

/// A running watch, its lines and what it says to a person.
struct Watch {
    child: Child,
    lines: Receiver<String>,
    said: Receiver<String>,
}

impl Watch {
    fn start(root: &Path, port: u16, every: &str) -> Self {
        let mut child = colophon(root, port, &["sync", "--watch", "--every", every]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        fn each(from: impl Read + Send + 'static) -> Receiver<String> {
            let (to, lines) = channel();
            std::thread::spawn(move || BufReader::new(from).lines().map_while(Result::ok).try_for_each(|l| to.send(l)));
            lines
        }
        let (lines, said) = (each(child.stdout.take().unwrap()), each(child.stderr.take().unwrap()));
        Self { child, lines, said }
    }
    fn line(&self, within: u64) -> Value {
        serde_json::from_str(&self.lines.recv_timeout(Duration::from_secs(within)).unwrap()).unwrap()
    }
    fn says(&self, words: &str) {
        let until = Instant::now() + Duration::from_secs(20);
        while !self.said.recv_timeout(until.saturating_duration_since(Instant::now())).unwrap().contains(words) {}
    }
    fn quiet(&self, ms: u64) {
        let line = self.lines.recv_timeout(Duration::from_millis(ms));
        assert!(line.is_err(), "nothing came from elsewhere: {line:?}");
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_change_is_heard_at_once_and_other_commands_run_beside_it() {
    let g = garden();
    // The timer comes only every hour, so whatever is heard came by the stream.
    let mut watch = Watch::start(&g.agent, g.relay.port, "1h");
    watch.says("says when something changes");
    watch.quiet(1_500);
    g.plant(&g.owner, "p1");
    let line = watch.line(5);
    assert_eq!((&line["changed"], &line["stream"]), (&json!(["garden"]), &json!(true)), "{line}");
    assert!(line["at"].is_string());

    // What it writes itself is no news to it.
    g.plant(&g.agent, "mine");
    watch.quiet(2_500);

    // Its other commands never find the member taken, however much comes in, and nothing they fetch themselves is lost.
    std::thread::scope(|scope| {
        let owner = scope.spawn(|| (0..6).for_each(|n| g.plant(&g.owner, &format!("q{n}"))));
        while !owner.is_finished() {
            g.run(&g.agent, &["query", "garden__list", "--input", r#"{"kind": "plant"}"#]);
        }
    });
    assert_eq!(watch.line(5)["changed"], json!(["garden"]));
    while watch.lines.recv_timeout(Duration::from_secs(2)).is_ok() {}
    let all = g.run(&g.agent, &["query", "garden__list", "--no-sync", "--input", r#"{"kind": "plant"}"#]);
    assert_eq!(all["result"]["value"]["items"].as_array().unwrap().len(), 8, "{all}");

    // The person ends its access.
    let status = g.run(&g.agent, &["status"]);
    g.run(&g.owner, &["revoke", status["members"][0]["memberId"].as_str().unwrap()]);
    let until = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = watch.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < until, "it goes on without access");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(3));
    let last = watch.line(1);
    assert_eq!((&last["ok"], &last["reason"]), (&json!(false), &json!("notGranted")), "{last}");
}

/// Passes everything on to `port`, but no stream.
fn without_stream(port: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mine = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for from in listener.incoming().map_while(Result::ok) {
            std::thread::spawn(move || {
                let mut from = from;
                let mut first = [0; 4096];
                let n = from.read(&mut first).unwrap_or(0);
                let line = String::from_utf8_lossy(&first[..n]).lines().next().unwrap_or_default().to_string();
                if line.starts_with("GET ") && line.contains("/stream?") {
                    let _ = from.write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                    return;
                }
                let mut to = TcpStream::connect(("127.0.0.1", port)).unwrap();
                let _ = to.write_all(&first[..n]);
                let (mut back, mut answer) = (from.try_clone().unwrap(), to.try_clone().unwrap());
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut answer, &mut back);
                    let _ = back.shutdown(std::net::Shutdown::Both);
                });
                let _ = std::io::copy(&mut from, &mut to);
                let _ = to.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    mine
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn without_a_stream_it_asks_on_a_timer_and_says_so() {
    let g = garden();
    let watch = Watch::start(&g.agent, without_stream(g.relay.port), "5s");
    watch.says("asking every 5 s");
    g.plant(&g.owner, "p1");
    let line = watch.line(8);
    assert_eq!((&line["changed"], &line["stream"]), (&json!(["garden"]), &json!(false)), "{line}");
    let bad = colophon(&g.agent, g.relay.port, &["sync", "--watch", "--every", "1s"]).output().unwrap();
    assert_eq!(bad.status.code(), Some(1));
}
