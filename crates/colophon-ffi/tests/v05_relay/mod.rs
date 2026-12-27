//! The real relay (`relay/server.js` on Bun, the Rust home module in WebAssembly) as a home for
//! tests through the exports: started on loopback with a temporary data directory and the
//! explicit test clock, one slot provisioned for one account, killed when dropped.
//!
//! No relay here runs a scheduler timer (`COLOPHON_RELAY_TICK_MS` 0): a head read settles a home
//! by itself, and a test runs each scheduler pass it needs with [`Relay::tick`] (the relay's
//! `--test-clock` stdin hook). Protocol time is only the relays' test clocks. The one wait is
//! [`forwarded`]: a pass starts forwarding to the other homes and does not wait for it, so a test
//! that needs a forwarded object polls for it, with a bound.
//!
//! Missing Bun or the module fails the test (it never passes by skipping): build the module with
//! `scripts/test-home.sh`, or `cargo build --target wasm32-unknown-unknown --release -p
//! colophon-home-wasm`, and set `COLOPHON_HOME_WASM` if it is not under `CARGO_TARGET_DIR`.
#![allow(dead_code, clippy::unwrap_used)]
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

/// The relay script and the home module, or a panic naming what is missing.
pub fn prerequisites() -> (PathBuf, PathBuf) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let relay = root.join("relay/server.js");
    let wasm = std::env::var("COLOPHON_HOME_WASM")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::var("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| root.join("target"))
                .join("wasm32-unknown-unknown/release/colophon_home_wasm.wasm")
        });
    assert!(
        Command::new("bun")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success()),
        "Bun is required for the relay journeys"
    );
    assert!(
        wasm.exists(),
        "the home module is required: {} (build it with scripts/test-home.sh)",
        wasm.display()
    );
    (relay, wasm)
}

/// A home key: a P-256 scalar, as the relay's private JWK and as the test's signer.
pub struct HomeKey {
    pub scalar: [u8; 32],
    pub point: Vec<u8>,
}
impl HomeKey {
    pub fn jwk(&self) -> String {
        let e = |b: &[u8]| colophon_core::v05::encoding::encode_base64url(b);
        serde_json::json!({"kty": "EC", "crv": "P-256", "x": e(&self.point[1..33]),
                           "y": e(&self.point[33..65]), "d": e(&self.scalar)})
        .to_string()
    }
}

/// A test directory, removed when dropped.
pub struct Scratch(pub PathBuf);
impl Scratch {
    pub fn new(name: &str) -> Self {
        let d =
            std::env::temp_dir().join(format!("colophon-ffi-relay-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A running relay with one home slot. `base` is the slot's public base (an `https://` name the
/// account's history names); the test maps it to the process.
pub struct Relay {
    child: Child,
    /// The relay's stdin and the rest of its stdout (after the listening line), for `tick`.
    control: Mutex<(ChildStdin, BufReader<ChildStdout>)>,
    pub port: u16,
    pub base: String,
    clock: PathBuf,
    _dir: Scratch,
}
impl Relay {
    /// Start the relay for `account` at `base`, signing with `key`; `peers` maps other homes'
    /// bases to their ports (for forwarding).
    pub fn start(
        key: &HomeKey,
        account: &str,
        base: &str,
        clock_ms: i64,
        peers: &[(&str, u16)],
        name: &str,
    ) -> Self {
        Self::start_on(key, account, base, clock_ms, peers, name, 0)
    }
    /// The same on a chosen port (0: any).
    pub fn start_on(
        key: &HomeKey,
        account: &str,
        base: &str,
        clock_ms: i64,
        peers: &[(&str, u16)],
        name: &str,
        port: u16,
    ) -> Self {
        let (relay, wasm) = prerequisites();
        let dir = Scratch::new(name);
        let clock = dir.0.join("clock");
        std::fs::write(&clock, clock_ms.to_string()).unwrap();
        let resolve: serde_json::Map<String, serde_json::Value> = peers
            .iter()
            .map(|(b, p)| {
                (
                    b.to_string(),
                    serde_json::json!(format!("http://127.0.0.1:{p}/v1/libraries/home")),
                )
            })
            .collect();
        let resolve_file = dir.0.join("resolve.json");
        std::fs::write(
            &resolve_file,
            serde_json::Value::Object(resolve).to_string(),
        )
        .unwrap();
        let mut child = Command::new("bun")
            .arg(relay)
            .arg("--test-clock")
            .env("COLOPHON_RELAY_RESOLVE_FILE", &resolve_file)
            .env("COLOPHON_RELAY_PORT", port.to_string())
            .env("COLOPHON_RELAY_DATA", dir.0.join("data"))
            .env(
                "COLOPHON_RELAY_HOME_SLOTS",
                format!("home={account}@{base}"),
            )
            .env("COLOPHON_HOME_KEY", key.jwk())
            .env("COLOPHON_HOME_WASM", wasm)
            .env("COLOPHON_PEER_ALLOW_PRIVATE", "1")
            .env("COLOPHON_RELAY_CLOCK_FILE", &clock)
            // No scheduler timer: the test runs each pass (`tick`).
            .env("COLOPHON_RELAY_TICK_MS", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).expect("the relay's listening line");
        let port = v["listening"]["port"].as_u64().unwrap() as u16;
        let control = Mutex::new((stdin, stdout));
        Self {
            child,
            control,
            port,
            base: base.trim_end_matches('/').to_string(),
            clock,
            _dir: dir,
        }
    }
    /// Publish peers only after their relays have bound port 0.
    pub fn set_resolve(&self, peers: &[(&str, u16)]) {
        let resolve: serde_json::Map<String, serde_json::Value> = peers
            .iter()
            .map(|(b, p)| {
                (
                    b.to_string(),
                    serde_json::json!(format!("http://127.0.0.1:{p}/v1/libraries/home")),
                )
            })
            .collect();
        let staged = self._dir.0.join("resolve.tmp");
        std::fs::write(&staged, serde_json::Value::Object(resolve).to_string()).unwrap();
        std::fs::rename(staged, self._dir.0.join("resolve.json")).unwrap();
    }
    /// Run one scheduler pass over the home slot (recording entries when due, heads; forwarding
    /// to the other homes is started, not awaited) and return once it is done: the relay answers
    /// `{"ticked":true}` on stdout. Other stdout lines are skipped.
    pub fn tick(&self) {
        let mut guard = self.control.lock().unwrap();
        let (stdin, stdout) = &mut *guard;
        stdin.write_all(b"tick\n").unwrap();
        stdin.flush().unwrap();
        loop {
            let mut line = String::new();
            assert!(
                stdout.read_line(&mut line).unwrap() > 0,
                "the relay exited before it ticked"
            );
            if serde_json::from_str::<serde_json::Value>(&line).ok()
                == Some(serde_json::json!({"ticked": true}))
            {
                return;
            }
        }
    }
    /// GET `rest` (a path under the slot's base) at this relay's current clock: `(status, body)`.
    pub fn get(&self, rest: &str) -> (u16, Vec<u8>) {
        self.request("GET", rest, &[], &[])
    }
    /// The seq the head served at `rest` covers (`/head`, or `/records/heads/{id}.json` for the
    /// head this home holds of another), or `None` when it serves none.
    pub fn head_seq(&self, rest: &str) -> Option<u64> {
        let (status, bytes) = self.get(rest);
        if status != 200 {
            return None;
        }
        let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        let body = colophon_core::v05::encoding::decode_base64(v["body"].as_str()?, 4_096).ok()?;
        serde_json::from_slice::<serde_json::Value>(&body).ok()?["authority"]["seq"].as_u64()
    }
    pub fn set_clock(&self, ms: i64) {
        std::fs::write(&self.clock, ms.to_string()).unwrap();
    }
    /// Send one request for `url` (at this relay's base) and return `(status, body)`.
    pub fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        now_ms: i64,
    ) -> (u16, Vec<u8>) {
        self.set_clock(now_ms);
        let rest = url.strip_prefix(&self.base).expect("a URL at this relay");
        self.request(method, rest, headers, body)
    }
    fn request(
        &self,
        method: &str,
        rest: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let path = format!("/v1/libraries/home{rest}");
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        // Long enough for a machine that runs many relays at once; a relay that hangs still fails.
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(60))).unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).unwrap();
        std::thread::scope(|scope| {
            if !body.is_empty() {
                let mut upload = s.try_clone().unwrap();
                scope.spawn(move || {
                    // An early reply can cut the upload short. The response reader checks
                    // that the reply is complete regardless of how much was sent.
                    let _ = upload.write_all(body);
                });
            }
            let reply = read_response(method, &mut BufReader::new(&s));
            let _ = s.shutdown(Shutdown::Write);
            reply
        })
    }
}

fn read_response(method: &str, response: &mut impl BufRead) -> (u16, Vec<u8>) {
    let mut line = String::new();
    response
        .read_line(&mut line)
        .expect("read HTTP status line");
    let status = line
        .split_ascii_whitespace()
        .nth(1)
        .expect("HTTP status")
        .parse()
        .unwrap();
    let mut length = None;
    loop {
        line.clear();
        response
            .read_line(&mut line)
            .expect("read HTTP response header");
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').expect("HTTP response header");
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse().expect("valid Content-Length"));
        }
    }
    if method == "HEAD" || matches!(status, 204 | 304) {
        return (status, Vec::new());
    }
    let mut body = vec![0; length.expect("the relay frames its response with Content-Length")];
    response
        .read_exact(&mut body)
        .expect("complete HTTP response body");
    (status, body)
}
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
/// One scheduler pass at each of `relays`, then `done`, at most `max` times; no waiting. For what
/// a home's own passes produce (recording entries, heads), not for forwarding between homes.
pub fn ticks_until(what: &str, max: usize, relays: &[Relay], mut done: impl FnMut() -> bool) {
    for _ in 0..max {
        for r in relays {
            r.tick();
        }
        if done() {
            return;
        }
    }
    panic!("{what}: not after {max} scheduler passes");
}

/// Forwarding between homes: each poll runs one pass at each of `relays` (which starts their
/// forwarding and does not wait for it); the wait, bounded, is only for that I/O to finish. What
/// the homes decide is the same however long it takes.
pub fn forwarded(what: &str, relays: &[Relay], mut done: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < end {
        for r in relays {
            r.tick();
        }
        if done() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("timed out waiting for {what}");
}
