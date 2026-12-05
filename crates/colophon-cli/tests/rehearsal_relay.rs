//! The rehearsal against the reference relay itself (`relay/server.js` with the home module),
//! not a simulation: the owner provisions a slot at the token-gated door, appoints the home and
//! makes the first upload; an agent joins with the invite and is approved; the agent's tools are
//! then called over MCP. The HTTPS base the account names is mapped to the relay's loopback
//! port, as the relay's own tests do.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test rehearsal_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]
#[path = "../examples/rehearsal_owner.rs"]
#[allow(dead_code)]
mod owner;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use colophon_cli::args;
use colophon_cli::commands::Reply;
use colophon_cli::error::CliResult;
use colophon_cli::host::{Env, Session};
use colophon_cli::mcp::{MemberTools, Server};
use colophon_cli::transport::{HttpRequest, HttpTransport, Transport};
use colophon_core::v05::engine::exchange::Response;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

const ORIGIN: &str = "https://home-r.example";
const TOKEN: &str = "rehearsal-token-0123456789abcdef0123456789";

/// The account's HTTPS base, sent to the relay on this machine.
struct Local {
    inner: HttpTransport,
    port: u16,
}
impl Transport for Local {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        let rest = req
            .url
            .strip_prefix(ORIGIN)
            .ok_or_else(|| format!("not this home: {}", req.url))?;
        let mut r = req.clone();
        r.url = format!("http://127.0.0.1:{}{rest}", self.port);
        self.inner.send(&r)
    }
}

struct Relay {
    child: Child,
    port: u16,
    dir: PathBuf,
}
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start(dir: &Path) -> Relay {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wasm = std::env::var("COLOPHON_HOME_WASM")
        .expect("COLOPHON_HOME_WASM names the home module's wasm build");
    std::fs::create_dir_all(dir).unwrap();
    let sk = p256::ecdsa::SigningKey::from_slice(&[0x6b; 32]).unwrap();
    let point = sk.verifying_key().to_encoded_point(false);
    let e = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
    let jwk = json!({"kty": "EC", "crv": "P-256", "x": e(point.x().unwrap()),
                     "y": e(point.y().unwrap()), "d": e(&sk.to_bytes())});
    let hash: String = Sha256::digest(TOKEN.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let config = dir.join("config.json");
    std::fs::write(
        &config,
        json!({"provision": {"enabled": true, "prefix": format!("{ORIGIN}/v1/libraries/"),
                             "gate": "token", "tokenSha256": hash}})
        .to_string(),
    )
    .unwrap();
    let mut child = Command::new("bun")
        .arg(root.join("relay/server.js"))
        .arg("--config")
        .arg(&config)
        .env("COLOPHON_RELAY_PORT", "0")
        .env("COLOPHON_RELAY_DATA", dir.join("data"))
        .env_remove("COLOPHON_RELAY_HOME_SLOTS")
        .env("COLOPHON_HOME_KEY", jwk.to_string())
        .env("COLOPHON_HOME_WASM", wasm)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("bun runs the relay");
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let v: Value = serde_json::from_str(&line).expect("the listening line");
    let port = v["listening"]["port"].as_u64().unwrap() as u16;
    Relay {
        child,
        port,
        dir: dir.to_path_buf(),
    }
}

fn env(root: &Path, port: u16) -> Env {
    let mut env = Env::process(root.to_path_buf(), false);
    env.transport = Box::new(Local {
        inner: HttpTransport::new(true),
        port,
    });
    env
}

fn strs(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn ops_held(dir: &Path) -> usize {
    fn walk(d: &Path, n: &mut usize) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, n);
            } else if p.components().any(|c| c.as_os_str() == "ops") {
                *n += 1;
            }
        }
    }
    let mut n = 0;
    walk(&dir.join("data"), &mut n);
    n
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_rehearsal_against_the_reference_relay() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-rehearsal-{tag}"));
    let relay = start(&tmp.join("relay"));
    let (owner_root, agent_root) = (tmp.join("owner"), tmp.join("agent"));
    let own = |argv: &[&str]| -> CliResult<Value> {
        owner::run(&mut env(&owner_root, relay.port), &strs(argv)).map(|r| r.value)
    };
    let agent = |argv: &[&str]| -> CliResult<Reply> {
        colophon_cli::commands::run(
            &mut env(&agent_root, relay.port),
            &args::parse(&strs(argv))?,
        )
    };

    // Without the token the door refuses; with it, the account is made and uploaded.
    let e = own(&["--home", ORIGIN, "create", "--slot", "rehearsal-relay"]).unwrap_err();
    assert_eq!(e.reason(), "noEntitlement", "{e}");
    assert!(
        !owner_root.exists(),
        "a refused provision leaves nothing behind"
    );
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let invite = own(&["--home", ORIGIN, "create", "--slot", "rehearsal-relay"]);
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let invite = invite.unwrap();
    assert!(!invite.to_string().contains(TOKEN));
    assert_eq!(
        invite["home"],
        format!("{ORIGIN}/v1/libraries/rehearsal-relay")
    );

    let join = [
        "join",
        &invite.to_string(),
        "--label",
        "Assistant",
        "--ask",
        "reading.books:write",
        "--as",
        "helper",
    ];
    let r = agent(&join).unwrap();
    assert_eq!(r.exit, 3, "{}", r.value);
    let request = r.value["request"].as_str().unwrap().to_string();
    own(&[
        "approve",
        "--request",
        &request,
        "--access",
        "reading.books:write",
        "--yes",
    ])
    .unwrap();
    let joined = agent(&join).unwrap();
    assert_eq!(joined.exit, 0, "{}", joined.value);

    // The agent over MCP: one record however often the same request ID is sent.
    let mut e = env(&agent_root, relay.port);
    let dir = colophon_cli::dir::select_member(&agent_root, Some("helper")).unwrap();
    let session = Session::open(&e, dir).unwrap();
    let mut server = Server::new(MemberTools {
        env: &mut e,
        session,
    });
    let mut ask = |v: Value| server.handle(v.to_string().as_bytes()).unwrap();
    ask(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18"}}));
    let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "reading.books__addBook",
        "arguments": {"id": "b1", "title": "Dune", "creator": "Frank Herbert"},
        "_meta": {"colophon/requestId": "relay-1"}}});
    let first = ask(call.clone());
    assert_eq!(first["result"]["isError"], false, "{first}");
    assert_eq!(first["result"]["structuredContent"]["published"], true);
    let again = ask(call);
    assert_eq!(
        again["result"]["structuredContent"]["result"],
        first["result"]["structuredContent"]["result"]
    );
    let refused = ask(
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "reading.books__addBook", "arguments": {"id": 7}}}),
    );
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    drop(server);
    assert_eq!(ops_held(&relay.dir), 1, "the home holds one record");

    // The owner's device reads it as the person; the agent is listed with its kind.
    let books = own(&["query", "reading.books__books"]).unwrap();
    assert!(books.to_string().contains("Dune"), "{books}");
    let members = own(&["members"]).unwrap();
    assert!(
        members["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["member"]["kind"] == "agent"),
        "{members}"
    );
    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}
