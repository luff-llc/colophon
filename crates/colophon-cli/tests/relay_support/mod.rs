//! The reference relay (`relay/server.js` with the home module) for the CLI's relay tests: a
//! token-gated provisioning door, and a transport that sends the HTTPS base the libraries name to
//! the relay's loopback port, as the relay's own tests do.
#![allow(dead_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use colophon_cli::host::Env;
use colophon_cli::transport::{HttpRequest, HttpTransport, Transport};
use colophon_core::v05::engine::exchange::Response;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub const ORIGIN: &str = "https://home-r.example";
pub const TOKEN: &str = "rehearsal-token-0123456789abcdef0123456789";

/// The account's HTTPS base, sent to the relay on this machine.
pub struct Local {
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

pub struct Relay {
    pub child: Child,
    pub port: u16,
    pub dir: PathBuf,
}
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn start(dir: &Path) -> Relay {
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

pub fn env(root: &Path, port: u16) -> Env {
    let mut env = Env::process(root.to_path_buf(), false);
    env.transport = Box::new(Local {
        inner: HttpTransport::new(true),
        port,
    });
    env
}

pub fn strs(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}
