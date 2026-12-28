//! The reference relay (`relay/server.js` with the home module) for the CLI's relay tests: a
//! token-gated provisioning door, and a transport that sends the HTTPS base the libraries name to
//! the relay's loopback port, as the relay's own tests do.
#![allow(dead_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use colophon_cli::host::Env;
use colophon_cli::transport::local_home;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub const ORIGIN: &str = "https://home-r.example";
pub const TOKEN: &str = "rehearsal-token-0123456789abcdef0123456789";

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
    launch(dir, ORIGIN, None, 0, None)
}

/// A relay under its own address, on the clock kept in a file when one is given.
pub fn start_at(dir: &Path, origin: &str, clock: Option<&Path>) -> Relay {
    launch(dir, origin, clock, 0, None)
}

/// The relay over the data in `dir`, at `port`. Started again at the port it had, it is the same
/// home after a restart.
pub fn start_on(dir: &Path, port: u16) -> Relay {
    launch(dir, ORIGIN, None, port, None)
}

/// Use port zero to allocate a loopback port, then the same port to restart with the same routes.
pub fn start_peering(dir: &Path, origin: &str, clock: &Path, routes: &Path, port: u16) -> Relay {
    launch(dir, origin, Some(clock), port, Some(routes))
}

fn launch(
    dir: &Path,
    origin: &str,
    clock: Option<&Path>,
    port: u16,
    routes: Option<&Path>,
) -> Relay {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wasm = std::env::var("COLOPHON_HOME_WASM")
        .expect("COLOPHON_HOME_WASM names the home module's wasm build");
    std::fs::create_dir_all(dir).unwrap();
    let sk = p256::ecdsa::SigningKey::from_slice(&Sha256::digest(origin.as_bytes())).unwrap();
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
        json!({"provision": {"enabled": true, "prefix": format!("{origin}/v1/libraries/"),
                             "gate": "token", "tokenSha256": hash}})
        .to_string(),
    )
    .unwrap();
    let mut command = Command::new("bun");
    if let Some(clock) = clock {
        command.env("COLOPHON_RELAY_CLOCK_FILE", clock);
    }
    if let Some(routes) = routes {
        command
            .env("COLOPHON_RELAY_HOST", "127.0.0.1")
            .env("COLOPHON_RELAY_RESOLVE_FILE", routes)
            .env("COLOPHON_PEER_ALLOW_PRIVATE", "1")
            .env("COLOPHON_RELAY_TICK_MS", "50");
    }
    let mut child = command
        .arg(root.join("relay/server.js"))
        .arg("--config")
        .arg(&config)
        .args(clock.map(|_| "--test-clock"))
        .env("COLOPHON_RELAY_PORT", port.to_string())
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
    env.transport = local_home(ORIGIN, port.try_into().expect("relay bound a port"));
    env
}

pub fn strs(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}
