//! `colophon mcp --relay <origin>`: a member's tools for chat apps, through Ligature.
//!
//! The member's machine keeps a WebSocket open to the relay's device tunnel. The relay forwards
//! a chat app's requests, sealed to this machine's X25519 key, and returns the sealed replies;
//! it can read neither. A chat app pairs first: it asks with a name, this machine shows a
//! six-digit code, the person compares it with the one the chat app shows and approves it
//! here (`mcp-approve`). The pairing then gets a bearer key of its own.
//!
//! Every pairing has an end: 30 days unless `--days` says otherwise, and never later than the
//! member's own end. Removing the member on the phone ends its pairings with it, since the
//! member can no longer read. A pairing reads; with `--propose` it may also suggest changes the
//! person accepts later. Nothing written through a relay pairing is applied at once: write
//! tools are never served here.
//!
//! The wire contract (paths, headers, the `marginalia-sealed-v1` sealing and the pairing proof)
//! is the relay's, ported from the JavaScript CLI (`js/src/cli/mcp-relay.ts`); its names are
//! protocol constants, not words a person reads.
use crate::commands::Reply;
use crate::dir::{hex, select_member};
use crate::error::{CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::mcp::{Called, MemberTools, Server, Surface};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use colophon_core::domain::{Effect, Spec};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

const PAIRING_PATH: &str = "/api/v1/pairings";
const SEALED_INFO: &str = "marginalia-sealed-v1";
const PROOF_DOMAIN: &str = "marginalia-oauth-pairing-v1\n";
const REQUEST_LIFETIME_MS: i64 = 10 * 60_000;
const DAY_MS: i64 = 86_400_000;
/// A pairing's end when none is given.
pub const DEFAULT_DAYS: i64 = 30;
const READ: &str = "library.read";
const PROPOSE: &str = "library.propose";

fn usage(s: impl Into<String>) -> CliError {
    CliError::Usage(s.into())
}

fn sha256_hex(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes()))
}

fn uuid() -> CliResult<String> {
    let mut b = fresh()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b[..16]);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

fn valid_id(id: &str) -> bool {
    id.len() == 36
        && id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase() || c == b'-')
}

/// Constant-time equality of two hex digests.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

// ---------------------------------------------------------------------------------------------
// Pairings, kept in `<member>/mcp-pairings/`.

/// The running relay server's status: its process, whether the tunnel is open, and since when.
const STATUS: &str = "server.json";
/// `mcp-code` asks the running server for a new selection code through this file…
const CODE_REQUEST: &str = "code-request";
/// …and the server answers in this one.
const CODE_REPLY: &str = "code-reply";

/// The chat-app pairings of one member.
pub struct Pairings {
    dir: PathBuf,
}

impl Pairings {
    /// The pairings kept in a member's directory.
    pub fn open(member: &Path) -> CliResult<Self> {
        let dir = member.join("mcp-pairings");
        if !dir.exists() {
            fs::create_dir(&dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok(Self { dir })
    }

    fn read(&self, name: &str) -> Option<Value> {
        let bytes = fs::read(self.dir.join(name)).ok()?;
        if bytes.len() > 8192 {
            return None;
        }
        serde_json::from_slice(&bytes).ok()
    }

    /// Write `name` only if it does not exist yet: competing processes cannot overwrite an
    /// answer or a key once given. False when it existed.
    fn insert(&self, name: &str, value: &Value) -> CliResult<bool> {
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        match o.open(self.dir.join(name)) {
            Ok(mut f) => {
                f.write_all(value.to_string().as_bytes())?;
                f.sync_all()?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn replace(&self, name: &str, value: &Value) -> CliResult<()> {
        let tmp = self.dir.join(format!(".{name}.{}", hex(&fresh()?[..6])));
        let _ = fs::remove_file(&tmp);
        {
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&tmp)?;
            f.write_all(value.to_string().as_bytes())?;
        }
        fs::rename(tmp, self.dir.join(name))?;
        Ok(())
    }

    fn remove(&self, name: &str) {
        let _ = fs::remove_file(self.dir.join(name));
    }

    /// The running relay server's status, if its process is still alive.
    fn server(&self) -> Option<Value> {
        let v = self.read(STATUS)?;
        let pid = i32::try_from(v["pid"].as_i64()?).ok()?;
        let alive = rustix::process::Pid::from_raw(pid)
            .is_some_and(|p| rustix::process::test_kill_process(p).is_ok());
        alive.then_some(v)
    }

    fn requests(&self) -> Vec<Value> {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut out: Vec<Value> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let id = name.strip_prefix("request-")?;
                valid_id(id).then(|| self.read(&name)).flatten()
            })
            .collect();
        out.sort_by_key(|p| p["expires"].as_i64().unwrap_or(0));
        out
    }

    /// `pending`, `approved`, `denied`, `expired`, `ended` or `revoked`.
    fn state(&self, p: &Value, now: i64) -> &'static str {
        let id = p["id"].as_str().unwrap_or_default();
        if self.read(&format!("revoked-{id}")).is_some() {
            return "revoked";
        }
        match self.read(&format!("decision-{id}")) {
            Some(d) if d["state"] == "denied" => "denied",
            Some(d) if d["state"] == "approved" => {
                if d["ends"].as_i64().is_some_and(|e| e <= now) {
                    "ended"
                } else {
                    "approved"
                }
            }
            _ if p["expires"].as_i64().unwrap_or(0) <= now => "expired",
            _ => "pending",
        }
    }

    /// The pairings still pending or approved, with their ends.
    pub fn list(&self, now: i64) -> Vec<Value> {
        self.requests()
            .into_iter()
            .filter_map(|p| {
                let state = self.state(&p, now);
                if state != "pending" && state != "approved" {
                    return None;
                }
                let id = p["id"].as_str().unwrap_or_default().to_string();
                let d = self.read(&format!("decision-{id}")).unwrap_or(Value::Null);
                let mut v =
                    json!({"id": id, "name": p["name"], "client": p["client"], "state": state});
                if state == "pending" {
                    v["code"] = p["code"].clone();
                } else {
                    v["propose"] = json!(d["propose"] == true);
                    v["ends"] = d["ends"].as_i64().map_or(Value::Null, |e| {
                        json!(colophon_core::v05::write::format_date(e))
                    });
                    v["lastUsed"] = self.read(&format!("used-{id}")).unwrap_or(Value::Null);
                }
                Some(v)
            })
            .collect()
    }

    /// A chat app asks to pair: its pending request, with the secret it collects the key with.
    pub fn request(
        &self,
        name: &str,
        client: &str,
        scopes: &[String],
        now: i64,
    ) -> CliResult<Value> {
        if !scopes.iter().any(|s| s == READ) {
            return Err(CliError::refused(
                "invalidScopes",
                "the pairing must ask for library.read",
            ));
        }
        let pending: Vec<Value> = self
            .requests()
            .into_iter()
            .filter(|p| self.state(p, now) == "pending")
            .collect();
        if pending.len() >= 3 {
            return Err(CliError::refused(
                "tooManyPairings",
                "approve or deny an existing request first",
            ));
        }
        let id = uuid()?;
        let secret = hex(&fresh()?);
        let code = loop {
            let r = fresh()?;
            let n = u32::from_le_bytes([r[0], r[1], r[2], r[3]]) % 1_000_000;
            let d = format!("{n:06}");
            let c = format!("{}-{}", &d[..3], &d[3..]);
            if !pending.iter().any(|p| p["code"] == c.as_str()) {
                break c;
            }
        };
        let expires = now + REQUEST_LIFETIME_MS;
        let p = json!({"id": id, "name": name, "client": client, "scopes": scopes, "code": code,
                       "expires": expires, "secretHash": sha256_hex(&secret)});
        self.replace(&format!("request-{id}"), &p)?;
        Ok(
            json!({"id": id, "secret": secret, "code": code, "state": "pending", "scopes": [READ],
                  "expiresAt": colophon_core::v05::write::format_date(expires)}),
        )
    }

    /// Answer the pending pairing showing `code`.
    pub fn decide(
        &self,
        code: &str,
        approve: bool,
        propose: bool,
        ends: i64,
        now: i64,
    ) -> CliResult<Value> {
        let p = self
            .requests()
            .into_iter()
            .find(|p| p["code"] == code && self.state(p, now) == "pending")
            .ok_or_else(|| {
                CliError::refused("pairingNotFound", "no pending pairing shows that code")
            })?;
        self.answer(&p, approve, propose, ends)
    }

    fn answer(&self, p: &Value, approve: bool, propose: bool, ends: i64) -> CliResult<Value> {
        let id = p["id"].as_str().unwrap_or_default();
        let state = if approve { "approved" } else { "denied" };
        let decision = json!({"state": state, "propose": approve && propose, "ends": ends});
        if !self.insert(&format!("decision-{id}"), &decision)? {
            return Err(CliError::refused(
                "pairingNotFound",
                "this pairing was already answered",
            ));
        }
        let mut v = json!({"id": id, "name": p["name"], "state": state});
        if approve {
            v["propose"] = json!(propose);
            v["ends"] = json!(colophon_core::v05::write::format_date(ends));
        }
        Ok(v)
    }

    /// The oldest pending pairing, waiting up to `seconds` for one.
    pub fn next_pending(&self, env: &mut Env, seconds: u64) -> CliResult<Value> {
        let until = env.now() + seconds as i64 * 1000;
        loop {
            let now = env.now();
            if let Some(p) = self
                .requests()
                .into_iter()
                .find(|p| self.state(p, now) == "pending")
            {
                return Ok(p);
            }
            if now >= until {
                return Err(CliError::refused(
                    "pairingTimeout",
                    "no pairing request arrived in time",
                ));
            }
            (env.sleep)(200);
        }
    }

    /// End an approved pairing now.
    pub fn revoke(&self, id: &str, now: i64) -> CliResult<Value> {
        let p = valid_id(id)
            .then(|| self.read(&format!("request-{id}")))
            .flatten()
            .filter(|p| self.state(p, now) == "approved")
            .ok_or_else(|| {
                CliError::refused("pairingNotFound", "no approved pairing has that ID")
            })?;
        self.insert(&format!("revoked-{id}"), &json!(true))?;
        let _ = fs::remove_file(self.dir.join(format!("key-{id}")));
        Ok(json!({"id": id, "name": p["name"], "state": "revoked"}))
    }

    /// The chat app collects its key once its pairing is approved.
    fn collect(&self, id: &str, secret: &str, now: i64) -> CliResult<Option<Value>> {
        let Some(p) = valid_id(id)
            .then(|| self.read(&format!("request-{id}")))
            .flatten()
        else {
            return Ok(None);
        };
        if !same(
            &sha256_hex(secret),
            p["secretHash"].as_str().unwrap_or_default(),
        ) {
            return Ok(None);
        }
        let public = json!({"id": id, "code": p["code"], "name": p["name"]});
        let with = |state: &str| {
            let mut v = public.clone();
            v["state"] = json!(state);
            v
        };
        let state = self.state(&p, now);
        if state != "approved" {
            return Ok(Some(with(state)));
        }
        let d = self.read(&format!("decision-{id}")).unwrap_or(Value::Null);
        let propose = d["propose"] == true;
        let scopes: Vec<&str> = if propose {
            vec![READ, PROPOSE]
        } else {
            vec![READ]
        };
        let token = format!("mrg_{}", hex(&fresh()?));
        let key = json!({"hash": sha256_hex(&token), "scopes": scopes, "ends": d["ends"]});
        if !self.insert(&format!("key-{id}"), &key)? {
            return Ok(Some(with("collected")));
        }
        if self.read(&format!("revoked-{id}")).is_some() {
            let _ = fs::remove_file(self.dir.join(format!("key-{id}")));
            return Ok(Some(with("denied")));
        }
        let mut v = with("approved");
        v["token"] = json!(token);
        v["scopes"] = json!(scopes);
        v["mcp"] = json!("/mcp");
        Ok(Some(v))
    }

    /// The live pairing a bearer key belongs to: `(id, may propose)`.
    fn authorized(&self, token: &str, now: i64) -> Option<(String, bool)> {
        let hash = sha256_hex(token);
        let entries = fs::read_dir(&self.dir).ok()?;
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(id) = name.strip_prefix("key-") else {
                continue;
            };
            if !valid_id(id) {
                continue;
            }
            let Some(key) = self.read(&name) else {
                continue;
            };
            if !same(&hash, key["hash"].as_str().unwrap_or_default()) {
                continue;
            }
            let live = self.read(&format!("revoked-{id}")).is_none()
                && key["ends"].as_i64().is_some_and(|e| e > now);
            let scopes: Vec<&str> = key["scopes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if live && scopes.contains(&READ) {
                return Some((id.to_string(), scopes.contains(&PROPOSE)));
            }
        }
        None
    }

    fn mark_used(&self, id: &str, now: i64) {
        let _ = self.replace(
            &format!("used-{id}"),
            &json!(colophon_core::v05::write::format_date(now)),
        );
    }
}

// ---------------------------------------------------------------------------------------------
// The commands: mcp-pairings, mcp-approve, mcp-deny, mcp-revoke.

fn member_dir(env: &Env, wanted: Option<&str>) -> CliResult<crate::dir::MemberDir> {
    select_member(&env.root, wanted)
}

/// The member's own end, from its last verified standing.
fn member_end(dir: &crate::dir::MemberDir) -> Option<i64> {
    crate::state::load(dir)
        .ok()?
        .standing?
        .get("expires_ms")?
        .as_i64()
}

fn ok(value: Value, text: String) -> Reply {
    Reply {
        value,
        text: Some(text),
        exit: 0,
    }
}

/// Run a pairing command.
pub fn command(
    env: &mut Env,
    wanted: Option<&str>,
    name: &str,
    rest: &[String],
) -> CliResult<Reply> {
    let dir = member_dir(env, wanted)?;
    let pairings = Pairings::open(&dir.path)?;
    let now = env.now();
    let mut propose = false;
    let mut days = DEFAULT_DAYS;
    let mut wait = None;
    let mut code = None;
    let mut positional = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| usage(format!("{a} needs a value")))
        };
        match a.as_str() {
            "--propose" => propose = true,
            "--days" => {
                days = value()?
                    .parse()
                    .ok()
                    .filter(|d| (1..=365).contains(d))
                    .ok_or_else(|| usage("--days is 1 to 365"))?
            }
            "--wait" => {
                wait = Some(
                    value()?
                        .parse::<u64>()
                        .ok()
                        .filter(|s| (1..=3600).contains(s))
                        .ok_or_else(|| usage("--wait is 1 to 3600 seconds"))?,
                )
            }
            "--code" => code = Some(value()?),
            o if o.starts_with("--") => return Err(usage(format!("unknown option `{o}`"))),
            _ => positional.push(a.clone()),
        }
    }
    let mut ends = now + days * DAY_MS;
    if let Some(m) = member_end(&dir) {
        ends = ends.min(m);
    }
    match name {
        "mcp-pairings" => {
            let list = pairings.list(now);
            let text = if list.is_empty() {
                "No chat apps are paired.".to_string()
            } else {
                list.iter()
                    .map(|p| match p["state"].as_str() {
                        Some("pending") => format!(
                            "{}  waiting, code {}",
                            p["name"].as_str().unwrap_or("?"),
                            p["code"].as_str().unwrap_or("?")
                        ),
                        _ => format!(
                            "{}  {}  until {}{}",
                            p["name"].as_str().unwrap_or("?"),
                            p["id"].as_str().unwrap_or("?"),
                            p["ends"].as_str().unwrap_or("?"),
                            if p["propose"] == true {
                                ", may suggest changes"
                            } else {
                                ""
                            }
                        ),
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok(ok(json!({"ok": true, "pairings": list}), text))
        }
        "mcp-approve" | "mcp-deny" => {
            let approve = name == "mcp-approve";
            let v = match (wait, positional.as_slice()) {
                (Some(secs), []) if approve => {
                    let p = pairings.next_pending(env, secs)?;
                    env.say(&format!(
                        "\"{}\" ({}) asks to pair. Its code: {}",
                        p["name"].as_str().unwrap_or("?"),
                        p["client"].as_str().unwrap_or("?"),
                        p["code"].as_str().unwrap_or("?")
                    ));
                    let shown = match code {
                        Some(c) => c,
                        None => {
                            eprint!("Type the code the chat app shows: ");
                            let mut line = String::new();
                            std::io::stdin().read_line(&mut line)?;
                            line.trim().to_string()
                        }
                    };
                    if shown != p["code"].as_str().unwrap_or_default() {
                        return Err(CliError::refused(
                            "codeMismatch",
                            "the codes do not match; the pairing still waits",
                        ));
                    }
                    pairings.answer(&p, true, propose, ends)?
                }
                (None, [c]) => pairings.decide(c, approve, propose, ends, now)?,
                _ => {
                    return Err(usage(format!(
                        "{name} <code>, or mcp-approve --wait <seconds> [--code <code>]"
                    )))
                }
            };
            let text = if approve {
                format!(
                    "Paired \"{}\" until {}.",
                    v["name"].as_str().unwrap_or("?"),
                    v["ends"].as_str().unwrap_or("?")
                )
            } else {
                format!("Refused \"{}\".", v["name"].as_str().unwrap_or("?"))
            };
            Ok(ok(json!({"ok": true, "pairing": v}), text))
        }
        "mcp-status" => {
            let server = pairings.server();
            let paired = pairings
                .list(now)
                .into_iter()
                .filter(|p| p["state"] == "approved")
                .count();
            let connected = server.as_ref().is_some_and(|v| v["connected"] == true);
            let text = match &server {
                None => format!("No relay server is running here. {paired} chat apps paired."),
                Some(v) => format!(
                    "The relay server is running ({}since {}). {paired} chat apps paired.",
                    if connected {
                        "connected, "
                    } else {
                        "not connected, "
                    },
                    v["since"].as_str().unwrap_or("?")
                ),
            };
            Ok(ok(
                json!({"ok": true, "running": server.is_some(), "connected": connected,
                    "since": server.as_ref().map(|v| v["since"].clone()), "paired": paired}),
                text,
            ))
        }
        "mcp-code" => {
            if pairings.server().is_none() {
                return Err(CliError::refused(
                    "notRunning",
                    "no relay server is running here: start `colophon mcp --relay <origin>`",
                ));
            }
            pairings.remove(CODE_REPLY);
            pairings.replace(CODE_REQUEST, &json!({"at": now}))?;
            for _ in 0..50 {
                if let Some(code) = pairings
                    .read(CODE_REPLY)
                    .and_then(|v| v["code"].as_str().map(str::to_string))
                {
                    pairings.remove(CODE_REPLY);
                    return Ok(ok(
                        json!({"ok": true, "code": code}),
                        format!("Give the chat app this code to find this machine: {code}"),
                    ));
                }
                (env.sleep)(200);
            }
            pairings.remove(CODE_REQUEST);
            Err(CliError::refused(
                "relayUnavailable",
                "the relay did not give a selection code in time",
            ))
        }
        "mcp-revoke" => {
            let [id] = positional.as_slice() else {
                return Err(usage("mcp-revoke <pairing id> (mcp-pairings lists them)"));
            };
            let v = pairings.revoke(id, now)?;
            Ok(ok(
                json!({"ok": true, "pairing": v}),
                format!(
                    "Ended the pairing with \"{}\".",
                    v["name"].as_str().unwrap_or("?")
                ),
            ))
        }
        other => Err(usage(format!("unknown command `{other}`"))),
    }
}

// ---------------------------------------------------------------------------------------------
// What a pairing may call.

/// The member's tools as a pairing sees them: reads, and suggestions when it may propose;
/// never a write; only the namespaces served.
pub struct PairingTools<'a> {
    inner: MemberTools<'a>,
    /// The namespaces served.
    namespaces: Option<Vec<String>>,
    /// Whether the pairing being answered may propose.
    pub propose: bool,
}

impl PairingTools<'_> {
    fn allowed(&self, spec_name: &str, effect: Option<Effect>) -> bool {
        let ns = spec_name.split("__").next().unwrap_or_default();
        let served = self
            .namespaces
            .as_ref()
            .is_none_or(|n| n.iter().any(|x| x == ns));
        served
            && match effect.unwrap_or(Effect::Read) {
                Effect::Read => true,
                Effect::Propose => self.propose,
                Effect::Write => false,
            }
    }
}

impl Surface for PairingTools<'_> {
    fn list(&mut self) -> Vec<Spec> {
        let all = self.inner.list();
        all.into_iter()
            .filter(|s| self.allowed(&s.name, s.effect))
            .collect()
    }
    fn call(&mut self, tool: &str, input: Value, request_id: Option<&str>) -> Called {
        let effect = self.inner.session.effect_of(tool);
        if !self.allowed(tool, effect) {
            return Called::Failed(CliError::refused(
                "outOfScope",
                "this chat app may not call that tool",
            ));
        }
        self.inner.call(tool, input, request_id)
    }
}

// ---------------------------------------------------------------------------------------------
// Sealing.

struct Sealer {
    secret: x25519_dalek::StaticSecret,
    public: [u8; 32],
    seen: HashMap<String, i64>,
}

impl Sealer {
    /// Open a sealed request: the inner request and the key to seal its reply with.
    fn open(&mut self, body_b64: &str, now: i64) -> Option<(Value, [u8; 32])> {
        let outer: Value = serde_json::from_slice(&STANDARD.decode(body_b64).ok()?).ok()?;
        if outer["v"] != 1 {
            return None;
        }
        let part = |k: &str| URL_SAFE_NO_PAD.decode(outer[k].as_str()?).ok();
        let (epk, iv, ct) = (part("epk")?, part("iv")?, part("ct")?);
        if epk.len() != 32 || iv.len() != 12 || ct.len() < 16 {
            return None;
        }
        let epk: [u8; 32] = epk.try_into().ok()?;
        let shared = self
            .secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(epk));
        let mut salt = epk.to_vec();
        salt.extend_from_slice(&self.public);
        let mut material = zeroize::Zeroizing::new([0u8; 64]);
        hkdf::Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
            .expand(SEALED_INFO.as_bytes(), material.as_mut())
            .ok()?;
        let aad = format!("{SEALED_INFO} request");
        let plain = Aes256Gcm::new_from_slice(&material[..32])
            .ok()?
            .decrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .ok()?;
        let inner: Value = serde_json::from_slice(&plain).ok()?;
        let fits = inner["method"].is_string()
            && inner["path"].as_str().is_some_and(|p| p.starts_with('/'))
            && inner["headers"]
                .as_object()
                .is_some_and(|h| h.values().all(Value::is_string))
            && inner["body"].is_string()
            && inner["queued"].is_boolean()
            && inner["ts"]
                .as_f64()
                .is_some_and(|t| (now as f64 / 1000.0 - t).abs() <= 300.0);
        if !fits {
            return None;
        }
        self.seen.retain(|_, until| *until > now);
        let nonce = format!("{}.{}", outer["epk"].as_str()?, outer["iv"].as_str()?);
        if self.seen.insert(nonce, now + REQUEST_LIFETIME_MS).is_some() {
            return None;
        }
        let mut reply_key = [0u8; 32];
        reply_key.copy_from_slice(&material[32..]);
        Some((inner, reply_key))
    }

    fn seal(reply: &Value, key: &[u8; 32]) -> CliResult<String> {
        let iv = &fresh()?[..12];
        let aad = format!("{SEALED_INFO} reply");
        let ct = Aes256Gcm::new_from_slice(key)
            .map_err(|_| CliError::local("bad reply key"))?
            .encrypt(
                Nonce::from_slice(iv),
                Payload {
                    msg: reply.to_string().as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CliError::local("could not seal the reply"))?;
        let outer =
            json!({"v": 1, "iv": URL_SAFE_NO_PAD.encode(iv), "ct": URL_SAFE_NO_PAD.encode(ct)});
        Ok(STANDARD.encode(outer.to_string()))
    }
}

// ---------------------------------------------------------------------------------------------
// The tunnel.

fn reply(status: u16, body: &Value) -> Value {
    json!({"status": status, "contentType": "application/json", "body": STANDARD.encode(body.to_string())})
}

fn error_reply(status: u16, code: &str, message: &str) -> Value {
    reply(
        status,
        &json!({"error": {"code": code, "message": message}}),
    )
}

struct Router<'a> {
    pairings: Pairings,
    proof_key: Vec<u8>,
    server: Server<PairingTools<'a>>,
}

impl Router<'_> {
    fn route(
        &mut self,
        method: &str,
        path: &str,
        headers: &serde_json::Map<String, Value>,
        body: &str,
        now: i64,
    ) -> Value {
        let header = |n: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(n))
                .and_then(|(_, v)| v.as_str())
        };
        let bytes = STANDARD.decode(body).unwrap_or_default();
        if method == "POST" && path == PAIRING_PATH {
            let proof = header("x-marginalia-chat-proof").unwrap_or_default();
            let mut mac =
                <Hmac<Sha256> as Mac>::new_from_slice(&self.proof_key).expect("any key length");
            mac.update(PROOF_DOMAIN.as_bytes());
            mac.update(&bytes);
            let good = proof.len() == 43
                && URL_SAFE_NO_PAD
                    .decode(proof)
                    .is_ok_and(|p| mac.verify_slice(&p).is_ok());
            if !good {
                return error_reply(403, "invalidProof", "A valid relay chat proof is required.");
            }
            let Ok(b) = serde_json::from_slice::<Value>(&bytes) else {
                return error_reply(400, "invalidBody", "Invalid pairing body.");
            };
            let name = b["name"].as_str().map(str::trim).unwrap_or_default();
            let client = b["client"].as_str().unwrap_or("");
            let scopes: Vec<String> = b["scopes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            if name.is_empty()
                || name.len() > 120
                || client.len() > 256
                || scopes.len() > 16
                || scopes.iter().any(|s| s.len() > 64)
            {
                return error_reply(
                    400,
                    "invalidBody",
                    "Expected pairing name, client and scopes.",
                );
            }
            return match self.pairings.request(name, client, &scopes, now) {
                Ok(v) => {
                    eprintln!(
                        "colophon mcp: \"{name}\" ({client}) asks to pair; its code is {}. Approve with `colophon mcp-approve {}`.",
                        v["code"].as_str().unwrap_or("?"),
                        v["code"].as_str().unwrap_or("?")
                    );
                    reply(200, &v)
                }
                Err(e) => error_reply(
                    if e.reason() == "tooManyPairings" {
                        429
                    } else {
                        400
                    },
                    e.reason(),
                    e.detail(),
                ),
            };
        }
        if method == "GET" {
            if let Some(id) = path.strip_prefix(&format!("{PAIRING_PATH}/")) {
                if let Some(secret) = header("x-pairing-secret") {
                    if let Ok(Some(v)) = self.pairings.collect(id, secret, now) {
                        return reply(200, &v);
                    }
                }
            }
        }
        if path == "/mcp" {
            let token = header("authorization")
                .and_then(|a| a.strip_prefix("Bearer "))
                .filter(|t| t.len() == 68 && t.starts_with("mrg_"));
            let Some((id, propose)) = token.and_then(|t| self.pairings.authorized(t, now)) else {
                return error_reply(401, "unauthorized", "A valid agent key is required.");
            };
            if method != "POST" {
                return error_reply(405, "methodNotAllowed", "MCP requires POST.");
            }
            self.server.surface_mut().propose = propose;
            self.pairings.mark_used(&id, now);
            return match self.server.handle(&bytes) {
                Some(v) => reply(200, &v),
                None => json!({"status": 202, "contentType": "application/json", "body": ""}),
            };
        }
        error_reply(404, "notFound", "Unknown device path.")
    }
}

/// The relay's origin: https, or http on this machine.
pub fn relay_origin(v: &str) -> CliResult<String> {
    let t = v.trim_end_matches('/');
    let (scheme, rest) = t
        .split_once("://")
        .ok_or_else(|| usage("--relay is the relay's https origin"))?;
    let loopback =
        rest.starts_with("127.0.0.1") || rest.starts_with("localhost") || rest.starts_with("[::1]");
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('@')
        || !(scheme == "https" || scheme == "http" && loopback)
    {
        return Err(usage("--relay is the relay's https origin, with no path"));
    }
    Ok(t.to_string())
}

/// This member's relay identity: its tunnel secret, device ID and sealing key, made once.
fn identity(
    member: &Path,
    origin: &str,
) -> CliResult<(String, String, x25519_dalek::StaticSecret)> {
    let p = Pairings::open(member)?;
    let name = "relay.json";
    if p.read(name).is_none() {
        let key = fresh()?;
        p.insert(name, &json!({"origin": origin, "secret": hex(&fresh()?), "device": uuid()?, "key": URL_SAFE_NO_PAD.encode(key)}))?;
    }
    let v = p
        .read(name)
        .ok_or_else(|| CliError::local("the relay identity is unreadable"))?;
    if v["origin"] != origin {
        return Err(CliError::refused(
            "relayMismatch",
            "this member is already attached to another relay",
        ));
    }
    let key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(v["key"].as_str().unwrap_or_default())
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or_else(|| CliError::local("the relay key is unreadable"))?;
    Ok((
        v["secret"].as_str().unwrap_or_default().to_string(),
        v["device"].as_str().unwrap_or_default().to_string(),
        x25519_dalek::StaticSecret::from(key),
    ))
}

/// One bearer token from a regular mode-0600 file.
fn read_token(path: &str) -> CliResult<String> {
    let bad = || usage("--token-file is a regular 0600 file holding one bearer token");
    let meta = fs::symlink_metadata(path).map_err(|_| bad())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o7777 != 0o600 {
            return Err(bad());
        }
    }
    if !meta.is_file() || meta.len() > 4096 {
        return Err(bad());
    }
    let t = fs::read_to_string(path).map_err(|_| bad())?;
    let t = t.trim_end_matches(['\n', '\r']).to_string();
    if t.is_empty()
        || !t
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._~+/=-".contains(&c))
    {
        return Err(bad());
    }
    Ok(t)
}

/// `mcp --http <port>`: the member's tools over MCP's HTTP transport on this machine
/// (127.0.0.1 only), for clients holding the bearer token.
fn serve_http(
    env: &mut Env,
    wanted: Option<&str>,
    port: u16,
    token: &str,
    origins: &[String],
    namespaces: Option<Vec<String>>,
) -> CliResult<Reply> {
    use std::io::{BufRead, BufReader, Read};
    let dir = select_member(&env.root, wanted)?;
    let session: Session = crate::join::open(env, dir)?;
    let mut env2 = Env::process(env.root.clone(), false);
    let tools = HttpTools {
        inner: MemberTools {
            env: &mut env2,
            session,
        },
        namespaces,
    };
    let mut server = Server::new(tools);
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
    eprintln!("colophon mcp: serving http://127.0.0.1:{port}/mcp");
    let expected = sha256_hex(&format!("Bearer {token}"));
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
        let Ok(clone) = stream.try_clone() else {
            continue;
        };
        let mut reader = BufReader::new(clone);
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();
        let mut headers: Vec<(String, String)> = Vec::new();
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).is_err() || h.trim().is_empty() || headers.len() > 100 {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        let get = |k: &str| headers.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let mut extra: Vec<String> = Vec::new();
        let (code, answer): (u16, Option<Value>) = 'answer: {
            if path != "/mcp" {
                break 'answer (404, None);
            }
            if let Some(o) = get("origin") {
                if !origins.contains(&o) {
                    break 'answer (403, None);
                }
                extra.push(format!("Access-Control-Allow-Origin: {o}"));
                extra.push("Vary: Origin".into());
            }
            if method != "POST" {
                extra.push("Allow: POST".into());
                break 'answer (405, None);
            }
            if !same(
                &sha256_hex(&get("authorization").unwrap_or_default()),
                &expected,
            ) {
                extra.push("WWW-Authenticate: Bearer".into());
                break 'answer (401, None);
            }
            let len: usize = get("content-length")
                .and_then(|l| l.parse().ok())
                .unwrap_or(0);
            if len > 1 << 20 {
                break 'answer (413, None);
            }
            let mut body = vec![0u8; len];
            if reader.read_exact(&mut body).is_err() {
                break 'answer (400, None);
            }
            match server.handle(&body) {
                Some(v) => (200, Some(v)),
                None => (202, None),
            }
        };
        let body = answer.map(|v| v.to_string()).unwrap_or_default();
        let reason = match code {
            200 => "OK",
            202 => "Accepted",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            _ => "Payload Too Large",
        };
        let mut head = format!(
            "HTTP/1.1 {code} {reason}\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        if !body.is_empty() {
            head.push_str("Content-Type: application/json\r\n");
        }
        for e in extra {
            head.push_str(&e);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(body.as_bytes());
    }
    Ok(ok(json!({"ok": true}), String::new()))
}

/// The member's tools over HTTP: everything the member may call, in the namespaces served.
struct HttpTools<'a> {
    inner: MemberTools<'a>,
    namespaces: Option<Vec<String>>,
}

impl HttpTools<'_> {
    fn served(&self, name: &str) -> bool {
        let ns = name.split("__").next().unwrap_or_default();
        self.namespaces
            .as_ref()
            .is_none_or(|n| n.iter().any(|x| x == ns))
    }
}

impl Surface for HttpTools<'_> {
    fn list(&mut self) -> Vec<Spec> {
        let all = self.inner.list();
        all.into_iter().filter(|s| self.served(&s.name)).collect()
    }
    fn call(&mut self, tool: &str, input: Value, request_id: Option<&str>) -> Called {
        if !self.served(tool) {
            return Called::Failed(CliError::refused(
                "outOfScope",
                "that namespace is not served here",
            ));
        }
        self.inner.call(tool, input, request_id)
    }
}

type Socket = tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<std::net::TcpStream>>;

fn set_timeout(s: &mut Socket, ms: u64) {
    let t = Some(std::time::Duration::from_millis(ms));
    match s.get_mut() {
        tungstenite::stream::MaybeTlsStream::Plain(t0) => {
            let _ = t0.set_read_timeout(t);
        }
        tungstenite::stream::MaybeTlsStream::NativeTls(t1) => {
            let _ = t1.get_mut().set_read_timeout(t);
        }
        _ => {}
    }
}

/// Serve the member's tools through the relay until the process ends, reconnecting with backoff.
pub fn serve(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let mut relay = None;
    let mut namespaces = None;
    let mut http = None;
    let mut token_file = None;
    let mut origins: Vec<String> = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| usage(format!("{a} needs a value")))
        };
        match a.as_str() {
            "--relay" => relay = Some(relay_origin(&value()?)?),
            "--http" => {
                http = Some(
                    value()?
                        .parse::<u16>()
                        .ok()
                        .filter(|p| *p >= 1)
                        .ok_or_else(|| usage("--http is a port, 1 to 65535"))?,
                )
            }
            "--token-file" => token_file = Some(value()?),
            "--allow-origin" => origins = value()?.split(',').map(str::to_string).collect(),
            "--namespaces" => {
                namespaces = Some(
                    value()?
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>(),
                )
            }
            o => return Err(usage(format!("mcp: unknown option `{o}`"))),
        }
    }
    if let Some(port) = http {
        if relay.is_some() {
            return Err(usage("--relay cannot be combined with --http"));
        }
        let file = token_file.ok_or_else(|| usage("--http needs --token-file <0600 file>"))?;
        let token = read_token(&file)?;
        return serve_http(env, wanted, port, &token, &origins, namespaces);
    }
    let origin = relay.ok_or_else(|| {
        usage("mcp takes --relay <origin> or --http <port>, or nothing to serve standard input")
    })?;
    let dir = select_member(&env.root, wanted)?;
    let (secret, device, key) = identity(&dir.path, &origin)?;
    let public = x25519_dalek::PublicKey::from(&key).to_bytes();
    let secret_hash = Sha256::digest(secret.as_bytes()).to_vec();
    let tunnel = hex(&secret_hash[..16]);
    let pairings = Pairings::open(&dir.path)?;
    let session: Session = crate::join::open(env, dir)?;
    let mut sealer = Sealer {
        secret: key,
        public,
        seen: HashMap::new(),
    };
    let mut env2 = Env::process(env.root.clone(), false);
    let tools = PairingTools {
        inner: MemberTools {
            env: &mut env2,
            session,
        },
        namespaces,
        propose: false,
    };
    let mut router = Router {
        pairings,
        proof_key: secret_hash,
        server: Server::new(tools),
    };
    let ws_origin = origin
        .replacen("https://", "wss://", 1)
        .replacen("http://", "ws://", 1);
    let url = format!("{ws_origin}/v1/tunnels/{tunnel}/connect");
    println!("{tunnel}");
    let _ = router.pairings.replace(
        STATUS,
        &json!({"pid": std::process::id(), "connected": false,
            "since": colophon_core::v05::write::format_date(env.now())}),
    );
    let mut backoff = 1_000u64;
    let mut first = true;
    loop {
        if !first {
            eprintln!("colophon mcp: reconnecting to the relay");
        }
        first = false;
        match connect_once(
            env,
            &url,
            &secret,
            &device,
            &public,
            &mut sealer,
            &mut router,
        ) {
            Ok(()) => backoff = 1_000,
            Err(e) => eprintln!("colophon mcp: relay disconnected: {}", e.detail()),
        }
        (env.sleep)(backoff);
        backoff = (backoff * 2).min(60_000);
    }
}

fn connect_once(
    env: &mut Env,
    url: &str,
    secret: &str,
    device: &str,
    public: &[u8; 32],
    sealer: &mut Sealer,
    router: &mut Router,
) -> CliResult<()> {
    use tungstenite::client::IntoClientRequest;
    let mut request = url
        .into_client_request()
        .map_err(|e| CliError::transport(e.to_string()))?;
    let h = request.headers_mut();
    let hv = |s: &str| {
        tungstenite::http::HeaderValue::from_str(s).map_err(|e| CliError::local(e.to_string()))
    };
    h.insert("Authorization", hv(&format!("Bearer {secret}"))?);
    h.insert("X-Marginalia-Device", hv(device)?);
    h.insert(
        "X-Marginalia-Platform",
        hv(if cfg!(target_os = "macos") {
            "macOS"
        } else {
            "server"
        })?,
    );
    let (mut socket, _) = tungstenite::connect(request)
        .map_err(|e| CliError::transport(format!("could not open the tunnel: {e}")))?;
    eprintln!("colophon mcp: connected to the relay");
    let status = |pairings: &Pairings, connected: bool, since: i64| {
        let _ = pairings.replace(
            STATUS,
            &json!({"pid": std::process::id(), "connected": connected,
                "since": colophon_core::v05::write::format_date(since)}),
        );
    };
    status(&router.pairings, true, env.now());
    let result = tunnel_loop(env, &mut socket, public, sealer, router);
    status(&router.pairings, false, env.now());
    result
}

fn tunnel_loop(
    env: &mut Env,
    socket: &mut Socket,
    public: &[u8; 32],
    sealer: &mut Sealer,
    router: &mut Router,
) -> CliResult<()> {
    use tungstenite::Message;
    set_timeout(socket, 1_000);
    let send = |s: &mut Socket, v: Value| {
        s.send(Message::text(v.to_string()))
            .map_err(|e| CliError::transport(e.to_string()))
    };
    send(
        socket,
        json!({"type": "ready", "key": URL_SAFE_NO_PAD.encode(public)}),
    )?;
    send(socket, json!({"type": "pairing-code"}))?;
    let mut last_ping = env.now();
    let mut last_pong = env.now();
    let mut code_asked = Some(env.now());
    loop {
        let now = env.now();
        if now - last_pong > 45_000 {
            return Err(CliError::transport("the relay stopped answering"));
        }
        if now - last_ping >= 10_000 {
            send(socket, json!({"type": "ping"}))?;
            last_ping = now;
        }
        if code_asked.is_none() && router.pairings.read(CODE_REQUEST).is_some() {
            router.pairings.remove(CODE_REQUEST);
            send(socket, json!({"type": "pairing-code"}))?;
            code_asked = Some(now);
        }
        if code_asked.is_some_and(|t| now - t >= 1_000) {
            send(socket, json!({"type": "pairing-code"}))?;
            code_asked = Some(now);
        }
        let msg = match socket.read() {
            Ok(m) => m,
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) => return Err(CliError::transport(e.to_string())),
        };
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Close(_) => return Err(CliError::transport("the relay closed the tunnel")),
            _ => continue,
        };
        let Ok(m) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        match m["type"].as_str() {
            Some("ping") => send(socket, json!({"type": "pong"}))?,
            Some("pong") => last_pong = env.now(),
            Some("pairing-code") => {
                if let Some(c) = m["code"].as_str().filter(|c| (6..=7).contains(&c.len())) {
                    println!("Chat app selection code: {c}");
                    eprintln!(
                        "colophon mcp: give the chat app this code to find this machine: {c}"
                    );
                    let _ = router.pairings.replace(CODE_REPLY, &json!({"code": c}));
                    code_asked = None;
                }
            }
            _ => {}
        }
        let (Some(id), Some(method), Some(path), Some(headers), Some(body)) = (
            m["id"].as_i64(),
            m["method"].as_str(),
            m["path"].as_str(),
            m["headers"].as_object(),
            m["body"].as_str(),
        ) else {
            continue;
        };
        let now = env.now();
        let mut out = if path == "/sealed" {
            if method != "POST" {
                json!({"status": 400, "contentType": "application/json", "body": ""})
            } else {
                match sealer.open(body, now) {
                    None => json!({"status": 400, "contentType": "application/json", "body": ""}),
                    Some((inner, key)) => {
                        let inner_reply = if inner["queued"] == true {
                            json!({"status": 405, "contentType": "application/json", "body": ""})
                        } else {
                            router.route(
                                inner["method"].as_str().unwrap_or_default(),
                                inner["path"].as_str().unwrap_or_default(),
                                inner["headers"]
                                    .as_object()
                                    .unwrap_or(&serde_json::Map::new()),
                                inner["body"].as_str().unwrap_or_default(),
                                now,
                            )
                        };
                        match Sealer::seal(&inner_reply, &key) {
                            Ok(b) => {
                                json!({"status": 200, "contentType": "application/json", "body": b})
                            }
                            Err(_) => {
                                json!({"status": 500, "contentType": "application/json", "body": ""})
                            }
                        }
                    }
                }
            }
        } else {
            router.route(method, path, headers, body, now)
        };
        out["id"] = json!(id);
        send(socket, out)?;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("colophon-relay-{}", hex(&fresh().unwrap()[..6])));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_pairing_reads_until_its_end_and_never_after() {
        let d = temp();
        let p = Pairings::open(&d).unwrap();
        let asked = p
            .request("Chat", "chat.example", &[READ.to_string()], 0)
            .unwrap();
        let code = asked["code"].as_str().unwrap();
        let secret = asked["secret"].as_str().unwrap();
        let id = asked["id"].as_str().unwrap();
        assert!(p.decide("000-000x", true, false, 10, 0).is_err());
        p.decide(code, true, true, 5_000, 0).unwrap();
        assert!(
            p.decide(code, true, true, 5_000, 0).is_err(),
            "answered once"
        );
        let got = p.collect(id, secret, 1).unwrap().unwrap();
        let token = got["token"].as_str().unwrap().to_string();
        assert_eq!(got["scopes"], json!([READ, PROPOSE]));
        assert_eq!(
            p.collect(id, secret, 2).unwrap().unwrap()["state"],
            "collected"
        );
        assert_eq!(p.collect(id, "wrong", 2).unwrap(), None);
        assert_eq!(p.authorized(&token, 4_999), Some((id.to_string(), true)));
        assert_eq!(p.authorized(&token, 5_000), None, "ended");
        let p2 = p.request("Other", "x", &[READ.to_string()], 0).unwrap();
        p.decide(p2["code"].as_str().unwrap(), true, false, 9_999, 0)
            .unwrap();
        let t2 = p
            .collect(
                p2["id"].as_str().unwrap(),
                p2["secret"].as_str().unwrap(),
                1,
            )
            .unwrap()
            .unwrap();
        let t2 = t2["token"].as_str().unwrap();
        assert_eq!(p.authorized(t2, 2).map(|a| a.1), Some(false));
        p.revoke(p2["id"].as_str().unwrap(), 3).unwrap();
        assert_eq!(p.authorized(t2, 4), None, "revoked");
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn a_sealed_request_opens_once() {
        let device = x25519_dalek::StaticSecret::from([7u8; 32]);
        let public = x25519_dalek::PublicKey::from(&device).to_bytes();
        let mut s = Sealer {
            secret: device,
            public,
            seen: HashMap::new(),
        };
        // Seal as a chat app would.
        let eph = x25519_dalek::StaticSecret::from([9u8; 32]);
        let epk = x25519_dalek::PublicKey::from(&eph).to_bytes();
        let shared = eph.diffie_hellman(&x25519_dalek::PublicKey::from(public));
        let mut salt = epk.to_vec();
        salt.extend_from_slice(&public);
        let mut m = [0u8; 64];
        hkdf::Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
            .expand(SEALED_INFO.as_bytes(), &mut m)
            .unwrap();
        let inner = json!({"method": "POST", "path": "/mcp", "headers": {}, "body": "", "ts": 100, "queued": false});
        let iv = [1u8; 12];
        let aad = format!("{SEALED_INFO} request");
        let ct = Aes256Gcm::new_from_slice(&m[..32])
            .unwrap()
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: inner.to_string().as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        let body = STANDARD.encode(json!({"v": 1, "epk": URL_SAFE_NO_PAD.encode(epk), "iv": URL_SAFE_NO_PAD.encode(iv), "ct": URL_SAFE_NO_PAD.encode(ct)}).to_string());
        let (got, key) = s.open(&body, 100_000).unwrap();
        assert_eq!(got["path"], "/mcp");
        assert_eq!(&key[..], &m[32..]);
        assert!(s.open(&body, 100_000).is_none(), "a replay is refused");
        let sealed = Sealer::seal(&json!({"status": 200}), &key).unwrap();
        let outer: Value = serde_json::from_slice(&STANDARD.decode(sealed).unwrap()).unwrap();
        let plain = Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .decrypt(
                Nonce::from_slice(
                    &URL_SAFE_NO_PAD
                        .decode(outer["iv"].as_str().unwrap())
                        .unwrap(),
                ),
                Payload {
                    msg: &URL_SAFE_NO_PAD
                        .decode(outer["ct"].as_str().unwrap())
                        .unwrap(),
                    aad: format!("{SEALED_INFO} reply").as_bytes(),
                },
            )
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&plain).unwrap(),
            json!({"status": 200})
        );
    }
}
