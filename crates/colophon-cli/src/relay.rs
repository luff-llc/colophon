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
//! is the relay's (luff-mcp-relay, first written for the JavaScript CLI); its names are
//! protocol constants, not words a person reads.
use crate::commands::Reply;
use crate::dir::{hex, select_member};
use crate::error::{CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::mcp::{Called, MemberTools, Server, Surface};
use colophon_core::domain::{Effect, Spec};
use colophon_core::gateway::{
    self, Drbg, GatewayDevice, GatewayError, GatewayEvent, GatewayResult, GatewayStore,
    GatewayTools, Handled, Identity,
};
use serde_json::{json, Value};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

const DAY_MS: i64 = 86_400_000;
/// A pairing's end when none is given.
pub const DEFAULT_DAYS: i64 = 30;

fn usage(s: impl Into<String>) -> CliError {
    CliError::Usage(s.into())
}

fn cli(e: GatewayError) -> CliError {
    match e.reason.as_str() {
        "usage" => CliError::Usage(e.detail),
        "local" => CliError::local(e.detail),
        "transport" => CliError::transport(e.detail),
        _ => CliError::refused(&e.reason, &e.detail),
    }
}

fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(s.as_bytes()))
}

/// Constant-time equality of two hex digests.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn rng() -> CliResult<Drbg> {
    Ok(Drbg::new(fresh()?))
}

// ---------------------------------------------------------------------------------------------
// Pairings, kept in `<member>/mcp-pairings/` (the logic is the core's `gateway::Pairings`).

/// The running relay server's status: its process, whether the tunnel is open, and since when.
const STATUS: &str = "server.json";
/// `mcp-code` asks the running server for a new selection code through this file…
const CODE_REQUEST: &str = "code-request";
/// …and the server answers in this one.
const CODE_REPLY: &str = "code-reply";

/// The chat-app pairings of one member: a directory of small files, mode 0600.
pub struct Pairings {
    dir: PathBuf,
}

impl GatewayStore for Pairings {
    fn read(&self, name: &str) -> Option<Vec<u8>> {
        let bytes = fs::read(self.dir.join(name)).ok()?;
        (bytes.len() <= 8192).then_some(bytes)
    }
    fn insert_new(&self, name: &str, bytes: &[u8]) -> GatewayResult<bool> {
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let io = |e: std::io::Error| GatewayError::new("local", e.to_string());
        match o.open(self.dir.join(name)) {
            Ok(mut f) => {
                f.write_all(bytes).map_err(io)?;
                f.sync_all().map_err(io)?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(io(e)),
        }
    }
    fn replace(&self, name: &str, bytes: &[u8]) -> GatewayResult<()> {
        let io = |e: std::io::Error| GatewayError::new("local", e.to_string());
        let suffix = fresh().map_err(|e| GatewayError::new("local", e.detail()))?;
        let tmp = self.dir.join(format!(".{name}.{}", hex(&suffix[..6])));
        let _ = fs::remove_file(&tmp);
        {
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&tmp).map_err(io)?;
            f.write_all(bytes).map_err(io)?;
        }
        fs::rename(tmp, self.dir.join(name)).map_err(io)
    }
    fn remove(&self, name: &str) {
        let _ = fs::remove_file(self.dir.join(name));
    }
    fn names(&self) -> Vec<String> {
        fs::read_dir(&self.dir)
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl Pairings {
    /// The member's pairings directory, made on first use (mode 0700).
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

    fn core(&self) -> gateway::Pairings<'_> {
        gateway::Pairings::new(self)
    }

    fn read_json(&self, name: &str) -> Option<Value> {
        serde_json::from_slice(&GatewayStore::read(self, name)?).ok()
    }

    fn write_json(&self, name: &str, value: &Value) -> CliResult<()> {
        GatewayStore::replace(self, name, value.to_string().as_bytes()).map_err(cli)
    }

    fn server(&self) -> Option<Value> {
        let v = self.read_json(STATUS)?;
        let pid = i32::try_from(v["pid"].as_i64()?).ok()?;
        let alive = rustix::process::Pid::from_raw(pid)
            .is_some_and(|p| rustix::process::test_kill_process(p).is_ok());
        alive.then_some(v)
    }

    /// Pending and approved pairings.
    pub fn list(&self, now: i64) -> Vec<Value> {
        self.core().list(now)
    }

    /// Approve or deny the pending pairing showing `code`.
    pub fn decide(
        &self,
        code: &str,
        approve: bool,
        propose: bool,
        ends: i64,
        now: i64,
    ) -> CliResult<Value> {
        self.core()
            .decide(code, approve, propose, ends, now)
            .map_err(cli)
    }

    fn answer(&self, p: &Value, approve: bool, propose: bool, ends: i64) -> CliResult<Value> {
        self.core().answer(p, approve, propose, ends).map_err(cli)
    }

    /// Waits up to `seconds` for a pairing request.
    pub fn next_pending(&self, env: &mut Env, seconds: u64) -> CliResult<Value> {
        let until = env.now() + seconds as i64 * 1000;
        loop {
            let now = env.now();
            if let Some(p) = self.core().first_pending(now) {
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

    /// Ends an approved pairing now.
    pub fn revoke(&self, id: &str, now: i64) -> CliResult<Value> {
        self.core().revoke(id, now).map_err(cli)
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
            GatewayStore::remove(&pairings, CODE_REPLY);
            pairings.write_json(CODE_REQUEST, &json!({"at": now}))?;
            for _ in 0..50 {
                if let Some(code) = pairings
                    .read_json(CODE_REPLY)
                    .and_then(|v| v["code"].as_str().map(str::to_string))
                {
                    GatewayStore::remove(&pairings, CODE_REPLY);
                    return Ok(ok(
                        json!({"ok": true, "code": code}),
                        format!("Give the chat app this code to find this machine: {code}"),
                    ));
                }
                (env.sleep)(200);
            }
            GatewayStore::remove(&pairings, CODE_REQUEST);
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
            return Called::refused("outOfScope", "this chat app may not call that tool");
        }
        self.inner.call(tool, input, request_id)
    }
}

// ---------------------------------------------------------------------------------------------
// The tunnel (the protocol is the core's `gateway::GatewayDevice`).

/// A pairing's MCP calls, answered by the member's tools as that pairing may see them.
struct Router<'a> {
    server: Server<PairingTools<'a>>,
}

impl GatewayTools for Router<'_> {
    fn handle(&mut self, body: &[u8], propose: bool) -> Handled {
        self.server.surface_mut().propose = propose;
        Handled::Now(self.server.handle(body))
    }
}

/// The relay's origin: https, or http on this machine.
pub fn relay_origin(v: &str) -> CliResult<String> {
    gateway::relay_origin(v).map_err(|_| usage("--relay is the relay's https origin, with no path"))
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
            synced_ms: None,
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
        // A connection closed before its request line (a proxy that dialled and then refused
        // the call, say) asked nothing: no answer and no log line.
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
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
        // What was asked, for the request log: the JSON-RPC method and, for a call, the tool.
        let mut asked = String::from("-");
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
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                asked = v["method"].as_str().unwrap_or("?").to_string();
                if let Some(t) = v["params"]["name"].as_str() {
                    asked = format!("{asked} {t}");
                }
            }
            match server.handle(&body) {
                Some(v) => (200, Some(v)),
                None => (202, None),
            }
        };
        // One line per request on standard error, so a caller's sandbox log and this one can be
        // set side by side: what reached the member's tools, and what never did.
        eprintln!("colophon mcp: {method} {path} {code} {asked}");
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
            return Called::refused("outOfScope", "that namespace is not served here");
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
    let pairings = Pairings::open(&dir.path)?;
    let identity = Identity::load_or_create(&pairings, &origin, &mut rng()?).map_err(cli)?;
    let session: Session = crate::join::open(env, dir)?;
    let mut env2 = Env::process(env.root.clone(), false);
    let tools = PairingTools {
        inner: MemberTools {
            env: &mut env2,
            session,
            synced_ms: None,
        },
        namespaces,
        propose: false,
    };
    let mut router = Router {
        server: Server::new(tools),
    };
    let mut device = GatewayDevice::new(&identity, None);
    println!("{}", identity.tunnel());
    let _ = pairings.write_json(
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
        match connect_once(env, &identity, &pairings, &mut device, &mut router) {
            Ok(()) => backoff = 1_000,
            Err(e) => eprintln!("colophon mcp: relay disconnected: {}", e.detail()),
        }
        (env.sleep)(backoff);
        backoff = (backoff * 2).min(60_000);
    }
}

fn connect_once(
    env: &mut Env,
    identity: &Identity,
    pairings: &Pairings,
    device: &mut GatewayDevice,
    router: &mut Router,
) -> CliResult<()> {
    use tungstenite::client::IntoClientRequest;
    let mut request = identity
        .connect_url()
        .into_client_request()
        .map_err(|e| CliError::transport(e.to_string()))?;
    let h = request.headers_mut();
    let platform = if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "server"
    };
    for (name, value) in identity.connect_headers(platform) {
        let value = tungstenite::http::HeaderValue::from_str(&value)
            .map_err(|e| CliError::local(e.to_string()))?;
        let name = tungstenite::http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| CliError::local(e.to_string()))?;
        h.insert(name, value);
    }
    let (mut socket, _) = tungstenite::connect(request)
        .map_err(|e| CliError::transport(format!("could not open the tunnel: {e}")))?;
    eprintln!("colophon mcp: connected to the relay");
    let status = |connected: bool, since: i64| {
        let _ = pairings.write_json(
            STATUS,
            &json!({"pid": std::process::id(), "connected": connected,
                "since": colophon_core::v05::write::format_date(since)}),
        );
    };
    status(true, env.now());
    let result = tunnel_loop(env, &mut socket, pairings, device, router);
    status(false, env.now());
    result
}

fn tunnel_loop(
    env: &mut Env,
    socket: &mut Socket,
    pairings: &Pairings,
    device: &mut GatewayDevice,
    router: &mut Router,
) -> CliResult<()> {
    use tungstenite::Message;
    set_timeout(socket, 1_000);
    let send = |s: &mut Socket, frames: Vec<String>| -> CliResult<()> {
        for f in frames {
            s.send(Message::text(f))
                .map_err(|e| CliError::transport(e.to_string()))?;
        }
        Ok(())
    };
    send(socket, device.opened(env.now()))?;
    loop {
        let now = env.now();
        send(socket, device.tick(now).map_err(cli)?)?;
        if pairings.read_json(CODE_REQUEST).is_some() {
            GatewayStore::remove(pairings, CODE_REQUEST);
            send(socket, device.ask_code(now))?;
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
        let out = device.receive(&text, env.now(), pairings, router, fresh()?);
        for event in &out.events {
            match event {
                GatewayEvent::SelectionCode(c) => {
                    println!("Chat app selection code: {c}");
                    eprintln!(
                        "colophon mcp: give the chat app this code to find this machine: {c}"
                    );
                    let _ = pairings.write_json(CODE_REPLY, &json!({"code": c}));
                }
                GatewayEvent::PairingRequested { name, client, code } => eprintln!(
                    "colophon mcp: \"{name}\" ({client}) asks to pair; its code is {code}. Approve with `colophon mcp-approve {code}`."
                ),
                GatewayEvent::Used { .. } => {}
            }
        }
        send(socket, out.frames)?;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use colophon_core::gateway::READ;

    #[test]
    fn pairings_live_in_the_member_directory() {
        let d =
            std::env::temp_dir().join(format!("colophon-relay-{}", hex(&fresh().unwrap()[..6])));
        fs::create_dir_all(&d).unwrap();
        let p = Pairings::open(&d).unwrap();
        let asked = p
            .core()
            .request(
                "Chat",
                "chat.example",
                &[READ.to_string()],
                0,
                &mut rng().unwrap(),
            )
            .unwrap();
        let code = asked["code"].as_str().unwrap();
        assert!(p.decide("000-000x", true, false, 10, 0).is_err());
        p.decide(code, true, true, 5_000, 0).unwrap();
        assert!(
            p.decide(code, true, true, 5_000, 0).is_err(),
            "answered once"
        );
        let listed = p.list(1);
        assert_eq!(listed[0]["state"], "approved");
        assert!(d
            .join("mcp-pairings")
            .join(format!("decision-{}", asked["id"].as_str().unwrap()))
            .exists());
        p.revoke(asked["id"].as_str().unwrap(), 2).unwrap();
        assert!(p.list(3).is_empty());
        let _ = fs::remove_dir_all(d);
    }
}
