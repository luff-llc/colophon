//! `colophon mcp --relay <origin>`: a member's tools for chat apps, through Ligature.
//!
//! The member's machine keeps a WebSocket open to the relay's device tunnel. The relay forwards
//! a chat app's requests, sealed to this machine's X25519 key, and returns the sealed replies.
//! It does the sealing for a chat app that speaks plain MCP, so it can read both. A chat app pairs first: it asks with a name, this machine shows a
//! six-digit code, the person compares it with the one the chat app shows and approves it
//! here (`mcp-approve`). The pairing then gets a bearer key of its own.
//!
//! Every pairing has an end: 30 days unless `--days` says otherwise, and never later than the
//! member's own end. Removing the member on the phone ends its pairings with it: the server
//! checks the member's standing after every sync, and when it is removed or ends, every pairing
//! past it ends too.
//!
//! A hosted relay charges for chat apps (paid access, like every hosted service). The server names
//! its library on connect (`X-Colophon-Library`) and, when the relay asks, proves with the
//! member's key that it belongs to that library (a `colophon.membership` call for the relay's
//! checker). A library with no paid access is refused there; `colophon mcp` on this machine needs
//! no relay and stays free. A pairing reads; with `--propose` it may also suggest changes the
//! person accepts later. With `--through`, an app's own program brings the tools and asks for the library here
//! ([`crate::through`]). Nothing written through a relay pairing is applied at once: write
//! tools are never served here.
//!
//! The wire contract (paths, headers, the `marginalia-sealed-v1` sealing and the pairing proof)
//! is the relay's (luff-mcp-relay, first written for the JavaScript CLI); its names are
//! protocol constants, not words a person reads.
use crate::commands::{ok, Reply};
use crate::dir::{hex, select_member};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Reading, Session, MCP_APP};
use crate::mcp::{Called, Library, MemberTools, Server, Surface};
use crate::through::{Answered, Door, Through};
use colophon_agent::Brief;
use colophon_core::domain::Spec;
use colophon_core::gateway::mcp::{chat_names, from_chat, list_section, pairing_tools, section_list};
use colophon_core::v05::{names, suggest};
use colophon_core::gateway::{
    self, AccessState, Allowed, ChatAccess, Deferred, Drbg, GatewayCall, GatewayDevice, GatewayError,
    GatewayEvent, GatewayResult, GatewayStore, Identity,
};
use serde_json::{json, Value};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

const DAY_MS: i64 = 86_400_000;
/// A pairing's end when none is given.
pub const DEFAULT_DAYS: i64 = 30;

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
        allowed: &Allowed,
        ends: i64,
        now: i64,
    ) -> CliResult<Value> {
        self.core()
            .decide(code, approve, allowed, ends, now)
            .map_err(cli)
    }

    fn answer(&self, p: &Value, approve: bool, allowed: &Allowed, ends: i64) -> CliResult<Value> {
        self.core().answer(p, approve, allowed, ends).map_err(cli)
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

    /// The tools of the program `command` that the person let this pairing use.
    fn app_tools(&self, id: &str, command: &str) -> Vec<String> {
        if !gateway::valid_id(id) {
            return Vec::new();
        }
        let given = self.read_json(&format!("app-{id}")).filter(|v| v["command"] == command);
        given.map(|v| names(&v["tools"])).unwrap_or_default()
    }

    fn let_app(&self, id: &str, command: &str, tools: &[String]) -> CliResult<()> {
        let mut all = self.app_tools(id, command);
        all.extend(tools.iter().cloned());
        all.sort();
        all.dedup();
        self.write_json(&format!("app-{id}"), &json!({"command": command, "tools": all}))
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

/// Whether the member may change records in a section, from its last verified standing.
fn writes(dir: &crate::dir::MemberDir, namespace: &str) -> bool {
    let standing = crate::state::load(dir).ok().and_then(|s| s.standing);
    let row = standing.and_then(|v| serde_json::from_value::<colophon_core::v05::account::MemberInfo>(v).ok());
    row.is_some_and(|r| r.writable.iter().any(|n| n == namespace))
}

/// Whether the member's key may suggest or change anything, from its last verified standing; true when unknown.
fn suggests(dir: &crate::dir::MemberDir) -> bool {
    let standing = crate::state::load(dir).ok().and_then(|s| s.standing);
    let row = standing.and_then(|v| serde_json::from_value::<colophon_core::v05::account::MemberInfo>(v).ok());
    row.is_none_or(|r| !r.writable.is_empty() || !r.proposal_only.is_empty())
}

/// Said before the person approves, in this program's own words, whatever the relay sends.
const RELAY_READS: &str = "The relay can read what it asks for and what it gets.";

/// Said beside it while the relay server serves an app's own tools (`--through`).
fn app_answers(app: Option<&App>) -> String {
    app.map_or_else(String::new, |a| format!(
        " It will use the program {:?} on this computer. It can do whatever that program allows, such as changing files or \
         sending things: what you allow here limits only your library. The relay could ask for it too. Tools: {}.{} A new tool \
         needs another yes, but what a tool does or shows can change without one.",
        a.command,
        a.tools.as_ref().map_or_else(|| "not known yet".into(), |t| names::shown(&t.join(", "))),
        a.shows(a.tools.as_deref().unwrap_or_default()),
    ))
}

/// The person's yes to the program and the tools just shown.
fn agree(env: &mut Env, yes: bool) -> CliResult<()> {
    crate::owner::ask(env, yes, "Let this chat app use that program? [y/N] ", "nothing was allowed, and the request still waits")
}

/// The program whose tools the running relay server serves, from its status.
struct App {
    command: String,
    /// None while it starts.
    tools: Option<Vec<String>>,
    /// Those of them that bring a page.
    pages: Vec<String>,
}

fn names(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
}

impl App {
    fn of(server: Option<&Value>) -> Option<App> {
        let v = &server?["through"];
        Some(App { command: v["command"].as_str()?.to_string(), tools: v["tools"].is_array().then(|| names(&v["tools"])), pages: names(&v["pages"]) })
    }

    /// Which of `tools` bring a page, as a sentence.
    fn shows(&self, tools: &[String]) -> String {
        let with: Vec<&str> = self.pages.iter().filter(|p| tools.contains(p)).map(String::as_str).collect();
        if with.is_empty() { String::new() } else { format!(" These bring a page of the program's that the chat app can show: {}.", names::shown(&with.join(", "))) }
    }

    /// Its tools that the person hasn't let this pairing use.
    fn new_tools(&self, pairings: &Pairings, id: &str) -> Vec<String> {
        let given = pairings.app_tools(id, &self.command);
        self.tools.iter().flatten().filter(|t| !given.contains(t)).cloned().collect()
    }
}

/// What the program behind `--through` may do for a pairing, read again at each look, and the tunnel it all
/// comes and goes by.
struct AppDoor<'a, 'w> {
    wire: &'a mut Wire<'w>,
    command: String,
}

impl Door for AppDoor<'_, '_> {
    fn live(&mut self, pairing: &str) -> bool {
        self.wire.pairings.core().live(pairing, self.wire.env.now())
    }
    fn tools(&mut self, pairing: &str) -> Vec<String> {
        self.wire.pairings.app_tools(pairing, &self.command)
    }
    fn meanwhile(&mut self, ready: Vec<Answered>) -> Vec<(GatewayCall, Instant)> {
        self.wire.meanwhile(ready);
        self.wire.calls.drain(..).collect()
    }
}

/// Which chat app made each suggestion of this member, one JSON line each, beside its pairings. The records
/// themselves don't say, so only this computer knows.
const SUGGESTED: &str = "suggested.jsonl";
/// More bytes of them than this are too many.
const MAX_SUGGESTED: usize = 4 << 20;

/// Keeps who made the suggestion `id`, once.
pub(crate) fn note_suggestion(member: &Path, id: &str, from: &gateway::Paired) -> CliResult<()> {
    if suggestions(member).contains_key(id) {
        return Ok(());
    }
    let mut o = fs::OpenOptions::new();
    o.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let line = format!("{}\n", json!({"proposal": id, "pairing": from.id, "name": from.name}));
    o.open(Pairings::open(member)?.dir.join(SUGGESTED))?.write_all(line.as_bytes())?;
    Ok(())
}

/// Forgets the older half of them once they are many. Only the server does this, as it starts: it holds the member's
/// lock then.
fn trim_suggestions(pairings: &Pairings) -> CliResult<()> {
    let kept = fs::read(pairings.dir.join(SUGGESTED)).unwrap_or_default();
    if kept.len() <= MAX_SUGGESTED {
        return Ok(());
    }
    let half = kept.len() / 2;
    let newer = kept[half..].iter().position(|b| *b == b'\n').map_or(kept.len(), |n| half + n + 1);
    GatewayStore::replace(pairings, SUGGESTED, &kept[newer..]).map_err(cli)
}

/// Suggestions as they are shown, each with the chat app that made it (`chatApp`) where the suggestion or a server on
/// this computer says, and the `list` it is on. Its name is only what it calls itself, and is marked so. Whoever
/// suggests wrote both texts, so they are given as words show them; the `payload` has them as they were signed.
pub(crate) fn with_chat_apps(env: &Env, account: &str, all: &[colophon_core::v05::account::ProposalInfo]) -> CliResult<Vec<Value>> {
    let mut known = BTreeMap::new();
    if !all.is_empty() {
        for member in crate::dir::list_members(&env.root).unwrap_or_default().into_iter().filter(|m| m.account == account) {
            known.extend(suggestions(&member.path));
        }
    }
    all.iter()
        .map(|p| {
            let mut v = serde_json::to_value(p).map_err(|e| CliError::local(e.to_string()))?;
            // One of several records says itself which chat app it was made for.
            let several = (p.kind == suggest::KIND).then_some(&p.payload);
            let noted = || {
                let mut app = known.get(&p.id).cloned()?;
                app["callsItself"] = json!(names::shown_name(app["callsItself"].as_str().unwrap_or_default()));
                Some(app)
            };
            if let Some(app) = several.and_then(suggest::shown_chat_app).or_else(noted) {
                v["chatApp"] = app;
            }
            if let Some(list) = several.and_then(suggest::shown_list) {
                v["list"] = list;
            }
            Ok(v)
        })
        .collect()
}

/// The chat apps behind this member's suggestions, by the suggestion's ID: `{"id", "callsItself"}`.
pub(crate) fn suggestions(member: &Path) -> BTreeMap<String, Value> {
    let kept = fs::read_to_string(member.join("mcp-pairings").join(SUGGESTED)).unwrap_or_default();
    kept.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| Some((v["proposal"].as_str()?.to_string(), json!({"id": v["pairing"], "callsItself": v["name"]}))))
        .collect()
}

/// The relay's own sentence, marked as such.
fn relay_says(note: &str) -> String {
    if note.is_empty() { String::new() } else { format!(" The relay says: {note:?}.") }
}

/// Where a sign-in returns to, in words: an app's own scheme can look like a site. It comes before the name the
/// chat app gives itself, which can hold anything.
fn place(returns_to: &str) -> String {
    match returns_to.strip_suffix(':') {
        Some(scheme) => format!("an app on that device ({scheme})"),
        None => returns_to.to_string(),
    }
}

/// The command that lets a pairing use more tools of a program.
fn tools_command(tools: &[String], id: &str) -> String {
    format!("`colophon mcp-approve --tools {} {id}`", tools.join(","))
}

/// `, may save in …` for a pairing that may.
fn saves(p: &Value) -> String {
    let names: Vec<&str> = p["save"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if names.is_empty() { String::new() } else { format!(", may save what you ask for in {}", names.join(", ")) }
}

/// The member's own end, from its last verified standing.
fn member_end(dir: &crate::dir::MemberDir) -> Option<i64> {
    crate::state::load(dir)
        .ok()?
        .standing?
        .get("expires_ms")?
        .as_i64()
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
    let mut allowed = Allowed::default();
    let mut days = DEFAULT_DAYS;
    let mut wait = None;
    let mut code = None;
    let mut tools: Option<Vec<String>> = None;
    let mut yes = false;
    let mut positional = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| usage(format!("{a} needs a value")))
        };
        match a.as_str() {
            "--propose" => allowed.propose = true,
            "--yes" => yes = true,
            "--save" => allowed.save = value()?.split(',').map(|n| n.trim().to_string()).collect(),
            "--tools" => tools = Some(value()?.split(',').map(|n| n.trim().to_string()).collect()),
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
    let app = App::of(pairings.server().as_ref());
    let mut ends = now + days * DAY_MS;
    if let Some(m) = member_end(&dir) {
        ends = ends.min(m);
    }
    match name {
        "mcp-pairings" => {
            let mut list = pairings.list(now);
            if let Some(app) = &app {
                for p in list.iter_mut().filter(|p| p["state"] == "approved") {
                    let id = p["id"].as_str().unwrap_or_default().to_string();
                    p["app"] = json!({"command": app.command, "tools": pairings.app_tools(&id, &app.command), "newTools": app.new_tools(&pairings, &id), "pages": app.pages});
                }
            }
            let text = if list.is_empty() {
                "No chat apps have access.".to_string()
            } else {
                list.iter()
                    .map(|p| match p["state"].as_str() {
                        Some("pending") => format!(
                            "{:?}  asks for access for {}, code {} (allow it with `colophon mcp-approve {}`)",
                            p["name"].as_str().unwrap_or("?"),
                            place(p["returnsTo"].as_str().unwrap_or("?")),
                            p["code"].as_str().unwrap_or("?"),
                            p["code"].as_str().unwrap_or("?")
                        ),
                        _ => format!(
                            "{}  {}  until {}{}{}{}",
                            p["name"].as_str().unwrap_or("?"),
                            p["id"].as_str().unwrap_or("?"),
                            p["ends"].as_str().map(crate::words::day_text).unwrap_or_else(|| "?".into()),
                            if p["propose"] == true {
                                ", may suggest changes"
                            } else {
                                ""
                            },
                            if app.is_some() { String::new() } else { saves(p) },
                            match names(&p["app"]["newTools"]) {
                                n if n.is_empty() => String::new(),
                                n => format!("; new tools it can't use yet: {} (allow them with {})", n.join(", "), tools_command(&n, p["id"].as_str().unwrap_or("?"))),
                            }
                        ),
                    })
                    .chain(list.iter().any(|p| p["state"] == "pending").then(|| format!("{RELAY_READS}{}", app_answers(app.as_ref()))))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok(ok(json!({"ok": true, "pairings": list}), text))
        }
        "mcp-approve" | "mcp-deny" => {
            let approve = name == "mcp-approve";
            if let Some(n) = allowed.save.iter().find(|n| !writes(&dir, n)) {
                return Err(CliError::refused("notGranted", &format!("this key can't change anything in {n} itself, so it can't let a chat app save there")));
            }
            if !approve && (tools.is_some() || yes) {
                return Err(usage("mcp-deny takes the code and nothing else"));
            }
            if let Some(more) = tools {
                let [id] = positional.as_slice() else {
                    return Err(usage("mcp-approve --tools <a,b> <pairing id> (mcp-pairings lists them)"));
                };
                if wait.is_some() || code.is_some() || allowed != Allowed::default() {
                    return Err(usage("--tools adds tools to a chat app that has access, and nothing else"));
                }
                let Some(app) = &app else {
                    return Err(CliError::refused("notRunning", "no relay server with --through is running here"));
                };
                let Some(p) = pairings.list(now).into_iter().find(|p| p["id"] == id.as_str() && p["state"] == "approved") else {
                    return Err(CliError::refused("pairingNotFound", "no chat app with access has that pairing ID"));
                };
                if let Some(n) = more.iter().find(|n| !app.tools.iter().flatten().any(|t| t == *n)) {
                    return Err(CliError::refused("unknownTool", &format!("the program has no tool {n:?}")));
                }
                pairings.let_app(id, &app.command, &more)?;
                return Ok(ok(
                    json!({"ok": true, "pairing": id, "tools": pairings.app_tools(id, &app.command)}),
                    format!("\"{}\" may now also use {} of the program {:?}.{}", p["name"].as_str().unwrap_or("?"), more.join(", "), app.command, app.shows(&more)),
                ));
            }
            if app.as_ref().is_some_and(|a| approve && a.tools.is_none()) {
                return Err(CliError::refused("notRunning", "the program behind the relay server is still starting, so its tools aren't known yet: try again in a moment"));
            }
            if app.is_some() && !allowed.save.is_empty() {
                return Err(CliError::refused("notGranted", "a chat app can't save through the app this relay server runs (`--through`): it reads and, with --propose, suggests"));
            }
            let v = match (wait, positional.as_slice()) {
                (Some(secs), []) if approve => {
                    let p = pairings.next_pending(env, secs)?;
                    env.say(&format!(
                        "A chat app that returns to {} asks for access. It calls itself {:?} ({}). {RELAY_READS}{}{} Its code: {}",
                        place(colophon_core::gateway::sign_in::returns_to(p["redirect"].as_str().unwrap_or("?"))),
                        p["name"].as_str().unwrap_or("?"),
                        p["clientId"].as_str().unwrap_or("?"),
                        app_answers(app.as_ref()),
                        relay_says(p["client"].as_str().unwrap_or_default()),
                        p["code"].as_str().unwrap_or("?")
                    ));
                    let shown = match code {
                        Some(c) => {
                            // A code given beforehand is no yes to what was just shown.
                            if app.is_some() {
                                agree(env, yes)?;
                            }
                            c
                        }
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
                            "the codes do not match: nothing was allowed, and the request still waits",
                        ));
                    }
                    pairings.answer(&p, true, &allowed, ends)?
                }
                (None, [c]) => {
                    if let Some(app) = app.as_ref().filter(|_| approve) {
                        env.say(app_answers(Some(app)).trim_start());
                        agree(env, yes)?;
                    }
                    pairings.decide(c, approve, &allowed, ends, env.now())?
                }
                _ => {
                    return Err(usage(format!(
                        "{name} <code>, or mcp-approve --wait <seconds> [--code <code>]"
                    )))
                }
            };
            if let (true, Some(App { command, tools: Some(all), .. })) = (approve, &app) {
                pairings.let_app(v["id"].as_str().unwrap_or_default(), command, all)?;
            }
            let unable = approve && allowed.propose && !suggests(&dir);
            let text = if approve {
                format!(
                    "Let \"{}\" in until {}{}.{}{}{}",
                    v["name"].as_str().unwrap_or("?"),
                    v["ends"].as_str().map(crate::words::day_text).unwrap_or_else(|| "?".into()),
                    saves(&v),
                    if allowed.save.is_empty() { "" } else {
                        " The library only has the chat app's word for what you asked: undo what you didn't (`agent undo`), or end it with `mcp-revoke`."
                    },
                    if unable { " It can only read, though: this computer's key may not suggest changes itself." } else { "" },
                    app_answers(app.as_ref())
                )
            } else {
                format!("Didn't let \"{}\" in.", v["name"].as_str().unwrap_or("?"))
            };
            let mut value = json!({"ok": true, "pairing": v});
            if unable {
                value["canSuggest"] = json!(false);
            }
            Ok(ok(value, text))
        }
        "mcp-status" => {
            let server = pairings.server();
            let paired = pairings
                .list(now)
                .into_iter()
                .filter(|p| p["state"] == "approved")
                .count();
            let connected = server.as_ref().is_some_and(|v| v["connected"] == true);
            let access = server.as_ref().map(|v| v["access"].clone()).unwrap_or(Value::Null);
            let apps = match paired {
                1 => "1 chat app has access".to_string(),
                n => format!("{n} chat apps have access"),
            };
            let text = match &server {
                None => format!("No relay server is running here. {apps}."),
                Some(v) => format!(
                    "The relay server is running ({}since {}). {apps}.{}",
                    if connected {
                        "connected, "
                    } else {
                        "not connected, "
                    },
                    v["since"].as_str().map(crate::words::day_text).unwrap_or_else(|| "?".into()),
                    access["words"]
                        .as_str()
                        .map(|w| format!(" {w}"))
                        .unwrap_or_default()
                ),
            };
            Ok(ok(
                json!({"ok": true, "running": server.is_some(), "connected": connected,
                    "since": server.as_ref().map(|v| v["since"].clone()), "paired": paired,
                    "access": access["state"]}),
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
            let id = &whole_id(id);
            let v = pairings.revoke(id, now)?;
            Ok(ok(
                json!({"ok": true, "pairing": v}),
                format!(
                    "Ended \"{}\"'s access. It can connect again with a new code.",
                    v["name"].as_str().unwrap_or("?")
                ),
            ))
        }
        other => Err(usage(format!("unknown command `{other}`"))),
    }
}

// ---------------------------------------------------------------------------------------------
// What a pairing may call.

/// Answer one authenticated gateway message with that pairing's permissions.
/// The member session is shared, but the pairing and its approval last one call. No end is set to it here.
pub fn answer_call(
    member: &mut MemberTools<'_>,
    call: &GatewayCall,
    namespaces: Option<&[String]>,
) -> Option<Value> {
    answer_until(None, member, call, namespaces)
}

/// [`answer_call`] for a chat app that waits until `end`.
fn answer_until(end: Option<Instant>, member: &mut MemberTools<'_>, call: &GatewayCall, namespaces: Option<&[String]>) -> Option<Value> {
    member.env.transport.until(end);
    let reply = Server::initialized(PairingTools { member: &mut *member, call, namespaces, end, left_out: Vec::new() }).handle(&call.body);
    member.env.transport.until(None);
    reply
}

struct PairingTools<'m, 'env> {
    member: &'m mut MemberTools<'env>,
    call: &'m GatewayCall,
    namespaces: Option<&'m [String]>,
    /// When the chat app stops waiting.
    end: Option<Instant>,
    left_out: Vec<String>,
}

impl Surface for PairingTools<'_, '_> {
    fn list(&mut self) -> Vec<Spec> {
        let offered = chat_names(&self.member.offered_to(self.call, self.namespaces));
        for why in &offered.left_out {
            self.member.env.say(&format!("a tool this chat app isn't offered: {why}"));
        }
        self.left_out = offered.left_out;
        offered.tools
    }

    fn left_out(&mut self) -> Vec<String> {
        std::mem::take(&mut self.left_out)
    }

    fn call(&mut self, tool: &str, input: Value, request_id: Option<&str>) -> Called {
        // What it is offered comes first: only among those is a name sure to mean one tool.
        let mut all = self.member.session.tools();
        all.extend(self.member.agent_for(self.call));
        let offered = pairing_tools(&all, self.call.from.allowed.propose, self.namespaces);
        if let Some(section) = list_section(&offered, tool) {
            // No other section's tool can be on it: a relay counted this call for this one.
            let only = [section];
            let own = pairing_tools(&offered, true, Some(&only));
            let asked = section_list(&only[0], &own, input, request_id);
            return self.member.suggest(self.end, &asked, (self.call, Some(&only)));
        }
        let tool = from_chat(&offered, tool).or_else(|| from_chat(&all, tool)).map_or(tool, |t| t.name.as_str());
        self.member.dispatch(tool, input, request_id, Some((self.call, self.namespaces)))
    }
}

/// A pairing's ID with its dashes: suggestions name it without them.
fn whole_id(id: &str) -> String {
    match (id.len(), id.is_ascii()) {
        (32, true) => [&id[..8], &id[8..12], &id[12..16], &id[16..20], &id[20..]].join("-"),
        _ => id.to_owned(),
    }
}

/// The relay's origin: https, or http on this machine.
pub fn relay_origin(v: &str) -> CliResult<String> {
    gateway::relay_origin(v).map_err(|_| usage("--relay is the relay's https origin, with no path"))
}

/// One bearer token from a regular mode-0600 file.
pub(crate) fn read_token(path: &str) -> CliResult<String> {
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

/// The served key's session: a server doesn't take up a key that was just let in.
pub(crate) fn open_reading(env: &mut Env, dir: crate::dir::MemberDir) -> CliResult<Session> {
    let _reading = Reading::begin(true);
    let mut session = crate::join::open(env, dir)?;
    session.name_app(MCP_APP);
    Ok(session)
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
    (agent, hears): (Option<Brief>, bool),
) -> CliResult<Reply> {
    use std::io::{BufRead, BufReader, Read};
    let dir = select_member(&env.root, wanted)?;
    let mut session = open_reading(env, dir)?;
    if let Some(brief) = &agent {
        crate::agent::ready(env, &mut session, brief)?;
    }
    let mut env2 = Env::process(env.root.clone(), false);
    let tools = HttpTools {
        inner: MemberTools {
            env: &mut env2,
            session,
            synced_ms: None,
            agent,
            hears,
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

/// The local HTTP surface can call every member tool in the served namespaces.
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

pub(crate) type Socket = tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<std::net::TcpStream>>;

pub(crate) fn set_timeout(s: &mut Socket, ms: u64) {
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

/// Serve the member's tools, or a standing agent's, through the relay until the process ends, reconnecting with backoff.
pub fn serve(env: &mut Env, wanted: Option<&str>, rest: &[String], agent: Option<Brief>) -> CliResult<Reply> {
    let mut relay = None;
    let mut namespaces = None;
    let mut http = None;
    let mut token_file = None;
    let mut origins: Vec<String> = Vec::new();
    let mut hears = false;
    let mut through = None;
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
            "--through" if agent.is_none() => through = Some(crate::through::read(&value()?)?),
            "--save" if agent.is_some() => hears = true,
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
    if agent.is_some() && namespaces.is_some() {
        return Err(usage("the brief names the namespace; leave --namespaces out"));
    }
    if through.is_some() && relay.is_none() {
        return Err(usage("--through goes with --relay: on this computer an agent can start the program itself"));
    }
    if let Some(port) = http {
        if relay.is_some() {
            return Err(usage("--relay cannot be combined with --http"));
        }
        let file = token_file.ok_or_else(|| usage("--http needs --token-file <0600 file>"))?;
        let token = read_token(&file)?;
        return serve_http(env, wanted, port, &token, &origins, namespaces, (agent, hears));
    }
    if hears {
        return Err(usage("a chat app's leave to save is given to each one: mcp-approve --save <section>"));
    }
    let origin = relay.ok_or_else(|| {
        usage("mcp takes --relay <origin> or --http <port>, or nothing to serve standard input")
    })?;
    let dir = select_member(&env.root, wanted)?;
    let pairings = Pairings::open(&dir.path)?;
    let identity = Identity::load_or_create(&pairings, &origin, &mut rng()?).map_err(cli)?;
    let mut session = open_reading(env, dir)?;
    if let Some(brief) = &agent {
        crate::agent::ready(env, &mut session, brief)?;
    }
    let account = session.member.account.clone();
    let root = env.root.clone();
    trim_suggestions(&pairings)?;
    let library = Library::start(session, agent, move || Env::process(root, false));
    // The CLI names no app on the relay's paths; it names its library, so a charging relay can
    // ask whether the library pays for chat apps.
    let mut device = GatewayDevice::new(&identity, None);
    let mut server = Served {
        library: account,
        access: None,
        proved: false,
        end: None,
        ended: false,
        synced: env.now(),
        through,
    };
    println!("{}", identity.tunnel());
    server.status(&pairings, false, env.now());
    let mut backoff = 1_000u64;
    let mut first = true;
    loop {
        if !first {
            eprintln!("colophon mcp: reconnecting to the relay");
        }
        first = false;
        match connect_once(env, &identity, &pairings, &mut device, &library, namespaces.as_deref(), &mut server) {
            Ok(()) => backoff = 1_000,
            Err(e) if library.ended() => return Err(e),
            Err(e) => eprintln!("colophon mcp: relay disconnected: {}", crate::words::plain(e.detail())),
        }
        (env.sleep)(backoff);
        backoff = (backoff * 2).min(60_000);
    }
}

/// How often the server catches up with the home while no chat app calls, to learn of a removal.
const STANDING_MS: i64 = 5 * 60_000;

/// What the running server knows besides the tunnel: its library, the relay's last word on paid
/// access, and the member's own end.
struct Served {
    library: String,
    access: Option<ChatAccess>,
    /// A membership proof went out on this connection.
    proved: bool,
    /// The member's end as last seen.
    end: Option<i64>,
    /// The member lost access, and its pairings ended.
    ended: bool,
    /// The last catch-up with the home.
    synced: i64,
    /// The app whose tools are served in place of the member's.
    through: Option<Through>,
}

impl Served {
    fn app(&self) -> Option<App> {
        self.through.as_ref().map(|t| App { command: t.command().into(), tools: t.tools().map(<[String]>::to_vec), pages: t.with_page() })
    }

    /// Does what the app's program is ready for, and gives the answers. The tools it has go to the pairing commands,
    /// and whoever runs this server hears which chat apps can't use one yet.
    fn step_app(&mut self, library: &Library, namespaces: Option<&[String]>, wire: &mut Wire<'_>) -> CliResult<Vec<Answered>> {
        let Some(through) = &mut self.through else { return Ok(Vec::new()) };
        let (known, pages) = (through.tools().map(<[String]>::to_vec), through.with_page());
        let command = through.command().to_string();
        let out = through.step(library, namespaces, &mut AppDoor { wire: &mut *wire, command })?;
        let (pairings, now) = (wire.pairings, wire.env.now());
        let more = through.tools() != known.as_deref();
        if more || through.with_page() != pages {
            self.status(pairings, true, now);
        }
        if more {
            if let Some(app) = self.app() {
                for p in pairings.list(now).iter().filter(|p| p["state"] == "approved") {
                    let id = p["id"].as_str().unwrap_or_default();
                    let new = app.new_tools(pairings, id);
                    if !new.is_empty() {
                        eprintln!(
                            "colophon mcp: {:?} can't use these tools of the program before you allow them: {}. Allow them with {}.",
                            p["name"].as_str().unwrap_or("?"), new.join(", "), tools_command(&new, id)
                        );
                    }
                }
            }
        }
        Ok(out)
    }

    /// Lets the library work while the tunnel goes on.
    fn ask<T: Send + 'static>(
        &mut self,
        library: &Library,
        wire: &mut Wire<'_>,
        work: impl FnOnce(&mut MemberTools<'_>) -> T + Send + 'static,
    ) -> CliResult<T> {
        let mut door = AppDoor { wire, command: self.through.as_ref().map(|t| t.command().to_string()).unwrap_or_default() };
        let through = &mut self.through;
        library.ask(work, &mut || match through {
            Some(t) => t.meanwhile(&mut door),
            None => door.wire.meanwhile(Vec::new()),
        })
    }

    fn status(&self, pairings: &Pairings, connected: bool, since: i64) {
        let access = self.access.as_ref().map(|a| {
            json!({"state": format!("{:?}", a.state), "words": access_words(a), "until": a.until})
        });
        let _ = pairings.write_json(
            STATUS,
            &json!({"pid": std::process::id(), "connected": connected,
                "since": colophon_core::v05::write::format_date(since), "access": access, "through": self.through.as_ref().map(|t| json!({"command": t.command(), "tools": t.tools(), "pages": t.with_page()}))}),
        );
    }

    /// Ends the pairings that would outlive the member's own access, and all of them once the
    /// member is removed or its access ends.
    fn follow_standing(&mut self, library: &Library, wire: &mut Wire<'_>) -> CliResult<()> {
        use colophon_core::v05::account::Standing;
        let (revoked, end) = self.ask(library, wire, |member| match member.session.engine.account().me() {
            Standing::Member(m) => (m.member.revoked_at.is_some(), m.expires_ms),
            _ => (false, None),
        })?;
        let (pairings, now) = (wire.pairings, wire.env.now());
        if revoked || end.is_some_and(|e| now > e) {
            let n = pairings.core().clamp(None, now).unwrap_or(0);
            if !self.ended || n > 0 {
                let when = match (revoked, end) {
                    (false, Some(e)) => format!("ended on {}", crate::words::day(e)),
                    _ => "was removed".to_string(),
                };
                eprintln!(
                    "colophon mcp: this agent's access to the library {when}, so its chat apps can't read any more. \
                     Ask a device with the library to let this machine in again."
                );
            }
            self.ended = true;
            return Ok(());
        }
        self.ended = false;
        if end != self.end {
            if let Some(e) = end {
                let n = pairings.core().clamp(Some(e), now).unwrap_or(0);
                if n > 0 {
                    eprintln!(
                        "colophon mcp: this agent's access now ends on {}; {n} chat apps that had longer now end with it.",
                        crate::words::day(e)
                    );
                }
            }
            self.end = end;
        }
        Ok(())
    }
}

/// The open tunnel to the relay: what goes on while the library is at work.
struct Wire<'a> {
    env: &'a mut Env,
    socket: &'a mut Socket,
    pairings: &'a Pairings,
    device: &'a mut GatewayDevice,
    /// The chat apps' messages that came, and when.
    calls: VecDeque<(GatewayCall, Instant)>,
    /// What else came.
    events: VecDeque<GatewayEvent>,
    /// The tunnel broke while nobody could be told.
    broken: Option<CliError>,
}

impl Wire<'_> {
    fn send(&mut self, frames: Vec<String>) -> CliResult<()> {
        use tungstenite::Message;
        for f in frames {
            self.socket.send(Message::text(f)).map_err(|e| CliError::transport(e.to_string()))?;
        }
        Ok(())
    }

    fn answer(&mut self, answers: Vec<Answered>) -> CliResult<()> {
        for (call, reply) in answers {
            let frame = self.device.answer(call, reply, self.env.now(), self.pairings, fresh()?).map_err(cli)?;
            self.send(vec![frame])?;
        }
        Ok(())
    }

    /// Keeps the tunnel alive, and asks for a selection code when `mcp-code` wants one.
    fn beat(&mut self) -> CliResult<()> {
        let now = self.env.now();
        let frames = self.device.tick(now).map_err(cli)?;
        self.send(frames)?;
        if self.pairings.read_json(CODE_REQUEST).is_some() {
            GatewayStore::remove(self.pairings, CODE_REQUEST);
            let frames = self.device.ask_code(now);
            self.send(frames)?;
        }
        Ok(())
    }

    /// Reads one message, if one comes within `ms`. True when one came.
    fn read(&mut self, ms: u64) -> CliResult<bool> {
        use tungstenite::Message;
        set_timeout(self.socket, ms);
        let msg = match self.socket.read() {
            Ok(m) => m,
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) =>
            {
                return Ok(false)
            }
            Err(e) => return Err(CliError::transport(e.to_string())),
        };
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Close(_) => return Err(CliError::transport("the relay closed the tunnel")),
            _ => return Ok(true),
        };
        let came = Instant::now();
        let out = self.device.receive(&text, self.env.now(), self.pairings, &mut Deferred, fresh()?);
        self.calls.extend(out.calls.into_iter().map(|c| (c, came)));
        for event in out.events {
            match event {
                // `mcp-code` waits for it a few seconds only.
                GatewayEvent::SelectionCode(c) => {
                    println!("Chat app selection code: {c}");
                    eprintln!("colophon mcp: give the chat app this code to find this machine: {c}");
                    let _ = self.pairings.write_json(CODE_REPLY, &json!({"code": c}));
                }
                other => self.events.push_back(other),
            }
        }
        self.send(out.frames)?;
        Ok(true)
    }

    /// One short turn while the library is at work. A tunnel that broke is told of afterwards.
    fn meanwhile(&mut self, ready: Vec<Answered>) {
        if self.broken.is_some() {
            return;
        }
        let turn = |w: &mut Self| {
            w.answer(ready)?;
            w.beat()?;
            for _ in 0..16 {
                if !w.read(1)? {
                    break;
                }
            }
            Ok(())
        };
        self.broken = turn(self).err();
    }
}

const OLDER_RELAY: &str = "Connected. Chat apps that have access keep working. This relay hasn't announced the newer sign-in yet, \
    so a new chat app may have to wait for the relay's update before it can finish signing in. Nothing needs fixing here.";

/// The relay's word on paid access, as a person reads it.
fn access_words(a: &ChatAccess) -> String {
    let by = match a.by.as_deref() {
        Some("home") => " (your rented home)",
        Some("app") => " (a purchase in one of your apps)",
        _ => "",
    };
    match a.state {
        AccessState::Covered => match a.until {
            Some(u) => format!("Chat apps are paid for through {}{by}.", crate::words::day(u)),
            None => format!("Chat apps are paid for{by}."),
        },
        AccessState::Free => "This relay doesn't charge for chat apps (a development relay).".into(),
        AccessState::NotCovered | AccessState::OtherKind => "This library has no paid access for chat apps \
            through the relay, so chat apps are refused. Agents on this machine can use `colophon mcp` with no relay, \
            for free."
            .into(),
        AccessState::Unchecked => "The relay can't check this library's paid access right now. Chat apps may be \
            refused until it can; the server keeps trying."
            .into(),
        AccessState::Unnamed | AccessState::BadProof => "The relay couldn't confirm that this machine belongs to \
            the library. Run `colophon sync`, then start the server again."
            .into(),
    }
}

fn connect_once(
    env: &mut Env,
    identity: &Identity,
    pairings: &Pairings,
    device: &mut GatewayDevice,
    library: &Library,
    namespaces: Option<&[String]>,
    server: &mut Served,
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
    let mut headers = identity.connect_headers(platform);
    headers.push(("X-Colophon-Library".into(), server.library.clone()));
    for (name, value) in headers {
        let value = tungstenite::http::HeaderValue::from_str(&value)
            .map_err(|e| CliError::local(e.to_string()))?;
        let name = tungstenite::http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| CliError::local(e.to_string()))?;
        h.insert(name, value);
    }
    let (mut socket, _) = tungstenite::connect(request)
        .map_err(|e| CliError::transport(format!("could not open the tunnel: {e}")))?;
    eprintln!("colophon mcp: connected to the relay");
    server.proved = false;
    server.status(pairings, true, env.now());
    let tunnel = identity.tunnel();
    let mut wire = Wire {
        env: &mut *env, socket: &mut socket, pairings, device: &mut *device, calls: VecDeque::new(), events: VecDeque::new(), broken: None,
    };
    let result = tunnel_loop(&mut wire, library, namespaces, server, &tunnel);
    server.status(pairings, false, env.now());
    // Nobody hears the answers to this connection's messages any more.
    if let Some(through) = &mut server.through {
        through.forget();
    }
    device.closed();
    result
}

/// Signs a fresh membership proof for the relay's checker and returns the frame that carries it.
fn membership_frame(member: &mut MemberTools, library: &str, tunnel: &str, checker: &str) -> CliResult<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let body = gateway::membership_body(library, tunnel);
    let call = member.session.sign_call(
        checker,
        colophon_core::v05::calls::MEMBERSHIP,
        gateway::membership_args(&body),
    )?;
    Ok(gateway::membership_frame(
        &format!("Colophon {}", URL_SAFE_NO_PAD.encode(call)),
        &body,
    ))
}

fn tunnel_loop(
    wire: &mut Wire<'_>,
    library: &Library,
    namespaces: Option<&[String]>,
    server: &mut Served,
    tunnel: &str,
) -> CliResult<()> {
    server.follow_standing(library, wire)?;
    let frames = wire.device.opened(wire.env.now());
    wire.send(frames)?;
    loop {
        if let Some(e) = wire.broken.take() {
            return Err(e);
        }
        wire.beat()?;
        let now = wire.env.now();
        if now - server.synced >= STANDING_MS {
            server.synced = now;
            let caught_up = server.ask(library, wire, |member| {
                let _reading = Reading::begin(true);
                let caught_up = member.session.sync(member.env).map(drop);
                member.session.note_not_following(member.env);
                caught_up
            })?;
            if let Err(e) = caught_up {
                eprintln!("colophon mcp: couldn't catch up with the home: {}", crate::words::plain(e.detail()));
            }
            server.follow_standing(library, wire)?;
        }
        let answers = server.step_app(library, namespaces, wire)?;
        if !answers.is_empty() {
            wire.answer(answers)?;
            server.follow_standing(library, wire)?;
        }
        while let Some(event) = wire.events.pop_front() {
            heard(event, wire, library, server, tunnel)?;
        }
        while let Some((call, came)) = wire.calls.pop_front() {
            let answered = match &mut server.through {
                // What it doesn't answer at once comes from `step_app`.
                Some(app) => {
                    let command = app.command().to_string();
                    app.take(call, came, &mut AppDoor { wire: &mut *wire, command })
                }
                None => {
                    let served = namespaces.map(<[String]>::to_vec);
                    let number = call.call;
                    let reply = server.ask(library, wire, move |member| {
                        answer_until(Some(came + crate::through::ANSWER), member, &call, served.as_deref())
                    })?;
                    Some((number, reply))
                }
            };
            if answered.is_some() {
                wire.answer(answered.into_iter().collect())?;
            }
            if server.through.is_none() {
                // A call caught up with the home: a removal it learned of ends the pairings now.
                server.synced = wire.env.now();
                server.follow_standing(library, wire)?;
            }
        }
        // While the app works, its lines are looked at often; the socket waits no longer than that.
        wire.read(if server.through.as_ref().is_some_and(Through::busy) { 20 } else { 1_000 })?;
    }
}

/// What the relay said besides the chat apps' messages.
fn heard(event: GatewayEvent, wire: &mut Wire<'_>, library: &Library, server: &mut Served, tunnel: &str) -> CliResult<()> {
    match event {
        GatewayEvent::PairingRequested { name, client, returns_to, code } => eprintln!(
            "colophon mcp: a chat app that returns to {} asks for access. It calls itself {name:?}. {RELAY_READS}{}{} Its code is {code}. Allow it with `colophon mcp-approve {code}`.",
            names::shown(&place(&returns_to)),
            app_answers(server.app().as_ref()),
            relay_says(&client)
        ),
        GatewayEvent::Access(a) => {
            // The relay asks for proof once per connection: sign it with this member's key.
            if !a.state.serves() && !server.proved {
                if let Some(checker) = a.checker.clone() {
                    server.proved = true;
                    let (named, tunnel) = (server.library.clone(), tunnel.to_string());
                    match server.ask(library, wire, move |member| membership_frame(member, &named, &tunnel, &checker))? {
                        Ok(f) => wire.send(vec![f])?,
                        Err(e) => eprintln!(
                            "colophon mcp: couldn't prove this machine belongs to the library: {}",
                            crate::words::plain(e.detail())
                        ),
                    }
                    return Ok(());
                }
            }
            if server.access.as_ref() != Some(&a) {
                eprintln!("colophon mcp: {}", access_words(&a));
                if !a.sign_in {
                    eprintln!("colophon mcp: {OLDER_RELAY}");
                }
            }
            server.access = Some(a);
            server.status(wire.pairings, true, wire.env.now());
        }
        GatewayEvent::Used { .. } | GatewayEvent::CodeUnavailable | GatewayEvent::SelectionCode(_) => {}
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use colophon_core::gateway::sign_in::{self, SignIn};
    use colophon_core::gateway::READ;

    #[test]
    fn what_a_relay_and_a_program_say_draws_nothing() {
        let bad = "x\u{1b}[2K\r\u{9b}\u{202e}\u{2066}\n  Its check: 2222";
        let app = App { command: bad.into(), tools: Some(vec!["read".into(), bad.into()]), pages: vec![bad.into()] };
        for text in [app_answers(Some(&app)), relay_says(bad)] {
            assert!(crate::words::is_plain(&json!(text)), "{text:?}");
        }
    }

    #[test]
    fn pairings_live_in_the_member_directory() {
        let d =
            std::env::temp_dir().join(format!("colophon-relay-{}", hex(&fresh().unwrap()[..6])));
        fs::create_dir_all(&d).unwrap();
        let p = Pairings::open(&d).unwrap();
        let signing_in = SignIn::read(&json!({"name": "Chat", "clientId": "chat.example", "redirect": "https://chat.example/cb",
                                              "challenge": "A".repeat(43), "scopes": [READ]})).unwrap();
        let asked = p
            .core()
            .request(
                &signing_in,
                0,
                &mut rng().unwrap(),
            )
            .unwrap();
        let code = &sign_in::code(&signing_in.digest(asked["nonce"].as_str().unwrap()).unwrap());
        assert!(p.decide("000-000x", true, &Allowed::default(), 10, 0).is_err());
        p.decide(code, true, &Allowed::suggesting(), 5_000, 0).unwrap();
        assert!(
            p.decide(code, true, &Allowed::suggesting(), 5_000, 0).is_err(),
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

    #[cfg(unix)]
    #[test]
    fn each_proposal_keeps_its_place_and_only_its_own_chat_app() {
        use std::os::unix::fs::DirBuilderExt;
        let root = std::env::temp_dir().join(format!("colophon-relay-{}", hex(&fresh().unwrap()[..6])));
        let account = "a".repeat(64);
        let kept = crate::dir::MemberDir::new(&root, &account, "owner").unwrap();
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        kept.open(true).unwrap();
        let member = kept.path;
        fs::create_dir_all(member.join("mcp-pairings")).unwrap();
        fs::write(member.join("member.json"), "{}").unwrap();
        fs::write(member.join("mcp-pairings").join(SUGGESTED), "{\"proposal\":\"p2\",\"pairing\":\"x\",\"name\":\"Chat\"}\n").unwrap();
        let all: Vec<_> = ["p3", "p2", "p1"]
            .map(|id| colophon_core::v05::account::ProposalInfo {
                namespace: "garden".into(), id: id.into(), proposer: "k".into(), kind: "note".into(),
                payload: Value::Null, state: "pending".into(), by: None, final_: false,
            })
            .into();
        let env = Env::process(root.clone(), false);
        let told = with_chat_apps(&env, &account, &all).unwrap();
        let seen: Vec<_> = told.iter().map(|v| (v["id"].as_str().unwrap(), v["chatApp"]["callsItself"].as_str())).collect();
        assert_eq!(seen, [("p3", None), ("p2", Some("Chat")), ("p1", None)]);
        let _ = fs::remove_dir_all(root);
    }
}
