//! `colophon mcp --relay <origin> --through <command>`: an app's own tools for chat apps.
//!
//! The command is an MCP server on standard input and output, one JSON-RPC message a line. This machine keeps
//! what the relay server always kept: the pairing, its end, the sealing and the member's key. The program
//! brings the tools and holds no key: what it needs from the library it asks Colophon for on the same pipe,
//! and gets exactly what that chat app may have.
//!
//! - **Start.** Colophon keeps the program running while the server runs. It sends one `initialize`, one
//!   `notifications/initialized` and one `tools/list` of its own (its caller's `pairing` is `colophon`), to know
//!   the tools. It answers each chat app's `initialize` and `ping` itself, so the program gets only `tools/list`
//!   and `tools/call`, and `resources/list` and `resources/read` where it has pages, one at a time.
//! - **Who asks.** Each carries `params._meta["colophon/caller"]`: `pairing` (never given to another chat app),
//!   `name` (the chat app chose it: to show, not to decide by) and `allowed.propose` (false too where this
//!   server's own key can't suggest). Every `colophon/…` key a
//!   chat app sends is dropped, except `colophon/requestId`. A program refuses a message without a caller.
//! - **Which tools.** Names are `section__tool`, the section in small letters and the app's own ([`tool_name`]):
//!   the relay drops other names and goes by the section when it checks payment. A person says yes to a program
//!   and the tools it has then ([`Door::tools`]); one that appears later is neither listed nor called before
//!   another yes. What a tool does can change without one.
//! - **Pages.** A tool can bring a page that the chat app shows beside its answer (MCP Apps), where the program says in
//!   its `initialize` answer that it has `resources`. The tool names it in `_meta.ui.resourceUri`:
//!   `ui://<section>/<name>`, the section that of the tool ([`page_address`]). The last list that has
//!   the tool decides, whoever asked for it. A chat app reads a page only while it may use a tool that names it, at
//!   that exact address, and gets the text of the page and whether it wants a border. What else the page asks for
//!   (other hosts, a camera, a domain) is left out, with a line in the terminal, so the chat app's default holds: no
//!   network. Any other address is taken out of the tool, which stays. The page runs in the chat app: that it is
//!   kept from the network and from the person's other pages is the chat app's word. Of a program without `resources` nothing
//!   of this is read or changed.
//! - **Section.** A tool can say in `_meta["colophon/section"]` which section of the library it works in, for a relay to charge
//!   by. That is the program's word, so it is held to it: while it answers that tool, or gives the tool's page, a `colophon/call` to
//!   another section is refused. So is any for a tool that no list has shown since this server started, and any while it gives a list
//!   of tools or pages: no one section is charged for that. A page counts for the tools that this chat app may use and its
//!   last list on this connection to the relay showed with it, and reaches the sections of all of them. A tool that names no section isn't held to one. The
//!   answer to `initialize` says that all of this is kept (`capabilities.experimental["colophon/section"]`); the program can't write there. The first word on a tool stands as long as this server runs; a later one, or one that names no section, is taken out.
//! - **The library.** While it answers message 7, the program may send
//!   `{"jsonrpc":"2.0","id":"a","method":"colophon/call","params":{"message":7,"tool":"notes__get","input":{},"requestId":"…"}}`.
//!   The result is what `colophon call` prints. It reads, and where the pairing may suggest, a write is kept as a
//!   suggestion of that chat app; it never writes, even when the member could. A pairing that ended is refused
//!   there too, and a request ID counts once for each chat app. With `groups` in place of `tool` and `input` it
//!   suggests a whole list at once ([`colophon_core::v05::account::Account::plan_list`]).
//! - **Time.** A message has [`ANSWER`] from the moment it came, less than a chat app waits. One still in line
//!   when a fifth of it is left is refused and never passed on. One the program has gets an error, the program
//!   `notifications/cancelled`, and its late answer is dropped; after two in a row that weren't
//!   the home's doing (the calls to the library took less than half the time together) the program is started again.
//!   No library call begins after that time, one that waits for the home gives up two seconds before it, and no call is
//!   ever repeated from here. [`Through::step`] never waits for the program; while it waits for the library,
//!   [`Door::meanwhile`] keeps the tunnel going and whoever's time is over still hears so.
//! - **End.** When the program stops, the open message gets an error, and it is started again after a pause that
//!   doubles up to a minute. To end it, its input is closed; whatever is left of its process group is killed
//!   [`GRACE`] later, or as soon as the command itself has ended: it has to stay in the foreground. A second
//!   process in the group does the same when this server is killed.
//!
//! What a tool gives back, its `_meta` included, passes unchanged. A page doesn't. What the program does outside the library is
//! its own: Colophon can't see it. It runs as the same user, so "holds no key" is a rule for it that nothing here
//! enforces. Its standard error goes to this server's as it is. It needs `/bin/sh`.
use crate::error::{CliError, CliResult};
use crate::mcp::{call_result, error, Called, Library, MemberTools, Server, Step, Surface, INVALID_PARAMS, INVALID_REQUEST, MAX_LINE, METHOD_NOT_FOUND, PROTOCOL_VERSIONS, REQUEST_ID_META};
use colophon_core::domain::{Effect, Spec};
use colophon_core::gateway::{mcp::pairing_tools, GatewayCall};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TryRecvError};
use std::time::{Duration, Instant};

/// How long a message has, from when it came. The relay gives a chat app's request 30 seconds.
pub const ANSWER: Duration = Duration::from_secs(25);
/// How long a program has to end by itself once its input is closed.
pub const GRACE: Duration = Duration::from_secs(2);
/// The `_meta` key that says who asks.
pub const CALLER_META: &str = "colophon/caller";
/// The pause before a program that stopped is started again: the old one is gone by then. It doubles…
const PAUSE: Duration = Duration::from_secs(3);
/// …up to this.
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// The names of all its tools together, in bytes: they are kept in small files beside the pairings.
const MAX_NAMES: usize = 3_000;
/// The longest name of a tool.
const MAX_NAME: usize = 64;
/// How many messages wait at most, and how many bytes of them.
const MAX_LINE_UP: (usize, usize) = (16, 4 << 20);
/// Ends its own process group once its input closes, which happens however this server ends.
const WATCH: &str = "while read -r _; do :; done; sleep 2; kill -9 0";
/// The longest command.
const MAX_COMMAND: usize = 1_000;
const BUSY: &str = "The app was still busy with something else, so this wasn't passed on. Nothing was done: ask again.";
const GAVE_UP: &str = "The app gave no answer in time. What was asked for may still have been done: look before asking again. \
    If the app passes the request ID on, asking again with the same one adds nothing twice to the library.";
const STOPPED: &str = "The app behind this connection stopped. What was asked for may still have been done: look before asking \
    again. If the app passes the request ID on, asking again with the same one adds nothing twice to the library.";
/// Before the program's own `instructions`.
const ABOUT: &str = "From the app behind this connection, in its own words:\n";
/// The most of them that is passed on, in characters.
const MAX_ABOUT: usize = 8_000;
/// JSON-RPC: the program gave no answer.
const NO_ANSWER: i64 = -32000;
/// MCP: no such resource.
const NOT_FOUND: i64 = -32002;
/// The extension by which chat apps show pages (MCP Apps).
const PAGES: &str = "io.modelcontextprotocol/ui";
/// The only kind of page there is.
const PAGE_TYPE: &str = "text/html;profile=mcp-app";
/// The `_meta` key of a tool for the section of the library it works in, and the capability that says a program is held to it.
const SECTION_META: &str = "colophon/section";
/// The older `_meta` key for a tool's page.
const OLD_PAGE_META: &str = "ui/resourceUri";
/// The longest address of a page.
const MAX_ADDRESS: usize = 200;
/// The longest page, in bytes. Written as JSON it is at most six times as long, which [`MAX_LINE`] holds. Sealed for the
/// relay, in base64 three times over, that is just under 15 MB: less than the 16 MiB many WebSockets take in one message.
const MAX_PAGE: usize = 1 << 20;
const NO_PAGE: &str = "The app gave no page that can be shown. The computer that runs it says why.";

/// What the relay server knows of a pairing. Each look reads it again: the pairing commands run beside the server.
pub trait Door {
    /// Whether the pairing still stands.
    fn live(&mut self, pairing: &str) -> bool;
    /// The tools of this program that a person let the pairing use.
    fn tools(&mut self, pairing: &str) -> Vec<String>;
    /// While a call waits for the library: sends these answers, keeps the tunnel going, and gives the messages
    /// that came with the moment they did.
    fn meanwhile(&mut self, ready: Vec<Answered>) -> Vec<(GatewayCall, Instant)>;
}

/// A message's answer: the call's number, and what to send (None for a notification).
pub type Answered = (u64, Option<Value>);

/// Whether a program may offer a tool of this name: `section__tool`, both beginning with a small letter, the section
/// in small letters and digits and not one of the shared ones. It is what relays and chat apps take: a chat app may
/// refuse a whole server for one other name, and Claude takes 64 characters.
pub fn tool_name(name: &str) -> bool {
    let Some((section, tool)) = name.split_once("__") else { return false };
    let plain = |s: &str, ok: fn(u8) -> bool| s.starts_with(|c: char| c.is_ascii_lowercase()) && s.bytes().all(ok);
    let first = |n: &str| n.split('.').next() == Some(section);
    name.len() <= MAX_NAME
        && plain(section, |c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && plain(tool, |c| c.is_ascii_alphanumeric() || c == b'_')
        && !matches!(section, "library" | "connections" | "colophon" | "agent")
        && !crate::modules().namespaces().any(first)
        && !colophon_core::catalog::default_namespaces().any(|d| first(d.namespace))
}

/// Whether a program with these tools may keep a page at this address: `ui://<section>/<name>`, the section of one of
/// the tools, the name in parts of letters, digits, `.`, `_` and `-` between slashes. There is one way to write each address: no `%`,
/// no empty part, no `.` or `..`.
pub fn page_address(address: &str, tool: &str) -> bool {
    tool.split_once("__").is_some_and(|(section, _)| colophon_agent::is_page(address, section))
}

/// What passes of a page's `_meta`, and the names of what doesn't.
fn page_meta(meta: Option<&Value>) -> (Option<Value>, Vec<String>) {
    let (mut kept, mut left_out) = (None, Vec::new());
    for (key, value) in meta.and_then(Value::as_object).into_iter().flatten() {
        match value.as_object().filter(|_| key == "ui") {
            Some(ui) => {
                for (key, value) in ui {
                    if key == "prefersBorder" && value.is_boolean() {
                        kept = Some(json!({"ui": {"prefersBorder": value}}));
                    } else {
                        left_out.push(format!("ui.{key}"));
                    }
                }
            }
            None => left_out.push(key.clone()),
        }
    }
    (kept, left_out)
}

/// The page at `address` as a chat app gets it, and the names of what was left out; or why it is none.
fn page(result: &Value, address: &str) -> Result<(Value, Vec<String>), String> {
    let Some([content]) = result["contents"].as_array().map(Vec::as_slice) else {
        return Err("the answer has one entry in `contents`".into());
    };
    if content["uri"] != address {
        return Err("the answer is for another address".into());
    }
    if content["mimeType"] != PAGE_TYPE {
        return Err(format!("its `mimeType` is exactly {PAGE_TYPE}"));
    }
    let Some(text) = content["text"].as_str().filter(|_| content.get("blob").is_none()) else {
        return Err("a page comes as `text`, not as `blob`".into());
    };
    if text.len() > MAX_PAGE {
        return Err(format!("a page is at most {MAX_PAGE} bytes, this one is {}", text.len()));
    }
    let (meta, left_out) = page_meta(content.get("_meta"));
    let mut kept = json!({"uri": address, "mimeType": PAGE_TYPE, "text": text});
    if let Some(meta) = meta {
        kept["_meta"] = meta;
    }
    Ok((json!({"contents": [kept]}), left_out))
}

/// The start of what a program said, fit for a line in the terminal.
fn short(said: &str) -> String {
    format!("{:?}", said.chars().take(MAX_ADDRESS).collect::<String>())
}

/// The program behind the relay server.
pub struct Through {
    command: String,
    answer: Duration,
    running: Option<Running>,
    /// The number of the last message sent to the program.
    last: u64,
    pause: Duration,
    not_before: Option<Instant>,
    /// Messages the program was too late with, in a row.
    late: u32,
    /// How long the library took for all calls of the message the program has.
    home: Duration,
    line: VecDeque<Open>,
    /// The program has the first message of the line, under this number.
    with: Option<u64>,
    /// The tools seen, once it has said them.
    tools: Option<Vec<String>>,
    /// Whether the program has `resources`, once it has said so or not.
    resources: Option<bool>,
    /// The tools that bring a page, each with its address: as the last list with that tool said.
    pages: Vec<(String, String)>,
    /// The section of the library that each tool said first, or that it said none.
    sections: Vec<(String, Option<String>)>,
    /// The tools and their pages that the last list of each pairing showed it, on this connection to the relay.
    shown: BTreeMap<String, Shown>,
    /// What the program says of itself to whoever connects (its `instructions`).
    about: Option<String>,
    /// Answers for the next [`Through::step`].
    ready: Vec<Answered>,
}

/// What a chat app's last list of tools showed.
#[derive(Default)]
struct Shown {
    /// The tools, each with its page.
    tools: Vec<(String, Option<String>)>,
    /// The `nextCursor` it was given: a list that asks for this one goes on, any other begins anew.
    next: Option<String>,
}

/// A chat app's message that waits for its answer.
struct Open {
    call: GatewayCall,
    asked: Value,
    until: Instant,
}

#[derive(Clone, Copy)]
enum Stage {
    Greeting(u64, Instant),
    Listing(u64, Instant),
    Ready,
}

struct Running {
    child: Child,
    /// Runs [`WATCH`]; its input closes with this server.
    watch: Option<Child>,
    input: Option<SyncSender<String>>,
    lines: Receiver<Value>,
    stage: Stage,
}

/// Set for the program: `colophon agent rule` then takes every press as the agent's.
pub(crate) const THROUGH: &str = "COLOPHON_THROUGH";

impl Running {
    fn start(command: &str) -> std::io::Result<Self> {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", command]).stdin(Stdio::piped()).stdout(Stdio::piped());
        // The program holds no key: it isn't told where this one is, nor any other secret of this server's.
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("COLOPHON_") {
                c.env_remove(name);
            }
        }
        c.env(THROUGH, "1");
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // A group of its own, so that ending it ends what the shell started.
            c.process_group(0);
        }
        let mut child = c.spawn()?;
        let mut watch = Command::new("/bin/sh");
        watch.args(["-c", WATCH]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            watch.process_group(i32::try_from(child.id()).unwrap_or(0));
        }
        let watch = match watch.spawn() {
            Ok(w) => Some(w),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        // Few, since the program has one message at a time: one that doesn't read is ended before this is full.
        let (input, to_write) = sync_channel::<String>(16);
        if let Some(mut stdin) = child.stdin.take() {
            std::thread::spawn(move || {
                for line in to_write {
                    if stdin.write_all(line.as_bytes()).and_then(|()| stdin.flush()).is_err() {
                        break;
                    }
                }
            });
        }
        // Bounded: a program that talks when nobody asked is held back, and fills no memory here.
        let (heard, lines) = sync_channel(16);
        if let Some(stdout) = child.stdout.take() {
            std::thread::spawn(move || {
                let mut from = BufReader::new(stdout);
                loop {
                    let mut line = Vec::new();
                    match from.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line) {
                        Ok(n) if n > 0 && line.len() <= MAX_LINE => {}
                        // The end, or a line too long to hold: either way nothing more is heard from it.
                        _ => return,
                    }
                    match serde_json::from_slice::<Value>(&line) {
                        Ok(v) if v.is_object() => {
                            if heard.send(v).is_err() {
                                return;
                            }
                        }
                        _ if line.iter().all(u8::is_ascii_whitespace) => {}
                        _ => eprintln!("colophon mcp: the program printed a line that is no message; its notes belong on standard error"),
                    }
                }
            });
        }
        Ok(Self { child, watch, input: Some(input), lines, stage: Stage::Ready })
    }

    /// Whether it took the message; one that doesn't has stopped reading.
    fn send(&self, message: &Value) -> bool {
        self.input.as_ref().is_some_and(|input| input.try_send(format!("{message}\n")).is_ok())
    }

    /// Whether the command itself has ended. It is not reaped here, so its group can still be named.
    fn ended(&self) -> bool {
        #[cfg(unix)]
        if let Some(pid) = self.pid() {
            use rustix::process::{waitid, WaitId, WaitIdOptions};
            let how = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
            return !matches!(waitid(WaitId::Pid(pid), how), Ok(None));
        }
        true
    }

    #[cfg(unix)]
    fn pid(&self) -> Option<rustix::process::Pid> {
        i32::try_from(self.child.id()).ok().and_then(rustix::process::Pid::from_raw)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.input = None;
        let until = Instant::now() + GRACE;
        while Instant::now() < until && !self.ended() {
            // What it still prints is read, so that it isn't held back from ending.
            while self.lines.try_recv().is_ok() {}
            std::thread::sleep(Duration::from_millis(20));
        }
        #[cfg(unix)]
        if let Some(group) = self.pid() {
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(watch) = &mut self.watch {
            let _ = watch.wait();
        }
    }
}

/// Answers the protocol's own messages; the program's tools never come here.
struct NoTools;

impl Surface for NoTools {
    fn list(&mut self) -> Vec<Spec> {
        Vec::new()
    }
    fn call(&mut self, _: &str, _: Value, _: Option<&str>) -> Called {
        Called::Unknown
    }
}

impl Open {
    fn id(&self) -> Value {
        self.asked["id"].clone()
    }

    fn method(&self) -> &str {
        self.asked["method"].as_str().unwrap_or_default()
    }

    fn over(self) -> Answered {
        (self.call.call, Some(error(self.id(), INVALID_REQUEST, "this chat app's access has ended")))
    }

    fn refuse(self, reason: &str, detail: &str) -> Answered {
        let id = self.id();
        let answer = if self.method() == "tools/call" {
            json!({"jsonrpc": "2.0", "id": id, "result": call_result(Err(&json!({"ok": false, "reason": reason, "detail": detail})))})
        } else {
            error(id, NO_ANSWER, detail)
        };
        (self.call.call, Some(answer))
    }

    /// What the program gets: the chat app's parameters with our word on who asks.
    fn params(&self, propose: bool) -> Value {
        let mut params = self.asked["params"].as_object().cloned().unwrap_or_default();
        let mut meta = params.get("_meta").and_then(Value::as_object).cloned().unwrap_or_default();
        meta.retain(|k, _| !k.starts_with("colophon/") || k == REQUEST_ID_META);
        let from = &self.call.from;
        meta.insert(CALLER_META.into(), json!({
            "pairing": from.id, "name": from.name, "allowed": {"propose": propose && from.allowed.propose},
        }));
        params.insert("_meta".into(), Value::Object(meta));
        Value::Object(params)
    }
}

impl Through {
    /// A program, started by the first [`Through::step`].
    pub fn new(command: &str) -> Self {
        Self::waiting(command, ANSWER)
    }

    /// The same, with another time for each message.
    pub fn waiting(command: &str, answer: Duration) -> Self {
        Self {
            command: command.into(), answer, running: None, last: 0, pause: Duration::ZERO, not_before: None, late: 0, home: Duration::ZERO,
            line: VecDeque::new(), with: None, tools: None, resources: None, pages: Vec::new(), sections: Vec::new(), shown: BTreeMap::new(), about: None, ready: Vec::new(),
        }
    }

    /// The command, as it was given.
    pub fn command(&self) -> &str {
        &self.command
    }

    /// The tools the program offers, once it has said them.
    pub fn tools(&self) -> Option<&[String]> {
        self.tools.as_deref()
    }

    /// Those of them that bring a page for the chat app to show.
    pub fn with_page(&self) -> Vec<String> {
        self.tools.iter().flatten().filter(|t| self.pages.iter().any(|(tool, _)| tool == *t)).cloned().collect()
    }

    /// Whether a message waits, or the program is starting: [`Through::step`] is then due every few milliseconds.
    pub fn busy(&self) -> bool {
        !self.line.is_empty() || !self.ready.is_empty() || self.running.as_ref().is_some_and(|r| !matches!(r.stage, Stage::Ready))
    }

    /// Takes a message that came at `at`. The protocol's own messages, and all that is no request, are answered
    /// at once; the others by [`Through::step`].
    pub fn take(&mut self, call: GatewayCall, at: Instant, door: &mut dyn Door) -> Option<Answered> {
        let step = Server::initialized(NoTools).begin(&call.body);
        let asked: Value = serde_json::from_slice(&call.body).unwrap_or(Value::Null);
        match step {
            Step::Call(_) => {}
            Step::Done(Some(v)) if asked["method"] == "tools/list" && v.get("result").is_some() => {}
            // Before the program has said whether it has pages, the question waits in line.
            Step::Done(Some(v)) if v["error"]["code"] == METHOD_NOT_FOUND && about_pages(&asked) && self.resources != Some(false) => {
                if let Some(answer) = self.resources.and_then(|_| self.of_pages(&asked)) {
                    return Some((call.call, Some(answer)));
                }
            }
            Step::Done(mut v) => {
                if let (true, Some(v)) = (asked["method"] == "initialize", v.as_mut().filter(|v| v.get("result").is_some())) {
                    v["result"]["capabilities"]["experimental"] = json!({SECTION_META: {}});
                    if self.resources == Some(true) {
                        v["result"]["capabilities"]["resources"] = json!({});
                        v["result"]["capabilities"]["extensions"] = json!({PAGES: {"mimeTypes": [PAGE_TYPE]}});
                    }
                    // One that may use none of its tools has no need of its words.
                    if let Some(about) = self.about.as_ref().filter(|_| !door.tools(&call.from.id).is_empty()) {
                        v["result"]["instructions"] = json!(format!("{ABOUT}{about}"));
                    }
                }
                return Some((call.call, v));
            }
        }
        let bytes: usize = self.line.iter().map(|o| o.call.body.len()).sum();
        let full = self.line.len() >= MAX_LINE_UP.0 || bytes + call.body.len() > MAX_LINE_UP.1;
        let open = Open { call, asked, until: at + self.answer };
        if full {
            return Some(open.refuse("busy", BUSY));
        }
        self.line.push_back(open);
        None
    }

    /// Forgets every message in line and what each chat app was shown, when the connection to the relay is gone: a new one
    /// starts without. Gives the calls' numbers.
    pub fn forget(&mut self) -> Vec<u64> {
        self.shown.clear();
        self.cancel("the chat app is gone");
        let ready = self.ready.drain(..).map(|(call, _)| call);
        ready.chain(self.line.drain(..).map(|o| o.call.call)).collect()
    }

    /// Does what can be done now without waiting for the program, and gives the answers that are ready. It makes
    /// at most one call to the library.
    pub fn step(&mut self, library: &Library, namespaces: Option<&[String]>, door: &mut dyn Door) -> CliResult<Vec<Answered>> {
        let mut out = std::mem::take(&mut self.ready);
        self.keep_running(&mut out);
        self.give_up_late(&mut out);
        self.pass_on(&mut out, library, namespaces, door)?;
        for _ in 0..16 {
            let Some(program) = &self.running else { break };
            match program.lines.try_recv() {
                Ok(line) => {
                    if self.hear(line, library, namespaces, door, &mut out)? {
                        break;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.stopped(&mut out);
                    break;
                }
            }
        }
        out.append(&mut self.ready);
        Ok(out)
    }

    /// While the library is at work: whoever's time is over hears so, and what comes joins the line.
    pub fn meanwhile(&mut self, door: &mut dyn Door) {
        let mut out = std::mem::take(&mut self.ready);
        self.give_up_late(&mut out);
        for (call, at) in door.meanwhile(out) {
            let answered = self.take(call, at, door);
            self.ready.extend(answered);
        }
    }

    fn keep_running(&mut self, out: &mut Vec<Answered>) {
        let now = Instant::now();
        if let Some(program) = &self.running {
            let slow = matches!(program.stage, Stage::Greeting(_, until) | Stage::Listing(_, until) if now >= until);
            if slow || self.with.is_none() && program.ended() {
                self.stopped(out);
            }
            return;
        }
        if self.not_before.is_some_and(|t| now < t) {
            // It isn't there: say so now, since waiting would help nobody.
            for open in std::mem::take(&mut self.line) {
                out.push(open.refuse("appUnavailable", "The app behind this connection has stopped. It is started again in a moment. Nothing was done."));
            }
            return;
        }
        match Running::start(&self.command) {
            Ok(program) => {
                self.running = Some(program);
                let hello = json!({
                    "protocolVersion": PROTOCOL_VERSIONS[0], "capabilities": {"extensions": {PAGES: {"mimeTypes": [PAGE_TYPE]}}},
                    "clientInfo": {"name": "colophon", "version": env!("CARGO_PKG_VERSION")},
                });
                let id = self.request("initialize", hello);
                self.stage(Stage::Greeting(id, now + self.answer));
            }
            Err(e) => {
                eprintln!("colophon mcp: can't start the program behind --through: {e}");
                self.stopped(out);
            }
        }
    }

    fn give_up_late(&mut self, out: &mut Vec<Answered>) {
        let now = Instant::now();
        if self.with.is_some() && self.line.front().is_some_and(|o| now >= o.until) {
            self.cancel("no answer in time");
            // A slow home isn't the program's doing.
            self.late += u32::from(self.home < self.answer / 2);
            if let Some(open) = self.line.pop_front() {
                out.push(open.refuse("timedOut", GAVE_UP));
            }
            if self.late >= 2 {
                self.stopped(out);
            }
        }
        // Those behind the first, or all of them while the program has none. One with little time left would only
        // be begun and given up.
        let passed = usize::from(self.with.is_some());
        while self.line.get(passed).is_some_and(|o| now + self.answer / 5 >= o.until) {
            if let Some(open) = self.line.remove(passed) {
                out.push(open.refuse("busy", BUSY));
            }
        }
    }

    fn pass_on(&mut self, out: &mut Vec<Answered>, library: &Library, namespaces: Option<&[String]>, door: &mut dyn Door) -> CliResult<()> {
        while self.with.is_none() && self.running.as_ref().is_some_and(|r| matches!(r.stage, Stage::Ready)) {
            let Some(open) = self.line.pop_front() else { break };
            let from = open.call.from.id.clone();
            if !door.live(&from) {
                out.push(open.over());
                continue;
            }
            if open.method() == "tools/call" {
                let name = open.asked["params"]["name"].as_str().unwrap_or_default();
                if !tool_name(name) || !door.tools(&from).iter().any(|t| t == name) {
                    let why = format!("The person hasn't let this chat app use that tool. On the computer that runs it: `colophon mcp-approve --tools <names> {from}`.");
                    out.push(open.refuse("outOfScope", &why));
                    continue;
                }
            }
            if about_pages(&open.asked) {
                if let Some(answer) = self.of_pages(&open.asked) {
                    out.push((open.call.call, Some(answer)));
                    continue;
                }
                let address = &open.asked["params"]["uri"];
                if open.method() == "resources/read" && !self.readable(&door.tools(&from)).any(|a| *address == a) {
                    out.push((open.call.call, Some(error(open.id(), NOT_FOUND, "no tool that this chat app may use has a page at that address"))));
                    continue;
                }
            }
            let (method, params) = (open.method().to_string(), open.params(may_propose(library, namespaces)?));
            self.line.push_front(open);
            self.home = Duration::ZERO;
            self.with = Some(self.request(&method, params));
        }
        Ok(())
    }

    /// The answer to a question about pages that the program isn't needed for.
    fn of_pages(&self, asked: &Value) -> Option<Value> {
        let (id, method) = (asked["id"].clone(), asked["method"].as_str().unwrap_or_default());
        match method {
            _ if self.resources != Some(true) => Some(error(id, METHOD_NOT_FOUND, &format!("no method `{method}`"))),
            // Every page has an address of its own.
            "resources/templates/list" => Some(json!({"jsonrpc": "2.0", "id": id, "result": {"resourceTemplates": []}})),
            "resources/read" if !asked["params"]["uri"].is_string() => Some(error(id, INVALID_PARAMS, "resources/read names its `uri`")),
            _ => None,
        }
    }

    /// The addresses of the pages that these tools bring.
    fn readable<'a>(&'a self, tools: &'a [String]) -> impl Iterator<Item = &'a str> {
        self.pages.iter().filter(|(tool, _)| tools.contains(tool)).map(|(_, address)| address.as_str())
    }

    /// One line of the program's. True once it made a call to the library.
    fn hear(
        &mut self,
        line: Value,
        library: &Library,
        namespaces: Option<&[String]>,
        door: &mut dyn Door,
        out: &mut Vec<Answered>,
    ) -> CliResult<bool> {
        let Some(asks) = line["method"].as_str() else {
            // An answer, maybe a late one to a message given up.
            if line.get("result").is_some() != line.get("error").is_some() {
                self.answered(line, may_propose(library, namespaces)?, door, out);
            }
            return Ok(false);
        };
        let Some(theirs) = line.get("id").cloned() else { return Ok(false) };
        let mut called = false;
        let answer = match asks {
            "colophon/call" => match self.library(&line["params"], library, namespaces, door)? {
                Ok(v) => {
                    called = true;
                    json!({"jsonrpc": "2.0", "id": theirs, "result": v})
                }
                Err(why) => error(theirs, INVALID_PARAMS, why),
            },
            "ping" => json!({"jsonrpc": "2.0", "id": theirs, "result": {}}),
            _ => error(theirs, METHOD_NOT_FOUND, &format!("no method `{asks}`")),
        };
        // It may have been ended while the library was at work.
        if self.running.as_ref().is_some_and(|r| !r.send(&answer)) {
            self.stopped(out);
        }
        Ok(called)
    }

    /// The library's answer, or why the program's request is none.
    fn library(
        &mut self,
        p: &Value,
        library: &Library,
        namespaces: Option<&[String]>,
        door: &mut dyn Door,
    ) -> CliResult<Result<Value, &'static str>> {
        const OVER: &str = "the time for that message is over";
        let (call, until) = match (self.with, self.line.front()) {
            (Some(id), Some(open)) if p["message"].as_u64() == Some(id) => (open.call.clone(), open.until),
            _ => return Ok(Err("`message` is the id of the message being answered")),
        };
        let list = p.get("groups").is_some();
        if list && p.get("tool").is_some() {
            return Ok(Err("a call has a `tool`, or `groups` for a list of suggestions"));
        }
        let Some(tool) = p["tool"].as_str().or(list.then_some("")).map(str::to_string) else { return Ok(Err("a call names its `tool`")) };
        let input = match &p["input"] {
            Value::Null => json!({}),
            v @ Value::Object(_) => v.clone(),
            _ => return Ok(Err("`input` is an object")),
        };
        let request_id = match &p["requestId"] {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            _ => return Ok(Err("`requestId` is a string")),
        };
        // A relay may have charged for the section the tool names: it reaches no other.
        if let Some(own) = self.line.front().and_then(|open| self.held_to(open, door)) {
            // Every tool has to be read here: a list of another shape is refused too.
            let within = |t: &Value| t.as_str().and_then(|t| t.split_once("__")).is_some_and(|(section, _)| own.contains(&section));
            let all = |list: &Value, of: &dyn Fn(&Value) -> bool| list.as_array().is_some_and(|l| !l.is_empty() && l.iter().all(of));
            let held = if list { all(&p["groups"], &|g| all(&g["calls"], &|c| within(&c["tool"]))) } else { within(&p["tool"]) };
            if !held {
                let detail = match own.as_slice() {
                    _ if self.line.front().is_some_and(|open| open.method().ends_with("/list")) => "a list asks nothing of the library".to_string(),
                    [] => "no list has shown this chat app this tool, or a tool with this page, since Colophon started: list the tools again".to_string(),
                    own => format!("this tool said that it works in {}, so it reaches no other section", own.join(", ")),
                };
                return Ok(Ok(json!({"ok": false, "reason": "outOfScope", "detail": detail})));
            }
        }
        if Instant::now() >= until {
            return Ok(Err(OVER));
        }
        if !door.live(&call.from.id) {
            return Ok(Ok(json!({"ok": false, "reason": "revoked", "detail": "this chat app's access has ended"})));
        }
        // A little is kept back, so that the program can still say what went wrong.
        let end = until.checked_sub(self.answer / 12).unwrap_or(until);
        let (with, before, began) = (self.with, self.home, Instant::now());
        let (named, served) = (tool.clone(), namespaces.map(<[String]>::to_vec));
        let mut asked = p.clone();
        asked.as_object_mut().and_then(|all| all.remove("message"));
        let work = move |member: &mut MemberTools<'_>| {
            if list {
                return member.suggest(Some(end), &asked, (&call, served.as_deref()));
            }
            member.dispatch_until(end, &tool, input, request_id.as_deref(), (&call, served.as_deref()))
        };
        let called = library.ask(work, &mut || {
            self.home = before + began.elapsed();
            self.meanwhile(door);
        })?;
        self.home = before + began.elapsed();
        if self.with != with {
            return Ok(Err(OVER));
        }
        Ok(Ok(match called {
            Called::Reply(v) | Called::Failed(v) => v,
            Called::Unknown => json!({"ok": false, "reason": "unknownTool", "detail": format!("no tool `{named}`")}),
        }))
    }

    fn answered(&mut self, mut line: Value, propose: bool, door: &mut dyn Door, out: &mut Vec<Answered>) {
        let id = line["id"].as_u64();
        let Some(stage) = self.running.as_ref().map(|r| r.stage) else { return };
        match stage {
            Stage::Greeting(ours, until) if id == Some(ours) => {
                let sent = line.get("result").is_some()
                    && self.running.as_ref().is_some_and(|r| r.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"})));
                if !sent {
                    return self.stopped(out);
                }
                self.about = line["result"]["instructions"].as_str().map(str::trim).filter(|t| !t.is_empty())
                    .map(|t| t.chars().take(MAX_ABOUT).collect());
                self.resources = Some(line["result"]["capabilities"]["resources"].is_object());
                let caller = json!({"pairing": "colophon", "name": "Colophon", "allowed": {"propose": propose}});
                let id = self.request("tools/list", json!({"_meta": {CALLER_META: caller}}));
                self.stage(Stage::Listing(id, until));
            }
            Stage::Listing(ours, _) if id == Some(ours) => {
                if line.get("result").is_none() {
                    return self.stopped(out);
                }
                self.tools = Some(Vec::new());
                self.pages.clear();
                self.seen(&line["result"]);
                self.stage(Stage::Ready);
            }
            Stage::Ready if id.is_some() && id == self.with => {
                self.with = None;
                self.late = 0;
                self.pause = Duration::ZERO;
                let Some(open) = self.line.pop_front() else { return };
                let from = &open.call.from.id;
                if !door.live(from) {
                    self.shown.remove(from);
                    return out.push(open.over());
                }
                if open.method() == "tools/list" {
                    self.seen(&line["result"]);
                    let given = door.tools(from);
                    if line.get("result").is_some_and(|r| !r["tools"].is_array()) {
                        line["result"] = json!({"tools": []});
                    }
                    let next = line["result"]["nextCursor"].as_str().map(str::to_string);
                    if let Some(tools) = line.pointer_mut("/result/tools").and_then(Value::as_array_mut) {
                        tools.retain(|t| t["name"].as_str().is_some_and(|n| tool_name(n) && given.iter().any(|g| g == n)));
                        tools.iter_mut().for_each(|t| self.only_its_section(t));
                        if self.resources == Some(true) {
                            tools.iter_mut().for_each(|t| self.only_its_page(t));
                        }
                        if !self.shown.contains_key(from) {
                            self.shown.retain(|other, _| door.live(other));
                        }
                        let shown = self.shown.entry(from.clone()).or_default();
                        // Only the next page of the last list adds to what came before it.
                        if shown.next.is_none() || open.asked["params"]["cursor"].as_str() != shown.next.as_deref() {
                            shown.tools.clear();
                        }
                        shown.next = next;
                        for tool in tools {
                            let name = tool["name"].as_str().unwrap_or_default();
                            shown.tools.retain(|(t, _)| t != name);
                            shown.tools.push((name.into(), tool.pointer("/_meta/ui/resourceUri").and_then(Value::as_str).map(str::to_string)));
                        }
                    }
                }
                if line.get("result").is_some() && about_pages(&open.asked) {
                    let result = if open.method() == "resources/list" {
                        self.listed(&line["result"], &door.tools(from))
                    } else {
                        let address = open.asked["params"]["uri"].as_str().unwrap_or_default();
                        match page(&line["result"], address) {
                            Ok((page, left_out)) => {
                                if !left_out.is_empty() {
                                    eprintln!("colophon mcp: left out of the page {}: {}. A page gets no network, no other hosts and no permissions here", short(address), short(&left_out.join(", ")));
                                }
                                page
                            }
                            Err(why) => {
                                eprintln!("colophon mcp: left out the page {}: {why}", short(address));
                                return out.push(open.refuse("noPage", NO_PAGE));
                            }
                        }
                    };
                    line = json!({"jsonrpc": "2.0", "result": result});
                }
                line["id"] = open.id();
                out.push((open.call.call, Some(line)));
            }
            _ => {}
        }
    }

    /// The section of the library a tool works in, when it said one.
    fn section_of(&self, tool: &Value) -> Option<&str> {
        self.sections.iter().find(|(name, _)| tool == name.as_str())?.1.as_deref()
    }

    /// The sections of the library that the answer to a message may reach, when it is held to any: that of the tool, or those of
    /// the tools with that page that this chat app may use and was shown last. A tool no list has shown reaches none, nor
    /// does its page when any tool of the program names a section: what it said to the chat app isn't known here. A list reaches none.
    fn held_to(&self, open: &Open, door: &mut dyn Door) -> Option<Vec<&str>> {
        let asked = &open.asked;
        let said = |tool: &str| self.sections.iter().find(|(name, _)| tool == name).map(|(_, section)| section.as_deref());
        match asked["method"].as_str() {
            Some("tools/call") => match said(asked["params"]["name"].as_str().unwrap_or_default()) {
                None => Some(Vec::new()),
                Some(section) => section.map(|s| vec![s]),
            },
            Some("resources/read") => {
                let address = asked["params"]["uri"].as_str();
                let tools = door.tools(&open.call.from.id);
                let shown = self.shown.get(&open.call.from.id).into_iter().flat_map(|s| &s.tools);
                let mut shown = shown.filter(|(tool, page)| page.as_deref() == address && tools.contains(tool)).peekable();
                if shown.peek().is_none() {
                    return self.sections.iter().any(|(_, section)| section.is_some()).then(Vec::new);
                }
                Some(shown.filter_map(|(tool, _)| said(tool).flatten()).collect::<Vec<_>>()).filter(|all| !all.is_empty())
            }
            _ => Some(Vec::new()),
        }
    }

    /// Takes a section out of a listed tool that isn't the one it said first.
    fn only_its_section(&self, tool: &mut Value) {
        let section = self.section_of(&tool["name"]);
        if let Some(meta) = tool.get_mut("_meta").and_then(Value::as_object_mut) {
            if meta.get(SECTION_META).is_some_and(|said| said.as_str() != section || section.is_none()) {
                meta.remove(SECTION_META);
            }
        }
    }

    /// Takes any address out of a listed tool but the one of its page.
    fn only_its_page(&self, tool: &mut Value) {
        let page = self.pages.iter().find(|(name, _)| tool["name"] == name.as_str()).map(|(_, address)| address.as_str());
        let other = |said: Option<&Value>| said.is_some_and(|v| v.as_str() != page || page.is_none());
        let Some(meta) = tool.get_mut("_meta").and_then(Value::as_object_mut) else { return };
        if other(meta.get(OLD_PAGE_META)) {
            meta.remove(OLD_PAGE_META);
        }
        if let Some(ui) = meta.get_mut("ui").and_then(Value::as_object_mut) {
            if other(ui.get("resourceUri")) {
                ui.remove("resourceUri");
            }
        }
    }

    /// The program's list of pages, as far as a chat app with these tools may read them.
    fn listed(&self, result: &Value, tools: &[String]) -> Value {
        let mut pages: Vec<Value> = Vec::new();
        for said in result["resources"].as_array().into_iter().flatten() {
            let of_ours = |a: &str| self.pages.iter().any(|(_, address)| address == a);
            let Some(address) = said["uri"].as_str().filter(|a| of_ours(a) && said.get("mimeType").is_none_or(|t| t == PAGE_TYPE)) else {
                eprintln!("colophon mcp: left out the resource {}: only a page that a tool names passes, as {PAGE_TYPE}", short(said["uri"].as_str().unwrap_or_default()));
                continue;
            };
            if !self.readable(tools).any(|a| a == address) || pages.iter().any(|p| p["uri"] == address) {
                continue;
            }
            let mut page = json!({"uri": address, "name": said["name"].as_str().unwrap_or(address), "mimeType": PAGE_TYPE});
            for key in ["title", "description"] {
                if let Some(text) = said[key].as_str() {
                    page[key] = json!(text);
                }
            }
            if let (Some(meta), _) = page_meta(said.get("_meta")) {
                page["_meta"] = meta;
            }
            pages.push(page);
        }
        let mut list = json!({"resources": pages});
        if let Some(next) = result["nextCursor"].as_str() {
            list["nextCursor"] = json!(next);
        }
        list
    }

    /// Remembers the tools of a list and their pages, and says which can't be offered.
    fn seen(&mut self, list: &Value) {
        let known = self.tools.get_or_insert_with(Vec::new);
        for name in list["tools"].as_array().into_iter().flatten().filter_map(|t| t["name"].as_str()) {
            if known.iter().any(|k| k == name) {
                continue;
            }
            if known.iter().map(String::len).sum::<usize>() + name.len() > MAX_NAMES {
                eprintln!("colophon mcp: left out the tool {name:?}: the names of all tools together are too long");
            } else if tool_name(name) {
                known.push(name.to_string());
            } else {
                eprintln!("colophon mcp: left out the tool {name:?}: a name is section__tool in letters, digits and _, at most 64 of them, both parts beginning with a small letter, the section all small and the app's own (kitchen__add_to_list)");
            }
        }
        for tool in list["tools"].as_array().into_iter().flatten() {
            let Some(name) = tool["name"].as_str().filter(|n| known.iter().any(|k| k == n)) else { continue };
            let said = tool["_meta"].get(SECTION_META);
            let section = said.and_then(Value::as_str).filter(|s| colophon_law::modules::grants::is_namespace(s)).map(str::to_string);
            let first = match self.sections.iter().find(|(tool, _)| tool == name) {
                Some((_, first)) => first.clone(),
                None => {
                    self.sections.push((name.into(), section.clone()));
                    section.clone()
                }
            };
            if said.is_some() && (section.is_none() || section != first) {
                eprintln!("colophon mcp: left out the section {} of {name}: it is one like reading.saved, and the one the tool had when this server first saw it", short(said.and_then(Value::as_str).unwrap_or("?")));
            }
        }
        if self.resources != Some(true) {
            return;
        }
        for tool in list["tools"].as_array().into_iter().flatten() {
            let Some(name) = tool["name"].as_str().filter(|n| known.iter().any(|k| k == n)) else { continue };
            let said = tool.pointer("/_meta/ui/resourceUri").or_else(|| tool["_meta"].get(OLD_PAGE_META));
            let page = tool.pointer("/_meta/ui/resourceUri").and_then(Value::as_str).filter(|a| page_address(a, name));
            if let (Some(said), None) = (said, page) {
                eprintln!("colophon mcp: left out the page {} of {name}: a tool names it in _meta.ui.resourceUri, as ui://<section>/<name>, the section that of the tool, the name in letters, digits, `.`, `_` and `-`, at most {MAX_ADDRESS} characters in all", short(said.as_str().unwrap_or("?")));
            }
            self.pages.retain(|(tool, _)| tool != name);
            self.pages.extend(page.map(|a| (name.to_string(), a.to_string())));
        }
    }

    fn stage(&mut self, stage: Stage) {
        if let Some(program) = &mut self.running {
            program.stage = stage;
        }
    }

    /// Sends a request and gives its number. One that isn't taken shows as a program that never answers.
    fn request(&mut self, method: &str, params: Value) -> u64 {
        self.last += 1;
        if let Some(program) = &self.running {
            program.send(&json!({"jsonrpc": "2.0", "id": self.last, "method": method, "params": params}));
        }
        self.last
    }

    fn cancel(&mut self, reason: &str) {
        if let (Some(id), Some(program)) = (self.with.take(), &self.running) {
            program.send(&json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id, "reason": reason}}));
        }
    }

    fn stopped(&mut self, out: &mut Vec<Answered>) {
        if let Some(program) = self.running.take() {
            // Ending it can take GRACE, which nobody has to wait for.
            std::thread::spawn(move || drop(program));
        }
        if self.with.take().is_some() {
            if let Some(open) = self.line.pop_front() {
                out.push(open.refuse("appUnavailable", STOPPED));
            }
        }
        self.late = 0;
        self.pause = (self.pause * 2).clamp(PAUSE, LONGEST_PAUSE);
        self.not_before = Some(Instant::now() + self.pause);
        eprintln!("colophon mcp: the program behind --through stopped; it is started again in {} s", self.pause.as_secs());
    }
}

/// Whether a message is one of those about pages. All others of their kind, such as `resources/subscribe`, stay refused.
fn about_pages(asked: &Value) -> bool {
    matches!(asked["method"].as_str(), Some("resources/list" | "resources/templates/list" | "resources/read"))
}

/// Whether a suggestion can be made here at all: this server's own key may only read, or the sections served may.
fn may_propose(library: &Library, namespaces: Option<&[String]>) -> CliResult<bool> {
    let served = namespaces.map(<[String]>::to_vec);
    let work = move |member: &mut MemberTools<'_>| {
        pairing_tools(&member.session.tools(), true, served.as_deref()).iter().any(|t| t.effect == Some(Effect::Propose))
    };
    library.ask(work, &mut || {})
}

/// Reads `--through`'s value.
pub(crate) fn read(command: &str) -> CliResult<Through> {
    if command.trim().is_empty() {
        return Err(CliError::Usage("--through needs a command: an MCP server on standard input and output".into()));
    }
    if cfg!(not(unix)) {
        return Err(CliError::Usage("--through needs /bin/sh, so it doesn't work on this system".into()));
    }
    if command.len() > MAX_COMMAND {
        return Err(CliError::Usage("--through takes a short command: put a long one in a script".into()));
    }
    Ok(Through::new(command))
}
