//! `colophon mcp --relay <origin> --through <command>`: an app's own tools for chat apps.
//!
//! The command is an MCP server on standard input and output, one JSON-RPC message a line. This machine keeps
//! what the relay server always kept: the pairing, its end, the sealing and the member's key. The program
//! brings the tools and holds no key: what it needs from the library it asks Colophon for on the same pipe,
//! and gets exactly what that chat app may have.
//!
//! - **Start.** Colophon starts the program at the first message and sends one `initialize` and one
//!   `notifications/initialized`. It answers each chat app's own `initialize` and `ping` itself, so the
//!   program sees neither. After its own it gets only `tools/list` and `tools/call`, one at a time.
//! - **Who asks.** Both carry `params._meta["colophon/caller"]`: `pairing` (never given to another chat app),
//!   `name` (the chat app chose it: to show, not to decide by) and `allowed.propose`. Every `colophon/…` key a
//!   chat app sends is dropped, except `colophon/requestId`. A program refuses a message without a caller.
//! - **The library.** While it answers message 7, the program may send
//!   `{"jsonrpc":"2.0","id":"a","method":"colophon/call","params":{"for":7,"tool":"notes__get","input":{},"requestId":"…"}}`.
//!   The result is what `colophon call` prints. It reads, and where the pairing may suggest, a write is kept as a
//!   suggestion of that chat app; it never writes, even when the member could. A pairing that ended is refused
//!   there too, and a request ID counts once for each chat app.
//! - **Time.** An answer has [`ANSWER`], less than a chat app waits. After it the chat app gets an error, the
//!   program `notifications/cancelled`, and its late answer is dropped. No call is ever repeated from here.
//! - **End.** When the program stops, the open message gets an error and the next one starts it again, after a
//!   pause that doubles up to a minute. To end it, its input is closed; it is killed [`GRACE`] later.
//!
//! What a tool gives back, its `_meta` included, passes unchanged. What the program does outside the library is
//! its own: Colophon can't see it. Its standard error goes to this server's.
use crate::error::{CliError, CliResult};
use crate::mcp::{call_result, error, Called, MemberTools, Server, Step, Surface, INVALID_PARAMS, INVALID_REQUEST, MAX_LINE, METHOD_NOT_FOUND, PROTOCOL_VERSIONS, REQUEST_ID_META};
use colophon_core::domain::Spec;
use colophon_core::gateway::GatewayCall;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, sync_channel, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

/// How long the program has for one message. The relay gives a chat app's request 30 seconds.
pub const ANSWER: Duration = Duration::from_secs(25);
/// How long a program has to end by itself once its input is closed.
pub const GRACE: Duration = Duration::from_secs(2);
/// The `_meta` key that says who asks.
pub const CALLER_META: &str = "colophon/caller";
/// The longest pause before a program that stopped is started again.
const LONGEST_PAUSE: Duration = Duration::from_secs(60);

/// JSON-RPC: the program gave no answer.
const NO_ANSWER: i64 = -32000;

/// The program behind the relay server.
pub struct Through {
    command: String,
    answer: Duration,
    running: Option<Running>,
    next: u64,
    pause: Duration,
    not_before: Option<Instant>,
}

struct Running {
    child: Child,
    input: Option<Sender<String>>,
    lines: Receiver<Value>,
}

impl Running {
    fn start(command: &str) -> std::io::Result<Self> {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", command])
            // The program holds no key: it doesn't learn where this one is.
            .env_remove("COLOPHON_HOME")
            .env_remove("COLOPHON_MEMBER")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // A group of its own, so that ending it ends what the shell started.
            c.process_group(0);
        }
        let mut child = c.spawn()?;
        let (input, to_write) = channel::<String>();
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
        Ok(Self { child, input: Some(input), lines })
    }

    fn send(&self, message: &Value) {
        if let Some(input) = &self.input {
            let _ = input.send(format!("{message}\n"));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.input = None;
        let until = Instant::now() + GRACE;
        while Instant::now() < until {
            // What it still prints is read, so that it isn't held back from ending.
            while self.lines.try_recv().is_ok() {}
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        #[cfg(unix)]
        if let Some(group) = i32::try_from(self.child.id()).ok().and_then(rustix::process::Pid::from_raw) {
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Why a message got no answer.
enum Lost {
    /// No answer in time. What was asked may still have been done.
    Late,
    /// The program stopped or can't be started.
    Stopped(String),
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

impl Through {
    /// A program to start when the first message comes.
    pub fn new(command: &str) -> Self {
        Self::waiting(command, ANSWER)
    }

    /// The same, with another limit for an answer.
    pub fn waiting(command: &str, answer: Duration) -> Self {
        Self { command: command.into(), answer, running: None, next: 0, pause: Duration::ZERO, not_before: None }
    }

    /// Answers one message of a chat app. `live` says whether its pairing still stands.
    pub fn answer(
        &mut self,
        member: &mut MemberTools<'_>,
        call: &GatewayCall,
        namespaces: Option<&[String]>,
        live: &mut dyn FnMut() -> bool,
    ) -> Option<Value> {
        // The protocol's own messages, and all that is no request, are answered here.
        let step = Server::initialized(NoTools).begin(&call.body);
        let asked: Value = serde_json::from_slice(&call.body).unwrap_or(Value::Null);
        let method = asked["method"].as_str().unwrap_or_default();
        match step {
            Step::Call(_) => {}
            Step::Done(Some(v)) if method == "tools/list" && v.get("result").is_some() => {}
            Step::Done(v) => return v,
        }
        let id = asked["id"].clone();
        let over = |id: Value| error(id, INVALID_REQUEST, "this chat app's access has ended");
        if !live() {
            return Some(over(id));
        }
        let mut params = asked["params"].as_object().cloned().unwrap_or_default();
        let mut meta = params.get("_meta").and_then(Value::as_object).cloned().unwrap_or_default();
        meta.retain(|k, _| !k.starts_with("colophon/") || k == REQUEST_ID_META);
        meta.insert(CALLER_META.into(), json!({
            "pairing": call.from.id, "name": call.from.name, "allowed": {"propose": call.from.allowed.propose},
        }));
        params.insert("_meta".into(), Value::Object(meta));

        let got = self.ask(method, Value::Object(params), &mut |id, p| {
            if p["for"].as_u64() != Some(id) {
                return Err("`for` names the message being answered");
            }
            let Some(tool) = p["tool"].as_str() else { return Err("a call names its `tool`") };
            let input = match &p["input"] {
                Value::Null => json!({}),
                v @ Value::Object(_) => v.clone(),
                _ => return Err("`input` is an object"),
            };
            let request_id = match &p["requestId"] {
                Value::Null => None,
                Value::String(s) => Some(s.as_str()),
                _ => return Err("`requestId` is a string"),
            };
            if !live() {
                return Ok(json!({"ok": false, "reason": "revoked", "detail": "this chat app's access has ended"}));
            }
            Ok(match member.dispatch(tool, input, request_id, Some((call, namespaces))) {
                Called::Reply(v) | Called::Failed(v) => v,
                Called::Unknown => json!({"ok": false, "reason": "unknownTool", "detail": format!("no tool `{tool}`")}),
            })
        });
        if !live() {
            return Some(over(id));
        }
        Some(match got {
            Ok(mut answer) => {
                answer["id"] = id;
                answer
            }
            Err(lost) => {
                let (reason, detail) = match lost {
                    Lost::Late => ("timedOut", "The app gave no answer in time. What you asked for may still have been done: look before asking again.".to_string()),
                    Lost::Stopped(why) => ("appUnavailable", format!("The app behind this connection isn't running: {why}")),
                };
                if method == "tools/call" {
                    json!({"jsonrpc": "2.0", "id": id, "result": call_result(Err(&json!({"ok": false, "reason": reason, "detail": detail})))})
                } else {
                    error(id, NO_ANSWER, &detail)
                }
            }
        })
    }

    /// Sends one request and waits for its answer, doing meanwhile what the program asks for.
    fn ask(
        &mut self,
        method: &str,
        params: Value,
        library: &mut dyn FnMut(u64, &Value) -> Result<Value, &'static str>,
    ) -> Result<Value, Lost> {
        let until = Instant::now() + self.answer;
        if self.running.as_mut().is_some_and(|r| !matches!(r.child.try_wait(), Ok(None))) {
            self.stopped();
        }
        if self.running.is_none() {
            if self.not_before.is_some_and(|t| Instant::now() < t) {
                return Err(Lost::Stopped("it stopped, and is started again in a moment".into()));
            }
            self.running = Some(Running::start(&self.command).map_err(|e| {
                self.pause_more();
                Lost::Stopped(e.to_string())
            })?);
            let hello = json!({
                "protocolVersion": PROTOCOL_VERSIONS[0], "capabilities": {},
                "clientInfo": {"name": "colophon", "version": env!("CARGO_PKG_VERSION")},
            });
            let greeted = self.exchange("initialize", hello, until, &mut |_, _| Err("initialize first"))?;
            if greeted.get("result").is_none() {
                self.stopped();
                return Err(Lost::Stopped("it refused to start".into()));
            }
            if let Some(r) = &self.running {
                r.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
            }
        }
        let answer = self.exchange(method, params, until, library)?;
        self.pause = Duration::ZERO;
        Ok(answer)
    }

    fn exchange(
        &mut self,
        method: &str,
        params: Value,
        until: Instant,
        library: &mut dyn FnMut(u64, &Value) -> Result<Value, &'static str>,
    ) -> Result<Value, Lost> {
        self.next += 1;
        let id = self.next;
        let ended = || Lost::Stopped("it stopped".into());
        let Some(program) = &self.running else { return Err(ended()) };
        program.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let line = match program.lines.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(line) => line,
                Err(RecvTimeoutError::Timeout) => {
                    program.send(&json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                        "params": {"requestId": id, "reason": "no answer in time"}}));
                    // One that never said hello can't be told from one that is stuck.
                    if method == "initialize" {
                        self.stopped();
                    }
                    return Err(Lost::Late);
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.stopped();
                    return Err(ended());
                }
            };
            let Some(asks) = line["method"].as_str() else {
                // An answer: this message's, or a late one to a message given up.
                let whole = line.get("result").is_some() != line.get("error").is_some();
                if line["id"].as_u64() == Some(id) && whole {
                    return Ok(line);
                }
                continue;
            };
            let Some(theirs) = line.get("id").cloned() else { continue };
            program.send(&match asks {
                "colophon/call" => match library(id, &line["params"]) {
                    Ok(v) => json!({"jsonrpc": "2.0", "id": theirs, "result": v}),
                    Err(why) => error(theirs, INVALID_PARAMS, why),
                },
                "ping" => json!({"jsonrpc": "2.0", "id": theirs, "result": {}}),
                _ => error(theirs, METHOD_NOT_FOUND, &format!("no method `{asks}`")),
            });
        }
    }

    fn pause_more(&mut self) {
        self.pause = (self.pause * 2).clamp(Duration::from_secs(1), LONGEST_PAUSE);
        self.not_before = Some(Instant::now() + self.pause);
    }

    fn stopped(&mut self) {
        self.running = None;
        self.pause_more();
        eprintln!("colophon mcp: the program behind --through stopped; the next message after {} s starts it again", self.pause.as_secs());
    }
}

/// Reads `--through`'s value.
pub(crate) fn read(command: &str) -> CliResult<Through> {
    if command.trim().is_empty() {
        return Err(CliError::Usage("--through needs a command: an MCP server on standard input and output".into()));
    }
    Ok(Through::new(command))
}
