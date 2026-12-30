//! `outside serve`: the keeper. It holds the sign-ins, and does for an agent what the person's `reach` lets that agent do.
//!
//! One thread has the library and decides; it is never held up by an app. Each request to an app runs on a thread of its
//! own. A run is written down before anything is sent, so that one the keeper stopped in the middle of is known, and is
//! never sent twice.
use super::app::{act, Connection, Outcome};
use super::{all_of, audience, connect, folder, get, put, PURPOSE, USE_PORT};
use crate::commands::{ok, Reply};
use crate::dir::{hex, select_member, Dir, MemberDir};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Session, MCP_APP};
use crate::owner::Opts;
use crate::sessions::{accept, signer};
use colophon_core::v05::write::format_date;
use colophon_outside::event::{self, Event};
use colophon_outside::reach::{self, Asked, May};
use colophon_outside::run::{asked, next, Next, WAITS};
use colophon_outside::service::{Action, Does, Request, Service};
use colophon_outside::find;
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How old the keeper's copy of the library may be when it decides, and how old when the home can't be reached.
const FRESH_MS: i64 = 3_000;
const OLDEST_MS: i64 = 60_000;
/// How often it looks for the person's answer: soon after the question, then more seldom.
const LOOK_MS: i64 = 5_000;
const LATER_MS: i64 = 30_000;
const SOON_MS: i64 = 15 * 60_000;
/// How often it looks whether connections were added or taken away here.
const FILES_MS: i64 = 1_000;
/// The most a request to the keeper may hold.
const MAX_BODY: usize = 1 << 20;
/// The most requests open at once, and the most of them that wait for an app.
const MAX_OPEN: usize = 64;
const MAX_ACTING: usize = 16;
/// The answers to recorded runs, kept here for the agent to come back for.
const RESULTS: &str = "results.json";
const MAX_RESULTS: usize = 100;
const MAX_RESULT: usize = 256 * 1024;
const KEEP_MS: i64 = 24 * 3_600_000;
/// The webhooks of one connection that are kept, and the longest of them.
const MAX_EVENTS: usize = 200;
const MAX_EVENT: usize = 64 * 1024;

type Answer = (u16, Value);

/// What the thread with the library is told.
enum Told {
    /// An agent asks.
    Asks { call: String, ask: String, reply: Sender<Answer> },
    /// A webhook came in.
    Hook { connection: String, headers: Vec<(String, String)>, body: Vec<u8>, reply: Sender<Answer> },
    /// An app answered.
    Did { job: Box<Job>, outcome: Box<Outcome>, ms: i64 },
}

/// One request on its way to an app.
struct Job {
    /// The record's ID, when there is one.
    run: Option<String>,
    connection: String,
    line: Value,
    reply: Option<Sender<Answer>>,
}

/// A connection, ready to use.
struct Ready {
    service: Arc<Service>,
    /// Behind a lock: a token is renewed by one request at a time.
    sign_in: Arc<Mutex<Connection>>,
    name: String,
    hook: Option<String>,
}

struct Keeper<'e> {
    env: &'e mut Env,
    s: Session,
    member: MemberDir,
    dir: Dir,
    all: bool,
    tell: Sender<Told>,
    acting: Arc<AtomicUsize>,
    ready: BTreeMap<String, Ready>,
    /// When the library was last read, and when the files here were.
    synced: i64,
    tried: i64,
    looked: i64,
    /// The reading of the library that the person's answers were last looked for in.
    answers: i64,
    /// The runs that wait, each with when it began to.
    waiting: BTreeMap<String, i64>,
    /// Something was written and not sent yet.
    unsent: bool,
    /// What the person was told last on standard error, so as not to say it again.
    said: String,
}

pub(super) fn serve(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--port", "--record"], &[])?;
    if !o.positionals.is_empty() || o.get("--record").is_some_and(|r| r != "all") {
        return Err(usage("outside serve [--port 7466] [--record all]"));
    }
    let port: u16 = o.get("--port").map_or(Ok(USE_PORT), |p| p.parse().map_err(|_| usage("--port is a number")))?;
    let member = select_member(&env.root, wanted)?;
    let mut s = crate::join::open(env, member.clone())?;
    s.name_app(MCP_APP);
    s.sync_required(env)?;
    if s.engine.account().is_controller_member(s.id()) {
        return Err(usage("a keeper has a key of its own, not an owner's: whoever got into it could give itself anything. See colophon outside setup"));
    }
    // Before anything is served: what the person decided has to be readable here.
    all_of(&mut s, "reach")?;
    // On this computer only. For others, something with a certificate goes in front.
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| CliError::local(format!("cannot listen on port {port}: {e}")))?;
    let port = listener.local_addr()?.port();
    let dir = folder(&member, true)?;
    let (tell, told) = channel();
    env.say(&format!("colophon outside: keeping the sign-ins, at {}", super::address(&format!("http://127.0.0.1:{port}"), s.id())));
    let door = tell.clone();
    std::thread::spawn(move || listen(&listener, &door));
    let now = env.now();
    let mut k = Keeper { env, s, member, dir, all: o.get("--record").is_some(), tell, acting: Arc::default(), ready: BTreeMap::new(),
        synced: now, tried: now, looked: 0, answers: 0, waiting: BTreeMap::new(), unsent: false, said: String::new() };
    k.begin()?;
    loop {
        match told.recv_timeout(Duration::from_millis(500)) {
            Ok(Told::Asks { call, ask, reply }) => {
                if let Some(answer) = k.asked(&call, &ask, &reply) {
                    let _ = reply.send(answer);
                }
            }
            Ok(Told::Hook { connection, headers, body, reply }) => {
                let _ = reply.send(k.hook(&connection, &headers, &body));
            }
            Ok(Told::Did { job, outcome, ms }) => k.did(*job, *outcome, ms),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Ok(ok(json!({"ok": true}), "Stopped.".into())),
        }
        match k.look() {
            // This key's access is over: there is nothing more to keep.
            Err(e @ CliError::Standing { .. }) => return Err(e),
            Err(e) => k.warn(e.detail().to_owned()),
            Ok(()) => {}
        }
    }
}

fn no(reason: &str, detail: impl Into<String>) -> Value {
    json!({"ok": false, "reason": reason, "detail": detail.into()})
}

impl Keeper<'_> {
    fn now(&self) -> String {
        format_date(self.env.now())
    }

    fn warn(&mut self, what: String) {
        if !what.is_empty() && what != self.said {
            self.env.say(&format!("colophon outside: {what}"));
        }
        self.said = what;
    }

    /// What the last keeper here left: a run on its way then may have been done, and nobody can tell any more.
    fn begin(&mut self) -> CliResult<()> {
        let me = self.s.id().to_owned();
        let now = self.env.now();
        // Who wrote a record is the library's to say; a run is this keeper's by the connection it is for.
        for run in all_of(&mut self.s, "run")? {
            let id = run["id"].as_str().unwrap_or_default().to_owned();
            if run["keeper"].as_str().is_some_and(|k| k != me) {
                continue;
            }
            match run["state"].as_str() {
                Some("running") => {
                    let ended = self.now();
                    put(&mut self.s, "run", json!({"id": id, "state": "unknown", "ended": ended,
                        "why": "The keeper stopped while this was on its way. Look in the app before you do it again."}))?;
                    self.unsent = true;
                }
                Some("waiting") => drop(self.waiting.insert(id, now)),
                _ => {}
            }
        }
        self.files()
    }

    /// Takes up the connections that are here now, and says in the library what there is.
    fn files(&mut self) -> CliResult<()> {
        self.looked = self.env.now();
        let here = connect::all(&self.dir)?;
        let me = self.s.id().to_owned();
        let records = all_of(&mut self.s, "connection")?;
        self.ready.retain(|id, _| here.iter().any(|c| c.id == *id));
        for c in here {
            let changed = self.ready.get(&c.id).is_none_or(|r| r.sign_in.lock().map_or(true, |have| have.at != c.at));
            if changed {
                let service = match connect::service(&self.dir, &c.id) {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        self.warn(format!("{}: {}", c.name, e.detail()));
                        continue;
                    }
                };
                self.ready.insert(c.id.clone(), Ready { service, name: c.name.clone(), hook: c.hook.clone(), sign_in: Arc::new(Mutex::new(c.clone())) });
            }
            let mut want = json!({"id": c.id, "at": c.at, "name": c.name, "service": c.service, "title": c.title, "events": c.hook.is_some(), "ended": false, "keeper": me});
            if let Some(site) = &c.site {
                want["site"] = json!(site);
            }
            let have = records.iter().find(|r| r["id"] == c.id.as_str()).cloned().unwrap_or(Value::Null);
            if have["at"] != want["at"] {
                want["trouble"] = json!("");
            }
            if want.as_object().into_iter().flatten().any(|(k, v)| have[k.as_str()] != *v) {
                put(&mut self.s, "connection", want)?;
                self.unsent = true;
            }
        }
        for gone in records.iter().filter(|r| r["keeper"] == me.as_str() && r["ended"] != true) {
            let id = gone["id"].as_str().unwrap_or_default();
            if !self.ready.contains_key(id) {
                put(&mut self.s, "connection", json!({"id": id, "ended": true}))?;
                self.unsent = true;
            }
        }
        Ok(())
    }

    /// Reads the library again when this copy is older than `age`, or when something written here has to go out. It fails
    /// only when this key's own access is over.
    fn read_again(&mut self, age: i64) -> CliResult<()> {
        let now = self.env.now();
        if now >= self.tried + 500 && (self.unsent || now - self.synced > age) {
            self.tried = now;
            match self.s.sync_active(self.env) {
                Ok(synced) if synced.faults.is_empty() => {
                    self.synced = self.env.now();
                    self.unsent = false;
                    self.warn(String::new());
                }
                Ok(synced) => {
                    self.tried = now + FRESH_MS;
                    self.warn(synced.faults.join(" "));
                }
                Err(e @ CliError::Standing { .. }) => return Err(e),
                Err(e) => {
                    // As long as the home asks to wait.
                    let wait = match &e {
                        CliError::Transport { retry_after: Some(s), .. } => i64::try_from(*s).unwrap_or(60).saturating_mul(1_000),
                        _ => FRESH_MS,
                    };
                    self.tried = now + wait;
                    self.warn(e.detail().to_owned());
                }
            }
        }
        let now = self.env.now();
        self.s.engine.advance(now)?;
        Ok(())
    }

    /// An access that ended elsewhere ends here with the next reading, so with no news for a minute nothing is done.
    fn stale(&self) -> bool {
        self.env.now() - self.synced > OLDEST_MS
    }

    /// Between requests: what was written goes out, the files are looked at, and the person's answers are read.
    fn look(&mut self) -> CliResult<()> {
        let now = self.env.now();
        if now - self.looked > FILES_MS {
            self.files()?;
        }
        let soon = self.waiting.values().any(|since| now - since < SOON_MS);
        self.read_again(if self.waiting.is_empty() { i64::MAX } else if soon { LOOK_MS } else { LATER_MS })?;
        if self.answers == self.synced || self.stale() {
            return Ok(());
        }
        // Once after each reading.
        self.answers = self.synced;
        for id in self.waiting.keys().cloned().collect::<Vec<_>>() {
            self.answered(&id)?;
        }
        Ok(())
    }

    /// What the person said to a run that waits.
    fn answered(&mut self, id: &str) -> CliResult<()> {
        let Some(run) = get(&mut self.s, "run", id)?.filter(|r| r["state"] == "waiting") else {
            self.waiting.remove(id);
            return Ok(());
        };
        let answer = get(&mut self.s, "answer", id)?;
        let now = self.now();
        let (state, why) = match next(&run, answer.as_ref(), &now) {
            Next::Wait => return Ok(()),
            Next::Declined => ("declined", "The person said no."),
            Next::Expired => ("expired", "Nobody answered in time."),
            Next::Changed => ("failed", "The answer is to something else than what was asked."),
            Next::Go => return self.go(id, &run),
        };
        self.waiting.remove(id);
        self.close(id, &run, state, why)
    }

    /// Ends a run that was never sent.
    fn close(&mut self, id: &str, run: &Value, state: &str, why: &str) -> CliResult<()> {
        let ended = self.now();
        put(&mut self.s, "run", json!({"id": id, "state": state, "why": why, "ended": ended}))?;
        self.unsent = true;
        self.log(json!({"agent": run["agent"], "connection": run["connection"], "action": run["action"], "does": run["does"], "run": id}), state, None, 0);
        Ok(())
    }

    /// The person said yes: the same run is judged and built once more, and done.
    fn go(&mut self, id: &str, run: &Value) -> CliResult<()> {
        self.waiting.remove(id);
        let text = |k: &str| run[k].as_str().unwrap_or_default();
        let input: Value = serde_json::from_str(text("input")).unwrap_or(Value::Null);
        let connection = text("connection").to_owned();
        let Some((service, site)) = self.app(&connection) else {
            return self.close(id, run, "failed", "The connection has ended.");
        };
        let Some(action) = service.action(text("action")) else {
            return self.close(id, run, "failed", "The app has no such action any more.");
        };
        let reach = get(&mut self.s, "reach", &reach::id(text("agent"), &connection))?;
        let now = self.now();
        let asks = Asked { agent: text("agent"), connection: &connection, action: &action.name, does: action.does, input: &input, now: &now };
        if let May::No(why) = reach::may(reach.as_ref(), &asks) {
            return self.close(id, run, "failed", &format!("Since then: {}", why.words(action.does)));
        }
        match service.request(site.as_deref(), action, &input) {
            Ok(req) if to(&req) == text("to") && action.does.word() == text("does") => {
                put(&mut self.s, "run", json!({"id": id, "state": "running"}))?;
                self.unsent = true;
                let line = json!({"agent": run["agent"], "connection": connection, "action": action.name, "does": action.does.word()});
                self.start(Job { run: Some(id.to_owned()), connection, line, reply: None }, service.clone(), req, action.does != Does::Read);
                Ok(())
            }
            _ => self.close(id, run, "failed", "The app's description changed since you were asked."),
        }
    }

    fn app(&self, id: &str) -> Option<(Arc<Service>, Option<String>)> {
        let r = self.ready.get(id)?;
        Some((r.service.clone(), r.sign_in.lock().ok()?.site.clone()))
    }

    /// Sends it, on a thread of its own.
    fn start(&mut self, job: Job, service: Arc<Service>, req: Request, changes: bool) {
        let (tell, acting) = (self.tell.clone(), self.acting.clone());
        let sign_in = self.ready.get(&job.connection).map(|r| r.sign_in.clone());
        let dir = folder(&self.member, false);
        let now = self.env.now();
        acting.fetch_add(1, SeqCst);
        std::thread::spawn(move || {
            let began = std::time::Instant::now();
            let outcome = match (dir, sign_in) {
                (Ok(dir), Some(shared)) => act(&dir, &shared, &service, &req, changes, now),
                (Err(e), _) => Outcome::not("unavailable", e.detail().to_owned()),
                (_, None) => Outcome::not("noReach", "the connection has ended".into()),
            };
            acting.fetch_sub(1, SeqCst);
            let ms = i64::try_from(began.elapsed().as_millis()).unwrap_or(i64::MAX);
            let _ = tell.send(Told::Did { job: Box::new(job), outcome: Box::new(outcome), ms });
        });
    }

    /// An app answered: it is written down, and the agent that waits for it is told.
    fn did(&mut self, job: Job, outcome: Outcome, ms: i64) {
        let mut value = outcome.value;
        if let Some(id) = &job.run {
            value["run"] = json!(id);
        }
        self.log(job.line, outcome.state, outcome.status, ms);
        // It is done, whatever comes of writing it down.
        if let Err(e) = self.write_down(job.run.as_deref(), &job.connection, &value, (outcome.state, outcome.status, outcome.why, ms), outcome.sign_in_works) {
            self.warn(format!("what came of a run couldn't be written down: {}", e.detail()));
        }
        if let Some(reply) = job.reply {
            let _ = reply.send((200, value));
        }
    }

    fn write_down(&mut self, run: Option<&str>, connection: &str, value: &Value, (state, status, why, ms): (&str, Option<u16>, Option<String>, i64),
        works: Option<Result<(), String>>) -> CliResult<()> {
        if let Some(id) = run {
            let mut end = json!({"id": id, "state": state, "ms": ms, "ended": self.now()});
            if let Some(status) = status {
                end["status"] = json!(status);
            }
            if let Some(why) = why {
                end["why"] = json!(why.chars().take(120).collect::<String>());
            }
            put(&mut self.s, "run", end)?;
            self.unsent = true;
            self.keep(id, value)?;
        }
        if let Some(works) = works {
            let trouble: String = works.err().unwrap_or_default().chars().take(120).collect();
            let had = get(&mut self.s, "connection", connection)?.map(|c| c["trouble"].as_str().unwrap_or_default().to_owned());
            if had.is_some_and(|h| h != trouble) {
                put(&mut self.s, "connection", json!({"id": connection, "trouble": trouble}))?;
                self.unsent = true;
            }
        }
        Ok(())
    }

    /// One line on standard output for each request: who, what and how it ended, never what was given or said.
    fn log(&self, mut line: Value, state: &str, status: Option<u16>, ms: i64) {
        line["at"] = json!(self.now());
        line["state"] = json!(state);
        line["ms"] = json!(ms);
        if let Some(status) = status {
            line["status"] = json!(status);
        }
        let _ = writeln!(std::io::stdout(), "{line}");
    }

    fn results(&self) -> CliResult<Map<String, Value>> {
        Ok(self.dir.read(RESULTS, 64 << 20)?.and_then(|raw| serde_json::from_slice(&raw).ok()).unwrap_or_default())
    }

    fn keep(&mut self, run: &str, value: &Value) -> CliResult<()> {
        let now = self.env.now();
        let mut all = self.results()?;
        all.retain(|_, v| now - v["at"].as_i64().unwrap_or(0) < KEEP_MS);
        while all.len() >= MAX_RESULTS {
            let Some(oldest) = all.iter().min_by_key(|(_, v)| v["at"].as_i64()).map(|(k, _)| k.clone()) else { break };
            all.remove(&oldest);
        }
        let value = if value.to_string().len() > MAX_RESULT {
            json!({"ok": value["ok"], "status": value["status"], "run": run, "detail": "the answer was too long to keep: read it from the app"})
        } else {
            value.clone()
        };
        all.insert(run.to_owned(), json!({"at": now, "value": value}));
        self.dir.write_atomic(RESULTS, Value::Object(all).to_string().as_bytes())
    }

    /// An agent's request. None when an app is asked and the answer comes later.
    fn asked(&mut self, call: &str, ask: &str, reply: &Sender<Answer>) -> Option<Answer> {
        match self.judged(call, ask, reply) {
            Ok(Some(v)) => Some((200, v)),
            Ok(None) => None,
            Err(e) => {
                let code = match &e {
                    CliError::Transport { .. } => 503,
                    CliError::Usage(_) => 400,
                    _ => 403,
                };
                Some((code, e.to_json()))
            }
        }
    }

    fn judged(&mut self, call: &str, ask: &str, reply: &Sender<Answer>) -> CliResult<Option<Value>> {
        self.read_again(FRESH_MS)?;
        if self.stale() {
            return Err(CliError::transport("the keeper can't reach the library's home, so it can't know what you may do now. Try again later"));
        }
        // Of the keeper alone: a call signed for another service, or for something else to ask, is refused.
        let digest = hex(&Sha256::digest(ask.as_bytes()));
        let accepted = accept(&self.s, call, &audience(self.s.id()), PURPOSE, |c| {
            if c.args == json!({"sha256": digest}) { Ok(()) } else { Err(CliError::refused("malformed", "the call was signed for another request")) }
        })?;
        let (_, agent) = signer(&accepted);
        let ask: Value = crate::args::parse_json(ask).map_err(|e| usage(format!("the request is JSON: {e}")))?;
        let text = |k: &str| ask[k].as_str().unwrap_or_default();
        let list = ask["do"] == "list";
        if list {
            return self.list(&agent).map(Some);
        }
        if ask["do"] == "see" {
            return self.see(&agent, text("run")).map(Some);
        }
        // What the agent wasn't given looks like what isn't there.
        let named = text("connection");
        let found = self.ready.iter().find(|(id, r)| *id == named || r.name == named).map(|(id, _)| id.clone());
        let now = self.now();
        let reach = match &found {
            Some(id) => get(&mut self.s, "reach", &reach::id(&agent, id))?,
            None => None,
        };
        let Some(id) = found.filter(|id| reach::any(reach.as_ref(), &agent, id, &now)) else {
            return Ok(Some(no("noReach", format!("You have no connection \"{named}\". Ask `list` for those you have; only the person can give you another."))));
        };
        let Some((service, site)) = self.app(&id) else { return Ok(Some(no("unavailable", "the connection can't be used now"))) };
        let about = |a: &Action| {
            // Its inputs aside, which `show` lists: what it does, and how far the agent may.
            let mut r = reach.clone().unwrap_or_default();
            let limits = r.as_object_mut().and_then(|m| m.remove("where")).filter(|w| !w.is_null());
            let may = reach::may(Some(&r), &Asked { agent: &agent, connection: &id, action: &a.name, does: a.does, input: &Value::Null, now: &now });
            let mut v = json!({"action": a.name, "title": a.title, "does": a.does.word(), "may": match may { May::Yes => "yes", May::Ask => "ask", May::No(_) => "no" }});
            if let Some(limits) = limits {
                v["where"] = limits;
            }
            v
        };
        match text("do") {
            "find" => {
                let most = ask["most"].as_u64().unwrap_or(8).clamp(1, 30) as usize;
                let list: Vec<Value> = find::find(&service, text("want"), most).into_iter().map(about).collect();
                Ok(Some(json!({"ok": true, "actions": list, "of": service.actions.len()})))
            }
            "events" => {
                if !reach::hears(reach.as_ref(), &agent, &id, &now) {
                    return Ok(Some(no("level", "You may not read what this app sends. Only the person can change that.")));
                }
                self.events(&id, &ask).map(Some)
            }
            verb @ ("show" | "run") => {
                let Some(action) = service.action(text("action")) else {
                    let near: Vec<&str> = find::find(&service, text("action"), 5).iter().map(|a| a.name.as_str()).collect();
                    let mut v = no("noAction", format!("{} has no action \"{}\".", service.title, text("action")));
                    v["near"] = json!(near);
                    return Ok(Some(v));
                };
                if verb == "show" {
                    let mut v = about(action);
                    v["ok"] = json!(true);
                    v["takes"] = takes(action);
                    for (k, t) in [("about", Some(action.about.as_str())), ("docs", action.docs.as_deref())] {
                        if let Some(t) = t.filter(|t| !t.is_empty()) {
                            v[k] = json!(t);
                        }
                    }
                    return Ok(Some(v));
                }
                self.run(&agent, &id, reach.as_ref(), &service, site.as_deref(), action, &ask, reply)
            }
            other => Ok(Some(no("malformed", format!("a keeper does list, find, show, run, see and events, not \"{other}\"")))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run(&mut self, agent: &str, connection: &str, reach: Option<&Value>, service: &Arc<Service>, site: Option<&str>, action: &Action, ask: &Value, reply: &Sender<Answer>) -> CliResult<Option<Value>> {
        let mut input = if ask["input"].is_null() { json!({}) } else { ask["input"].clone() };
        // An agent that asks again may write the same names in another order.
        input.sort_all_objects();
        let now = self.now();
        let line = json!({"agent": agent, "connection": connection, "action": action.name, "does": action.does.word()});
        // Said before it is judged: a call that lacks a value isn't refused for the value it lacks.
        let req = match service.request(site, action, &input) {
            Ok(r) => r,
            Err(wrong) => {
                let mut v = no("input", format!("{}: {}", action.name, wrong.words()));
                v["wrong"] = wrong.to_json();
                return Ok(Some(v));
            }
        };
        let may = reach::may(reach, &Asked { agent, connection, action: &action.name, does: action.does, input: &input, now: &now });
        if let May::No(why) = &may {
            self.log(line, why.code(), None, 0);
            return Ok(Some(no(why.code(), why.words(action.does))));
        }
        if self.acting.load(SeqCst) >= MAX_ACTING {
            return Ok(Some(no("busy", "The keeper is busy: try again in a moment.")));
        }
        let changes = action.does != Does::Read;
        if !changes && !self.all && may == May::Yes {
            self.start(Job { run: None, connection: connection.into(), line, reply: Some(reply.clone()) }, service.clone(), req, false);
            return Ok(None);
        }
        // The agent's own name for this run. The same name again is the same run: it gets what came of it, and nothing is
        // done twice.
        let named = match ask["id"].as_str() {
            Some(id) if (1..=200).contains(&id.len()) => id.to_owned(),
            Some(_) => return Err(usage("a run's id is 1 to 200 characters")),
            None => hex(&fresh()?[..16]),
        };
        let id = hex(&Sha256::digest(format!("{agent}\n{named}").as_bytes()))[..32].to_owned();
        let mut run = json!({"id": id, "at": now, "agent": agent, "connection": connection, "keeper": self.s.id(), "action": action.name,
            "title": action.title.chars().take(60).collect::<String>(), "does": action.does.word(), "input": input.to_string(), "to": to(&req)});
        run["asked"] = json!(asked(&run));
        if let Some(had) = get(&mut self.s, "run", &id)? {
            if had["asked"] != run["asked"] {
                return Ok(Some(no("otherRun", "You used that id for something else: a new run needs a new id.")));
            }
            return self.see(agent, &id).map(Some);
        }
        let waits = may == May::Ask;
        run["state"] = json!(if waits { "waiting" } else { "running" });
        if waits {
            run["until"] = json!(format_date(self.env.now() + WAITS * 1_000));
        }
        // Written down first. What can't be written down isn't done.
        put(&mut self.s, "run", run).map_err(|e| CliError::refused("tooLong", &format!("this can't be written down, so it isn't done: {}", e.detail())))?;
        self.unsent = true;
        if waits {
            self.waiting.insert(id.clone(), self.env.now());
            self.log(line, "waiting", None, 0);
            return self.see(agent, &id).map(Some);
        }
        self.start(Job { run: Some(id), connection: connection.into(), line, reply: Some(reply.clone()) }, service.clone(), req, changes);
        Ok(None)
    }

    /// What came of a run, for the agent whose run it is.
    fn see(&mut self, agent: &str, id: &str) -> CliResult<Value> {
        let run = if id.is_empty() { None } else { get(&mut self.s, "run", id)? };
        let Some(run) = run.filter(|r| r["agent"] == agent) else {
            return Ok(no("notFound", "You have no such run."));
        };
        if let Some(kept) = self.results()?.get(id) {
            return Ok(kept["value"].clone());
        }
        let state = run["state"].as_str().unwrap_or_default();
        let mut v = json!({"ok": state == "done", "run": id, "state": state});
        let why = run["why"].as_str().unwrap_or_default();
        let (reason, detail) = match state {
            "waiting" => ("waiting", "The person has to say yes to exactly this first. Don't ask for it again: ask `see` with this run.".to_owned()),
            "running" => ("running", "It is on its way.".into()),
            "done" => ("", "It was done. What the app said is no longer kept here.".into()),
            "unknown" => ("unknown", why.into()),
            other => (other, why.into()),
        };
        if !reason.is_empty() {
            v["reason"] = json!(reason);
        }
        v["detail"] = json!(detail);
        if state == "waiting" {
            v["until"] = run["until"].clone();
        }
        if !run["status"].is_null() {
            v["status"] = run["status"].clone();
        }
        Ok(v)
    }

    fn list(&mut self, agent: &str) -> CliResult<Value> {
        let now = self.now();
        let mut out = Vec::new();
        let records = all_of(&mut self.s, "connection")?;
        for (id, title, name, sends) in self.ready.iter().map(|(id, r)| (id.clone(), r.service.title.clone(), r.name.clone(), r.hook.is_some())).collect::<Vec<_>>() {
            let Some(r) = get(&mut self.s, "reach", &reach::id(agent, &id))? else { continue };
            if !reach::any(Some(&r), agent, &id, &now) {
                continue;
            }
            let mut v = json!({"connection": name, "title": title, "read": r["read"], "write": r["write"], "delete": r["delete"], "events": sends && r["events"] == true});
            for k in ["only", "where", "until"] {
                if !r[k].is_null() {
                    v[k] = r[k].clone();
                }
            }
            let trouble = records.iter().find(|c| c["id"] == id.as_str()).and_then(|c| c["trouble"].as_str()).unwrap_or_default();
            if !trouble.is_empty() {
                v["trouble"] = json!(trouble);
            }
            out.push(v);
        }
        Ok(json!({"ok": true, "connections": out}))
    }

    fn kept(&self, connection: &str) -> CliResult<(String, Value)> {
        let file = format!("{connection}.events.json");
        let v = self.dir.read(&file, 64 << 20)?.and_then(|raw| serde_json::from_slice(&raw).ok()).unwrap_or_else(|| json!({"next": 1, "events": []}));
        Ok((file, v))
    }

    /// What the app sent, after the one that the agent saw last.
    fn events(&self, connection: &str, ask: &Value) -> CliResult<Value> {
        let after = ask["after"].as_u64().unwrap_or(0);
        let (_, kept) = self.kept(connection)?;
        let of = ask["type"].as_str();
        let all: Vec<&Value> = kept["events"].as_array().into_iter().flatten()
            .filter(|e| e["n"].as_u64().is_some_and(|n| n > after) && of.is_none_or(|t| e["type"] == t)).collect();
        let list: Vec<&Value> = all.iter().take(20).copied().collect();
        // The number to go on after, also when what is new is of another type.
        let last = if all.len() > list.len() { list.last().and_then(|e| e["n"].as_u64()) } else { kept["next"].as_u64().map(|n| n - 1) };
        Ok(json!({"ok": true, "events": list, "after": last.unwrap_or(after), "more": all.len() > list.len()}))
    }

    /// A webhook: whoever sent it learns only whether it was taken.
    fn hook(&mut self, connection: &str, headers: &[(String, String)], body: &[u8]) -> Answer {
        let refused = (403, json!({"ok": false}));
        let Some(r) = self.ready.get(connection) else { return refused };
        let (Some(events), Some(hook)) = (&r.service.events, &r.hook) else { return refused };
        let name = r.name.clone();
        let Event { kind, key, reply, payload } = match event::take(events, hook, headers, body, self.env.now() / 1_000) {
            Ok(e) => e,
            Err(why) => {
                self.warn(format!("a webhook for {name} was refused: {why}"));
                return refused;
            }
        };
        if let Some(challenge) = reply {
            return (200, json!({"challenge": challenge}));
        }
        let kept = self.kept(connection).and_then(|(file, mut kept)| {
            let n = kept["next"].as_u64().unwrap_or(1);
            let Some(list) = kept["events"].as_array_mut() else { return Err(CliError::local("the events are damaged")) };
            // Sent again because the first answer was lost.
            if list.iter().any(|e| e["key"] == key.as_str()) {
                return Ok(false);
            }
            let mut e = json!({"n": n, "at": self.now(), "type": kind, "key": key});
            if body.len() <= MAX_EVENT {
                e["payload"] = payload;
            } else {
                e["tooLong"] = json!(body.len());
            }
            list.push(e);
            let over = list.len().saturating_sub(MAX_EVENTS);
            list.drain(..over);
            kept["next"] = json!(n + 1);
            self.dir.write_atomic(&file, kept.to_string().as_bytes()).map(|()| true)
        });
        match kept {
            Ok(new) => {
                if new {
                    self.log(json!({"connection": connection, "event": kind}), "received", None, 0);
                }
                (200, json!({"ok": true}))
            }
            Err(e) => {
                self.warn(e.detail().to_owned());
                (500, json!({"ok": false}))
            }
        }
    }
}

/// Where a request goes, for the person to read before they say yes. What it carries stands in `input`.
fn to(req: &Request) -> String {
    format!("{} {}", req.method, req.url)
}

/// What an action takes, as an agent reads it.
fn takes(action: &Action) -> Value {
    action.takes.iter().map(|t| {
        let mut v = json!({"type": t.form});
        if t.needed {
            v["needed"] = json!(true);
        }
        if !t.one_of.is_empty() {
            v["oneOf"] = json!(t.one_of);
        }
        if !t.about.is_empty() {
            v["about"] = json!(t.about);
        }
        (t.name.clone(), v)
    }).collect::<Map<_, _>>().into()
}

// ---------------------------------------------------------------------------------------------
// The door: HTTP on this computer

fn listen(listener: &TcpListener, tell: &Sender<Told>) {
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if open.load(SeqCst) >= MAX_OPEN {
            answer(&stream, 503, &no("busy", "The keeper is busy: try again in a moment."));
            continue;
        }
        open.fetch_add(1, SeqCst);
        let (open, tell) = (open.clone(), tell.clone());
        std::thread::spawn(move || {
            let (code, v) = one(&stream, &tell);
            answer(&stream, code, &v);
            open.fetch_sub(1, SeqCst);
        });
    }
}

fn answer(mut stream: &TcpStream, code: u16, v: &Value) {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Service Unavailable",
    };
    let body = v.to_string();
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let _ = write!(stream, "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
}

/// Reads one request and waits for its answer.
fn one(stream: &TcpStream, tell: &Sender<Told>) -> Answer {
    let bad = |why: &str| (400, no("malformed", why));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let mut reader = BufReader::new(stream);
    // The head is at most 64 KB, so that a line without an end takes no memory.
    let mut head = (&mut reader).take(64 * 1024);
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        match head.read_line(&mut line) {
            Ok(n) if n > 0 && line.ends_with('\n') => {}
            _ => return bad("that is no request"),
        }
        if line.trim_end().is_empty() {
            break;
        }
        lines.push(line.trim_end().to_owned());
    }
    let mut first = lines.first().map(|l| l.split(' ')).into_iter().flatten();
    let (method, path) = (first.next().unwrap_or_default().to_owned(), first.next().unwrap_or_default().to_owned());
    let headers: Vec<(String, String)> = lines.iter().skip(1).filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned())).collect();
    let get = |k: &str| headers.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let connection = path.strip_prefix("/in/").filter(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_hexdigit()));
    if path != "/v1" && connection.is_none() {
        return (404, no("notFound", "a keeper answers at /v1"));
    }
    if method != "POST" {
        return (405, no("malformed", "a keeper is asked with POST"));
    }
    if get("transfer-encoding").is_some() {
        return bad("say how long the body is (Content-Length)");
    }
    let Some(len) = get("content-length").and_then(|l| l.parse::<usize>().ok()) else { return bad("say how long the body is (Content-Length)") };
    if len > MAX_BODY {
        return (413, no("tooLong", "that is over 1 MB"));
    }
    let mut body = vec![0u8; len];
    if reader.read_exact(&mut body).is_err() {
        return bad("the body broke off");
    }
    let (reply, answered) = channel();
    let told = match connection {
        Some(c) => Told::Hook { connection: c.to_owned(), headers, body, reply },
        None => {
            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
            let (Some(call), Some(ask)) = (v["call"].as_str(), v["ask"].as_str()) else { return bad("a request is {\"call\", \"ask\"}, both text") };
            Told::Asks { call: call.to_owned(), ask: ask.to_owned(), reply }
        }
    };
    let gone = || (503, no("unavailable", "the keeper stopped answering"));
    if tell.send(told).is_err() {
        return gone();
    }
    answered.recv_timeout(super::app::ANSWER * 2 + Duration::from_secs(60)).unwrap_or_else(|_| gone())
}
