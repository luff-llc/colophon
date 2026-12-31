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
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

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
/// The most requests that wait for their answer at once, and the most of them that wait for an app: in all, for one agent,
/// and for one agent in one connection. An agent that has none on its way gets a place also when all are taken, so a few
/// can't keep the others out.
const MAX_OPEN: usize = 64;
const MAX_ACTING: usize = 32;
const MAX_OF_AGENT: usize = 8;
const MAX_IN_ONE: usize = 4;
/// How long a whole request may take to come in, and how many may be coming in at once. One more, and the oldest of
/// them is let go: whoever sends at once is done long before, so connections that only stand there keep nobody out.
const COMES_IN: Duration = Duration::from_secs(10);
const MAX_COMING: usize = 32;
/// How often in a minute a call that names more of the library than the keeper has makes it read the library at once.
const NEWER_A_MINUTE: usize = 20;
/// What one agent may ask of the keeper in a minute, and have done or judged in one connection.
const ASKS_A_MINUTE: usize = 120;
const RUNS_A_MINUTE: usize = 60;
/// What one agent's requests in one connection may add to the library in an hour, in bytes: it stays there for good.
const WRITES_AN_HOUR: usize = 4 << 20;
/// The most of its requests in one connection that wait for the person at once, and the most they hold together.
const MAX_WAITING: usize = 20;
const MAX_WAITING_BYTES: usize = 1 << 20;
/// How long one refusal of an app may keep all agents from the same kind of action, and how long at most when it refuses
/// again right after: twice as long each time.
const REST_MS: i64 = 5 * 60_000;
const LONGEST_REST_MS: i64 = HOUR_MS;
/// How often the log says that an agent is at the same limit.
const SAY_AGAIN_MS: i64 = 10 * 60_000;
const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600_000;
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

/// A run that waits for the person.
struct Wait {
    since: i64,
    /// The agent and the connection.
    of: String,
    size: usize,
}

impl Wait {
    fn new(since: i64, run: &Value) -> Self {
        let text = |k: &str| run[k].as_str().unwrap_or_default();
        Self { since, of: whose(text("agent"), text("connection")), size: size(run) }
    }
}

fn whose(agent: &str, connection: &str) -> String {
    format!("{agent} {connection}")
}

/// What a run adds to the library, near enough.
fn size(run: &Value) -> usize {
    ["input", "to"].iter().map(|k| run[*k].as_str().map_or(0, str::len)).sum::<usize>() + 1_000
}

/// What was used of an allowance, by name, in stretches of time that begin with the first use.
#[derive(Default)]
struct Used(BTreeMap<String, (i64, usize)>);

impl Used {
    /// Takes `n` of `most` in `span`, or says in how many seconds there is more.
    fn take(&mut self, name: String, n: usize, most: usize, span: i64, now: i64) -> Result<(), i64> {
        // A clock that was set back begins a new stretch.
        self.0.retain(|_, (since, _)| (0..HOUR_MS).contains(&(now - *since)));
        let (since, used) = self.0.entry(name).or_insert((now, 0));
        if now - *since >= span {
            (*since, *used) = (now, 0);
        }
        // The first always passes: something larger than the whole allowance would wait for ever.
        if *used > 0 && *used + n > most {
            return Err(((*since + span - now) / 1_000).max(1));
        }
        *used += n;
        Ok(())
    }
}

/// The requests on their way to an app, by agent and connection.
type Acting = Arc<Mutex<BTreeMap<String, usize>>>;

/// One of the places for requests to apps, free again when this is gone, however the request ended.
struct Place(Acting, String);

impl Place {
    fn new(acting: &Acting, of: String) -> Self {
        *acting.lock().unwrap_or_else(PoisonError::into_inner).entry(of.clone()).or_insert(0) += 1;
        Self(acting.clone(), of)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut acting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = acting.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                acting.remove(&self.1);
            }
        }
    }
}

/// Whether one more request of this agent would take more than its share, or all places are taken and it has one.
fn no_place(acting: &Acting, agent: &str, connection: &str) -> bool {
    let acting = acting.lock().unwrap_or_else(PoisonError::into_inner);
    let of = whose(agent, connection);
    let own: usize = acting.iter().filter(|(k, _)| k.split(' ').next() == Some(agent)).map(|(_, n)| n).sum();
    (own > 0 && acting.values().sum::<usize>() >= MAX_ACTING) || own >= MAX_OF_AGENT || acting.get(&of).is_some_and(|n| *n >= MAX_IN_ONE)
}

/// The kinds of actions that apps want left alone, by connection and the action's group: until when, and how long that was.
/// Apps count their kinds of requests apart, so a search that was refused says nothing of the rest.
#[derive(Default)]
struct Resting(BTreeMap<String, (i64, i64)>);

impl Resting {
    fn name(connection: &str, action: &str) -> String {
        format!("{connection} {}", action.rsplit_once('.').map_or(action, |(group, _)| group))
    }

    /// The app refused, and asked for `secs`.
    fn refused(&mut self, name: String, secs: i64, now: i64) {
        self.0.retain(|_, (until, _)| now - *until < REST_MS);
        let most = match self.0.get(&name) {
            // Sent before the first refusal came.
            Some((until, _)) if *until > now => return,
            Some((_, most)) => (most * 2).min(LONGEST_REST_MS),
            None => REST_MS,
        };
        self.0.insert(name, (now + secs.saturating_mul(1_000).min(most), most));
    }

    /// For how many seconds still.
    fn left(&self, name: &str, now: i64) -> Option<i64> {
        self.0.get(name).filter(|(until, _)| *until > now).map(|(until, _)| (until - now + 999) / 1_000)
    }
}

struct Keeper<'e> {
    env: &'e mut Env,
    s: Session,
    member: MemberDir,
    dir: Dir,
    all: bool,
    tell: Sender<Told>,
    acting: Acting,
    ready: BTreeMap<String, Ready>,
    /// When the library was last read, and when the files here were.
    synced: i64,
    tried: i64,
    looked: i64,
    /// The reading of the library that the person's answers were last looked for in.
    answers: i64,
    /// The runs that wait.
    waiting: BTreeMap<String, Wait>,
    used: Used,
    resting: Resting,
    /// When the log last said that an agent is at a limit.
    limits: BTreeMap<String, i64>,
    /// Something was written and not sent yet.
    unsent: bool,
    /// What the person was told last on standard error, so as not to say it again.
    said: BTreeMap<String, i64>,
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
        synced: now, tried: now, looked: 0, answers: 0, waiting: BTreeMap::new(), used: Used::default(), resting: Resting::default(), limits: BTreeMap::new(), unsent: false, said: BTreeMap::new() };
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

    /// The same words not more often than every `SAY_AGAIN_MS`.
    fn warn(&mut self, what: String) {
        let now = self.env.now();
        self.said.retain(|_, at| (0..SAY_AGAIN_MS).contains(&(now - *at)));
        if !self.said.contains_key(&what) {
            self.env.say(&format!("colophon outside: {what}"));
            self.said.insert(what, now);
        }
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
                Some("waiting") => drop(self.waiting.insert(id, Wait::new(now, &run))),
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

    /// Reads the library now, however new its copy is, unless the home asked to wait. Whoever makes it do so isn't known
    /// yet, so not more often than `NEWER_A_MINUTE`.
    fn read_newer(&mut self) -> CliResult<()> {
        let now = self.env.now();
        if now < self.tried || self.used.take("newer".into(), 1, NEWER_A_MINUTE, MINUTE_MS, now).is_err() {
            return Ok(());
        }
        self.tried = now - 500;
        self.read_again(i64::MIN)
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
        let soon = self.waiting.values().any(|w| now - w.since < SOON_MS);
        self.read_again(if self.waiting.is_empty() { i64::MAX } else if soon { LOOK_MS } else { LATER_MS })?;
        if self.answers == self.synced || self.stale() {
            return Ok(());
        }
        // Once after each reading.
        self.answers = self.synced;
        let mut first = Ok(());
        for id in self.waiting.keys().cloned().collect::<Vec<_>>() {
            // One that can't be written down holds up none of the others.
            first = first.and(self.answered(&id));
        }
        first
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
        self.close(id, &run, state, why)
    }

    /// Ends a run that was never sent.
    fn close(&mut self, id: &str, run: &Value, state: &str, why: &str) -> CliResult<()> {
        let ended = self.now();
        put(&mut self.s, "run", json!({"id": id, "state": state, "why": why, "ended": ended}))?;
        // Only now: what couldn't be written down is looked at again.
        self.waiting.remove(id);
        self.unsent = true;
        self.log(json!({"agent": run["agent"], "connection": run["connection"], "action": run["action"], "does": run["does"], "run": id}), state, None, 0);
        Ok(())
    }

    /// The person said yes: the same run is judged and built once more, and done.
    fn go(&mut self, id: &str, run: &Value) -> CliResult<()> {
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
                if self.resting.left(&Resting::name(&connection, &action.name), self.env.now()).is_some() {action.name), self.env.now()).is_some() || no_place(&self.acting, text("agent"), &connection) {
                    // The yes stands, and is looked at again.
                    return Ok(());
                }
                put(&mut self.s, "run", json!({"id": id, "state": "running"}))?;
                self.waiting.remove(id);
                self.unsent = true;
                let line = json!({"agent": run["agent"], "connection": connection, "action": action.name, "does": action.does.word()});
                self.start(Job { run: Some(id.to_owned()), connection, line, reply: None }, service.clone(), req, action.does != Does::Read);
                Ok(())
            }
            _ => self.close(id, run, "failed", "The app's description changed since you were asked."),
        }
    }

    /// A no for now. The person can read in the log which agent is at which limit; not a line for each time.
    fn full(&mut self, agent: &str, connection: &str, limit: &str, secs: i64, why: &str) -> Value {
        let now = self.env.now();
        self.limits.retain(|_, at| (0..SAY_AGAIN_MS).contains(&(now - *at)));
        let name = format!("{agent} {connection} {limit}");
        let said = self.limits.contains_key(&name);
        if !said {
            self.limits.insert(name, now);
            let mut line = json!({"agent": agent, "limit": limit});
            if !connection.is_empty() {
                line["connection"] = json!(connection);
            }
            self.log(line, "busy", None, 0);
        }
        busy(secs, why)
    }

    /// Why a request can't go to the app right now.
    fn held(&mut self, agent: &str, connection: &str, action: &str) -> Option<Value> {
        if let Some(secs) = self.resting.left(&Resting::name(connection, action), self.env.now()) {
            return Some(self.full(agent, connection, "app", secs, "The app asked to be left alone for a while."));
        }
        no_place(&self.acting, agent, connection)
            .then(|| self.full(agent, connection, "atOnce", 5, "Too many requests are on their way to apps already."))
    }

    fn app(&self, id: &str) -> Option<(Arc<Service>, Option<String>)> {
        let r = self.ready.get(id)?;
        Some((r.service.clone(), r.sign_in.lock().ok()?.site.clone()))
    }

    /// Sends it, on a thread of its own.
    fn start(&mut self, job: Job, service: Arc<Service>, req: Request, changes: bool) {
        let tell = self.tell.clone();
        let place = Place::new(&self.acting, whose(job.line["agent"].as_str().unwrap_or_default(), &job.connection));
        let sign_in = self.ready.get(&job.connection).map(|r| r.sign_in.clone());
        let dir = folder(&self.member, false);
        let now = self.env.now();
        // Only a run that waited for the person's yes has nobody here waiting for the answer.
        let allowed = job.reply.is_none();
        std::thread::spawn(move || {
            let began = std::time::Instant::now();
            let outcome = match (dir, sign_in) {
                (Ok(dir), Some(shared)) => act(&dir, &shared, &service, &req, changes, allowed, now),
                (Err(e), _) => Outcome::not("unavailable", e.detail().to_owned()),
                (_, None) => Outcome::not("noReach", "the connection has ended".into()),
            };
            drop(place);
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
        if let Some(secs) = outcome.rest {
            let name = Resting::name(&job.connection, job.line["action"].as_str().unwrap_or_default());
            self.resting.refused(name, secs, self.env.now());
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
            self.keep(id, connection, value)?;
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
        results(&self.dir)
    }

    fn keep(&mut self, run: &str, connection: &str, value: &Value) -> CliResult<()> {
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
        all.insert(run.to_owned(), json!({"at": now, "connection": connection, "value": value}));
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
        let mut full = None;
        // Of the keeper alone: a call signed for another service, or for something else to ask, is refused.
        let digest = hex(&Sha256::digest(ask.as_bytes()));
        let mut again = false;
        let mut who = String::new();
        let accepted = loop {
            let now = self.env.now();
            let used = &mut self.used;
            let accepted = accept(&self.s, call, &audience(self.s.id()), PURPOSE, |c| {
                if c.args != json!({"sha256": digest}) {
                    return Err(CliError::refused("malformed", "the call was signed for another request"));
                }
                // Before the list of calls already seen is written once more.
                let agent = signer(c).1;
                who.clone_from(&agent);
                used.take(agent.clone(), 1, ASKS_A_MINUTE, MINUTE_MS, now).map_err(|secs| {
                    full = Some((agent, secs));
                    CliError::refused("busy", "too many requests")
                })
            });
            match &accepted {
                // The list of calls already seen is full.
                Err(CliError::Transport { retry_after: Some(secs), .. }) => {
                    let secs = i64::try_from(*secs).unwrap_or(60);
                    return Ok(Some(self.full(&who, "", "calls", secs, "Too many calls came in the last two hours to remember one more.")));
                }
                // Signed by someone who has read more of the library than the keeper: an agent let in just now, say.
                Err(e) if e.detail().contains("asOf is beyond the held history") => {
                    if again {
                        return Ok(Some(busy(3, "The keeper hasn't read the newest of the library yet.")));
                    }
                    again = true;
                    self.read_newer()?;
                }
                _ => break accepted,
            }
        };
        if let Some((agent, secs)) = full {
            return Ok(Some(self.full(&agent, "", "asks", secs, "You ask too often.")));
        }
        let (_, agent) = signer(&accepted?);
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
        let of = whose(agent, connection);
        let clock = self.env.now();
        if let Err(secs) = self.used.take(format!("{of} runs"), 1, RUNS_A_MINUTE, MINUTE_MS, clock) {
            return Ok(Some(self.full(agent, connection, "runs", secs, "You ask for too much in this app at once.")));
        }
        let changes = action.does != Does::Read;
        if !changes && !self.all && may == May::Yes {
            if let Some(v) = self.held(agent, connection, &action.name) {
                return Ok(Some(v));
            }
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
        if !waits {
            if let Some(v) = self.held(agent, connection, &action.name) {
                return Ok(Some(v));
            }
        }
        let (many, held) = self.waiting.values().filter(|w| w.of == of).fold((0, 0), |(n, b), w| (n + 1, b + w.size));
        if waits && (many >= MAX_WAITING || many > 0 && held + size(&run) > MAX_WAITING_BYTES) {
            return Ok(Some(self.full(agent, connection, "waiting", 300, "Too many of your requests in this app wait for the person already: they have to be answered first.")));
        }
        if let Err(secs) = self.used.take(format!("{of} writes"), size(&run), WRITES_AN_HOUR, HOUR_MS, clock) {
            return Ok(Some(self.full(agent, connection, "writes", secs, "You asked for too much in this app in the last hour.")));
        }
        run["state"] = json!(if waits { "waiting" } else { "running" });
        if waits {
            run["until"] = json!(format_date(self.env.now() + WAITS * 1_000));
        }
        // Written down first. What can't be written down isn't done.
        let wait = Wait::new(clock, &run);
        put(&mut self.s, "run", run).map_err(|e| CliError::refused("tooLong", &format!("this can't be written down, so it isn't done: {}", e.detail())))?;
        self.unsent = true;
        if waits {
            self.waiting.insert(id.clone(), wait);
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
        let file = events_file(connection);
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

/// A no for now, with when to ask again.
fn busy(secs: i64, why: &str) -> Value {
    let mut v = no("busy", format!("{why} Nothing was done. Ask again in {secs} seconds."));
    v["retryAfter"] = json!(secs);
    v
}

/// What the app of a connection sent.
pub(super) fn events_file(connection: &str) -> String {
    format!("{connection}.events.json")
}

fn results(dir: &Dir) -> CliResult<Map<String, Value>> {
    Ok(dir.read(RESULTS, 64 << 20)?.and_then(|raw| serde_json::from_slice(&raw).ok()).unwrap_or_default())
}

/// Takes away what is kept of a connection's answers.
pub(super) fn forget(dir: &Dir, connection: &str) -> CliResult<()> {
    let mut all = results(dir)?;
    let had = all.len();
    all.retain(|_, v| v["connection"] != connection);
    if all.len() == had { Ok(()) } else { dir.write_atomic(RESULTS, Value::Object(all).to_string().as_bytes()) }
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
    // The requests that are coming in, oldest first.
    let coming: Arc<Mutex<VecDeque<(u64, TcpStream)>>> = Arc::default();
    for (n, stream) in (0..).zip(listener.incoming()) {
        let Ok(stream) = stream else {
            // No more connections for now: not again and again at once.
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let Ok(same) = stream.try_clone() else { continue };
        {
            let mut coming = coming.lock().unwrap_or_else(PoisonError::into_inner);
            while coming.len() >= MAX_COMING {
                let Some((_, oldest)) = coming.pop_front() else { break };
                let _ = oldest.shutdown(Shutdown::Both);
            }
            coming.push_back((n, same));
        }
        let (open, tell, coming) = (open.clone(), tell.clone(), coming.clone());
        std::thread::spawn(move || {
            let asked = read(&stream);
            coming.lock().unwrap_or_else(PoisonError::into_inner).retain(|(m, _)| *m != n);
            let waits = open.fetch_add(1, SeqCst);
            let (code, v) = match asked {
                Err(refused) => refused,
                Ok(_) if waits >= MAX_OPEN => (503, busy(2, "The keeper is busy.")),
                Ok(asked) => asked.answered(&tell),
            };
            answer(&stream, code, &v);
            open.fetch_sub(1, SeqCst);
        });
    }
}

/// A connection that has to be done with sending by `end`, however it spreads what it sends.
struct Until<'a> {
    stream: &'a TcpStream,
    end: Instant,
}

impl std::io::Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

/// A whole request that came in.
enum Came {
    Hook { connection: String, headers: Vec<(String, String)>, body: Vec<u8> },
    Asks { call: String, ask: String },
}

impl Came {
    /// Waits for the keeper's answer.
    fn answered(self, tell: &Sender<Told>) -> Answer {
        let (reply, answered) = channel();
        let told = match self {
            Came::Hook { connection, headers, body } => Told::Hook { connection, headers, body, reply },
            Came::Asks { call, ask } => Told::Asks { call, ask, reply },
        };
        let gone = || (503, no("unavailable", "the keeper stopped answering"));
        if tell.send(told).is_err() {
            return gone();
        }
        answered.recv_timeout(super::app::ANSWER * 2 + Duration::from_secs(60)).unwrap_or_else(|_| gone())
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

/// Reads one request, or says what is wrong with it.
fn read(stream: &TcpStream) -> Result<Came, Answer> {
    let bad = |why: &str| Err((400, no("malformed", why)));
    let mut reader = BufReader::new(Until { stream, end: Instant::now() + COMES_IN });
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
        return Err((404, no("notFound", "a keeper answers at /v1")));
    }
    if method != "POST" {
        return Err((405, no("malformed", "a keeper is asked with POST")));
    }
    if get("transfer-encoding").is_some() {
        return bad("say how long the body is (Content-Length)");
    }
    let Some(len) = get("content-length").and_then(|l| l.parse::<usize>().ok()) else { return bad("say how long the body is (Content-Length)") };
    if len > MAX_BODY {
        return Err((413, no("tooLong", "that is over 1 MB")));
    }
    let mut body = vec![0u8; len];
    if reader.read_exact(&mut body).is_err() {
        return bad("the body broke off");
    }
    Ok(match connection {
        Some(c) => Came::Hook { connection: c.to_owned(), headers, body },
        None => {
            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
            let (Some(call), Some(ask)) = (v["call"].as_str(), v["ask"].as_str()) else { return bad("a request is {\"call\", \"ask\"}, both text") };
            Came::Asks { call: call.to_owned(), ask: ask.to_owned() }
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn one_agent_takes_its_share_of_the_places() {
        let all = Acting::default();
        let mut held: Vec<Place> = (0..MAX_IN_ONE).map(|_| Place::new(&all, whose("a", "1"))).collect();
        assert!(no_place(&all, "a", "1") && !no_place(&all, "a", "2") && !no_place(&all, "b", "1"));
        held.extend((MAX_IN_ONE..MAX_OF_AGENT).map(|_| Place::new(&all, whose("a", "2"))));
        assert!(no_place(&all, "a", "3") && !no_place(&all, "b", "1"));
        let more: Vec<Place> = (MAX_OF_AGENT..MAX_ACTING).map(|n| Place::new(&all, whose(&n.to_string(), "1"))).collect();
        assert!(!no_place(&all, "b", "1"), "its first");
        let first = Place::new(&all, whose("b", "1"));
        assert!(no_place(&all, "b", "1") && no_place(&all, "b", "2") && !no_place(&all, "c", "1"));
        drop((held, more, first));
        assert!(!no_place(&all, "a", "1") && all.lock().unwrap().is_empty());
    }

    #[test]
    fn an_app_that_refuses_is_left_alone_longer_only_when_it_repeats_it() {
        let mut r = Resting::default();
        let (search, notes) = (Resting::name("c", "search.code"), Resting::name("c", "notes.list"));
        r.refused(search.clone(), 3_600, 0);
        assert_eq!((r.left(&search, 0), r.left(&notes, 0)), (Some(300), None));
        // One that was on its way meanwhile.
        r.refused(search.clone(), 3_600, 1_000);
        assert_eq!((r.left(&search, 299_001), r.left(&search, 300_000)), (Some(1), None));
        r.refused(search.clone(), 3_600, 301_000);
        assert_eq!(r.left(&search, 301_000), Some(600));
        r.refused(search.clone(), 9, 1_000_000);
        assert_eq!((r.left(&search, 1_000_000), r.left(&search, 1_009_000)), (Some(9), None));
        // Long after, it begins again.
        r.refused(search.clone(), 3_600, 2_000_000);
        assert_eq!(r.left(&search, 2_000_000), Some(300));
    }

    #[test]
    fn an_allowance_ends_and_begins_again() {
        let mut u = Used::default();
        let mut take = |name: &str, n, now| u.take(name.into(), n, 10, MINUTE_MS, now);
        assert_eq!((take("a", 99, 0), take("a", 1, 1_000)), (Ok(()), Err(59)));
        assert_eq!((take("b", 6, 1_000), take("b", 4, 1_000), take("b", 1, 1_000)), (Ok(()), Ok(()), Err(60)));
        assert_eq!((take("a", 1, 60_000), take("b", 1, 60_000)), (Ok(()), Err(1)));
    }
}
