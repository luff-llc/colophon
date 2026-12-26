//! `colophon sync --watch`: stays running and says which parts of the library changed, as soon as its homes say so.
//!
//! A home's stream is a hint and nothing more (`docs/colophon-0.6-sync-stream.md`): when one wakes us, or the timer does
//! while a stream is down, this makes the ordinary sync, and that decides what there is. The member's lock is held for
//! that sync and for signing a stream's ticket, never while waiting, so other commands run beside it.
//!
//! It ends by itself only when the library says that this member's access is over (exit 3), when this version can't read
//! the library any more, or when nobody reads its lines. Whatever else stops a sync is tried again, more and more seldom.
use crate::dir::{is_in_use, select_member, MemberDir};
use crate::commands::{ok, Reply};
use crate::error::{usage, CliError, CliResult};
use crate::host::{Env, Session};
use crate::owner::Opts;
use crate::transport::{HttpRequest, NoSocket, Socket};
use colophon_core::v05::engine::stream::{Blocked, HomeStream, StreamConfig, StreamEvent, StreamStep};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Write;

/// How often to ask while a stream is down, when `--every` says nothing.
const EVERY_S: i64 = 30;
/// Failed syncs in a row ask more and more seldom, up to this.
const SELDOM_MS: i64 = 600_000;
/// While every stream is up, a sync comes at least this often, in case a home forgets to say something.
const SAFETY_MS: i64 = 5 * 60_000;
/// How soon to try again when another command holds the member.
const BUSY_MS: i64 = 250;
/// The least time from one sync to the next, however often a home speaks, and after a home ended a stream for good.
const LEAST_MS: i64 = 1_000;
const LEAST_BLOCKED_MS: i64 = 5_000;
/// How long a stream's ticket waits for another command to finish.
const TICKET_WAIT_MS: i64 = 20_000;

/// One home's stream and its socket while there is one.
struct Line {
    stream: HomeStream,
    socket: Option<Socket>,
}

struct Watch {
    dir: MemberDir,
    every: i64,
    lines: Vec<Line>,
    /// How often each part had changed at the last line printed.
    seen: BTreeMap<String, u64>,
    /// When a sync is wanted, whatever the timer says.
    wanted: i64,
    failed: u32,
    /// The last sync that went through.
    last: i64,
    /// When the last sync began, whatever came of it.
    began: i64,
    /// Whether the library's home refused this key at the last one.
    refused: bool,
    /// What stopped the last one.
    why: String,
    /// Whether the person was told last that the homes speak by themselves.
    told: Option<bool>,
}

pub(crate) fn cli(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--every"], &["--watch"])?;
    if !o.has("--watch") || !o.positionals.is_empty() {
        return Err(usage("sync takes nothing, or --watch [--every 30s]"));
    }
    let every = o.get("--every").map_or(Ok(EVERY_S), crate::agent::seconds)?;
    if every < 5 {
        return Err(usage("--every is 5s or more: a home allows each key only so many calls"));
    }
    let dir = select_member(&env.root, wanted)?;
    let now = env.now();
    let seen = crate::state::load(&dir)?.arrived;
    let mut watch = Watch { dir, every: every * 1_000, lines: Vec::new(), seen, wanted: now, failed: 0, last: now, began: 0, refused: false, why: String::new(), told: None };
    loop {
        if env.now() >= watch.due() && !watch.sync(env)? {
            // Whoever read the lines is gone.
            return Ok(ok(json!({"ok": true}), "Stopped.".into()));
        }
        watch.step(env);
        watch.listen(env);
    }
}

impl Watch {
    fn live(&self) -> bool {
        !self.lines.is_empty() && self.lines.iter().all(|l| !l.stream.polling())
    }

    /// When the next sync is due: when one is wanted, and on the timer while a stream is down.
    fn due(&self) -> i64 {
        if self.live() || self.failed > 0 { self.wanted } else { self.wanted.min(self.last + self.every) }
    }

    /// The member, opened, or none while another command uses it.
    fn open(&self, env: &mut Env) -> CliResult<Option<Session>> {
        match crate::join::open(env, self.dir.clone()) {
            Err(e) if is_in_use(&e) => Ok(None),
            opened => opened.map(Some),
        }
    }

    /// The ordinary sync, and a line when parts of the library changed since the last one. False when nobody reads it.
    fn sync(&mut self, env: &mut Env) -> CliResult<bool> {
        let Some(mut s) = self.open(env)? else {
            self.wanted = env.now() + BUSY_MS;
            return Ok(true);
        };
        self.began = env.now();
        let synced = s.sync(env);
        // Whether this ends here, and why.
        let mut over = Ok(());
        let now = env.now();
        let arrived = s.state.arrived.clone();
        match synced {
            Ok(synced) => {
                if let Some(stopped) = &synced.stopped {
                    over = Err(CliError::refused("newerFormat", stopped));
                } else if synced.faults.is_empty() {
                    // Only a whole sync can tell that the access is over: until then the end may have been moved. A home
                    // that answers with something else than it should leaves a fault, and the sync goes through without it.
                    over = ended(&s, now);
                }
                self.failed = 0;
                self.refused = false;
                self.told_why(env, synced.faults.join(" "));
                self.last = now;
                self.wanted = i64::MAX;
            }
            // The library's own answer, and not that of something between: its home shows this library now. It counts the
            // second time in a row, since a refused sync may still have fetched the news that gives more time.
            Err(e @ CliError::Standing { .. }) if self.reached(env, &s) => {
                self.failed += 1;
                self.wanted = now + LEAST_MS;
                if std::mem::replace(&mut self.refused, true) {
                    over = Err(e);
                }
            }
            Err(e) => {
                self.failed += 1;
                self.refused = false;
                let wait = self.every.saturating_mul(1 << (self.failed - 1).min(16)).min(SELDOM_MS.max(self.every));
                let asked = match &e {
                    CliError::Transport { retry_after: Some(s), .. } => i64::try_from(*s).unwrap_or(0).saturating_mul(1_000),
                    _ => 0,
                };
                self.wanted = now + wait.max(asked);
                self.told_why(env, e.detail().to_string());
            }
        }
        if self.failed == 0 && over.is_ok() {
            self.follow(&s)?;
        }
        // Others need not wait for the reader.
        drop(s);
        let changed: Vec<&String> = arrived.iter().filter(|(ns, n)| self.seen.get(*ns) != Some(n)).map(|(ns, _)| ns).collect();
        let line = json!({"at": colophon_core::v05::write::format_date(now), "changed": changed, "stream": self.live()});
        let news = !changed.is_empty();
        self.seen = arrived;
        let mut out = std::io::stdout().lock();
        // What came with the end is said before it.
        let read = !news || writeln!(out, "{line}").and_then(|()| out.flush()).is_ok();
        over.map(|()| read)
    }

    /// Says what stops the syncs, once for each new reason.
    fn told_why(&mut self, env: &mut Env, why: String) {
        if !why.is_empty() && why != self.why {
            env.say(&format!("colophon sync: {why} Trying again."));
        }
        self.why = why;
    }

    /// Whether the member's home answers with this very library right now.
    fn reached(&self, env: &mut Env, s: &Session) -> bool {
        crate::join::fetch_head(env, &s.member.home).is_ok_and(|(account, ..)| account == s.member.account)
    }

    /// One stream for each of the library's homes as they are now.
    fn follow(&mut self, s: &Session) -> CliResult<()> {
        let homes: Vec<String> = s.engine.exchange_homes().into_iter().filter(|h| !h.endpoints.is_empty()).map(|h| h.id).collect();
        self.lines.retain(|l| homes.iter().any(|h| h == l.stream.home()));
        for home in homes {
            if !self.lines.iter().any(|l| l.stream.home() == home) {
                let seed = crate::host::fresh()?.iter().take(8).fold(0, |n, b| n << 8 | u64::from(*b));
                let config = StreamConfig { seed, safety_poll_ms: SAFETY_MS, ..StreamConfig::default() };
                self.lines.push(Line { stream: s.engine.stream_client(&home, config, None)?, socket: None });
            }
        }
        for line in &mut self.lines {
            line.stream.on_history(s.engine.account().head().0);
        }
        Ok(())
    }

    /// Does what each stream asks for, until all of them wait.
    fn step(&mut self, env: &mut Env) {
        let mut lines = std::mem::take(&mut self.lines);
        for line in &mut lines {
            loop {
                let now = env.now();
                let events = match line.stream.next(now) {
                    StreamStep::Wake => {
                        // While a home has asked for a pause, the sync itself keeps to it.
                        self.wanted = now.max(self.began + LEAST_MS);
                        Vec::new()
                    }
                    StreamStep::NeedTicketCall => self.ticket(env, &mut line.stream),
                    StreamStep::Connect { url } => match env.transport.socket(&url) {
                        Ok(socket) => {
                            line.socket = Some(socket);
                            line.stream.on_open(env.now());
                            Vec::new()
                        }
                        Err(NoSocket::Refused(answer)) => line.stream.on_refused(&answer, env.now()),
                        Err(NoSocket::Unreachable(_)) => line.stream.on_closed(None, env.now()),
                    },
                    StreamStep::Send { text } => {
                        if line.socket.as_mut().is_some_and(|s| s.send(&text)) {
                            Vec::new()
                        } else {
                            line.socket = None;
                            line.stream.on_closed(None, now)
                        }
                    }
                    StreamStep::Close { code } => {
                        if let Some(socket) = line.socket.take() {
                            socket.close(code);
                        }
                        line.stream.on_closed(Some(code), now)
                    }
                    StreamStep::Waiting | StreamStep::Sleep { .. } => break,
                };
                self.heard(env, events);
            }
        }
        self.lines = lines;
        let live = self.live();
        if live && self.told != Some(true) {
            self.told = Some(true);
            env.say("colophon sync: the library's home says when something changes");
        }
    }

    /// Reads what the homes send, until something is due.
    fn listen(&mut self, env: &mut Env) {
        let now = env.now();
        let next = self.lines.iter().filter_map(|l| l.stream.wake_at()).fold(self.due(), i64::min);
        let left = u64::try_from(next.saturating_sub(now)).unwrap_or(0);
        let open = self.lines.iter().filter(|l| l.socket.is_some()).count() as u64;
        if left == 0 {
            return;
        }
        if open == 0 {
            (env.sleep)(left.min(1_000));
            return;
        }
        // With one home the wait is all its own; several take turns.
        let turn = (left.min(1_000) / open).max(1);
        let mut events = Vec::new();
        for line in &mut self.lines {
            let Some(socket) = &mut line.socket else { continue };
            match socket.read(turn) {
                Ok(None) => {}
                Ok(Some(text)) => events.extend(line.stream.on_frame(&text, env.now())),
                Err(code) => {
                    line.socket = None;
                    events.extend(line.stream.on_closed(code, env.now()));
                }
            }
        }
        self.heard(env, events);
    }

    fn heard(&mut self, env: &mut Env, events: Vec<StreamEvent>) {
        for event in events {
            match event {
                // The sync says what became of the access, in the home's words.
                StreamEvent::Blocked(Blocked::AccessEnded | Blocked::Refused(_) | Blocked::Released) => {
                    self.wanted = env.now().max(self.began + LEAST_BLOCKED_MS);
                }
                StreamEvent::Down { .. } | StreamEvent::Blocked(Blocked::Unsupported) if self.told != Some(false) => {
                    self.told = Some(false);
                    env.say(&format!("colophon sync: the library's home can't say when something changes just now; asking every {} s", self.every / 1_000));
                }
                _ => {}
            }
        }
    }

    /// Signs the call for a ticket and brings the home's answer to the stream.
    fn ticket(&self, env: &mut Env, stream: &mut HomeStream) -> Vec<StreamEvent> {
        let until = env.now() + TICKET_WAIT_MS;
        let call = loop {
            match self.open(env) {
                Ok(Some(mut s)) => break s.stream_call(stream.home()).ok(),
                Ok(None) if env.now() < until => (env.sleep)(BUSY_MS as u64),
                Ok(None) | Err(_) => break None,
            }
        };
        let request = call.and_then(|call| stream.ticket_request(&call, env.now()).ok());
        let Some(r) = request else { return stream.ticket_call_failed(env.now()) };
        let answer = env.send(&HttpRequest { method: r.method, url: r.url.clone(), headers: r.headers.clone(), body: r.body.clone() });
        stream.on_ticket(answer.ok().as_ref(), env.now())
    }
}

/// Refuses once the library's history has this member's access over.
fn ended(s: &Session, now: i64) -> CliResult<()> {
    use colophon_core::v05::account::Standing;
    let Standing::Member(mut me) = s.engine.me() else { return Ok(()) };
    crate::host::apply_law_end(s.engine.account(), &mut me);
    if me.member.revoked_at.is_some() {
        return Err(CliError::standing("revoked", "this key was removed from the library"));
    }
    match me.expires_ms.filter(|end| now > *end) {
        Some(end) => Err(CliError::standing("expired", &format!("this key's access ended {}", crate::words::when(end)))),
        None => Ok(()),
    }
}
