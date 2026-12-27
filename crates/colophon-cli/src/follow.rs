//! `colophon follow`: keep up with what the person does in their library, as it happens.
//!
//! It holds one connection to the library's home (`colophon_core::v05::engine::stream`), so a
//! change is read within a moment of reaching the home, and joins the podcasts' now-playing cell
//! (`spec/colophon-0.6-sessions.md` §S12) as a listener, so it hears an episode start, pause and
//! move without waiting for a saved position. For every part its key may read it joins the
//! `open` cell (§S13), where an app says what it has open. It never takes a cell's role and writes no
//! record. What it knows goes to one private file, which `colophon now` reads.
//!
//! The now-playing cell is the person's devices' own: they hand playback over in it whether or not
//! anyone follows. What a device plays is told here only while that device is present in the
//! podcasts' `open` cell, which it is only while the person lets agents follow along on it.
//!
//! What it may see is what its key was let in to read, no more. When that access ends, it empties
//! the file and stops.
use crate::commands::{ok, Reply};
use crate::dir::{select_member, Dir};
use crate::error::{CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::now::{one_line, Note, Open, Playing, Recent, Snapshot, HEARD_MS, NOT_RUNNING, REFRESH_MS};
use crate::relay::Socket;
use crate::transport::HttpRequest;
use colophon_core::model::{OperationView, Outcome};
use colophon_core::v05::account::Standing;
use colophon_core::v05::encoding::parse_date;
use colophon_core::v05::engine::exchange::Response;
use colophon_core::v05::engine::stream::{
    HomeStream, StreamConfig, StreamEvent, StreamStatus, StreamStep,
};
use colophon_core::v06::session::codec::CellId;
use colophon_core::v06::session::endpoint::{Clock, Effect, Endpoint, Step};
use colophon_core::v06::session::{Command, Event, Persisted, Policy};
use colophon_listening::now_playing::{self, Anchor, ClockOffset};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const PODCASTS: &str = now_playing::NAMESPACE;
/// Every part's cell where an app says what it has open.
const OPEN: &str = "open";
/// A cell of a part.
type Place = (String, &'static str);
/// Where the devices say what plays.
fn player() -> Place {
    (PODCASTS.to_string(), now_playing::CELL)
}
/// An app says it again every 20 s, and it is dropped after this silence (§S13).
const OPEN_TIMEOUT_MS: u64 = 60_000;
/// How many open things are kept, the closed ones included.
const OPENS: usize = 4;
/// The greatest claim heard in the cell, kept across restarts (sessions §S6).
const CLAIM: &str = "now-playing.json";
/// With a live stream, how often to catch up anyway. The home allows each key a number of calls.
const SAFETY_MS: i64 = 5 * 60_000;
/// Without one, how often to look.
const POLL_MS: i64 = 2 * 60_000;
/// How often the player's clock is measured again.
const PING_MS: u64 = 30_000;
/// A session key is delegated for a day; it is replaced an hour before.
const DELEGATION_MS: i64 = 86_400_000;
const RENEW_MS: i64 = DELEGATION_MS - 3_600_000;
/// How often the clock is held against this key's access: a part can end by time alone.
const ACCESS_MS: i64 = 5_000;
/// The longest wait for a frame, so a due timer is never far off.
const WAIT_MS: i64 = 1_000;
/// Opening the socket, and each read of its handshake.
const CONNECT: Duration = Duration::from_secs(10);
/// How many of a part's latest changes are looked at, how many are shown, and how many notes.
const TAIL: usize = 200;
const RECENT: usize = 6;
const NOTES: usize = 3;
/// How long ago a change is still recent.
const RECENT_MS: i64 = 24 * 3_600_000;
/// Records the apps write by themselves around what a person does.
const NOT_ACTS: [&str; 5] = [
    "position",
    "episode",
    "saveTranscript",
    "setSegments",
    "setChapters",
];
/// The largest transcript opened, and how much of it past the position is kept ready.
const MAX_TRANSCRIPT: u64 = 16 << 20;
const AHEAD_MS: i64 = 10 * 60_000;

/// Both clocks at one instant. The monotonic one starts with the process.
struct Clocks {
    start: Instant,
}
impl Clocks {
    fn mono(&self) -> i64 {
        i64::try_from(self.start.elapsed().as_millis()).unwrap_or(i64::MAX)
    }
    fn both(&self, env: &Env) -> Clock {
        Clock {
            mono_ms: self.mono().unsigned_abs(),
            wall_ms: env.now(),
        }
    }
}

/// This key's seat in one cell.
struct Seat {
    endpoint: Endpoint,
    /// The home passes the cell's frames on to this connection.
    subscribed: bool,
    /// The library's authority the endpoint was made at: a new one gets a new endpoint.
    head: (u64, String),
    made_wall: i64,
    holder: Option<String>,
    pinged: Option<u64>,
    /// The player's anchor, when it was heard on this clock, and who held the role then.
    anchor: Option<(Anchor, u64, String)>,
    /// Each member's clock against ours, with its error and when it was measured.
    offsets: BTreeMap<String, (i64, u64, u64)>,
}

/// The transcript of the episode shown, opened once.
#[derive(Default)]
struct Transcript {
    episode: String,
    digest: String,
    words: Vec<(i64, String)>,
}

/// The person or the computer asked the program to stop.
static STOP: AtomicBool = AtomicBool::new(false);

/// Ask a running `follow` to stop and leave nothing of the library behind, within a moment. Safe in a signal handler.
/// Whether it was asked before.
pub fn stop() -> bool {
    STOP.swap(true, Ordering::Relaxed)
}

/// Everything `follow` holds while it runs.
struct Follow {
    session: Session,
    dir: Dir,
    /// The parts this key may read, as of the last exchange.
    parts: Vec<String>,
    clocks: Clocks,
    stream: HomeStream,
    socket: Option<Socket>,
    /// What plays, and what is open in each part.
    seats: BTreeMap<Place, Seat>,
    transcript: Transcript,
    /// The episode whose transcript was looked for since the library last changed.
    looked: Option<String>,
    shown: Snapshot,
    /// What plays as the cell last told it, kept when the player goes quiet.
    live: Option<Playing>,
    /// The device that told it.
    live_on: Option<String>,
    /// The devices that may be followed in the podcasts, with when each last said so (§S13).
    followed: BTreeMap<String, i64>,
    /// The latest saved position of any episode.
    saved: Option<Playing>,
    recent: Vec<Recent>,
    /// What each app told it has open, by part and device, with when that was last heard.
    open: BTreeMap<(String, String), (Open, i64)>,
    polled: i64,
    /// When this key's access was last held against the clock.
    checked: i64,
    /// Wall clock less monotonic: it jumps when the computer slept.
    drift: i64,
}

/// Run until stopped, or until this key's access ends.
pub(crate) fn run(env: &mut Env, wanted: Option<&str>) -> CliResult<Reply> {
    let member = select_member(&env.root, wanted)?;
    let mut session = crate::join::open(env, member)?;
    let dir = session.dir.open(false)?;
    // A home that can't be reached yet is tried again below; what this computer has is shown.
    if let Err(e) = session.sync(env) {
        match e {
            CliError::Transport { .. } | CliError::HeadAhead => {
                env.say(&format!("colophon follow: {}", e.detail()))
            }
            e => {
                end(&dir, env.now(), e.detail())?;
                return Err(e);
            }
        }
    }
    // Players publish through the main home (`Library.onHomeStream` in Swift), so it is followed.
    let home = session
        .engine
        .exchange_homes()
        .into_iter()
        .filter(|h| !h.endpoints.is_empty())
        .max_by_key(|h| h.primary)
        .ok_or_else(|| {
            CliError::refused(
                "unavailable",
                "This library has no home yet, so there is nothing to follow.",
            )
        })?
        .id;
    let seed = fresh()?;
    let config = StreamConfig {
        seed: seed.iter().take(8).fold(0, |a, b| a << 8 | u64::from(*b)),
        safety_poll_ms: SAFETY_MS,
        ..Default::default()
    };
    let stream = session.engine.stream_client(&home, config, None)?;
    let clocks = Clocks {
        start: Instant::now(),
    };
    let drift = env.now() - clocks.mono();
    let mut f = Follow {
        session,
        dir,
        clocks,
        stream,
        drift,
        parts: Vec::new(),
        socket: None,
        seats: BTreeMap::new(),
        transcript: Transcript::default(),
        looked: None,
        shown: Snapshot::default(),
        live: None,
        live_on: None,
        followed: BTreeMap::new(),
        saved: None,
        recent: Vec::new(),
        open: BTreeMap::new(),
        polled: 0,
        checked: 0,
    };
    let Err(e) = f.follow(env);
    if STOP.load(Ordering::Relaxed) {
        end(&f.dir, env.now(), NOT_RUNNING)?;
        return Ok(ok(json!({"ok": true, "stopped": true}), "Stopped.".into()));
    }
    end(&f.dir, env.now(), e.detail())?;
    Err(e)
}

/// Whatever ended it, nothing of the library stays behind in the file. One started meanwhile (an agent's host that stops
/// this one and starts another at once) keeps its own there.
fn end(dir: &Dir, now: i64, why: &str) -> CliResult<()> {
    if Snapshot::another_runs(dir, now) {
        return Ok(());
    }
    Snapshot::ended(now, why).write(dir)
}

impl Follow {
    fn follow(&mut self, env: &mut Env) -> CliResult<std::convert::Infallible> {
        self.check_access(env)?;
        self.read_library(env);
        self.sit_all(env)?;
        loop {
            if STOP.load(Ordering::Relaxed) {
                return Err(CliError::refused("stopped", "Stopped."));
            }
            self.awake(env)?;
            self.drive(env)?;
            self.listen(env)?;
            self.tick(env)?;
            self.show(env)?;
            // After what plays is shown: a transcript can take a while to fetch.
            self.open_transcript(env);
        }
    }

    /// Whether this key may still read `namespace`.
    fn may_read(&self, env: &Env, namespace: &str) -> bool {
        let now = env.now();
        self.session
            .engine
            .account()
            .session_account(now)
            .access(self.session.id(), namespace, now)
            .is_some()
            // The library's law can end one part earlier than the key's own terms do.
            && self.session.engine.account().may_read(namespace)
    }

    /// The parts this key may read and a person would call activity (not the library's own
    /// settings, purchases and device notes).
    fn parts_now(&self, env: &Env) -> Vec<String> {
        self.session
            .member
            .namespaces
            .iter()
            .filter(|n| *n != "connections" && *n != "library" && !n.starts_with("library."))
            .filter(|n| self.may_read(env, n))
            .cloned()
            .collect()
    }

    /// Stop once the person removed this key or its time ran out. Whether the parts it may read are others now: then
    /// what was read of them is read again (`read_library`, `sit_all`).
    fn check_access(&mut self, env: &Env) -> CliResult<bool> {
        self.checked = self.clocks.mono();
        let parts = self.parts_now(env);
        let was = std::mem::replace(&mut self.parts, parts);
        let now = env.now();
        let account = self.session.engine.account();
        let ended = match account.me() {
            Standing::Member(m) if m.expires_ms.is_some_and(|e| now > e) => Some("expired"),
            // Whatever ended it (a removal, a law that limits it), the history no longer calls it current.
            _ if account
                .session_account(now)
                .member(self.session.id())
                .is_none() =>
            {
                Some("revoked")
            }
            _ if self.parts.is_empty() => Some("notGranted"),
            _ => None,
        };
        match ended {
            Some(code) => Err(over(code)),
            None => Ok(was != self.parts),
        }
    }

    /// Access ends by time without a word from the home: hold it against the clock.
    fn check_time(&mut self, env: &mut Env) -> CliResult<()> {
        if self.clocks.mono() - self.checked < ACCESS_MS {
            return Ok(());
        }
        self.session.engine.advance(env.now())?;
        if self.check_access(env)? {
            self.read_library(env);
            self.sit_all(env)?;
        }
        Ok(())
    }

    /// After the computer slept, the connection is dead and other members' clocks have moved on
    /// against ours: start both again.
    fn awake(&mut self, env: &mut Env) -> CliResult<()> {
        let drift = env.now() - self.clocks.mono();
        if (drift - self.drift).abs() < 3_000 {
            return Ok(());
        }
        self.drift = drift;
        if self.socket.is_some() {
            self.closed(env, None)?;
        }
        self.stream.retry_now();
        self.sit_all(env)
    }

    // --- The home ---------------------------------------------------------------------------

    /// Do what the stream client asks until it waits.
    fn drive(&mut self, env: &mut Env) -> CliResult<()> {
        loop {
            match self.stream.next(self.clocks.mono()) {
                StreamStep::Wake => self.catch_up(env)?,
                StreamStep::NeedTicketCall => self.ticket(env)?,
                StreamStep::Connect { url } => self.connect(env, &url)?,
                StreamStep::Send { text } => self.send(env, text)?,
                StreamStep::Close { code } => {
                    if let Some(mut s) = self.socket.take() {
                        use tungstenite::protocol::CloseFrame;
                        let _ = s.close(Some(CloseFrame {
                            code: code.into(),
                            reason: "".into(),
                        }));
                        let _ = s.flush();
                    }
                    self.closed(env, Some(code))?;
                }
                StreamStep::Waiting | StreamStep::Sleep { .. } => break,
            }
        }
        if self.stream.status() != StreamStatus::Live && self.clocks.mono() - self.polled >= POLL_MS
        {
            self.catch_up(env)?;
        }
        Ok(())
    }

    /// Exchange with the home and read again what changed.
    fn catch_up(&mut self, env: &mut Env) -> CliResult<()> {
        self.polled = self.clocks.mono();
        let before = self.session.engine.account().head();
        let synced = match self.session.sync(env) {
            // The first refusal can be about a part taken away in the same moment; the exchange
            // that follows asks only for what is left.
            Err(CliError::Standing { .. }) => self.session.sync(env),
            r => r,
        };
        let changed = match synced {
            Ok(s) => {
                if let Some(why) = s.stopped {
                    return Err(CliError::refused("newerFormat", &why));
                }
                !s.changed.is_empty()
            }
            // A home doesn't tell a removed key more than that it isn't let in.
            Err(CliError::Standing { reason, .. }) if reason == "notGranted" => {
                return Err(over("revoked"));
            }
            Err(e @ CliError::Standing { .. }) => return Err(e),
            Err(e) => {
                env.say(&format!("colophon follow: {}", e.detail()));
                // Part of it may have arrived before it failed.
                true
            }
        };
        let head = self.session.engine.account().head();
        self.stream.on_history(head.0);
        let moved = self.check_access(env)?;
        if changed || moved || head != before {
            self.read_library(env);
        }
        if moved || head != before {
            self.sit_all(env)?;
        }
        Ok(())
    }

    fn ticket(&mut self, env: &mut Env) -> CliResult<()> {
        let key = self.session.signing_key();
        let home = self.stream.home().to_string();
        let call = self
            .session
            .engine
            .stream_begin_call(&home, &key, fresh()?)
            .map_err(CliError::from)
            .and_then(|a| self.session.sign_artifact(a));
        let request = match call {
            Ok(c) => self.stream.ticket_request(&c, self.clocks.mono())?,
            Err(e) => {
                env.say(&format!(
                    "colophon follow: couldn't ask for a live connection: {}",
                    e.detail()
                ));
                let events = self.stream.ticket_call_failed(self.clocks.mono());
                return self.heard(env, events);
            }
        };
        let answer = env.send(&HttpRequest {
            method: request.method,
            url: request.url,
            headers: request.headers,
            body: request.body,
        });
        let events = self
            .stream
            .on_ticket(answer.ok().as_ref(), self.clocks.mono());
        self.heard(env, events)
    }

    /// Open the socket. The URL carries the ticket, so no message repeats it.
    fn connect(&mut self, env: &mut Env, url: &str) -> CliResult<()> {
        use tungstenite::{Error, HandshakeError};
        let opened = env
            .transport
            .stream_url(url)
            .map_err(|e| io_error(&e))
            .and_then(|url| {
                let tcp = dial(&url)?;
                tungstenite::client_tls(url.as_str(), tcp).map_err(|e| match e {
                    HandshakeError::Failure(e) => e,
                    HandshakeError::Interrupted(_) => io_error("the home took too long to answer"),
                })
            });
        let now = self.clocks.mono();
        let events = match opened {
            Ok((socket, _)) => {
                self.socket = Some(socket);
                self.stream.on_open(now);
                return Ok(());
            }
            Err(Error::Http(r)) => {
                let headers = r
                    .headers()
                    .iter()
                    .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
                    .collect();
                let status = r.status().as_u16();
                let body = r.into_body().unwrap_or_default();
                self.stream.on_refused(
                    &Response {
                        status,
                        headers,
                        body,
                    },
                    now,
                )
            }
            Err(_) => {
                env.say(
                    "colophon follow: couldn't open a live connection to the home; trying again.",
                );
                self.stream.on_closed(None, now)
            }
        };
        self.heard(env, events)
    }

    fn send(&mut self, env: &mut Env, text: String) -> CliResult<()> {
        let Some(s) = self.socket.as_mut() else {
            return Ok(());
        };
        match s.send(tungstenite::Message::text(text)) {
            Ok(()) => Ok(()),
            Err(_) => self.closed(env, None),
        }
    }

    fn closed(&mut self, env: &mut Env, code: Option<u16>) -> CliResult<()> {
        self.socket = None;
        let events = self.stream.on_closed(code, self.clocks.mono());
        self.unlink(env)?;
        self.heard(env, events)
    }

    /// Wait for the home until the next thing is due, and take everything it sent.
    fn listen(&mut self, env: &mut Env) -> CliResult<()> {
        let now = self.clocks.mono();
        let cell = self
            .seats
            .values()
            .filter_map(|s| s.endpoint.next_deadline())
            .min()
            .map(|d| i64::try_from(d).unwrap_or(i64::MAX));
        let due = [self.stream.wake_at(), cell]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(i64::MAX);
        let mut wait = due.saturating_sub(now).clamp(5, WAIT_MS).unsigned_abs();
        if self.socket.is_none() {
            (env.sleep)(wait);
            return Ok(());
        }
        // Bounded, so a busy home can't keep the timers from running.
        for _ in 0..256 {
            use tungstenite::{Error, Message};
            let Some(s) = self.socket.as_mut() else { break };
            crate::relay::set_timeout(s, wait);
            let code = match s.read() {
                Ok(Message::Text(t)) => {
                    let events = self.stream.on_frame(&t, self.clocks.mono());
                    self.heard(env, events)?;
                    wait = 1;
                    continue;
                }
                Ok(Message::Close(f)) => Some(f.map_or(1005, |f| u16::from(f.code))),
                Ok(_) => continue,
                Err(Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(_) => None,
            };
            self.closed(env, code)?;
        }
        Ok(())
    }

    fn heard(&mut self, env: &mut Env, events: Vec<StreamEvent>) -> CliResult<()> {
        for event in events {
            match event {
                StreamEvent::Connected { .. } => {
                    for (part, cell) in self.seats.keys().cloned().collect::<Vec<_>>() {
                        let text = self.stream.subscribe(&part, cell, None)?;
                        self.send(env, text)?;
                    }
                }
                StreamEvent::Ack(v) if v["type"] == "subscribed" => {
                    if let Some(at) = place_of(&v) {
                        if let Some(seat) = self.seats.get_mut(&at) {
                            seat.subscribed = true;
                            self.cell(env, &at, |e, c, k| e.link_up(c, k))?;
                        }
                    }
                }
                StreamEvent::Session(text) => {
                    if let Some((at, frame)) = frame_of(&text) {
                        self.cell(env, &at, |e, c, k| e.receive(frame.as_bytes(), c, k))?;
                    }
                }
                // The home ended this key's stream: the exchange says why, and stops us if its
                // access is over.
                StreamEvent::Blocked(_) => self.catch_up(env)?,
                _ => {}
            }
        }
        Ok(())
    }

    // --- The cells --------------------------------------------------------------------------

    /// Take this key's seat in the cells of every part it may read.
    fn sit_all(&mut self, env: &mut Env) -> CliResult<()> {
        self.seats.retain(|(part, _), _| self.parts.contains(part));
        self.open.retain(|(part, _), _| self.parts.contains(part));
        if !self.parts.iter().any(|p| p == PODCASTS) {
            self.live = None;
            self.live_on = None;
            self.followed.clear();
            self.saved = None;
            self.transcript = Transcript::default();
        }
        for part in self.parts.clone() {
            if part == PODCASTS {
                self.sit(env, &player())?;
            }
            self.sit(env, &(part, OPEN))?;
        }
        Ok(())
    }

    /// Take a seat in a cell: at the start, and again whenever the library's authority moves, a
    /// day passes or the clocks jump. A listener has nothing to hand over, so a new seat is simpler
    /// than mending the old one; the app answers it within a round trip.
    fn sit(&mut self, env: &mut Env, at: &Place) -> CliResult<()> {
        let subscribed = self.seats.remove(at).is_some_and(|s| s.subscribed);
        let (part, cell) = (at.0.as_str(), at.1);
        let plays = cell == now_playing::CELL;
        let clock = self.clocks.both(env);
        let account = self.session.engine.account();
        let head = account.head();
        let view = account.session_account(clock.wall_ms);
        // Nobody holds an `open` cell, so there is no claim to keep.
        let persisted: Option<Persisted> = match plays {
            true => self
                .dir
                .read(CLAIM, 4_096)?
                .and_then(|b| serde_json::from_slice(&b).ok()),
            false => None,
        };
        let policy = match plays {
            true => Policy::default(),
            false => Policy {
                presence_timeout_ms: OPEN_TIMEOUT_MS,
                ..Policy::default()
            },
        };
        let [mut key, seed] = [fresh()?, fresh()?];
        let mut fresh_seed = [0u8; 16];
        fresh_seed.copy_from_slice(&seed[..16]);
        let refused =
            |why: String| CliError::local(format!("the live session couldn't start: {why}"));
        let mut endpoint = Endpoint::new(
            CellId::new(&self.session.member.account, part, cell),
            self.session.id(),
            policy,
            persisted,
            view,
            &mut key,
            fresh_seed,
            clock,
        )
        .map_err(|e| refused(format!("{e:?}")))?;
        let from = clock.wall_ms - 60_000;
        let body = endpoint
            .begin_delegation(from, from + DELEGATION_MS)
            .map_err(|e| refused(e.to_string()))?;
        let signature = self.session.sign_raw(&body)?;
        endpoint
            .finish_delegation(&body, &signature, clock)
            .map_err(refused)?;
        self.seats.insert(
            at.clone(),
            Seat {
                endpoint,
                subscribed,
                head,
                made_wall: clock.wall_ms,
                holder: None,
                pinged: None,
                anchor: None,
                offsets: BTreeMap::new(),
            },
        );
        self.cell(env, at, |e, c, k| {
            e.command(Command::Join { state: None }, c, k)
        })?;
        if subscribed {
            self.cell(env, at, |e, c, k| e.link_up(c, k))?;
        } else if self.stream.status() == StreamStatus::Live {
            let text = self.stream.subscribe(part, cell, None)?;
            self.send(env, text)?;
        }
        Ok(())
    }

    fn unlink(&mut self, env: &mut Env) -> CliResult<()> {
        for at in self.seats.keys().cloned().collect::<Vec<_>>() {
            if self
                .seats
                .get_mut(&at)
                .is_some_and(|s| std::mem::take(&mut s.subscribed))
            {
                self.cell(env, &at, |e, c, k| e.link_down(c, k))?;
            }
        }
        Ok(())
    }

    fn tick(&mut self, env: &mut Env) -> CliResult<()> {
        self.check_time(env)?;
        let clock = self.clocks.both(env);
        let head = self.session.engine.account().head();
        self.expire(clock.wall_ms);
        for at in self.seats.keys().cloned().collect::<Vec<_>>() {
            let Some(seat) = self.seats.get(&at) else {
                continue;
            };
            if clock.wall_ms - seat.made_wall >= RENEW_MS || seat.head != head {
                self.sit(env, &at)?;
            } else if seat
                .endpoint
                .next_deadline()
                .is_some_and(|d| clock.mono_ms >= d)
            {
                self.cell(env, &at, |e, c, k| e.tick(c, k))?;
            }
        }
        self.ping(env)
    }

    /// Measure the player's clock, now and then: its anchors are stamped on it.
    fn ping(&mut self, env: &mut Env) -> CliResult<()> {
        let now = self.clocks.mono().unsigned_abs();
        let Some(seat) = self.seats.get_mut(&player()) else {
            return Ok(());
        };
        if !seat.subscribed || seat.pinged.is_some_and(|p| now - p < PING_MS) {
            return Ok(());
        }
        let Some(to) = seat.holder.clone() else {
            return Ok(());
        };
        seat.pinged = Some(now);
        self.cell(env, &player(), |e, c, k| {
            e.command(Command::Ping { to }, c, k)
        })
    }

    /// Give a cell's endpoint one input and carry out what it answers, in order.
    fn cell(
        &mut self,
        env: &mut Env,
        at: &Place,
        input: impl FnOnce(
            &mut Endpoint,
            Clock,
            &dyn colophon_core::v06::session::codec::EpochKeys,
        ) -> Step,
    ) -> CliResult<()> {
        let clock = self.clocks.both(env);
        let (part, plays) = (at.0.as_str(), at.1 == now_playing::CELL);
        let epochs = self.session.engine.account().session_epochs(part);
        let Some(seat) = self.seats.get_mut(at) else {
            return Ok(());
        };
        let step = input(&mut seat.endpoint, clock, &epochs);
        for effect in step.effects {
            match effect {
                Effect::Persist { claim, released } if plays => {
                    let kept = serde_json::to_vec(&Persisted { claim, released })
                        .map_err(|e| CliError::local(e.to_string()))?;
                    self.dir.write_atomic(CLAIM, &kept)?;
                }
                Effect::Send { bytes, .. } => {
                    // Not live: to the session that is loss, which its own rules mend.
                    let text = std::str::from_utf8(&bytes)
                        .ok()
                        .and_then(|f| self.stream.session_frame(f, None).ok());
                    if let Some(text) =
                        text.filter(|_| self.seats.get(at).is_some_and(|s| s.subscribed))
                    {
                        self.send(env, text)?;
                    }
                }
                Effect::Event(e) if plays => self.told(env, e, clock)?,
                Effect::Event(Event::PresenceChanged { member, payload }) => {
                    self.opened(
                        part,
                        member.clone(),
                        payload.as_ref().map(|p| p.0.as_slice()),
                        clock.wall_ms,
                    );
                    if part == PODCASTS {
                        self.lets_follow(member, payload.is_some(), clock);
                    }
                }
                Effect::Event(_) | Effect::Persist { .. } | Effect::Unsent { .. } => {}
            }
        }
        Ok(())
    }

    /// Whether `member` is a device or an app: only those have something playing or open in front of a person, so an
    /// agent's word for it isn't taken.
    fn is_persons(&self, member: &str) -> bool {
        use colophon_core::model::MemberKind;
        self.session.engine.account().members().iter()
            .any(|m| m.member.id == member && matches!(m.member.kind, MemberKind::Device | MemberKind::App))
    }

    fn told(&mut self, env: &mut Env, event: Event, clock: Clock) -> CliResult<()> {
        let event = match event {
            Event::HolderChanged { claim } => Event::HolderChanged { claim: claim.filter(|c| self.is_persons(&c.holder)) },
            Event::Snapshot { claim, .. } | Event::Message { claim, .. } if !self.is_persons(&claim.holder) => return Ok(()),
            event => event,
        };
        let Some(seat) = self.seats.get_mut(&player()) else {
            return Ok(());
        };
        match event {
            Event::HolderChanged { claim } => {
                let holder = claim.map(|c| c.holder);
                if holder == seat.holder {
                    return Ok(());
                }
                seat.pinged = None;
                seat.holder = holder;
                if seat.holder.is_none() {
                    self.quiet(env.now());
                }
                self.place(clock);
                self.ping(env)
            }
            // Its player stopped answering: it may have lost its network, or the app was closed.
            Event::HolderLapsed { .. } => {
                self.quiet(env.now());
                Ok(())
            }
            Event::Snapshot {
                claim,
                snapshot: value,
                ..
            }
            | Event::Message {
                claim,
                payload: value,
                ..
            } => {
                if let Ok(anchor) = Anchor::decode(&value.0) {
                    seat.anchor = Some((anchor, clock.mono_ms, claim.holder.clone()));
                    seat.holder = Some(claim.holder);
                    self.place(clock);
                }
                self.ping(env)
            }
            Event::OffsetChanged {
                peer,
                offset,
                error,
            } => {
                let current = seat.holder.as_deref() == Some(peer.as_str());
                seat.offsets.insert(peer, (offset, error, clock.mono_ms));
                if current {
                    self.place(clock);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// A device said in the podcasts' `open` cell that it may be followed, whatever it has open there, or left it. It is
    /// there only while the person lets agents follow along on that device (§S13).
    fn lets_follow(&mut self, member: String, here: bool, clock: Clock) {
        if !here {
            self.followed.remove(&member);
            self.unfollowed(clock.wall_ms);
        } else if self.is_persons(&member) && self.followed.insert(member, clock.wall_ms).is_none() {
            // It may have played all along.
            self.place(clock);
        }
    }

    /// What was told live by a device that may not be followed any more stands still.
    fn unfollowed(&mut self, now: i64) {
        if !self.live_on.as_ref().is_some_and(|by| self.followed.contains_key(by)) {
            self.still(now);
        }
    }

    /// Work out where the player's anchor puts playback now, on this computer's clock.
    fn place(&mut self, clock: Clock) {
        let Some(seat) = self.seats.get(&player()) else {
            return;
        };
        let Some(holder) = seat.holder.clone() else {
            return;
        };
        // Handed to a device that nobody may follow: what the one before it told stands still.
        if !self.followed.contains_key(&holder) {
            self.still(clock.wall_ms);
            return;
        }
        // What the one before it said is not this one's.
        let Some((anchor, heard, _)) = seat.anchor.as_ref().filter(|(.., by)| *by == holder) else {
            return;
        };
        let signed = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        let offset = seat.offsets.get(&holder);
        // Until its clock is measured (one round trip), it was true when it arrived.
        let (now, against) = match offset {
            Some((offset, error, at)) => (
                clock.mono_ms,
                ClockOffset {
                    offset_ms: *offset,
                    error_ms: signed(*error),
                    sample_age_ms: signed(clock.mono_ms - at),
                },
            ),
            None => (anchor.at() + (clock.mono_ms - heard), ClockOffset::LOCAL),
        };
        // The holder is heard from every few seconds, or it lapses: the anchor holds until then.
        let p = anchor.projected(signed(now), against, i64::MAX);
        let same = self
            .live
            .as_ref()
            .is_some_and(|l| l.episode == anchor.episode());
        let was = self.live.take().filter(|_| same).unwrap_or_default();
        self.live = Some(Playing {
            episode: anchor.episode().to_string(),
            live: true,
            playing: anchor.playing(),
            rate_permille: signed(anchor.rate_permille()),
            position_ms: signed(p.position_ms),
            at_ms: clock.wall_ms,
            ..was
        });
        self.live_on = Some(holder);
        if !same {
            self.describe();
        }
    }

    /// The player is gone: playback stands where it last was.
    fn quiet(&mut self, now: i64) {
        if let Some(seat) = self.seats.get_mut(&player()) {
            seat.anchor = None;
        }
        self.still(now);
    }

    /// Nothing is told live any more.
    fn still(&mut self, now: i64) {
        if let Some(l) = self.live.as_mut().filter(|l| l.live) {
            l.position_ms = l.position_at(now);
            l.at_ms = now;
            l.live = false;
            l.playing = false;
        }
    }

    // --- What is open -----------------------------------------------------------------------

    /// A device said what it has open in `part`, or nothing any more.
    fn opened(&mut self, part: &str, member: String, told: Option<&[u8]>, now: i64) {
        let told = told.filter(|_| self.is_persons(&member));
        let slot = (part.to_string(), member);
        match told.and_then(|t| Open::told(part, t, now)) {
            Some(mut new) => {
                if let Some((was, _)) = self.open.get(&slot) {
                    // How long it has been open comes with a network delay: keep the first answer.
                    if was.id == new.id && (was.since_ms - new.since_ms).abs() < 5_000 {
                        new.since_ms = was.since_ms;
                    }
                }
                self.open.insert(slot, (new, now));
            }
            None => {
                if let Some((was, _)) = self.open.get_mut(&slot).filter(|(o, _)| o.live) {
                    was.live = false;
                    was.at_ms = now;
                }
            }
        }
    }

    /// A device that went quiet has left.
    fn expire(&mut self, now: i64) {
        for (open, heard) in self.open.values_mut() {
            if open.live && now - *heard > OPEN_TIMEOUT_MS.cast_signed() + 5_000 {
                open.live = false;
                open.at_ms = *heard;
            }
        }
        self.followed.retain(|_, heard| now - *heard <= OPEN_TIMEOUT_MS.cast_signed() + 5_000);
        self.unfollowed(now);
    }

    /// What is open, the latest first, then what was.
    fn opens(&self) -> Vec<Open> {
        let mut all: Vec<Open> = self.open.values().map(|(o, _)| o.clone()).collect();
        all.sort_by_key(|o| std::cmp::Reverse((o.live, o.at_ms)));
        all.truncate(OPENS);
        all
    }

    // --- The library ------------------------------------------------------------------------

    fn query(&self, namespace: &str, name: &str, args: Value) -> Option<Value> {
        match self.session.engine.query(namespace, name, args) {
            Ok(Outcome::Success { mut value, .. }) => Some(match value.get_mut("value") {
                Some(v) => v.take(),
                None => value,
            }),
            _ => None,
        }
    }

    /// Read what changed lately and the last saved position, from each part's latest records.
    fn read_library(&mut self, env: &mut Env) {
        let now = env.now();
        let me = self.session.id().to_string();
        let mut recent = Vec::new();
        self.saved = None;
        for part in self.parts.clone() {
            let Ok(Outcome::Success { value: view, .. }) = self.session.engine.view(&part) else {
                continue;
            };
            let from = view.admitted.len().saturating_sub(TAIL);
            let tail = &view.admitted[from..];
            if part == PODCASTS {
                self.saved = tail
                    .iter()
                    .filter_map(saved_position)
                    .max_by_key(|p| p.at_ms);
            }
            recent.extend(
                tail.iter()
                    .filter(|o| o.author != me)
                    .filter_map(|o| self.change(&part, o, now)),
            );
        }
        recent.sort_by_key(|r| std::cmp::Reverse(r.at_ms));
        recent.dedup_by(|a, b| a.what == b.what && a.about == b.about && a.part == b.part);
        recent.truncate(RECENT);
        self.recent = recent;
        self.describe();
        // It may have come with this exchange.
        self.looked = None;
    }

    /// One record as a change a person made, or none for the steady stream of positions and the
    /// library's own bookkeeping.
    fn change(&self, part: &str, o: &OperationView, now: i64) -> Option<Recent> {
        let at_ms = parse_date(&o.created).filter(|at| now - at < RECENT_MS)?;
        if NOT_ACTS.contains(&o.kind.as_str()) || o.kind.starts_with("colophon.") {
            return None;
        }
        let p = &o.payload;
        if p["id"]
            .as_str()
            .is_some_and(|i| part == "notes" && i.starts_with("message-"))
        {
            return None;
        }
        let about = ["title", "text", "quote", "name"]
            .iter()
            .find_map(|f| p[*f].as_str())
            .map(|t| one_line(t, 200))
            .filter(|t| !t.is_empty());
        let what = match (part, o.kind.as_str()) {
            (_, "addNote") => "wrote a note",
            (_, k) => crate::modules()
                .module(part)
                .and_then(|m| m.write_phrase(k))
                .unwrap_or("made a change"),
        };
        Some(Recent {
            at_ms,
            part: crate::words::part(part),
            by: one_line(&o.author_label, 60),
            agent: o.origin == "ai",
            what: what.to_string(),
            about,
        })
    }

    /// Fill in what the library knows of the episode that plays: its names and notes.
    fn describe(&mut self) {
        for live in [true, false] {
            let slot = if live {
                self.live.take()
            } else {
                self.saved.take()
            };
            let filled = slot.map(|p| self.filled(p));
            *(if live {
                &mut self.live
            } else {
                &mut self.saved
            }) = filled;
        }
    }

    fn filled(&self, mut p: Playing) -> Playing {
        let id = p.episode.clone();
        let context = self
            .query(PODCASTS, "playbackContext", json!({"episode": id}))
            .unwrap_or_default();
        let e = &context["episode"];
        let text = |f: &str| {
            e[f].as_str()
                .map(|t| one_line(t, 200))
                .filter(|t| !t.is_empty())
        };
        p.title = text("title").or(p.title.take());
        p.show = text("showTitle").or(p.show.take());
        p.duration_ms = e["duration"].as_f64().map(millis).or(p.duration_ms);
        let mut notes: Vec<(String, Note)> = self
            .query(PODCASTS, "notes", json!({"episode": id, "limit": 100}))
            .and_then(|v| v["rows"].as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|n| {
                let text = n["textPreview"]
                    .as_str()
                    .filter(|t| !t.trim().is_empty())
                    .or(n["quotePreview"].as_str())?;
                Some((
                    n["created"].as_str().unwrap_or_default().to_string(),
                    Note {
                        position_ms: millis(n["seconds"].as_f64().unwrap_or_default()),
                        text: one_line(text, 300),
                        by: one_line(n["authorLabel"].as_str().unwrap_or("someone"), 60),
                    },
                ))
            })
            .collect();
        notes.sort_by(|a, b| b.0.cmp(&a.0));
        p.notes = notes.into_iter().take(NOTES).map(|(_, n)| n).collect();
        p
    }

    /// Open the chosen transcript of the episode shown, if it is timed. Without one there is just
    /// less to say, so a failure is only noted.
    fn open_transcript(&mut self, env: &mut Env) {
        let Some(episode) = self.shown.playing.as_ref().map(|p| p.episode.clone()) else {
            return;
        };
        if self.looked.as_ref() == Some(&episode) {
            return;
        }
        self.looked = Some(episode.clone());
        let row = self
            .query(
                PODCASTS,
                "transcripts",
                json!({"episode": episode, "limit": 100}),
            )
            .and_then(|v| {
                v["rows"]
                    .as_array()?
                    .iter()
                    .find(|r| r["selected"] == true && r["timed"] == true)
                    .cloned()
            })
            .unwrap_or_default();
        let digest = row["blob"]["digest"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if episode == self.transcript.episode && digest == self.transcript.digest {
            return;
        }
        self.transcript = Transcript {
            episode,
            digest: digest.clone(),
            words: Vec::new(),
        };
        if digest.is_empty()
            || row["blob"]["size"]
                .as_u64()
                .is_none_or(|s| s > MAX_TRANSCRIPT)
        {
            return;
        }
        match self.session.import_blob(env, PODCASTS, &digest) {
            Ok(bytes) => {
                self.transcript.words = words(&bytes);
                self.shown.written_ms = 0;
            }
            Err(e) => env.say(&format!(
                "colophon follow: couldn't open the transcript: {}",
                e.detail()
            )),
        }
    }

    // --- The file ---------------------------------------------------------------------------

    /// Write what is known now, when it changed or the last writing is getting old, and say what
    /// changed on standard output.
    fn show(&mut self, env: &mut Env) -> CliResult<()> {
        let now = env.now();
        let open = self.opens();
        // The player's word wins while it lasts; after that, whichever is later.
        let playing = match (&self.live, &self.saved) {
            (Some(l), _) if l.live => Some(l),
            (Some(l), Some(s)) => Some(if s.at_ms > l.at_ms { s } else { l }),
            (l, s) => l.as_ref().or(s.as_ref()),
        };
        let next = Snapshot {
            pid: std::process::id().cast_signed(),
            written_ms: self.shown.written_ms,
            connected: self.stream.status() == StreamStatus::Live,
            parts: self.parts.clone(),
            ended: None,
            playing: playing.cloned().map(|p| Playing {
                words: Vec::new(),
                ..p
            }),
            open,
            recent: self.recent.clone(),
        };
        let bare = |s: &Snapshot| Snapshot {
            playing: s.playing.clone().map(|p| Playing {
                words: Vec::new(),
                ..p
            }),
            ..s.clone()
        };
        let same = bare(&self.shown) == next;
        if same && now - self.shown.written_ms < REFRESH_MS {
            return Ok(());
        }
        let heard = |s: &Snapshot| {
            s.playing
                .as_ref()
                .map(|p| (p.episode.clone(), p.live && p.playing))
        };
        if heard(&self.shown) != heard(&next) {
            if let Some(p) = &next.playing {
                let event = match (p.live, p.playing) {
                    (true, true) => "playing",
                    (true, false) => "paused",
                    (false, _) => "lastPlayed",
                };
                println!(
                    "{}",
                    json!({"event": event, "episode": p.episode, "title": p.title, "show": p.show,
                    "positionMs": p.position_at(now), "at": now})
                );
            }
        }
        for (new, old, event) in [
            (&next, &self.shown, "opened"),
            (&self.shown, &next, "closed"),
        ] {
            let there = |o: &Open| {
                old.open
                    .iter()
                    .any(|w| w.live && w.part == o.part && w.id == o.id)
            };
            for o in new.open.iter().filter(|o| o.live && !there(o)) {
                println!(
                    "{}",
                    json!({"event": event, "part": o.part, "id": o.id, "title": o.title, "at": now})
                );
            }
        }
        let mut next = Snapshot {
            written_ms: now,
            ..next
        };
        if let Some(p) = next.playing.as_mut() {
            let at = p.position_at(now);
            p.words = self
                .transcript
                .words
                .iter()
                .filter(|_| self.transcript.episode == p.episode)
                .filter(|(start, _)| *start > at - HEARD_MS && *start < at + AHEAD_MS)
                .cloned()
                .collect();
        }
        next.write(&self.dir)?;
        self.shown = next;
        Ok(())
    }
}

/// This key's access is over, in the words of its reason.
fn over(code: &str) -> CliError {
    CliError::refused(code, crate::words::reason(code).unwrap_or(code))
}

fn millis(seconds: f64) -> i64 {
    // Saturating, and a NaN is 0.
    (seconds * 1_000.0) as i64
}

/// A position record as the place playback was last saved.
fn saved_position(o: &OperationView) -> Option<Playing> {
    if o.kind != "position" {
        return None;
    }
    Some(Playing {
        episode: o.payload["id"].as_str()?.to_string(),
        rate_permille: 1_000,
        position_ms: millis(o.payload["seconds"].as_f64()?),
        duration_ms: o.payload["duration"].as_f64().map(millis),
        at_ms: parse_date(&o.created)?,
        ..Default::default()
    })
}

/// The words of a transcript (docs/domains/listening.podcasts.md: `{text, words: [{text, start,
/// end}]}`), with when each starts.
fn words(bytes: &[u8]) -> Vec<(i64, String)> {
    let v: Value = serde_json::from_slice(bytes).unwrap_or_default();
    v["words"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|w| {
            Some((
                millis(w["start"].as_f64()?),
                one_line(w["text"].as_str()?, 200),
            ))
        })
        .filter(|(_, w)| !w.is_empty())
        .collect()
}

/// The part a home's `session` message is about and the sealed frame inside it, byte for byte:
/// written out again it might not be the bytes its sender signed.
fn frame_of(message: &str) -> Option<(Place, String)> {
    #[derive(serde::Deserialize)]
    struct Carried<'a> {
        #[serde(borrow)]
        frame: &'a serde_json::value::RawValue,
    }
    let frame = serde_json::from_str::<Carried<'_>>(message)
        .ok()?
        .frame
        .get();
    let at = place_of(&serde_json::from_str::<Value>(frame).ok()?)?;
    Some((at, frame.to_string()))
}

/// The cell an answer or a frame of the home names, when it is one followed here.
fn place_of(named: &Value) -> Option<Place> {
    let cell = [now_playing::CELL, OPEN]
        .into_iter()
        .find(|c| named["cell"] == *c)?;
    Some((named["namespace"].as_str()?.to_string(), cell))
}

/// A TCP connection to a WebSocket URL's host, within a bounded time.
fn dial(url: &str) -> Result<std::net::TcpStream, tungstenite::Error> {
    use std::net::{TcpStream, ToSocketAddrs};
    let bad = || io_error("the home's stream address can't be read");
    let uri: tungstenite::http::Uri = url.parse().map_err(|_| bad())?;
    let host = uri.host().ok_or_else(bad)?.trim_matches(['[', ']']);
    let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("ws") {
        80
    } else {
        443
    });
    let mut last = io_error("the home's address has no computer behind it");
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, CONNECT) {
            Ok(s) => {
                s.set_nodelay(true)?;
                s.set_read_timeout(Some(CONNECT))?;
                s.set_write_timeout(Some(CONNECT))?;
                return Ok(s);
            }
            Err(e) => last = e.into(),
        }
    }
    Err(last)
}

fn io_error(text: &str) -> tungstenite::Error {
    tungstenite::Error::Io(std::io::Error::other(text.to_string()))
}
