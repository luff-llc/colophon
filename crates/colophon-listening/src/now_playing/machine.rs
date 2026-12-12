//! The sans-IO now-playing state machine: the role and policy logic of §S12 that a player
//! needs on top of the session endpoint, written once.
use super::anchor::{Anchor, CodingError, Presence};
use super::projection::{default_maximum_projection_ms, wide, ClockOffset};
use super::types::*;
use super::MAXIMUM_INTEGER;
use colophon_core::v06::session::{Bytes, Event, Id, MemberId, Policy, Via};
use std::collections::{BTreeMap, VecDeque};

/// The timings the machine derives from the cell policy and the options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Timings {
    maximum_projection_ms: u64,
    republish_ms: u64,
    presence_ms: u64,
    ping_ms: u64,
    request_timeout_ms: u64,
    position_timeout_ms: u64,
    /// How long a failed handover declines further asks without a pause.
    latch_ms: u64,
    /// How long the stopped anchor's publish may take to be seen ordered.
    gate_ms: u64,
}

/// A measured clock offset to one member and when this member learned it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Offset {
    offset: i64,
    error: u64,
    since: u64,
}

/// What a reading of the player is for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ReadPurpose {
    /// The pass to this asker.
    Pass(MemberId),
    /// The holder leaves: the stopped anchor is published before the release.
    Leave,
}

/// A reading of the player the machine asked for and has not had.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingRead {
    id: u64,
    deadline: u64,
    purpose: ReadPurpose,
    /// When the role ended here (the last update is projected to this moment).
    paused_at: u64,
    last_update: Option<Anchor>,
}

/// The stopped anchor of the pass in flight, published and not yet known to be ordered.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StoppedGate {
    /// The publish command's ID (for `command_result`).
    command: u64,
    /// The message id it carries: the core's `message` event for it is the evidence that the
    /// anchor was ordered.
    message: Id,
    /// The anchor's bytes, which the pass carries.
    snapshot: Vec<u8>,
    /// Without that evidence by then, the pass is not made.
    deadline: u64,
}

/// Why a handover to one asker failed, which decides what lifts its latch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LatchClass {
    /// No stopped anchor could be formed (no reading, nothing reported): a player update, a
    /// provider change or the cooldown lifts it.
    Provider,
    /// The stopped anchor's publish failed, was refused or was not confirmed: only the cooldown
    /// lifts it.
    Publish,
}
/// At most this many of this device's publishes are remembered while their outcome is unknown.
const MAX_OUTSTANDING: usize = 64;

/// What a reading came to.
enum Got {
    Player(Playback),
    Fallback(Fallback),
}

/// Commands whose failure the machine acts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tracked {
    Ask,
    Take,
    Pass,
    Leave,
    /// The stopped anchor of a pass: the pass is issued only once it succeeds.
    StoppedPublish,
}
/// At most this many command IDs are remembered for `command_result`.
const MAX_TRACKED: usize = 64;
/// At most this many playback requests wait at once (for the holder or for a pass); a request
/// beyond them is answered `playLocally` (`tooManyRequests`) at once.
pub const MAX_WAITING_REQUESTS: usize = 16;
/// At most this many members are tracked for labels, clock offsets and pings (the most members
/// one cell serves in 0.6); beyond it the oldest entry that is not the holder's is dropped.
pub const MAX_TRACKED_MEMBERS: usize = 256;
/// The reason a pass is not made when no stopped anchor can be formed.
pub const NO_STOPPED_ANCHOR: &str = "noStoppedAnchor";
/// The reason a pass is not made when its stopped anchor was not seen ordered in time.
pub const PUBLISH_UNCONFIRMED: &str = "publishUnconfirmed";

/// Take the next value of a counter: never reused, and none once it is spent.
fn bump(counter: &mut u64) -> Option<u64> {
    let v = *counter;
    *counter = counter.checked_add(1)?;
    Some(v)
}
/// Insert into a per-member map without growing past [`MAX_TRACKED_MEMBERS`].
fn bounded_insert<V>(map: &mut BTreeMap<MemberId, V>, key: MemberId, value: V, keep: Option<&str>) {
    if !map.contains_key(&key) && map.len() >= MAX_TRACKED_MEMBERS {
        let victim = map.keys().find(|k| Some(k.as_str()) != keep).cloned();
        if let Some(v) = victim {
            map.remove(&v);
        }
    }
    map.insert(key, value);
}

/// One device's view of `listening.podcasts/now-playing`: who plays, what it plays, and what
/// this device's player must do.
///
/// It owns what §S12 leaves to the application and the two kits used to decide themselves:
/// when to publish an anchor, what the holder does with an ask, the pass (pause, read, publish,
/// pass), the resolution of each playback request, the restart and late-pass rules, translation
/// to this clock, presence and the clock-offset measurement. It decides nothing the session core
/// decides (who holds, when a take is allowed): it reads that from the endpoint's events and
/// view, which the adapter delivers, and sends commands, which the adapter carries to the cell.
///
/// Sans-IO and deterministic: every call takes the host's monotonic clock and returns the
/// effects to carry out, in order; [`NowPlaying::next_deadline`] says when to call
/// [`NowPlaying::tick`]. A clock earlier than the last one given is taken as the last one.
#[derive(Clone, Debug)]
pub struct NowPlaying {
    me: MemberId,
    label: String,
    t: Timings,
    handoff: HandoffPolicy,
    provider: bool,
    id_seed: [u8; 16],
    next_publish: u64,
    next_command: u64,
    next_request: u64,
    next_read: u64,
    now: u64,

    cell_open: bool,
    // A transient failure cannot erase the last known denial. Before the first
    // view a player can keep local progress while opening the cell offline.
    progress_denied: bool,
    view: CellView,
    failure: Option<Unavailable>,
    closed: bool,
    leaving: bool,
    stream_live: bool,

    /// This device holds the role, as the application has been told (false from the moment a
    /// pass begins).
    holds: bool,
    /// The asker of the pass in flight.
    passing: Option<MemberId>,
    /// The stopped anchor's publish of the pass in flight, awaiting the evidence that it was
    /// ordered.
    pass_publish: Option<StoppedGate>,
    /// Askers whose handover failed here, until when, and why: their asks are declined at once,
    /// without a pause, until the latch lifts. Other askers are served.
    latches: BTreeMap<MemberId, (u64, LatchClass)>,
    /// This device's publishes whose outcome is not known yet, in issue order: their command
    /// ID, message id and when they are forgotten. The core handles commands in order, so a
    /// refused publish is the oldest of them.
    outstanding: VecDeque<(u64, Id, u64)>,
    read: Option<PendingRead>,
    /// Requests waiting for the holder.
    waiting: Vec<u64>,
    /// Requests made while a pass was in flight, waiting for it to settle.
    pass_waiters: Vec<u64>,
    /// The pass settled during this call: start its waiters at the end of the call.
    settle_waiters: bool,
    request_deadline: Option<u64>,
    /// The last request ended in `playLocally` while its ask was pending in the core.
    playing_locally: bool,
    /// The state given with this device's pending take.
    take_state: Option<Vec<u8>>,
    /// The state bytes this device itself supplied to the core (with its join or its take),
    /// until the core reports another member's state: what makes a state "its own" (§S12).
    supplied: Option<Vec<u8>>,

    local: Option<Anchor>,
    last_anchor: Option<Anchor>,
    /// The member whose clock `last_anchor` is on.
    last_anchor_clock: Option<MemberId>,
    last_stop: Option<PositionSource>,
    holder_lapsed: bool,
    /// The last other member seen holding.
    followed: Option<MemberId>,
    offsets: BTreeMap<MemberId, Offset>,
    labels: BTreeMap<MemberId, Option<String>>,
    last_ping: BTreeMap<MemberId, u64>,
    last_published: Option<u64>,
    last_presence: Option<u64>,
    tracked: VecDeque<(u64, Tracked)>,

    /// The state as last reported (for `StateChanged`).
    published: State,
    out: Vec<Effect>,
}

impl NowPlaying {
    /// A machine for member `me` of a cell under `policy` (the same policy the endpoint uses).
    /// `id_seed` is 16 random bytes, new for each process start: the ids of published messages
    /// are derived from it.
    pub fn new(me: &str, policy: &Policy, options: Options, id_seed: [u8; 16]) -> Result<Self, OptionsError> {
        if me.is_empty() {
            return Err(OptionsError::Member);
        }
        if !super::anchor::valid_text(&options.label) {
            return Err(OptionsError::Label);
        }
        let positive = |v: u64, d: u64| if v == 0 { d } else { v };
        let holder_timeout = positive(policy.holder_timeout_ms, 15_000);
        let ask_timeout = positive(policy.ask_timeout_ms, 1_500);
        let presence_timeout = positive(policy.presence_timeout_ms, 15_000);
        let t = Timings {
            maximum_projection_ms: options
                .maximum_projection_ms
                .unwrap_or_else(|| default_maximum_projection_ms(holder_timeout))
                .min(MAXIMUM_INTEGER),
            republish_ms: options.republish_ms.unwrap_or(30_000).clamp(1_000, 59_000),
            presence_ms: (presence_timeout / 3).max(1_000),
            ping_ms: options.ping_ms.unwrap_or(30_000).clamp(1_000, MAXIMUM_INTEGER),
            request_timeout_ms: options
                .request_timeout_ms
                .unwrap_or_else(|| holder_timeout.saturating_add(ask_timeout.saturating_mul(2)))
                .clamp(1, MAXIMUM_INTEGER),
            position_timeout_ms: options
                .position_timeout_ms
                .unwrap_or_else(|| (ask_timeout / 4).min(250))
                .clamp(1, MAXIMUM_INTEGER),
            latch_ms: holder_timeout,
            gate_ms: ask_timeout,
        };
        let mut m = Self {
            me: me.to_owned(),
            label: options.label,
            t,
            handoff: options.handoff_policy,
            provider: options.position_provider,
            id_seed,
            next_publish: 0,
            next_command: 1,
            next_request: 1,
            next_read: 1,
            now: 0,
            cell_open: false,
            progress_denied: false,
            view: CellView::default(),
            failure: None,
            closed: false,
            leaving: false,
            stream_live: options.stream_live,
            holds: false,
            passing: None,
            pass_publish: None,
            latches: BTreeMap::new(),
            outstanding: VecDeque::new(),
            read: None,
            waiting: Vec::new(),
            pass_waiters: Vec::new(),
            settle_waiters: false,
            request_deadline: None,
            playing_locally: false,
            take_state: None,
            supplied: None,
            local: options.restored_anchor,
            last_anchor: None,
            last_anchor_clock: None,
            last_stop: None,
            holder_lapsed: false,
            followed: None,
            offsets: BTreeMap::new(),
            labels: BTreeMap::new(),
            last_ping: BTreeMap::new(),
            last_published: None,
            last_presence: None,
            tracked: VecDeque::new(),
            published: State {
                availability: Availability::Available,
                holder: None,
                is_holder: false,
                gated: false,
                holder_lapsed: false,
                last_anchor: None,
                local_anchor: None,
                requesting: false,
                last_stop: None,
                writes_passive_progress: true,
            },
            out: Vec::new(),
        };
        m.published = m.snapshot();
        Ok(m)
    }

    // --- Queries ------------------------------------------------------------------------------

    /// This member.
    pub fn me(&self) -> &str {
        &self.me
    }
    /// What the application can show now.
    pub fn state(&self) -> State {
        self.snapshot()
    }
    /// The state to join the cell with (this device's anchor), for the endpoint's `join`.
    pub fn join_state(&self) -> Option<Vec<u8>> {
        self.local.as_ref().map(Anchor::encode)
    }
    /// When to call [`NowPlaying::tick`] next (monotonic ms), if ever. A call before it is
    /// harmless.
    pub fn next_deadline(&self) -> Option<u64> {
        if self.closed {
            return None;
        }
        let now = self.now;
        let mut due: Option<u64> = None;
        let mut at = |t: u64| due = Some(due.map_or(t, |d| d.min(t)));
        if let Some(r) = &self.read {
            at(r.deadline);
        }
        if let Some(g) = &self.pass_publish {
            at(g.deadline);
        }
        if let (Some(d), false) = (self.request_deadline, self.waiting.is_empty()) {
            at(d);
        }
        if self.housekeeping_runs() {
            at(self.last_presence.map_or(now, |p| p.saturating_add(self.t.presence_ms)));
            if self.republishes() {
                at(self
                    .last_published
                    .map_or(now, |p| p.saturating_add(self.t.republish_ms)));
            }
            if let Some(h) = self.followed_holder() {
                at(self
                    .last_ping
                    .get(h)
                    .map_or(now, |p| p.saturating_add(self.t.ping_ms)));
            }
        }
        due
    }
    /// Whether the cell may be opened again ([`NowPlaying::opened`] after a failure or a failed
    /// open): the adapter drops its cell host, opens a new one and reports it.
    pub fn can_retry(&self) -> bool {
        !self.closed && (!self.cell_open || self.failure.is_some())
    }
    /// Whether the machine is closed (it accepts nothing more).
    pub fn closed(&self) -> bool {
        self.closed
    }

    // --- The cell ------------------------------------------------------------------------------

    /// The cell has been joined (or joined again by a retry).
    pub fn opened(&mut self, cell: CellOpened, now: u64) -> Vec<Effect> {
        self.enter(now);
        if self.closed {
            self.out.push(Effect::CloseCell);
            return self.finish();
        }
        if self.cell_open && self.failure.is_none() {
            return self.finish();
        }
        self.cell_open = true;
        self.failure = None;
        self.accept_view(cell.view);
        // The adapter joined with `join_state`: that state is this device's own.
        self.supplied = self.join_state();
        // A device restarting as the holder of its persisted claim holds the role from the start
        // (§S6): if it has yielded already, it is told to pause.
        let restored = cell
            .persisted
            .as_ref()
            .is_some_and(|p| !p.released && p.claim.holder == self.me);
        self.holds = restored || self.view.is_holder;
        if self.holds && !self.view.is_holder {
            let by = self.view.holder.clone().map(|h| self.member(&h));
            self.lose_role(PauseReason::Displaced { by });
        }
        if let Some(a) = cell.state.and_then(|s| Anchor::decode(&s).ok()) {
            self.set_last(a, self.view.holder.clone());
        }
        if let Some(h) = self.followed_holder().map(str::to_owned) {
            self.followed = Some(h.clone());
            self.ping(&h);
        }
        self.send_presence();
        self.finish()
    }
    /// The cell could not be opened. Local playback goes on; [`NowPlaying::can_retry`].
    pub fn open_failed(&mut self, why: OpenFailure, now: u64) -> Vec<Effect> {
        self.enter(now);
        if !self.closed {
            self.cell_open = false;
            self.failure = Some(match why {
                OpenFailure::NotEntitled => {
                    self.progress_denied = true;
                    Unavailable::NotEntitled
                }
                OpenFailure::CouldNotJoin(detail) => Unavailable::CouldNotJoin { detail },
            });
        }
        self.finish()
    }
    /// The cell host failed (`superseded` by another instance of the application, or its store
    /// or rebuild failed). A holder pauses; waiting requests play locally.
    pub fn cell_failed(&mut self, reason: &str, now: u64) -> Vec<Effect> {
        self.enter(now);
        if !self.closed && self.cell_open && self.failure.is_none() {
            self.failure = Some(Unavailable::CellFailed {
                reason: reason.to_owned(),
            });
            self.clear_pass();
            self.lose_role(if reason == "superseded" {
                PauseReason::Superseded
            } else {
                PauseReason::Failed {
                    reason: reason.to_owned(),
                }
            });
            let o = self.play_locally(Unavailable::CellFailed {
                reason: reason.to_owned(),
            });
            self.resolve(o);
        }
        self.finish()
    }
    /// The endpoint's view after a step. Deliver it after every endpoint step, before that
    /// step's events.
    pub fn cell_view(&mut self, view: CellView, now: u64) -> Vec<Effect> {
        self.enter(now);
        if !self.closed {
            self.accept_view(view);
            // The authoritative view says the role is gone: a pass in flight is abandoned (its
            // pause was already given; nothing more is sent for it).
            if self.passing.is_some() && !self.view.is_holder {
                self.clear_pass();
            }
        }
        self.finish()
    }
    /// One event of an endpoint step, in order.
    pub fn cell_event(&mut self, event: Event, now: u64) -> Vec<Effect> {
        self.enter(now);
        if !self.closed {
            self.on_event(event);
        }
        self.finish()
    }
    /// A command this machine issued has finished (`failure`: the cell host's error code or
    /// reason). Report every command; only some results change anything.
    pub fn command_result(&mut self, id: u64, failure: Option<&str>, now: u64) -> Vec<Effect> {
        self.enter(now);
        if failure.is_some() {
            self.outstanding.retain(|(c, _, _)| *c != id);
        }
        if let Some(i) = self.tracked.iter().position(|(c, _)| *c == id) {
            let kind = self.tracked.remove(i).map(|(_, k)| k);
            match (kind, failure) {
                (Some(Tracked::Leave), _) => self.do_close(),
                // A successful result is not evidence that the anchor was ordered (the endpoint
                // reports a refusal as an event); only a failure acts here.
                (Some(Tracked::StoppedPublish), Some(reason)) if !self.closed => {
                    if self.pass_publish.as_ref().is_some_and(|g| g.command == id) {
                        self.gate_failed(reason);
                    }
                }
                (Some(Tracked::Pass), Some(reason)) if !self.closed => {
                    if let Some(to) = self.passing.clone() {
                        self.pass_refused(&to, reason);
                    }
                }
                (Some(Tracked::Ask | Tracked::Take), Some(reason))
                    if !self.closed && !self.waiting.is_empty() =>
                {
                    let o = self.play_locally(Unavailable::CellFailed {
                        reason: reason.to_owned(),
                    });
                    self.resolve(o);
                }
                _ => {}
            }
        }
        self.finish()
    }
    /// The carrier is live or not. While it is down, handoff is unavailable and nothing pauses.
    pub fn stream(&mut self, live: bool, now: u64) -> Vec<Effect> {
        self.enter(now);
        if !self.closed {
            self.stream_live = live;
            if !live && !self.waiting.is_empty() {
                let o = self.play_locally(Unavailable::StreamDown);
                self.resolve(o);
            }
            if live {
                self.send_presence();
            }
        }
        self.finish()
    }

    // --- The application ------------------------------------------------------------------------

    /// This device's playback changed: play, pause, seek, rate change, episode change, or after a
    /// stall. Stamped with `now`. The holder publishes it at once; any other device only keeps
    /// it. Never blocked; a value outside the anchor's format is refused and changes nothing.
    pub fn update(&mut self, playback: &Playback, now: u64) -> Result<Vec<Effect>, CodingError> {
        let at = self.now.max(now.min(MAXIMUM_INTEGER));
        let anchor = Anchor::new(
            &playback.episode,
            &playback.show,
            playback.position_ms,
            playback.rate_permille,
            playback.playing,
            at,
        )?;
        self.enter(now);
        let was_playing = self.local.as_ref().map(Anchor::playing);
        self.local = Some(anchor.clone());
        // A new report lifts the latches of a missing stopped anchor, not of a failed publish.
        self.latches.retain(|_, (_, class)| *class != LatchClass::Provider);
        // While the player is being read after a pause, the newest report is the fallback.
        if let Some(r) = self.read.as_mut() {
            r.last_update = Some(anchor.clone());
            r.paused_at = at;
        }
        if self.holds && self.passing.is_none() {
            self.publish(anchor);
        }
        if was_playing != Some(playback.playing) {
            self.send_presence();
        }
        Ok(self.finish())
    }
    /// The user pressed Play here. Returns the request's ID; its outcome arrives as
    /// [`Effect::Resolved`] (in these effects when it is known at once).
    pub fn request_playback(&mut self, now: u64) -> (Option<u64>, Vec<Effect>) {
        self.enter(now);
        let Some(id) = bump(&mut self.next_request) else {
            // The request counter is spent: the request gets no ID and is answered at once.
            let outcome = self.play_locally(Unavailable::Exhausted);
            self.out.push(Effect::RequestRefused { outcome });
            return (None, self.finish());
        };
        if self.waiting.len() + self.pass_waiters.len() >= MAX_WAITING_REQUESTS {
            let o = self.play_locally(Unavailable::TooManyRequests);
            self.answer(id, o);
        } else if self.passing.is_some() && !self.closed && !self.leaving {
            // A pass in flight: this device no longer plays but its core may still hold. The
            // request waits for the pass to settle, whatever else is unavailable meanwhile (the
            // pass decides whether this device still holds anything), and never asks this device
            // itself.
            self.pass_waiters.push(id);
        } else if let Some(reason) = self.unavailable() {
            let o = self.play_locally(reason);
            self.answer(id, o);
        } else {
            self.start_request(id);
        }
        (Some(id), self.finish())
    }
    /// Stop waiting: `Some(id)` answers that request `cancelled`, `None` every waiting one. An
    /// ask cannot be withdrawn: a pass that still arrives makes this device holder, paused.
    pub fn cancel_request(&mut self, request: Option<u64>, now: u64) -> Vec<Effect> {
        self.enter(now);
        match request {
            None => {
                for id in std::mem::take(&mut self.pass_waiters) {
                    self.answer(id, Outcome::Cancelled);
                }
                self.resolve(Outcome::Cancelled);
            }
            Some(id) => {
                if let Some(i) = self.pass_waiters.iter().position(|w| *w == id) {
                    self.pass_waiters.remove(i);
                    self.answer(id, Outcome::Cancelled);
                } else if let Some(i) = self.waiting.iter().position(|w| *w == id) {
                    self.waiting.remove(i);
                    if self.waiting.is_empty() {
                        self.request_deadline = None;
                    }
                    self.answer(id, Outcome::Cancelled);
                }
            }
        }
        self.finish()
    }
    /// The player's reading for [`Effect::ReadPosition`] `read`. A reading for any other ID (a
    /// late one) changes nothing.
    pub fn position_read(&mut self, read: u64, reading: Reading, now: u64) -> Vec<Effect> {
        self.enter(now);
        if self.read.as_ref().is_some_and(|r| r.id == read) {
            if let Some(r) = self.read.take() {
                let late = self.now >= r.deadline;
                let got = match reading {
                    // At or after the deadline a reading is a timeout, whether or not a tick
                    // came first.
                    _ if late => Got::Fallback(Fallback::TimedOut),
                    Reading::Player(p) => Got::Player(p),
                    Reading::NothingLoaded => Got::Fallback(Fallback::NothingLoaded),
                    Reading::Failed => Got::Fallback(Fallback::InvalidReading),
                };
                self.finish_read(r, got);
            }
        }
        self.finish()
    }
    /// Change what this device does with an ask.
    pub fn set_handoff_policy(&mut self, policy: HandoffPolicy) {
        self.handoff = policy;
    }
    /// Whether the adapter can read the player.
    pub fn set_position_provider(&mut self, present: bool) {
        self.provider = present;
        self.latches.retain(|_, (_, class)| *class != LatchClass::Provider);
    }
    /// Run what is due: the player's deadline, the request deadline, presence, a playing
    /// holder's republish and the clock-offset measurement. Call it at
    /// [`NowPlaying::next_deadline`]; calling it at any other time (whenever the cell host sends
    /// or receives a frame, when a page becomes visible) only runs what is overdue.
    pub fn tick(&mut self, now: u64) -> Vec<Effect> {
        self.enter(now);
        if !self.closed {
            self.run_due();
        }
        self.finish()
    }
    /// The host resumes after a freeze or sleep: the monotonic clock may have stopped, so the
    /// offsets measured before are dropped (a start is not projected until they are measured
    /// again) and measured again now.
    pub fn resumed(&mut self, now: u64) -> Vec<Effect> {
        self.enter(now);
        if !self.closed {
            self.offsets.clear();
            self.last_ping.clear();
            self.run_due();
        }
        self.finish()
    }
    /// Give the role up and leave: a holder pauses first and every waiting request answers;
    /// then the player is read and the stopped anchor published; then the cell's `leave`. When
    /// that command has finished (`command_result`), the machine closes.
    pub fn leave(&mut self, now: u64) -> Vec<Effect> {
        self.enter(now);
        if self.closed || !self.cell_open {
            self.do_close();
            return self.finish();
        }
        if self.leaving {
            return self.finish();
        }
        self.leaving = true;
        let was_holder = self.holds;
        let last_update = self.local.clone().or_else(|| self.last_anchor.clone());
        self.end();
        if was_holder {
            self.begin_read(ReadPurpose::Leave, now, last_update);
        } else {
            self.send_leave();
        }
        self.finish()
    }
    /// Stop at once, as a process that ends would: a holder pauses, every waiting request
    /// answers `playLocally` (`closed`), and the cell host is closed. The stored claim is what
    /// the next start begins from.
    pub fn close(&mut self, now: u64) -> Vec<Effect> {
        self.enter(now);
        self.do_close();
        self.finish()
    }

    // --- Inside -------------------------------------------------------------------------------

    fn enter(&mut self, now: u64) {
        self.now = self.now.max(now.min(MAXIMUM_INTEGER));
    }
    fn finish(&mut self) -> Vec<Effect> {
        // Requests that waited for a pass go on once the input that settled it is handled, so
        // they see the state it left.
        while std::mem::take(&mut self.settle_waiters) {
            for id in std::mem::take(&mut self.pass_waiters) {
                self.start_request(id);
            }
        }
        let next = self.snapshot();
        if next != self.published {
            let availability = next.availability != self.published.availability;
            self.out.push(Effect::StateChanged);
            if availability {
                self.out.push(Effect::AvailabilityChanged {
                    availability: next.availability.clone(),
                });
            }
            self.published = next;
        }
        std::mem::take(&mut self.out)
    }
    fn accept_view(&mut self, view: CellView) {
        self.progress_denied = !view.entitled || !view.can_write;
        self.view = view;
    }
    fn snapshot(&self) -> State {
        let availability = match self.unavailable() {
            Some(reason) => Availability::Unavailable { reason },
            None => Availability::Available,
        };
        let holder = if self.cell_open && !self.closed {
            self.view.holder.as_deref().map(|h| self.member(h))
        } else {
            None
        };
        State {
            writes_passive_progress: !self.progress_denied && (self.holds || availability != Availability::Available),
            availability,
            holder,
            is_holder: self.holds,
            gated: self.holds && self.cell_open && self.view.gated,
            holder_lapsed: self.holder_lapsed,
            last_anchor: self.last_anchor.clone(),
            local_anchor: self.local.clone(),
            requesting: !self.waiting.is_empty() || !self.pass_waiters.is_empty(),
            last_stop: self.last_stop,
        }
    }
    fn unavailable(&self) -> Option<Unavailable> {
        if self.closed || self.leaving {
            return Some(Unavailable::Closed);
        }
        if let Some(f) = &self.failure {
            return Some(f.clone());
        }
        if !self.cell_open {
            return Some(Unavailable::Starting);
        }
        if !self.stream_live {
            return Some(Unavailable::StreamDown);
        }
        if !self.view.entitled {
            return Some(Unavailable::NotEntitled);
        }
        if !self.view.can_write {
            return Some(Unavailable::ReadOnly);
        }
        None
    }
    fn housekeeping_runs(&self) -> bool {
        self.cell_open && self.failure.is_none() && !self.closed
    }
    fn republishes(&self) -> bool {
        self.holds && self.passing.is_none() && self.local.as_ref().is_some_and(Anchor::playing)
    }
    /// The holder, when it is another member.
    fn followed_holder(&self) -> Option<&str> {
        self.view.holder.as_deref().filter(|h| *h != self.me)
    }
    fn member(&self, id: &str) -> Member {
        let label = if id == self.me {
            Some(self.label.clone())
        } else {
            self.labels.get(id).cloned().flatten()
        };
        Member {
            id: id.to_owned(),
            label,
            is_this_device: id == self.me,
        }
    }
    fn set_last(&mut self, anchor: Anchor, publisher: Option<MemberId>) {
        self.last_anchor = Some(anchor);
        self.last_anchor_clock = publisher;
    }
    fn answer(&mut self, request: u64, outcome: Outcome) {
        self.out.push(Effect::Resolved { request, outcome });
    }
    /// A message id never used before by this machine, or none once the counter is spent.
    fn next_id(&mut self) -> Option<Id> {
        use sha2::{Digest, Sha256};
        let n = bump(&mut self.next_publish)?;
        let mut h = Sha256::new();
        h.update(b"colophon/now-playing-id\n");
        h.update(self.id_seed);
        h.update(n.to_be_bytes());
        let d = h.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&d[..16]);
        Some(Id(id))
    }
    /// A counter is spent: the machine fails closed, as a failed cell does.
    fn exhausted(&mut self) {
        if self.failure.is_some() {
            return;
        }
        let reason = "exhausted".to_owned();
        self.failure = Some(Unavailable::CellFailed { reason: reason.clone() });
        self.clear_pass();
        self.lose_role(PauseReason::Failed { reason: reason.clone() });
        let o = self.play_locally(Unavailable::CellFailed { reason });
        self.resolve(o);
    }
    /// Test support: start every counter at `next`, to reach exhaustion.
    #[doc(hidden)]
    pub fn set_counters_for_tests(&mut self, next: u64) {
        self.next_publish = next;
        self.next_command = next;
        self.next_request = next;
        self.next_read = next;
    }

    fn run_due(&mut self) {
        let now = self.now;
        if self.read.as_ref().is_some_and(|r| now >= r.deadline) {
            if let Some(r) = self.read.take() {
                self.finish_read(r, Got::Fallback(Fallback::TimedOut));
            }
        }
        if self.pass_publish.as_ref().is_some_and(|g| now >= g.deadline) {
            self.gate_failed(PUBLISH_UNCONFIRMED);
        }
        if self.request_deadline.is_some_and(|d| now >= d) {
            self.request_deadline = None;
            if !self.waiting.is_empty() {
                let o = self.play_locally(Unavailable::NoAnswer);
                self.resolve(o);
            }
        }
        if !self.housekeeping_runs() {
            return;
        }
        if self
            .last_presence
            .is_none_or(|p| now.saturating_sub(p) >= self.t.presence_ms)
        {
            self.send_presence();
        }
        if self.republishes()
            && self
                .last_published
                .is_none_or(|p| now.saturating_sub(p) >= self.t.republish_ms)
        {
            if let Some(mine) = self.local.clone() {
                let a = mine.restamped(now, ClockOffset::LOCAL, self.t.maximum_projection_ms);
                self.publish(a);
            }
        }
        if let Some(h) = self.followed_holder().map(str::to_owned) {
            if self
                .last_ping
                .get(&h)
                .is_none_or(|p| now.saturating_sub(*p) >= self.t.ping_ms)
            {
                self.ping(&h);
            }
        }
    }

    // --- Requests -------------------------------------------------------------------------------

    fn start_request(&mut self, id: u64) {
        if let Some(reason) = self.unavailable() {
            let o = self.play_locally(reason);
            self.answer(id, o);
            return;
        }
        if self.passing.is_some() {
            self.pass_waiters.push(id);
            return;
        }
        if self.holds {
            let start = self.best(StartSource::Held);
            self.start_playing(start.as_ref());
            self.answer(id, Outcome::Play { start });
            return;
        }
        if !self.waiting.is_empty() {
            self.waiting.push(id);
            return;
        }
        // The state a take starts from: the last anchor known, re-stamped on this clock (§S12
        // "Whose clock").
        let now = self.now;
        let restamped = self
            .best(StartSource::Local)
            .map(|s| s.anchor.at_position(s.position_ms, now));
        self.take_state = restamped.map(|a| a.encode());
        self.supplied = self.take_state.clone();
        self.waiting.push(id);
        let state = self.take_state.clone().map(Bytes);
        if self.view.holder.is_none() {
            self.send(CellCommand::Take { state });
        } else {
            // `ask` first: it records the want; `take` then only gives it its state (the core
            // takes only when §S5 allows, and a pass that arrives wins).
            self.send(CellCommand::Ask);
            self.send(CellCommand::Take { state });
        }
        self.request_deadline = Some(now.saturating_add(self.t.request_timeout_ms));
    }
    /// Answer every request waiting for the holder.
    fn resolve(&mut self, outcome: Outcome) {
        // A request that ended by telling the application to play here: if this device becomes
        // holder anyway later, it publishes its own playback, and the other device pauses.
        if !self.waiting.is_empty() && matches!(outcome, Outcome::PlayLocally { .. }) {
            self.playing_locally = true;
        }
        if matches!(outcome, Outcome::Cancelled) {
            self.playing_locally = false;
        }
        self.request_deadline = None;
        for id in std::mem::take(&mut self.waiting) {
            self.answer(id, outcome.clone());
        }
    }
    fn play_locally(&self, reason: Unavailable) -> Outcome {
        Outcome::PlayLocally {
            reason,
            start: self.best(StartSource::Local),
        }
    }
    /// The best start this device knows: its own anchor when it holds the role or knows no
    /// other, else the cell's last anchor translated from its publisher's clock.
    fn best(&self, source: StartSource) -> Option<Start> {
        if self.holds || self.last_anchor.is_none() {
            if let Some(mine) = &self.local {
                return Some(self.make_start(mine.clone(), Some(self.me.clone()), source));
            }
        }
        if let Some(last) = &self.last_anchor {
            return Some(self.make_start(last.clone(), self.last_anchor_clock.clone(), source));
        }
        None
    }
    fn make_start(&self, anchor: Anchor, publisher: Option<MemberId>, source: StartSource) -> Start {
        let now = self.now;
        let clock = match publisher.as_deref() {
            Some(p) if p == self.me => Some(ClockOffset::LOCAL),
            Some(p) => self.offsets.get(p).map(|o| ClockOffset {
                offset_ms: o.offset,
                error_ms: wide(o.error),
                sample_age_ms: wide(now.saturating_sub(o.since)),
            }),
            None => None,
        };
        let projection =
            clock.map(|c| anchor.projected(wide(now), c, wide(self.t.maximum_projection_ms)));
        Start {
            source,
            position_ms: projection.map_or(anchor.position_ms(), |p| p.position_ms),
            anchor,
            publisher,
            projection,
        }
    }

    // --- The role -------------------------------------------------------------------------------

    fn on_event(&mut self, event: Event) {
        let now = self.now;
        match event {
            Event::BecameHolder { claim, snapshot, via } => {
                self.holder_lapsed = false;
                let anchor = Anchor::decode(&snapshot.0).ok();
                // Provenance, not equality: the state is this device's own only when it is the
                // state this device supplied (with its join or its take) and no other member's
                // state has replaced it since.
                let own_state = via != Via::Pass
                    && !snapshot.0.is_empty()
                    && self.supplied.as_deref() == Some(&snapshot.0[..]);
                self.supplied = None;
                let publisher = if via == Via::Pass {
                    claim.via.clone()
                } else if own_state {
                    Some(self.me.clone())
                } else {
                    self.last_anchor_clock.clone()
                };
                if let Some(a) = &anchor {
                    self.set_last(a.clone(), publisher.clone());
                }
                self.holds = true;
                self.clear_pass();
                self.take_state = None;
                if !self.waiting.is_empty() {
                    self.playing_locally = false;
                    let source = if via == Via::Pass {
                        StartSource::Passed {
                            from: claim.via.clone().unwrap_or_default(),
                        }
                    } else {
                        StartSource::Taken {
                            from: self.followed.clone(),
                        }
                    };
                    let start = anchor.map(|a| self.make_start(a, publisher, source));
                    self.start_playing(start.as_ref());
                    self.resolve(Outcome::Play { start });
                } else {
                    // Not asked for here: a restarted holder retaking, or a pass or take after
                    // the request ended. Only the application starts playback. A request that
                    // ended in `playLocally`, or a state that is this device's own anchor,
                    // publishes this device's anchor as it is; otherwise the received state is
                    // published paused at its position.
                    let was_playing_locally = std::mem::take(&mut self.playing_locally);
                    let mine = self.local.clone();
                    let own = mine.is_some() && (was_playing_locally || own_state);
                    if let (true, Some(m)) = (own, &mine) {
                        let a = m.restamped(now, ClockOffset::LOCAL, self.t.maximum_projection_ms);
                        self.publish(a);
                    } else if let Some(a) = anchor {
                        let s = self.make_start(a.clone(), publisher, StartSource::Local);
                        let paused = a.at_position(s.position_ms, now).with_playing(false);
                        self.local = Some(paused.clone());
                        self.publish(paused);
                    } else if let Some(m) = mine {
                        let paused = m.paused(now, self.t.maximum_projection_ms);
                        self.local = Some(paused.clone());
                        self.publish(paused);
                    }
                }
            }
            Event::Yielded { to } => {
                let other = self.member(&to.holder);
                let reason = if to.rank == 1 && to.via.as_deref() == Some(self.me.as_str()) {
                    PauseReason::Passed { to: other }
                } else {
                    PauseReason::Displaced { by: Some(other) }
                };
                self.lose_role(reason);
                self.clear_pass();
            }
            Event::HolderChanged { claim } => {
                self.holder_lapsed = false;
                if let Some(c) = claim {
                    if c.holder != self.me && self.followed.as_deref() != Some(c.holder.as_str()) {
                        self.followed = Some(c.holder.clone());
                        self.ping(&c.holder);
                    }
                }
            }
            Event::AskReceived { from } => {
                // A handover is under way: another asker is declined at once while this endpoint
                // still holds (nothing in 0.6 holds an ask open); the same asker again is the
                // same handover.
                if let Some(to) = self.passing.clone() {
                    if from != to && self.view.is_holder {
                        self.send(CellCommand::Decline { to: from });
                    }
                    return;
                }
                if !self.holds {
                    return;
                }
                // A failed handover to this asker: decline it at once, without a pause, until
                // its latch lifts. Any other asker is served, unless the table is full of unexpired
                // latches: then an asker not in it is declined the same way until a slot expires
                // (a latch is never evicted early).
                self.latches.retain(|_, (t, _)| now < *t);
                if !self.latches.contains_key(&from) && self.latches.len() >= MAX_TRACKED_MEMBERS {
                    self.send(CellCommand::Decline { to: from });
                    return;
                }
                match self.latches.get(&from) {
                    Some((until, _)) if now < *until => {
                        self.send(CellCommand::Decline { to: from });
                        return;
                    }
                    Some(_) => {
                        self.latches.remove(&from);
                    }
                    None => {}
                }
                // Every policy answers at once: nothing in 0.6 holds an ask open (§S12).
                match self.handoff {
                    HandoffPolicy::Never => self.send(CellCommand::Decline { to: from }),
                    HandoffPolicy::Automatic => self.pass_to(&from),
                }
            }
            Event::Declined { from } => {
                self.take_state = None;
                let by = self.member(&from);
                self.resolve(Outcome::Declined { by });
            }
            Event::Message { claim, payload, origin, id, .. } => {
                self.holder_lapsed = false;
                // The core ordered the pass's stopped anchor: now, and only now, the pass.
                if claim.holder == self.me && origin == self.me {
                    self.outstanding.retain(|(_, m, _)| *m != id);
                    if self.pass_publish.as_ref().is_some_and(|g| g.message == id) {
                        self.gate_opened();
                    }
                }
                if claim.holder != self.me {
                    self.supplied = None;
                }
                if let Ok(a) = Anchor::decode(&payload.0) {
                    self.set_last(a, Some(claim.holder.clone()));
                }
                if claim.holder != self.me && !self.offsets.contains_key(&claim.holder) {
                    self.ping(&claim.holder);
                }
            }
            Event::Snapshot { claim, seq, snapshot } => {
                self.holder_lapsed = false;
                if claim.holder != self.me || claim.rank == 1 {
                    self.supplied = None;
                }
                if let Ok(a) = Anchor::decode(&snapshot.0) {
                    // A passed claim's first state is the passer's stopped anchor, on the
                    // passer's clock (§S12 "Whose clock").
                    let publisher = if claim.rank == 1 && seq == 0 {
                        claim.via.clone().unwrap_or_else(|| claim.holder.clone())
                    } else {
                        claim.holder.clone()
                    };
                    self.set_last(a, Some(publisher));
                }
            }
            Event::PresenceChanged { member, payload } => {
                let known = matches!(self.labels.get(&member), Some(Some(_)));
                let label = payload
                    .and_then(|p| Presence::decode(&p.0).ok())
                    .map(|p| p.label().to_owned());
                let heard = label.is_some();
                let keep = self.view.holder.clone();
                bounded_insert(&mut self.labels, member, label, keep.as_deref());
                // A member heard for the first time may have joined after this device's last
                // presence: answer it once.
                if !known && heard {
                    self.send_presence();
                }
            }
            Event::HolderLapsed { .. } => self.holder_lapsed = true,
            Event::OffsetChanged { peer, offset, error } => {
                let same = self
                    .offsets
                    .get(&peer)
                    .is_some_and(|o| o.offset == offset && o.error == error);
                if !same {
                    let keep = self.view.holder.clone();
                    let o = Offset {
                        offset,
                        error,
                        since: now,
                    };
                    bounded_insert(&mut self.offsets, peer, o, keep.as_deref());
                }
            }
            Event::LatePass { from, snapshot, .. } | Event::Displaced { from, snapshot, .. } => {
                let anchor = Anchor::decode(&snapshot.0).ok();
                let from = self.member(&from);
                self.out.push(Effect::OtherState { anchor, from });
            }
            Event::Rejected { command, reason } => {
                // The event names no command: the core handles commands in order, so a refused
                // publish is the oldest of this device's publishes with no outcome yet. Only when
                // that is the stopped anchor's does the gate fail.
                if command == "publish" {
                    self.outstanding.retain(|(_, _, until)| now < *until);
                    let refused = self.outstanding.pop_front().map(|(c, _, _)| c);
                    let gate = self.pass_publish.as_ref().map(|g| g.command);
                    if gate.is_some() && (refused == gate || refused.is_none()) {
                        self.gate_failed(&reason);
                    }
                }
                if command == "pass" {
                    if let Some(to) = self.passing.clone() {
                        self.pass_refused(&to, &reason);
                    }
                }
                // The core refuses an ask or a take from a member that may not hold.
                if (command == "ask" || command == "take") && !self.waiting.is_empty() {
                    let why = if reason == "not-allowed" {
                        Unavailable::ReadOnly
                    } else {
                        Unavailable::CellFailed { reason }
                    };
                    let o = self.play_locally(why);
                    self.resolve(o);
                }
            }
            Event::Refused { .. } | Event::SubmitFailed { .. } => {}
        }
    }

    /// The pass of §S12: the role ends here and the player pauses, then the player is read,
    /// then the stopped anchor is published and passed.
    fn pass_to(&mut self, to: &str) {
        if !self.holds || self.passing.is_some() || !self.cell_open || self.failure.is_some() {
            return;
        }
        let paused_at = self.now;
        let last_update = self.local.clone().or_else(|| self.last_anchor.clone());
        if !self.provider && last_update.is_none() {
            // No stopped anchor can be formed: a pass always carries one, so there is no pass.
            // The ask is declined at once and this device keeps the role (it never paused).
            self.decline_unpassable(to, NO_STOPPED_ANCHOR, LatchClass::Provider);
            return;
        }
        self.passing = Some(to.to_owned());
        self.holds = false;
        let to_member = self.member(to);
        self.out.push(Effect::PausePlayer {
            reason: PauseReason::Passed { to: to_member },
        });
        self.begin_read(ReadPurpose::Pass(to.to_owned()), paused_at, last_update);
    }
    fn begin_read(&mut self, purpose: ReadPurpose, paused_at: u64, last_update: Option<Anchor>) {
        let id = if self.provider { bump(&mut self.next_read) } else { None };
        let r = PendingRead {
            id: id.unwrap_or(0),
            deadline: self.now.saturating_add(self.t.position_timeout_ms),
            purpose,
            paused_at,
            last_update,
        };
        // A spent reading counter reads nothing: the last update is used, as without a provider.
        if id.is_some() {
            self.out.push(Effect::ReadPosition {
                read: r.id,
                deadline_ms: r.deadline,
            });
            self.read = Some(r);
        } else {
            self.finish_read(r, Got::Fallback(Fallback::NoProvider));
        }
    }
    /// The stopped anchor: the player's reading, taken after the pause, or else the last update
    /// projected to the moment of the pause; then what it was for.
    fn finish_read(&mut self, r: PendingRead, got: Got) {
        let now = self.now;
        let (mut stopped, source) = match got {
            Got::Player(p) => {
                match Anchor::new(&p.episode, &p.show, p.position_ms, p.rate_permille, false, now) {
                    Ok(a) => (Some(a), PositionSource::Player),
                    Err(_) => (
                        None,
                        PositionSource::LastUpdate {
                            fallback: Fallback::InvalidReading,
                        },
                    ),
                }
            }
            Got::Fallback(fallback) => (None, PositionSource::LastUpdate { fallback }),
        };
        if stopped.is_none() {
            if let Some(u) = &r.last_update {
                let p = u.paused(r.paused_at, self.t.maximum_projection_ms);
                stopped = Some(p.at_position(p.position_ms(), now));
            }
        }
        self.last_stop = Some(source);
        if let Some(s) = &stopped {
            self.local = Some(s.clone());
        }
        match r.purpose {
            ReadPurpose::Pass(to) => {
                // Meanwhile the asker may have taken, or the cell ended: nothing to pass.
                if self.passing.as_deref() != Some(to.as_str())
                    || !self.cell_open
                    || self.failure.is_some()
                    || self.closed
                {
                    return;
                }
                // The authoritative view: the role is already gone, so the pass is abandoned.
                if !self.view.is_holder {
                    self.clear_pass();
                    return;
                }
                let Some(s) = stopped else {
                    // No stopped anchor: never an empty pass. Decline and keep the role, paused.
                    self.clear_pass();
                    self.holds = true;
                    self.decline_unpassable(&to, NO_STOPPED_ANCHOR, LatchClass::Provider);
                    return;
                };
                // The stopped anchor is published alone; the pass follows only once the core
                // reports it ordered (its `message` event).
                let snapshot = s.encode();
                match self.publish_tracked(s, true) {
                    Some((command, message)) => {
                        self.pass_publish = Some(StoppedGate {
                            command,
                            message,
                            snapshot,
                            deadline: now.saturating_add(self.t.gate_ms),
                        });
                    }
                    None => {
                        // Not issued (a spent counter): the machine has failed closed already.
                        self.clear_pass();
                    }
                }
            }
            ReadPurpose::Leave => {
                if self.closed {
                    return;
                }
                if let Some(s) = stopped {
                    self.publish(s);
                }
                self.send_leave();
            }
        }
    }
    /// The core ordered the stopped anchor: pass it, if this device still holds.
    fn gate_opened(&mut self) {
        let Some(g) = self.pass_publish.take() else {
            return;
        };
        let Some(to) = self.passing.clone() else {
            return;
        };
        if !self.cell_open || self.failure.is_some() || !self.view.is_holder {
            self.clear_pass();
            return;
        }
        self.send(CellCommand::Pass {
            to,
            snapshot: Bytes(g.snapshot),
        });
        self.send_presence();
    }
    /// The stopped anchor was not ordered (its command failed, the core refused it, or it was
    /// not seen in time): no pass; the ask is declined and this device keeps the role, paused.
    fn gate_failed(&mut self, reason: &str) {
        if self.pass_publish.take().is_none() {
            return;
        }
        let Some(to) = self.passing.clone() else {
            return;
        };
        self.clear_pass();
        if self.cell_open && self.failure.is_none() && self.view.is_holder {
            self.holds = true;
            self.decline_unpassable(&to, reason, LatchClass::Publish);
        }
    }
    /// An ask that cannot be passed: decline it (§S5), latch that asker, and report why.
    fn decline_unpassable(&mut self, to: &str, reason: &str, class: LatchClass) {
        self.send(CellCommand::Decline { to: to.to_owned() });
        let until = self.now.saturating_add(self.t.latch_ms);
        let now = self.now;
        self.latches.retain(|_, (t, _)| now < *t);
        // Never evict an unexpired latch: when the table is full, this asker is not added (and
        // any asker not in a full table is declined without a handover until a slot expires).
        if self.latches.contains_key(to) || self.latches.len() < MAX_TRACKED_MEMBERS {
            self.latches.insert(to.to_owned(), (until, class));
        }
        let to = self.member(to);
        self.out.push(Effect::PassFailed {
            to,
            reason: reason.to_owned(),
        });
    }
    fn pass_refused(&mut self, to: &str, reason: &str) {
        self.clear_pass();
        if self.view.is_holder && self.failure.is_none() {
            self.holds = true;
            let to = self.member(to);
            self.out.push(Effect::PassFailed {
                to,
                reason: reason.to_owned(),
            });
        }
    }
    /// The pass in flight settled (it took effect, was refused or was abandoned).
    fn clear_pass(&mut self) {
        self.pass_publish = None;
        if matches!(self.read.as_ref().map(|r| &r.purpose), Some(ReadPurpose::Pass(_))) {
            self.read = None;
        }
        if self.passing.take().is_some() && !self.pass_waiters.is_empty() {
            self.settle_waiters = true;
        }
    }
    /// Once per loss of the role: the player pauses.
    fn lose_role(&mut self, reason: PauseReason) {
        if !self.holds {
            return;
        }
        self.holds = false;
        if let Some(mine) = self.local.clone().filter(Anchor::playing) {
            self.local = Some(mine.paused(self.now, self.t.maximum_projection_ms));
        }
        self.out.push(Effect::PausePlayer { reason });
        self.send_presence();
    }
    /// This device starts playing as holder from `start`: published as playing there.
    fn start_playing(&mut self, start: Option<&Start>) {
        let Some(s) = start else { return };
        let a = s.anchor.at_position(s.position_ms, self.now).with_playing(true);
        self.local = Some(a.clone());
        if self.holds {
            self.publish(a);
        }
        self.send_presence();
    }
    /// What leaving and closing share, once: a pass under way is abandoned, the role ends here
    /// (one pause), and waiting requests answer.
    fn end(&mut self) {
        self.clear_pass();
        self.lose_role(PauseReason::Ended);
        let o = self.play_locally(Unavailable::Closed);
        self.resolve(o);
    }
    fn do_close(&mut self) {
        if self.closed {
            return;
        }
        self.end();
        self.closed = true;
        self.read = None;
        self.request_deadline = None;
        self.out.push(Effect::CloseCell);
        self.cell_open = false;
    }

    // --- Sending --------------------------------------------------------------------------------

    fn publish(&mut self, anchor: Anchor) {
        let _ = self.publish_tracked(anchor, false);
    }
    /// Publish an anchor; a pass's `stopped` anchor has its result tracked. Returns the
    /// command ID.
    fn publish_tracked(&mut self, anchor: Anchor, stopped: bool) -> Option<(u64, Id)> {
        if !self.cell_open || self.failure.is_some() {
            return None;
        }
        let Some(id) = self.next_id() else {
            self.exhausted();
            return None;
        };
        let command = CellCommand::Publish {
            id,
            payload: Bytes(anchor.encode()),
        };
        let track = stopped.then_some(Tracked::StoppedPublish);
        let issued = self.push_cell(command, track)?;
        self.outstanding
            .push_back((issued, id, self.now.saturating_add(self.t.gate_ms)));
        while self.outstanding.len() > MAX_OUTSTANDING {
            self.outstanding.pop_front();
        }
        self.last_published = Some(self.now);
        let me = self.me.clone();
        self.set_last(anchor, Some(me));
        Some((issued, id))
    }
    fn send_presence(&mut self) {
        if !self.cell_open || self.failure.is_some() {
            return;
        }
        let playing = self.holds && self.local.as_ref().is_some_and(Anchor::playing);
        let Ok(p) = Presence::new(&self.label, playing) else {
            return;
        };
        self.send(CellCommand::Presence {
            payload: Bytes(p.encode()),
        });
        self.last_presence = Some(self.now);
    }
    fn ping(&mut self, to: &str) {
        if !self.cell_open || self.failure.is_some() {
            return;
        }
        self.send(CellCommand::Ping { to: to.to_owned() });
        let keep = self.view.holder.clone();
        bounded_insert(&mut self.last_ping, to.to_owned(), self.now, keep.as_deref());
    }
    fn send_leave(&mut self) {
        if self.cell_open {
            let _ = self.push_cell(CellCommand::Leave, None);
        }
    }
    /// Issue a command now, after every earlier one.
    fn send(&mut self, command: CellCommand) {
        if !self.cell_open || self.failure.is_some() {
            return;
        }
        let _ = self.push_cell(command, None);
    }
    /// Issue a command under a new ID (`tracked` overrides how its result is kept). A spent
    /// command counter issues nothing and fails the machine closed.
    fn push_cell(&mut self, command: CellCommand, tracked: Option<Tracked>) -> Option<u64> {
        let Some(id) = bump(&mut self.next_command) else {
            self.exhausted();
            return None;
        };
        let tracked = tracked.or(match command {
            CellCommand::Ask => Some(Tracked::Ask),
            CellCommand::Take { .. } => Some(Tracked::Take),
            CellCommand::Pass { .. } => Some(Tracked::Pass),
            CellCommand::Leave => Some(Tracked::Leave),
            _ => None,
        });
        if let Some(k) = tracked {
            self.tracked.push_back((id, k));
            // Forget the oldest results first, but never a handover's.
            while self.tracked.len() > MAX_TRACKED {
                match self
                    .tracked
                    .iter()
                    .position(|(_, k)| !matches!(k, Tracked::StoppedPublish | Tracked::Leave))
                {
                    Some(i) => {
                        self.tracked.remove(i);
                    }
                    None => {
                        self.tracked.pop_front();
                    }
                }
            }
        }
        self.out.push(Effect::Cell { id, command });
        Some(id)
    }
}
