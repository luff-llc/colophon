//! The sans-IO reading-now state machine: the role and policy logic a reading application needs
//! on top of the session endpoint, written once. It follows the now-playing machine rule for
//! rule where the two cells agree (`docs/reading-now-cell.md` §3) and is smaller where a place in
//! a book differs from a position in audio: no clock, no projection and no reading of a player.
use super::anchor::{Anchor, Presence};
use super::place::{Ctx, Keeper};
use super::types::*;
use super::{MAXIMUM_INTEGER, MINIMUM_PUBLISH_INTERVAL_MS, MINIMUM_WRITE_INTERVAL_MS};
use crate::v06::now_playing::{
    valid_text, Availability, CellCommand, CellOpened, CellView, CodingError, HandoffPolicy, Member,
    OpenFailure, PauseReason, Unavailable,
};
use crate::v06::session::{Bytes, Event, Fold, Id, MemberId, Policy, TakeRule, Via};
use std::collections::{BTreeMap, VecDeque};

/// The timings the machine derives from the cell policy and the options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Timings {
    presence_ms: u64,
    request_timeout_ms: u64,
    /// How long a failed handover declines further asks without a step back.
    latch_ms: u64,
    /// How long the stopped anchor's publish may take to be seen ordered.
    gate_ms: u64,
    /// The least time between two published anchors of one book while reading.
    publish_ms: u64,
    /// The longest a moved place stays unwritten.
    write_ms: u64,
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
    /// No stopped anchor could be formed (nothing reported, nothing received): an update or the
    /// cooldown lifts it.
    Place,
    /// The stopped anchor's publish failed, was refused or was not confirmed: only the cooldown
    /// lifts it.
    Publish,
}
/// At most this many of this device's publishes are remembered while their outcome is unknown.
const MAX_OUTSTANDING: usize = 64;

/// Commands whose failure the machine acts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tracked {
    Ask,
    Take,
    Pass,
    Leave,
    /// The stopped anchor of a pass: the pass is issued only once it is seen ordered.
    StoppedPublish,
}
/// At most this many command IDs are remembered for `command_result`.
const MAX_TRACKED: usize = 64;
/// At most this many requests wait at once (for the holder or for a pass); a request beyond them
/// is answered `readLocally` (`tooManyRequests`) at once.
pub const MAX_WAITING_REQUESTS: usize = 16;
/// At most this many members are tracked for labels and latches; beyond it the oldest label that
/// is not the holder's is dropped.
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

/// One device's view of `reading.books/reading-now`: who reads, which book and where, and what
/// this device must do.
///
/// It owns what the cell leaves to the application: when to publish an anchor, what the holder
/// does with an ask, the pass (step back, publish the stopped place, pass it), the resolution of
/// each request, the restart and late-pass rules, presence, and when a place is written durably.
/// It decides nothing the session core decides (who holds, when a take is allowed): it reads
/// that from the endpoint's events and view, which the adapter delivers, and sends commands,
/// which the adapter carries to the cell.
///
/// Sans-IO and deterministic: every call takes the host's monotonic clock and returns the
/// effects to carry out, in order; [`ReadingNow::next_deadline`] says when to call
/// [`ReadingNow::tick`]. A clock earlier than the last one given is taken as the last one.
#[derive(Clone, Debug)]
pub struct ReadingNow {
    me: MemberId,
    label: String,
    t: Timings,
    handoff: HandoffPolicy,
    id_seed: [u8; 16],
    next_publish: u64,
    next_command: u64,
    next_request: u64,
    now: u64,

    cell_open: bool,
    /// The cell has been opened at least once, so `view` says what this member may do.
    ever_opened: bool,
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
    /// without a step back, until the latch lifts. Other askers are served.
    latches: BTreeMap<MemberId, (u64, LatchClass)>,
    /// This device's publishes whose outcome is not known yet, in issue order: their command
    /// ID, message id and when they are forgotten. The core handles commands in order, so a
    /// refused publish is the oldest of them.
    outstanding: VecDeque<(u64, Id, u64)>,
    /// Requests waiting for the holder, in the order they were made, each with its own intent.
    /// The latest one's intent decides where this device opens; a cancelled or refused request
    /// never changes another's.
    waiting: Vec<(u64, Intent)>,
    /// Requests made while a pass was in flight, waiting for it to settle.
    pass_waiters: Vec<(u64, Intent)>,
    /// The pass settled during this call: start its waiters at the end of the call.
    settle_waiters: bool,
    request_deadline: Option<u64>,
    /// The last request ended in `readLocally` while its ask was pending in the core.
    reading_locally: bool,
    /// The state given with this device's pending take, and whether it was supplied for a
    /// `here` request.
    take_state: Option<Vec<u8>>,
    take_here: bool,
    /// The state bytes this device itself supplied to the core (with its join or its take),
    /// until the core reports another member's state; and whether those bytes were this
    /// device's own place (not the cell's last anchor, which a `continue` take supplies).
    /// Together they make a state "its own".
    supplied: Option<Vec<u8>>,
    supplied_own: bool,

    /// This device's place, whose it is and what is written of it. Private to its own type:
    /// the machine cannot replace it, or end its write deadline, without the rule running first.
    place: Keeper,
    last_anchor: Option<Anchor>,
    /// The member that published `last_anchor`.
    last_anchor_from: Option<MemberId>,
    holder_lapsed: bool,
    /// The last other member seen holding.
    followed: Option<MemberId>,
    labels: BTreeMap<MemberId, Option<String>>,
    last_published: Option<u64>,
    /// A place reported since the last publish waits for the publish interval.
    pending_publish: bool,
    last_presence: Option<u64>,
    tracked: VecDeque<(u64, Tracked)>,
    /// The state as last reported (for `StateChanged`).
    published: State,
    out: Vec<Effect>,
}

impl ReadingNow {
    /// A machine for member `me` of a cell under `policy` (the same policy the endpoint uses).
    /// The policy must be the one the cell declares (`fold` `latest`, `take` `free`): 0.6 has
    /// no cell registry, so the machine refuses any other. `id_seed` is 16 random bytes, new for
    /// each process start: the ids of published messages are derived from it.
    pub fn new(me: &str, policy: &Policy, options: Options, id_seed: [u8; 16]) -> Result<Self, OptionsError> {
        if me.is_empty() {
            return Err(OptionsError::Member);
        }
        if !valid_text(&options.label) {
            return Err(OptionsError::Label);
        }
        if policy.fold != Fold::Latest || policy.take != TakeRule::Free {
            return Err(OptionsError::Policy);
        }
        // The cadences are the cell's: an application may slow them, not quicken them.
        if options.publish_interval_ms.is_some_and(|v| v < MINIMUM_PUBLISH_INTERVAL_MS)
            || options.write_interval_ms.is_some_and(|v| v < MINIMUM_WRITE_INTERVAL_MS)
        {
            return Err(OptionsError::Interval);
        }
        let positive = |v: u64, d: u64| if v == 0 { d } else { v };
        let holder_timeout = positive(policy.holder_timeout_ms, 15_000);
        let ask_timeout = positive(policy.ask_timeout_ms, 1_500);
        let presence_timeout = positive(policy.presence_timeout_ms, 15_000);
        let t = Timings {
            presence_ms: (presence_timeout / 3).max(1_000),
            request_timeout_ms: options
                .request_timeout_ms
                .unwrap_or_else(|| holder_timeout.saturating_add(ask_timeout.saturating_mul(2)))
                .clamp(1, MAXIMUM_INTEGER),
            latch_ms: holder_timeout,
            gate_ms: ask_timeout,
            publish_ms: options
                .publish_interval_ms
                .unwrap_or(MINIMUM_PUBLISH_INTERVAL_MS)
                .min(60_000),
            write_ms: options
                .write_interval_ms
                .unwrap_or(MINIMUM_WRITE_INTERVAL_MS)
                .min(MAXIMUM_INTEGER),
        };
        let place = Keeper::restore(options.restored_anchor, options.recorded_anchor, t.write_ms);
        let mut m = Self {
            me: me.to_owned(),
            label: options.label,
            t,
            handoff: options.handoff_policy,
            id_seed,
            next_publish: 0,
            next_command: 1,
            next_request: 1,
            now: 0,
            cell_open: false,
            ever_opened: false,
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
            waiting: Vec::new(),
            pass_waiters: Vec::new(),
            settle_waiters: false,
            request_deadline: None,
            reading_locally: false,
            take_state: None,
            take_here: false,
            supplied: None,
            supplied_own: false,
            place,
            last_anchor: None,
            last_anchor_from: None,
            holder_lapsed: false,
            followed: None,
            labels: BTreeMap::new(),
            last_published: None,
            pending_publish: false,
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
                writes_passive_position: true,
            },
            out: Vec::new(),
        };
        let writer = m.writes_passive(None);
        m.set_writer(writer);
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
        self.place.anchor().map(Anchor::encode)
    }
    /// Whether this device writes passive `position` records for `book` now: the holder, a
    /// device that could hold but cannot reach the others, or any writer when the cell's anchor
    /// names another book. A member that may not write records never does.
    pub fn writes_passive_position(&self, book: &str) -> bool {
        self.writes_passive(Some(book))
    }
    /// When to call [`ReadingNow::tick`] next (monotonic ms), if ever. A call before it is
    /// harmless.
    pub fn next_deadline(&self) -> Option<u64> {
        if self.closed {
            return None;
        }
        let now = self.now;
        let mut due: Option<u64> = None;
        let mut at = |t: u64| due = Some(due.map_or(t, |d| d.min(t)));
        if let Some(g) = &self.pass_publish {
            at(g.deadline);
        }
        if let (Some(d), false) = (self.request_deadline, self.waiting.is_empty()) {
            at(d);
        }
        if let Some(w) = self.place.due().filter(|_| self.may_write_records()) {
            at(w);
        }
        if self.housekeeping_runs() {
            at(self.last_presence.map_or(now, |p| p.saturating_add(self.t.presence_ms)));
            if self.publishes_pending() {
                at(self
                    .last_published
                    .map_or(now, |p| p.saturating_add(self.t.publish_ms)));
            }
        }
        due
    }
    /// Whether the cell may be opened again ([`ReadingNow::opened`] after a failure or a failed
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
        self.ever_opened = true;
        self.failure = None;
        self.view = cell.view;
        // The adapter joined with `join_state`: that state is this device's own.
        self.supplied = self.join_state();
        self.supplied_own = true;
        // A device restarting as the holder of its persisted claim holds the role from the start
        // (§S6): if it has yielded already, it is told to step back.
        let restored = cell
            .persisted
            .as_ref()
            .is_some_and(|p| !p.released && p.claim.holder == self.me);
        self.holds = restored || self.view.is_holder;
        if self.holds && !self.view.is_holder {
            let by = self.view.holder.clone().map(|h| self.member(&h));
            self.lose_role(PauseReason::Displaced { by });
        }
        // The state right after a join with this device's own anchor is that anchor: it says
        // nothing of the cell's place. Any other state was received.
        let own = cell.state.is_some() && cell.state == self.supplied && self.followed_holder().is_none();
        if let Some(a) = cell.state.filter(|_| !own).and_then(|s| Anchor::decode(&s).ok()) {
            self.set_last(a, self.view.holder.clone());
        }
        if let Some(h) = self.followed_holder().map(str::to_owned) {
            self.followed = Some(h);
        }
        self.send_presence();
        self.finish()
    }
    /// The cell could not be opened. Local reading goes on; [`ReadingNow::can_retry`].
    pub fn open_failed(&mut self, why: OpenFailure, now: u64) -> Vec<Effect> {
        self.enter(now);
        if !self.closed {
            self.cell_open = false;
            self.failure = Some(match why {
                OpenFailure::NotEntitled => Unavailable::NotEntitled,
                OpenFailure::CouldNotJoin(detail) => Unavailable::CouldNotJoin { detail },
            });
        }
        self.finish()
    }
    /// The cell host failed (`superseded` by another instance of the application, or its store
    /// or rebuild failed). A holder steps back; waiting requests read locally.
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
            let o = self.waiting_read_locally(Unavailable::CellFailed {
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
            self.view = view;
            // The authoritative view says the role is gone: a pass in flight is abandoned (its
            // step back was already given; nothing more is sent for it).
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
                    let o = self.waiting_read_locally(Unavailable::CellFailed {
                        reason: reason.to_owned(),
                    });
                    self.resolve(o);
                }
                _ => {}
            }
        }
        self.finish()
    }
    /// The carrier is live or not. While it is down, handoff is unavailable and nobody steps
    /// back.
    pub fn stream(&mut self, live: bool, now: u64) -> Vec<Effect> {
        self.enter(now);
        if !self.closed {
            self.stream_live = live;
            if !live && !self.waiting.is_empty() {
                let o = self.waiting_read_locally(Unavailable::StreamDown);
                self.resolve(o);
            }
            if live {
                self.send_presence();
            }
        }
        self.finish()
    }

    // --- The application ------------------------------------------------------------------------

    /// This device's place changed: a book opened or closed, a page turned, a jump, or a page
    /// mirrored from the holder. The holder publishes it (at once for another book or a change
    /// of `reading`, else at most once per publish interval); any other device only keeps it.
    /// Never blocked; a value outside the anchor's format is refused and changes nothing.
    pub fn update(&mut self, place: &Place, now: u64) -> Result<Vec<Effect>, CodingError> {
        let anchor = Anchor::new(
            &place.book,
            place.progress,
            place.page,
            place.locator.as_deref(),
            place.reading,
        )?;
        self.enter(now);
        // The place is this device's own unless it only mirrors what the cell holds from another
        // member; the same place reported again is whose it was.
        let before = self.place.anchor().cloned();
        let same = before.as_ref().is_some_and(|l| l.same_place(&anchor));
        let mirrored = !same
            && !self.holds
            && self.last_anchor_from.as_deref().is_some_and(|f| f != self.me)
            && self.last_anchor.as_ref().is_some_and(|a| a.same_place(&anchor));
        if mirrored {
            // Showing the holder's page replaces this device's place with the cell's: under the
            // rule, a place of its own that is unwritten is written first.
            self.mirror_place(anchor.clone());
        } else {
            self.place.reached(anchor.clone(), self.now);
        }
        // A new report lifts the latches of a missing stopped anchor, not of a failed publish.
        self.latches.retain(|_, (_, class)| *class != LatchClass::Place);
        let moved_on = before
            .as_ref()
            .is_none_or(|b| b.book() != anchor.book() || b.reading() != anchor.reading());
        // A page reached while the stopped anchor of a pass is not yet ordered still belongs to
        // the handover: the stopped anchor is published again at that place, and the pass waits
        // for this one. After the pass is issued the place stays this device's own to write.
        if !same && self.passing.is_some() && self.pass_publish.is_some() && self.view.is_holder {
            self.restop(anchor.with_reading(false));
        }
        if self.holds && self.passing.is_none() {
            let due = self
                .last_published
                .is_none_or(|p| self.now.saturating_sub(p) >= self.t.publish_ms);
            if moved_on || due {
                self.publish(anchor.clone());
            } else {
                self.pending_publish = true;
            }
        }
        if before.as_ref().map(Anchor::reading) != Some(anchor.reading()) {
            self.send_presence();
        }
        // Closing the book is a stop: the place is written now.
        if !anchor.reading() {
            self.keep_place();
        }
        Ok(self.finish())
    }
    /// The person navigated here: opened a book ([`Intent::Continue`]) or is reading at this
    /// device's reported place ([`Intent::Here`]). Returns the request's ID; its outcome arrives
    /// as [`Effect::Resolved`] (in these effects when it is known at once).
    pub fn request_reading(&mut self, intent: Intent, now: u64) -> (Option<u64>, Vec<Effect>) {
        self.enter(now);
        let Some(id) = bump(&mut self.next_request) else {
            // The request counter is spent: the request gets no ID and is answered at once.
            let outcome = self.read_locally(Unavailable::Exhausted, intent);
            self.out.push(Effect::RequestRefused { outcome });
            return (None, self.finish());
        };
        if self.waiting.len() + self.pass_waiters.len() >= MAX_WAITING_REQUESTS {
            let o = self.read_locally(Unavailable::TooManyRequests, intent);
            self.answer(id, o);
        } else if self.passing.is_some() && !self.closed && !self.leaving {
            // A pass in flight: this device stepped back but its core may still hold. The
            // request waits for the pass to settle, whatever else is unavailable meanwhile (the
            // pass decides whether this device still holds anything), and never asks this device
            // itself.
            self.pass_waiters.push((id, intent));
        } else if let Some(reason) = self.unavailable() {
            let o = self.read_locally(reason, intent);
            self.answer(id, o);
        } else {
            self.start_request(id, intent);
        }
        (Some(id), self.finish())
    }
    /// Stop waiting: `Some(id)` answers that request `cancelled`, `None` every waiting one. An
    /// ask cannot be withdrawn: a pass that still arrives makes this device holder.
    pub fn cancel_request(&mut self, request: Option<u64>, now: u64) -> Vec<Effect> {
        self.enter(now);
        match request {
            None => {
                for (id, _) in std::mem::take(&mut self.pass_waiters) {
                    self.answer(id, Outcome::Cancelled);
                }
                self.resolve(Outcome::Cancelled);
            }
            Some(id) => {
                if let Some(i) = self.pass_waiters.iter().position(|(w, _)| *w == id) {
                    self.pass_waiters.remove(i);
                    self.answer(id, Outcome::Cancelled);
                } else if let Some(i) = self.waiting.iter().position(|(w, _)| *w == id) {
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
    /// The application leaves the foreground or is about to be suspended: a place this device
    /// reached and has not written is written now.
    pub fn flush(&mut self, now: u64) -> Vec<Effect> {
        self.enter(now);
        if !self.closed {
            self.keep_place();
        }
        self.finish()
    }
    /// How the write a [`Effect::WritePosition`] asked for ended. Report every one. Only a write
    /// that was `done` makes its place the written one; a failed one leaves the place unwritten,
    /// and it is asked for again after 30 s or at the next stop.
    pub fn position_written(&mut self, write: u64, done: bool, now: u64) -> Vec<Effect> {
        self.enter(now);
        let at = self.now;
        self.place.acknowledged(write, done, at);
        self.finish()
    }
    /// Change what this device does with an ask.
    pub fn set_handoff_policy(&mut self, policy: HandoffPolicy) {
        self.handoff = policy;
    }
    /// Run what is due: the gate's deadline, the request deadline, a due write, presence and a
    /// place waiting for the publish interval. Call it at [`ReadingNow::next_deadline`]; calling
    /// it at any other time only runs what is overdue.
    pub fn tick(&mut self, now: u64) -> Vec<Effect> {
        self.enter(now);
        if !self.closed {
            self.run_due();
        }
        self.finish()
    }
    /// Give the role up and leave: a holder steps back first and every waiting request answers;
    /// then the stopped anchor is published; then the cell's `leave`. When that command has
    /// finished (`command_result`), the machine closes.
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
        self.end();
        if was_holder {
            if let Some(stopped) = self.place.anchor().cloned() {
                self.publish(stopped);
            }
        }
        self.send_leave();
        self.finish()
    }
    /// Stop at once, as a process that ends would: a holder steps back, every waiting request
    /// answers `readLocally` (`closed`), and the cell host is closed. The stored claim is what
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
            // They go on together: as for any requests waiting together, the latest one's
            // intent decides, and all are answered alike.
            let group = std::mem::take(&mut self.pass_waiters);
            self.start_requests(group);
        }
        // Leaving the passive writer's part is a stop: the place is written first (the keeper
        // does it). The write deadline is the keeper's too, derived from the place.
        let writer = !self.closed && self.writes_passive(None);
        self.set_writer(writer);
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
            writes_passive_position: self.writes_passive(None),
            availability,
            holder,
            is_holder: self.holds,
            gated: self.holds && self.cell_open && self.view.gated,
            holder_lapsed: self.holder_lapsed,
            last_anchor: self.last_anchor.clone(),
            local_anchor: self.place.anchor().cloned(),
            requesting: !self.waiting.is_empty() || !self.pass_waiters.is_empty(),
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
    /// Whether this member may write records at all, as far as the machine knows.
    fn may_write_records(&self) -> bool {
        if matches!(self.failure, Some(Unavailable::NotEntitled)) {
            return false;
        }
        !self.ever_opened || (self.view.entitled && self.view.can_write)
    }
    /// The passive writer rule, for `book` or for the book of this device's own place.
    fn writes_passive(&self, book: Option<&str>) -> bool {
        if !self.may_write_records() {
            return false;
        }
        if self.holds || self.unavailable().is_some() {
            return true;
        }
        let book = book.or_else(|| self.place.anchor().map(Anchor::book));
        match (book, &self.last_anchor) {
            (Some(b), Some(a)) => a.book() != b,
            // Nothing is known of the cell's place, or this device has none: nobody else is the
            // writer of it.
            (Some(_), None) => true,
            (None, _) => false,
        }
    }
    /// The rule, **a place this device reached is never dropped or overwritten while it is
    /// unwritten**, lives in [`Keeper`]: these are the machine's only ways to it. Until the
    /// cell has been opened the machine does not know whether this member may write records,
    /// and assumes it may: a write the account then refuses is not an error.
    fn keep_place(&mut self) {
        let (now, may_write) = (self.now, self.may_write_records());
        self.place.keep(Ctx { now, may_write, out: &mut self.out });
    }
    /// This device opens at a place it received.
    fn receive_place(&mut self, received: Anchor) {
        let (now, may_write) = (self.now, self.may_write_records());
        self.place.received(received, Ctx { now, may_write, out: &mut self.out });
    }
    /// This device shows the holder's page.
    fn mirror_place(&mut self, mirrored: Anchor) {
        let (now, may_write) = (self.now, self.may_write_records());
        self.place.mirrored(mirrored, Ctx { now, may_write, out: &mut self.out });
    }
    fn set_writer(&mut self, writer: bool) {
        let (now, may_write) = (self.now, self.may_write_records());
        self.place.set_writer(writer, Ctx { now, may_write, out: &mut self.out });
    }
    fn housekeeping_runs(&self) -> bool {
        self.cell_open && self.failure.is_none() && !self.closed
    }
    fn publishes_pending(&self) -> bool {
        self.pending_publish && self.holds && self.passing.is_none()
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
        self.last_anchor_from = publisher;
    }
    fn answer(&mut self, request: u64, outcome: Outcome) {
        self.out.push(Effect::Resolved { request, outcome });
    }
    /// A message id never used before by this machine, or none once the counter is spent.
    fn next_id(&mut self) -> Option<Id> {
        use sha2::{Digest, Sha256};
        let n = bump(&mut self.next_publish)?;
        let mut h = Sha256::new();
        h.update(b"colophon/reading-now-id\n");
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
        let o = self.waiting_read_locally(Unavailable::CellFailed { reason });
        self.resolve(o);
    }
    /// Test support: start every counter at `next`, to reach exhaustion.
    #[doc(hidden)]
    pub fn set_counters_for_tests(&mut self, next: u64) {
        self.next_publish = next;
        self.next_command = next;
        self.next_request = next;
    }

    fn run_due(&mut self) {
        let now = self.now;
        if self.pass_publish.as_ref().is_some_and(|g| now >= g.deadline) {
            self.gate_failed(PUBLISH_UNCONFIRMED);
        }
        if self.request_deadline.is_some_and(|d| now >= d) {
            self.request_deadline = None;
            if !self.waiting.is_empty() {
                let o = self.waiting_read_locally(Unavailable::NoAnswer);
                self.resolve(o);
            }
        }
        if self.may_write_records() {
            self.place.tick(Ctx { now, may_write: true, out: &mut self.out });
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
        if self.publishes_pending()
            && self
                .last_published
                .is_none_or(|p| now.saturating_sub(p) >= self.t.publish_ms)
        {
            if let Some(mine) = self.place.anchor().cloned() {
                self.publish(mine);
            }
        }
    }

    // --- Requests -------------------------------------------------------------------------------

    fn start_request(&mut self, id: u64, intent: Intent) {
        self.start_requests(vec![(id, intent)]);
    }
    /// Start requests that go on together (one new request, or those that waited for a pass to
    /// settle). The latest one's intent decides for all of them, whatever happens next.
    fn start_requests(&mut self, group: Vec<(u64, Intent)>) {
        let Some(intent) = group.last().map(|(_, i)| *i) else {
            return;
        };
        if let Some(reason) = self.unavailable() {
            let o = self.read_locally(reason, intent);
            for (id, _) in group {
                self.answer(id, o.clone());
            }
            return;
        }
        if self.passing.is_some() {
            self.pass_waiters.extend(group);
            return;
        }
        if self.holds {
            let start = self.best(StartSource::Held);
            self.start_reading(start.as_ref());
            for (id, _) in group {
                self.answer(id, Outcome::Read { start: start.clone() });
            }
            return;
        }
        if !self.waiting.is_empty() {
            self.waiting.extend(group);
            return;
        }
        // The state a take starts from: this device's own place when it asks for it, else the
        // last anchor known, as it is.
        let here = intent == Intent::Here && self.place.anchor().is_some();
        let from = if here { self.own(StartSource::Here) } else { self.best(StartSource::Local) };
        self.take_here = here;
        self.supplied_own = from.as_ref().is_some_and(|s| s.publisher.as_deref() == Some(self.me.as_str()));
        self.take_state = from.map(|s| s.anchor.encode());
        self.supplied = self.take_state.clone();
        self.waiting.extend(group);
        let state = self.take_state.clone().map(Bytes);
        if self.view.holder.is_none() {
            self.send(CellCommand::Take { state });
        } else {
            // `ask` first: it records the want; `take` then only gives it its state (the core
            // takes only when §S5 allows, and a pass that arrives wins).
            self.send(CellCommand::Ask);
            self.send(CellCommand::Take { state });
        }
        self.request_deadline = Some(self.now.saturating_add(self.t.request_timeout_ms));
    }
    /// Answer every request waiting for the holder.
    fn resolve(&mut self, outcome: Outcome) {
        // A request that ended by telling the application to read here: if this device becomes
        // holder anyway later, it publishes its own place.
        if !self.waiting.is_empty() && matches!(outcome, Outcome::ReadLocally { .. }) {
            self.reading_locally = true;
        }
        if matches!(outcome, Outcome::Cancelled) {
            self.reading_locally = false;
        }
        self.request_deadline = None;
        for (id, _) in std::mem::take(&mut self.waiting) {
            self.answer(id, outcome.clone());
        }
    }
    /// The intent that decides where this device opens: the latest waiting request's.
    fn waiting_intent(&self) -> Intent {
        self.waiting.last().map_or(Intent::Continue, |(_, i)| *i)
    }
    /// Reading here because handoff is unavailable: this device's own place for `here`, else
    /// its best knowledge. Nothing is replaced, so nothing needs writing first.
    fn read_locally(&self, reason: Unavailable, intent: Intent) -> Outcome {
        let here = intent == Intent::Here && self.place.anchor().is_some();
        let start = if here { self.own(StartSource::Here) } else { self.best(StartSource::Local) };
        Outcome::ReadLocally { reason, start }
    }
    /// The same, for every request waiting for the holder.
    fn waiting_read_locally(&self, reason: Unavailable) -> Outcome {
        self.read_locally(reason, self.waiting_intent())
    }
    /// This device's own place as a start.
    fn own(&self, source: StartSource) -> Option<Start> {
        let last_known = !self.holds && source != StartSource::Here;
        self.place.anchor().cloned().map(|anchor| Start {
            source,
            anchor,
            publisher: Some(self.me.clone()),
            last_known,
        })
    }
    /// The best start this device knows: its own place when it holds the role or knows no
    /// other, else the cell's last anchor.
    fn best(&self, source: StartSource) -> Option<Start> {
        if self.holds || self.last_anchor.is_none() {
            if let Some(s) = self.own(source.clone()) {
                return Some(s);
            }
        }
        self.last_anchor.clone().map(|anchor| Start {
            source,
            anchor,
            publisher: self.last_anchor_from.clone(),
            last_known: false,
        })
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
                // A take supplied with the cell's last anchor (for `continue`) comes back as the
                // same bytes, and is still another member's state.
                let supplied_back = via != Via::Pass
                    && !snapshot.0.is_empty()
                    && self.supplied.as_deref() == Some(&snapshot.0[..]);
                let own_state = supplied_back && std::mem::take(&mut self.supplied_own);
                self.supplied = None;
                // What the cell held before, for a device that keeps its own place.
                let prior = self.last_anchor.clone().zip(self.last_anchor_from.clone());
                // A start at this device's own supplied place is its last known place.
                let last_known = own_state;
                let publisher = if via == Via::Pass {
                    claim.via.clone()
                } else if own_state {
                    Some(self.me.clone())
                } else {
                    self.last_anchor_from.clone()
                };
                if let Some(a) = &anchor {
                    self.set_last(a.clone(), publisher.clone());
                }
                // A holder that the core makes holder again (it renewed its claim) goes on from
                // its own place.
                let was_holder = std::mem::replace(&mut self.holds, true);
                self.clear_pass();
                self.take_state = None;
                // The place of another member that this device does not open at.
                let received = if own_state { prior.clone() } else { anchor.clone().zip(publisher.clone()) };
                let took_here = std::mem::take(&mut self.take_here);
                if !self.waiting.is_empty() {
                    self.reading_locally = false;
                    // The latest waiting request's intent decides the place; every waiting
                    // request is answered with that one outcome.
                    let here = self.waiting_intent() == Intent::Here;
                    let start = match (here, self.own(StartSource::Here)) {
                        (true, Some(mine)) => {
                            self.offer(received, &mine.anchor);
                            Some(mine)
                        }
                        _ => {
                            let source = if via == Via::Pass {
                                StartSource::Passed {
                                    from: claim.via.clone().unwrap_or_default(),
                                }
                            } else {
                                StartSource::Taken {
                                    from: self.followed.clone(),
                                }
                            };
                            // To continue is to open where the account is. A take this device
                            // supplied with its own place (for an earlier `here` request) opens
                            // at the last anchor it knew of the cell, when it knew one.
                            let (place, publisher, last_known) = match (own_state && took_here, prior) {
                                (true, Some((a, from))) => (Some(a), Some(from), false),
                                _ => (anchor, publisher, last_known),
                            };
                            place.map(|a| Start {
                                source,
                                anchor: a,
                                publisher,
                                last_known,
                            })
                        }
                    };
                    self.start_reading(start.as_ref());
                    self.resolve(Outcome::Read { start });
                } else {
                    // Not asked for here: a restarted holder retaking, a holder renewing, or a
                    // pass or take after the request ended. Only the application opens a book. A
                    // request that ended in `readLocally`, a state that is this device's own
                    // anchor, or a device that was holding already, publishes this device's
                    // place as it is; otherwise the received state is published as a stopped
                    // place.
                    let was_reading_locally = std::mem::take(&mut self.reading_locally);
                    let mine = self.place.anchor().cloned();
                    let own = mine.is_some() && (was_reading_locally || own_state || was_holder);
                    if let (true, Some(m)) = (own, &mine) {
                        self.offer(received, m);
                        self.publish(m.clone());
                    } else if let Some(a) = anchor {
                        // Another device's place: this device's own, if unwritten, is written
                        // before it is replaced.
                        let stopped = a.with_reading(false);
                        self.receive_place(stopped.clone());
                        self.publish(stopped);
                    } else if let Some(m) = mine {
                        let stopped = m.with_reading(false);
                        self.place.set_reading(false);
                        self.publish(stopped);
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
                // The role is gone for good, whichever way it went. A device that passed was
                // told to step back when the pass began; a page it reached since is written now.
                self.keep_place();
            }
            Event::HolderChanged { claim } => {
                self.holder_lapsed = false;
                if let Some(c) = claim {
                    if c.holder != self.me {
                        self.followed = Some(c.holder);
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
                // A failed handover to this asker: decline it at once, without a step back,
                // until its latch lifts. Any other asker is served, unless the table is full of
                // unexpired latches: then an asker not in it is declined the same way until a
                // slot expires (a latch is never evicted early).
                self.latches.retain(|_, (t, _)| now < *t);
                if !self.latches.contains_key(&from) && self.latches.len() >= MAX_TRACKED_MEMBERS {
                    self.send(CellCommand::Decline { to: from });
                    return;
                }
                if self.latches.contains_key(&from) {
                    self.send(CellCommand::Decline { to: from });
                    return;
                }
                // Every policy answers at once: nothing in 0.6 holds an ask open.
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
                    self.set_last(a, Some(claim.holder));
                }
            }
            Event::Snapshot { claim, seq, snapshot } => {
                self.holder_lapsed = false;
                if claim.holder != self.me || claim.rank == 1 {
                    self.supplied = None;
                }
                if let Ok(a) = Anchor::decode(&snapshot.0) {
                    // A passed claim's first state is the passer's stopped anchor.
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
                    let o = self.waiting_read_locally(why);
                    self.resolve(o);
                }
            }
            // No clock is shared in this cell: offsets are not used.
            Event::OffsetChanged { .. } | Event::Refused { .. } | Event::SubmitFailed { .. } => {}
        }
    }

    /// Offer another member's place that this device does not open at, unless it is the place
    /// this device is at.
    fn offer(&mut self, received: Option<(Anchor, MemberId)>, mine: &Anchor) {
        if let Some((anchor, from)) = received {
            if from != self.me && !anchor.same_place(mine) {
                let from = self.member(&from);
                self.out.push(Effect::OtherState {
                    anchor: Some(anchor),
                    from,
                });
            }
        }
    }

    /// The pass: the role ends here and this device steps back and writes its place, then the
    /// stopped anchor is published, and passed once it is seen ordered.
    fn pass_to(&mut self, to: &str) {
        if !self.holds || self.passing.is_some() || !self.cell_open || self.failure.is_some() {
            return;
        }
        let Some(stopped) = self
            .place
            .anchor()
            .cloned()
            .or_else(|| self.last_anchor.clone())
            .map(|a| a.with_reading(false))
        else {
            // No stopped anchor can be formed: a pass always carries one, so there is no pass.
            // The ask is declined at once and this device keeps the role.
            self.decline_unpassable(to, NO_STOPPED_ANCHOR, LatchClass::Place);
            return;
        };
        self.passing = Some(to.to_owned());
        self.holds = false;
        self.pending_publish = false;
        if self.place.anchor().is_none() {
            // Nothing was reported here: the stopped place is the cell's, not this device's own.
            self.receive_place(stopped.clone());
        } else {
            self.place.set_reading(false);
        }
        let to_member = self.member(to);
        self.out.push(Effect::StepBack {
            reason: PauseReason::Passed { to: to_member },
        });
        self.keep_place();
        // The authoritative view: the role is already gone, so the pass is abandoned.
        if !self.view.is_holder {
            self.clear_pass();
            return;
        }
        // The stopped anchor is published alone; the pass follows only once the core reports it
        // ordered (its `message` event).
        let snapshot = stopped.encode();
        match self.publish_tracked(stopped, true) {
            Some((command, message)) => {
                self.pass_publish = Some(StoppedGate {
                    command,
                    message,
                    snapshot,
                    deadline: self.now.saturating_add(self.t.gate_ms),
                });
            }
            None => {
                // Not issued (a spent counter): the machine has failed closed already.
                self.clear_pass();
            }
        }
    }
    /// A place reached while the stopped anchor of the pass in flight is not yet ordered: the
    /// stopped anchor is published again there, and the pass waits for this one instead, within
    /// the deadline the first was given. The pass then carries the place the person last reached.
    fn restop(&mut self, stopped: Anchor) {
        let Some(deadline) = self.pass_publish.as_ref().map(|g| g.deadline) else {
            return;
        };
        let snapshot = stopped.encode();
        if let Some((command, message)) = self.publish_tracked(stopped, true) {
            self.pass_publish = Some(StoppedGate {
                command,
                message,
                snapshot,
                deadline,
            });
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
    /// not seen in time): no pass; the ask is declined and this device keeps the role.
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
        if self.passing.take().is_some() && !self.pass_waiters.is_empty() {
            self.settle_waiters = true;
        }
    }
    /// Once per loss of the role: this device steps back and writes the place it reached.
    fn lose_role(&mut self, reason: StepBackReason) {
        if !self.holds {
            return;
        }
        self.holds = false;
        self.pending_publish = false;
        self.place.set_reading(false);
        self.out.push(Effect::StepBack { reason });
        self.keep_place();
        self.send_presence();
    }
    /// This device starts reading as holder from `start`: published as reading there.
    fn start_reading(&mut self, start: Option<&Start>) {
        let Some(s) = start else { return };
        let a = s.anchor.with_reading(true);
        // Opening at a place received from the cell: this device's own, if unwritten, is written
        // before it is replaced, and the received place is not this device's to write. The place
        // this device is already at stays whose it was.
        self.receive_place(a.clone());
        if self.holds {
            self.publish(a);
        }
        self.send_presence();
    }
    /// What leaving and closing share, once: a pass under way is abandoned, the role ends here
    /// (one step back), and waiting requests answer.
    fn end(&mut self) {
        self.clear_pass();
        self.lose_role(PauseReason::Ended);
        // Closing: a place this device reached and has not written is written, whoever holds.
        self.keep_place();
        let o = self.waiting_read_locally(Unavailable::Closed);
        self.resolve(o);
    }
    fn do_close(&mut self) {
        if self.closed {
            return;
        }
        self.end();
        self.closed = true;
        self.request_deadline = None;
        self.out.push(Effect::CloseCell);
        self.cell_open = false;
    }

    // --- Sending --------------------------------------------------------------------------------

    fn publish(&mut self, anchor: Anchor) {
        let _ = self.publish_tracked(anchor, false);
    }
    /// Publish an anchor; a pass's `stopped` anchor has its result tracked. Returns the
    /// command ID and the message id.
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
        self.pending_publish = false;
        let me = self.me.clone();
        self.set_last(anchor, Some(me));
        Some((issued, id))
    }
    fn send_presence(&mut self) {
        if !self.cell_open || self.failure.is_some() {
            return;
        }
        let reading = self.holds && self.place.anchor().is_some_and(Anchor::reading);
        let Ok(p) = Presence::new(&self.label, reading) else {
            return;
        };
        self.send(CellCommand::Presence {
            payload: Bytes(p.encode()),
        });
        self.last_presence = Some(self.now);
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
