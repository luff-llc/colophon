//! The now-playing state machine against a scripted cell and a virtual clock: the test plays the
//! endpoint's part (its view and events) and checks every effect, in order. These are the
//! scenarios the Swift and JavaScript kits were tested with, plus property tests for one pause
//! per loss of the role and one outstanding ask. `v06_now_playing_endpoints.rs` runs the machine
//! against real endpoints.
#![allow(clippy::unwrap_used)]
use colophon_core::v06::now_playing::*;
use colophon_core::v06::session::{Bytes, Claim, Event, Id, Persisted, Policy, Via};

const ME: &str = "aaaa";
const OTHER: &str = "bbbb";

/// The fast policy of the kits' tests: `askTimeoutMs` 300 (the player gets 75 ms),
/// `holderTimeoutMs` 1,500 (the limit is 61,500 ms, the request deadline 2,100 ms).
fn fast() -> Policy {
    Policy {
        beat_ms: 500,
        holder_timeout_ms: 1_500,
        ask_timeout_ms: 300,
        ..Policy::default()
    }
}
fn anchor(position: u64, at: u64, rate: u64, playing: bool) -> Anchor {
    Anchor::new("ep-1", "show-1", position, rate, playing, at).unwrap()
}
fn playback(position: u64, rate: u64, playing: bool) -> Playback {
    Playback {
        episode: "ep-1".into(),
        show: "show-1".into(),
        position_ms: position,
        rate_permille: rate,
        playing,
    }
}
fn taken(term: u64) -> Claim {
    Claim::new(term, 0, ME)
}
fn passed_to_me(term: u64) -> Claim {
    Claim::passed(term, ME, OTHER)
}

struct Rig {
    m: NowPlaying,
    now: u64,
    view: CellView,
    log: Vec<Effect>,
    /// Publishes are acknowledged as succeeded as soon as they are issued, unless held.
    hold_publish: bool,
}

impl Rig {
    fn new() -> Self {
        Self::with(|_| {})
    }
    fn with(f: impl FnOnce(&mut Options)) -> Self {
        Self::opened_with(f, None, CellView { entitled: true, can_write: true, ..CellView::default() })
    }
    fn opened_with(f: impl FnOnce(&mut Options), persisted: Option<Persisted>, view: CellView) -> Self {
        let mut o = Options::new("Kitchen iPad");
        f(&mut o);
        let m = NowPlaying::new(ME, &fast(), o, [7; 16]).unwrap();
        let mut r = Self { m, now: 10_000, view, log: Vec::new(), hold_publish: false };
        let e = r.m.opened(CellOpened { view: r.view.clone(), persisted, state: None }, r.now);
        r.log.extend(e);
        r
    }
    /// Log effects; acknowledge each publish as an adapter would (unless held), logging what
    /// that produces too.
    fn keep(&mut self, e: Vec<Effect>) -> Vec<Effect> {
        let mut all = e;
        let mut i = 0;
        while i < all.len() {
            if let Effect::Cell { id, command: CellCommand::Publish { id: message, payload } } = &all[i] {
                if !self.hold_publish {
                    let (id, message, payload) = (*id, *message, payload.clone());
                    // As the endpoint does: the ordered message's event in the command's step,
                    // then the command's result.
                    if self.view.is_holder {
                        let ev = Event::Message { claim: taken(1), seq: 1, origin: ME.into(), id: message, payload };
                        all.extend(self.m.cell_event(ev, self.now));
                    }
                    all.extend(self.m.command_result(id, None, self.now));
                }
            }
            i += 1;
        }
        self.log.extend(all.iter().cloned());
        all
    }
    fn publish_ids(&self) -> Vec<u64> {
        self.log
            .iter()
            .filter_map(|e| match e {
                Effect::Cell { id, command: CellCommand::Publish { .. } } => Some(*id),
                _ => None,
            })
            .collect()
    }
    /// The endpoint's view after a step, then one event of it.
    fn event(&mut self, ev: Event) -> Vec<Effect> {
        let e = self.raw_event(ev);
        self.keep(e)
    }
    /// The same, without logging the effects.
    fn raw_event(&mut self, ev: Event) -> Vec<Effect> {
        let mut e = self.m.cell_view(self.view.clone(), self.now);
        e.extend(self.m.cell_event(ev, self.now));
        e
    }
    /// Advance the clock, ticking at every deadline on the way.
    fn advance(&mut self, ms: u64) -> Vec<Effect> {
        let until = self.now + ms;
        let mut all = Vec::new();
        let mut ticks = 0;
        while let Some(d) = self.m.next_deadline().filter(|d| *d <= until) {
            ticks += 1;
            assert!(ticks < 100_000, "a deadline that a tick never clears: {d}");
            self.now = self.now.max(d);
            let e = self.m.tick(self.now);
            all.extend(self.keep(e));
        }
        self.now = until;
        all
    }
    fn request(&mut self) -> u64 {
        let (id, e) = self.m.request_playback(self.now);
        self.keep(e);
        id.unwrap()
    }
    /// The core's report that a publish of this device was ordered (its own `message`).
    fn ordered(&mut self, message: Id, payload: Bytes) -> Vec<Effect> {
        let ev = Event::Message { claim: taken(1), seq: 1, origin: ME.into(), id: message, payload };
        let e = self.m.cell_event(ev, self.now);
        self.keep(e)
    }
    fn last_publish(&self) -> (u64, Id, Bytes) {
        self.log
            .iter()
            .rev()
            .find_map(|e| match e {
                Effect::Cell { id, command: CellCommand::Publish { id: m, payload } } => Some((*id, *m, payload.clone())),
                _ => None,
            })
            .unwrap()
    }
    fn update(&mut self, p: Playback) {
        let e = self.m.update(&p, self.now).unwrap();
        self.keep(e);
    }
    fn outcome(&self, id: u64) -> Option<&Outcome> {
        self.log.iter().find_map(|e| match e {
            Effect::Resolved { request, outcome } if *request == id => Some(outcome),
            _ => None,
        })
    }
    fn commands(&self) -> Vec<&CellCommand> {
        cells(&self.log)
    }
    fn named(&self, name: &str) -> Vec<&CellCommand> {
        self.commands().into_iter().filter(|c| c.name() == name).collect()
    }
    fn published(&self) -> Vec<Anchor> {
        self.commands()
            .into_iter()
            .filter_map(|c| match c {
                CellCommand::Publish { payload, .. } => Some(Anchor::decode(&payload.0).unwrap()),
                _ => None,
            })
            .collect()
    }
    fn pauses(&self) -> Vec<&PauseReason> {
        pauses(&self.log)
    }
    fn reads(&self) -> Vec<(u64, u64)> {
        self.log
            .iter()
            .filter_map(|e| match e {
                Effect::ReadPosition { read, deadline_ms } => Some((*read, *deadline_ms)),
                _ => None,
            })
            .collect()
    }
    fn read(&mut self, reading: Reading) -> Vec<Effect> {
        let (id, _) = *self.reads().last().unwrap();
        let e = self.m.position_read(id, reading, self.now);
        self.keep(e)
    }
    fn become_holder(&mut self, claim: Claim, snapshot: Vec<u8>, via: Via) -> Vec<Effect> {
        self.view.holder = Some(ME.into());
        self.view.is_holder = true;
        self.event(Event::BecameHolder { claim, snapshot: Bytes(snapshot), via })
    }
    fn yielded(&mut self, to: Claim) -> Vec<Effect> {
        self.view.holder = Some(to.holder.clone());
        self.view.is_holder = false;
        self.event(Event::Yielded { to })
    }
    /// Hold the free cell and play from `position`.
    fn holding(&mut self, position: u64, rate: u64) {
        let id = self.request();
        let state = match self.named("take").last() {
            Some(CellCommand::Take { state }) => state.clone().map(|b| b.0).unwrap_or_default(),
            _ => panic!("no take"),
        };
        self.become_holder(taken(1), state, Via::Take);
        assert!(matches!(self.outcome(id), Some(Outcome::Play { .. })));
        self.update(playback(position, rate, true));
    }
    /// Follow OTHER, which publishes `a`; the offset to it is measured as `offset`.
    fn following(&mut self, a: &Anchor, offset: i64) {
        self.view.holder = Some(OTHER.into());
        self.event(Event::HolderChanged { claim: Some(Claim::new(1, 0, OTHER)) });
        self.event(Event::Message {
            claim: Claim::new(1, 0, OTHER),
            seq: 1,
            origin: OTHER.into(),
            id: Id::from_label("m"),
            payload: Bytes(a.encode()),
        });
        self.event(Event::OffsetChanged { peer: OTHER.into(), offset, error: 0 });
        self.event(Event::PresenceChanged {
            member: OTHER.into(),
            payload: Some(Bytes(br#"{"label":"Car","playing":true}"#.to_vec())),
        });
    }
}

fn cells(log: &[Effect]) -> Vec<&CellCommand> {
    log.iter()
        .filter_map(|e| match e {
            Effect::Cell { command, .. } => Some(command),
            _ => None,
        })
        .collect()
}
fn pauses(log: &[Effect]) -> Vec<&PauseReason> {
    log.iter()
        .filter_map(|e| match e {
            Effect::PausePlayer { reason } => Some(reason),
            _ => None,
        })
        .collect()
}
fn kind(o: Option<&Outcome>) -> &'static str {
    match o {
        Some(Outcome::Play { .. }) => "play",
        Some(Outcome::PlayLocally { .. }) => "playLocally",
        Some(Outcome::Declined { .. }) => "declined",
        Some(Outcome::Cancelled) => "cancelled",
        None => "waiting",
    }
}
fn local_reason(o: Option<&Outcome>) -> Option<Unavailable> {
    match o {
        Some(Outcome::PlayLocally { reason, .. }) => Some(reason.clone()),
        _ => None,
    }
}
fn pass_snapshot(r: &Rig) -> Anchor {
    match r.named("pass").last() {
        Some(CellCommand::Pass { snapshot, .. }) => Anchor::decode(&snapshot.0).unwrap(),
        _ => panic!("no pass"),
    }
}

#[test]
fn opening_sends_presence_and_reports_availability_and_publishes_the_vector_bytes() {
    let mut r = Rig::new();
    assert_eq!(r.m.state().availability, Availability::Available);
    assert!(r.log.iter().any(|e| matches!(e, Effect::AvailabilityChanged { availability: Availability::Available })));
    match r.named("presence").first() {
        Some(CellCommand::Presence { payload }) => {
            assert_eq!(payload.0, br#"{"label":"Kitchen iPad","playing":false}"#.to_vec())
        }
        _ => panic!("no presence"),
    }
    r.holding(60_000, 1_000);
    // §S12's example, published by the machine: the vector file's encoding.
    r.now = 98_765_432;
    r.update(playback(1_234_567, 1_250, true));
    assert_eq!(
        r.published().last().unwrap().text(),
        r#"{"at":98765432,"episode":"ep-1","playing":true,"positionMs":1234567,"ratePermille":1250,"show":"show-1"}"#
    );
}

#[test]
fn an_ask_is_passed_at_once_pause_then_read_then_publish_and_pass() {
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(60_000, 1_250);
    r.advance(4_000);
    let before = r.commands().len();
    let e = r.event(Event::AskReceived { from: OTHER.into() });
    // The pause first, then the reading; nothing for the cell yet.
    assert!(matches!(e[0], Effect::PausePlayer { reason: PauseReason::Passed { .. } }));
    assert!(matches!(e[1], Effect::ReadPosition { .. }));
    assert_eq!(cells(&e).len(), 0);
    assert!(!r.m.state().is_holder);
    r.read(Reading::Player(playback(65_001, 1_250, false)));
    let names: Vec<_> = r.commands()[before..].iter().map(|c| c.name()).collect();
    assert_eq!(names, ["publish", "pass", "presence"]);
    let stopped = pass_snapshot(&r);
    assert_eq!((stopped.position_ms(), stopped.playing(), stopped.rate_permille()), (65_001, false, 1_250));
    assert_eq!(r.published().last().unwrap(), &stopped);
    assert_eq!(r.m.state().last_stop, Some(PositionSource::Player));
    // The core reports the yield to this device's own pass: no second pause.
    r.yielded(Claim::passed(2, OTHER, ME));
    r.m.close(r.now);
    assert_eq!(r.pauses().len(), 1);
}

#[test]
fn without_a_provider_the_last_update_is_projected_to_the_pause() {
    let mut r = Rig::new();
    r.holding(60_000, 1_250);
    r.advance(4_000);
    let e = r.event(Event::AskReceived { from: OTHER.into() });
    assert!(!e.iter().any(|e| matches!(e, Effect::ReadPosition { .. })));
    assert_eq!(pass_snapshot(&r).position_ms(), 65_000);
    assert_eq!(r.m.state().last_stop, Some(PositionSource::LastUpdate { fallback: Fallback::NoProvider }));
}

#[test]
fn a_slow_empty_invalid_or_failed_reading_falls_back_and_says_so() {
    for (reading, fallback) in [
        (None, Fallback::TimedOut),
        (Some(Reading::NothingLoaded), Fallback::NothingLoaded),
        (Some(Reading::Player(Playback { episode: String::new(), ..playback(1, 1_000, false) })), Fallback::InvalidReading),
        (Some(Reading::Failed), Fallback::InvalidReading),
    ] {
        let mut r = Rig::with(|o| o.position_provider = true);
        r.holding(5_000, 1_000);
        r.advance(1_000);
        r.event(Event::AskReceived { from: OTHER.into() });
        match reading {
            Some(x) => {
                r.read(x);
            }
            None => {
                // The fast policy gives the player 75 ms.
                let (_, deadline) = *r.reads().last().unwrap();
                assert_eq!(deadline, r.now + 75);
                r.advance(74);
                assert!(r.named("pass").is_empty());
                r.advance(1);
            }
        }
        assert_eq!(pass_snapshot(&r).position_ms(), 6_000, "{fallback:?}");
        assert_eq!(r.m.state().last_stop, Some(PositionSource::LastUpdate { fallback }));
        // A reading that arrives late changes nothing.
        let n = r.commands().len();
        r.read(Reading::Player(playback(9, 1_000, false)));
        assert_eq!(r.commands().len(), n);
    }
}

#[test]
fn a_seek_during_the_pass_is_not_published() {
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(1_000, 1_000);
    r.event(Event::AskReceived { from: OTHER.into() });
    let published = r.published().len();
    r.update(playback(300_000, 1_500, true));
    assert_eq!(r.published().len(), published);
    r.read(Reading::Player(playback(1_500, 1_000, false)));
    assert_eq!(r.published().len(), published + 1);
    assert_eq!(pass_snapshot(&r).position_ms(), 1_500);
    assert_eq!(r.pauses().len(), 1);
}

#[test]
fn a_request_during_a_pass_waits_and_never_asks_this_device() {
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(10_000, 1_000);
    r.event(Event::AskReceived { from: OTHER.into() });
    let id = r.request();
    assert!(r.m.state().requesting);
    assert_eq!(r.named("ask").len() + r.named("take").len(), 1, "only the take of holding");
    r.read(Reading::Player(playback(10_500, 1_000, false)));
    assert_eq!(r.named("pass").len(), 1);
    assert!(r.named("ask").is_empty());
    r.yielded(Claim::passed(2, OTHER, ME));
    // Now an ordinary request from a member that does not hold: it asks OTHER.
    assert_eq!(r.named("ask").len(), 1);
    assert_eq!(kind(r.outcome(id)), "waiting");
    r.event(Event::Declined { from: OTHER.into() });
    assert_eq!(kind(r.outcome(id)), "declined");
    assert_eq!(r.pauses().len(), 1);
}

#[test]
fn a_request_during_a_refused_pass_plays_as_holder_and_one_cancelled_meanwhile_is_cancelled() {
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(10_000, 1_000);
    r.event(Event::AskReceived { from: OTHER.into() });
    let cancelled = r.request();
    let waiting = r.request();
    let e = r.m.cancel_request(Some(cancelled), r.now);
    r.keep(e);
    assert_eq!(kind(r.outcome(cancelled)), "cancelled");
    r.read(Reading::NothingLoaded);
    let pass_id = r.log.iter().rev().find_map(|e| match e {
        Effect::Cell { id, command: CellCommand::Pass { .. } } => Some(*id),
        _ => None,
    });
    let e = r.m.command_result(pass_id.unwrap(), Some("session:notAsked"), r.now);
    r.keep(e);
    match r.outcome(waiting) {
        Some(Outcome::Play { start: Some(s) }) => assert_eq!(s.source, StartSource::Held),
        o => panic!("{o:?}"),
    }
    assert!(r.m.state().is_holder);
    assert!(r.named("ask").is_empty());
    assert!(r.log.iter().any(|e| matches!(e, Effect::PassFailed { reason, .. } if reason == "session:notAsked")));
}

#[test]
fn a_request_cancelled_before_the_pass_settles_puts_nothing_on_the_wire() {
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(10_000, 1_000);
    r.event(Event::AskReceived { from: OTHER.into() });
    let id = r.request();
    let e = r.m.cancel_request(None, r.now);
    r.keep(e);
    assert_eq!(kind(r.outcome(id)), "cancelled");
    r.read(Reading::NothingLoaded);
    r.yielded(Claim::passed(2, OTHER, ME));
    assert!(r.named("ask").is_empty());
    assert_eq!(r.named("take").len(), 1, "only the take of holding");
}

#[test]
fn closing_while_a_request_waits_for_a_pass_answers_it_closed() {
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(10_000, 1_000);
    r.event(Event::AskReceived { from: OTHER.into() });
    let id = r.request();
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(local_reason(r.outcome(id)), Some(Unavailable::Closed));
    assert_eq!(r.pauses().len(), 1, "the pass's pause only");
    assert!(r.log.contains(&Effect::CloseCell));
}

#[test]
fn never_declines_every_ask_and_nobody_pauses() {
    let mut r = Rig::with(|o| o.handoff_policy = HandoffPolicy::Never);
    r.holding(60_000, 1_000);
    r.event(Event::AskReceived { from: OTHER.into() });
    assert_eq!(r.named("decline"), vec![&CellCommand::Decline { to: OTHER.into() }]);
    assert!(r.pauses().is_empty());
    assert!(r.m.state().is_holder);
}

#[test]
fn a_request_asks_then_gives_the_want_its_state_and_a_pass_plays_from_the_exact_position() {
    let mut r = Rig::new();
    r.following(&anchor(60_000, 9_000, 1_250, true), 0);
    let holder = r.m.state().holder.unwrap();
    assert_eq!((holder.id.as_str(), holder.label.as_deref(), holder.is_this_device), (OTHER, Some("Car"), false));
    let id = r.request();
    let names: Vec<_> = r.commands().iter().map(|c| c.name()).filter(|n| *n == "ask" || *n == "take").collect();
    assert_eq!(names, ["ask", "take"]);
    // The take's state is the holder's anchor re-stamped on this clock: 1,000 ms at 1.25x.
    let restamped = match r.named("take")[0] {
        CellCommand::Take { state: Some(s) } => Anchor::decode(&s.0).unwrap(),
        c => panic!("{c:?}"),
    };
    assert_eq!((restamped.position_ms(), restamped.at(), restamped.playing()), (61_250, 10_000, true));
    let stopped = anchor(65_000, 9_500, 1_250, false);
    r.become_holder(passed_to_me(2), stopped.encode(), Via::Pass);
    match r.outcome(id) {
        Some(Outcome::Play { start: Some(s) }) => {
            assert_eq!(s.source, StartSource::Passed { from: OTHER.into() });
            assert_eq!((s.position_ms, s.anchor.playing()), (65_000, false));
            assert_eq!(s.projection.map(|p| p.error_bound_ms), Some(0));
        }
        o => panic!("{o:?}"),
    }
    // It published playing from there before it answered.
    let i_pub = r.log.iter().rposition(|e| matches!(e, Effect::Cell { command: CellCommand::Publish { .. }, .. })).unwrap();
    let i_res = r.log.iter().position(|e| matches!(e, Effect::Resolved { .. })).unwrap();
    assert!(i_pub < i_res);
    let now = r.published().last().unwrap().clone();
    assert_eq!((now.position_ms(), now.playing(), now.rate_permille()), (65_000, true, 1_250));
    let s = r.m.state();
    assert_eq!((s.is_holder, s.requesting, s.writes_passive_progress), (true, false, true));
}

#[test]
fn with_nobody_holding_a_request_takes_at_once() {
    let mut r = Rig::new();
    let id = r.request();
    let names: Vec<_> = r.commands().iter().map(|c| c.name()).filter(|n| *n == "ask" || *n == "take").collect();
    assert_eq!(names, ["take"]);
    r.become_holder(taken(1), Vec::new(), Via::Take);
    assert_eq!(r.outcome(id), Some(&Outcome::Play { start: None }));
}

#[test]
fn a_lapsed_holder_is_taken_over_from_its_last_anchor_projected_and_capped() {
    for (wait, capped) in [(2_000u64, false), (120_000, true)] {
        let mut r = Rig::new();
        r.following(&anchor(0, 10_000, 1_000, true), 0);
        r.advance(wait);
        r.event(Event::HolderLapsed { holder: OTHER.into() });
        assert!(r.m.state().holder_lapsed);
        let id = r.request();
        let state = match r.named("take").last() {
            Some(CellCommand::Take { state: Some(s) }) => s.0.clone(),
            c => panic!("{c:?}"),
        };
        r.become_holder(taken(2), state, Via::Take);
        match r.outcome(id) {
            Some(Outcome::Play { start: Some(s) }) => {
                assert_eq!(s.source, StartSource::Taken { from: Some(OTHER.into()) });
                // The take's own state is on this clock: not projected again.
                assert_eq!(s.publisher.as_deref(), Some(ME));
                assert_eq!(s.position_ms, if capped { 61_500 } else { wait });
            }
            o => panic!("{o:?}"),
        }
    }
}

#[test]
fn two_requests_share_one_wait_and_cancelling_one_answers_only_it() {
    let mut r = Rig::new();
    r.following(&anchor(20_000, 10_000, 1_000, true), 0);
    let first = r.request();
    let second = r.request();
    assert_eq!(r.named("ask").len(), 1);
    let e = r.m.cancel_request(Some(first), r.now);
    r.keep(e);
    assert_eq!(kind(r.outcome(first)), "cancelled");
    assert!(r.m.state().requesting);
    r.become_holder(passed_to_me(2), anchor(20_100, 10_100, 1_000, false).encode(), Via::Pass);
    assert_eq!(kind(r.outcome(second)), "play");
}

#[test]
fn the_request_deadline_answers_no_answer_and_nobody_is_displaced() {
    for (timeout, due) in [(None, 2_100u64), (Some(500u64), 500)] {
        let mut r = Rig::with(|o| o.request_timeout_ms = timeout);
        r.following(&anchor(0, 10_000, 1_000, true), 0);
        let id = r.request();
        r.advance(due - 1);
        assert_eq!(kind(r.outcome(id)), "waiting");
        r.advance(1);
        assert_eq!(local_reason(r.outcome(id)), Some(Unavailable::NoAnswer));
        let s = r.m.state();
        assert_eq!((s.is_holder, s.requesting), (false, false));
    }
}

#[test]
fn a_pass_after_a_cancelled_request_leaves_this_device_paused_at_the_passed_position() {
    let mut r = Rig::new();
    r.following(&anchor(20_000, 10_000, 1_000, true), 0);
    let id = r.request();
    let e = r.m.cancel_request(None, r.now);
    r.keep(e);
    assert_eq!(kind(r.outcome(id)), "cancelled");
    r.update(Playback { episode: "ep-9".into(), ..playback(5, 1_000, true) });
    r.advance(100);
    r.become_holder(passed_to_me(2), anchor(20_100, 10_100, 1_000, false).encode(), Via::Pass);
    let mine = r.m.state().local_anchor.unwrap();
    assert_eq!((mine.episode(), mine.position_ms(), mine.playing()), ("ep-1", 20_100, false));
    assert_eq!(r.published().last().unwrap(), &mine);
    assert!(r.m.state().is_holder);
    assert!(r.pauses().is_empty());
}

#[test]
fn an_asker_told_to_play_locally_that_later_holds_publishes_its_own_playback() {
    let mut r = Rig::new();
    r.following(&anchor(20_000, 10_000, 1_000, true), 0);
    let id = r.request();
    r.advance(2_200);
    assert_eq!(kind(r.outcome(id)), "playLocally");
    r.update(Playback { episode: "ep-9".into(), ..playback(5, 1_000, true) });
    r.advance(100);
    r.become_holder(passed_to_me(2), anchor(20_100, 10_100, 1_000, false).encode(), Via::Pass);
    let last = r.published().last().unwrap().clone();
    assert_eq!((last.episode(), last.playing(), last.position_ms()), ("ep-9", true, 105));
}

#[test]
fn a_displacement_pauses_once_and_the_other_state_is_reported() {
    let mut r = Rig::new();
    r.holding(60_000, 1_000);
    r.yielded(Claim::new(2, 0, OTHER));
    r.yielded(Claim::new(3, 0, OTHER));
    assert_eq!(r.pauses().len(), 1);
    assert!(matches!(r.pauses()[0], PauseReason::Displaced { by: Some(m) } if m.id == OTHER));
    assert!(!r.m.state().local_anchor.unwrap().playing());
    r.event(Event::LatePass { from: OTHER.into(), claim: Claim::passed(4, ME, OTHER), snapshot: Bytes(anchor(7, 1, 1_000, true).encode()) });
    assert!(r.log.iter().any(|e| matches!(e, Effect::OtherState { anchor: Some(a), .. } if a.position_ms() == 7)));
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(r.pauses().len(), 1);
}

#[test]
fn a_pass_the_core_refuses_leaves_this_device_holding_paused() {
    let mut r = Rig::new();
    r.holding(10_000, 1_000);
    r.event(Event::AskReceived { from: OTHER.into() });
    r.event(Event::Rejected { command: "pass".into(), reason: "no-ask".into() });
    assert!(r.log.iter().any(|e| matches!(e, Effect::PassFailed { to, reason } if to.id == OTHER && reason == "no-ask")));
    let s = r.m.state();
    assert_eq!((s.is_holder, s.local_anchor.unwrap().playing(), r.pauses().len()), (true, false, 1));
}

#[test]
fn closing_while_holding_pauses_once_answers_every_request_and_stops_every_timer() {
    let mut r = Rig::new();
    r.following(&anchor(0, 10_000, 1_000, true), 0);
    let a = r.request();
    let b = r.request();
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(local_reason(r.outcome(a)), Some(Unavailable::Closed));
    assert_eq!(local_reason(r.outcome(b)), Some(Unavailable::Closed));
    assert_eq!(r.m.next_deadline(), None);
    assert!(r.log.contains(&Effect::CloseCell));

    let mut r = Rig::new();
    r.holding(10_000, 1_000);
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(r.pauses(), vec![&PauseReason::Ended]);
    let e = r.m.close(r.now);
    assert!(e.is_empty(), "closing twice does nothing");
    assert_eq!(local_reason(Some(&{
        let (_, e) = r.m.request_playback(r.now);
        match &e[0] {
            Effect::Resolved { outcome, .. } => outcome.clone(),
            x => panic!("{x:?}"),
        }
    })), Some(Unavailable::Closed));
}

#[test]
fn leaving_while_holding_pauses_reads_publishes_then_leaves_then_closes() {
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(10_000, 1_000);
    let before = r.commands().len();
    let e = r.m.leave(r.now);
    r.keep(e.clone());
    assert!(matches!(e[0], Effect::PausePlayer { reason: PauseReason::Ended }));
    assert!(e.iter().any(|e| matches!(e, Effect::ReadPosition { .. })));
    r.read(Reading::Player(playback(10_250, 1_000, false)));
    let names: Vec<_> = r.commands()[before..].iter().map(|c| c.name()).filter(|n| *n != "presence").collect();
    assert_eq!(names, ["publish", "leave"]);
    assert_eq!(r.published().last().unwrap().position_ms(), 10_250);
    assert!(!r.m.closed());
    let leave = r.log.iter().rev().find_map(|e| match e {
        Effect::Cell { id, command: CellCommand::Leave } => Some(*id),
        _ => None,
    });
    let e = r.m.command_result(leave.unwrap(), None, r.now);
    assert!(e.contains(&Effect::CloseCell));
    assert!(r.m.closed());
    assert_eq!(r.pauses().len(), 1);
}

#[test]
fn a_playing_holder_republishes_re_stamped_and_presence_goes_every_third_of_its_timeout() {
    let mut r = Rig::with(|o| o.republish_ms = Some(30_000));
    r.holding(0, 1_000);
    let published = r.published().len();
    let presences = r.named("presence").len();
    r.advance(29_999);
    assert_eq!(r.published().len(), published);
    r.advance(1);
    let last = r.published().last().unwrap().clone();
    assert_eq!(r.published().len(), published + 1);
    assert_eq!((last.position_ms(), last.at(), last.playing()), (30_000, r.now, true));
    // Presence every 5 s with the default presenceTimeoutMs.
    assert_eq!(r.named("presence").len(), presences + 6);
    // republishMs is kept within 59 s.
    let mut r = Rig::with(|o| o.republish_ms = Some(600_000));
    r.holding(0, 1_000);
    let published = r.published().len();
    r.advance(59_000);
    assert_eq!(r.published().len(), published + 1);
}

#[test]
fn a_follower_measures_its_offset_when_a_holder_appears_and_every_ping_ms() {
    let mut r = Rig::new();
    r.following(&anchor(0, 10_000, 1_000, true), 0);
    let pings = r.named("ping").len();
    assert!(pings >= 1, "measured when the holder appeared");
    r.advance(29_999);
    assert_eq!(r.named("ping").len(), pings);
    r.advance(1);
    assert_eq!(r.named("ping").len(), pings + 1);
}

#[test]
fn after_a_freeze_the_offsets_are_measured_again_before_a_start_is_projected() {
    let mut r = Rig::new();
    r.following(&anchor(0, 10_000, 1_000, true), 50);
    let pings = r.named("ping").len();
    let e = r.m.resumed(r.now);
    r.keep(e);
    assert_eq!(r.named("ping").len(), pings + 1);
    let e = r.m.stream(false, r.now);
    r.keep(e);
    let (id, e) = r.m.request_playback(r.now);
    r.keep(e);
    match r.outcome(id.unwrap()) {
        Some(Outcome::PlayLocally { start: Some(s), .. }) => {
            assert_eq!(s.projection, None, "no offset: not projected");
            assert_eq!(s.position_ms, 0);
        }
        o => panic!("{o:?}"),
    }
}

#[test]
fn the_stream_going_down_answers_waiting_requests_and_new_ones_at_once_and_nobody_pauses() {
    let mut r = Rig::new();
    r.following(&anchor(0, 10_000, 1_000, true), 0);
    let id = r.request();
    let e = r.m.stream(false, r.now);
    r.keep(e);
    assert_eq!(local_reason(r.outcome(id)), Some(Unavailable::StreamDown));
    let asks = r.named("ask").len();
    let id = r.request();
    assert_eq!(local_reason(r.outcome(id)), Some(Unavailable::StreamDown));
    assert_eq!(r.named("ask").len(), asks);
    assert!(r.m.state().writes_passive_progress);
    let mut h = Rig::new();
    h.holding(0, 1_000);
    let e = h.m.stream(false, h.now);
    h.keep(e);
    assert!(h.pauses().is_empty());
    assert!(h.m.state().is_holder);
}

#[test]
fn a_failed_cell_pauses_the_holder_once_and_a_superseded_one_says_so() {
    for (reason, pause) in [("store", PauseReason::Failed { reason: "store".into() }), ("superseded", PauseReason::Superseded)] {
        let mut r = Rig::new();
        r.holding(0, 1_000);
        let e = r.m.cell_failed(reason, r.now);
        r.keep(e.clone());
        assert_eq!(r.pauses(), vec![&pause]);
        assert!(cells(&e).is_empty(), "nothing is sent to a failed cell");
        assert_eq!(r.m.state().availability, Availability::Unavailable { reason: Unavailable::CellFailed { reason: reason.into() } });
        let id = r.request();
        assert_eq!(kind(r.outcome(id)), "playLocally");
        assert!(r.m.can_retry());
        let e = r.m.opened(CellOpened { view: r.view.clone(), persisted: None, state: None }, r.now);
        r.keep(e);
        assert_eq!(r.m.state().availability, Availability::Available);
    }
}

#[test]
fn a_restarted_holder_holds_from_the_start_and_pauses_once_when_it_was_taken_over() {
    let persisted = Persisted { claim: taken(4), released: false };
    let view = CellView { holder: Some(OTHER.into()), is_holder: false, entitled: true, can_write: true, gated: false };
    let r = Rig::opened_with(|_| {}, Some(persisted.clone()), view);
    assert!(matches!(r.pauses()[..], [PauseReason::Displaced { by: Some(_) }]));
    // Still holding, gated: no pause, the role shown as held.
    let view = CellView { holder: Some(ME.into()), is_holder: true, entitled: true, can_write: true, gated: true };
    let r = Rig::opened_with(|_| {}, Some(persisted), view);
    assert!(r.pauses().is_empty());
    let s = r.m.state();
    assert_eq!((s.is_holder, s.gated), (true, true));
}

#[test]
fn a_restarted_holder_retaking_with_its_kept_anchor_publishes_it_re_stamped() {
    let kept = anchor(42_000, 10_000, 1_000, false);
    let persisted = Persisted { claim: taken(4), released: false };
    let view = CellView { holder: Some(ME.into()), is_holder: true, entitled: true, can_write: true, gated: true };
    let mut r = Rig::opened_with(|o| o.restored_anchor = Some(kept.clone()), Some(persisted), view);
    assert_eq!(r.m.join_state(), Some(kept.encode()));
    r.now += 300;
    r.view.gated = false;
    r.become_holder(taken(5), kept.encode(), Via::Take);
    let last = r.published().last().unwrap().clone();
    assert_eq!((last.position_ms(), last.playing(), last.at()), (42_000, false, 10_300));
    assert!(r.pauses().is_empty());
}

#[test]
fn not_entitled_read_only_or_unjoinable_plays_locally_at_once() {
    for (view, reason) in [
        (CellView { entitled: false, ..CellView::default() }, Unavailable::NotEntitled),
        (CellView { entitled: true, can_write: false, ..CellView::default() }, Unavailable::ReadOnly),
    ] {
        let mut r = Rig::opened_with(|o| o.restored_anchor = Some(anchor(3, 1, 1_000, false)), None, view);
        let id = r.request();
        assert_eq!(local_reason(r.outcome(id)), Some(reason));
        assert!(r.named("ask").is_empty() && r.named("take").is_empty());
    }
    let mut m = NowPlaying::new(ME, &fast(), Options::new("Kitchen iPad"), [1; 16]).unwrap();
    let e = m.open_failed(OpenFailure::CouldNotJoin("store".into()), 0);
    assert!(e.iter().any(|e| matches!(e, Effect::AvailabilityChanged { .. })));
    let (_, e) = m.request_playback(0);
    assert!(matches!(&e[0], Effect::Resolved { outcome: Outcome::PlayLocally { reason: Unavailable::CouldNotJoin { .. }, .. }, .. }));
    assert!(m.can_retry());
}

#[test]
fn options_are_checked() {
    assert_eq!(NowPlaying::new(ME, &fast(), Options::new(" "), [0; 16]).err(), Some(OptionsError::Label));
    assert_eq!(NowPlaying::new("", &fast(), Options::new("x"), [0; 16]).err(), Some(OptionsError::Member));
}


/// The ask from OTHER on a holder; returns its effects.
fn ask(r: &mut Rig) -> Vec<Effect> {
    r.event(Event::AskReceived { from: OTHER.into() })
}
fn pass_failed(r: &Rig) -> Vec<&str> {
    r.log
        .iter()
        .filter_map(|e| match e {
            Effect::PassFailed { reason, .. } => Some(reason.as_str()),
            _ => None,
        })
        .collect()
}
/// Every pass the log holds carries a canonical anchor.
fn no_empty_pass(log: &[Effect]) {
    for c in cells(log) {
        if let CellCommand::Pass { snapshot, .. } = c {
            assert!(Anchor::decode(&snapshot.0).is_ok(), "a pass without a stopped anchor: {snapshot:?}");
        }
    }
}

#[test]
fn an_update_after_the_pause_is_the_fallback_when_the_player_times_out() {
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(5_000, 1_000);
    r.advance(1_000);
    ask(&mut r);
    // The player stopped later than the pause and the application says where.
    r.advance(20);
    r.update(playback(7_777, 1_000, false));
    r.advance(100);
    assert_eq!(pass_snapshot(&r).position_ms(), 7_777);
    assert_eq!(r.m.state().last_stop, Some(PositionSource::LastUpdate { fallback: Fallback::TimedOut }));
}

#[test]
fn a_reading_at_the_deadline_is_a_timeout_even_before_a_tick() {
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(5_000, 1_000);
    r.advance(1_000);
    ask(&mut r);
    let (read, deadline) = *r.reads().last().unwrap();
    r.now = deadline;
    let e = r.m.position_read(read, Reading::Player(playback(9_999, 1_000, false)), r.now);
    r.keep(e);
    assert_eq!(pass_snapshot(&r).position_ms(), 6_000, "the reading was not used");
    assert_eq!(r.m.state().last_stop, Some(PositionSource::LastUpdate { fallback: Fallback::TimedOut }));
}

#[test]
fn losing_the_role_mid_handover_abandons_the_pass_with_one_pause() {
    // While the player is read.
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(5_000, 1_000);
    ask(&mut r);
    let waiter = r.request();
    r.view.is_holder = false;
    r.view.holder = Some(OTHER.into());
    let e = r.m.cell_view(r.view.clone(), r.now);
    r.keep(e);
    // The view alone settles the pass: the waiting request goes on at once, asking OTHER.
    assert_eq!(r.named("ask").len(), 1, "the pass was abandoned on the view");
    assert_eq!(kind(r.outcome(waiter)), "waiting");
    let e = r.m.position_read(r.reads().last().unwrap().0, Reading::Player(playback(5_100, 1_000, false)), r.now);
    r.keep(e);
    r.event(Event::Yielded { to: Claim::new(2, 0, OTHER) });
    assert!(r.named("pass").is_empty());
    assert_eq!(r.pauses().len(), 1);
    assert!(!r.m.state().is_holder);
    // Between the stopped anchor's publish and the evidence that it was ordered.
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    r.hold_publish = true;
    ask(&mut r);
    let (id, message, payload) = r.last_publish();
    r.view.is_holder = false;
    r.view.holder = Some(OTHER.into());
    let e = r.m.cell_view(r.view.clone(), r.now);
    r.keep(e);
    r.ordered(message, payload);
    let e = r.m.command_result(id, None, r.now);
    r.keep(e);
    assert!(r.named("pass").is_empty());
    assert_eq!(r.pauses().len(), 1);
}

#[test]
fn the_pass_waits_for_its_publish_and_a_failed_publish_blocks_it() {
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    r.hold_publish = true;
    ask(&mut r);
    assert!(r.named("pass").is_empty(), "the stopped anchor is published alone");
    let id = *r.publish_ids().last().unwrap();
    let e = r.m.command_result(id, Some("store"), r.now);
    r.keep(e);
    assert!(r.named("pass").is_empty());
    assert_eq!(r.named("decline"), vec![&CellCommand::Decline { to: OTHER.into() }]);
    assert_eq!(pass_failed(&r), ["store"]);
    let s = r.m.state();
    assert!(s.is_holder && !s.local_anchor.unwrap().playing());
    assert_eq!(r.pauses().len(), 1);
    // A successful result alone is not evidence; the core's message for it is, and the pass
    // carries the very bytes published.
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    r.hold_publish = true;
    ask(&mut r);
    let (id, message, payload) = r.last_publish();
    let e = r.m.command_result(id, None, r.now);
    r.keep(e);
    assert!(r.named("pass").is_empty(), "a result is not evidence of ordering");
    r.ordered(message, payload);
    assert_eq!(&pass_snapshot(&r), r.published().last().unwrap());
}

#[test]
fn no_pass_is_ever_made_without_a_stopped_anchor() {
    // Holding with nothing reported: without a provider the ask is declined at once, no pause.
    let mut r = Rig::new();
    let id = r.request();
    r.become_holder(taken(1), Vec::new(), Via::Take);
    assert_eq!(kind(r.outcome(id)), "play");
    ask(&mut r);
    assert!(r.named("pass").is_empty());
    assert_eq!(r.named("decline").len(), 1);
    assert_eq!(pass_failed(&r), [NO_STOPPED_ANCHOR]);
    assert!(r.pauses().is_empty());
    assert!(r.m.state().is_holder);
    // With a provider that has nothing or fails: paused, then declined, still holding.
    for reading in [Reading::NothingLoaded, Reading::Failed] {
        let mut r = Rig::with(|o| o.position_provider = true);
        r.request();
        r.become_holder(taken(1), Vec::new(), Via::Take);
        ask(&mut r);
        r.read(reading);
        no_empty_pass(&r.log);
        assert!(r.named("pass").is_empty());
        assert_eq!(r.named("decline").len(), 1);
        assert_eq!(pass_failed(&r), [NO_STOPPED_ANCHOR]);
        assert_eq!(r.pauses().len(), 1);
        assert!(r.m.state().is_holder);
    }
}

#[test]
fn waiting_requests_are_bounded() {
    let mut r = Rig::new();
    r.following(&anchor(0, 10_000, 1_000, true), 0);
    let ids: Vec<u64> = (0..MAX_WAITING_REQUESTS + 2).map(|_| r.request()).collect();
    assert_eq!(r.named("ask").len(), 1);
    for id in &ids[..MAX_WAITING_REQUESTS] {
        assert_eq!(kind(r.outcome(*id)), "waiting");
    }
    for id in &ids[MAX_WAITING_REQUESTS..] {
        assert_eq!(local_reason(r.outcome(*id)), Some(Unavailable::TooManyRequests));
    }
}

#[test]
fn spent_counters_fail_closed_and_never_reuse_an_id() {
    let mut r = Rig::new();
    r.following(&anchor(0, 10_000, 1_000, true), 0);
    r.m.set_counters_for_tests(u64::MAX - 1);
    let id = r.request();
    assert_eq!(id, u64::MAX - 1);
    // The ask took the last command ID; the take found none and the machine failed closed.
    let ids: Vec<u64> = r.log.iter().filter_map(|e| match e {
        Effect::Cell { id, .. } => Some(*id),
        _ => None,
    }).collect();
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), ids.len(), "an ID was reused");
    assert!(!ids.contains(&u64::MAX));
    assert_eq!(local_reason(r.outcome(id)), Some(Unavailable::CellFailed { reason: "exhausted".into() }));
    let before = cells(&r.log).len();
    let (spent, e) = r.m.request_playback(r.now);
    r.keep(e.clone());
    assert_eq!(spent, None, "no ID is issued");
    assert!(matches!(&e[0], Effect::RequestRefused { outcome: Outcome::PlayLocally { reason: Unavailable::Exhausted, .. } }));
    r.update(playback(1, 1_000, true));
    r.advance(60_000);
    assert_eq!(cells(&r.log).len(), before, "nothing more is issued");
}

#[test]
fn per_member_maps_are_bounded() {
    let mut r = Rig::new();
    r.following(&anchor(0, 10_000, 1_000, true), 0);
    for k in 0..(MAX_TRACKED_MEMBERS as u64 * 2) {
        let member = format!("m{k:05}");
        r.event(Event::PresenceChanged { member: member.clone(), payload: Some(Bytes(br#"{"label":"x","playing":false}"#.to_vec())) });
        r.event(Event::OffsetChanged { peer: member, offset: 1, error: 1 });
    }
    // The holder's label survives the churn.
    assert_eq!(r.m.state().holder.unwrap().label.as_deref(), Some("Car"));
}

#[test]
fn a_request_during_a_pass_waits_even_while_the_stream_is_down() {
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(10_000, 1_000);
    ask(&mut r);
    let e = r.m.stream(false, r.now);
    r.keep(e);
    let id = r.request();
    assert_eq!(kind(r.outcome(id)), "waiting");
    r.read(Reading::NothingLoaded);
    r.yielded(Claim::passed(2, OTHER, ME));
    assert_eq!(local_reason(r.outcome(id)), Some(Unavailable::StreamDown));
}

#[test]
fn a_received_state_equal_to_this_devices_anchor_is_not_its_own() {
    let mut r = Rig::new();
    r.following(&anchor(0, 9_000, 1_000, true), 0);
    let mine = anchor(500, 10_000, 1_000, true);
    r.update(playback(500, 1_000, true));
    assert_eq!(r.m.state().local_anchor.unwrap(), mine);
    // The core's state happens to be the same bytes, but this device never supplied them.
    r.become_holder(taken(2), mine.encode(), Via::Take);
    let last = r.published().last().unwrap().clone();
    assert!(!last.playing(), "published paused, as a received state");
}


#[test]
fn a_stopped_publish_the_endpoint_refuses_never_unlocks_the_pass_in_either_order() {
    for refusal_first in [true, false] {
        let mut r = Rig::new();
        r.holding(5_000, 1_000);
        r.hold_publish = true;
        ask(&mut r);
        let (id, _, _) = r.last_publish();
        let refuse = Event::Rejected { command: "publish".into(), reason: "seq-exhausted".into() };
        if refusal_first {
            r.event(refuse);
            let e = r.m.command_result(id, None, r.now);
            r.keep(e);
        } else {
            let e = r.m.command_result(id, None, r.now);
            r.keep(e);
            r.event(refuse);
        }
        assert!(r.named("pass").is_empty(), "refusal first: {refusal_first}");
        assert_eq!(r.named("decline").len(), 1);
        assert_eq!(pass_failed(&r), ["seq-exhausted"]);
        assert!(r.m.state().is_holder);
        assert_eq!(r.pauses().len(), 1);
    }
    // No evidence at all: no pass, by the gate's deadline.
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    r.hold_publish = true;
    ask(&mut r);
    let (id, _, _) = r.last_publish();
    let e = r.m.command_result(id, None, r.now);
    r.keep(e);
    r.advance(300);
    assert!(r.named("pass").is_empty());
    assert_eq!(pass_failed(&r), [PUBLISH_UNCONFIRMED]);
}

#[test]
fn a_second_asker_during_a_handover_is_declined_at_once() {
    const THIRD: &str = "cccc";
    // While the player is read.
    let mut r = Rig::with(|o| o.position_provider = true);
    r.holding(5_000, 1_000);
    ask(&mut r);
    r.event(Event::AskReceived { from: THIRD.into() });
    r.event(Event::AskReceived { from: OTHER.into() });
    assert_eq!(r.named("decline"), vec![&CellCommand::Decline { to: THIRD.into() }]);
    r.read(Reading::Player(playback(5_100, 1_000, false)));
    assert_eq!(r.named("pass").len(), 1);
    // While the stopped anchor's publish is outstanding.
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    r.hold_publish = true;
    ask(&mut r);
    r.event(Event::AskReceived { from: THIRD.into() });
    assert_eq!(r.named("decline"), vec![&CellCommand::Decline { to: THIRD.into() }]);
    let (_, message, payload) = r.last_publish();
    r.ordered(message, payload);
    assert!(matches!(r.named("pass")[..], [CellCommand::Pass { to, .. }] if to == OTHER));
    assert_eq!(r.pauses().len(), 1);
}

#[test]
fn wrong_and_duplicate_command_results_change_nothing() {
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    r.hold_publish = true;
    ask(&mut r);
    let (id, message, payload) = r.last_publish();
    for wrong in [id + 1_000, 0, u64::MAX] {
        let e = r.m.command_result(wrong, Some("store"), r.now);
        assert!(cells(&e).is_empty() && pass_failed(&r).is_empty());
    }
    r.ordered(message, payload.clone());
    assert_eq!(r.named("pass").len(), 1);
    // A late failure or a repeat of the evidence makes no second pass and no decline.
    let e = r.m.command_result(id, Some("store"), r.now);
    r.keep(e);
    r.ordered(message, payload);
    assert_eq!(r.named("pass").len(), 1);
    assert!(r.named("decline").is_empty());
}

#[test]
fn closing_or_leaving_while_the_gate_is_open_passes_nothing() {
    for leave in [false, true] {
        let mut r = Rig::new();
        r.holding(5_000, 1_000);
        r.hold_publish = true;
        ask(&mut r);
        let (_, message, payload) = r.last_publish();
        let e = if leave { r.m.leave(r.now) } else { r.m.close(r.now) };
        r.keep(e);
        r.ordered(message, payload);
        assert!(r.named("pass").is_empty(), "leave: {leave}");
        assert_eq!(r.pauses().len(), 1);
        assert_eq!(r.named("leave").len(), usize::from(leave));
    }
}

#[test]
fn a_provider_that_keeps_failing_does_not_pause_the_holder_again() {
    /// A holder with nothing reported whose provider fails, after one failed ask.
    fn failed_once() -> Rig {
        let mut r = Rig::with(|o| o.position_provider = true);
        let id = r.request();
        r.become_holder(taken(1), Vec::new(), Via::Take);
        assert_eq!(kind(r.outcome(id)), "play");
        ask(&mut r);
        r.read(Reading::Failed);
        assert_eq!((r.pauses().len(), r.named("decline").len()), (1, 1));
        assert!(r.m.state().is_holder);
        r
    }
    // Latched: the next asks are declined at once, without a pause or a reading.
    let mut r = failed_once();
    let reads = r.reads().len();
    ask(&mut r);
    ask(&mut r);
    assert_eq!((r.pauses().len(), r.named("decline").len(), r.reads().len()), (1, 3, reads));
    // A player update reopens the handover (and now there is a stopped anchor to pass).
    r.update(playback(4_000, 1_000, false));
    ask(&mut r);
    assert_eq!(r.pauses().len(), 2);
    r.read(Reading::Failed);
    assert_eq!(pass_snapshot(&r).position_ms(), 4_000);
    // The cooldown (holderTimeoutMs, 1,500 ms here) reopens it too.
    let mut r = failed_once();
    r.advance(1_499);
    ask(&mut r);
    assert_eq!(r.pauses().len(), 1);
    r.advance(1);
    ask(&mut r);
    assert_eq!(r.pauses().len(), 2);
    // And so does a provider change.
    let mut r = failed_once();
    r.m.set_position_provider(true);
    ask(&mut r);
    assert_eq!(r.pauses().len(), 2);
}


#[test]
fn only_this_devices_message_for_the_stopped_anchor_confirms_it() {
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    let (_, old, old_payload) = r.last_publish();
    r.hold_publish = true;
    ask(&mut r);
    let (_, message, payload) = r.last_publish();
    // Another member's message with the same id, and this device's earlier message, do not.
    let e = r.m.cell_event(
        Event::Message { claim: taken(1), seq: 2, origin: OTHER.into(), id: message, payload: payload.clone() },
        r.now,
    );
    r.keep(e);
    r.ordered(old, old_payload);
    assert!(r.named("pass").is_empty());
    r.ordered(message, payload);
    assert_eq!(r.named("pass").len(), 1);
}

#[test]
fn an_earlier_publishs_refusal_during_the_gate_is_not_the_stopped_anchors() {
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    r.hold_publish = true;
    // An update's publish whose outcome is still unknown when the ask comes.
    r.update(playback(5_500, 1_000, true));
    ask(&mut r);
    let (_, message, payload) = r.last_publish();
    r.event(Event::Rejected { command: "publish".into(), reason: "too-large".into() });
    assert!(pass_failed(&r).is_empty(), "the refusal was the earlier publish's");
    r.ordered(message, payload);
    assert_eq!(r.named("pass").len(), 1);
}

#[test]
fn a_failed_handover_latches_only_its_asker() {
    const HOSTILE: &str = "dddd";
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    r.hold_publish = true;
    let refuse = |r: &mut Rig| r.event(Event::Rejected { command: "publish".into(), reason: "seq-exhausted".into() });
    // The hostile asker's handover fails; it is then declined without a pause.
    r.event(Event::AskReceived { from: HOSTILE.into() });
    refuse(&mut r);
    assert_eq!(r.pauses().len(), 1);
    r.event(Event::AskReceived { from: HOSTILE.into() });
    assert_eq!(r.pauses().len(), 1);
    assert_eq!(r.named("decline").len(), 2);
    // A legitimate asker in between is served: one pause, and the pass.
    ask(&mut r);
    assert_eq!(r.pauses().len(), 2);
    let (_, message, payload) = r.last_publish();
    r.ordered(message, payload);
    assert!(matches!(r.named("pass")[..], [CellCommand::Pass { to, .. }] if to == OTHER));
}

#[test]
fn updates_do_not_lift_a_failed_publishs_latch() {
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    r.hold_publish = true;
    ask(&mut r);
    r.event(Event::Rejected { command: "publish".into(), reason: "seq-exhausted".into() });
    assert_eq!(r.pauses().len(), 1);
    // The player reports every second; the asker keeps asking: no pause until the cooldown.
    for k in 1..=4u64 {
        r.advance(300);
        r.update(playback(5_000 + k * 300, 1_000, true));
        ask(&mut r);
    }
    assert_eq!(r.pauses().len(), 1);
    r.advance(300);
    ask(&mut r);
    assert_eq!(r.pauses().len(), 2, "the cooldown (1,500 ms) lifts it");
}


#[test]
fn a_full_latch_table_never_evicts_and_declines_unseen_askers_without_a_pause() {
    let mut r = Rig::with(|o| o.position_provider = true);
    r.request();
    r.become_holder(taken(1), Vec::new(), Via::Take);
    let asker = |k: usize| format!("a{k:05}");
    // Fill the table: every asker's handover fails (nothing to pass), one pause each.
    for k in 0..MAX_TRACKED_MEMBERS {
        r.event(Event::AskReceived { from: asker(k) });
        r.read(Reading::NothingLoaded);
    }
    let pauses = r.pauses().len();
    assert_eq!(pauses, MAX_TRACKED_MEMBERS);
    let reads = r.reads().len();
    // The first latched asker is still latched, and an unseen one is declined the same way.
    r.event(Event::AskReceived { from: asker(0) });
    r.event(Event::AskReceived { from: "zzzz".into() });
    assert_eq!((r.pauses().len(), r.reads().len()), (pauses, reads));
    assert!(matches!(r.named("decline")[..], [.., CellCommand::Decline { to: a }, CellCommand::Decline { to: z }] if *a == asker(0) && z == "zzzz"));
    // Once the latches expire, both are served.
    r.advance(1_500);
    r.event(Event::AskReceived { from: "zzzz".into() });
    assert_eq!(r.pauses().len(), pauses + 1);
    r.read(Reading::NothingLoaded);
    r.event(Event::AskReceived { from: asker(0) });
    assert_eq!(r.pauses().len(), pauses + 2);
}

// ---------------------------------------------------------------------------------------------
// Properties over random inputs.

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// One random input, applied to the rig with a plausible scripted cell; returns its effects.
fn random_step(r: &mut Rig, rng: &mut Rng, term: &mut u64) -> Vec<Effect> {
    let now = r.now;
    match rng.below(16) {
        0 => {
            let (_, e) = r.m.request_playback(now);
            e
        }
        1 => r.m.cancel_request(None, now),
        2 => r.m.update(&playback(rng.below(100_000), 1_000, rng.below(2) == 0), now).unwrap(),
        3 => r.raw_event(Event::AskReceived { from: OTHER.into() }),
        4 => {
            *term += 1;
            r.view.holder = Some(ME.into());
            r.view.is_holder = true;
            let via = if rng.below(2) == 0 { Via::Take } else { Via::Pass };
            let claim = if via == Via::Pass { passed_to_me(*term) } else { taken(*term) };
            r.raw_event(Event::BecameHolder { claim, snapshot: Bytes(anchor(1, now, 1_000, false).encode()), via })
        }
        5 => {
            *term += 1;
            let to = if rng.below(2) == 0 { Claim::passed(*term, OTHER, ME) } else { Claim::new(*term, 0, OTHER) };
            r.view.holder = Some(OTHER.into());
            r.view.is_holder = false;
            r.raw_event(Event::Yielded { to })
        }
        6 => r.raw_event(Event::Declined { from: OTHER.into() }),
        7 => r.raw_event(Event::Rejected { command: "pass".into(), reason: "no-ask".into() }),
        8 => match r.reads().last().copied() {
            Some((id, _)) => r.m.position_read(id, Reading::Player(playback(7, 1_000, false)), now),
            None => Vec::new(),
        },
        9 => {
            r.now += rng.below(3_000);
            r.m.tick(r.now)
        }
        10 => r.m.stream(rng.below(4) != 0, now),
        11 => {
            let ids: Vec<u64> = r.log.iter().filter_map(|e| match e {
                Effect::Cell { id, .. } => Some(*id),
                _ => None,
            }).collect();
            if ids.is_empty() {
                Vec::new()
            } else {
                let id = ids[rng.below(ids.len() as u64) as usize];
                let failure = (rng.below(2) == 0).then_some("failed");
                r.m.command_result(id, failure, now)
            }
        }
        12 => r.raw_event(Event::HolderLapsed { holder: OTHER.into() }),
        13 => {
            r.view.holder = Some(OTHER.into());
            r.raw_event(Event::HolderChanged { claim: Some(Claim::new(*term, 0, OTHER)) })
        }
        14 => r.m.resumed(now),
        _ => {
            let n = r.reads().len();
            if n > 0 && rng.below(2) == 0 {
                r.now += 100;
                r.m.tick(r.now)
            } else {
                r.m.cancel_request(Some(rng.below(8)), now)
            }
        }
    }
}

#[test]
fn exactly_one_pause_per_loss_of_the_role_and_never_two_outstanding_asks() {
    for seed in 1..=300u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut r = Rig::with(|o| o.position_provider = seed % 2 == 0);
        let mut term = 1;
        let mut ask_open = false;
        for step in 0..=300 {
            let was = r.m.state().is_holder;
            let e = if step == 300 { r.m.close(r.now) } else { random_step(&mut r, &mut rng, &mut term) };
            r.log.extend(e.iter().cloned());
            no_empty_pass(&e);
            let is = r.m.state().is_holder;
            let paused = pauses(&e).len();
            assert!(paused <= 1, "seed {seed} step {step}: {paused} pauses in one call");
            assert_eq!(paused == 1, was && !is, "seed {seed} step {step}: holder {was} -> {is}, {paused} pauses: {e:?}");
            for c in cells(&e) {
                if *c == CellCommand::Ask {
                    assert!(!ask_open, "seed {seed} step {step}: a second ask while one is outstanding");
                    ask_open = true;
                }
            }
            if !r.m.state().requesting {
                ask_open = false;
            }
            // Every request is answered exactly once.
            let mut answered = std::collections::BTreeSet::new();
            for x in &r.log {
                if let Effect::Resolved { request, .. } = x {
                    assert!(answered.insert(*request), "seed {seed}: request {request} answered twice");
                }
            }
        }
        // After close every request has been answered.
        assert!(!r.m.state().requesting, "seed {seed}");
        assert!(r.m.next_deadline().is_none());
    }
}

// --- The rules both machines share ---------------------------------------------------------------
//
// The reading-now machine (`v06_reading_now_machine.rs`) has tests of the same four names: the
// role rules the two cells share (`docs/reading-now-cell.md` §3), so that a later extraction of
// the common part is a pure move.

#[test]
fn role_rule_one_stop_per_loss_of_the_role() {
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    // Lost by a pass: one stop when the pass begins, none when the core reports the yield.
    ask(&mut r);
    assert_eq!(r.pauses().len(), 1);
    r.yielded(Claim::passed(2, OTHER, ME));
    assert_eq!(r.pauses().len(), 1);
    // Lost by displacement: one stop.
    r.become_holder(passed_to_me(3), anchor(6_000, r.now, 1_000, false).encode(), Via::Pass);
    r.yielded(Claim::new(4, 0, OTHER));
    assert_eq!(r.pauses().len(), 2);
    // Not holding: a failed cell stops nothing.
    let e = r.m.cell_failed("store", r.now);
    r.keep(e);
    assert_eq!(r.pauses().len(), 2);
    // Lost by closing while holding: one stop, and none for closing twice.
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    let e = r.m.close(r.now);
    r.keep(e);
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(r.pauses().len(), 1);
}

#[test]
fn role_rule_pass_only_after_the_ordered_stopped_anchor_is_seen() {
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    r.hold_publish = true;
    ask(&mut r);
    assert!(r.named("pass").is_empty(), "the stopped anchor is published alone");
    let (id, message, payload) = r.last_publish();
    // A successful result is not evidence that it was ordered.
    let e = r.m.command_result(id, None, r.now);
    r.keep(e);
    assert!(r.named("pass").is_empty(), "a result is not evidence of ordering");
    // Nor is another member's message with the same id.
    r.event(Event::Message {
        claim: Claim::new(1, 0, OTHER),
        seq: 1,
        origin: OTHER.into(),
        id: message,
        payload: payload.clone(),
    });
    assert!(r.named("pass").is_empty(), "only this device's own message confirms it");
    // This device's own message for it is; the pass carries the very bytes published.
    r.ordered(message, payload.clone());
    match r.named("pass")[..] {
        [CellCommand::Pass { to, snapshot }] => {
            assert_eq!(to, OTHER);
            assert_eq!(snapshot, &payload);
        }
        ref p => panic!("{p:?}"),
    }
    no_empty_pass(&r.log);
}

#[test]
fn role_rule_a_failed_handover_latches_only_its_asker() {
    const THIRD: &str = "cccc";
    let mut r = Rig::new();
    r.holding(5_000, 1_000);
    r.hold_publish = true;
    let refuse = |r: &mut Rig| r.event(Event::Rejected { command: "publish".into(), reason: "seq-exhausted".into() });
    // The first asker's handover fails; it is then declined without another stop.
    r.event(Event::AskReceived { from: THIRD.into() });
    refuse(&mut r);
    assert_eq!(r.pauses().len(), 1);
    assert_eq!(pass_failed(&r), ["seq-exhausted"]);
    assert!(r.m.state().is_holder, "the role is kept");
    r.event(Event::AskReceived { from: THIRD.into() });
    assert_eq!(r.pauses().len(), 1);
    assert_eq!(r.named("decline").len(), 2);
    // Another asker in between is served: one stop, and the pass.
    ask(&mut r);
    assert_eq!(r.pauses().len(), 2);
    let (_, message, payload) = r.last_publish();
    r.ordered(message, payload);
    assert!(matches!(r.named("pass")[..], [CellCommand::Pass { to, .. }] if to == OTHER));
}

#[test]
fn role_rule_own_state_is_by_provenance_not_equality() {
    // A received state that happens to equal this device's anchor is received: published as a
    // stopped position, not as this device's playback.
    let mut r = Rig::new();
    r.following(&anchor(0, 9_000, 1_000, true), 0);
    r.update(playback(500, 1_000, true));
    let mine = r.m.state().local_anchor.unwrap();
    assert!(mine.playing());
    r.become_holder(taken(2), mine.encode(), Via::Take);
    assert!(!r.published().last().unwrap().playing(), "published stopped, as a received state");
    // The state this device supplied with its join is its own: published playing, as it is.
    let kept = anchor(7_000, 9_000, 1_000, true);
    let mut r = Rig::with(|o| o.restored_anchor = Some(anchor(7_000, 9_000, 1_000, true)));
    assert_eq!(r.m.join_state(), Some(kept.encode()));
    r.become_holder(taken(1), kept.encode(), Via::Take);
    let last = r.published().last().unwrap().clone();
    assert!(last.playing(), "its own state is published as it is");
    assert_eq!((last.episode(), last.rate_permille()), (kept.episode(), kept.rate_permille()));
}
