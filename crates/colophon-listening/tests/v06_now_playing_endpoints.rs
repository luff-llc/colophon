//! The now-playing machine driven against real session endpoints of two members, in process,
//! over a home carrier that delivers every frame after 20 ms: the adapter loop of
//! `docs/now-playing-core.md` written as a test. Handoff by ask and pass, lapse and take, a
//! restarted holder retaking (gated first), and both devices pressing Play at once.
#![allow(clippy::unwrap_used)]
#[path = "../../colophon-core/tests/v06_codec_support/mod.rs"]
mod v06_codec_support;

use colophon_core::v06::session::endpoint::{Effect as EpEffect, Endpoint, Step};
use colophon_core::v06::session::keys::SessionAccount;
use colophon_core::v06::session::{Bytes, Command, Persisted, Policy};
use colophon_listening::now_playing::*;
use std::collections::VecDeque;
use v06_codec_support::*;

/// A device: its endpoint, its machine and a simulated player.
struct Device {
    ep: Endpoint,
    np: NowPlaying,
    /// The player: what it plays and since when (position at `since` on this clock).
    player: Option<(Playback, u64)>,
    pauses: Vec<PauseReason>,
    outcomes: Vec<(u64, Outcome)>,
    closed: bool,
}

struct Flight {
    at: u64,
    to: usize,
    bytes: Vec<u8>,
}

struct World {
    d: Vec<Device>,
    /// Device 0's cell host holds publishes this long (a slow durable write), and every command
    /// after them, in order.
    delay_publish_ms: u64,
    delayed: VecDeque<(u64, u64, CellCommand)>,
    flights: Vec<Flight>,
    now: u64,
    silent: Vec<bool>,
}

fn view_of(ep: &Endpoint) -> CellView {
    let m = ep.machine();
    CellView {
        holder: m.holder().map(str::to_owned),
        is_holder: m.is_holder(),
        gated: m.view().gated,
        entitled: ep.entitled(),
        can_write: m.can_write(),
    }
}

fn make(m: &v06_codec_support::Member, view: &SessionAccount, random: u8, persisted: Option<Persisted>, restored: Option<Anchor>) -> Device {
    let mut ep = Endpoint::new(
        cell(),
        &m.id,
        Policy::default(),
        persisted,
        view.clone(),
        &mut [random; 32],
        [random ^ 0x5a; 16],
        clock(0),
    )
    .unwrap();
    let body = ep.begin_delegation(t0(), t0() + 86_400_000).unwrap();
    ep.finish_delegation(&body, &host_sign(m, &body), clock(0)).unwrap();
    let mut o = Options::new(&format!("device {random}"));
    o.position_provider = true;
    o.restored_anchor = restored;
    let np = NowPlaying::new(&m.id, &Policy::default(), o, [random; 16]).unwrap();
    Device { ep, np, player: None, pauses: Vec::new(), outcomes: Vec::new(), closed: false }
}

impl Device {
    /// The player's position now.
    fn position(&self, now: u64) -> Option<Playback> {
        self.player.as_ref().map(|(p, since)| {
            let mut p = p.clone();
            if p.playing {
                p.position_ms += (now - since) * p.rate_permille / 1_000;
            }
            p
        })
    }
}

impl World {
    fn new(d: Vec<Device>) -> Self {
        let n = d.len();
        Self { d, flights: Vec::new(), now: 1_000, silent: vec![false; n], delay_publish_ms: 0, delayed: VecDeque::new() }
    }
    fn post(&mut self, from: usize, step: Step) -> Vec<colophon_core::v06::session::Event> {
        let mut events = Vec::new();
        for e in step.effects {
            match e {
                EpEffect::Send { bytes, .. } => {
                    if self.silent[from] {
                        continue;
                    }
                    for to in 0..self.d.len() {
                        if to != from {
                            self.flights.push(Flight { at: self.now + 20, to, bytes: bytes.clone() });
                        }
                    }
                }
                EpEffect::Event(ev) => events.push(ev),
                EpEffect::Persist { .. } => {}
                EpEffect::Unsent { kind, error } => panic!("unsent {kind}: {error}"),
            }
        }
        events
    }
    /// An endpoint step: its frames go out, then the machine gets the view and each event.
    fn after_step(&mut self, i: usize, step: Step) {
        let events = self.post(i, step);
        let now = self.now;
        let view = view_of(&self.d[i].ep);
        let mut fx: VecDeque<Effect> = self.d[i].np.cell_view(view, now).into();
        for ev in events {
            fx.extend(self.d[i].np.cell_event(ev, now));
        }
        self.carry(i, fx);
    }
    /// The adapter: carry out the machine's effects in order.
    fn carry(&mut self, i: usize, mut fx: VecDeque<Effect>) {
        let now = self.now;
        while let Some(e) = fx.pop_front() {
            match e {
                Effect::Cell { id, command } => {
                    let slow = matches!(command, CellCommand::Publish { .. }) && self.delay_publish_ms > 0;
                    if i == 0 && (slow || !self.delayed.is_empty()) {
                        self.delayed.push_back((now + self.delay_publish_ms, id, command));
                        continue;
                    }
                    let step = self.d[i].ep.command(command.to_core(), clock(now), &epochs());
                    let events = self.post(i, step);
                    let view = view_of(&self.d[i].ep);
                    fx.extend(self.d[i].np.cell_view(view, now));
                    for ev in events {
                        fx.extend(self.d[i].np.cell_event(ev, now));
                    }
                    fx.extend(self.d[i].np.command_result(id, None, now));
                }
                Effect::PausePlayer { reason } => {
                    let d = &mut self.d[i];
                    if let Some(p) = d.position(now) {
                        d.player = Some((Playback { playing: false, ..p }, now));
                    }
                    d.pauses.push(reason);
                }
                Effect::ReadPosition { read, .. } => {
                    let reading = match self.d[i].position(now) {
                        Some(p) => Reading::Player(p),
                        None => Reading::NothingLoaded,
                    };
                    fx.extend(self.d[i].np.position_read(read, reading, now));
                }
                Effect::Resolved { request, outcome } => {
                    if let Outcome::Play { start: Some(s) } | Outcome::PlayLocally { start: Some(s), .. } = &outcome {
                        let p = Playback {
                            episode: s.anchor.episode().into(),
                            show: s.anchor.show().into(),
                            position_ms: s.position_ms,
                            rate_permille: s.anchor.rate_permille(),
                            playing: true,
                        };
                        self.d[i].player = Some((p, now));
                    }
                    self.d[i].outcomes.push((request, outcome));
                }
                Effect::CloseCell => self.d[i].closed = true,
                Effect::RequestRefused { .. }
                | Effect::PassFailed { .. }
                | Effect::OtherState { .. }
                | Effect::AvailabilityChanged { .. }
                | Effect::StateChanged => {}
            }
        }
    }
    fn join(&mut self, i: usize, persisted: Option<Persisted>) {
        let state = self.d[i].np.join_state().map(Bytes);
        let step = self.d[i].ep.command(Command::Join { state }, clock(self.now), &epochs());
        self.post(i, step);
        let ep = &self.d[i].ep;
        let st = ep.machine().state().0.clone();
        let opened = CellOpened { view: view_of(ep), persisted, state: (!st.is_empty()).then_some(st) };
        let fx = self.d[i].np.opened(opened, self.now);
        self.carry(i, fx.into());
    }
    fn request(&mut self, i: usize) -> u64 {
        let (id, fx) = self.d[i].np.request_playback(self.now);
        self.carry(i, fx.into());
        id.unwrap()
    }
    fn update(&mut self, i: usize, p: Playback) {
        self.d[i].player = Some((p.clone(), self.now));
        let fx = self.d[i].np.update(&p, self.now).unwrap();
        self.carry(i, fx.into());
    }
    fn outcome(&self, i: usize, id: u64) -> Option<&Outcome> {
        self.d[i].outcomes.iter().find(|(r, _)| *r == id).map(|(_, o)| o)
    }
    fn run_until(&mut self, until: u64) {
        while self.now < until {
            self.now += 10;
            let now = self.now;
            while self.delayed.front().is_some_and(|(at, _, _)| *at <= now) {
                if let Some((_, id, command)) = self.delayed.pop_front() {
                    let step = self.d[0].ep.command(command.to_core(), clock(now), &epochs());
                    let events = self.post(0, step);
                    let view = view_of(&self.d[0].ep);
                    let mut fx: VecDeque<Effect> = self.d[0].np.cell_view(view, now).into();
                    for ev in events {
                        fx.extend(self.d[0].np.cell_event(ev, now));
                    }
                    fx.extend(self.d[0].np.command_result(id, None, now));
                    let held = std::mem::replace(&mut self.delay_publish_ms, 0);
                    self.carry(0, fx);
                    self.delay_publish_ms = held;
                }
            }
            let (due, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.flights).into_iter().partition(|f| f.at <= now);
            self.flights = rest;
            for f in due {
                if self.silent[f.to] || self.d[f.to].closed {
                    continue;
                }
                let step = self.d[f.to].ep.receive(&f.bytes, clock(now), &epochs());
                self.after_step(f.to, step);
            }
            for i in 0..self.d.len() {
                if self.silent[i] || self.d[i].closed {
                    continue;
                }
                if self.d[i].ep.next_deadline().is_some_and(|d| d <= now) {
                    let step = self.d[i].ep.tick(clock(now), &epochs());
                    self.after_step(i, step);
                }
                if self.d[i].np.next_deadline().is_some_and(|d| d <= now) {
                    let fx = self.d[i].np.tick(now);
                    self.carry(i, fx.into());
                }
            }
        }
    }
    fn holder(&self, i: usize) -> Option<String> {
        self.d[i].ep.machine().holder().map(str::to_owned)
    }
}

fn ep1(position: u64) -> Playback {
    Playback { episode: "ep-1".into(), show: "show-1".into(), position_ms: position, rate_permille: 1_250, playing: true }
}

/// a holds the cell and plays at 1.25x; b follows.
fn a_plays() -> (World, String, String) {
    let w = world();
    let view = w.view();
    let mut world = World::new(vec![make(&w.a, &view, 31, None, None), make(&w.b, &view, 32, None, None)]);
    world.join(0, None);
    world.join(1, None);
    world.run_until(2_000);
    let id = world.request(0);
    world.run_until(2_500);
    assert!(matches!(world.outcome(0, id), Some(Outcome::Play { .. })), "{:?}", world.d[0].outcomes);
    world.update(0, ep1(60_000));
    world.run_until(10_000);
    assert_eq!(world.holder(1).as_deref(), Some(w.a.id.as_str()));
    (world, w.a.id.clone(), w.b.id.clone())
}

#[test]
fn a_handoff_by_ask_and_pass_starts_from_the_exact_stopped_position() {
    let (mut w, a, b) = a_plays();
    assert!(w.d[1].np.state().last_anchor.is_some(), "b follows a's anchor");
    let id = w.request(1);
    w.run_until(w.now + 3_000);
    let start = match w.outcome(1, id) {
        Some(Outcome::Play { start: Some(s) }) => s.clone(),
        o => panic!("{o:?}"),
    };
    assert_eq!(start.source, StartSource::Passed { from: a.clone() });
    // a paused once, then read its player: that position is b's start, exactly.
    assert_eq!(w.d[0].pauses.len(), 1);
    assert!(matches!(&w.d[0].pauses[0], PauseReason::Passed { to } if to.id == b));
    let stopped = w.d[0].player.as_ref().unwrap().0.position_ms;
    assert_eq!(start.position_ms, stopped);
    assert!(!w.d[0].player.as_ref().unwrap().0.playing);
    // Both agree that b holds; a follows b's anchor, which is playing from there.
    w.run_until(w.now + 2_000);
    assert_eq!(w.holder(0).as_deref(), Some(b.as_str()));
    assert_eq!(w.holder(1).as_deref(), Some(b.as_str()));
    let s0 = w.d[0].np.state();
    let s1 = w.d[1].np.state();
    assert!(!s0.is_holder && s1.is_holder);
    let last = s0.last_anchor.unwrap();
    assert_eq!((last.position_ms(), last.playing()), (stopped, true));
}

#[test]
fn a_lapsed_holder_is_taken_over_and_pauses_once_when_it_returns() {
    let (mut w, a, b) = a_plays();
    w.silent[0] = true;
    let id = w.request(1);
    // b asked a holder that hears nothing: the core takes after askTimeoutMs without holder
    // frames, well before the request deadline.
    w.run_until(w.now + 5_000);
    let start = match w.outcome(1, id) {
        Some(Outcome::Play { start: Some(s) }) => s.clone(),
        o => panic!("{o:?}"),
    };
    assert_eq!(start.source, StartSource::Taken { from: Some(a.clone()) });
    assert!(start.position_ms >= 60_000, "projected from a's last anchor");
    assert!(w.d[1].np.state().is_holder);
    // a never heard anything and kept playing locally (§S0 rule 1). It comes back.
    assert!(w.d[0].pauses.is_empty());
    w.silent[0] = false;
    w.run_until(w.now + 20_000);
    assert_eq!(w.holder(0).as_deref(), Some(b.as_str()));
    assert_eq!(w.d[0].pauses.len(), 1, "{:?}", w.d[0].pauses);
    assert!(matches!(&w.d[0].pauses[0], PauseReason::Displaced { .. }));
    assert!(!w.d[0].np.state().is_holder);
}

#[test]
fn a_restarted_holder_is_gated_then_retakes_with_its_kept_anchor() {
    let (mut w, a, _b) = a_plays();
    // a pauses (so the kept anchor is true when it restarts) and the process ends.
    w.update(0, Playback { playing: false, ..ep1(70_000) });
    w.run_until(w.now + 1_000);
    let kept = w.d[0].np.state().local_anchor.unwrap();
    let persisted = w.d[0].ep.machine().persisted();
    let fx = w.d[0].np.close(w.now);
    w.carry(0, fx.into());
    let members = world();
    let view = members.view();
    let mut again = make(&members.a, &view, 41, persisted.clone(), Some(kept.clone()));
    again.player = Some((Playback { playing: false, ..ep1(70_000) }, w.now));
    w.d[0] = again;
    w.join(0, persisted);
    let s = w.d[0].np.state();
    assert!(s.is_holder && s.gated, "a restarted holder holds, gated: {s:?}");
    w.run_until(w.now + 3_000);
    let s = w.d[0].np.state();
    assert!(s.is_holder && !s.gated);
    assert!(w.d[0].pauses.is_empty());
    assert_eq!(w.holder(1).as_deref(), Some(a.as_str()));
    // It published its own kept anchor, not a stranger's, paused where it was.
    let last = w.d[1].np.state().last_anchor.unwrap();
    assert_eq!((last.position_ms(), last.playing()), (kept.position_ms(), false));
}

#[test]
fn both_devices_pressing_play_together_converge_on_one_holder() {
    let w = world();
    let view = w.view();
    let mut world = World::new(vec![make(&w.a, &view, 51, None, None), make(&w.b, &view, 52, None, None)]);
    world.join(0, None);
    world.join(1, None);
    world.run_until(2_000);
    world.update(0, ep1(1_000));
    world.update(1, Playback { episode: "ep-2".into(), ..ep1(5_000) });
    let ra = world.request(0);
    let rb = world.request(1);
    world.run_until(world.now + 30_000);
    let ha = world.holder(0);
    let hb = world.holder(1);
    assert!(ha.is_some() && ha == hb, "{ha:?} {hb:?}");
    let winner = if ha.as_deref() == Some(w.a.id.as_str()) { 0 } else { 1 };
    let loser = 1 - winner;
    assert!(world.d[winner].np.state().is_holder);
    assert!(!world.d[loser].np.state().is_holder);
    // Each device paused exactly as often as it lost the role: the winner not at all after its
    // last gain, the loser once per loss (at least once if it ever held).
    assert!(world.outcome(0, ra).is_some() && world.outcome(1, rb).is_some());
    let lost = world.d[loser].pauses.len();
    let held = world.d[loser].outcomes.iter().any(|(_, o)| matches!(o, Outcome::Play { .. }));
    assert_eq!(lost, usize::from(held), "{:?}", world.d[loser].pauses);
}

#[test]
fn an_asker_is_declined_when_the_holder_has_nothing_to_pass() {
    let w = world();
    let view = w.view();
    let mut world = World::new(vec![make(&w.a, &view, 61, None, None), make(&w.b, &view, 62, None, None)]);
    world.join(0, None);
    world.join(1, None);
    world.run_until(2_000);
    // a holds with nothing reported and a player with nothing loaded.
    let id = world.request(0);
    world.run_until(2_500);
    assert!(matches!(world.outcome(0, id), Some(Outcome::Play { start: None })));
    let asked = world.request(1);
    world.run_until(world.now + 3_000);
    match world.outcome(1, asked) {
        Some(Outcome::Declined { by }) => assert_eq!(by.id, w.a.id),
        o => panic!("{o:?}"),
    }
    assert!(world.d[0].np.state().is_holder);
    assert_eq!(world.holder(1).as_deref(), Some(w.a.id.as_str()));
}

#[test]
fn a_gate_longer_than_the_askers_timeout_ends_in_one_holder() {
    let (mut w, _a, b) = a_plays();
    // a's stopped anchor takes 2 s to be written, longer than askTimeoutMs (1.5 s).
    w.delay_publish_ms = 2_000;
    let id = w.request(1);
    w.run_until(w.now + 20_000);
    w.delay_publish_ms = 0;
    w.run_until(w.now + 5_000);
    assert!(matches!(w.outcome(1, id), Some(Outcome::Play { .. })), "{:?}", w.d[1].outcomes);
    assert_eq!(w.holder(0).as_deref(), Some(b.as_str()));
    assert_eq!(w.holder(1).as_deref(), Some(b.as_str()));
    assert!(w.d[1].np.state().is_holder && !w.d[0].np.state().is_holder);
    assert_eq!(w.d[0].pauses.len(), 1, "{:?}", w.d[0].pauses);
}
