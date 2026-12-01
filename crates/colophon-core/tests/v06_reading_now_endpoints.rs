//! The reading-now machine driven against real session endpoints, in process, over a home
//! carrier that delivers every frame after 20 ms: the adapter loop written as a test, on the cell
//! `reading.books/reading-now`. This is stage 1 of the gate of `docs/reading-now-cell.md` §7: the
//! role passes mid-reading and back with no lost place, a holder that vanishes is taken over, two
//! devices read offline and reconnect, a follower without write access never asks, and a property
//! test over random reading, requests and cut links.
//!
//! "No lost place" is checked by the harness itself, in every test. Wherever a pass happens, the
//! bytes of the passer's final ordered message, the `pass` snapshot, the state the new holder
//! starts with and the start its application is given are equal. And every place a device
//! reaches by its own reading (as holder, as a follower, during a pass, cut off) is followed
//! until that device moves on from it by reading: if instead its place is replaced by another
//! device's (a start, a mirrored page), or it closes, that place must by then have been written
//! by the device that reached it (a write reported done), or have reached the right recipient:
//! the state another device started with by this device's pass, or an `OtherState` delivered
//! to another device as this device's. A device may also crash and restart from what its
//! application kept (its last anchor, the record, the stored claim): the place is followed
//! across the restart. Writes can be made to fail.
#![allow(clippy::unwrap_used)]
mod v06_codec_support;

use colophon_core::v05::terms::Access;
use colophon_core::v06::now_playing::PauseReason;
use colophon_core::v06::reading_now::*;
use colophon_core::v06::session::codec::{CellId, EpochTable};
use colophon_core::v06::session::endpoint::{Effect as EpEffect, Endpoint, Step};
use colophon_core::v06::session::keys::SessionAccount;
use colophon_core::v06::session::{Bytes, Command, Event, Persisted, Policy, Via};
use std::collections::VecDeque;
use v06_codec_support::{clock, host_sign, member, t0, Rng, ACCOUNT, EPOCH_KEY};

fn cell() -> CellId {
    CellId::new(ACCOUNT, NAMESPACE, CELL)
}
fn epochs() -> EpochTable {
    EpochTable::new().with(NAMESPACE, 1, EPOCH_KEY)
}
/// Members 1 to 3 write `reading.books`; member 4 only reads it.
fn account() -> SessionAccount {
    let mut view = SessionAccount::new(ACCOUNT);
    for seed in 1..=3 {
        view = view.with_member(&member(seed).point, 0, None, &[(NAMESPACE, Access::Write)]);
    }
    view.with_member(&member(4).point, 0, None, &[(NAMESPACE, Access::Read)])
}

fn anchor(page: u64, reading: bool) -> Anchor {
    Anchor::new("book-1", page * 1_000, Some(page), Some(&format!("loc-{page}")), reading).unwrap()
}
fn place(page: u64) -> Place {
    Place {
        book: "book-1".into(),
        progress: page * 1_000,
        page: Some(page),
        locator: Some(format!("loc-{page}")),
        reading: true,
    }
}

/// A device: its endpoint, its machine, and what its application was told.
struct Device {
    id: String,
    ep: Endpoint,
    rn: ReadingNow,
    stops: Vec<StepBackReason>,
    /// The member key's seed and the randomness this run of the device was made with.
    seed: u8,
    random: u8,
    /// The claim the endpoint was made from (what the claim store held at start).
    persisted: Option<Persisted>,
    /// The places the application wrote durably (writes reported done), and every place it was
    /// asked to write, done or not.
    writes: Vec<Anchor>,
    asked: Vec<Anchor>,
    outcomes: Vec<(u64, Outcome)>,
    others: Vec<(Option<Anchor>, String)>,
    /// The names of the commands the machine issued.
    commands: Vec<&'static str>,
    /// The payloads of this device's publishes, and of its passes.
    published: Vec<Vec<u8>>,
    passes: Vec<Vec<u8>>,
    /// The state this device started with each time it became holder by a pass, and who passed.
    passed_in: Vec<(Vec<u8>, String)>,
    /// The last place this device reported while it held the role, not yet seen written.
    reached: Option<Anchor>,
    /// The last place this device reached by its own reading, in any role, while it is still
    /// the place it is at.
    own: Option<Anchor>,
    closed: bool,
}

struct Flight {
    at: u64,
    to: usize,
    bytes: Vec<u8>,
}

struct World {
    d: Vec<Device>,
    flights: Vec<Flight>,
    now: u64,
    /// A device whose link is cut sends and receives nothing.
    cut: Vec<bool>,
    /// When set, about one write in five fails.
    failing_writes: Option<Rng>,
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

fn make(seed: u8, random: u8, options: impl FnOnce(&mut Options)) -> Device {
    make_from(seed, random, None, options)
}
/// A device made from what its claim store held (`persisted`), as after a restart.
fn make_from(seed: u8, random: u8, persisted: Option<Persisted>, options: impl FnOnce(&mut Options)) -> Device {
    let m = member(seed);
    let mut ep = Endpoint::new(
        cell(),
        &m.id,
        Policy::default(),
        persisted.clone(),
        account(),
        &mut [random; 32],
        [random ^ 0x5a; 16],
        clock(0),
    )
    .unwrap();
    let body = ep.begin_delegation(t0(), t0() + 86_400_000).unwrap();
    ep.finish_delegation(&body, &host_sign(&m, &body), clock(0)).unwrap();
    let mut o = Options::new(&format!("device {seed}"));
    options(&mut o);
    let rn = ReadingNow::new(&m.id, &Policy::default(), o, [random; 16]).unwrap();
    Device {
        id: m.id,
        ep,
        rn,
        stops: Vec::new(),
        seed,
        random,
        persisted,
        writes: Vec::new(),
        asked: Vec::new(),
        outcomes: Vec::new(),
        others: Vec::new(),
        commands: Vec::new(),
        published: Vec::new(),
        passes: Vec::new(),
        passed_in: Vec::new(),
        reached: None,
        own: None,
        closed: false,
    }
}

impl World {
    fn new(d: Vec<Device>) -> Self {
        let n = d.len();
        let mut w = Self { d, flights: Vec::new(), now: 1_000, cut: vec![false; n], failing_writes: None };
        for i in 0..n {
            w.join(i);
        }
        w.run_until(2_000);
        w
    }
    fn index(&self, id: &str) -> usize {
        self.d.iter().position(|d| d.id == id).unwrap()
    }
    fn post(&mut self, from: usize, step: Step) -> Vec<Event> {
        let mut events = Vec::new();
        for e in step.effects {
            match e {
                EpEffect::Send { bytes, .. } => {
                    if self.cut[from] {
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
    /// The machine gets the view, then each event of the step; the harness checks every start
    /// by a pass against what the passer published and passed.
    fn deliver(&mut self, i: usize, events: Vec<Event>) -> VecDeque<Effect> {
        let now = self.now;
        let view = view_of(&self.d[i].ep);
        let mut fx: VecDeque<Effect> = self.d[i].rn.cell_view(view, now).into();
        for ev in events {
            if let Event::BecameHolder { claim, snapshot, via: Via::Pass } = &ev {
                let from = claim.via.clone().unwrap();
                let passer = &self.d[self.index(&from)];
                assert!(
                    passer.passes.contains(&snapshot.0),
                    "a holder starts with bytes its passer never passed"
                );
                self.d[i].passed_in.push((snapshot.0.clone(), from));
            }
            fx.extend(self.d[i].rn.cell_event(ev, now));
        }
        fx
    }
    /// An endpoint step: its frames go out, then the machine gets the view and each event.
    fn after_step(&mut self, i: usize, step: Step) {
        let events = self.post(i, step);
        let yielded = events.iter().any(|e| matches!(e, Event::Yielded { .. }));
        let fx = self.deliver(i, events);
        self.carry(i, fx);
        // The role is gone for good: a place this device reached and still is at has been asked
        // to be written by now (also a page turned after its own pass was sent), whether or not
        // that write succeeded.
        if yielded {
            if let Some(own) = &self.d[i].own {
                assert!(
                    self.d[i].asked.iter().any(|a| a.same_place(own)),
                    "device {i} yielded without being asked to write {own:?}"
                );
            }
        }
    }
    /// The adapter: carry out the machine's effects in order.
    fn carry(&mut self, i: usize, mut fx: VecDeque<Effect>) {
        let now = self.now;
        while let Some(e) = fx.pop_front() {
            match e {
                Effect::Cell { id, command } => {
                    self.d[i].commands.push(command.name());
                    match &command {
                        CellCommand::Publish { payload, .. } => self.d[i].published.push(payload.0.clone()),
                        CellCommand::Pass { snapshot, .. } => {
                            // The pass carries the bytes of this device's final ordered message,
                            // and they are a stopped place.
                            assert_eq!(self.d[i].published.last(), Some(&snapshot.0));
                            assert_eq!(self.d[i].ep.machine().state().0, snapshot.0, "the final message was ordered");
                            assert!(!Anchor::decode(&snapshot.0).unwrap().reading());
                            self.d[i].passes.push(snapshot.0.clone());
                        }
                        _ => {}
                    }
                    let step = self.d[i].ep.command(command.to_core(), clock(now), &epochs());
                    let events = self.post(i, step);
                    fx.extend(self.deliver(i, events));
                    fx.extend(self.d[i].rn.command_result(id, None, now));
                }
                Effect::StepBack { reason } => {
                    let d = &mut self.d[i];
                    d.stops.push(reason);
                    // Stepping back writes the place this device reached while it held the role,
                    // unless it is written already: the write is the next effect.
                    if let Some(reached) = d.reached.take() {
                        let next = match fx.front() {
                            Some(Effect::WritePosition { anchor, .. }) => Some(anchor.clone()),
                            _ => None,
                        };
                        let written = next.as_ref().or(d.asked.last());
                        assert!(
                            written.is_some_and(|w| w.same_place(&reached)),
                            "a place reached while holding was not written at the step back: {reached:?}"
                        );
                    }
                }
                Effect::WritePosition { write, anchor } => {
                    // The application makes the write and reports how it ended.
                    let done = self.failing_writes.as_mut().is_none_or(|r| r.below(5) != 0);
                    self.d[i].asked.push(anchor.clone());
                    fx.extend(self.d[i].rn.position_written(write, done, now));
                    let still_here = self.d[i].rn.state().local_anchor.is_some_and(|l| l.same_place(&anchor));
                    // A failed write of the place the device is still at is the machine's to ask
                    // for again. One of a place it has left (replaced, or closing) is the
                    // application's to retry: it has the anchor, the machine no longer does.
                    if done || !still_here || self.d[i].rn.closed() {
                        self.d[i].writes.push(anchor);
                    }
                }
                Effect::Resolved { request, outcome } => {
                    if let Outcome::Read { start: Some(s) } = &outcome {
                        if let StartSource::Passed { from } = &s.source {
                            // The application opens at exactly the state the role came with.
                            let (bytes, passer) = self.d[i].passed_in.last().unwrap();
                            assert_eq!((&s.anchor.encode(), from), (bytes, passer));
                            assert!(!s.last_known);
                        }
                    }
                    self.d[i].outcomes.push((request, outcome));
                }
                Effect::OtherState { anchor, from } => self.d[i].others.push((anchor, from.id)),
                Effect::CloseCell => self.d[i].closed = true,
                Effect::RequestRefused { .. }
                | Effect::PassFailed { .. }
                | Effect::AvailabilityChanged { .. }
                | Effect::StateChanged => {}
            }
        }
        self.check_own(i);
    }
    /// Whether a place device `i` reached is kept: written by `i`, or delivered to the right
    /// recipient, another device that started with it by `i`'s pass or was offered it as `i`'s.
    fn accounted(&self, i: usize, place: &Anchor) -> bool {
        let me = &self.d[i].id;
        let offered = |d: &Device| d.others.iter().any(|(a, from)| from == me && a.as_ref().is_some_and(|a| a.same_place(place)));
        let passed = |d: &Device| {
            d.passed_in
                .iter()
                .any(|(b, passer)| passer == me && Anchor::decode(b).is_ok_and(|a| a.same_place(place)))
        };
        self.d[i].writes.iter().any(|w| w.same_place(place))
            || self.d.iter().enumerate().any(|(j, d)| j != i && (offered(d) || passed(d)))
    }
    /// The invariant: when the place device `i` reached is no longer the place it is at (it was
    /// replaced by another device's) or `i` has closed, that place is accounted for.
    fn check_own(&mut self, i: usize) {
        let Some(own) = self.d[i].own.clone() else { return };
        let still_there = self.d[i].rn.state().local_anchor.is_some_and(|l| l.same_place(&own));
        if still_there && !self.d[i].closed {
            return;
        }
        assert!(
            self.accounted(i, &own),
            "device {i} lost a place it reached: {own:?}; it wrote {:?}",
            self.d[i].writes
        );
        self.d[i].own = None;
    }
    /// Close every device, as their applications ending would: after it no reached place is
    /// held in memory only. The last writes are made to succeed.
    fn close_all(&mut self) {
        self.failing_writes = None;
        for i in 0..self.d.len() {
            let fx = self.d[i].rn.close(self.now);
            self.carry(i, fx.into());
            assert!(self.d[i].own.is_none(), "device {i} closed holding an unaccounted place");
        }
    }
    /// Device `i`'s process dies with no chance to close, and starts again from what its
    /// application kept outside the process: its last anchor, the place its last successful
    /// write recorded, and the claim in its claim store. What it wrote, what it was offered and
    /// what it passed stay where they were; the place it reached is followed on.
    fn crash(&mut self, i: usize) {
        let old = &self.d[i];
        let kept = old.rn.state().local_anchor;
        let recorded = old.writes.last().cloned();
        let persisted = old.ep.machine().persisted();
        let live = !self.cut[i];
        let fresh = make_from(old.seed, old.random.wrapping_add(16), persisted, |o| {
            o.restored_anchor = kept;
            o.recorded_anchor = recorded;
            o.stream_live = live;
        });
        let old = std::mem::replace(&mut self.d[i], fresh);
        let fresh = &mut self.d[i];
        fresh.stops = old.stops;
        fresh.writes = old.writes;
        fresh.asked = old.asked;
        fresh.others = old.others;
        fresh.passes = old.passes;
        fresh.published = old.published;
        fresh.passed_in = old.passed_in;
        fresh.own = old.own;
        self.join(i);
    }
    fn join(&mut self, i: usize) {
        let state = self.d[i].rn.join_state().map(Bytes);
        let step = self.d[i].ep.command(Command::Join { state }, clock(self.now), &epochs());
        self.post(i, step);
        let ep = &self.d[i].ep;
        let st = ep.machine().state().0.clone();
        let persisted = self.d[i].persisted.clone();
        let opened = CellOpened { view: view_of(ep), persisted, state: (!st.is_empty()).then_some(st) };
        let fx = self.d[i].rn.opened(opened, self.now);
        self.carry(i, fx.into());
    }
    fn request(&mut self, i: usize, intent: Intent) -> u64 {
        let (id, fx) = self.d[i].rn.request_reading(intent, self.now);
        self.carry(i, fx.into());
        id.unwrap()
    }
    /// The person turns to `page` on device `i`.
    fn turn(&mut self, i: usize, page: u64) {
        self.report(i, place(page));
    }
    fn report(&mut self, i: usize, p: Place) {
        let fx = self.d[i].rn.update(&p, self.now).unwrap();
        let local = self.d[i].rn.state().local_anchor;
        if self.d[i].rn.state().is_holder {
            self.d[i].reached = local.clone();
        }
        // The person moved on from the place before by reading: that one is no longer owed.
        self.d[i].own = local;
        self.carry(i, fx.into());
    }
    /// Device `i`'s application shows the holder's page (it mirrors the cell's anchor). The
    /// place the device reached before is not moved on from by reading: `carry` checks that it
    /// was kept before the mirrored page replaced it.
    fn mirror(&mut self, i: usize) -> bool {
        let state = self.d[i].rn.state();
        let Some(theirs) = state.last_anchor.filter(|_| !state.is_holder) else {
            return false;
        };
        // Only a page this device really has from the holder: the state its endpoint holds is
        // the last anchor the holder itself published.
        let from_holder = self.d[i].ep.machine().holder().is_some_and(|h| {
            let h = self.index(h);
            h != i && self.d[h].published.last() == Some(&self.d[i].ep.machine().state().0)
        });
        if !from_holder {
            return false;
        }
        let p = Place {
            book: theirs.book().into(),
            progress: theirs.progress(),
            page: theirs.page(),
            locator: theirs.locator().map(str::to_owned),
            reading: true,
        };
        let fx = self.d[i].rn.update(&p, self.now).unwrap();
        self.carry(i, fx.into());
        true
    }
    /// Device `i` loses its network: frames stop both ways, and its hosts say so.
    fn cut(&mut self, i: usize) {
        self.cut[i] = true;
        let step = self.d[i].ep.link_down(clock(self.now), &epochs());
        self.after_step(i, step);
        let fx = self.d[i].rn.stream(false, self.now);
        self.carry(i, fx.into());
    }
    fn restore(&mut self, i: usize) {
        self.cut[i] = false;
        let step = self.d[i].ep.link_up(clock(self.now), &epochs());
        self.after_step(i, step);
        let fx = self.d[i].rn.stream(true, self.now);
        self.carry(i, fx.into());
    }
    fn outcome(&self, i: usize, id: u64) -> Option<&Outcome> {
        self.d[i].outcomes.iter().find(|(r, _)| *r == id).map(|(_, o)| o)
    }
    fn run_until(&mut self, until: u64) {
        while self.now < until {
            self.now += 10;
            let now = self.now;
            let (due, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.flights).into_iter().partition(|f| f.at <= now);
            self.flights = rest;
            for f in due {
                if self.cut[f.to] || self.d[f.to].closed {
                    continue;
                }
                let step = self.d[f.to].ep.receive(&f.bytes, clock(now), &epochs());
                self.after_step(f.to, step);
            }
            for i in 0..self.d.len() {
                if self.d[i].closed {
                    continue;
                }
                if self.d[i].ep.next_deadline().is_some_and(|d| d <= now) {
                    let step = self.d[i].ep.tick(clock(now), &epochs());
                    self.after_step(i, step);
                }
                if self.d[i].rn.next_deadline().is_some_and(|d| d <= now) {
                    let fx = self.d[i].rn.tick(now);
                    self.carry(i, fx.into());
                }
            }
        }
    }
    fn run(&mut self, ms: u64) {
        self.run_until(self.now + ms);
    }
    fn holder(&self, i: usize) -> Option<String> {
        self.d[i].ep.machine().holder().map(str::to_owned)
    }
    fn last_anchor(&self, i: usize) -> Option<Anchor> {
        self.d[i].rn.state().last_anchor
    }
}

fn start_of(o: Option<&Outcome>) -> Start {
    match o {
        Some(Outcome::Read { start: Some(s) }) | Some(Outcome::ReadLocally { start: Some(s), .. }) => s.clone(),
        o => panic!("no start: {o:?}"),
    }
}

/// Device 0 holds the cell and has read to page 5; device 1 follows.
fn a_reads() -> World {
    let mut w = World::new(vec![make(1, 31, |_| {}), make(2, 32, |_| {})]);
    let id = w.request(0, Intent::Continue);
    w.run(500);
    assert!(matches!(w.outcome(0, id), Some(Outcome::Read { start: None })), "{:?}", w.d[0].outcomes);
    for page in 1..=5 {
        w.turn(0, page);
        w.run(700);
    }
    assert_eq!(w.holder(1), Some(w.d[0].id.clone()));
    assert_eq!(w.last_anchor(1), Some(anchor(5, true)), "the follower mirrors the holder's page");
    w
}

#[test]
fn the_role_passes_mid_reading_and_back_with_no_lost_place() {
    let mut w = a_reads();
    let (a, b) = (w.d[0].id.clone(), w.d[1].id.clone());
    // The person opens the book on b.
    let id = w.request(1, Intent::Continue);
    w.run(3_000);
    let start = start_of(w.outcome(1, id));
    assert!(matches!(w.outcome(1, id), Some(Outcome::Read { .. })));
    assert_eq!(start.source, StartSource::Passed { from: a.clone() });
    assert_eq!(start.anchor, anchor(5, false), "b opens at a's exact stopped place");
    // Final message bytes = pass snapshot = b's starting state = b's start.
    let stopped = anchor(5, false).encode();
    assert_eq!(w.d[0].published.last(), Some(&stopped));
    assert_eq!(w.d[0].passes, std::slice::from_ref(&stopped));
    assert_eq!(w.d[1].passed_in, [(stopped, a.clone())]);
    // a stepped back once and wrote that place once; b wrote nothing on receiving the role.
    assert!(matches!(&w.d[0].stops[..], [PauseReason::Passed { to }] if to.id == b));
    assert_eq!(w.d[0].writes, [anchor(5, false)]);
    assert!(w.d[1].writes.is_empty());
    assert_eq!((w.holder(0), w.holder(1)), (Some(b.clone()), Some(b.clone())));
    assert!(w.d[1].rn.state().is_holder && !w.d[0].rn.state().is_holder);
    assert!(!w.d[0].rn.state().writes_passive_position && w.d[1].rn.state().writes_passive_position);

    // b reads on; a, the former holder, publishes nothing and mirrors each page.
    let a_published = w.d[0].published.len();
    for page in 6..=9 {
        w.turn(1, page);
        w.run(700);
        assert_eq!(w.last_anchor(0), Some(anchor(page, true)));
    }
    assert_eq!(w.d[0].published.len(), a_published, "a former holder publishes nothing");

    // The person goes back to a: the role returns with b's place.
    let id = w.request(0, Intent::Continue);
    w.run(3_000);
    let start = start_of(w.outcome(0, id));
    assert_eq!(start.source, StartSource::Passed { from: b.clone() });
    assert_eq!(start.anchor, anchor(9, false), "a resumes at b's exact stopped place");
    let stopped = anchor(9, false).encode();
    assert_eq!(w.d[1].published.last(), Some(&stopped));
    assert_eq!(w.d[1].passes, std::slice::from_ref(&stopped));
    assert_eq!(w.d[0].passed_in, [(stopped, b.clone())]);
    assert!(matches!(&w.d[1].stops[..], [PauseReason::Passed { to }] if to.id == a));
    assert_eq!(w.d[1].writes, [anchor(9, false)]);
    // Exactly one step back per loss on each side, and the cell shows a reading at page 9.
    assert_eq!((w.d[0].stops.len(), w.d[1].stops.len()), (1, 1));
    assert_eq!(w.d[0].writes, [anchor(5, false)]);
    w.run(2_000);
    assert_eq!((w.holder(0), w.holder(1)), (Some(a.clone()), Some(a)));
    assert_eq!(w.last_anchor(1), Some(anchor(9, true)));
    assert!(w.d[0].others.is_empty() && w.d[1].others.is_empty());
}

#[test]
fn a_holder_that_vanishes_is_taken_over_and_its_place_is_offered_when_it_returns() {
    let mut w = a_reads();
    let (a, b) = (w.d[0].id.clone(), w.d[1].id.clone());
    // a loses its network and reads on to page 7. Nothing prevents it.
    w.cut(0);
    w.turn(0, 6);
    w.run(1_000);
    w.turn(0, 7);
    assert!(w.d[0].rn.state().is_holder && w.d[0].stops.is_empty());
    // The person opens the book on b: the holder answers nothing, so b takes from the last
    // anchor it applied, page 5.
    let id = w.request(1, Intent::Continue);
    w.run(5_000);
    let start = start_of(w.outcome(1, id));
    assert!(matches!(w.outcome(1, id), Some(Outcome::Read { .. })), "{:?}", w.d[1].outcomes);
    assert_eq!(start.source, StartSource::Taken { from: Some(a.clone()) });
    assert_eq!(start.anchor, anchor(5, true));
    assert!(!start.last_known, "received from the cell in this session");
    assert!(w.d[1].rn.state().is_holder);
    w.turn(1, 20);
    w.run(20_000);
    // a comes back: it yields, steps back once and writes the place it reached; b's application
    // is offered it.
    w.restore(0);
    w.run(20_000);
    assert_eq!((w.holder(0), w.holder(1)), (Some(b.clone()), Some(b)));
    assert!(matches!(&w.d[0].stops[..], [PauseReason::Displaced { .. }]), "{:?}", w.d[0].stops);
    assert_eq!(w.d[0].writes.last(), Some(&anchor(7, false)));
    assert!(!w.d[0].rn.state().is_holder);
    assert!(
        w.d[1].others.iter().any(|(p, from)| *from == a && p.as_ref().is_some_and(|p| p.page() == Some(7))),
        "{:?}",
        w.d[1].others
    );
    // The cell keeps b's place: nothing was applied silently.
    assert_eq!(w.last_anchor(0), Some(anchor(20, true)));
    assert!(w.d[1].stops.is_empty());
}

#[test]
fn a_device_with_only_a_record_starts_from_it_as_the_last_known_place() {
    // Nobody is in the session: the place comes from the record this device seeded its anchor
    // from, which may be a write interval old.
    let seeded = Anchor::from_record("book-1", 0.2, Some(200), None, false).unwrap();
    let recorded = seeded.clone();
    let mut w = World::new(vec![make(1, 71, |o| o.recorded_anchor = Some(recorded)), make(2, 72, |_| {})]);
    let id = w.request(0, Intent::Continue);
    w.run(1_000);
    let start = start_of(w.outcome(0, id));
    assert!(matches!(start.source, StartSource::Taken { .. }));
    assert_eq!(start.anchor, seeded);
    assert!(start.last_known);
    assert_eq!(w.last_anchor(1), Some(seeded.with_reading(true)));
    // The record already holds that place: closing writes nothing.
    w.close_all();
    assert!(w.d[0].writes.is_empty());
}

#[test]
fn a_kept_place_the_record_does_not_hold_is_written_when_the_device_restarts_displaced() {
    // The last run reached page 7 and ended before the write interval; the record holds page 5.
    // Meanwhile another device holds the cell. On restarting, this device is a follower of that
    // book: its kept place is written, and opening the book where the account is replaces it
    // only after that.
    let both = |o: &mut Options| {
        o.restored_anchor = Some(anchor(7, false));
        o.recorded_anchor = Some(anchor(5, false));
    };
    let mut w = World::new(vec![make(2, 75, |_| {})]);
    let id = w.request(0, Intent::Continue);
    w.run(500);
    assert!(matches!(w.outcome(0, id), Some(Outcome::Read { .. })));
    w.turn(0, 20);
    w.run(1_000);
    w.d.push(make(1, 76, both));
    w.cut.push(false);
    w.d[1].own = Some(anchor(7, false));
    w.join(1);
    w.run(3_000);
    assert_eq!(w.last_anchor(1), Some(anchor(20, true)));
    assert_eq!(w.d[1].writes, [anchor(7, false)]);
    let id = w.request(1, Intent::Continue);
    w.run(3_000);
    assert_eq!(start_of(w.outcome(1, id)).anchor, anchor(20, false));
    assert_eq!(w.d[1].writes, [anchor(7, false)]);
    w.close_all();
}

/// Device 0 holds at page 5; both devices lose the network; device 0 reads to page 10 and
/// device 1, reading locally from the last place it knew, to page 30. Less than a write interval
/// passes, so neither has written anything; then both reconnect.
fn both_read_offline_and_reconnect() -> World {
    let mut w = World::new(vec![make(1, 41, |_| {}), make(2, 42, |_| {})]);
    let a = w.d[0].id.clone();
    let id = w.request(0, Intent::Continue);
    w.run(500);
    assert!(matches!(w.outcome(0, id), Some(Outcome::Read { .. })));
    w.turn(0, 5);
    w.run(2_000);
    w.cut(0);
    w.cut(1);
    for page in 6..=10 {
        w.turn(0, page);
        w.run(2_000);
    }
    // The person opens the book on device 1: handoff is unavailable, so it reads locally from
    // the last place it knew, and reads on.
    let id = w.request(1, Intent::Continue);
    assert!(matches!(w.outcome(1, id), Some(Outcome::ReadLocally { reason: Unavailable::StreamDown, .. })));
    assert_eq!(start_of(w.outcome(1, id)).anchor, anchor(5, true));
    for page in [28, 29, 30] {
        w.turn(1, page);
        w.run(6_000);
    }
    // Cut off, each is the writer of its own place, with a write due at the five-minute
    // interval: nothing is written yet, and nobody stepped back.
    assert!(w.now < 60_000, "well inside the write interval");
    assert!(w.d[0].writes.is_empty() && w.d[1].writes.is_empty());
    assert!(w.d[0].stops.is_empty() && w.d[1].stops.is_empty());
    assert!(w.d[0].rn.state().writes_passive_position && w.d[1].rn.state().writes_passive_position);
    // Both reconnect before the interval. The cell settles on one holder, device 0.
    w.restore(0);
    w.restore(1);
    w.run(10_000);
    assert_eq!((w.holder(0), w.holder(1)), (Some(a.clone()), Some(a)));
    // Device 1 is a follower of that book again and no longer its passive writer: the write it
    // had pending is not dropped, it is made now. The holder is still the writer of its own.
    assert!(!w.d[1].rn.state().writes_passive_position);
    assert_eq!(w.d[1].writes, [anchor(30, true)]);
    assert!(w.d[0].writes.is_empty());
    w
}

#[test]
fn two_devices_read_offline_and_neither_place_is_lost_on_reconnecting() {
    let mut w = both_read_offline_and_reconnect();
    let (a, b) = (w.d[0].id.clone(), w.d[1].id.clone());
    // The person turns a page on device 1: it asks for the role for the place it is at.
    w.turn(1, 31);
    let id = w.request(1, Intent::Here);
    w.run(5_000);
    let start = start_of(w.outcome(1, id));
    assert!(matches!(w.outcome(1, id), Some(Outcome::Read { .. })), "{:?}", w.d[1].outcomes);
    assert_eq!(start.source, StartSource::Here);
    assert_eq!(start.anchor, anchor(31, true), "it keeps its own place");
    // Exactly one holder, publishing that place; the other's place was written by the device
    // that reached it, at its step back, and is offered where the person now reads.
    assert_eq!((w.holder(0), w.holder(1)), (Some(b.clone()), Some(b)));
    assert!(w.d[1].rn.state().is_holder && !w.d[0].rn.state().is_holder);
    assert_eq!(w.last_anchor(0), Some(anchor(31, true)));
    assert!(matches!(&w.d[0].stops[..], [PauseReason::Passed { .. }]), "{:?}", w.d[0].stops);
    assert_eq!(w.d[0].writes, [anchor(10, false)]);
    assert_eq!(w.d[1].others, [(Some(anchor(10, false)), a)]);
    assert!(w.d[1].stops.is_empty());
    w.close_all();
}

#[test]
fn a_place_read_offline_is_written_before_the_reader_opens_the_book_where_the_account_is() {
    // The same reconnection, but the person then opens the book afresh on device 1 (`continue`):
    // its place is replaced by the holder's. Page 30 was never the cell's state and is offered
    // to nobody; it is not lost, because device 1 was asked to write it when it stopped being
    // its writer.
    let mut w = both_read_offline_and_reconnect();
    let a = w.d[0].id.clone();
    let id = w.request(1, Intent::Continue);
    w.run(5_000);
    let start = start_of(w.outcome(1, id));
    assert_eq!(start.source, StartSource::Passed { from: a });
    assert_eq!(start.anchor, anchor(10, false));
    assert_eq!(w.d[1].writes, [anchor(30, true)], "written once, before it was replaced");
    assert_eq!(w.d[0].writes, [anchor(10, false)]);
    assert!(w.d[1].others.is_empty());
    w.close_all();

    // And if the person simply closes the application on device 1 instead, the same holds even
    // when the stream never came back: closing writes the place it reached.
    let mut w = World::new(vec![make(1, 43, |_| {}), make(2, 44, |_| {})]);
    let id = w.request(0, Intent::Continue);
    w.run(500);
    assert!(matches!(w.outcome(0, id), Some(Outcome::Read { .. })));
    w.turn(0, 5);
    w.run(2_000);
    w.cut(1);
    w.turn(1, 30);
    w.run(5_000);
    assert!(w.d[1].writes.is_empty());
    w.close_all();
    assert_eq!(w.d[1].writes, [anchor(30, true)]);
    assert_eq!(w.d[0].writes, [anchor(5, false)]);
}

#[test]
fn here_never_drops_the_holders_place() {
    // By a pass. a holds at page 5; the person turns to page 30 on b, which asks for the role
    // for the place it is at.
    let mut w = a_reads();
    let (a, b) = (w.d[0].id.clone(), w.d[1].id.clone());
    w.turn(1, 30);
    let id = w.request(1, Intent::Here);
    w.run(3_000);
    let start = start_of(w.outcome(1, id));
    assert!(matches!(w.outcome(1, id), Some(Outcome::Read { .. })), "{:?}", w.d[1].outcomes);
    assert_eq!((start.source, start.anchor), (StartSource::Here, anchor(30, true)));
    // The holder's place is written durably by the device that reached it, and offered to the
    // person where they now read. b does not write a place it never reached.
    assert!(matches!(&w.d[0].stops[..], [PauseReason::Passed { to }] if to.id == b));
    assert_eq!(w.d[0].writes, [anchor(5, false)]);
    assert_eq!(w.d[1].others, [(Some(anchor(5, false)), a.clone())]);
    assert!(w.d[1].writes.iter().all(|p| p.page() != Some(5)), "{:?}", w.d[1].writes);
    assert_eq!(w.last_anchor(0), Some(anchor(30, true)));

    // By a take. a is cut off at page 5 and reads on to page 7; b asks for its own place.
    let mut w = a_reads();
    let (a, b) = (w.d[0].id.clone(), w.d[1].id.clone());
    w.cut(0);
    w.turn(0, 7);
    w.turn(1, 40);
    let id = w.request(1, Intent::Here);
    w.run(5_000);
    let start = start_of(w.outcome(1, id));
    assert!(matches!(w.outcome(1, id), Some(Outcome::Read { .. })), "{:?}", w.d[1].outcomes);
    assert_eq!((start.source, start.anchor), (StartSource::Here, anchor(40, true)));
    // What b knew of the holder's place is offered at once.
    assert_eq!(w.d[1].others, [(Some(anchor(5, true)), a.clone())]);
    // When a returns, the place it reached is written by a and offered at b too.
    w.restore(0);
    w.run(20_000);
    assert_eq!((w.holder(0), w.holder(1)), (Some(b.clone()), Some(b)));
    assert!(matches!(&w.d[0].stops[..], [PauseReason::Displaced { .. }]), "{:?}", w.d[0].stops);
    assert_eq!(w.d[0].writes.last(), Some(&anchor(7, false)));
    assert!(
        w.d[1].others.iter().any(|(p, from)| *from == a && p.as_ref().is_some_and(|p| p.page() == Some(7))),
        "{:?}",
        w.d[1].others
    );
    assert_eq!(w.last_anchor(0), Some(anchor(40, true)), "the cell keeps the place of the device being read on");
}

#[test]
fn a_follower_without_write_access_never_asks_and_the_holder_is_undisturbed() {
    let mut w = World::new(vec![make(1, 51, |_| {}), make(4, 54, |_| {})]);
    let a = w.d[0].id.clone();
    let id = w.request(0, Intent::Continue);
    w.run(500);
    assert!(matches!(w.outcome(0, id), Some(Outcome::Read { .. })));
    w.turn(0, 5);
    w.run(2_000);
    // The reader follows and mirrors.
    assert_eq!(w.holder(1), Some(a.clone()));
    assert_eq!(w.last_anchor(1), Some(anchor(5, true)));
    assert_eq!(w.d[1].rn.state().availability, Availability::Unavailable { reason: Unavailable::ReadOnly });
    // Its navigation, of either kind, is answered at once and puts nothing on the wire.
    w.turn(1, 6);
    for intent in [Intent::Continue, Intent::Here] {
        let id = w.request(1, intent);
        assert!(
            matches!(w.outcome(1, id), Some(Outcome::ReadLocally { reason: Unavailable::ReadOnly, .. })),
            "{:?}",
            w.d[1].outcomes
        );
    }
    w.report(1, Place { reading: false, ..place(6) });
    w.run(20_000);
    assert!(w.d[1].commands.iter().all(|c| *c == "presence"), "{:?}", w.d[1].commands);
    assert!(w.d[1].writes.is_empty(), "a member that cannot write records writes none");
    // The holder never heard an ask: it holds, never stepped back, and the cell keeps its place.
    assert!(w.d[0].rn.state().is_holder && w.d[0].stops.is_empty() && w.d[0].passes.is_empty());
    assert_eq!((w.holder(0), w.holder(1)), (Some(a.clone()), Some(a)));
    assert_eq!(w.last_anchor(1), Some(anchor(5, true)));
}

#[test]
fn the_holder_declines_when_it_has_nothing_to_pass() {
    let mut w = World::new(vec![make(1, 61, |_| {}), make(2, 62, |_| {})]);
    let a = w.d[0].id.clone();
    let id = w.request(0, Intent::Continue);
    w.run(500);
    assert!(matches!(w.outcome(0, id), Some(Outcome::Read { start: None })));
    let asked = w.request(1, Intent::Continue);
    w.run(3_000);
    match w.outcome(1, asked) {
        Some(Outcome::Declined { by }) => assert_eq!(by.id, a),
        o => panic!("{o:?}"),
    }
    assert!(w.d[0].rn.state().is_holder && w.d[0].stops.is_empty());
    assert_eq!(w.holder(1), Some(a));
}

/// Random reading on three devices: page turns (on a follower, sometimes without asking for the
/// role), both kinds of request (also while another waits, so intents mix), followers mirroring
/// the holder's page, cut and restored links, crashes with a restart from what the application
/// kept, writes that fail about one time in five, and time. The write interval is the real one,
/// five minutes, so links are almost always restored before a pending write is due. The harness
/// checks every pass, every step back, every yield and every reached place as they happen
/// (`carry`, `deliver`, `after_step`, `check_own`); at the end, with every link restored, one
/// holder remains and all agree on it, and after every application has closed no reached place
/// is unaccounted.
#[test]
fn no_place_is_lost_whatever_the_order_of_reading_requests_and_cut_links() {
    let (mut mixed, mut mirrored, mut crashed, mut passed) = (0, 0, 0, 0);
    for seed in 1..=16u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut w = World::new(vec![make(1, 81, |_| {}), make(2, 82, |_| {}), make(3, 83, |_| {})]);
        w.failing_writes = Some(Rng(seed ^ 0x5eed));
        let mut page = [0u64; 3];
        let mut requests: Vec<(usize, u64)> = Vec::new();
        let mut passes = 0;
        for _ in 0..120 {
            let i = rng.below(3) as usize;
            match rng.below(13) {
                0..=3 => {
                    // The person reads on device i. On a device that is not the reader a page
                    // turn is deliberate navigation, for the place it is at; half of the time
                    // its application has not asked yet when something else happens.
                    page[i] += 1 + rng.below(3);
                    w.turn(i, 100 * (i as u64 + 1) + page[i]);
                    let state = w.d[i].rn.state();
                    if !state.is_holder && !state.requesting && rng.below(2) == 0 {
                        requests.push((i, w.request(i, Intent::Here)));
                    }
                }
                4 | 5 => {
                    // The person opens the book, or navigates again: a request of either kind.
                    let intent = if rng.below(3) == 0 { Intent::Here } else { Intent::Continue };
                    requests.push((i, w.request(i, intent)));
                    // Half of the time the person changes their mind before the role arrives: a
                    // second request of the other kind while the first still waits.
                    if rng.below(2) == 0 && w.d[i].rn.state().requesting {
                        let other = if intent == Intent::Here { Intent::Continue } else { Intent::Here };
                        requests.push((i, w.request(i, other)));
                        mixed += 1;
                    }
                }
                6 if !w.cut[i] => w.cut(i),
                7 if w.cut[i] => w.restore(i),
                8 | 9 => mirrored += usize::from(w.mirror(i)),
                10 if !w.cut[i] => {
                    // The process dies and starts again. Its unanswered requests die with it.
                    w.crash(i);
                    requests.retain(|(d, _)| *d != i);
                    crashed += 1;
                }
                _ => {}
            }
            w.run(10 + rng.below(2_500));
            let total: usize = w.d.iter().map(|d| d.passes.len()).sum();
            passes = passes.max(total);
        }
        // Everything reconnects and settles.
        for i in 0..3 {
            if w.cut[i] {
                w.restore(i);
            }
        }
        w.run(60_000);
        assert!(w.now < 300_000 + 60_000 + 60_000, "seed {seed}: the run is about one write interval long");
        let holders: Vec<Option<String>> = (0..3).map(|i| w.holder(i)).collect();
        assert!(holders[0].is_some(), "seed {seed}: somebody asked, so somebody holds");
        assert!(holders.iter().all(|h| *h == holders[0]), "seed {seed}: {holders:?}");
        let h = w.index(holders[0].as_deref().unwrap());
        for i in 0..3 {
            assert_eq!(w.d[i].rn.state().is_holder, i == h, "seed {seed}: device {i}");
            // The cell's place is the holder's own, on every device.
            assert_eq!(w.last_anchor(i), w.last_anchor(h), "seed {seed}: device {i}");
            assert!(!w.d[i].rn.state().requesting, "seed {seed}: device {i} still waits");
        }
        // Every request of a process that lived was answered exactly once.
        for (i, id) in &requests {
            let n = w.d[*i].outcomes.iter().filter(|(r, _)| r == id).count();
            assert_eq!(n, 1, "seed {seed}: request {id} of device {i} answered {n} times");
        }
        passed += passes;
        // Every application closes: no place any device reached is left in memory only.
        w.close_all();
    }
    assert!(passed >= 32, "the role passed only {passed} times");
    assert!(mixed >= 16, "requests of mixed intents waited together only {mixed} times");
    assert!(mirrored >= 16, "a follower mirrored the holder only {mirrored} times");
    assert!(crashed >= 16, "only {crashed} crashes");
}
