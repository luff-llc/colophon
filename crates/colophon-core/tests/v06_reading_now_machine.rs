//! The reading-now state machine against a scripted cell and a virtual clock: the test plays the
//! endpoint's part (its view and events) and checks every effect, in order. The four
//! `role_rule_*` tests have the same names in `v06_now_playing_machine.rs`: they pin the rules
//! the two machines share (`docs/reading-now-cell.md` §3). `v06_reading_now_endpoints.rs` runs
//! the machine against real endpoints.
#![allow(clippy::unwrap_used)]
use colophon_core::v06::now_playing::PauseReason;
use colophon_core::v06::reading_now::*;
use colophon_core::v06::session::{Bytes, Claim, Event, Fold, Id, Persisted, Policy, TakeRule, Via};

const ME: &str = "aaaa";
const OTHER: &str = "bbbb";
const THIRD: &str = "cccc";

/// The fast policy of the kits' tests: `askTimeoutMs` 300, `holderTimeoutMs` 1,500 (the request
/// deadline is 2,100 ms).
fn fast() -> Policy {
    Policy {
        beat_ms: 500,
        holder_timeout_ms: 1_500,
        ask_timeout_ms: 300,
        ..Policy::default()
    }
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
fn taken(term: u64) -> Claim {
    Claim::new(term, 0, ME)
}
fn passed_to_me(term: u64) -> Claim {
    Claim::passed(term, ME, OTHER)
}

struct Rig {
    m: ReadingNow,
    now: u64,
    view: CellView,
    log: Vec<Effect>,
    /// Publishes are acknowledged as succeeded as soon as they are issued, unless held.
    hold_publish: bool,
    /// The bytes of this device's publishes the scripted core has ordered.
    ordered: Vec<Bytes>,
    /// Writes are reported done as soon as they are asked for, unless held or failing.
    hold_writes: bool,
    fail_writes: bool,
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
        let m = ReadingNow::new(ME, &fast(), o, [7; 16]).unwrap();
        let mut r = Self { m, now: 10_000, view, log: Vec::new(), hold_publish: false, ordered: Vec::new(), hold_writes: false, fail_writes: false };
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
                        self.ordered.push(payload.clone());
                        let ev = Event::Message { claim: taken(1), seq: 1, origin: ME.into(), id: message, payload };
                        all.extend(self.m.cell_event(ev, self.now));
                    }
                    all.extend(self.m.command_result(id, None, self.now));
                }
            }
            // As an application does: the write is made, and how it ended is reported.
            if let Effect::WritePosition { write, .. } = &all[i] {
                if !self.hold_writes {
                    let write = *write;
                    all.extend(self.m.position_written(write, !self.fail_writes, self.now));
                }
            }
            i += 1;
        }
        self.log.extend(all.iter().cloned());
        all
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
    fn request(&mut self, intent: Intent) -> u64 {
        let (id, e) = self.m.request_reading(intent, self.now);
        self.keep(e);
        id.unwrap()
    }
    /// The core's report that a publish of this device was ordered (its own `message`).
    fn ordered(&mut self, message: Id, payload: Bytes) -> Vec<Effect> {
        self.ordered.push(payload.clone());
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
    fn update(&mut self, p: Place) -> Vec<Effect> {
        let e = self.m.update(&p, self.now).unwrap();
        self.keep(e)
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
    fn stops(&self) -> Vec<&StepBackReason> {
        stops(&self.log)
    }
    fn written(&self) -> Vec<&Anchor> {
        written(&self.log)
    }
    fn others(&self) -> Vec<(Option<&Anchor>, &str)> {
        self.log
            .iter()
            .filter_map(|e| match e {
                Effect::OtherState { anchor, from } => Some((anchor.as_ref(), from.id.as_str())),
                _ => None,
            })
            .collect()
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
    /// Hold the free cell and read at `page`.
    fn holding(&mut self, page: u64) {
        let id = self.request(Intent::Continue);
        let state = match self.named("take").last() {
            Some(CellCommand::Take { state }) => state.clone().map(|b| b.0).unwrap_or_default(),
            _ => panic!("no take"),
        };
        self.become_holder(taken(1), state, Via::Take);
        assert!(matches!(self.outcome(id), Some(Outcome::Read { .. })));
        self.update(place(page));
    }
    /// Follow OTHER, which publishes `a`.
    fn following(&mut self, a: &Anchor) {
        self.view.holder = Some(OTHER.into());
        self.event(Event::HolderChanged { claim: Some(Claim::new(1, 0, OTHER)) });
        self.event(Event::Message {
            claim: Claim::new(1, 0, OTHER),
            seq: 1,
            origin: OTHER.into(),
            id: Id::from_label("m"),
            payload: Bytes(a.encode()),
        });
        self.event(Event::PresenceChanged {
            member: OTHER.into(),
            payload: Some(Bytes(br#"{"label":"Phone","reading":true}"#.to_vec())),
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
fn stops(log: &[Effect]) -> Vec<&StepBackReason> {
    log.iter()
        .filter_map(|e| match e {
            Effect::StepBack { reason } => Some(reason),
            _ => None,
        })
        .collect()
}
fn written(log: &[Effect]) -> Vec<&Anchor> {
    log.iter()
        .filter_map(|e| match e {
            Effect::WritePosition { anchor, .. } => Some(anchor),
            _ => None,
        })
        .collect()
}
/// Effects without the state reports.
fn acts(e: Vec<Effect>) -> Vec<Effect> {
    e.into_iter()
        .filter(|x| !matches!(x, Effect::StateChanged | Effect::AvailabilityChanged { .. }))
        .collect()
}
fn kind(o: Option<&Outcome>) -> &'static str {
    match o {
        Some(Outcome::Read { .. }) => "read",
        Some(Outcome::ReadLocally { .. }) => "readLocally",
        Some(Outcome::Declined { .. }) => "declined",
        Some(Outcome::Cancelled) => "cancelled",
        None => "waiting",
    }
}
fn local_reason(o: Option<&Outcome>) -> Option<Unavailable> {
    match o {
        Some(Outcome::ReadLocally { reason, .. }) => Some(reason.clone()),
        _ => None,
    }
}
fn start_of(o: Option<&Outcome>) -> Start {
    match o {
        Some(Outcome::Read { start: Some(s) }) | Some(Outcome::ReadLocally { start: Some(s), .. }) => s.clone(),
        o => panic!("no start: {o:?}"),
    }
}
fn pass_snapshot(r: &Rig) -> Anchor {
    match r.named("pass").last() {
        Some(CellCommand::Pass { snapshot, .. }) => Anchor::decode(&snapshot.0).unwrap(),
        _ => panic!("no pass"),
    }
}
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
/// Every pass the log holds carries a canonical stopped anchor.
fn no_empty_pass(log: &[Effect]) {
    for c in cells(log) {
        if let CellCommand::Pass { snapshot, .. } = c {
            let a = Anchor::decode(&snapshot.0);
            assert!(a.is_ok_and(|a| !a.reading()), "a pass without a stopped anchor: {snapshot:?}");
        }
    }
}

// --- The declared policy -----------------------------------------------------------------------

#[test]
fn a_policy_other_than_the_declared_one_is_refused() {
    let make = |p: &Policy| ReadingNow::new(ME, p, Options::new("Kitchen iPad"), [7; 16]).map(|_| ());
    assert_eq!(make(&Policy::default()), Ok(()));
    // Timings are the policy's to choose; how messages fold and who may take are the cell's.
    assert_eq!(make(&fast()), Ok(()));
    assert_eq!(make(&Policy { fold: Fold::Append, ..Policy::default() }), Err(OptionsError::Policy));
    assert_eq!(make(&Policy { take: TakeRule::Reserved, ..Policy::default() }), Err(OptionsError::Policy));
    assert_eq!(
        ReadingNow::new("", &fast(), Options::new("Kitchen iPad"), [7; 16]).map(|_| ()),
        Err(OptionsError::Member)
    );
    assert_eq!(ReadingNow::new(ME, &fast(), Options::new(" "), [7; 16]).map(|_| ()), Err(OptionsError::Label));
}

#[test]
fn the_cadences_can_be_slowed_but_not_quickened() {
    let make = |f: fn(&mut Options)| {
        let mut o = Options::new("Kitchen iPad");
        f(&mut o);
        ReadingNow::new(ME, &fast(), o, [7; 16]).map(|_| ())
    };
    assert_eq!(make(|o| o.publish_interval_ms = Some(MINIMUM_PUBLISH_INTERVAL_MS)), Ok(()));
    assert_eq!(make(|o| o.publish_interval_ms = Some(2_000)), Ok(()));
    assert_eq!(make(|o| o.publish_interval_ms = Some(MINIMUM_PUBLISH_INTERVAL_MS - 1)), Err(OptionsError::Interval));
    assert_eq!(make(|o| o.publish_interval_ms = Some(0)), Err(OptionsError::Interval));
    assert_eq!(make(|o| o.write_interval_ms = Some(MINIMUM_WRITE_INTERVAL_MS)), Ok(()));
    assert_eq!(make(|o| o.write_interval_ms = Some(3_600_000)), Ok(()));
    assert_eq!(make(|o| o.write_interval_ms = Some(MINIMUM_WRITE_INTERVAL_MS - 1)), Err(OptionsError::Interval));
    assert_eq!((MINIMUM_PUBLISH_INTERVAL_MS, MINIMUM_WRITE_INTERVAL_MS), (500, 300_000));
}

// --- The rules both machines share ---------------------------------------------------------------

#[test]
fn role_rule_one_stop_per_loss_of_the_role() {
    let mut r = Rig::new();
    r.holding(5);
    // Lost by a pass: one stop when the pass begins, none when the core reports the yield.
    ask(&mut r);
    assert_eq!(r.stops().len(), 1);
    r.yielded(Claim::passed(2, OTHER, ME));
    assert_eq!(r.stops().len(), 1);
    // Lost by displacement: one stop.
    r.become_holder(passed_to_me(3), anchor(6, false).encode(), Via::Pass);
    r.yielded(Claim::new(4, 0, OTHER));
    assert_eq!(r.stops().len(), 2);
    // Not holding: a failed cell stops nothing.
    let e = r.m.cell_failed("store", r.now);
    r.keep(e);
    assert_eq!(r.stops().len(), 2);
    // Lost by closing while holding: one stop, and none for closing twice.
    let mut r = Rig::new();
    r.holding(5);
    let e = r.m.close(r.now);
    r.keep(e);
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(r.stops().len(), 1);
}

#[test]
fn role_rule_pass_only_after_the_ordered_stopped_anchor_is_seen() {
    let mut r = Rig::new();
    r.holding(5);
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
    let mut r = Rig::new();
    r.holding(5);
    r.hold_publish = true;
    let refuse = |r: &mut Rig| r.event(Event::Rejected { command: "publish".into(), reason: "seq-exhausted".into() });
    // The first asker's handover fails; it is then declined without another stop.
    r.event(Event::AskReceived { from: THIRD.into() });
    refuse(&mut r);
    assert_eq!(r.stops().len(), 1);
    assert_eq!(pass_failed(&r), ["seq-exhausted"]);
    assert!(r.m.state().is_holder, "the role is kept");
    r.event(Event::AskReceived { from: THIRD.into() });
    assert_eq!(r.stops().len(), 1);
    assert_eq!(r.named("decline").len(), 2);
    // Another asker in between is served: one stop, and the pass.
    ask(&mut r);
    assert_eq!(r.stops().len(), 2);
    let (_, message, payload) = r.last_publish();
    r.ordered(message, payload);
    assert!(matches!(r.named("pass")[..], [CellCommand::Pass { to, .. }] if to == OTHER));
}

#[test]
fn role_rule_own_state_is_by_provenance_not_equality() {
    // A received state that happens to equal this device's anchor is received: published as a
    // stopped place, not as this device's reading.
    let mut r = Rig::new();
    r.following(&anchor(1, true));
    r.update(place(5));
    let mine = r.m.state().local_anchor.unwrap();
    assert!(mine.reading());
    r.become_holder(taken(2), mine.encode(), Via::Take);
    assert!(!r.published().last().unwrap().reading(), "published stopped, as a received state");
    // The state this device supplied with its join is its own: published as it is.
    let kept = anchor(7, true);
    let mut r = Rig::with(|o| o.restored_anchor = Some(anchor(7, true)));
    assert_eq!(r.m.join_state(), Some(kept.encode()));
    r.become_holder(taken(1), kept.encode(), Via::Take);
    assert_eq!(r.published().last(), Some(&kept));
}

// --- Opening, publishing, coalescing ---------------------------------------------------------------

#[test]
fn opening_sends_presence_and_the_holder_publishes_the_vector_bytes() {
    let mut r = Rig::new();
    assert_eq!(r.m.state().availability, Availability::Available);
    match r.named("presence").first() {
        Some(CellCommand::Presence { payload }) => {
            assert_eq!(payload.0, br#"{"label":"Kitchen iPad","reading":false}"#.to_vec())
        }
        _ => panic!("no presence"),
    }
    r.holding(1);
    r.advance(1_000);
    r.update(Place {
        book: "book-1".into(),
        progress: 431_250,
        page: Some(212),
        locator: Some("epubcfi(/6/14!/4/2/10:42)".into()),
        reading: true,
    });
    assert_eq!(
        r.published().last().unwrap().text(),
        r#"{"book":"book-1","locator":"epubcfi(/6/14!/4/2/10:42)","page":212,"progress":431250,"reading":true}"#
    );
    // A value outside the format is refused and changes nothing.
    let before = r.m.state();
    assert_eq!(r.m.update(&Place { book: String::new(), ..place(3) }, r.now), Err(CodingError::BadText));
    assert_eq!(r.m.update(&Place { progress: 1_000_001, ..place(3) }, r.now), Err(CodingError::OutOfRange));
    assert_eq!(r.m.state(), before);
}

#[test]
fn page_turns_are_published_at_most_once_per_interval_and_the_last_one_always() {
    let mut r = Rig::new();
    r.holding(1);
    r.advance(1_000);
    let before = r.published().len();
    // Five page turns within the interval: the first at once, the last when it has passed.
    for page in 2..=6 {
        r.update(place(page));
        r.advance(50);
    }
    assert_eq!(r.published().len(), before + 1);
    assert_eq!(r.published().last().unwrap().page(), Some(2));
    r.advance(500);
    assert_eq!(r.published().len(), before + 2);
    assert_eq!(r.published().last().unwrap().page(), Some(6));
    // Nothing more is published without a change.
    r.advance(5_000);
    assert_eq!(r.published().len(), before + 2);
    // Another book, and closing it, are published at once.
    r.update(place(7));
    r.update(Place { book: "book-2".into(), ..place(1) });
    r.update(Place { book: "book-2".into(), reading: false, ..place(1) });
    let last: Vec<_> = r.published().iter().rev().take(3).map(|a| (a.book().to_owned(), a.reading())).collect();
    assert_eq!(last, [("book-2".into(), false), ("book-2".into(), true), ("book-1".into(), true)]);
    // A follower only keeps its place.
    let mut r = Rig::new();
    r.following(&anchor(1, true));
    r.update(place(9));
    r.advance(5_000);
    assert!(r.published().is_empty());
}

// --- The pass ---------------------------------------------------------------------------------------

#[test]
fn an_ask_is_passed_at_once_step_back_write_publish_then_pass() {
    let mut r = Rig::new();
    r.holding(5);
    r.advance(4_000);
    r.update(place(8));
    r.hold_publish = true;
    let before = r.commands().len();
    let e = ask(&mut r);
    // The step back first, then the durable write of the stopped place, then its publish alone.
    assert!(matches!(&e[0], Effect::StepBack { reason: PauseReason::Passed { to } } if to.id == OTHER));
    assert!(matches!(&e[1], Effect::WritePosition { anchor: a, .. } if *a == anchor(8, false)));
    assert!(matches!(&e[2], Effect::Cell { command: CellCommand::Publish { .. }, .. }));
    assert_eq!(cells(&e).len(), 1);
    assert!(!r.m.state().is_holder);
    assert!(!r.m.state().writes_passive_position);
    let (_, message, payload) = r.last_publish();
    r.hold_publish = false;
    r.ordered(message, payload);
    let names: Vec<_> = r.commands()[before..].iter().map(|c| c.name()).collect();
    assert_eq!(names, ["publish", "pass", "presence"]);
    let stopped = pass_snapshot(&r);
    assert_eq!(stopped, anchor(8, false));
    assert_eq!(r.published().last().unwrap(), &stopped);
    // The core reports the yield to this device's own pass: no second stop, no second write.
    r.yielded(Claim::passed(2, OTHER, ME));
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(r.stops().len(), 1);
    assert_eq!(r.written(), [&anchor(8, false)]);
}

#[test]
fn a_page_turn_during_the_pass_is_carried_by_it_or_written() {
    // Before the stopped anchor is ordered: the stopped anchor is published again at the new
    // place, and the pass waits for that one. The pass carries the place the person last reached.
    let mut r = Rig::new();
    r.holding(5);
    r.hold_publish = true;
    ask(&mut r);
    let (_, first, first_payload) = r.last_publish();
    r.update(place(6));
    let (_, second, second_payload) = r.last_publish();
    assert_ne!(first, second);
    assert_eq!(Anchor::decode(&second_payload.0).unwrap(), anchor(6, false), "the stopped anchor, again");
    // The first stopped anchor being ordered no longer opens the gate.
    r.ordered(first, first_payload);
    assert!(r.named("pass").is_empty());
    r.ordered(second, second_payload);
    assert_eq!(pass_snapshot(&r), anchor(6, false), "the pass carries the last ordered stopped anchor");
    assert_eq!(r.stops().len(), 1);
    no_empty_pass(&r.log);

    // After the pass is issued the place cannot travel with it: it stays this device's own,
    // is never published by a device that stepped back, and is written, not dropped.
    let mut r = Rig::new();
    r.holding(5);
    ask(&mut r);
    assert_eq!(pass_snapshot(&r), anchor(5, false));
    let published = r.published().len();
    r.update(place(7));
    assert_eq!(r.written(), [&anchor(5, false)], "not written per page turn");
    // The core reports the yield: the role is gone for good, and the page reached since the
    // step back is written now, by the device that reached it. A crash after this loses nothing.
    let e = r.yielded(Claim::passed(2, OTHER, ME));
    assert_eq!(written(&e), [&anchor(7, true)]);
    assert_eq!(r.stops().len(), 1, "no second step back");
    r.advance(2_000);
    assert_eq!(r.published().len(), published, "a device that stepped back publishes nothing");
    assert_eq!(r.m.state().local_anchor.unwrap().page(), Some(7));
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(r.written(), [&anchor(5, false), &anchor(7, true)]);
    // Without the yield (the pass still unacknowledged), the page has a write deadline like any
    // place this device reached: five minutes at most.
    let mut r = Rig::new();
    r.holding(5);
    ask(&mut r);
    r.update(place(7));
    r.advance(299_000);
    assert_eq!(r.written(), [&anchor(5, false)]);
    r.advance(1_000);
    assert_eq!(r.written(), [&anchor(5, false), &anchor(7, true)]);
}

#[test]
fn a_request_during_a_pass_waits_and_never_asks_this_device() {
    let mut r = Rig::new();
    r.holding(5);
    r.hold_publish = true;
    ask(&mut r);
    let id = r.request(Intent::Continue);
    assert_eq!(kind(r.outcome(id)), "waiting");
    assert!(r.named("ask").is_empty());
    // The pass takes effect: the request goes on and asks the new holder.
    let (_, message, payload) = r.last_publish();
    r.ordered(message, payload);
    r.yielded(Claim::passed(2, OTHER, ME));
    assert_eq!(r.named("ask").len(), 1);
    assert_eq!(kind(r.outcome(id)), "waiting");
    // A pass the core refuses instead: the request reads here, as holder.
    let mut r = Rig::new();
    r.holding(5);
    r.hold_publish = true;
    ask(&mut r);
    let id = r.request(Intent::Continue);
    let (_, message, payload) = r.last_publish();
    r.ordered(message, payload);
    r.event(Event::Rejected { command: "pass".into(), reason: "no-ask".into() });
    assert_eq!(kind(r.outcome(id)), "read");
    assert_eq!(pass_failed(&r), ["no-ask"]);
    assert!(r.m.state().is_holder);
    assert!(r.named("ask").is_empty());
}

#[test]
fn never_declines_every_ask_and_nobody_steps_back() {
    let mut r = Rig::with(|o| o.handoff_policy = HandoffPolicy::Never);
    r.holding(5);
    ask(&mut r);
    assert_eq!(r.named("decline"), vec![&CellCommand::Decline { to: OTHER.into() }]);
    assert!(r.stops().is_empty() && r.named("pass").is_empty());
    assert!(r.m.state().is_holder);
}

#[test]
fn no_pass_is_ever_made_without_a_stopped_anchor() {
    // A holder with nothing reported and nothing received declines, keeps the role and does not
    // step back; a report lifts that latch.
    let mut r = Rig::new();
    let id = r.request(Intent::Continue);
    r.become_holder(taken(1), Vec::new(), Via::Take);
    assert!(matches!(r.outcome(id), Some(Outcome::Read { start: None })));
    ask(&mut r);
    assert_eq!(pass_failed(&r), [NO_STOPPED_ANCHOR]);
    assert!(r.stops().is_empty() && r.named("pass").is_empty());
    assert!(r.m.state().is_holder);
    ask(&mut r);
    assert_eq!(r.named("decline").len(), 2);
    r.update(place(3));
    ask(&mut r);
    assert_eq!(pass_snapshot(&r), anchor(3, false));
    // The gate's deadline passes without evidence: no pass, the ask is declined.
    let mut r = Rig::new();
    r.holding(5);
    r.hold_publish = true;
    ask(&mut r);
    r.advance(300);
    assert_eq!(pass_failed(&r), [PUBLISH_UNCONFIRMED]);
    assert!(r.named("pass").is_empty());
    assert!(r.m.state().is_holder);
    no_empty_pass(&r.log);
}

#[test]
fn losing_the_role_mid_handover_abandons_the_pass_with_one_stop() {
    let mut r = Rig::new();
    r.holding(5);
    r.hold_publish = true;
    ask(&mut r);
    // The asker took meanwhile: the view says the role is gone before the publish is ordered.
    let (_, message, payload) = r.last_publish();
    r.yielded(Claim::new(2, 0, OTHER));
    r.ordered(message, payload);
    assert!(r.named("pass").is_empty());
    assert_eq!(r.stops().len(), 1);
    assert!(!r.m.state().is_holder);
}

#[test]
fn a_second_asker_during_a_handover_is_declined_at_once() {
    let mut r = Rig::new();
    r.holding(5);
    r.hold_publish = true;
    ask(&mut r);
    r.event(Event::AskReceived { from: THIRD.into() });
    assert_eq!(r.named("decline"), vec![&CellCommand::Decline { to: THIRD.into() }]);
    // The same asker again is the same handover.
    ask(&mut r);
    assert_eq!(r.named("decline").len(), 1);
    assert_eq!(r.stops().len(), 1);
}

// --- Requests ---------------------------------------------------------------------------------------

#[test]
fn opening_a_book_asks_and_a_pass_opens_at_the_exact_place() {
    let mut r = Rig::new();
    r.following(&anchor(40, true));
    let id = r.request(Intent::Continue);
    let names: Vec<_> = r.commands().iter().map(|c| c.name()).filter(|n| *n != "presence").collect();
    assert_eq!(names, ["ask", "take"]);
    assert!(r.m.state().requesting);
    let stopped = anchor(42, false);
    r.become_holder(passed_to_me(2), stopped.encode(), Via::Pass);
    let start = start_of(r.outcome(id));
    assert_eq!(start.source, StartSource::Passed { from: OTHER.into() });
    assert_eq!(start.anchor, stopped);
    assert_eq!(start.publisher.as_deref(), Some(OTHER));
    assert!(!start.last_known);
    // Published as reading there before the request is answered; nothing is written: the
    // passer wrote that place.
    assert_eq!(r.published().last(), Some(&anchor(42, true)));
    assert!(r.written().is_empty());
    assert!(r.m.state().is_holder && r.m.state().writes_passive_position);
    let e = r.m.flush(r.now);
    assert!(r.keep(e).is_empty());
}

#[test]
fn with_nobody_holding_a_request_takes_at_once_and_a_seeded_place_is_last_known() {
    let mut r = Rig::with(|o| o.recorded_anchor = Some(anchor(30, false)));
    let id = r.request(Intent::Continue);
    let state = match r.named("take")[..] {
        [CellCommand::Take { state: Some(s) }] => s.0.clone(),
        ref t => panic!("{t:?}"),
    };
    assert!(r.named("ask").is_empty());
    assert_eq!(state, anchor(30, false).encode());
    r.become_holder(taken(1), state, Via::Take);
    let start = start_of(r.outcome(id));
    assert_eq!(start.source, StartSource::Taken { from: None });
    assert_eq!(start.anchor, anchor(30, false));
    assert!(start.last_known, "the record's place: it may be a write interval old");
    // It is the place the record holds: there is nothing to write.
    let e = r.m.close(r.now);
    r.keep(e);
    assert!(r.written().is_empty());
}

#[test]
fn a_lapsed_holder_is_taken_over_from_its_last_anchor_unchanged() {
    let mut r = Rig::new();
    r.following(&anchor(40, true));
    r.event(Event::HolderLapsed { holder: OTHER.into() });
    assert!(r.m.state().holder_lapsed);
    let id = r.request(Intent::Continue);
    let state = match r.named("take")[..] {
        [CellCommand::Take { state: Some(s) }] => s.0.clone(),
        ref t => panic!("{t:?}"),
    };
    assert_eq!(state, anchor(40, true).encode(), "the last anchor, as it is");
    r.become_holder(taken(2), state, Via::Take);
    let start = start_of(r.outcome(id));
    assert_eq!(start.source, StartSource::Taken { from: Some(OTHER.into()) });
    assert_eq!(start.anchor, anchor(40, true));
    assert_eq!(start.publisher.as_deref(), Some(OTHER));
    assert!(!start.last_known, "received from the cell in this session");
    assert!(r.others().is_empty());
}

#[test]
fn asking_for_this_devices_place_keeps_it_and_offers_the_received_one() {
    // A request that does not say otherwise continues where the account is.
    assert_eq!(Intent::default(), Intent::Continue);
    // By a pass: this device is at page 30, the holder stopped at 20.
    let mut r = Rig::new();
    r.following(&anchor(18, true));
    r.update(place(30));
    let id = r.request(Intent::Here);
    match r.named("take")[..] {
        [CellCommand::Take { state: Some(s) }] => assert_eq!(s.0, anchor(30, true).encode()),
        ref t => panic!("{t:?}"),
    }
    r.become_holder(passed_to_me(2), anchor(20, false).encode(), Via::Pass);
    let start = start_of(r.outcome(id));
    assert_eq!(start.source, StartSource::Here);
    assert_eq!(start.anchor, anchor(30, true));
    assert!(!start.last_known);
    assert_eq!(r.published().last(), Some(&anchor(30, true)));
    assert_eq!(r.others(), [(Some(&anchor(20, false)), OTHER)]);
    // By a take from a lapsed holder: the same, with the last anchor it knew of that holder.
    let mut r = Rig::new();
    r.following(&anchor(18, true));
    r.update(place(30));
    let id = r.request(Intent::Here);
    r.become_holder(taken(2), anchor(30, true).encode(), Via::Take);
    assert_eq!(start_of(r.outcome(id)).anchor, anchor(30, true));
    assert_eq!(r.others(), [(Some(&anchor(18, true)), OTHER)]);
    // The same place is not offered.
    let mut r = Rig::new();
    r.following(&anchor(30, true));
    r.update(place(30));
    r.request(Intent::Here);
    r.become_holder(passed_to_me(2), anchor(30, false).encode(), Via::Pass);
    assert!(r.others().is_empty());
    // With no place reported, `here` is `continue`.
    let mut r = Rig::new();
    r.following(&anchor(18, true));
    let id = r.request(Intent::Here);
    r.become_holder(passed_to_me(2), anchor(20, false).encode(), Via::Pass);
    assert_eq!(start_of(r.outcome(id)).source, StartSource::Passed { from: OTHER.into() });
}

#[test]
fn two_requests_share_one_wait_and_the_deadline_answers_no_answer() {
    let mut r = Rig::new();
    r.following(&anchor(40, true));
    let a = r.request(Intent::Continue);
    let b = r.request(Intent::Continue);
    assert_eq!(r.named("ask").len(), 1);
    let e = r.m.cancel_request(Some(a), r.now);
    r.keep(e);
    assert_eq!((kind(r.outcome(a)), kind(r.outcome(b))), ("cancelled", "waiting"));
    r.advance(2_100);
    assert_eq!(local_reason(r.outcome(b)), Some(Unavailable::NoAnswer));
    assert!(r.stops().is_empty());
    // The ask is still pending in the core: a pass that arrives later makes this device holder,
    // and since it was told to read here it publishes its own place and offers the other.
    r.update(place(50));
    r.become_holder(passed_to_me(2), anchor(41, false).encode(), Via::Pass);
    assert_eq!(r.published().last(), Some(&anchor(50, true)));
    assert_eq!(r.others(), [(Some(&anchor(41, false)), OTHER)]);
}

#[test]
fn a_pass_after_a_cancelled_request_holds_the_passed_place_stopped() {
    let mut r = Rig::new();
    r.following(&anchor(40, true));
    r.request(Intent::Continue);
    let e = r.m.cancel_request(None, r.now);
    r.keep(e);
    r.become_holder(passed_to_me(2), anchor(42, false).encode(), Via::Pass);
    assert_eq!(r.published().last(), Some(&anchor(42, false)));
    assert_eq!(r.m.state().local_anchor, Some(anchor(42, false)));
    assert!(r.written().is_empty(), "another device's place, which that device wrote");
}

#[test]
fn a_decline_answers_declined() {
    let mut r = Rig::new();
    r.following(&anchor(40, true));
    let id = r.request(Intent::Continue);
    r.event(Event::Declined { from: OTHER.into() });
    match r.outcome(id) {
        Some(Outcome::Declined { by }) => assert_eq!((by.id.as_str(), by.label.as_deref()), (OTHER, Some("Phone"))),
        o => panic!("{o:?}"),
    }
}

#[test]
fn waiting_requests_are_bounded_and_spent_counters_fail_closed() {
    let mut r = Rig::new();
    r.following(&anchor(40, true));
    let ids: Vec<u64> = (0..MAX_WAITING_REQUESTS + 1).map(|_| r.request(Intent::Continue)).collect();
    assert_eq!(local_reason(r.outcome(*ids.last().unwrap())), Some(Unavailable::TooManyRequests));
    assert_eq!(kind(r.outcome(ids[0])), "waiting");
    // A spent request counter answers without an ID; a spent command counter fails the machine.
    let mut r = Rig::new();
    r.holding(5);
    r.m.set_counters_for_tests(u64::MAX);
    let (id, e) = r.m.request_reading(Intent::Continue, r.now);
    assert!(id.is_none());
    assert!(matches!(&e[0], Effect::RequestRefused { outcome: Outcome::ReadLocally { reason: Unavailable::Exhausted, .. } }));
    let e = r.update(Place { book: "book-2".into(), ..place(9) });
    assert_eq!(stops(&e).len(), 1);
    assert_eq!(
        r.m.state().availability,
        Availability::Unavailable { reason: Unavailable::CellFailed { reason: "exhausted".into() } }
    );
}

// --- Displacement, restart, leaving -----------------------------------------------------------------

#[test]
fn a_displacement_steps_back_once_writes_the_place_and_reports_the_other_state() {
    let mut r = Rig::new();
    r.holding(5);
    r.advance(1_000);
    r.update(place(7));
    let e = acts(r.yielded(Claim::new(2, 0, OTHER)));
    assert!(matches!(&e[0], Effect::StepBack { reason: PauseReason::Displaced { by: Some(by) } } if by.id == OTHER));
    assert!(matches!(&e[1], Effect::WritePosition { anchor: a, .. } if *a == anchor(7, false)));
    assert!(!r.m.state().is_holder);
    // The new holder is told what a displaced holder held.
    let mut r = Rig::new();
    r.holding(5);
    r.event(Event::Displaced { from: OTHER.into(), claim: Claim::new(1, 0, OTHER), seq: 3, snapshot: Bytes(anchor(9, true).encode()) });
    assert_eq!(r.others(), [(Some(&anchor(9, true)), OTHER)]);
    assert!(r.stops().is_empty());
}

#[test]
fn a_restarted_holder_holds_from_the_start_and_steps_back_once_when_it_was_taken_over() {
    let persisted = Persisted { claim: taken(3), released: false };
    let view = CellView { entitled: true, can_write: true, is_holder: true, gated: true, holder: Some(ME.into()) };
    let mut r = Rig::opened_with(|o| o.restored_anchor = Some(anchor(12, false)), Some(persisted.clone()), view);
    let s = r.m.state();
    assert!(s.is_holder && s.gated);
    // It retakes with the state it joined with: its own, published as it is.
    r.view.gated = false;
    r.become_holder(taken(4), anchor(12, false).encode(), Via::Take);
    assert_eq!(r.published().last(), Some(&anchor(12, false)));
    assert!(r.stops().is_empty());
    // Restarted, but another member holds by now: one step back at once.
    let view = CellView { entitled: true, can_write: true, holder: Some(OTHER.into()), ..CellView::default() };
    let r = Rig::opened_with(|o| o.restored_anchor = Some(anchor(12, false)), Some(persisted.clone()), view.clone());
    assert!(matches!(r.stops()[..], [PauseReason::Displaced { .. }]));
    assert!(!r.m.state().is_holder);
    // The kept place was reached before the last run ended and may never have been written (the
    // run may have ended before the write interval): stepping back writes it.
    assert_eq!(r.written(), [&anchor(12, false)]);
    // When the record already holds that place, there is nothing to write.
    let both = |o: &mut Options| {
        o.restored_anchor = Some(anchor(12, false));
        o.recorded_anchor = Some(anchor(12, true));
    };
    let r = Rig::opened_with(both, Some(persisted.clone()), view.clone());
    assert_eq!(r.stops().len(), 1);
    assert!(r.written().is_empty());
    // A kept place the record does not hold is not overwritten unwritten when this device then
    // opens the book where the account is.
    let kept_newer = |o: &mut Options| {
        o.restored_anchor = Some(anchor(7, false));
        o.recorded_anchor = Some(anchor(5, false));
    };
    let follower = CellView { entitled: true, can_write: true, holder: Some(OTHER.into()), ..CellView::default() };
    let mut r = Rig::opened_with(kept_newer, None, follower);
    r.following(&anchor(5, true));
    assert_eq!(r.written(), [&anchor(7, false)], "written when this device becomes a follower of that book");
    let id = r.request(Intent::Continue);
    r.become_holder(passed_to_me(2), anchor(5, false).encode(), Via::Pass);
    assert_eq!(start_of(r.outcome(id)).anchor, anchor(5, false));
    assert_eq!(r.written().len(), 1);
}

#[test]
fn a_holder_made_holder_again_goes_on_from_its_own_place() {
    // The core renews this holder's claim and reports it holder again, with the state it holds:
    // the last anchor published, which a coalesced page turn has already left behind.
    let mut r = Rig::new();
    r.holding(5);
    r.update(place(6));
    assert_eq!(r.published().last(), Some(&anchor(5, true)), "page 6 waits for the publish interval");
    r.become_holder(taken(3), anchor(5, true).encode(), Via::Take);
    assert_eq!(r.m.state().local_anchor, Some(anchor(6, true)), "its place is not replaced");
    assert_eq!(r.published().last(), Some(&anchor(6, true)));
    assert!(r.stops().is_empty() && r.others().is_empty());
}

#[test]
fn a_join_with_this_devices_own_anchor_is_not_the_cells_place() {
    let kept = anchor(12, false);
    let view = CellView { entitled: true, can_write: true, ..CellView::default() };
    let o = {
        let mut o = Options::new("Kitchen iPad");
        o.restored_anchor = Some(kept.clone());
        o
    };
    let mut m = ReadingNow::new(ME, &fast(), o, [7; 16]).unwrap();
    m.opened(CellOpened { view: view.clone(), persisted: None, state: m.join_state() }, 10_000);
    assert_eq!(m.state().last_anchor, None);
    // The same bytes with another member holding were received.
    let mut m = ReadingNow::new(ME, &fast(), Options::new("Kitchen iPad"), [7; 16]).unwrap();
    let held = CellView { holder: Some(OTHER.into()), ..view };
    m.opened(CellOpened { view: held, persisted: None, state: Some(kept.encode()) }, 10_000);
    assert_eq!(m.state().last_anchor, Some(kept));
}

#[test]
fn leaving_while_holding_steps_back_writes_publishes_the_stopped_place_then_leaves_then_closes() {
    let mut r = Rig::new();
    r.holding(5);
    let before = r.commands().len();
    let e = r.m.leave(r.now);
    let e = r.keep(e);
    assert!(matches!(&e[0], Effect::StepBack { reason: PauseReason::Ended }));
    assert!(matches!(&e[1], Effect::WritePosition { anchor: a, .. } if *a == anchor(5, false)));
    let names: Vec<_> = r.commands()[before..].iter().map(|c| c.name()).collect();
    assert_eq!(names, ["presence", "publish", "leave"]);
    assert_eq!(r.published().last(), Some(&anchor(5, false)));
    assert!(!r.m.closed());
    let leave = r
        .log
        .iter()
        .find_map(|e| match e {
            Effect::Cell { id, command: CellCommand::Leave } => Some(*id),
            _ => None,
        })
        .unwrap();
    let e = r.m.command_result(leave, None, r.now);
    assert!(e.contains(&Effect::CloseCell));
    assert!(r.m.closed() && r.m.next_deadline().is_none());
}

#[test]
fn closing_answers_every_request_and_stops_every_timer() {
    let mut r = Rig::new();
    r.following(&anchor(40, true));
    let id = r.request(Intent::Continue);
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(local_reason(r.outcome(id)), Some(Unavailable::Closed));
    assert!(r.m.next_deadline().is_none());
    assert!(r.log.contains(&Effect::CloseCell));
    // Nothing more is accepted.
    assert!(r.m.tick(r.now + 1_000_000).is_empty());
    assert!(r.raw_event(Event::AskReceived { from: OTHER.into() }).is_empty());
}

// --- Availability and who writes ------------------------------------------------------------------

#[test]
fn the_stream_going_down_answers_requests_at_once_and_nobody_steps_back() {
    let mut r = Rig::new();
    r.holding(5);
    let e = r.m.stream(false, r.now);
    r.keep(e);
    assert_eq!(r.m.state().availability, Availability::Unavailable { reason: Unavailable::StreamDown });
    assert!(r.stops().is_empty() && r.m.state().is_holder);
    // A follower that waits is answered at once, with its own place when it asked for it.
    let mut r = Rig::new();
    r.following(&anchor(40, true));
    r.update(place(44));
    let id = r.request(Intent::Here);
    let e = r.m.stream(false, r.now);
    r.keep(e);
    assert_eq!(local_reason(r.outcome(id)), Some(Unavailable::StreamDown));
    assert_eq!(start_of(r.outcome(id)).anchor, anchor(44, true));
    // And a request made while it is down, for the account's place, gets the last one known.
    let id = r.request(Intent::Continue);
    let start = start_of(r.outcome(id));
    assert_eq!((start.source, start.anchor), (StartSource::Local, anchor(40, true)));
    assert!(r.named("ask").len() == 1, "nothing is asked while the stream is down");
    // Cut off, this device writes its own place.
    assert!(r.m.state().writes_passive_position);
}

#[test]
fn a_follower_without_write_access_reads_locally_and_never_asks() {
    let view = CellView { entitled: true, can_write: false, holder: Some(OTHER.into()), ..CellView::default() };
    let mut r = Rig::opened_with(|_| {}, None, view);
    r.following(&anchor(40, true));
    assert_eq!(r.m.state().availability, Availability::Unavailable { reason: Unavailable::ReadOnly });
    r.update(place(41));
    for intent in [Intent::Continue, Intent::Here] {
        let id = r.request(intent);
        assert_eq!(local_reason(r.outcome(id)), Some(Unavailable::ReadOnly));
    }
    assert!(r.named("ask").is_empty() && r.named("take").is_empty() && r.published().is_empty());
    // It follows and mirrors as any follower, and writes nothing: it cannot write records.
    assert_eq!(r.m.state().last_anchor, Some(anchor(40, true)));
    r.update(Place { reading: false, ..place(41) });
    r.advance(400_000);
    let e = r.m.flush(r.now);
    r.keep(e);
    let e = r.m.close(r.now);
    r.keep(e);
    assert!(r.written().is_empty());
    assert!(!r.m.writes_passive_position("book-1") && !r.m.writes_passive_position("book-2"));
    // Not entitled, or unjoinable: the same answer at once.
    let view = CellView { entitled: false, can_write: false, ..CellView::default() };
    let mut r = Rig::opened_with(|_| {}, None, view);
    let id = r.request(Intent::Continue);
    assert_eq!(local_reason(r.outcome(id)), Some(Unavailable::NotEntitled));
    assert!(r.commands().iter().all(|c| c.name() == "presence"));
}

#[test]
fn the_place_is_written_at_stops_and_at_most_once_per_write_interval() {
    let mut r = Rig::new();
    r.holding(1);
    // Page turns for four and a half minutes: published, never written.
    for page in 2..=10 {
        r.advance(30_000);
        r.update(place(page));
    }
    assert!(r.written().is_empty());
    // Five minutes since the place first moved: one write, of the place then.
    r.advance(30_000);
    assert_eq!(r.written(), [&anchor(10, true)]);
    // Nothing moved: nothing more, however long.
    r.advance(3_600_000);
    assert_eq!(r.written().len(), 1);
    // Leaving the foreground writes a moved place at once; again, only once.
    r.update(place(12));
    let e = r.m.flush(r.now);
    r.keep(e);
    let e = r.m.flush(r.now);
    r.keep(e);
    assert_eq!(r.written().last(), Some(&&anchor(12, true)));
    assert_eq!(r.written().len(), 2);
    // Closing the book is a stop.
    r.update(place(13));
    r.update(Place { reading: false, ..place(13) });
    assert_eq!(r.written().last(), Some(&&anchor(13, false)));
    assert_eq!(r.written().len(), 3);
}

#[test]
fn a_follower_writes_places_it_reached_itself_and_never_a_mirrored_one() {
    let mut r = Rig::new();
    r.following(&anchor(40, true));
    // Mirroring the holder's page: the place is the cell's, not this device's. It is never
    // written here, not on the interval and not at a stop.
    r.update(place(40));
    assert!(!r.m.state().writes_passive_position);
    r.advance(600_000);
    r.update(Place { reading: false, ..place(40) });
    let e = r.m.flush(r.now);
    r.keep(e);
    assert!(r.written().is_empty());
    // A place this device reached itself in the cell's book (the holder is that book's passive
    // writer, and this device has not asked for the role): it is this device's own, so it has a
    // write deadline like any reached place, and a stop writes it at once.
    r.update(place(41));
    assert!(!r.m.state().writes_passive_position);
    r.advance(299_000);
    assert!(r.written().is_empty());
    r.advance(1_000);
    assert_eq!(r.written(), [&anchor(41, true)]);
    r.update(place(42));
    r.update(Place { reading: false, ..place(42) });
    assert_eq!(r.written(), [&anchor(41, true), &anchor(42, false)]);
    // Another book: nobody else writes it, so this device does, on the interval and at stops.
    let other = |page: u64, reading: bool| Place { book: "book-2".into(), reading, ..place(page) };
    r.update(other(3, true));
    assert!(r.m.state().writes_passive_position);
    assert!(r.m.writes_passive_position("book-2") && !r.m.writes_passive_position("book-1"));
    r.advance(300_000);
    assert_eq!(r.written().len(), 3);
    assert_eq!(r.written()[2].book(), "book-2");
    r.update(other(4, false));
    assert_eq!(r.written().len(), 4);
    assert!(r.published().is_empty() && r.named("ask").is_empty());
}

// --- The rule: a reached place is never dropped or overwritten while it is unwritten -------------

#[test]
fn the_rule_a_reached_place_is_written_before_it_is_dropped_or_replaced() {
    // 1. It stops being a passive writer with a write pending. Cut off, this device read to page
    //    30; the write is due in five minutes; the stream returns first and this device is a
    //    follower of that book again. The pending write is not dropped: it is made now.
    let offline_reader = || {
        let mut r = Rig::new();
        r.following(&anchor(5, true));
        let e = r.m.stream(false, r.now);
        r.keep(e);
        r.update(place(30));
        r.advance(10_000);
        assert!(r.written().is_empty(), "the interval has not passed");
        assert!(r.m.state().writes_passive_position);
        r
    };
    let mut r = offline_reader();
    let e = r.m.stream(true, r.now);
    let e = r.keep(e);
    assert_eq!(written(&e), [&anchor(30, true)]);
    assert!(!r.m.state().writes_passive_position);
    // 2. Its place is replaced by another device's. Then the person opens the book where the
    //    account is: page 30 is already written, and is not written twice.
    let id = r.request(Intent::Continue);
    r.become_holder(passed_to_me(2), anchor(5, false).encode(), Via::Pass);
    assert_eq!(start_of(r.outcome(id)).anchor, anchor(5, false));
    assert_eq!(r.written(), [&anchor(30, true)]);
    //    A follower that reached a page of its own while connected: its deadline is minutes
    //    away; the replacement itself writes it first.
    let mut r = Rig::new();
    r.following(&anchor(5, true));
    r.update(place(30));
    assert!(r.written().is_empty());
    let id = r.request(Intent::Continue);
    let e = r.become_holder(passed_to_me(2), anchor(5, false).encode(), Via::Pass);
    let e = acts(e);
    let write = e.iter().position(|x| matches!(x, Effect::WritePosition { .. })).unwrap();
    let resolved = e.iter().position(|x| matches!(x, Effect::Resolved { .. })).unwrap();
    assert!(write < resolved, "written before the request is answered with the other place");
    assert_eq!(r.written(), [&anchor(30, true)]);
    assert_eq!(start_of(r.outcome(id)).anchor, anchor(5, false));
    assert_eq!(r.m.state().local_anchor, Some(anchor(5, true)));
    //    The same when the role arrives unasked (a pass after the request ended).
    let mut r = Rig::new();
    r.following(&anchor(5, true));
    r.update(place(30));
    r.request(Intent::Continue);
    let e = r.m.cancel_request(None, r.now);
    r.keep(e);
    r.become_holder(passed_to_me(2), anchor(5, false).encode(), Via::Pass);
    assert_eq!(r.written(), [&anchor(30, true)]);
    assert_eq!(r.m.state().local_anchor, Some(anchor(5, false)));
    // 3. It closes. A follower's own page, and a cut-off reader's page with its write pending.
    let mut r = Rig::new();
    r.following(&anchor(5, true));
    r.update(place(30));
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(r.written(), [&anchor(30, true)]);
    let mut r = offline_reader();
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(r.written(), [&anchor(30, true)]);
    // 4. A place already written, a mirrored place and a received place are not written again.
    let mut r = offline_reader();
    r.advance(300_000);
    assert_eq!(r.written().len(), 1, "the interval wrote it");
    let e = r.m.stream(true, r.now);
    r.keep(e);
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(r.written().len(), 1);
}

#[test]
fn mirroring_the_holder_does_not_drop_a_page_this_device_reached() {
    // B follows A at page 5 and deliberately reaches page 30: its own, unwritten. A publishes
    // page 6 and B's application mirrors it. Page 30 was never the cell's state and is offered
    // to nobody: it is written before the mirrored page replaces it.
    let mut r = Rig::new();
    r.following(&anchor(5, true));
    r.update(place(30));
    assert!(r.written().is_empty());
    r.event(Event::Message {
        claim: Claim::new(1, 0, OTHER),
        seq: 2,
        origin: OTHER.into(),
        id: Id::from_label("m2"),
        payload: Bytes(anchor(6, true).encode()),
    });
    let e = r.update(place(6));
    assert_eq!(written(&e), [&anchor(30, true)]);
    assert_eq!(r.m.state().local_anchor, Some(anchor(6, true)));
    // The mirrored page is the cell's: it is never written here, and nothing is due.
    r.advance(600_000);
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(r.written(), [&anchor(30, true)]);
    // One more page of its own after mirroring is its own again.
    let mut r = Rig::new();
    r.following(&anchor(5, true));
    r.update(place(5));
    r.update(place(31));
    let e = r.m.flush(r.now);
    r.keep(e);
    assert_eq!(r.written(), [&anchor(31, true)]);
}

#[test]
fn a_place_is_written_only_when_the_write_is_reported_done() {
    // A failed write leaves the place unwritten: the next stop asks again, and so does the
    // retry, 30 s after the failure.
    let mut r = Rig::new();
    r.holding(5);
    r.fail_writes = true;
    let e = r.m.flush(r.now);
    r.keep(e);
    assert_eq!(r.written(), [&anchor(5, true)]);
    let e = r.m.flush(r.now);
    r.keep(e);
    assert_eq!(r.written().len(), 2, "a stop asks again after a failure");
    r.advance(29_000);
    assert_eq!(r.written().len(), 2);
    r.advance(1_000);
    assert_eq!(r.written().len(), 3, "and so does the retry");
    r.fail_writes = false;
    r.advance(30_000);
    assert_eq!(r.written().len(), 4);
    // Done: nothing more is asked for that place, at a stop or later.
    r.advance(3_600_000);
    let e = r.m.close(r.now);
    r.keep(e);
    assert_eq!(r.written().len(), 4);
    // While a write's result is not known the place is not asked for twice; an unknown or
    // repeated report changes nothing.
    let mut r = Rig::new();
    r.holding(5);
    r.hold_writes = true;
    let e = r.m.flush(r.now);
    let write = match r.keep(e)[..] {
        [Effect::WritePosition { write, .. }] => write,
        ref e => panic!("{e:?}"),
    };
    let e = r.m.flush(r.now);
    assert!(r.keep(e).is_empty());
    assert!(r.m.position_written(write + 7, true, r.now).is_empty());
    assert!(r.m.position_written(write, false, r.now).is_empty());
    assert!(r.m.position_written(write, true, r.now).is_empty(), "already reported");
    let e = r.m.flush(r.now);
    assert_eq!(written(&r.keep(e)), [&anchor(5, true)], "the failed write is asked for again");
    // A failed write at a step back is not forgotten either: the place stays due.
    let mut r = Rig::new();
    r.holding(5);
    r.fail_writes = true;
    ask(&mut r);
    assert_eq!(r.written(), [&anchor(5, false)]);
    r.fail_writes = false;
    r.advance(30_000);
    assert_eq!(r.written(), [&anchor(5, false), &anchor(5, false)]);
}

#[test]
fn a_take_that_succeeds_after_its_request_was_cancelled_is_treated_as_a_late_pass() {
    // B is at page 30 of its own, following A at page 18. `continue` supplies the cell's page 18
    // with the take and is cancelled; the take succeeds later, with those bytes. They were never
    // B's own place: B holds page 18 stopped, as after a late pass, and page 30 is written first.
    let mut r = Rig::new();
    r.following(&anchor(18, true));
    r.update(place(30));
    r.request(Intent::Continue);
    let state = match r.named("take")[..] {
        [CellCommand::Take { state: Some(s) }] => s.0.clone(),
        ref t => panic!("{t:?}"),
    };
    assert_eq!(state, anchor(18, true).encode());
    let e = r.m.cancel_request(None, r.now);
    r.keep(e);
    r.become_holder(taken(2), state, Via::Take);
    assert_eq!(r.published().last(), Some(&anchor(18, false)));
    assert_eq!(r.m.state().local_anchor, Some(anchor(18, false)));
    assert_eq!(r.written(), [&anchor(30, true)]);
    // A cancelled `here` supplied B's own page: when that take succeeds, the state is its own.
    let mut r = Rig::new();
    r.following(&anchor(18, true));
    r.update(place(30));
    r.request(Intent::Here);
    let e = r.m.cancel_request(None, r.now);
    r.keep(e);
    r.become_holder(taken(2), anchor(30, true).encode(), Via::Take);
    assert_eq!(r.published().last(), Some(&anchor(30, true)));
    assert!(r.written().is_empty());
}

#[test]
fn requests_that_waited_for_a_pass_go_on_together_under_the_latest_intent() {
    // A pass is in flight; after the pass frame the old holder reaches page 7; `here` and then
    // `continue` wait for the pass to settle; the cell fails first. Both are answered alike, as
    // the latest asked: where the account is.
    let waiting_for_pass = |intents: &[Intent]| {
        let mut r = Rig::new();
        r.holding(5);
        ask(&mut r);
        r.update(place(7));
        let ids: Vec<u64> = intents.iter().map(|i| r.request(*i)).collect();
        assert!(ids.iter().all(|id| kind(r.outcome(*id)) == "waiting"));
        let e = r.m.cell_failed("store", r.now);
        r.keep(e);
        (r, ids)
    };
    let (r, ids) = waiting_for_pass(&[Intent::Here, Intent::Continue]);
    assert_eq!(r.outcome(ids[0]), r.outcome(ids[1]));
    assert_eq!(start_of(r.outcome(ids[1])).anchor, anchor(5, false));
    assert_eq!(local_reason(r.outcome(ids[0])), Some(Unavailable::CellFailed { reason: "store".into() }));
    let (r, ids) = waiting_for_pass(&[Intent::Continue, Intent::Here]);
    assert_eq!(r.outcome(ids[0]), r.outcome(ids[1]));
    let start = start_of(r.outcome(ids[0]));
    assert_eq!((start.source, start.anchor), (StartSource::Here, anchor(7, true)));
    // The pass settling normally: they ask the new holder once, and the latest decides then too.
    let mut r = Rig::new();
    r.holding(5);
    ask(&mut r);
    r.update(place(7));
    let ids = [r.request(Intent::Continue), r.request(Intent::Here)];
    r.yielded(Claim::passed(2, OTHER, ME));
    assert_eq!(r.named("ask").len(), 1);
    match r.named("take").last() {
        Some(CellCommand::Take { state: Some(s) }) => assert_eq!(s.0, anchor(7, true).encode()),
        t => panic!("{t:?}"),
    }
    assert_eq!(r.named("take").len(), 2, "one take for the group (and the one that first took the cell)");
    r.become_holder(passed_to_me(3), anchor(9, false).encode(), Via::Pass);
    for id in ids {
        assert_eq!(start_of(r.outcome(id)).source, StartSource::Here);
    }
}

#[test]
fn each_waiting_request_keeps_its_own_intent_and_the_latest_decides_the_place() {
    // B is at page 30 of its own, following A at page 18.
    let waiting = |intents: &[Intent]| {
        let mut r = Rig::new();
        r.following(&anchor(18, true));
        r.update(place(30));
        let ids: Vec<u64> = intents.iter().map(|i| r.request(*i)).collect();
        (r, ids)
    };
    // `here`, then `continue` before the handoff settles: the person opened the book where the
    // account is. Both requests get that one answer; page 30 is written before it is replaced.
    let (mut r, ids) = waiting(&[Intent::Here, Intent::Continue]);
    assert_eq!(r.named("ask").len(), 1);
    r.become_holder(passed_to_me(2), anchor(20, false).encode(), Via::Pass);
    for id in &ids {
        let start = start_of(r.outcome(*id));
        assert_eq!((start.source, start.anchor), (StartSource::Passed { from: OTHER.into() }, anchor(20, false)));
    }
    assert_eq!(r.written(), [&anchor(30, true)]);
    assert!(r.others().is_empty());
    // `continue`, then `here`: this device keeps page 30, and the passed place is offered.
    let (mut r, ids) = waiting(&[Intent::Continue, Intent::Here]);
    r.become_holder(passed_to_me(2), anchor(20, false).encode(), Via::Pass);
    for id in &ids {
        let start = start_of(r.outcome(*id));
        assert_eq!((start.source, start.anchor), (StartSource::Here, anchor(30, true)));
    }
    assert_eq!(r.others(), [(Some(&anchor(20, false)), OTHER)]);
    assert_eq!(r.published().last(), Some(&anchor(30, true)));
    // Cancelling the latest request gives the decision back to the one before it.
    let (mut r, ids) = waiting(&[Intent::Here, Intent::Continue]);
    let e = r.m.cancel_request(Some(ids[1]), r.now);
    r.keep(e);
    r.become_holder(passed_to_me(2), anchor(20, false).encode(), Via::Pass);
    assert_eq!(kind(r.outcome(ids[1])), "cancelled");
    assert_eq!(start_of(r.outcome(ids[0])).source, StartSource::Here);
    assert!(r.written().is_empty());
    // A request refused for being one too many is answered with its own intent and changes no
    // waiting request's.
    let mut intents = vec![Intent::Here; MAX_WAITING_REQUESTS];
    intents.push(Intent::Continue);
    let (mut r, ids) = waiting(&intents);
    let refused = *ids.last().unwrap();
    assert_eq!(local_reason(r.outcome(refused)), Some(Unavailable::TooManyRequests));
    assert_eq!(start_of(r.outcome(refused)).anchor, anchor(18, true), "its own answer: the last place known");
    r.become_holder(passed_to_me(2), anchor(20, false).encode(), Via::Pass);
    assert_eq!(start_of(r.outcome(ids[0])).source, StartSource::Here);
    // By a take. The state supplied with the take was this device's own page (the first request
    // was `here`); the latest is `continue`, so it opens at the last anchor it knew of the cell.
    let (mut r, ids) = waiting(&[Intent::Here, Intent::Continue]);
    let state = match r.named("take")[..] {
        [CellCommand::Take { state: Some(s) }] => s.0.clone(),
        ref t => panic!("{t:?}"),
    };
    assert_eq!(state, anchor(30, true).encode());
    r.become_holder(taken(2), state, Via::Take);
    for id in &ids {
        let start = start_of(r.outcome(*id));
        assert_eq!((start.source, start.anchor), (StartSource::Taken { from: Some(OTHER.into()) }, anchor(18, true)));
    }
    assert_eq!(r.written(), [&anchor(30, true)]);
    assert_eq!(r.published().last(), Some(&anchor(18, true)));
}

#[test]
fn a_failed_cell_steps_the_holder_back_once_and_a_superseded_one_says_so() {
    for (reason, superseded) in [("store", false), ("superseded", true)] {
        let mut r = Rig::new();
        r.holding(5);
        let e = r.m.cell_failed(reason, r.now);
        r.keep(e);
        let e = r.m.cell_failed(reason, r.now);
        r.keep(e);
        assert_eq!(r.stops().len(), 1);
        assert_eq!(matches!(r.stops()[0], PauseReason::Superseded), superseded);
        assert!(r.m.can_retry());
        // Cut off from the cell, this device writes its own place again.
        assert!(r.m.state().writes_passive_position);
    }
}

#[test]
fn presence_goes_every_third_of_its_timeout_and_answers_a_new_member_once() {
    let mut r = Rig::new();
    let before = r.named("presence").len();
    r.advance(15_000);
    assert_eq!(r.named("presence").len(), before + 3);
    let hello = |r: &mut Rig| {
        r.event(Event::PresenceChanged {
            member: THIRD.into(),
            payload: Some(Bytes(br#"{"label":"Tablet","reading":false}"#.to_vec())),
        })
    };
    hello(&mut r);
    hello(&mut r);
    assert_eq!(r.named("presence").len(), before + 4);
    // A now-playing presence value is not this cell's: no label is learned from it.
    r.event(Event::PresenceChanged {
        member: OTHER.into(),
        payload: Some(Bytes(br#"{"label":"Car","playing":true}"#.to_vec())),
    });
    r.view.holder = Some(OTHER.into());
    r.event(Event::HolderChanged { claim: Some(Claim::new(1, 0, OTHER)) });
    assert_eq!(r.m.state().holder.unwrap().label, None);
}

// --- Properties ---------------------------------------------------------------------------------------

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
            let intent = if rng.below(2) == 0 { Intent::Continue } else { Intent::Here };
            let (_, e) = r.m.request_reading(intent, now);
            e
        }
        1 => r.m.cancel_request(None, now),
        2 => {
            let p = Place { reading: rng.below(4) != 0, ..place(rng.below(500)) };
            r.m.update(&p, now).unwrap()
        }
        3 => r.raw_event(Event::AskReceived { from: OTHER.into() }),
        4 => {
            *term += 1;
            r.view.holder = Some(ME.into());
            r.view.is_holder = true;
            let via = if rng.below(2) == 0 { Via::Take } else { Via::Pass };
            let claim = if via == Via::Pass { passed_to_me(*term) } else { taken(*term) };
            r.raw_event(Event::BecameHolder { claim, snapshot: Bytes(anchor(1, false).encode()), via })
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
        8 => {
            // The core orders one of this device's publishes.
            let publishes: Vec<(Id, Bytes)> = r
                .log
                .iter()
                .filter_map(|e| match e {
                    Effect::Cell { command: CellCommand::Publish { id, payload }, .. } => Some((*id, payload.clone())),
                    _ => None,
                })
                .collect();
            match publishes.last() {
                Some((id, payload)) if r.view.is_holder => {
                    r.ordered.push(payload.clone());
                    let ev = Event::Message { claim: taken(*term), seq: 1, origin: ME.into(), id: *id, payload: payload.clone() };
                    r.m.cell_event(ev, now)
                }
                _ => Vec::new(),
            }
        }
        9 => {
            r.now += rng.below(3_000);
            r.m.tick(r.now)
        }
        10 => r.m.stream(rng.below(4) != 0, now),
        11 => {
            let ids: Vec<u64> = r
                .log
                .iter()
                .filter_map(|e| match e {
                    Effect::Cell { id, .. } => Some(*id),
                    _ => None,
                })
                .collect();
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
        14 => r.m.flush(now),
        _ => r.m.cancel_request(Some(rng.below(8)), now),
    }
}

#[test]
fn exactly_one_stop_per_loss_of_the_role_and_no_pass_without_its_ordered_stopped_anchor() {
    for seed in 1..=300u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut r = Rig::with(|o| o.restored_anchor = (seed % 3 == 0).then(|| anchor(2, false)));
        let mut term = 1;
        let mut ask_open = false;
        for step in 0..=300 {
            let was = r.m.state().is_holder;
            let e = if step == 300 { r.m.close(r.now) } else { random_step(&mut r, &mut rng, &mut term) };
            r.log.extend(e.iter().cloned());
            no_empty_pass(&e);
            let is = r.m.state().is_holder;
            let stopped = stops(&e).len();
            assert!(stopped <= 1, "seed {seed} step {step}: {stopped} stops in one call");
            assert_eq!(stopped == 1, was && !is, "seed {seed} step {step}: holder {was} -> {is}, {stopped} stops: {e:?}");
            for c in cells(&e) {
                if *c == CellCommand::Ask {
                    assert!(!ask_open, "seed {seed} step {step}: a second ask while one is outstanding");
                    ask_open = true;
                }
                // A pass carries the bytes the core last ordered for this device: its final message.
                if let CellCommand::Pass { snapshot, .. } = c {
                    assert_eq!(
                        r.ordered.last(),
                        Some(snapshot),
                        "seed {seed} step {step}: a pass whose bytes are not the last ordered message's"
                    );
                }
            }
            if !r.m.state().requesting {
                ask_open = false;
            }
            // At most one write per call.
            let w = written(&e);
            assert!(w.len() <= 1, "seed {seed} step {step}: {} writes in one call", w.len());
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
