//! Deterministic, in-process Colophon protocol scenarios.
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;

mod actors;
use actors::{fixture, Device};
use colophon_core::model::Outcome;
use colophon_core::v05::account::{Change, Identity, RevokeKeep};
use colophon_core::v05::engine::exchange::{Fault, Request, Response, Step};
use colophon_core::v05::history::home::HomeState;
use colophon_core::v05::records::Level;
use colophon_core::v05::write::authority::TransitionRule;
use serde_json::json;
use std::collections::{BTreeSet, VecDeque};
use support::*;

const NS: &str = "reading.saved";

/// An optional deterministic transformation of an honest home's answer.
pub trait Adversary {
    fn answer(
        &mut self,
        device: usize,
        home: usize,
        request: &Request,
        honest: Response,
    ) -> Response;

    /// Override when a scripted response should produce a specific protocol fault.
    fn check_faults(&mut self, _request: &Request, faults: &[Fault]) {
        assert!(
            faults.is_empty(),
            "unexpected adversarial exchange faults {faults:?}"
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Normal,
    Drop,
    Duplicate,
    Delay,
    CrashAfterStore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Write(usize),
    Grant,
    Revoke,
    Rekey,
    Propose,
    Veto,
    RecordDue,
    Sync {
        device: usize,
        home: usize,
        delivery: Delivery,
        after: usize,
    },
    Partition(usize, usize, bool),
    Restart(usize),
    RestartHome(usize),
    Advance(i64),
    Skew(usize, i64),
    LockedReadProbe,
    RollbackProbe,
    Settle,
}

#[derive(Default)]
struct Link {
    quiet_pass: bool,
    partitioned: bool,
    waiting: Option<Request>,
}

// SplitMix64. The zero seed is an ordinary starting state.
struct Random(u64);
impl Random {
    fn pick(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
}

pub struct World {
    witnessed_home: u64,
    rollback_checks: usize,
    crashes: usize,
    seed: u64,
    steps: usize,
    rng: Random,
    now: i64,
    trace: VecDeque<Event>,
    f: Fixture,
    devices: Vec<Device>,
    homes: Vec<SimHome>,
    initial_home: SimHome,
    links: Vec<Vec<Link>>,
    guest: Option<String>,
    next_guest: u8,
    adversary: Option<Box<dyn Adversary>>,
}

impl World {
    /// Device zero holds the controller session. Devices 1..=writers are writers.
    /// When shared is true, writers use one backing folder with independent checkpoints.
    pub fn new(seed: u64, writers: usize, homes: usize, shared: bool) -> Self {
        assert!((1..=32).contains(&writers) && (1..=8).contains(&homes));
        let (mut f, appointments) = fixture(homes);
        let mut identities = vec![Identity::Controller(f.d.clone())];
        for n in 0..writers {
            let id = f.host.identity(31 + n as u8);
            let terms = terms_for(&[(NS, "write")]);
            admit(&mut f, &id, "Writer", "device", terms.clone(), terms);
            identities.push(Identity::Member(id));
        }
        let now = f.account.now_ms() + HOUR;
        let homes: Vec<_> = appointments
            .into_iter()
            .map(|(id, base)| SimHome::new(&f, &id, &base, now))
            .collect();
        let folder = MemSource::new();
        folder.store_account(&f.account);
        let devices: Vec<_> = identities
            .into_iter()
            .enumerate()
            .map(|(i, identity)| {
                let store = if shared && i > 0 {
                    folder.clone()
                } else {
                    let store = MemSource::new();
                    store.store_account(&f.account);
                    store
                };
                Device::new(&mut f, store, identity, now)
            })
            .collect();
        let links = devices
            .iter()
            .map(|_| homes.iter().map(|_| Link::default()).collect())
            .collect();
        Self {
            witnessed_home: 0,
            rollback_checks: 0,
            crashes: 0,
            seed,
            steps: 0,
            rng: Random(seed),
            now,
            trace: VecDeque::new(),
            f,
            devices,
            initial_home: homes[0].clone(),
            homes,
            links,
            guest: None,
            next_guest: 100,
            adversary: None,
        }
    }

    pub fn set_adversary(&mut self, actor: Box<dyn Adversary>) {
        self.adversary = Some(actor);
    }
    pub fn head(&self, device: usize) -> (u64, String) {
        self.devices[device].engine.account().head()
    }
    pub fn admitted(&self, device: usize) -> usize {
        match self.devices[device].engine.view(NS).unwrap() {
            Outcome::Success { value, .. } => value.admitted.len(),
            Outcome::Failure { reason, .. } => panic!("unexpected denial {reason}"),
        }
    }
    pub fn rollback_checks(&self) -> usize {
        self.rollback_checks
    }
    pub fn store_crashes(&self) -> usize {
        self.crashes
    }
    pub fn now_ms(&self) -> i64 {
        self.now
    }
    pub fn has_veto(&self) -> bool {
        self.devices[0]
            .engine
            .account()
            .pending()
            .iter()
            .any(|p| !p.vetoes.is_empty())
    }
    pub fn due_ms(&self) -> Option<i64> {
        self.devices[0]
            .engine
            .account()
            .pending()
            .first()
            .and_then(|p| p.due_ms)
    }

    pub fn step(&mut self, event: Event) {
        self.steps += 1;
        if self.trace.len() == 24 {
            self.trace.pop_front();
        }
        self.trace.push_back(event);
        if let Err(failure) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if !matches!(event, Event::Sync { .. } | Event::Settle) {
                self.invalidate_passes();
            }
            self.apply(event);
            for d in &mut self.devices {
                if let Identity::Member(id) = &d.identity {
                    let steps = d.engine.begin_unlock_epochs();
                    if !steps.is_empty() {
                        let answers = self.f.host.answer_epochs(id, steps);
                        d.engine.finish_unlock_epochs(answers).unwrap();
                    }
                }
            }
            let quiet = self
                .links
                .iter()
                .flatten()
                .all(|link| link.quiet_pass && !link.partitioned && link.waiting.is_none());
            self.i1_convergence(event == Event::Settle || quiet);
            self.i3_unreadable();
            self.i5_controller_liveness();
        })) {
            let detail = failure
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| failure.downcast_ref::<&str>().copied())
                .unwrap_or("actor panic");
            panic!(
                "seed={} step={} trace={:?}\n{}",
                self.seed, self.steps, self.trace, detail
            );
        }
    }

    fn persist(&mut self, i: usize) {
        let d = &mut self.devices[i];
        d.saved = d.engine.save(self.f.host.fresh()).unwrap();
        if i == 1 {
            // Keep the oracle outside the actor being restarted. Recovery of a mark
            // must never be its own precondition for exercising the rollback check.
            for head in &d.engine.account().objects().heads {
                use base64::{engine::general_purpose::STANDARD, Engine as _};
                let env: serde_json::Value = serde_json::from_slice(head).unwrap();
                let bytes = STANDARD.decode(env["body"].as_str().unwrap()).unwrap();
                let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                if value["by"].as_str() == Some(self.initial_home.id.as_str()) {
                    let seq = value["authority"]["seq"].as_u64().unwrap();
                    self.witnessed_home = self.witnessed_home.max(seq);
                }
            }
        }
    }

    fn restart(&mut self, i: usize) {
        let branch = self.devices[i].engine.account().branch_digests().to_vec();
        let d = &mut self.devices[i];
        let evidence = d.evidence();
        d.engine = d.reopen(&self.f, self.now);
        for link in &mut self.links[i] {
            link.waiting = None;
        }
        self.i2_restart(i, &branch, evidence);
    }

    fn i2_restart(&self, i: usize, branch: &[String], evidence: BTreeSet<String>) {
        let e = self.devices[i].engine.account();
        assert!(
            e.branch_digests().starts_with(branch),
            "I2 lost verified authority"
        );
        assert!(
            evidence.is_subset(&self.devices[i].evidence()),
            "I2 lost verified records"
        );
    }

    fn invalidate_passes(&mut self) {
        for link in self.links.iter_mut().flatten() {
            link.quiet_pass = false;
        }
    }

    // These objects are append-only in the honest workload. A changed count means
    // an earlier link can have more work even after its previous pass completed.
    fn progress(&self, i: usize, h: usize) -> (u64, usize, usize, u64, usize) {
        let account = self.devices[i].engine.account();
        (
            account.head().0,
            account.records().len(),
            account.objects().pending.len(),
            self.homes[h].head_seq(),
            self.homes[h].files.len(),
        )
    }

    fn pass(&mut self, i: usize, h: usize, delivery: Delivery, after: usize) {
        let before = self.progress(i, h);
        let id = self.homes[h].id.clone();
        let link = &mut self.links[i][h];
        link.quiet_pass = false;
        let d = &mut self.devices[i];
        d.engine.advance(self.now + d.skew).unwrap();
        if link.waiting.is_none() {
            d.engine.refresh(d.store.listing()).unwrap();
        }
        for n in 0..4096 {
            let request = if let Some(request) = link.waiting.take() {
                request
            } else {
                loop {
                    match d.engine.exchange_next(&id).unwrap() {
                        Step::Done => {
                            if self.progress(i, h) != before {
                                self.invalidate_passes();
                            } else {
                                self.links[i][h].quiet_pass = true;
                            }
                            self.persist(i);
                            return;
                        }
                        Step::Request(request) => break request,
                        Step::NeedCall(c) => d
                            .engine
                            .exchange_provide_call(
                                &id,
                                c.ticket,
                                format!("call-{}", c.ticket).as_bytes(),
                            )
                            .unwrap(),
                        Step::Waiting => panic!("link lost outstanding ticket"),
                    }
                }
            };
            if link.partitioned || (delivery == Delivery::Drop && n == after) {
                let report = d.engine.exchange_abort(&id).unwrap();
                d.store.publish_stores(&report.store);
                self.invalidate_passes();
                self.persist(i);
                return;
            }
            if delivery == Delivery::Delay && n == after {
                link.waiting = Some(request);
                self.invalidate_passes();
                return;
            }
            let home = &mut self.homes[h];
            let mut response = home.call(&self.f.host, &request, self.now);
            if delivery == Delivery::Duplicate && n == after {
                // Deliver both requests. Only the first answer belongs to the ticket.
                home.call(&self.f.host, &request, self.now);
            }
            if let Some(actor) = &mut self.adversary {
                response = actor.answer(i, h, &request, response);
            }
            let report = d
                .engine
                .exchange_answer(&id, request.ticket, response)
                .unwrap();
            d.store.publish_stores(&report.store);
            if let Some(actor) = &mut self.adversary {
                actor.check_faults(&request, &report.faults);
            } else {
                assert!(
                    report.faults.is_empty(),
                    "exchange faults {:?}",
                    report.faults
                );
            }
            if delivery == Delivery::CrashAfterStore && !report.store.is_empty() && n >= after {
                self.invalidate_passes();
                self.crashes += 1;
                self.restart(i);
                return;
            }
        }
        panic!("pass exceeded request budget");
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::Advance(ms) => {
                assert!(ms >= 0);
                self.now += ms;
                for d in &mut self.devices {
                    d.engine.advance(self.now + d.skew).unwrap();
                }
            }
            Event::Skew(i, offset) => {
                let d = &mut self.devices[i];
                d.skew = offset;
                d.engine.advance(self.now + offset).unwrap();
            }
            Event::Write(i) => {
                let d = &mut self.devices[i];
                engine_write(
                    &mut d.engine,
                    &mut self.f.host,
                    &d.store,
                    NS,
                    "capture",
                    json!({"id":format!("item-{}",self.steps),"title":"Saved in simulation"}),
                );
                self.persist(i);
            }
            Event::Restart(i) => self.restart(i),
            Event::RestartHome(h) => {
                let home = &mut self.homes[h];
                home.state = HomeState::from_bytes(&home.state.to_bytes().unwrap()).unwrap();
                home.requests.clear();
                home.tickets.clear();
            }
            Event::Partition(i, h, cut) => self.links[i][h].partitioned = cut,
            Event::Sync {
                device,
                home,
                delivery,
                after,
            } => self.pass(device, home, delivery, after),
            Event::LockedReadProbe => {
                // A granted member still holds the encrypted files. Deliberately omit
                // the host's epoch agreement answers on this disposable cold open.
                let d = &self.devices[1];
                let mut locked = colophon_core::v05::engine::Engine::open(
                    d.store.clone(),
                    d.store.listing(),
                    d.identity.clone(),
                    colophon_core::v05::engine::EngineOptions::new(
                        self.f.account.id().as_str(),
                        DEVICE_KEY,
                    ),
                    None,
                    self.now + d.skew,
                )
                .unwrap();
                locked.load().unwrap();
                assert!(
                    matches!(locked.view(NS).unwrap(),Outcome::Failure{reason,..} if reason=="notReadable"),
                    "I3 an unopened epoch must be unreadable"
                );
                assert!(
                    matches!(locked.query(NS,"items",json!({})).unwrap(),Outcome::Failure{reason,..} if reason=="notReadable"),
                    "I3 an unopened epoch must deny the items query"
                );
            }
            Event::RollbackProbe => self.i4_rollback(),
            Event::Settle => {
                for links in &mut self.links {
                    for link in links {
                        link.partitioned = false;
                    }
                }
                // A full pull/push round, a round forwarding between homes, and a final pull.
                for _ in 0..3 {
                    for i in 0..self.devices.len() {
                        for h in 0..self.homes.len() {
                            self.pass(i, h, Delivery::Normal, 0);
                        }
                    }
                }
            }
            _ => self.authority(event),
        }
    }

    fn authority(&mut self, event: Event) {
        let ctl = &mut self.devices[0];
        let account = ctl.engine.account();
        let signer = std::slice::from_ref(&self.f.d);
        let action = match event {
            Event::Rekey => account
                .begin_rekey(&[NS.into()], signer, self.f.host.fresh())
                .unwrap(),
            Event::Grant if self.guest.is_none() && self.next_guest < 250 => {
                let id = self.f.host.identity(self.next_guest);
                self.next_guest += 1;
                let terms = terms_for(&[(NS, "read")]);
                let request = request_for(
                    &self.f,
                    &self.f.host,
                    &id,
                    "Guest",
                    "device",
                    terms.clone(),
                    account.now_ms(),
                );
                let pairing = paired_on(account, &request);
                self.guest = Some(id);
                account
                    .begin_approve(&request.raw, terms, signer, self.f.host.fresh(), pairing)
                    .unwrap()
            }
            Event::Revoke if self.guest.is_some() => account
                .begin_revoke(
                    &self.guest.take().unwrap(),
                    &RevokeKeep::Everything,
                    signer,
                    self.f.host.fresh(),
                )
                .unwrap(),
            Event::Propose if account.pending().is_empty() => account
                .begin_transition(
                    &Change::policy(json!({"primaryHome":self.homes[0].id})),
                    &[self.f.k.clone(), self.f.p.clone()],
                    TransitionRule::Recovery,
                )
                .unwrap(),
            Event::Veto => {
                let Some(p) = account
                    .pending()
                    .into_iter()
                    .find(|p| p.vetoable && p.full_set != Some(true) && p.vetoes.is_empty() && p.due_ms.is_some())
                else {
                    return;
                };
                account.begin_veto(&p.digest, signer).unwrap()
            }
            Event::RecordDue => {
                for written in ctl.engine.record_due().unwrap() {
                    ctl.store.publish_stores(&written.stores);
                }
                self.persist(0);
                return;
            }
            _ => return,
        };
        engine_finish(&mut ctl.engine, &self.f.host, &ctl.store, action);
        self.persist(0);
    }

    fn i1_convergence(&self, settled: bool) {
        if !settled {
            return;
        }
        let fold = self.devices[1].fold().expect("I1 writer cannot read");
        for (i, d) in self.devices.iter().enumerate() {
            assert_eq!(self.head(1), self.head(i), "I1 authority head");
            assert_eq!(d.fold().as_ref(), Some(&fold), "I1 fold");
        }
    }

    fn i3_unreadable(&self) {
        // All writers lack a grant for the second, declared namespace.
        for d in &self.devices[1..] {
            assert!(
                matches!(d.engine.view("notes").unwrap(), Outcome::Failure { .. }),
                "I3 unreadable notes"
            );
            assert!(
                matches!(
                    d.engine.query("notes", "read", json!({})).unwrap(),
                    Outcome::Failure { .. }
                ),
                "I3 unreadable query"
            );
        }
    }

    fn i4_rollback(&mut self) {
        // Reopen independently and route its pass to the frozen enrollment snapshot.
        let d = &self.devices[1];
        if self.witnessed_home <= self.initial_home.head_seq() {
            return;
        }
        self.rollback_checks += 1;
        let mut stale = self.initial_home.clone();
        let id = stale.id.clone();
        let scratch = MemSource::new();
        for path in d
            .store
            .listing()
            .into_iter()
            .filter(|p| !p.starts_with("heads/"))
        {
            scratch.put(&path, d.store.get(&path).unwrap());
        }
        let mut probe = d.reopen_from(&self.f, self.now, scratch.clone());
        let head = probe.account().head();
        let faults = sync_pass(
            &mut probe,
            &scratch,
            &id,
            &mut stale,
            &self.f.host,
            self.now + d.skew,
        );
        assert!(
            faults.contains(&Fault::Rollback { home: id }),
            "I4 missing rollback {faults:?}"
        );
        assert_eq!(probe.account().head(), head, "I4 rollback changed head");
    }

    fn i5_controller_liveness(&mut self) {
        // Data writes use a member session. Only the controller may author the revoke/veto.
        let writer = &self.devices[1].engine;
        let write = writer
            .begin_write(
                NS,
                "capture",
                json!({"id":"probe","title":"Probe"}),
                Level::Write,
                self.f.host.fresh(),
            )
            .expect("I5 prepare write")
            .expect("I5 writer denied");
        assert_eq!(
            self.devices[1]
                .finish_probe(&self.f.host, write)
                .records
                .len(),
            1,
            "I5 write"
        );
        let ctl = self.devices[0].engine.account();
        let signer = std::slice::from_ref(&self.f.d);
        let revoke = ctl
            .begin_revoke(
                self.devices[1].identity.id(),
                &RevokeKeep::Everything,
                signer,
                self.f.host.fresh(),
            )
            .expect("I5 prepare revoke");
        assert!(
            !self.devices[0]
                .finish_probe(&self.f.host, revoke)
                .entries
                .is_empty(),
            "I5 revoke"
        );
        for p in ctl.pending().into_iter().filter(|p| {
            p.vetoable && p.full_set != Some(true) && p.due_ms.is_some() && ctl.now_ms() <= p.issued_ms + 72 * HOUR && p.vetoes.is_empty()
        }) {
            let veto = ctl.begin_veto(&p.digest, signer).expect("I5 prepare veto");
            assert!(
                !self.devices[0]
                    .finish_probe(&self.f.host, veto)
                    .pending
                    .is_empty(),
                "I5 veto"
            );
        }
    }

    pub fn next_event(&mut self) -> Event {
        let device = self.rng.pick(self.devices.len());
        let home = self.rng.pick(self.homes.len());
        match self.rng.pick(32) {
            0..=13 => {
                let delivery = match self.rng.pick(9) {
                    0 => Delivery::Drop,
                    1 => Delivery::Delay,
                    2 => Delivery::Duplicate,
                    3 => Delivery::CrashAfterStore,
                    _ => Delivery::Normal,
                };
                Event::Sync {
                    device,
                    home,
                    delivery,
                    after: self.rng.pick(5),
                }
            }
            14..=16 => Event::Write(1 + self.rng.pick(self.devices.len() - 1)),
            17 => Event::Grant,
            18 => Event::Revoke,
            19 => Event::Rekey,
            20 => Event::Propose,
            21 => Event::Veto,
            22 => Event::RecordDue,
            23 => Event::RollbackProbe,
            24 => Event::Restart(device),
            25 => Event::RestartHome(home),
            26 => Event::Partition(device, home, !self.links[device][home].partitioned),
            27 => Event::Skew(
                1 + self.rng.pick(self.devices.len() - 1),
                self.rng.pick(1001) as i64,
            ),
            _ => Event::Advance(self.rng.pick(60_000) as i64),
        }
    }
}

/// Replay a generated prefix. A final settle checks the effects of every prefix, even a short one.
pub fn replay(seed: u64, steps: usize) -> World {
    let mut world = World::new(seed, 2, 1, false);
    for _ in 0..steps {
        let event = world.next_event();
        world.step(event);
    }
    world.step(Event::Settle);
    world
}
