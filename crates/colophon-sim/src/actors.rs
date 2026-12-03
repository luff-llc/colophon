use crate::support::*;
use crate::NS;
use colophon_core::model::Outcome;
use colophon_core::v05::account::{
    default_policy, Account, Change, CreateProgress, Creation, Finished, Identity, PendingAction,
};
use colophon_core::v05::engine::{Engine, EngineOptions, Saved};
use colophon_core::v05::write::authority::TransitionRule;
use serde_json::{json, Value};
use std::collections::BTreeSet;

// The journey helper hardcodes a one-hour delay. Drive its creation handshake with
// the same keys, slots and parameters but the protocol's default recovery policy.
pub(crate) fn fixture(home_count: usize) -> (Fixture, Vec<(String, String)>) {
    let mut host = Host::new();
    let d = host.identity(10);
    let k = host.kit(20);
    let p = host.passkey();
    let mut params = params(&mut host, &d, &p, &k, &["notes", NS]);
    params.policy = Some(default_policy());
    let c = Creation::begin(params, Identity::Controller(d.clone()), T0).unwrap();
    let answers = host.answer_prf(c.prf_requests());
    let mut c = c.provide_prf(answers).unwrap();
    let account = loop {
        let signatures = host.sign(c.steps());
        match c.provide_signatures(signatures).unwrap() {
            CreateProgress::Continue(next) => c = *next,
            CreateProgress::Done(account) => break *account,
        }
    };
    let mut f = Fixture {
        host,
        account,
        d,
        k,
        p,
    };
    let mut homes = Vec::new();
    let mut appoint = Vec::new();
    for i in 0..home_count {
        let base = format!("https://home-{i}.example");
        let (id, change) = home_appointment(&mut f.host, &f.account, 70 + i as u8, &base);
        appoint.push(change.0["homes"]["appoint"][0].clone());
        homes.push((id, base));
    }
    let action = f
        .account
        .begin_transition(
            &Change::homes(json!({"appoint": appoint})),
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.record_due().unwrap().len(), 1);
    (f, homes)
}

pub(crate) struct Device {
    pub engine: Engine<MemSource>,
    pub store: MemSource,
    pub identity: Identity,
    pub saved: Saved,
    pub skew: i64,
}

impl Device {
    pub fn new(f: &mut Fixture, store: MemSource, identity: Identity, now: i64) -> Self {
        let mut engine = match &identity {
            Identity::Controller(id) => controller_engine(f, &f.host, &store, id, now),
            Identity::Member(id) => member_engine(f, &f.host, &store, id, now),
        };
        let saved = engine.save(f.host.fresh()).unwrap();
        Self {
            engine,
            store,
            identity,
            saved,
            skew: 0,
        }
    }

    pub fn reopen(&self, f: &Fixture, now: i64) -> Engine<MemSource> {
        self.reopen_from(f, now, self.store.clone())
    }

    pub fn reopen_from(&self, f: &Fixture, now: i64, store: MemSource) -> Engine<MemSource> {
        let mut e = Engine::open(
            store.clone(),
            store.listing(),
            self.identity.clone(),
            EngineOptions::new(f.account.id().as_str(), DEVICE_KEY),
            Some(&self.saved),
            now + self.skew,
        )
        .unwrap();
        match &self.identity {
            Identity::Controller(id) => {
                let index = e
                    .slots()
                    .unwrap()
                    .into_iter()
                    .find(|slot| slot.controllers.len() == 1 && slot.controllers[0].0 == *id)
                    .unwrap()
                    .index;
                let inputs = e.begin_unlock_slot(index).unwrap();
                e.finish_unlock_slot(index, &f.host.answer_unlock(&inputs))
                    .unwrap();
            }
            Identity::Member(id) => {
                let answers = f.host.answer_epochs(id, e.begin_unlock_epochs());
                e.finish_unlock_epochs(answers).unwrap();
            }
        }
        e
    }

    // Finish a live actor's prepared action in isolation. The branch contains exactly
    // the actor's held objects, including any verified authority newer than its last save.
    pub fn finish_probe(&self, host: &Host, action: PendingAction) -> Finished {
        let current = self.engine.account();
        let mut branch = Account::open(
            current.objects().clone(),
            current.records().to_vec(),
            Some((&self.saved.verifier, &DEVICE_KEY)),
            self.identity.clone(),
            current.now_ms(),
        )
        .unwrap();
        match &self.identity {
            Identity::Controller(id) => unlock_controller(host, &mut branch, id),
            Identity::Member(id) => {
                let answers = host.answer_epochs(id, branch.begin_unlock_epochs());
                branch.finish_unlock_epochs(answers).unwrap();
            }
        }
        let sigs = host.sign(action.steps());
        branch
            .finish(action, sigs)
            .expect("I5 sign and finish action")
    }

    pub fn fold(&self) -> Option<Value> {
        match self.engine.view(NS).unwrap() {
            Outcome::Success { value, .. } => Some(value.state),
            Outcome::Failure { .. } => None,
        }
    }

    pub fn evidence(&self) -> BTreeSet<String> {
        let mut held: BTreeSet<_> = self
            .engine
            .account()
            .records()
            .iter()
            .map(|r| {
                format!(
                    "{}:{}",
                    r.path,
                    colophon_core::v05::encoding::digest(&r.bytes)
                )
            })
            .collect();
        if let Outcome::Success { value, .. } = self.engine.view(NS).unwrap() {
            held.extend(
                value
                    .admitted
                    .iter()
                    .map(|op| format!("admitted:{}", op.id)),
            );
        }
        held
    }
}
