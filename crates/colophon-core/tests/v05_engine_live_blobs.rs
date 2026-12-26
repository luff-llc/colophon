//! Live state (0.3 §5.1), blobs (0.3 §7.2) and imports (§9.3, §10.1) through the engine: the
//! mechanics, and the attack each security property needs, asserted by reason.
#![allow(
    clippy::unwrap_used,
    clippy::too_many_arguments,
    clippy::cloned_ref_to_slice_refs
)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::blobs::BlobRead;
use colophon_core::model::Outcome;
use colophon_core::v05::account::{Identity, RevokeKeep};
use colophon_core::v05::engine::{Engine, EngineOptions};
use colophon_core::v05::live::LiveVerdict;
use colophon_core::v05::records::HeldRecord;
use serde_json::{json, Value};
use support::*;

const NOW: i64 = T0 + 3 * HOUR;
const LISTEN: &str = "listening.podcasts";
const NOTES: &str = "notes";

struct Shared {
    f: Fixture,
    host: Host,
    src: MemSource,
}
fn shared(namespaces: &[&str]) -> Shared {
    let mut f = create(namespaces);
    let host = std::mem::replace(&mut f.host, Host::new());
    f.host = Host::new();
    let src = MemSource::new();
    src.store_account(&f.account);
    Shared { f, host, src }
}
impl Shared {
    fn admit(&mut self, seed: u8, terms: Value) -> String {
        self.admit_with(seed, terms.clone(), terms)
    }
    fn admit_with(&mut self, seed: u8, asked: Value, granted: Value) -> String {
        // `admit` needs the fixture's own host: move ours in and out.
        std::mem::swap(&mut self.f.host, &mut self.host);
        let id = self.f.host.identity(seed);
        admit(&mut self.f, &id, "Device", "device", asked, granted);
        std::mem::swap(&mut self.f.host, &mut self.host);
        self.src.store_account(&self.f.account);
        id
    }
    fn engine(&self, member: &str) -> Engine<MemSource> {
        member_engine(&self.f, &self.host, &self.src, member, NOW)
    }
    fn live(
        &mut self,
        e: &mut Engine<MemSource>,
        payload: Value,
    ) -> colophon_core::v05::engine::live::LiveWritten {
        engine_live(e, &mut self.host, &self.src, payload)
    }
}
fn position(id: &str, seconds: f64) -> Value {
    json!({"id": id, "show": "show", "seconds": seconds})
}
fn heads(e: &Engine<MemSource>) -> Vec<(String, u64)> {
    e.account()
        .live_heads()
        .iter()
        .map(|h| (h.author.clone(), h.generation))
        .collect()
}

#[test]
fn a_higher_generation_replaces_a_lower_one_replays_do_not() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    let mut e = s.engine(&id);
    let first = s.live(&mut e, position("e1", 10.0));
    let g1 = e.account().live_heads()[0].generation;
    let second = s.live(&mut e, position("e1", 20.0));
    let g2 = e.account().live_heads()[0].generation;
    assert!(g2 > g1);
    assert_eq!(
        e.account().live_heads().len(),
        1,
        "one slot per episode per author"
    );
    // The slot's old bytes arrive again (a stale copy on the relay): not a head, and not an error.
    let old = first.stores.last().unwrap().clone();
    assert_eq!(old.0, second.stores.last().unwrap().0, "the same path");
    e.apply_live(vec![HeldRecord {
        path: old.0.clone(),
        bytes: old.1.clone(),
    }])
    .unwrap();
    assert_eq!(
        e.account().live_heads()[0].generation,
        g2,
        "a lower generation never replaces"
    );
    let verdicts = e.live_verdicts();
    assert!(verdicts.iter().any(|(_, v)| *v == LiveVerdict::Superseded));
    // The fold carries the head, not the evidence.
    let ep = match e.query(LISTEN, "episode", json!({"id": "e1"})).unwrap() {
        Outcome::Success { value, .. } => value["value"].clone(),
        o => panic!("{o:?}"),
    };
    assert_eq!(ep["row"]["seconds"], 20.0);

    // Closing the writer's interval preserves the last approved position as
    // an immutable operation, even after the mutable slot disappears.
    let owner = s.f.d.clone();
    let mut ctl = controller_engine(&s.f, &s.host, &s.src, &owner, NOW);
    let args = json!({"keys": [id], "nonce": "player", "scope": {(LISTEN): "read"}});
    let plan = ctl.account().act_preview("app.add", &args).unwrap();
    let evidence = ctl
        .account()
        .begin_act("app.add", &args, vec![], std::slice::from_ref(&owner), None)
        .unwrap()
        .approve_final_sync(plan.value["endsWriting"].as_array().unwrap())
        .unwrap();
    let sig = colophon_core::v05::write::SignatureResult {
        signature: s.host.ids[&owner]
            .sign(&evidence.statement_bytes())
            .to_vec(),
        assertion: None,
    };
    let change = ctl.account().begin_law(evidence, vec![sig]).unwrap();
    let stored = engine_finish(&mut ctl, &s.host, &s.src, change);
    let (slot, bytes) = second.stores.last().unwrap();
    assert!(stored
        .stores
        .iter()
        .any(|(p, b)| p.starts_with("ops/") && b == bytes));
    // A relay still serving either generation has a verifiable slot, never
    // a second current position. A higher generation can replace it later.
    let mut reader = s.engine(&id);
    assert!(reader.account().live_heads().is_empty());
    assert!(reader
        .live_verdicts()
        .iter()
        .any(|(p, v)| p == slot && *v == LiveVerdict::Retained));
    reader
        .apply_live(vec![HeldRecord {
            path: slot.clone(),
            bytes: first.stores.last().unwrap().1.clone(),
        }])
        .unwrap();
    assert!(reader.account().live_heads().is_empty());
    assert!(reader
        .live_verdicts()
        .iter()
        .any(|(p, v)| p == slot && *v == LiveVerdict::Superseded));
    s.src.remove(slot);
    let reopened = s.engine(&id);
    assert!(reopened.account().live_heads().is_empty());
    let Outcome::Success { value, .. } = reopened
        .query(LISTEN, "episode", json!({"id": "e1"}))
        .unwrap()
    else {
        panic!("missing approved position");
    };
    assert_eq!(value["value"]["row"]["seconds"], 20.0);
}

/// Where episode `e1` stands.
fn seconds(e: &Engine<MemSource>) -> f64 {
    let Outcome::Success { value, .. } = e.query(LISTEN, "episode", json!({"id": "e1"})).unwrap() else {
        panic!("missing last position");
    };
    value["value"]["row"]["seconds"].as_f64().unwrap()
}

/// The owner holds a writer to `level` until `until`, as signed at `now`.
fn limit(s: &mut Shared, id: &str, level: &str, now: i64, until: i64) {
    let owner = s.f.d.clone();
    let mut ctl = controller_engine(&s.f, &s.host, &s.src, &owner, now);
    let args = json!({"member": id, "scope": {(LISTEN): level}, "expires": until / 1000});
    let ends = ctl.account().act_preview("member.limit", &args).unwrap().value["endsWriting"].clone();
    let evidence = ctl
        .account()
        .begin_act("member.limit", &args, vec![], std::slice::from_ref(&owner), None)
        .unwrap()
        .approve_final_sync(ends.as_array().unwrap())
        .unwrap();
    let vote = s.host.vote(&evidence);
    let change = ctl.account().begin_law(evidence, vote).unwrap();
    engine_finish(&mut ctl, &s.host, &s.src, change);
}

#[test]
fn a_last_position_written_in_time_survives_the_end_of_its_writers_access() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    limit(&mut s, &id, "write", NOW, NOW + HOUR);
    let mut e = s.engine(&id);
    s.live(&mut e, position("e1", 20.0));
    let later = NOW + 3 * HOUR;
    limit(&mut s, &id, "read", later, later + 48 * HOUR);
    let reader = member_engine(&s.f, &s.host, &s.src, &id, later);
    assert_eq!(seconds(&reader), 20.0);
}

#[test]
fn a_writer_given_more_time_after_its_access_ran_out_keeps_its_last_position() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    limit(&mut s, &id, "write", NOW, NOW + HOUR);
    let mut e = s.engine(&id);
    s.live(&mut e, position("e1", 20.0));
    let later = NOW + 3 * HOUR;
    limit(&mut s, &id, "write", later, later + 48 * HOUR);
    let reader = member_engine(&s.f, &s.host, &s.src, &id, later);
    assert_eq!(reader.account().live_heads().len(), 1);
    assert_eq!(seconds(&reader), 20.0);
}

#[test]
fn an_entry_after_a_writers_access_ran_out_leaves_its_last_position() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    limit(&mut s, &id, "write", NOW, NOW + HOUR);
    let mut e = s.engine(&id);
    s.live(&mut e, position("e1", 20.0));
    // An entry that says nothing of the law or of the writer.
    let owner = s.f.d.clone();
    let later = NOW + 3 * HOUR;
    let mut ctl = controller_engine(&s.f, &s.host, &s.src, &owner, later);
    let seed = s.host.fresh();
    let rekey = ctl.account().begin_rekey(&[LISTEN.to_owned()], &[owner], seed).unwrap();
    engine_finish(&mut ctl, &s.host, &s.src, rekey);
    assert_eq!(ctl.account().live_heads().len(), 1);
    assert_eq!(seconds(&ctl), 20.0);
}

#[test]
fn a_removed_writers_last_position_is_kept() {
    for alone in [false, true] {
        let mut s = shared(&[LISTEN]);
        let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
        let mut e = s.engine(&id);
        let live = s.live(&mut e, position("e1", 20.0));
        let owner = s.f.d.clone();
        let mut ctl = controller_engine(&s.f, &s.host, &s.src, &owner, NOW);
        let me = std::slice::from_ref(&owner);
        let evidence = if alone {
            ctl.account().begin_end_member(&id, me)
        } else {
            ctl.account().begin_act("device.remove", &json!({"key": id}), vec![], me, None)
        };
        let evidence = evidence.unwrap();
        let vote = s.host.vote(&evidence);
        let change = ctl.account().begin_law(evidence, vote).unwrap();
        let stored = engine_finish(&mut ctl, &s.host, &s.src, change);
        let (slot, bytes) = live.stores.last().unwrap();
        assert!(stored.stores.iter().any(|(p, b)| p.starts_with("ops/") && b == bytes));
        // The slot itself goes with its writer.
        s.src.remove(slot);
        let reader = controller_engine(&s.f, &s.host, &s.src, &owner, NOW);
        assert!(reader.account().live_heads().is_empty());
        assert_eq!(seconds(&reader), 20.0);
    }
}

#[test]
fn a_last_position_can_be_kept_before_its_writer_is_removed() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    let mut e = s.engine(&id);
    s.live(&mut e, position("e1", 20.0));
    let owner = s.f.d.clone();
    let copies = |s: &Shared| {
        let ctl = controller_engine(&s.f, &s.host, &s.src, &owner, NOW);
        let me = std::slice::from_ref(&owner);
        let evidence = ctl.account().begin_act("device.remove", &json!({"key": id}), vec![], me, None).unwrap();
        (evidence.copies().to_vec(), evidence)
    };
    let (kept, _) = copies(&s);
    assert_eq!(kept.len(), 1);
    // Its writer is still in: the copy changes nothing anyone reads, nor what it does next.
    s.src.put(&kept[0].path, kept[0].bytes.clone());
    let mut e = s.engine(&id);
    assert_eq!(seconds(&e), 20.0);
    s.live(&mut e, position("e1", 30.0));
    assert_eq!(seconds(&s.engine(&id)), 30.0);
    let (kept, _) = copies(&s);
    assert_eq!(kept.len(), 1, "a newer position is kept too");
    s.src.put(&kept[0].path, kept[0].bytes.clone());

    let (kept, evidence) = copies(&s);
    assert!(kept.is_empty(), "nothing is left for the change to bring");
    let vote = s.host.vote(&evidence);
    let mut ctl = controller_engine(&s.f, &s.host, &s.src, &owner, NOW);
    let change = ctl.account().begin_law(evidence, vote).unwrap();
    engine_finish(&mut ctl, &s.host, &s.src, change);
    assert_eq!(seconds(&controller_engine(&s.f, &s.host, &s.src, &owner, NOW)), 30.0);
}

#[test]
fn only_a_passive_position_may_be_live_and_a_caveated_writer_may_not() {
    let mut s = shared(&[LISTEN]);
    let plain = s.admit(31, terms_for(&[(LISTEN, "write")]));
    let capped = s.admit(
        32,
        json!({"records": [{"namespace": LISTEN, "access": "write"}], "writes": 100}),
    );
    let kinded = s.admit(
        33,
        json!({"records": [{"namespace": LISTEN, "access": "write", "kinds": ["position", "follow"]}]}),
    );
    let seed = s.host.fresh();
    let e = s.engine(&plain);
    // A deliberate seek, a queue edit and a follow are not replaceable.
    for (kind, payload) in [
        (
            "position",
            json!({"id": "e1", "show": "show", "seconds": 5.0, "seek": true}),
        ),
        ("queue", json!({"episodes": ["e1"]})),
        (
            "follow",
            json!({"id": "show", "url": "https://example.org/f", "title": "T"}),
        ),
    ] {
        let r = e.begin_live_write(LISTEN, kind, payload, seed);
        assert!(r.is_err(), "{kind} must stay on the immutable path");
    }
    // A caveated writer (a budget, a kind restriction) is refused, and by that reason.
    for who in [&capped, &kinded] {
        let e = s.engine(who);
        let seed = s.host.fresh();
        let d = e
            .begin_live_write(LISTEN, "position", position("e1", 1.0), seed)
            .unwrap()
            .unwrap_err();
        assert_eq!(d.reason, "caveatedLive", "{who}");
    }
}

#[test]
fn a_revoked_writers_live_slot_supplies_no_current_state_but_its_kept_records_stay() {
    support::before_v1();
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    let ctl_id = s.f.d.clone();
    let mut e = s.engine(&id);
    engine_write(
        &mut e,
        &mut s.host,
        &s.src,
        LISTEN,
        "follow",
        json!({"id": "show", "url": "https://example.org/f", "title": "T"}),
    );
    s.live(&mut e, position("e1", 42.0));
    // Another device reads it.
    let mut r = {
        let id2 = s.admit(34, terms_for(&[(LISTEN, "read")]));
        s.engine(&id2)
    };
    r.refresh(s.src.listing()).unwrap();
    assert_eq!(r.account().live_heads().len(), 1);
    // The account revokes the writer, keeping its records.
    let mut ctl = controller_engine(&s.f, &s.host, &s.src, &ctl_id, NOW);
    let seed = s.host.fresh();
    let action = ctl
        .account()
        .begin_revoke(&id, &RevokeKeep::Everything, &[ctl_id.clone()], seed)
        .unwrap();
    engine_finish(&mut ctl, &s.host, &s.src, action);
    r.refresh(s.src.listing()).unwrap();
    let verdicts = r.live_verdicts().to_vec();
    assert!(
        verdicts
            .iter()
            .any(|(_, v)| *v == LiveVerdict::Refused("revoked")),
        "{verdicts:?}"
    );
    assert!(
        r.account().live_heads().is_empty(),
        "a revoked writer's slot supplies no current state"
    );
}

#[test]
fn two_bodies_at_one_generation_are_equivocation_and_neither_is_current() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    // A member key with two writing processes: two engines, one key.
    let mut a = s.engine(&id);
    let mut b = s.engine(&id);
    let mut r = s.engine(&id);
    let mut r2 = s.engine(&id);
    let wa = s.live(&mut a, position("e1", 10.0));
    let wb = engine_live(&mut b, &mut s.host, &MemSource::new(), position("e1", 99.0));
    assert_eq!(
        wa.stores.last().unwrap().0,
        wb.stores.last().unwrap().0,
        "one slot path"
    );
    assert_ne!(wa.stores.last().unwrap().1, wb.stores.last().unwrap().1);
    r.apply_live(vec![
        HeldRecord {
            path: wa.stores.last().unwrap().0.clone(),
            bytes: wa.stores.last().unwrap().1.clone(),
        },
        HeldRecord {
            path: wb.stores.last().unwrap().0.clone(),
            bytes: wb.stores.last().unwrap().1.clone(),
        },
    ])
    .unwrap();
    assert!(
        r.account().live_heads().is_empty(),
        "no head at an equivocated generation"
    );
    assert_eq!(
        r.live_verdicts()
            .iter()
            .filter(|(_, v)| *v == LiveVerdict::Equivocation)
            .count(),
        2
    );
    // The order they arrive in does not matter.
    r2.apply_live(vec![
        HeldRecord {
            path: wb.stores.last().unwrap().0.clone(),
            bytes: wb.stores.last().unwrap().1.clone(),
        },
        HeldRecord {
            path: wa.stores.last().unwrap().0.clone(),
            bytes: wa.stores.last().unwrap().1.clone(),
        },
    ])
    .unwrap();
    assert_eq!(heads(&r), heads(&r2));
    // A later generation by the same key resolves it.
    let mut a = s.engine(&id);
    a.apply_live(vec![
        HeldRecord {
            path: wa.stores.last().unwrap().0.clone(),
            bytes: wa.stores.last().unwrap().1.clone(),
        },
        HeldRecord {
            path: wb.stores.last().unwrap().0.clone(),
            bytes: wb.stores.last().unwrap().1.clone(),
        },
    ])
    .unwrap();
    s.live(&mut a, position("e1", 11.0));
    assert_eq!(a.account().live_heads().len(), 1);
}

#[test]
fn a_rolled_back_slot_is_recognised_after_a_restart_by_its_witness() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    let mut w = s.engine(&id);
    let first = s.live(&mut w, position("e1", 10.0));
    let mut r = s.engine(&id);
    r.refresh(s.src.listing()).unwrap();
    let second = s.live(&mut w, position("e1", 20.0));
    r.refresh(s.src.listing()).unwrap();
    assert_eq!(
        r.account().live_heads()[0].generation,
        second_generation(&second)
    );
    let saved = r.save([1; 32]).unwrap();
    // The relay (or whoever holds the folder) puts the first value back.
    let (path, old) = first.stores.last().unwrap().clone();
    s.src.put(&path, old);
    let mut r2 = Engine::open(
        s.src.clone(),
        s.src.listing(),
        Identity::Member(id.clone()),
        EngineOptions::new(s.f.account.id().as_str(), DEVICE_KEY)
            .with_modules(support::data_modules::registry()),
        Some(&saved),
        NOW,
    )
    .unwrap();
    let steps = r2.begin_unlock_epochs();
    r2.finish_unlock_epochs(s.host.answer_epochs(&id, steps))
        .unwrap();
    assert_eq!(
        r2.stale_live().len(),
        1,
        "the older slot is below its witness"
    );
    assert!(
        r2.account().live_heads().is_empty(),
        "the rolled-back value is not shown as current"
    );
    // A cold open has no witness and cannot tell (0.3 §7.1): it shows the old value.
    let cold = s.engine(&id);
    assert_eq!(cold.account().live_heads().len(), 1);
}
/// The host may open from a listing it made a moment earlier, and another app on the device may replace a live record in
/// between. The open reads the newer bytes at the listed path and shows them; the next listing changes nothing.
#[test]
fn a_live_record_replaced_after_the_listing_opens_with_the_newer_value() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    let mut w = s.engine(&id);
    s.live(&mut w, position("e1", 10.0));
    let saved = w.save_for_next_open([1; 32]).unwrap();
    let listing = s.src.listing();
    let second = s.live(&mut w, position("e1", 20.0));
    let mut r = Engine::open(
        s.src.clone(),
        listing,
        Identity::Member(id.clone()),
        EngineOptions::new(s.f.account.id().as_str(), DEVICE_KEY)
            .with_modules(support::data_modules::registry()),
        Some(&saved),
        NOW,
    )
    .unwrap();
    let steps = r.begin_unlock_epochs();
    r.unlock_epochs_before_load(s.host.answer_epochs(&id, steps))
        .unwrap();
    r.ensure_loaded().unwrap();
    for _ in 0..2 {
        assert!(r.is_usable());
        assert!(r.stale_live().is_empty());
        assert_eq!(r.account().live_heads().len(), 1);
        assert_eq!(
            r.account().live_heads()[0].generation,
            second_generation(&second)
        );
        r.refresh(s.src.listing()).unwrap();
    }
}
fn second_generation(w: &colophon_core::v05::engine::live::LiveWritten) -> u64 {
    let (_, bytes) = w.stores.last().unwrap();
    colophon_core::v05::records::OperationHeader::parse(bytes)
        .unwrap()
        .0
        .clock
}

#[test]
fn a_sample_that_cites_its_predecessor_retains_it_under_ops_and_a_passive_one_does_not() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    let mut e = s.engine(&id);
    engine_write(
        &mut e,
        &mut s.host,
        &s.src,
        LISTEN,
        "follow",
        json!({"id": "show", "url": "https://example.org/f", "title": "T"}),
    );
    let first = s.live(&mut e, position("e1", 10.0));
    let second = s.live(&mut e, position("e1", 20.0));
    assert!(
        second.stores.iter().all(|(p, _)| !p.starts_with("ops/")),
        "a passive sample replaces"
    );
    let prior_id = e.account().live_heads()[0].id.clone();
    let third = s.live(
        &mut e,
        json!({"id": "e1", "show": "show", "seconds": 30.0, "expect": prior_id}),
    );
    let (ops, bytes) = &third.stores[0];
    assert!(
        ops.starts_with("ops/"),
        "the exact predecessor first: {:?}",
        third.stores.iter().map(|x| &x.0).collect::<Vec<_>>()
    );
    assert_eq!(
        bytes,
        &second.stores.last().unwrap().1,
        "the exact signed bytes, not a rebuild"
    );
    assert_eq!(
        third.replaces.as_ref().unwrap().0,
        third.stores.last().unwrap().0
    );
    let _ = first;
    // The retained copy does not fork the author's chain: a durable write still works.
    engine_write(
        &mut e,
        &mut s.host,
        &s.src,
        LISTEN,
        "queue",
        json!({"episodes": ["e1"]}),
    );
}

#[test]
fn the_1024_bound_makes_a_passive_sample_wait_for_an_immutable_anchor() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    let mut e = s.engine(&id);
    engine_write(
        &mut e,
        &mut s.host,
        &s.src,
        LISTEN,
        "follow",
        json!({"id": "show", "url": "https://example.org/f", "title": "T"}),
    );
    let mut n = 0u32;
    loop {
        let seed = s.host.fresh();
        match e.begin_live_write(LISTEN, "position", position("e1", f64::from(n)), seed) {
            Ok(Ok(p)) => {
                let step = p.step();
                let sig = colophon_core::v05::write::SignatureResult {
                    signature: s.host.ids[step.signer()].sign(step.body()).to_vec(),
                    assertion: None,
                };
                let w = e.finish_live_write(p, sig).unwrap();
                s.src.publish_stores(&w.stores);
                n += 1;
            }
            Ok(Err(d)) => panic!("{d:?}"),
            Err(f) => {
                assert!(
                    f.to_string().contains("1,024") || format!("{f:?}").contains("1,024"),
                    "{f:?}"
                );
                break;
            }
        }
        assert!(n <= 1_100, "the bound must stop the samples");
    }
    assert!(
        (1_000..=1_030).contains(&n),
        "samples before the anchor: {n}"
    );
    // The anchor: the same sample as an immutable operation, after which live samples go on.
    engine_write(
        &mut e,
        &mut s.host,
        &s.src,
        LISTEN,
        "position",
        position("e1", 9_999.0),
    );
    s.live(&mut e, position("e1", 10_000.0));
}

// ---------------------------------------------------------------------------------------------
// Blobs.

fn upload(
    s: &mut Shared,
    e: &mut Engine<MemSource>,
    ns: &str,
    bytes: &[u8],
    required: bool,
) -> colophon_core::blobs::BlobDescriptor {
    engine_blob(
        e,
        &mut s.host,
        &s.src,
        ns,
        "application/octet-stream",
        bytes,
        "r",
        required,
    )
}

#[test]
fn a_chunk_opens_only_under_its_own_account_namespace_epoch_and_bytes() {
    let mut s = shared(&[LISTEN, NOTES]);
    let id = s.admit(31, terms_for(&[(NOTES, "write"), (LISTEN, "write")]));
    let mut e = s.engine(&id);
    let bytes: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    let d = upload(&mut s, &mut e, NOTES, &bytes, true);
    let other = upload(&mut s, &mut e, NOTES, b"another blob", false);
    let m = match e.blob_manifest(NOTES, &d.digest).unwrap() {
        Outcome::Success { value, .. } => value,
        Outcome::Failure { reason, .. } => panic!("{reason}"),
    };
    assert_eq!(m.chunks.len(), 3);
    match e.read_blob(NOTES, &d.digest).unwrap() {
        BlobRead::Available(b) => assert_eq!(b, bytes),
        o => panic!("{o:?}"),
    }
    let ct0 = s.src.get(&m.chunks[0].path).unwrap();
    let ct1 = s.src.get(&m.chunks[1].path).unwrap();
    // The right chunk at the wrong index, a flipped bit, and a chunk of another blob.
    assert!(
        e.open_blob_chunk(NOTES, &d.digest, 1, &ct0).is_err(),
        "bound to its index"
    );
    let mut flipped = ct1.clone();
    flipped[3] ^= 1;
    assert!(
        e.open_blob_chunk(NOTES, &d.digest, 1, &flipped).is_err(),
        "the content address"
    );
    let m2 = match e.blob_manifest(NOTES, &other.digest).unwrap() {
        Outcome::Success { value, .. } => value,
        Outcome::Failure { reason, .. } => panic!("{reason}"),
    };
    let foreign = s.src.get(&m2.chunks[0].path).unwrap();
    assert!(e.open_blob_chunk(NOTES, &d.digest, 0, &foreign).is_err());
    // The same digest asked in another namespace is not there: no manifest, no key.
    assert!(matches!(
        e.blob_manifest(LISTEN, &d.digest).unwrap(),
        Outcome::Failure { .. }
    ));
    // Replaced chunk bytes at the right path: invalid, never an empty success.
    s.src.put(&m.chunks[1].path, flipped);
    assert!(matches!(
        e.blob_chunk(NOTES, &d.digest, 1).unwrap(),
        BlobRead::Invalid(_)
    ));
    assert!(matches!(
        e.read_blob(NOTES, &d.digest).unwrap(),
        BlobRead::Invalid(_)
    ));
    // From the same bytes the same chunks are made again; from others, none.
    let chunks = e.restore_blob(NOTES, &m, &bytes).unwrap();
    assert!(chunks[1] == (m.chunks[1].path.clone(), ct1));
    s.src.put(&chunks[1].0, chunks[1].1.clone());
    assert!(matches!(e.read_blob(NOTES, &d.digest).unwrap(), BlobRead::Available(_)));
    let mut other = bytes;
    other[70_000] ^= 1;
    assert!(e.restore_blob(NOTES, &m, &other).is_err());
}

#[test]
fn a_missing_chunk_is_missing_not_empty_and_availability_says_how_much() {
    let mut s = shared(&[NOTES]);
    let id = s.admit(31, terms_for(&[(NOTES, "write")]));
    let mut e = s.engine(&id);
    let bytes = vec![7u8; 140_000];
    let d = upload(&mut s, &mut e, NOTES, &bytes, true);
    let m = match e.blob_manifest(NOTES, &d.digest).unwrap() {
        Outcome::Success { value, .. } => value,
        Outcome::Failure { reason, .. } => panic!("{reason}"),
    };
    assert_eq!(
        e.required_blob_fetches(NOTES).unwrap(),
        Vec::<String>::new()
    );
    s.src.remove(&m.chunks[2].path);
    assert!(matches!(
        e.blob_chunk(NOTES, &d.digest, 2).unwrap(),
        BlobRead::Missing
    ));
    assert!(matches!(
        e.read_blob(NOTES, &d.digest).unwrap(),
        BlobRead::Missing
    ));
    assert_eq!(
        e.blob_availability(NOTES, &d.digest).unwrap(),
        colophon_core::v05::engine::blobs::BlobAvailability::Partial {
            present: 2,
            total: 3
        }
    );
    assert_eq!(
        e.required_blob_fetches(NOTES).unwrap(),
        vec![m.chunks[2].path.clone()],
        "a required blob's missing chunk is to be fetched"
    );
    // An optional blob with a missing chunk is not on the fetch list.
    let opt = upload(&mut s, &mut e, NOTES, &vec![9u8; 70_000], false);
    let mo = match e.blob_manifest(NOTES, &opt.digest).unwrap() {
        Outcome::Success { value, .. } => value,
        Outcome::Failure { reason, .. } => panic!("{reason}"),
    };
    s.src.remove(&mo.chunks[0].path);
    assert_eq!(e.required_blob_fetches(NOTES).unwrap().len(), 1);
}

#[test]
fn a_revoked_member_reads_no_blob_and_an_unknown_one_is_unavailable() {
    support::before_v1();
    let mut s = shared(&[NOTES]);
    let id = s.admit(31, terms_for(&[(NOTES, "write")]));
    let reader = s.admit(35, terms_for(&[(NOTES, "read")]));
    let ro = s.admit(36, terms_for(&[(NOTES, "read")]));
    let ctl_id = s.f.d.clone();
    let mut e = s.engine(&id);
    let d = upload(&mut s, &mut e, NOTES, b"private blob", true);
    let mut r = s.engine(&reader);
    r.refresh(s.src.listing()).unwrap();
    assert!(matches!(
        r.read_blob(NOTES, &d.digest).unwrap(),
        BlobRead::Available(_)
    ));
    assert!(matches!(
        r.read_blob(NOTES, &"0".repeat(64)).unwrap(),
        BlobRead::Missing
    ));
    let mut ctl = controller_engine(&s.f, &s.host, &s.src, &ctl_id, NOW);
    let seed = s.host.fresh();
    let action = ctl
        .account()
        .begin_revoke(&reader, &RevokeKeep::Nothing, &[ctl_id.clone()], seed)
        .unwrap();
    engine_finish(&mut ctl, &s.host, &s.src, action);
    r.refresh(s.src.listing()).unwrap();
    assert!(
        matches!(
            r.read_blob(NOTES, &d.digest).unwrap(),
            BlobRead::Inaccessible(_)
        ),
        "revoked: inaccessible, not empty"
    );
    // A read-only member cannot start an upload.
    let e = s.engine(&ro);
    assert!(matches!(
        e.begin_blob(NOTES, "text/plain".into(), [3; 32]).unwrap(),
        Outcome::Failure { .. }
    ));
}

// ---------------------------------------------------------------------------------------------
// Imports.

#[test]
fn an_import_batch_needs_the_import_term_by_either_way_to_write_it() {
    // `begin_approve` cannot grant `import` (§9.3: "a home or import grant is a transition"),
    // and the account has no builder for a transition's `grant` component with its shares, so
    // the positive path (a member whose terms carry `import`) cannot be driven from here: see
    // the report. What can be shown: the engine refuses the batch of a member without the term,
    // also through the plain write path. What a reader does with one that was signed anyway is
    // the format's case `record-import-refused`.
    let mut s = shared(&[NOTES]);
    let plain = s.admit(32, terms_for(&[(NOTES, "write")]));
    let batch = colophon_core::imports::ImportBatch {
        key: format!("copy-{}", "a".repeat(64)),
        evidence: json!({"copy": "a".repeat(64), "kind": "createNotebook"}),
        children: vec![colophon_core::imports::ImportChild {
            key: "0".into(),
            kind: "createNotebook".into(),
            payload: json!({"id": "imported", "title": "Imported"}),
            baseline: false,
        }],
        alternatives: vec![],
        identities: Default::default(),
        blobs: vec![],
    };
    let mut e = s.engine(&plain);
    let err = e.begin_import(NOTES, &batch, [4; 32]).unwrap_err();
    assert_eq!(err.code(), "refused:notGranted", "no import term");
    let batch = serde_json::to_value(&batch).unwrap();
    let level = colophon_core::v05::records::Level::Write;
    let action = e.begin_write(NOTES, "colophon.importBatch", batch, level, [5; 32]).unwrap().unwrap();
    let signed = s.host.sign(action.steps());
    let refused = e.finish_write(action, signed).unwrap_err();
    assert_eq!(refused.code(), "refused:notGranted", "an ordinary write brings nothing in either");
}

#[test]
fn a_forged_live_signature_and_a_live_record_at_the_wrong_path_supply_nothing() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    let other = s.admit(32, terms_for(&[(LISTEN, "write")]));
    let mut r = s.engine(&id);
    let mut e = s.engine(&id);
    let w = s.live(&mut e, position("e1", 10.0));
    let (path, bytes) = w.stores.last().unwrap().clone();
    let mut v: Value = serde_json::from_slice(&bytes).unwrap();
    let mut sig = STANDARD.decode(v["signature"].as_str().unwrap()).unwrap();
    sig[7] ^= 1;
    v["signature"] = json!(b64(&sig));
    let forged = colophon_core::v05::encoding::canonical(&v).unwrap();
    let slot_name = path.rsplit('/').next().unwrap().to_string();
    let elsewhere = path.replace(&slot_name, &format!("{}.json", "ab".repeat(32)));
    let as_other = path.replace(&id, &other);
    r.apply_live(vec![HeldRecord {
        path: path.clone(),
        bytes: forged,
    }])
    .unwrap();
    assert!(
        r.account().live_heads().is_empty(),
        "a forged signature is no live record"
    );
    for bad in [elsewhere, as_other] {
        r.apply_live(vec![HeldRecord {
            path: bad,
            bytes: bytes.clone(),
        }])
        .unwrap();
        assert!(
            r.account().live_heads().is_empty(),
            "a slot, a path and a stamp must agree"
        );
    }
    assert!(
        r.live_verdicts()
            .iter()
            .all(|(_, v)| matches!(v, LiveVerdict::Invalid(_) | LiveVerdict::Refused(_))),
        "{:?}",
        r.live_verdicts()
    );
    // The real one is a head.
    r.apply_live(vec![HeldRecord { path, bytes }]).unwrap();
    assert_eq!(r.account().live_heads().len(), 1);
}

#[test]
fn a_write_budget_that_spans_unread_namespaces_refuses_local_writes_on_a_partial_replica() {
    let mut s = shared(&[LISTEN, NOTES]);
    let capped = s.admit(
        31,
        json!({"records": [{"namespace": LISTEN, "access": "write"}, {"namespace": NOTES, "access": "write"}], "writes": 50}),
    );
    let mut partial_opts = EngineOptions::new(s.f.account.id().as_str(), DEVICE_KEY)
        .with_modules(support::data_modules::registry());
    partial_opts.namespaces = vec![LISTEN.to_string()];
    let mut e = Engine::open(
        s.src.clone(),
        s.src.listing(),
        Identity::Member(capped.clone()),
        partial_opts,
        None,
        NOW,
    )
    .unwrap();
    let steps = e.begin_unlock_epochs();
    e.finish_unlock_epochs(s.host.answer_epochs(&capped, steps))
        .unwrap();
    assert_eq!(e.budget_scope_unavailable(), vec![capped.clone()]);
    let seed = s.host.fresh();
    let d = e
        .begin_write(
            LISTEN,
            "follow",
            json!({"id": "show", "url": "https://example.org/f", "title": "T"}),
            colophon_core::v05::records::Level::Write,
            seed,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(d.reason, "budgetScopeUnavailable");
    // The complete scope may write.
    let mut full = s.engine(&capped);
    assert!(full.budget_scope_unavailable().is_empty());
    engine_write(
        &mut full,
        &mut s.host,
        &s.src,
        LISTEN,
        "follow",
        json!({"id": "show", "url": "https://example.org/f", "title": "T"}),
    );
}

#[test]
fn an_immutable_action_on_an_episode_retains_the_live_head_it_relies_on() {
    let mut s = shared(&[LISTEN]);
    let id = s.admit(31, terms_for(&[(LISTEN, "write")]));
    let mut e = s.engine(&id);
    engine_write(
        &mut e,
        &mut s.host,
        &s.src,
        LISTEN,
        "follow",
        json!({"id": "show", "url": "https://example.org/f", "title": "T"}),
    );
    let live = s.live(&mut e, position("e1", 10.0));
    let (slot_path, slot_bytes) = live.stores.last().unwrap().clone();
    // The verified slot disappears just before the tool tries to retain it.
    s.src.remove(&slot_path);
    let failed = e.begin_tool_call(
        "listening.podcasts__position",
        json!({"id": "e1", "show": "show", "seconds": 50.0, "seek": true}),
        Some("seek-e1"),
        s.host.fresh(),
    );
    assert!(matches!(
        failed,
        Err(colophon_core::v05::Failure::Unavailable(detail)) if detail.contains(&slot_path)
    ));
    assert!(e.account().tool_ledger().is_empty(), "no stranded request");
    s.src.put(&slot_path, slot_bytes.clone());

    // Preparing a second seek must not displace the first seek's retained head.
    let mut seek = |id: &str, seconds: f64| {
        e.begin_write(
            LISTEN,
            "position",
            json!({"id": id, "show": "show", "seconds": seconds, "seek": true}),
            colophon_core::v05::records::Level::Write,
            s.host.fresh(),
        )
        .unwrap()
        .unwrap()
    };
    let first = seek("e1", 50.0);
    let stale = seek("e2", 5.0);
    let w = engine_finish(&mut e, &s.host, &s.src, first);
    let sigs = s.host.sign(stale.steps());
    assert_eq!(
        e.finish_write(stale, sigs).unwrap_err(),
        colophon_core::v05::Failure::Refused(colophon_core::v05::Reason::Fork)
    );
    let (ops, bytes) = &w.stores[0];
    assert!(
        ops.starts_with("ops/"),
        "{:?}",
        w.stores.iter().map(|x| &x.0).collect::<Vec<_>>()
    );
    assert_eq!(bytes, &slot_bytes, "the exact signed bytes of the head");
    assert_ne!(ops, &slot_path);
    let mut r = s.engine(&id);
    r.refresh(s.src.listing()).unwrap();
    assert_eq!(r.account().record_verdict(ops).as_deref(), Some("admitted"));
    // An action on another episode retains nothing.
    let w2 = engine_write(
        &mut e,
        &mut s.host,
        &s.src,
        LISTEN,
        "position",
        json!({"id": "e2", "show": "show", "seconds": 5.0, "seek": true}),
    );
    assert_eq!(w2.stores.len(), 1);
}

fn home_receipt(f: &Fixture, home: &str, object: &str, at: i64) -> Vec<u8> {
    let body = colophon_core::v05::encoding::canonical(&json!({
        "protocol": "colophon/receipt/5", "account": f.account.id().as_str(), "object": object,
        "received": colophon_core::v05::write::format_date(at), "by": home,
    }))
    .unwrap();
    colophon_core::v05::encoding::canonical(
        &json!({"body": b64(&body), "signature": b64(&f.host.ids[home].sign(&body))}),
    )
    .unwrap()
}
fn home_head(f: &Fixture, home: &str, at: i64) -> Vec<u8> {
    let (seq, dg) = f.account.head();
    let body = colophon_core::v05::encoding::canonical(&json!({
        "protocol": "colophon/head/5", "account": f.account.id().as_str(),
        "authority": {"seq": seq, "digest": dg}, "by": home,
        "issued": colophon_core::v05::write::format_date(at),
    }))
    .unwrap();
    colophon_core::v05::encoding::canonical(
        &json!({"body": b64(&body), "signature": b64(&f.host.ids[home].sign(&body))}),
    )
    .unwrap()
}

/// §9.3 end to end: an import grant is a transition (`Change::grant`), receipted by the home,
/// activated when due, made final by a home's head, its shares sealed by a shares-only renew; the
/// member then publishes a `colophon.importBatch` that folds once.
#[test]
fn combine_import_with_a_granted_member_folds_once_across_reopen() {
    support::before_v1();
    use colophon_core::v05::account::{Change, Incoming};
    use colophon_core::v05::history::Objects;
    use colophon_core::v05::write::authority::TransitionRule;
    const BOOKS: &str = "reading.books";
    let mut f = create(&[NOTES, BOOKS]);
    let writer_only = f.host.identity(63);
    let write = terms_for(&[(NOTES, "write")]);
    admit(
        &mut f,
        &writer_only,
        "Other writer",
        "app",
        write.clone(),
        write,
    );
    let home = appoint_home(&mut f);
    let importer = f.host.identity(40);
    let now = f.account.now_ms();
    let asked = terms_for(&[(NOTES, "write"), (BOOKS, "write")]);
    let granted = json!({"records": asked["records"], "import": true,
        "expires": colophon_core::v05::write::format_date(now + 30 * 24 * HOUR)});
    let req = request_for(&f, &f.host, &importer, "Importer", "device", asked, now);
    let change = Change::grant(&req.raw, granted);
    let action = f
        .account
        .begin_grant_transition(
            &change,
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
            paired(&f, &req),
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let digest = pending_path(&done.pending[0]);
    let digest = digest
        .trim_start_matches("transitions/")
        .trim_end_matches(".json")
        .to_string();
    let merge_pending = |a: &mut colophon_core::v05::account::Account, o: Objects| {
        let n = a.now_ms();
        a.merge(
            Incoming {
                objects: o,
                records: vec![],
            },
            n,
        )
        .unwrap();
    };
    let r = home_receipt(&f, &home, &digest, now + 10 * SEC);
    merge_pending(
        &mut f.account,
        Objects {
            pending: vec![r],
            ..Default::default()
        },
    );
    assert!(
        f.account.record_due().unwrap().is_empty(),
        "new import access must wait"
    );
    f.account.advance(now + 2 * HOUR).unwrap();
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1, "the activation is recorded when due");
    // Provisional until a home's head covers the activation; then final.
    let head = home_head(&f, &home, now + 2 * HOUR);
    merge_pending(
        &mut f.account,
        Objects {
            heads: vec![head],
            ..Default::default()
        },
    );
    let _ = f.account.record_due().unwrap();
    assert!(f.account.members().iter().any(|m| m.member.id == importer));
    // Its shares: a transition's grant carries none; the shares-only renew seals them.
    assert!(!f.account.owed_shares().is_empty());
    let seed = f.host.fresh();
    let a = f
        .account
        .begin_renew_shares(&importer, &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, a);
    assert!(f.account.owed_shares().is_empty());
    // The importer's engine publishes a batch.
    let src = MemSource::new();
    src.store_account(&f.account);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let mut e = member_engine(&f, &host, &src, &importer, now + 3 * HOUR);
    let mut left = create_v(&[NOTES], 1);
    let writer = left.host.identity(62);
    let terms = terms_for(&[(NOTES, "write")]);
    admit(&mut left, &writer, "Writer", "device", terms.clone(), terms);
    let mut member = member_session(&left, &writer);
    let seed = left.host.fresh();
    let write = member
        .begin_write(
            NOTES,
            "createNotebook",
            json!({"id":"imported","title":"Imported"}),
            colophon_core::v05::records::Level::Write,
            seed,
        )
        .unwrap()
        .unwrap();
    let written = run(&mut member, &left.host, write);
    let now = left.account.now_ms();
    merge_done(&mut left.account, &written, now);
    let records = left.account.admitted_operations().unwrap();
    assert_eq!(records.len(), 1);
    let spaces = vec![NOTES.to_owned()];
    let ordinary = member_engine(&f, &host, &src, &writer_only, now + 3 * HOUR);
    assert!(matches!(
        colophon_core::v05::account::Account::bring_in_batches(
            &member,
            ordinary.account(),
            &spaces
        ),
        Err(colophon_core::v05::Failure::Refused(
            colophon_core::v05::Reason::NotGranted
        ))
    ));
    let (_, batch) =
        colophon_core::v05::account::Account::bring_in_batches(&member, e.account(), &spaces)
            .unwrap()
            .pop()
            .expect("existing import access can bring in the note immediately");
    let seed = host.fresh();
    let action = e.begin_import(NOTES, &batch, seed).unwrap().unwrap();
    engine_finish(&mut e, &host, &src, action);
    let reopened = member_engine(&f, &host, &src, &importer, now + 3 * HOUR);
    assert!(reopened
        .account()
        .import_operation(&records[0], &Default::default())
        .unwrap()
        .is_none());
    let plan = colophon_core::v05::account::Account::combine_plan(
        &left.account,
        &[&member],
        reopened.account(),
        &[],
    )
    .unwrap();
    assert_eq!(plan.already_imported, 1);
    let mut third = create_v(&[NOTES], 2);
    mark_test_copy(&mut third);
    let inner = reopened.account().copy_plan(&[]).unwrap();
    let (_, carried) = third.account.copy_run(&inner).unwrap().pop().unwrap();
    // A test copy names neither the library it came from nor an earlier one.
    assert!(carried.key.starts_with("copy-"), "{}", carried.key);
    assert_eq!(carried.evidence, json!({"copy": carried.key["copy-".len()..], "kind": "createNotebook"}));
    let nb = match e.query(NOTES, "notebooks", json!({})).unwrap() {
        Outcome::Success { value, .. } => value.to_string(),
        o => panic!("{o:?}"),
    };
    assert!(
        nb.contains("imported"),
        "the batch folds for a member whose terms carry import: {nb}"
    );

    // Undo one source. A local record and an import from a second source survive a cold replay.
    engine_write(
        &mut e,
        &mut host,
        &src,
        NOTES,
        "createNotebook",
        json!({"id":"local-notebook","title":"Local notebook"}),
    );
    let mut other = create_v(&[NOTES], 3);
    let other_writer = other.host.identity(61);
    let terms = terms_for(&[(NOTES, "write")]);
    admit(
        &mut other,
        &other_writer,
        "Writer",
        "device",
        terms.clone(),
        terms,
    );
    let mut other_reader = member_session(&other, &other_writer);
    let action = other_reader
        .begin_write(
            NOTES,
            "createNotebook",
            json!({"id":"other-notebook","title":"Other notebook"}),
            colophon_core::v05::records::Level::Write,
            other.host.fresh(),
        )
        .unwrap()
        .unwrap();
    run(&mut other_reader, &other.host, action);
    let (_, other_batch) =
        colophon_core::v05::account::Account::bring_in_batches(&other_reader, e.account(), &spaces)
            .unwrap()
            .pop()
            .unwrap();
    let action = e
        .begin_import(NOTES, &other_batch, host.fresh())
        .unwrap()
        .unwrap();
    engine_finish(&mut e, &host, &src, action);

    let left_id = left.account.id().as_str();
    let (counts, token) = e.account().take_back_review(left_id).unwrap();
    assert_eq!(counts[NOTES], 1);
    let mut app = member_engine(&f, &host, &src, &writer_only, now + 3 * HOUR);
    let (same_counts, other_token) = app.account().take_back_review(left_id).unwrap();
    assert_eq!(same_counts, counts);
    assert_ne!(other_token, token, "review belongs to the signer");
    let generic = app.begin_write(
        NOTES,
        "colophon.takeBack",
        json!({"sourceLibrary": left_id}),
        colophon_core::v05::records::Level::Write,
        host.fresh(),
    );
    assert!(
        matches!(generic, Err(colophon_core::v05::Failure::Malformed(reason)) if reason.contains("reviewed take-back"))
    );
    let action = app
        .begin_take_back(NOTES, left_id, host.fresh())
        .unwrap()
        .unwrap();
    engine_finish(&mut app, &host, &src, action);
    let reopened = member_engine(&f, &host, &src, &importer, now + 3 * HOUR);
    for kept in [&app, &reopened] {
        assert!(kept.account().take_back_plan(left_id).unwrap().is_empty());
        assert!(kept.account().has_import(NOTES, &other_batch).unwrap());
        assert!(!kept.account().has_import(NOTES, &batch).unwrap());
        let Outcome::Success { value, .. } = kept.query(NOTES, "notebooks", json!({})).unwrap()
        else {
            panic!("notebooks unavailable")
        };
        let rows = value.to_string();
        assert!(
            rows.contains("local-notebook")
                && rows.contains("other-notebook")
                && !rows.contains("imported"),
            "{rows}"
        );
        assert!(kept
            .account()
            .copy_plan(&[])
            .unwrap()
            .imports
            .operation_blockers
            .is_empty());
    }

    // A local note is admitted independently but becomes a parent conflict
    // if we retract the only publication creating its book.
    use colophon_core::v05::{account::Account, records::Level, Failure};
    let mut books = create_v(&[BOOKS], 4);
    let author = books.host.identity(65);
    let terms = terms_for(&[(BOOKS, "write")]);
    admit(
        &mut books,
        &author,
        "Reader",
        "device",
        terms.clone(),
        terms,
    );
    let mut reader = member_session(&books, &author);
    let action = reader
        .begin_write(
            BOOKS,
            "addBook",
            json!({"id":"dune","title":"Dune","creator":"Frank Herbert"}),
            Level::Write,
            books.host.fresh(),
        )
        .unwrap()
        .unwrap();
    run(&mut reader, &books.host, action);
    let mut kept = reopened;
    let (_, book) = Account::bring_in_batches(&reader, kept.account(), &[BOOKS.to_owned()])
        .unwrap()
        .pop()
        .unwrap();
    let action = kept
        .begin_import(BOOKS, &book, host.fresh())
        .unwrap()
        .unwrap();
    engine_finish(&mut kept, &host, &src, action);
    let source = books.account.id().as_str();
    let review = kept.account().take_back_review(source).unwrap();
    assert_eq!(review.0[BOOKS], 1);
    engine_write(
        &mut kept,
        &mut host,
        &src,
        BOOKS,
        "addBook",
        json!({"id":"emma","title":"Emma","creator":"Jane Austen"}),
    );
    let updated = kept.account().take_back_review(source).unwrap();
    assert_eq!(updated.0, review.0);
    assert_ne!(updated.1, review.1, "a kept edit invalidates the review");
    engine_write(
        &mut kept,
        &mut host,
        &src,
        BOOKS,
        "addNote",
        json!({"id":"local-note","book":book.children[0].payload["id"],"text":"Keep this"}),
    );
    let cold = member_engine(&f, &host, &src, &importer, now + 3 * HOUR);
    for account in [&kept, &cold] {
        assert!(matches!(
            account.account().take_back_plan(source),
            Err(Failure::Unavailable(_))
        ));
        assert!(matches!(
            account.begin_take_back(BOOKS, source, host.fresh()),
            Err(Failure::Unavailable(_))
        ));
        let Outcome::Success { value, .. } = account
            .query(BOOKS, "note", json!({"id":"local-note"}))
            .unwrap()
        else {
            panic!("the kept note must remain readable")
        };
        assert_eq!(value["value"]["text"], "Keep this");
    }
}

fn mark_test_copy(copy: &mut Fixture) {
    use colophon_core::v05::account::LawChange;
    use colophon_core::v05::write::SignatureResult;
    let law = copy.account.test_copy_law((T0 + HOUR) as u64).unwrap();
    let evidence = copy
        .account
        .begin_law_evidence(LawChange::Amend(law), vec![], std::slice::from_ref(&copy.d))
        .unwrap();
    let sig = SignatureResult {
        signature: copy.host.ids[&copy.d]
            .sign(&evidence.statement_bytes())
            .to_vec(),
        assertion: None,
    };
    let action = copy.account.begin_law(evidence, vec![sig]).unwrap();
    run(&mut copy.account, &copy.host, action);
}

/// A key that reads notes and not the notebooks they are in: a copy through it would hold none of
/// them, so it leaves them out and counts them.
/// A key that reads some kinds only would show an archived notebook as open.
#[test]
fn a_key_that_cannot_read_every_change_makes_no_copy() {
    let mut source = create_v(&[NOTES], 1);
    let writer = source.host.identity(40);
    let reader = source.host.identity(41);
    let terms = terms_for(&[(NOTES, "write")]);
    admit(&mut source, &writer, "Writer", "device", terms.clone(), terms);
    let terms = json!({"records": [{"namespace": NOTES, "access": "read", "kinds": ["createNotebook"]}]});
    admit(&mut source, &reader, "Reader", "device", terms.clone(), terms);
    let mut session = member_session(&source, &writer);
    let blockers = |source: &Fixture, member: &str| {
        json!(member_session(source, member).copy_plan(&[]).unwrap())["operationBlockers"].clone()
    };
    for (kind, payload) in [
        ("createNotebook", json!({"id": "n", "title": "N"})),
        ("archiveNotebook", json!({"id": "n", "archived": true})),
    ] {
        assert_eq!(blockers(&source, &reader), json!([]), "it reads all there is");
        let write = session
            .begin_write(NOTES, kind, payload, colophon_core::v05::records::Level::Write, source.host.fresh())
            .unwrap()
            .unwrap();
        let written = run(&mut session, &source.host, write);
        merge_done(&mut source.account, &written, T0);
    }
    assert_eq!(blockers(&source, &writer), json!([]));
    let stopped = blockers(&source, &reader);
    assert_eq!((&stopped[0]["kind"], &stopped[0]["count"]), (&json!("archiveNotebook"), &json!(1)), "{stopped:#}");
}

#[test]
fn copy_only_reads_the_members_scope_and_publishes_detached_imports() {
    support::before_v1();
    let mut source = create_v(&[LISTEN, NOTES], 1);
    let writer = source.host.identity(40);
    let reader = source.host.identity(41);
    let terms = terms_for(&[(NOTES, "write")]);
    admit(
        &mut source,
        &writer,
        "Writer",
        "device",
        terms.clone(),
        terms,
    );
    let terms = terms_for(&[(NOTES, "read")]);
    admit(
        &mut source,
        &reader,
        "Reader",
        "agent",
        terms.clone(),
        terms,
    );
    let mut session = member_session(&source, &writer);
    let write = session
        .begin_write(
            NOTES,
            "createNotebook",
            json!({"id":"a","title":"A"}),
            colophon_core::v05::records::Level::Write,
            source.host.fresh(),
        )
        .unwrap()
        .unwrap();
    let written = run(&mut session, &source.host, write);
    merge_done(&mut source.account, &written, T0);
    let less = member_session(&source, &reader).copy_plan(&[]).unwrap();
    let agent = source.host.identity(43);
    let terms = terms_for(&[(NOTES, "propose")]);
    admit(
        &mut source,
        &agent,
        "Proposer",
        "agent",
        terms.clone(),
        terms,
    );
    let mut proposer = member_session(&source, &agent);
    for id in ["accepted", "pending", "declined"] {
        let action = proposer
            .begin_propose(
                NOTES,
                "createNotebook",
                json!({"id":id,"title":id}),
                source.host.fresh(),
            )
            .unwrap()
            .unwrap();
        let written = run(&mut proposer, &source.host, action);
        merge_done(&mut source.account, &written, T0);
    }
    let mut session = member_session(&source, &writer);
    for (title, accept) in [("accepted", true), ("declined", false)] {
        let id = session
            .proposals(NOTES)
            .into_iter()
            .find(|proposal| proposal.payload["id"] == title)
            .unwrap()
            .id;
        let action = session
            .begin_resolution(NOTES, accept, &[id], source.host.fresh())
            .unwrap();
        let written = run(&mut session, &source.host, action);
        merge_done(&mut source.account, &written, T0);
    }
    let source_store = MemSource::new();
    source_store.store_account(&source.account);
    let mut source_engine = member_engine(&source, &source.host, &source_store, &writer, T0);
    let Outcome::Success {
        value: mut blob, ..
    } = source_engine
        .begin_blob(NOTES, "text/plain".into(), source.host.fresh())
        .unwrap()
    else {
        panic!("source writer cannot seal a blob")
    };
    let (path, chunk) = blob.push(b"portable blob").unwrap();
    source_store.put(&path, chunk);
    let manifest = blob.finish().unwrap();
    let action = source_engine
        .begin_write(
            NOTES,
            "colophon.blobPublish",
            json!({
                "reference":"notebook:a", "required":true, "manifest":manifest,
            }),
            colophon_core::v05::records::Level::Write,
            source.host.fresh(),
        )
        .unwrap()
        .unwrap();
    engine_finish(&mut source_engine, &source.host, &source_store, action);
    source
        .account
        .merge(
            colophon_core::v05::account::Incoming {
                objects: Default::default(),
                records: source_engine.account().records().to_vec(),
            },
            T0,
        )
        .unwrap();
    let from = member_session(&source, &reader);
    let before = (from.head(), from.records().len(), from.law_revision());
    let plan = from.copy_plan(&[]).unwrap();
    assert_eq!(
        json!(plan.counts),
        json!({"notes":{"createNotebook":4,
        "colophon.accept":1,"colophon.decline":1,"colophon.blobPublish":1}})
    );
    let report = json!(&plan);
    assert_eq!(report["sourceOperations"], 7);
    assert!(report["not copied: authority history"].as_u64().unwrap() > 0);
    assert!(report["operationBlockers"].as_array().unwrap().is_empty());
    assert!(report["notices"]
        .to_string()
        .contains("accepted proposal copied as a write"));
    assert!(report["notices"]
        .to_string()
        .contains("pending proposal has no accepted result"));
    assert!(report["notices"]
        .to_string()
        .contains("declined proposal has no accepted result"));
    let mut copy = create(&[NOTES]);
    assert!(copy.account.copy_run(&plan).is_err());
    mark_test_copy(&mut copy);
    let device = copy.host.identity(42);
    let asked = terms_for(&[(NOTES, "write")]);
    let request = request_for(
        &copy,
        &copy.host,
        &device,
        "Copy writer",
        "device",
        asked.clone(),
        T0,
    );
    let mut granted = asked;
    granted["import"] = json!(true);
    granted["expires"] = json!(colophon_core::v05::write::format_date(T0 + HOUR));
    let action = copy
        .account
        .begin_grant_transition(
            &colophon_core::v05::account::Change::grant(&request.raw, granted),
            &[copy.d.clone()],
            colophon_core::v05::write::authority::TransitionRule::Control,
            paired(&copy, &request),
        )
        .unwrap();
    run(&mut copy.account, &copy.host, action);
    copy.account.record_due().unwrap();
    let action = copy
        .account
        .begin_renew_shares(&device, &[copy.d.clone()], copy.host.fresh())
        .unwrap();
    run(&mut copy.account, &copy.host, action);
    let store = MemSource::new();
    store.store_account(&copy.account);
    let mut destination = member_engine(&copy, &copy.host, &store, &device, T0);
    let writes = copy.account.copy_run(&plan).unwrap();
    assert_eq!(writes.len(), 3);
    let digest = manifest.descriptor.digest.clone();
    for (_, mut batch) in writes {
        let body = json!(batch).to_string();
        assert!(!body.contains(from.id().as_str()) && !body.contains(&writer));
        if batch.children[0].kind == "colophon.blobPublish" {
            let BlobRead::Available(bytes) = source_engine.read_blob(NOTES, &digest).unwrap()
            else {
                panic!("source blob is missing")
            };
            let Outcome::Success {
                value: mut blob, ..
            } = destination
                .begin_blob(NOTES, "text/plain".into(), copy.host.fresh())
                .unwrap()
            else {
                panic!("destination writer cannot seal a blob")
            };
            let (path, chunk) = blob.push(&bytes).unwrap();
            assert_ne!(path, manifest.chunks[0].path);
            store.put(&path, chunk);
            batch.children[0].payload["manifest"] = json!(blob.finish().unwrap());
        }
        let action = destination
            .begin_import(NOTES, &batch, copy.host.fresh())
            .unwrap()
            .unwrap();
        engine_finish(&mut destination, &copy.host, &store, action);
        assert!(destination.account().has_import(NOTES, &batch).unwrap());
    }
    assert!(matches!(
        destination.read_blob(NOTES, &digest).unwrap(), BlobRead::Available(bytes) if bytes == b"portable blob"
    ));
    assert!(destination.account().copy_run(&plan).unwrap().is_empty());
    let Outcome::Success { value, .. } = destination.query(NOTES, "notebooks", json!({})).unwrap()
    else {
        panic!("notebooks unavailable")
    };
    assert!(value.to_string().contains("accepted"));
    assert!(!value.to_string().contains("pending") && !value.to_string().contains("declined"));
    assert_eq!(
        before,
        (from.head(), from.records().len(), from.law_revision())
    );
    // A copy can't go on once the source has less than when it was begun.
    let error = destination.account().copy_run(&less).unwrap_err();
    assert!(error.detail().contains("no longer holds"), "{}", error.detail());
    let mut writer_session = member_session(&source, &writer);
    for _ in 0..2 {
        let action = writer_session
            .begin_write(
                NOTES,
                "futureKind",
                json!({}),
                colophon_core::v05::records::Level::Write,
                source.host.fresh(),
            )
            .unwrap()
            .unwrap();
        let written = run(&mut writer_session, &source.host, action);
        merge_done(&mut source.account, &written, T0);
    }
    let blocked = member_session(&source, &reader).copy_plan(&[]).unwrap();
    let report = json!(&blocked);
    assert_eq!(report["sourceOperations"], 9);
    assert_eq!(
        report["operationBlockers"],
        json!([{
            "namespace":"notes","kind":"futureKind","level":"write","version":1,"count":2,
            "reasons":["the kept library needs a supported source kind and version"]
        }])
    );
    assert!(destination
        .account()
        .copy_run(&blocked)
        .unwrap_err()
        .detail()
        .contains("futureKind"));
    copy.account.advance(T0 + HOUR).unwrap();
    assert!(copy.account.copy_run(&plan).is_err());
}

/// The verifier's caveat rule for live state (0.3 §5.1 as §11.8 reads it) is decided per
/// namespace: `kinds` on the namespace, a condition, a budget or an expiry caveat the writer,
/// and `kinds` on another namespace do not. `judge_candidate` refuses a live-stamped record under
/// `ops/` of a caveated writer (`refused:caveatedLive`) by this one function.
#[test]
fn the_verifiers_live_caveat_is_decided_per_namespace() {
    use colophon_core::v05::records::{live_caveated, RecordAuthority};
    let mut s = shared(&[LISTEN, NOTES]);
    let plain = s.admit(31, terms_for(&[(LISTEN, "write")]));
    let kinded_here = s.admit(
        32,
        json!({"records": [{"namespace": LISTEN, "access": "write", "kinds": ["position"]}]}),
    );
    let kinded_there = s.admit(
        33,
        json!({"records": [{"namespace": LISTEN, "access": "write"},
                           {"namespace": NOTES, "access": "write", "kinds": ["createNotebook"]}]}),
    );
    let budget = s.admit(
        34,
        json!({"records": [{"namespace": LISTEN, "access": "write"}], "writes": 10}),
    );
    let auth = RecordAuthority::from_objects(s.f.account.objects(), NOW).unwrap();
    let caveated = |id: &str, ns: &str| live_caveated(auth.member(id).unwrap(), ns);
    assert!(!caveated(&plain, LISTEN));
    assert!(caveated(&kinded_here, LISTEN), "`kinds` on the namespace");
    assert!(
        !caveated(&kinded_there, LISTEN),
        "`kinds` on another namespace is no caveat on this one"
    );
    assert!(caveated(&kinded_there, NOTES));
    assert!(caveated(&budget, LISTEN), "a write budget");
}

#[test]
fn a_tool_call_through_the_engine_is_held_to_the_budget_scope_before_it_reserves() {
    use colophon_core::model::Outcome;
    let mut s = shared(&[LISTEN, NOTES]);
    let capped = s.admit(
        32,
        json!({"records": [{"namespace": LISTEN, "access": "write"}, {"namespace": NOTES, "access": "write"}], "writes": 50}),
    );
    let mut partial_opts = EngineOptions::new(s.f.account.id().as_str(), DEVICE_KEY)
        .with_modules(support::data_modules::registry());
    partial_opts.namespaces = vec![LISTEN.to_string()];
    let mut e = Engine::open(
        s.src.clone(),
        s.src.listing(),
        Identity::Member(capped.clone()),
        partial_opts,
        None,
        NOW,
    )
    .unwrap();
    let steps = e.begin_unlock_epochs();
    e.finish_unlock_epochs(s.host.answer_epochs(&capped, steps))
        .unwrap();
    let follow = json!({"id": "show", "url": "https://example.org/f", "title": "T"});
    let tool = format!("{LISTEN}__follow");
    let seed = s.host.fresh();
    match e
        .begin_tool_call(&tool, follow.clone(), Some("r-1"), seed)
        .unwrap()
    {
        Outcome::Failure { reason, .. } => assert_eq!(reason, "budgetScopeUnavailable"),
        other => panic!("{other:?}"),
    }
    assert!(
        e.account().tool_ledger().is_empty(),
        "refused before the request ID is reserved"
    );
    // A read is not held to the write budget.
    let seed = s.host.fresh();
    assert!(matches!(
        e.begin_tool_call(&format!("{LISTEN}__read"), json!({}), None, seed)
            .unwrap(),
        Outcome::Success { .. }
    ));
    // The complete scope may call it, and the engine holds what it stores.
    let mut full = s.engine(&capped);
    let seed = s.host.fresh();
    let pending = match full
        .begin_tool_call(&tool, follow, Some("r-1"), seed)
        .unwrap()
    {
        Outcome::Success {
            value: colophon_core::v05::account::ToolCall::Sign(p),
            ..
        } => p,
        other => panic!("{other:?}"),
    };
    let sigs = s.host.sign(pending.steps());
    let (written, _) = full.finish_tool_call(pending, sigs).unwrap();
    assert_eq!(written.stores.len(), 1);
    assert_eq!(full.account().tool_ledger().len(), 1);
}

#[test]
fn a_blob_opens_in_a_namespace_declared_with_kinds() {
    // Galley issue 178, gap 14: the kind reducer never indexed blob manifests, so a blob in a
    // namespace with declared kinds could be uploaded but never read.
    const PROJECTS: &str = "reading.projects";
    let mut s = shared(&[NOTES]);
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../kinds")
        .join(format!("{PROJECTS}.kinds.json"));
    let declaration: colophon_core::v05::write::records::NamespaceDeclaration =
        serde_json::from_value(json!({
            "namespace": PROJECTS,
            "kinds": serde_json::from_slice::<Value>(&std::fs::read(path).unwrap()).unwrap(),
        }))
        .unwrap();
    std::mem::swap(&mut s.f.host, &mut s.host);
    let seed = s.f.host.fresh();
    let action =
        s.f.account
            .begin_add_namespaces(&[declaration], &[s.f.d.clone()], seed)
            .unwrap();
    run(&mut s.f.account, &s.f.host, action);
    std::mem::swap(&mut s.f.host, &mut s.host);
    s.src.store_account(&s.f.account);
    let id = s.admit(31, terms_for(&[(PROJECTS, "write")]));
    let mut e = s.engine(&id);
    let d = upload(&mut s, &mut e, PROJECTS, b"a picture in a project", true);
    match e.blob_manifest(PROJECTS, &d.digest).unwrap() {
        Outcome::Success { value, .. } => assert_eq!(value.descriptor, d),
        Outcome::Failure { reason, .. } => panic!("{reason}"),
    }
    match e.read_blob(PROJECTS, &d.digest).unwrap() {
        BlobRead::Available(b) => assert_eq!(b, b"a picture in a project"),
        o => panic!("{o:?}"),
    }
    match e.query(PROJECTS, "invalidOperations", json!({})).unwrap() {
        Outcome::Success { value, .. } => assert_eq!(value, json!([]), "{value}"),
        Outcome::Failure { reason, .. } => panic!("{reason}"),
    }
}
