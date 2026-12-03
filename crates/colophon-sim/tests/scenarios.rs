use colophon_sim::{replay, Delivery, Event, World};

fn sync(device: usize, home: usize, delivery: Delivery) -> Event {
    Event::Sync {
        device,
        home,
        delivery,
        after: 0,
    }
}

#[test]
fn smoke() {
    let mut w = World::new(5, 2, 1, false);
    w.step(Event::Write(1));
    w.step(Event::Write(2));
    w.step(Event::Write(1));
    w.step(Event::Settle);
    w.step(Event::LockedReadProbe);
    for i in 0..3 {
        assert_eq!(w.admitted(i), 3);
    }
}

#[test]
fn faults_and_restarts() {
    let mut w = World::new(13, 2, 1, false);
    w.step(Event::Partition(2, 0, true));
    w.step(Event::Write(1));
    w.step(sync(1, 0, Delivery::Drop));
    w.step(sync(1, 0, Delivery::Duplicate));
    w.step(sync(2, 0, Delivery::Normal));
    assert_eq!(w.admitted(2), 0);
    w.step(Event::Partition(2, 0, false));
    w.step(sync(2, 0, Delivery::Delay));
    w.step(sync(1, 0, Delivery::Normal));
    w.step(sync(2, 0, Delivery::CrashAfterStore));
    assert_eq!(w.store_crashes(), 1);
    w.step(Event::RestartHome(0));
    w.step(Event::Restart(1));
    w.step(Event::Grant);
    w.step(Event::Settle);
    w.step(Event::Restart(2));
    w.step(Event::RollbackProbe);
    assert_eq!(w.rollback_checks(), 1);
    w.step(Event::Revoke);
    w.step(Event::Settle);
    assert_eq!(w.admitted(2), 1);
}

#[test]
fn two_homes_and_a_shared_folder() {
    let mut w = World::new(9, 2, 2, true);
    w.step(Event::Write(1));
    w.step(Event::Restart(2));
    assert_eq!(w.admitted(2), 1);
    w.step(Event::Write(2));
    w.step(sync(1, 0, Delivery::Delay));
    w.step(sync(2, 1, Delivery::Normal));
    w.step(Event::Settle);
    assert_eq!(w.admitted(0), 2);
}

#[test]
#[ignore = "the fixture's recovery proposal is signed by a full set, so it has no delay or veto window; needs a third recovery key"]
fn recovery_deadline() {
    let mut w = World::new(42, 1, 1, false);
    let initial = w.head(0);
    let issued = w.now_ms();
    w.step(Event::Propose);
    w.step(Event::Settle);
    let due = w.due_ms().expect("the home receipted recovery");
    assert_eq!(due - issued, (72 * 3600 + 300) * 1000);
    w.step(Event::Advance(due - issued - 1));
    w.step(Event::RecordDue);
    assert_eq!(w.head(0), initial);
    w.step(Event::Advance(1));
    w.step(Event::RecordDue);
    assert!(w.head(0).0 > initial.0);
    w.step(Event::Settle);
}

#[test]
#[ignore = "the fixture's recovery proposal is signed by a full set, so it has no delay or veto window; needs a third recovery key"]
fn controller_veto() {
    let mut w = World::new(7, 1, 1, false);
    w.step(Event::Propose);
    w.step(Event::Settle);
    w.step(Event::Restart(0));
    w.step(Event::Veto);
    assert!(w.has_veto());
}

#[test]
fn seed_sweep() {
    let seeds = number("SIM_SEEDS", 4);
    let steps = number("SIM_STEPS", 12);
    for seed in 0..seeds {
        replay(seed as u64, steps);
    }
}

fn number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .map(|v| v.parse().expect("expected unsigned integer"))
        .unwrap_or(default)
}

#[test]
fn replay_seed() {
    replay(number("SIM_SEED", 0) as u64, number("SIM_STEPS", 8));
}
