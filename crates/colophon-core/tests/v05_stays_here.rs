//! What a device wrote under an earlier key and never sent leaves it only when its person picks it (§9.5). Someone's
//! record lies so far above the rest that only the old key's records bring it within the bound on clocks: tried with a
//! home, without one, with the first one, with the next one, by a shared folder, and while both keys were let in.
#![allow(clippy::unwrap_used)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::v05::account::{HeldBack, Identity, Unsent, UnsentChanges};
use colophon_core::v05::encoding::canonical;
use colophon_core::v05::engine::exchange::only::SendState;
use colophon_core::v05::engine::exchange::Step;
use colophon_core::v05::engine::{Engine, EngineOptions, Written};
use colophon_core::v05::write::format_date;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use support::*;

/// How many changes the old key left: so far would the others have to write before what rests on the last has effect.
const OLD: usize = 12;
const NOW: i64 = T0 + 3 * HOUR;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Route {
    Home,
    Folder,
    FirstHome,
    NextHome,
    BothKeys,
}

fn far(f: &Fixture, by: &str, clock: u64) -> (String, Vec<u8>) {
    let id = format!("{clock:032x}");
    let body = canonical(&json!({
        "protocol": "colophon/operation/5", "account": f.account.id().as_str(), "namespace": "notes", "author": by,
        "epoch": 1, "id": id, "clock": clock, "authority": f.account.status().seq, "created": format_date(NOW),
        "level": "write", "previous": null, "nonce": STANDARD.encode([0; 12]), "ciphertext": STANDARD.encode([0; 16]),
    }))
    .unwrap();
    let signed = json!({"body": STANDARD.encode(&body), "signature": STANDARD.encode(f.host.ids[by].sign(&body))});
    (format!("ops/{by}/notes/{clock:012}-{id}.json"), canonical(&signed).unwrap())
}

fn unlock(e: &mut Engine<MemSource>, host: &Host, id: &str) {
    let steps = e.begin_unlock_epochs();
    e.finish_unlock_epochs(host.answer_epochs(id, steps)).unwrap();
}

fn path_of(written: &Written) -> String {
    written.stores.iter().find(|(path, _)| path.starts_with("ops/")).unwrap().0.clone()
}

fn clock(path: &str) -> u64 {
    path.split('/').nth(3).unwrap()[..12].parse().unwrap()
}

fn id(path: &str) -> String {
    path.split('/').nth(3).unwrap()[13..45].to_owned()
}

struct Device {
    e: Engine<MemSource>,
    src: MemSource,
    id: String,
}

impl Device {
    fn open(f: &Fixture, src: &MemSource, id: &str, at: i64) -> Self {
        let mut e = member_engine(f, &f.host, src, id, at);
        unlock(&mut e, &f.host, id);
        Self { e, src: src.clone(), id: id.to_owned() }
    }

    fn write(&mut self, f: &mut Fixture, name: &str) -> String {
        path_of(&engine_write(&mut self.e, &mut f.host, &self.src, "notes", "createNotebook", json!({"id": name, "title": name})))
    }

    fn sync(&mut self, f: &Fixture, home: &str, sim: &mut SimHome, at: i64) {
        for _ in 0..3 {
            sync_pass(&mut self.e, &self.src, home, sim, &f.host, at);
            unlock(&mut self.e, &f.host, &self.id);
        }
        self.e.account().verify_derivation().unwrap();
    }

    /// The app is closed and opened again, with what it saved.
    fn again(&mut self, f: &Fixture, at: i64) {
        let saved = self.e.save([3; 32]).unwrap();
        let options = EngineOptions::new(f.account.id().as_str(), DEVICE_KEY);
        let options = options.with_modules(data_modules::registry());
        let me = Identity::Member(self.id.clone());
        self.e = Engine::open(self.src.clone(), self.src.listing(), me, options, Some(&saved), at).unwrap();
        unlock(&mut self.e, &f.host, &self.id);
    }

    fn unsent(&mut self, old: &str, again: &BTreeMap<String, String>) -> UnsentChanges {
        self.e.unsent_changes(Unsent { earlier: &[old.to_owned()], apart: &[], again }, &BTreeSet::new()).unwrap()
    }
}

fn from(sim: &SimHome, member: &str) -> Vec<String> {
    sim.files.keys().filter(|p| p.starts_with(&format!("ops/{member}/"))).cloned().collect()
}

#[test]
fn what_an_old_key_left_goes_only_when_it_is_picked() {
    for route in [Route::Home, Route::Folder, Route::FirstHome, Route::NextHome, Route::BothKeys] {
        try_route(route);
    }
}

fn try_route(route: Route) {
    let mut f = create(&["notes"]);
    let mut home = (route != Route::FirstHome).then(|| appoint_home(&mut f));
    let [old, new, other, reader] = [31, 32, 33, 34].map(|seed| f.host.identity(seed));
    let let_in = |f: &mut Fixture, id: &String| {
        admit(f, id, "Device", "device", terms_for(&[("notes", "write")]), terms_for(&[("notes", "write")]));
    };
    for id in [&old, &other, &reader] {
        let_in(&mut f, id);
    }
    if route == Route::BothKeys {
        let_in(&mut f, &new);
    }
    let src = MemSource::new();
    src.store_account(&f.account);
    let mut before = Device::open(&f, &src, &old, NOW);
    let kept: Vec<String> = (0..OLD).map(|n| before.write(&mut f, &format!("old {n}"))).collect();
    let last = kept.last().unwrap();
    drop(before);
    let plant = far(&f, &other, clock(last) + 1_024);
    let mut mine = Vec::new();
    if matches!(route, Route::Folder | Route::FirstHome | Route::BothKeys) {
        src.put(&plant.0, plant.1.clone());
    }
    if route == Route::BothKeys {
        mine.push(Device::open(&f, &src, &new, NOW).write(&mut f, "while both were in"));
    }
    let owner = f.d.clone();
    let removal = f.account.begin_end_member(&old, std::slice::from_ref(&owner)).unwrap();
    run(&mut f.account, &f.host, removal);
    if route != Route::BothKeys {
        let_in(&mut f, &new);
    }
    src.store_account(&f.account);
    let mut sim = home.as_ref().map(|home| SimHome::new(&f, home, "https://home.example", NOW));
    let mut device = Device::open(&f, &src, &new, NOW + 1_000);
    if let (Some(home), Some(sim)) = (&home, &mut sim) {
        if !matches!(route, Route::Folder | Route::BothKeys) {
            sim.files.insert(plant.0.clone(), plant.1.clone());
            sim.log.push(plant.0.clone());
        }
        device.sync(&f, home, sim, NOW + 2_000);
        assert_eq!(from(sim, &old), [""; 0], "{route:?}");
    }
    if route == Route::NextHome {
        // After what that home said last: with an earlier date it would have come there too late, and not happened.
        f.account.advance(NOW + 2_500).unwrap();
        act(&mut f, "home.remove", json!({"home": home.take().unwrap()}));
        src.store_account(&f.account);
        device.e.refresh(src.listing()).unwrap();
        unlock(&mut device.e, &f.host, &new);
    }
    mine.push(device.write(&mut f, "new"));
    if home.is_none() {
        let next = appoint_home_with(&mut f, 71);
        src.store_account(&f.account);
        sim = Some(SimHome::of_account(&f.account, &next, "https://home.example", NOW));
        home = Some(next);
    }
    let (home, mut sim) = (home.unwrap(), sim.unwrap());
    // As it is, and after the app was closed.
    for at in [3_000, 4_000] {
        device.sync(&f, &home, &mut sim, NOW + at);
        assert_eq!(from(&sim, &old), [""; 0], "{route:?}: nothing of the old key");
        assert_eq!(from(&sim, &new).len(), mine.len(), "{route:?}: what it wrote since is there");
        device.again(&f, NOW + at);
    }
    // What it writes from here on waits for nothing.
    let after: Vec<String> = ["after", "after that"].map(|name| device.write(&mut f, name)).to_vec();
    // Sent by name, too.
    let ids: Vec<String> = after.iter().map(|path| id(path)).collect();
    device.e.exchange_only(&home, &ids).unwrap();
    device.sync(&f, &home, &mut sim, NOW + 4_500);
    for sent in device.e.exchange_only_sent(&home) {
        assert_eq!((sent.state, sent.code), (SendState::Sent, None), "{route:?}");
    }
    device.e.exchange_everything(&home).unwrap();
    device.sync(&f, &home, &mut sim, NOW + 4_500);
    assert_eq!(from(&sim, &old), [""; 0], "{route:?}");

    let own = MemSource::new();
    own.store_account(&f.account);
    let mut reader = Device::open(&f, &own, &reader, NOW + 5_000);
    reader.sync(&f, &home, &mut sim, NOW + 5_000);
    for path in &after {
        for e in [&reader.e, &device.e] {
            assert_eq!(e.record_verdict(path).unwrap(), "admitted", "{route:?}: {path}");
        }
    }
    // What it wrote on top of the old key's records has no effect for anyone yet, itself included, and it knows and says
    // which ones they wait for.
    let waits = matches!(route, Route::FirstHome | Route::NextHome | Route::BothKeys);
    let verdicts = |d: &Device| mine.iter().map(|path| d.e.record_verdict(path).unwrap()).collect::<Vec<_>>();
    let far = verdicts(&reader).iter().filter(|v| *v == "refused:clockJump").count() as u64;
    assert_eq!((far > 0, verdicts(&reader)), (waits, verdicts(&device)), "{route:?}");
    let told = |d: &Device| d.e.notices(0, &BTreeSet::new(), &[]).held_back;
    let held = HeldBack { namespace: "notes".into(), changes: far, waits_for: vec![(old.clone(), id(last))] };
    assert_eq!(told(&device), if waits { vec![held] } else { vec![] }, "{route:?}");
    assert_eq!(told(&reader), []);
    let nothing = BTreeMap::new();
    let found = device.unsent(&old, &nothing);
    let holds: Vec<_> = found.changes.iter().map(|c| (c.id.clone(), c.holds_back)).collect();
    let expected: Vec<_> = kept.iter().map(|path| (id(path), waits && path == last)).collect();
    assert_eq!(holds, expected, "{route:?}");
    // A note of the app's lets nothing go unless the new record says what the old one said.
    for wrong in [id(&after[0]), id(&mine[0]), id(last)] {
        device.unsent(&old, &BTreeMap::from([(id(last), wrong)]));
        device.sync(&f, &home, &mut sim, NOW + 5_500);
        assert_eq!(from(&sim, &old), [""; 0], "{route:?}");
    }

    // The person picks that one. Its record goes along only where something waits for it, and the other never does.
    let picked = BTreeMap::from([(id(last), None)]);
    let earlier = [old.clone()];
    let of = Unsent { earlier: &earlier, apart: &[], again: &nothing };
    let step = device.e.begin_unsent(of, &picked, f.host.fresh()).unwrap();
    assert!(step.refused.is_empty(), "{route:?}: {:?}", step.refused);
    let written = engine_finish(&mut device.e, &f.host, &src, step.next.unwrap());
    let again = BTreeMap::from([(id(last), id(&path_of(&written)))]);
    if route == Route::FirstHome {
        // It stopped before it saved: the note of what was written again says it.
        device = Device::open(&f, &src, &new, NOW + 6_000);
        device.unsent(&old, &again);
    } else {
        device.again(&f, NOW + 6_000);
    }
    device.sync(&f, &home, &mut sim, NOW + 6_000);
    assert_eq!(from(&sim, &old), if waits { vec![last.clone()] } else { vec![] }, "{route:?}");
    let found = device.unsent(&old, &again);
    assert_eq!(found.changes.iter().map(|c| (c.id.clone(), c.holds_back)).collect::<Vec<_>>(), expected[..OLD - 1], "{route:?}");
    assert_eq!(told(&device), [], "{route:?}");
    reader.sync(&f, &home, &mut sim, NOW + 7_000);
    mine.push(path_of(&written));
    for path in mine.iter().chain(&after) {
        assert_eq!(reader.e.record_verdict(path).unwrap(), "admitted", "{route:?}: {path}");
    }
}

/// A list says which record it can't go without: one that may go, never one that waits for its person.
#[test]
fn a_list_never_asks_for_what_an_old_key_left() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let [old, new, other] = [31, 32, 33].map(|seed| f.host.identity(seed));
    for id in [&old, &other, &new] {
        admit(&mut f, id, "Device", "device", terms_for(&[("notes", "write")]), terms_for(&[("notes", "write")]));
    }
    let theirs = [1_000, 1_900].map(|clock| far(&f, &other, clock));
    let left = [900, 1_500, 1_890].map(|clock| far(&f, &old, clock));
    let owner = f.d.clone();
    let removal = f.account.begin_end_member(&old, std::slice::from_ref(&owner)).unwrap();
    run(&mut f.account, &f.host, removal);
    let src = MemSource::new();
    src.store_account(&f.account);
    for (path, bytes) in theirs.iter().chain(&left) {
        src.put(path, bytes.clone());
    }
    let mut sim = SimHome::new(&f, &home, "https://home.example", NOW);
    let mut device = Device::open(&f, &src, &new, NOW + 1_000);
    let mine = {
        // It has read the home's list, and nothing else goes there.
        let first = device.write(&mut f, "first");
        device.e.exchange_only(&home, &[id(&first)]).unwrap();
        first
    };
    device.sync(&f, &home, &mut sim, NOW + 2_000);
    let sent = device.e.exchange_only_sent(&home).remove(0);
    assert_eq!((sent.state, sent.code.as_deref()), (SendState::NotSent, Some("clock")), "{mine}");
    let may: Vec<String> = theirs.iter().map(|(path, _)| id(path)).collect();
    assert!(!sent.needs.is_empty() && sent.needs.iter().all(|one| may.contains(one)), "{:?}", sent.needs);
    assert_eq!(from(&sim, &old), [""; 0]);
    // An ordinary pass hands in that one and what was written.
    device.e.exchange_everything(&home).unwrap();
    device.sync(&f, &home, &mut sim, NOW + 3_000);
    assert_eq!((from(&sim, &old), from(&sim, &new)), (vec![], vec![mine]));
}

/// However much an old key left, a device that was removed and let in again writes without waiting: a change is measured from
/// records that have effect. One does wait where it was written on top of the old key's: without a home, where another
/// member had written far above the rest, or while both keys were let in and it wasn't sent before the old one was
/// removed. The notices tell of those.
#[test]
fn a_device_let_in_again_waits_for_nothing_it_left() {
    for (both, planted) in [(false, false), (false, true), (true, false)] {
        let mut f = create(&["notes"]);
        let [old, new, other, reader] = [31, 32, 33, 34].map(|seed| f.host.identity(seed));
        let let_in = |f: &mut Fixture, id: &String| {
            admit(f, id, "Device", "device", terms_for(&[("notes", "write")]), terms_for(&[("notes", "write")]));
        };
        for id in [&old, &other, &reader] {
            let_in(&mut f, id);
        }
        let src = MemSource::new();
        for clock in [900, 1_800, 2_700] {
            let (path, bytes) = far(&f, &old, clock);
            src.put(&path, bytes);
        }
        if planted {
            let (path, bytes) = far(&f, &other, 3_700);
            src.put(&path, bytes);
        }
        if both {
            let_in(&mut f, &new);
        }
        src.store_account(&f.account);
        let mut mine = Vec::new();
        if both {
            mine.push(Device::open(&f, &src, &new, NOW).write(&mut f, "while both were in"));
        }
        let owner = f.d.clone();
        let removal = f.account.begin_end_member(&old, std::slice::from_ref(&owner)).unwrap();
        run(&mut f.account, &f.host, removal);
        if !both {
            let_in(&mut f, &new);
        }
        src.store_account(&f.account);
        let mut device = Device::open(&f, &src, &new, NOW + 1_000);
        mine.push(device.write(&mut f, "before the home"));
        let home = appoint_home_with(&mut f, 71);
        src.store_account(&f.account);
        let mut sim = SimHome::of_account(&f.account, &home, "https://home.example", NOW);
        device.sync(&f, &home, &mut sim, NOW + 3_000);
        let next = device.write(&mut f, "next");
        device.sync(&f, &home, &mut sim, NOW + 4_000);
        assert_eq!(from(&sim, &old), [""; 0], "{both} {planted}");
        let own = MemSource::new();
        own.store_account(&f.account);
        let mut reader = Device::open(&f, &own, &reader, NOW + 5_000);
        reader.sync(&f, &home, &mut sim, NOW + 5_000);

        let waits = both || planted;
        for e in [&device.e, &reader.e] {
            for path in &mine {
                let verdict = if waits { "refused:clockJump" } else { "admitted" };
                assert_eq!(e.record_verdict(path).unwrap(), verdict, "{both} {planted}: {path}");
            }
            assert_eq!(e.record_verdict(&next).unwrap(), "admitted", "{both} {planted}");
        }
        let told: Vec<u64> = device.e.notices(0, &BTreeSet::new(), &[]).held_back.iter().map(|held| held.changes).collect();
        assert_eq!(told, if waits { vec![mine.len() as u64] } else { vec![] }, "{both} {planted}");
    }
}

/// How a device reads what another engine wrote.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reads {
    /// All of it: a refresh.
    Listing,
    /// Only the files that changed, and then it syncs.
    Changed,
    /// Nothing: it finds out from the home that the removal came too late.
    Home,
}

/// A removal that came too late is taken back, and the next change has its place. Whose clocks count goes by the change
/// that stands: the removed key's again if that one is another change, and not if it removes the key again.
#[test]
fn whose_clocks_count_goes_by_the_change_made_after_one_that_came_too_late() {
    let mut wrong = Vec::new();
    for reads in [Reads::Listing, Reads::Changed, Reads::Home] {
        for (at_once, again) in [(false, true), (false, false), (true, true), (true, false)] {
            if reads == Reads::Home && at_once {
                continue;
            }
            wrong.extend(after_one_too_late(reads, at_once, again).into_iter().map(|what| format!("{reads:?} at once {at_once} removed again {again}: {what}")));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

fn after_one_too_late(reads: Reads, at_once: bool, again: bool) -> Vec<&'static str> {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let [old, other, me, reader] = [31, 32, 33, 34].map(|seed| f.host.identity(seed));
    for id in [&old, &other, &me, &reader] {
        admit(&mut f, id, "Device", "device", terms_for(&[("notes", "write")]), terms_for(&[("notes", "write")]));
    }
    let (owners, src) = (MemSource::new(), MemSource::new());
    owners.store_account(&f.account);
    src.store_account(&f.account);
    let mut before = Device::open(&f, &src, &old, NOW);
    let kept = ["first", "second"].map(|name| before.write(&mut f, name));
    drop(before);
    let plant = far(&f, &other, clock(&kept[1]) + 1_024);
    src.put(&plant.0, plant.1.clone());
    let mut sim = SimHome::new(&f, &home, "https://home.example", NOW);
    let d = f.d.clone();
    let mut owner = controller_engine(&f, &f.host, &owners, &d, NOW);
    assert_eq!(sync_pass(&mut owner, &owners, &home, &mut sim, &f.host, NOW), []);
    let mut device = Device::open(&f, &src, &me, NOW);
    let syncs = |device: &mut Device, sim: &mut SimHome, f: &Fixture, at: i64| {
        device.e.advance(at).unwrap();
        while let Step::Request(r) = device.e.exchange_next(&home).unwrap() {
            let answer = sim.call(&f.host, &r, at);
            for (path, bytes) in device.e.exchange_answer(&home, r.ticket, answer).unwrap().store {
                device.src.put(&path, bytes);
            }
        }
    };
    // Only the library's own files: what the device holds of the old key has to stay with it.
    let read = |device: &mut Device, sim: &mut SimHome, f: &Fixture, reads: Reads, at: i64| {
        let mut changed = Vec::new();
        for path in owners.listing().into_iter().filter(|path| !path.starts_with("ops/")) {
            let bytes = owners.get(&path).unwrap();
            if device.src.get(&path).as_ref() != Some(&bytes) {
                device.src.put(&path, bytes);
                changed.push(path);
            }
        }
        device.e.advance(at).unwrap();
        if reads == Reads::Listing {
            device.e.refresh(device.src.listing()).unwrap();
        } else {
            device.e.apply_paths(changed).unwrap();
            syncs(device, sim, f, at);
        }
        device.e.account().verify_derivation().unwrap();
    };
    let counts = |device: &Device| device.e.record_verdict(&plant.0).unwrap() != "refused:clockJump";
    let removes = |owner: &Engine<MemSource>| owner.account().begin_end_member(&old, std::slice::from_ref(&d)).unwrap();
    let mut wrong = Vec::new();
    assert!(counts(&device), "the old key is in");
    // It knows all that the home has, so nothing new in a later listing makes it look again.
    syncs(&mut device, &mut sim, &f, NOW);
    assert!(counts(&device) && from(&sim, &old).is_empty(), "nobody else has what the old key wrote");

    let action = removes(&owner);
    engine_finish(&mut owner, &f.host, &owners, action);
    let removed = owner.account().head();
    read(&mut device, &mut sim, &f, Reads::Listing, NOW + 1_000);
    assert_eq!((device.e.account().head(), counts(&device)), (removed.clone(), false), "the old key is out");

    let mut now = NOW + 600_000;
    if reads == Reads::Home {
        syncs(&mut device, &mut sim, &f, now);
        assert_eq!(device.e.late_changes(), std::slice::from_ref(&removed.1));
        if !counts(&device) {
            wrong.push("the old key's clocks don't count after its removal was taken back");
        }
        now += 1_000;
    }
    assert_eq!(sync_pass(&mut owner, &owners, &home, &mut sim, &f.host, now).len(), 1);
    assert_eq!(owner.late_changes(), std::slice::from_ref(&removed.1));
    if !at_once && reads != Reads::Home {
        read(&mut device, &mut sim, &f, reads, now);
        if !counts(&device) {
            wrong.push("the old key's clocks don't count after its removal was taken back");
        }
    }
    now += 1_000;
    owner.advance(now).unwrap();
    let action = if again { removes(&owner) } else { owner.account().begin_end_member(&reader, std::slice::from_ref(&d)).unwrap() };
    engine_finish(&mut owner, &f.host, &owners, action);
    let made = owner.account().head();
    assert_eq!(made.0, removed.0, "the same place");
    read(&mut device, &mut sim, &f, if reads == Reads::Home { Reads::Changed } else { reads }, now);
    assert_eq!(device.e.account().head(), made);
    if counts(&device) == again {
        wrong.push(if again { "the old key's clocks count though it is out again" } else { "the old key's clocks don't count though it is in" });
    }
    wrong
}
