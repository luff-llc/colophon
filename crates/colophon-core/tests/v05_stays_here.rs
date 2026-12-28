//! What a device wrote under an earlier key and never sent never leaves it, and neither does what it wrote on top of that
//! (§9.5). The person has them written again, as new changes. Someone's
//! record lies so far above the rest that only the old key's records bring it within the bound on clocks: tried with a
//! home, without one, with the first one, with the next one, by a shared folder, and while both keys were let in.
#![allow(clippy::unwrap_used)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::v05::account::{HeldBack, Identity, Unsent, UnsentChanges};
use colophon_core::v05::encoding::canonical;
use colophon_core::v05::engine::exchange::only::SendState;
use colophon_core::v05::engine::{Engine, EngineOptions, Written};
use colophon_core::v05::write::format_date;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use support::*;

/// How many changes the old key left: so many would the others have to write before what rests on the last could have effect.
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
fn what_an_old_key_left_and_what_rests_on_it_never_goes() {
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
        act(&mut f, "home.remove", json!({"home": home.take().unwrap()}));
        src.store_account(&f.account);
        device.e.refresh(src.listing()).unwrap();
        unlock(&mut device.e, &f.host, &new);
    }
    // The one key is out already here: what is written from here on rests on nothing of it.
    let mut after = Vec::new();
    if route == Route::BothKeys { &mut after } else { &mut mine }.push(device.write(&mut f, "new"));
    if home.is_none() {
        let next = appoint_home_with(&mut f, 71);
        src.store_account(&f.account);
        sim = Some(SimHome::of_account(&f.account, &next, "https://home.example", NOW));
        home = Some(next);
    }
    let (home, mut sim) = (home.unwrap(), sim.unwrap());
    device.e.refresh(src.listing()).unwrap();
    unlock(&mut device.e, &f.host, &new);
    let stays = matches!(route, Route::FirstHome | Route::NextHome | Route::BothKeys);
    // What it writes from here on goes and has its effect, by a list too, before any other pass with that home.
    after.extend(["after", "after that"].map(|name| device.write(&mut f, name)));
    if stays {
        let ids: Vec<String> = after.iter().map(|path| id(path)).collect();
        device.e.exchange_only(&home, &ids).unwrap();
        device.sync(&f, &home, &mut sim, NOW + 2_800);
        for sent in device.e.exchange_only_sent(&home) {
            assert_eq!((sent.state, sent.code, sent.needs), (SendState::Sent, None, vec![]), "{route:?}");
        }
        device.e.exchange_everything(&home).unwrap();
    }
    // As it is, and after the app was closed.
    for at in [3_000, 4_000] {
        device.sync(&f, &home, &mut sim, NOW + at);
        assert_eq!(from(&sim, &old), [""; 0], "{route:?}: nothing of the old key");
        assert_eq!(from(&sim, &new).len(), after.len() + if stays { 0 } else { mine.len() }, "{route:?}");
        device.again(&f, NOW + at);
    }

    let own = MemSource::new();
    own.store_account(&f.account);
    let mut reader = Device::open(&f, &own, &reader, NOW + 5_000);
    reader.sync(&f, &home, &mut sim, NOW + 5_000);
    for path in &after {
        for e in [&reader.e, &device.e] {
            assert_eq!(e.record_verdict(path).unwrap(), "admitted", "{route:?}: {path}");
        }
    }
    let told = |d: &Device| d.e.notices(0, &BTreeSet::new(), &[]).held_back;
    let held = |here: usize| vec![HeldBack { namespace: "notes".into(), here: here as u64, at_home: 0 }];
    assert_eq!(told(&device), if stays { held(mine.len()) } else { vec![] }, "{route:?}");
    assert_eq!(told(&reader), []);
    let verdicts = |d: &Device| mine.iter().map(|path| d.e.record_verdict(path).unwrap()).collect::<Vec<_>>();
    let expected = |stays: bool| vec![if stays { "refused:clockJump" } else { "admitted" }; mine.len()];
    assert_eq!(verdicts(&device), expected(stays), "{route:?}");
    // Not when the others have written as much as it lay ahead, either.
    let theirs = MemSource::new();
    theirs.store_account(&f.account);
    let mut other = Device::open(&f, &theirs, &other, NOW + 5_000);
    other.sync(&f, &home, &mut sim, NOW + 5_000);
    for n in 0..OLD + 4 {
        other.write(&mut f, &format!("other {n}"));
    }
    other.sync(&f, &home, &mut sim, NOW + 5_100);
    for at in [5_200, 5_300] {
        device.sync(&f, &home, &mut sim, NOW + at);
        assert_eq!(verdicts(&device), expected(stays), "{route:?}: it comes up over nothing");
        assert_eq!(from(&sim, &new).len(), after.len() + if stays { 0 } else { mine.len() }, "{route:?}");
        device.again(&f, NOW + at);
    }
    // A change that stays has a lower clock by now than what is written next, and shuts nothing.
    if stays {
        for theirs in [900, 1_800].map(|clock| far(&f, &other.id, clock)) {
            sim.log.push(theirs.0.clone());
            sim.files.insert(theirs.0, theirs.1);
        }
        device.sync(&f, &home, &mut sim, NOW + 5_350);
        let next = device.write(&mut f, "next");
        assert!(clock(&next) > clock(&mine[0]));
        device.e.exchange_only(&home, &[id(&next)]).unwrap();
        device.sync(&f, &home, &mut sim, NOW + 5_400);
        assert_eq!(device.e.exchange_only_sent(&home)[0].state, SendState::Sent, "{route:?}");
        device.e.exchange_only(&home, &[id(&mine[0])]).unwrap();
        device.sync(&f, &home, &mut sim, NOW + 5_450);
        let sent = device.e.exchange_only_sent(&home).remove(0);
        assert_eq!((sent.state, sent.code.as_deref()), (SendState::NotSent, Some("noEffect")), "{route:?}");
        device.e.exchange_everything(&home).unwrap();
    }

    // Both are in the list the person picks from.
    let mut left = kept.clone();
    left.extend(mine.iter().filter(|_| stays).cloned());
    let nothing = BTreeMap::new();
    let listed = |found: &UnsentChanges| found.changes.iter().map(|c| c.id.clone()).collect::<Vec<_>>();
    assert_eq!(listed(&device.unsent(&old, &nothing)), left.iter().map(|path| id(path)).collect::<Vec<_>>(), "{route:?}");
    // The person has the last of each written again.
    let mut again = BTreeMap::new();
    let before = from(&sim, &new).len();
    let picks: Vec<String> = [kept.last(), mine.last().filter(|_| stays)].into_iter().flatten().map(|path| id(path)).collect();
    let picked: BTreeMap<String, Option<String>> = picks.iter().map(|id| (id.clone(), None)).collect();
    let earlier = [old.clone()];
    for pick in &picks {
        let of = Unsent { earlier: &earlier, apart: &[], again: &again };
        let step = device.e.begin_unsent(of, &picked, f.host.fresh()).unwrap();
        assert!(step.refused.is_empty(), "{route:?}: {:?}", step.refused);
        let written = path_of(&engine_finish(&mut device.e, &f.host, &src, step.next.unwrap()));
        again.insert(pick.clone(), id(&written));
    }
    if route == Route::FirstHome {
        // It stopped before it saved: the note of what was written again says it.
        device = Device::open(&f, &src, &new, NOW + 6_000);
        device.sync(&f, &home, &mut sim, NOW + 6_000);
        device.unsent(&old, &again);
    } else {
        device.again(&f, NOW + 6_000);
    }
    device.sync(&f, &home, &mut sim, NOW + 6_000);
    assert_eq!(from(&sim, &old), [""; 0], "{route:?}: still nothing of the old key");
    assert_eq!(from(&sim, &new).len(), before + picks.len(), "{route:?}");
    left.retain(|path| !picks.contains(&id(path)));
    assert_eq!(listed(&device.unsent(&old, &again)), left.iter().map(|path| id(path)).collect::<Vec<_>>(), "{route:?}");
    assert_eq!(told(&device), if stays && mine.len() > 1 { held(mine.len() - 1) } else { vec![] }, "{route:?}");
    reader.sync(&f, &home, &mut sim, NOW + 7_000);
    for path in from(&sim, &new) {
        assert_eq!(reader.e.record_verdict(&path).unwrap(), "admitted", "{route:?}: {path}");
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
    // First what the other rests on: if the app stops in between, nothing waits there for it.
    let first = from(&sim, &other).remove(0);
    let at = |path: &String| sim.log.iter().position(|sent| sent == path).unwrap();
    assert!(at(&first) < at(&mine));
    assert_eq!((from(&sim, &old), from(&sim, &new)), (vec![], vec![mine]));
}

/// What the person is shown before they say yes to one that stayed, and that no state of the library shuts the section to
/// what the device writes next: not when the home is gone again, and not when a home has the record after all.
#[test]
fn one_that_stayed_goes_over_what_is_shown_and_shuts_nothing() {
    for at_home in [false, true] {
        let mut f = create(&["notes"]);
        let [old, new, other] = [31, 32, 33].map(|seed| f.host.identity(seed));
        for id in [&old, &other] {
            admit(&mut f, id, "Device", "device", terms_for(&[("notes", "write")]), terms_for(&[("notes", "write")]));
        }
        let src = MemSource::new();
        src.store_account(&f.account);
        let mut before = Device::open(&f, &src, &old, NOW);
        let kept: Vec<String> = (0..OLD).map(|n| before.write(&mut f, &format!("old {n}"))).collect();
        let plant = far(&f, &other, clock(kept.last().unwrap()) + 1_024);
        src.put(&plant.0, plant.1);
        let owner = f.d.clone();
        let removal = f.account.begin_end_member(&old, std::slice::from_ref(&owner)).unwrap();
        run(&mut f.account, &f.host, removal);
        admit(&mut f, &new, "Device", "device", terms_for(&[("notes", "write")]), terms_for(&[("notes", "write")]));
        src.store_account(&f.account);
        let mut device = Device::open(&f, &src, &new, NOW + 1_000);
        let rename = |device: &mut Device, f: &mut Fixture, kind: &str, title: &str| {
            path_of(&engine_write(&mut device.e, &mut f.host, &src, "notes", kind, json!({"id": "nb", "title": title})))
        };
        let stayed = rename(&mut device, &mut f, "createNotebook", "first");
        let home = appoint_home_with(&mut f, 71);
        src.store_account(&f.account);
        let mut sim = SimHome::of_account(&f.account, &home, "https://home.example", NOW);
        if at_home {
            sim.files.insert(stayed.clone(), src.get(&stayed).unwrap());
            sim.log.push(stayed.clone());
        }
        device.e.refresh(src.listing()).unwrap();
        unlock(&mut device.e, &f.host, &new);
        device.e.advance(NOW + 2_000).unwrap();
        let later = rename(&mut device, &mut f, "createNotebook", "second");
        device.sync(&f, &home, &mut sim, NOW + 3_000);
        assert_eq!(device.e.record_verdict(&later).unwrap(), "admitted");
        let told = device.e.notices(0, &BTreeSet::new(), &[]).held_back;
        let held = HeldBack { namespace: "notes".into(), here: u64::from(!at_home), at_home: u64::from(at_home) };
        assert_eq!(told, [held]);
        let found = device.unsent(&old, &BTreeMap::new());
        let row = found.changes.iter().find(|change| change.id == id(&stayed));
        assert_eq!(row.is_none(), at_home, "one a home has isn't unsent");
        if let Some(row) = row {
            let newer = row.newer.as_ref().expect("the later one of its own");
            assert_eq!((newer.operation.clone(), &newer.replaces["title"]), (id(&later), &json!("second")));
            let earlier = [old.clone()];
            let nothing = BTreeMap::new();
            let of = Unsent { earlier: &earlier, apart: &[], again: &nothing };
            let unseen = device.e.begin_unsent(of, &BTreeMap::from([(id(&stayed), None)]), f.host.fresh()).unwrap();
            assert_eq!((unseen.refused[0].1.code.as_str(), unseen.next.is_none()), ("newer", true));
            let seen = BTreeMap::from([(id(&stayed), Some(newer.mark.clone()))]);
            let step = device.e.begin_unsent(of, &seen, f.host.fresh()).unwrap();
            engine_finish(&mut device.e, &f.host, &src, step.next.unwrap());
        }
        device.sync(&f, &home, &mut sim, NOW + 4_000);
        // Every record counts again.
        act(&mut f, "home.remove", json!({"home": home}));
        src.store_account(&f.account);
        device.e.refresh(src.listing()).unwrap();
        unlock(&mut device.e, &f.host, &new);
        assert_eq!(device.e.record_verdict(&stayed).unwrap(), "admitted");
        for title in ["third", "fourth"] {
            let path = rename(&mut device, &mut f, "createNotebook", title);
            assert_eq!(device.e.record_verdict(&path).unwrap(), "admitted");
        }
        device.e.account().verify_derivation().unwrap();
    }
}
