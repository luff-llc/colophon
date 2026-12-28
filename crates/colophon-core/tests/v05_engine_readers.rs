//! Who follows a library, through the engine (`v05::readers`): a change some reader couldn't read
//! waits for a person, the packed format waits for every device in use, a home's list is asked for
//! sparingly and only where it is kept, and an engine that gets no further says since when.
#![allow(clippy::unwrap_used)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use colophon_core::v05::account::{Account, Admission, HomeRequestFetched, Identity, LawChange};
use colophon_core::v05::encoding::decode_base64;
use colophon_core::v05::engine::exchange::{Fault, Method, Request, Response};
use colophon_core::v05::engine::{Engine, EngineOptions, Saved};
use colophon_core::v05::readers::{Follows, HEADER, IN_USE_MS, LIST_FRESH_MS, READS, STUCK_MS, V1_ASKS};
use colophon_core::v05::Failure;
use colophon_law::{Grant, Law, Validator};
use serde_json::{json, Value};
use support::*;

const NOW: i64 = T0 + 3 * HOUR;
const NOTES: &str = "notes";
const MINUTE: i64 = 60 * SEC;

/// A home that keeps readers (when `listed` is set), in front of the simulated one.
struct Keeping<'a> {
    inner: &'a mut SimHome,
    listed: Option<Value>,
    /// Serves no history though its head says there is more.
    withhold: bool,
    /// Answers every request for the history with 503.
    down: bool,
    seen: Vec<Request>,
}
impl Wire for Keeping<'_> {
    fn call(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response {
        self.seen.push(req.clone());
        let path = req.url.strip_prefix("https://home.example").unwrap_or("");
        let answer = |status, body: Value| Response {
            status,
            headers: vec![],
            body: serde_json::to_vec(&body).unwrap(),
        };
        if let (Method::Get, "/readers", Some(listed)) = (req.method, path, &self.listed) {
            return answer(200, listed.clone());
        }
        if req.method == Method::Get && path.starts_with("/authority") {
            if self.down {
                return answer(503, json!({}));
            }
            if self.withhold {
                return answer(200, json!({"entries": [], "receipts": [], "more": false}));
            }
        }
        let mut r = self.inner.call(host, req, now_ms);
        if self.listed.is_some() {
            r.headers.push((HEADER.into(), READS.to_string()));
        }
        r
    }
}

/// A library made before 1.0, as an owner's engine and two devices see it, and its home.
struct World {
    s: Setup,
    owner: Engine<MemSource>,
    src: MemSource,
    phone: String,
    laptop: String,
}
fn world() -> World {
    before_v1();
    let (s, ids) = setup(NOTES, &[("Phone", 31, "write"), ("Laptop", 32, "write")]);
    let src = device_source(&s);
    let owner = controller_engine(&s.f, &s.f.host, &src, &s.f.d, NOW);
    World {
        s,
        owner,
        src,
        phone: ids[0].clone(),
        laptop: ids[1].clone(),
    }
}
fn row(signer: &str, reads: u32, seq: u64, at: i64) -> Value {
    json!({"signer": signer, "app": "Notes", "version": "1.0", "reads": reads, "seq": seq, "at": at})
}
impl World {
    fn pass(&mut self, listed: Option<Value>, now: i64) -> Vec<Request> {
        let home = self.s.home.clone();
        let mut wire = Keeping {
            inner: &mut self.s.sim,
            listed,
            withhold: false,
            down: false,
            seen: vec![],
        };
        let f = sync_pass(&mut self.owner, &self.src, &home, &mut wire, &self.s.f.host, now);
        assert!(f.is_empty(), "{f:?}");
        wire.seen
    }
    /// The home's list: the phone reads `phone`, the laptop everything, both here a minute ago.
    fn list(&self, since: i64, phone: u32, now: i64) -> Value {
        let head = self.owner.account().head().0;
        json!({"since": since, "readers": [
            row(&format!("member:{}", self.phone), phone, head, now - MINUTE),
            row(&format!("member:{}", self.laptop), READS, head, now - MINUTE),
        ]})
    }
    /// A second home let in by a change of law, which 0.7.0 doesn't read.
    fn new_home(&mut self) -> colophon_core::v05::account::PendingAction {
        self.new_home_at("https://b.example/")
    }
    fn new_home_at(&mut self, address: &str) -> colophon_core::v05::account::PendingAction {
        let (_, change) = home_appointment(&mut self.s.f.host, self.owner.account(), 71, address);
        let appoint = change.0["homes"]["appoint"][0].clone();
        let request = decode_base64(appoint["request"].as_str().unwrap(), 1 << 16).unwrap();
        let account = self.owner.account().id();
        let fetched =
            HomeRequestFetched::from_home(account, address, &request).unwrap();
        let seed = self.s.f.host.fresh();
        let act = self
            .owner
            .account()
            .begin_acts_admitting(
                &[("home.add".into(), appoint)],
                vec![Admission::Home(fetched)],
                vec![],
                std::slice::from_ref(&self.s.f.d),
                Some(seed),
            )
            .unwrap();
        let votes = self.s.f.host.vote(&act);
        self.owner.account().begin_law(act, votes).unwrap()
    }
    fn finish(&mut self, chosen: bool) -> Result<(), Failure> {
        let mut action = self.new_home();
        assert_eq!(action.needs(), 1);
        if chosen {
            action.leave_behind();
        }
        let signatures = self.s.f.host.sign(action.steps());
        self.owner.finish_write(action, signatures).map(|_| ())
    }
}
fn readers_asked(seen: &[Request]) -> usize {
    seen.iter().filter(|r| r.url.ends_with("/readers")).count()
}

#[test]
fn a_change_an_older_device_could_not_read_waits_for_a_person() {
    let mut w = world();
    w.pass(Some(w.list(0, 0, NOW)), NOW);
    let action = w.new_home();
    let left = w.owner.left_behind(&action);
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!((&left[0].id, left[0].label.as_str(), left[0].follows), (&w.phone, "Phone", false));
    let head = w.owner.account().head();
    let refused = w.finish(false).unwrap_err();
    assert!(matches!(&refused, Failure::Unavailable(m) if m.starts_with("leavesBehind: 1 ")));
    assert_eq!(w.owner.account().head(), head, "nothing changed");
    w.finish(true).unwrap();
    assert_eq!(w.owner.account().head().0, head.0 + 1);
    // Whom that left behind is shown as such, and isn't named again for the next change.
    let phone = |r: &colophon_core::v05::readers::Reader| r.id == w.phone;
    let stands = w.owner.readers().into_iter().find(phone).unwrap();
    assert_eq!((stands.follows, stands.behind), (Follows::NeedsUpdate, 1));
}

/// A build before addresses could have a port stops at a home that has one, and doesn't say so. The phone here is such a
/// one: a home without a port holds nobody up, one with a port waits for a person. Taking the phone's access away
/// then waits for nobody, though the library names the port.
#[test]
fn a_home_at_a_port_waits_for_who_reads_no_port_and_a_removal_after_it_does_not() {
    let mut w = world();
    w.pass(Some(w.list(0, 6, NOW)), NOW);
    let plain = w.new_home();
    assert!(plain.needs() < 7 && w.owner.left_behind(&plain).is_empty());
    let mut ported = w.new_home_at("https://b.example:8443/");
    assert_eq!(ported.needs(), 7);
    let left = w.owner.left_behind(&ported);
    assert_eq!(left.iter().map(|l| &l.id).collect::<Vec<_>>(), [&w.phone]);
    ported.leave_behind();
    let signatures = w.s.f.host.sign(ported.steps());
    w.owner.finish_write(ported, signatures).unwrap();
    // Whoever comes now has to read it: the command line and the apps compare this with what a newcomer says.
    assert_eq!(w.owner.library_needs(), 7);

    let mut old = w.list(0, 6, NOW);
    old["readers"][1]["reads"] = json!(6);
    w.pass(Some(old), NOW + SEC);
    let (phone, d) = (w.phone.clone(), w.s.f.d.clone());
    let seed = w.s.f.host.fresh();
    let account = w.owner.account();
    let evidence = account.begin_act("device.remove", &json!({"key": phone}), vec![], &[d], Some(seed)).unwrap();
    let votes = w.s.f.host.vote(&evidence);
    let action = w.owner.account().begin_law(evidence, votes).unwrap();
    assert_eq!((w.owner.homes_behind(&action), w.owner.left_behind(&action)), (vec![], vec![]));
    let signatures = w.s.f.host.sign(action.steps());
    w.owner.finish_write(action, signatures).unwrap();
}

#[test]
fn a_change_everyone_reads_asks_nobody() {
    let mut w = world();
    w.pass(Some(w.list(0, READS, NOW)), NOW);
    w.finish(false).unwrap();
}

#[test]
fn without_a_word_from_a_home_every_other_device_is_named() {
    let mut w = world();
    let mut left: Vec<String> = {
        let action = w.new_home();
        w.owner.left_behind(&action).into_iter().map(|l| l.label).collect()
    };
    left.sort();
    assert_eq!(left, ["Laptop", "Phone"]);
    assert!(w.finish(false).is_err());
}

#[test]
fn a_change_a_home_could_not_read_waits_for_the_home_whoever_chose_it() {
    let mut w = world();
    w.pass(None, NOW);
    let action = w.new_home();
    assert_eq!(w.owner.homes_behind(&action).into_iter().map(|h| h.id).collect::<Vec<_>>(), [w.s.home.clone()]);
    let refused = w.finish(true).unwrap_err();
    assert!(matches!(&refused, Failure::Unavailable(m) if m.starts_with("homeNeedsUpdate: ")));
    // The home is updated: it says so at the next pass, and nothing else stood in the way.
    w.pass(Some(w.list(0, READS, NOW)), NOW + SEC);
    w.finish(false).unwrap();
}

#[test]
fn a_library_made_before_1_0_asks_no_more_than_what_is_in_it() {
    let mut w = world();
    assert_eq!(w.owner.library_needs(), 0);
    w.finish(true).unwrap();
    assert_eq!(w.owner.library_needs(), 1);
}

#[test]
fn a_device_silent_for_a_month_is_named_but_holds_up_nothing() {
    let mut w = world();
    let mut listed = w.list(0, 0, NOW);
    listed["readers"][0]["at"] = json!(NOW - IN_USE_MS - MINUTE);
    w.pass(Some(listed), NOW);
    let action = w.new_home();
    assert_eq!(w.owner.left_behind(&action).len(), 1);
    w.finish(false).unwrap();
}

#[test]
fn the_packed_format_waits_for_every_device_in_use() {
    let mut w = world();
    w.pass(None, NOW);
    assert!(!w.owner.may_pack(), "no home has said");
    let mut now = NOW;
    let mut may = |w: &mut World, since: i64, phone: u32| {
        now += 11 * MINUTE;
        let listed = w.list(now - since, phone, now);
        w.pass(Some(listed), now);
        w.owner.may_pack()
    };
    assert!(!may(&mut w, IN_USE_MS - HOUR, READS), "a home that has kept readers for less");
    assert!(!may(&mut w, 2 * IN_USE_MS, 0), "a device that doesn't say");
    assert!(may(&mut w, 2 * IN_USE_MS, READS));
    // A list says how things stood when the home gave it: a day later it no longer counts, nor one
    // from a clock that has gone back since. What this device saved keeps its age.
    let saved = w.owner.save([7; 32]).unwrap();
    let at = w.owner.account().now_ms();
    for (later, still) in [(LIST_FRESH_MS - 1, true), (LIST_FRESH_MS, false)] {
        let mut e = controller_engine_from(&w, Some(&saved), at);
        e.advance(at + later).unwrap();
        assert_eq!(e.may_pack(), still, "{later}");
    }
    assert!(!controller_engine_from(&w, Some(&saved), at - HOUR).may_pack());
    // This device was away for months, or its clock is ahead: its old list proves no more than
    // it did, and doesn't make the older device silent.
    assert!(!may(&mut w, 2 * IN_USE_MS, 0));
    w.owner.advance(now + 3 * IN_USE_MS).unwrap();
    assert!(!w.owner.may_pack());
}

/// The owner's engine opened again from what it saved.
fn controller_engine_from(w: &World, saved: Option<&Saved>, now: i64) -> Engine<MemSource> {
    let options = EngineOptions::new(w.s.f.account.id().as_str(), DEVICE_KEY)
        .with_modules(data_modules::registry());
    let me = Identity::Controller(w.s.f.d.clone());
    Engine::open(w.src.clone(), w.src.listing(), me, options, saved, now).unwrap()
}

/// Whoever is in the library may open the folder a host packs, whatever kind it is: an agent
/// counts as a device does, and one the home hasn't met holds packing back.
#[test]
fn a_member_no_home_has_met_keeps_the_folder_unpacked() {
    for kind in ["device", "agent"] {
        let mut w = world();
        w.s.f.account.advance(NOW).unwrap();
        let who = w.s.f.host.identity(33);
        let terms = || terms_for(&[(NOTES, "write")]);
        admit(&mut w.s.f, &who, "Newcomer", kind, terms(), terms());
        w.src.store_account(&w.s.f.account);
        let since = NOW - 2 * IN_USE_MS;
        let mut may = |rows: &[(u32, i64)], now: i64| {
            let mut listed = w.list(since, READS, now);
            let head = w.owner.account().head().0;
            let called = rows.iter().map(|(reads, at)| row(&format!("member:{who}"), *reads, head, now + at));
            listed["readers"].as_array_mut().unwrap().extend(called);
            w.pass(Some(listed), now);
            w.owner.may_pack()
        };
        assert!(!may(&[], NOW), "{kind}: unlisted");
        assert!(!may(&[(1, -MINUTE)], NOW + 11 * MINUTE), "{kind}: too old");
        assert!(may(&[(READS, -MINUTE)], NOW + 22 * MINUTE), "{kind}");
        // A call dated ahead of this device's clock says nothing: the member is as good as unlisted,
        // and doesn't make the others look silent.
        assert!(!may(&[(READS, 24 * HOUR)], NOW + 33 * MINUTE), "{kind}: from the future");
    }
}

/// A removal waits for nobody who can't read it, and a person may go ahead without a home that says
/// it can't: a home says so only itself. Any other change waits for both.
#[test]
fn a_removal_is_held_up_by_no_member_and_a_home_only_until_a_person_says_so() {
    let mut w = world();
    let remove = |w: &mut World, act: &str, args: Value| {
        let d = w.s.f.d.clone();
        let seed = w.s.f.host.fresh();
        let owner = w.owner.account();
        let evidence = owner.begin_act(act, &args, vec![], std::slice::from_ref(&d), Some(seed)).unwrap();
        let before = w.owner.law_leaves_behind(&evidence).unwrap();
        let votes = w.s.f.host.vote(&evidence);
        let action = w.owner.account().begin_law(evidence, votes).unwrap();
        assert_eq!(action.needs(), 1, "{act}");
        assert_eq!(before, (w.owner.homes_behind(&action), w.owner.left_behind(&action)), "{act}");
        action
    };
    let finish = |w: &mut World, action| {
        let action: colophon_core::v05::account::PendingAction = action;
        let signatures = w.s.f.host.sign(action.steps());
        w.owner.finish_write(action, signatures)
    };
    // The laptop is old too, and in use: nobody is named, and nothing waits.
    let old = |w: &World, now| {
        let mut listed = w.list(0, 0, now);
        listed["readers"][1]["reads"] = json!(0);
        listed
    };
    let listed = old(&w, NOW);
    w.pass(Some(listed), NOW);
    let phone = w.phone.clone();
    let action = remove(&mut w, "device.remove", json!({"key": phone}));
    assert_eq!((w.owner.homes_behind(&action), w.owner.left_behind(&action)), (vec![], vec![]));
    // The same devices are named for a change that gives.
    let given = w.new_home();
    assert_eq!(w.owner.left_behind(&given).len(), 2);

    // The home now says it reads nothing of the kind. Nobody is let in, but the phone is put out
    // once a person was shown the home and went ahead.
    w.pass(None, NOW + SEC);
    let given = w.new_home();
    assert_eq!(w.owner.homes_behind(&given).len(), 1);
    assert!(w.finish(true).is_err(), "no choice passes that for another change");
    let left = w.owner.left_behind(&action);
    assert_eq!((w.owner.homes_behind(&action), left.len()), (vec![], 1));
    assert!(left[0].home && left[0].id == w.s.home);
    let refused = finish(&mut w, action).unwrap_err();
    assert!(matches!(&refused, Failure::Unavailable(m) if m.starts_with("leavesBehind: 1 ")));
    let mut action = remove(&mut w, "device.remove", json!({"key": phone}));
    action.leave_behind();
    let stored = finish(&mut w, action).unwrap();
    w.src.publish_stores(&stored.stores);
    assert!(w.owner.account().members().iter().all(|m| m.member.id != phone || m.member.revoked_at.is_some()));

    // Upkeep makes the new key nobody asked for just now, whatever the home says.
    assert_eq!(w.owner.account().namespaces_to_rekey(), [NOTES]);
    let d = w.s.f.d.clone();
    let seed = w.s.f.host.fresh();
    let rekey = w.owner.account().begin_upkeep(&[d], seed).unwrap().unwrap();
    assert_eq!((w.owner.homes_behind(&rekey), w.owner.left_behind(&rekey)), (vec![], vec![]));
    finish(&mut w, rekey).unwrap();
}

/// A change that also gives something isn't a removal, but whom it puts out isn't left behind by it.
#[test]
fn whom_a_change_ends_is_not_left_behind_by_it() {
    let mut w = world();
    let mut listed = w.list(0, 0, NOW);
    listed["readers"][1]["reads"] = json!(0);
    w.pass(Some(listed), NOW);
    let (phone, laptop, d) = (w.phone.clone(), w.laptop.clone(), w.s.f.d.clone());
    let seed = w.s.f.host.fresh();
    let app = json!({"keys": [laptop], "nonce": "notes", "scope": {(NOTES): "write"}});
    let acts = [("device.remove".to_owned(), json!({"key": phone})), ("app.add".to_owned(), app)];
    let evidence = w.owner.account().begin_acts(&acts, vec![], &[d], Some(seed)).unwrap();
    let (home, left) = w.owner.law_leaves_behind(&evidence).unwrap();
    assert!(home.is_empty());
    assert_eq!(left.iter().map(|l| &l.id).collect::<Vec<_>>(), [&laptop]);
}

/// A list that dates a call after this device's clock says nothing of when it was: it doesn't
/// make a device in use of one that isn't, nor silence the others.
#[test]
fn a_call_from_the_future_neither_holds_up_nor_lets_through() {
    let mut w = world();
    let mut listed = w.list(0, 0, NOW);
    listed["readers"][0]["at"] = json!(NOW + 40 * 24 * HOUR);
    w.pass(Some(listed.clone()), NOW);
    let action = w.new_home();
    assert_eq!(w.owner.left_behind(&action)[0].last_ms, None);
    // The laptop, which really was here a minute ago, still counts beside such a row.
    listed["readers"][1]["reads"] = json!(0);
    w.pass(Some(listed), NOW + 11 * MINUTE);
    assert!(w.finish(false).is_err());
}

#[test]
fn readers_are_asked_every_ten_minutes_of_a_home_that_keeps_them() {
    let mut w = world();
    w.owner.set_app("Notes", "1.2");
    let seen = w.pass(None, NOW);
    assert_eq!(readers_asked(&seen), 0);
    assert!(seen.iter().all(|r| r.headers.iter().all(|(k, _)| k != HEADER)));
    let listed = Some(w.list(0, READS, NOW));
    let seen = w.pass(listed.clone(), NOW + SEC);
    assert_eq!(readers_asked(&seen), 1);
    let said: Vec<_> = seen
        .iter()
        .map(|r| r.headers.iter().find(|(k, _)| k == HEADER).map(|(_, v)| v.as_str()))
        .collect();
    assert_eq!(said[0], None, "not before the home says it listens");
    let ours = format!("{READS}; Notes/1.2");
    assert!(said[1..].iter().all(|v| *v == Some(ours.as_str())), "{said:?}");
    assert_eq!(readers_asked(&w.pass(listed.clone(), NOW + 10 * MINUTE)), 0);
    assert_eq!(readers_asked(&w.pass(listed, NOW + 10 * MINUTE + SEC)), 1);
}

/// A device let in lately follows the library from its first call, so it isn't named for the rest of
/// the ten minutes because the list is older than that call.
#[test]
fn a_device_let_in_since_the_list_is_asked_for_until_it_is_on_it() {
    let mut w = world();
    let listed = w.list(0, READS, NOW);
    assert_eq!(readers_asked(&w.pass(Some(listed.clone()), NOW + SEC)), 1);
    assert_eq!(readers_asked(&w.pass(Some(listed.clone()), NOW + 2 * SEC)), 0);
    w.s.f.account.advance(NOW + 2 * SEC).unwrap();
    let tablet = w.s.f.host.identity(33);
    let terms = || terms_for(&[(NOTES, "write")]);
    admit(&mut w.s.f, &tablet, "Tablet", "device", terms(), terms());
    w.src.store_account(&w.s.f.account);
    let named = |w: &mut World| -> Vec<String> {
        let action = w.new_home();
        w.owner.left_behind(&action).into_iter().map(|l| l.label).collect()
    };
    // Asked again after a minute, then after two, and so on: it may never call.
    assert_eq!(readers_asked(&w.pass(Some(listed.clone()), NOW + 3 * SEC)), 0);
    assert_eq!(readers_asked(&w.pass(Some(listed.clone()), NOW + SEC + MINUTE)), 1);
    assert_eq!(named(&mut w), ["Tablet"], "it hasn't called yet");
    assert_eq!(readers_asked(&w.pass(Some(listed.clone()), NOW + SEC + 3 * MINUTE - 1)), 0);
    assert_eq!(readers_asked(&w.pass(Some(listed.clone()), NOW + SEC + 3 * MINUTE)), 1);
    let mut listed = w.list(0, READS, NOW);
    let head = w.owner.account().head().0;
    let called = row(&format!("member:{tablet}"), READS, head, NOW + 3 * SEC);
    listed["readers"].as_array_mut().unwrap().push(called);
    assert_eq!(readers_asked(&w.pass(Some(listed.clone()), NOW + SEC + 7 * MINUTE)), 1);
    assert!(named(&mut w).is_empty());
    assert_eq!(readers_asked(&w.pass(Some(listed.clone()), NOW + SEC + 9 * MINUTE)), 0, "it is on the list");
}

/// A record by it shows that it has called, so nobody is asked about a device that is there and reads everything.
#[test]
fn a_device_let_in_since_the_list_is_asked_for_at_once_when_it_writes() {
    let mut w = world();
    let listed = w.list(0, READS, NOW);
    assert_eq!(readers_asked(&w.pass(Some(listed.clone()), NOW + SEC)), 1);
    w.s.f.account.advance(NOW + 2 * SEC).unwrap();
    let tablet = w.s.f.host.identity(33);
    let terms = || terms_for(&[(NOTES, "write")]);
    admit(&mut w.s.f, &tablet, "Tablet", "device", terms(), terms());
    w.src.store_account(&w.s.f.account);
    assert_eq!(readers_asked(&w.pass(Some(listed.clone()), NOW + 3 * SEC)), 0);
    let mut writer = member_session(&w.s.f, &tablet);
    let mut write = |w: &mut World, id: &str| {
        let seed = w.s.f.host.fresh();
        let note = json!({"id": id, "title": id});
        let action = writer.begin_write(NOTES, "createNotebook", note, colophon_core::v05::records::Level::Write, seed).unwrap().unwrap();
        for (path, bytes) in stores_of(&run(&mut writer, &w.s.f.host, action)) {
            w.s.sim.store(&path, bytes);
        }
    };
    write(&mut w, "first");
    // A home that relays what it wrote and never lists it is asked no more than once a minute for that.
    assert_eq!(readers_asked(&w.pass(Some(listed.clone()), NOW + 4 * SEC)), 1);
    write(&mut w, "second");
    assert_eq!(readers_asked(&w.pass(Some(listed), NOW + 5 * SEC)), 0);
}

/// Nobody stops following a library at an accepted suggestion of several records, but an older version shows nothing of
/// what it wrote: whoever says the first yes in a section is told who may have one there.
#[test]
fn the_first_yes_to_several_records_names_who_may_not_show_them() {
    const BOOKS: &str = "reading.books";
    let mut f = create(&[NOTES, BOOKS]);
    let mut let_in = |label: &str, seed: u8, kind: &str, space: &str, access: &str| {
        let id = f.host.identity(seed);
        let terms = || terms_for(&[(space, access)]);
        admit(&mut f, &id, label, kind, terms(), terms());
        id
    };
    let phone = let_in("Phone", 31, "device", BOOKS, "write");
    let_in("Laptop", 32, "device", BOOKS, "write");
    let_in("Notebook", 33, "device", NOTES, "write");
    let agent = let_in("Agent", 34, "agent", BOOKS, "propose");
    let src = MemSource::new();
    src.store_account(&f.account);
    let open = |f: &Fixture, id: &str| member_engine(f, &f.host, &src, id, NOW);
    for (book, left) in [("emma", vec!["Laptop"]), ("ulysses", vec![])] {
        let mut asks = open(&f, &agent);
        let group = json!({"children": [
            {"kind": "addBook", "payload": {"id": book, "title": book, "creator": "Somebody"}},
            {"kind": "addNote", "payload": {"id": format!("why-{book}"), "book": book, "text": "Why"}},
        ]});
        let action = asks.account().begin_suggest(BOOKS, group, f.host.fresh()).unwrap().unwrap();
        assert!(asks.left_behind(&action).is_empty(), "an agent that suggests has nobody to ask");
        let signatures = f.host.sign(action.steps());
        src.publish_stores(&asks.finish_write(action, signatures).unwrap().stores);
        let mut e = open(&f, &phone);
        let waiting = e.account().proposals(BOOKS).into_iter().find(|p| p.state == "pending").unwrap().id;
        let mut answer = |accept| {
            e.account().begin_resolution(BOOKS, accept, std::slice::from_ref(&waiting), f.host.fresh()).unwrap()
        };
        let (no, yes, mut agreed) = (answer(false), answer(true), answer(true));
        assert!(e.left_behind(&no).is_empty());
        let named: Vec<String> = e.left_behind(&yes).into_iter().map(|l| l.label).collect();
        assert_eq!(named, left);
        assert!(e.left_behind(&yes).iter().all(|l| l.follows), "it only misses these");
        if !left.is_empty() {
            let signatures = f.host.sign(yes.steps());
            let refused = e.finish_write(yes, signatures).unwrap_err();
            assert!(matches!(&refused, Failure::Unavailable(m) if m.starts_with("leavesBehind: 1 ")));
            agreed.leave_behind();
        }
        let signatures = f.host.sign(agreed.steps());
        src.publish_stores(&e.finish_write(agreed, signatures).unwrap().stores);
    }
}

/// The laptop's own engine, opened from `saved` when there is one.
fn laptop(w: &World, src: &MemSource, saved: Option<&Saved>, now: i64) -> Engine<MemSource> {
    let options = EngineOptions::new(w.s.f.account.id().as_str(), DEVICE_KEY)
        .with_modules(data_modules::registry());
    let me = Identity::Member(w.laptop.clone());
    let mut e = Engine::open(src.clone(), src.listing(), me, options, saved, now).unwrap();
    let steps = e.begin_unlock_epochs();
    let results = w.s.f.host.answer_epochs(&w.laptop, steps);
    e.finish_unlock_epochs(results).unwrap();
    e
}
fn laptop_pass(
    w: &mut World,
    e: &mut Engine<MemSource>,
    src: &MemSource,
    (withhold, down): (bool, bool),
    now: i64,
) -> Vec<Fault> {
    laptop_pass_listed(w, e, src, (withhold, down), None, now)
}
fn laptop_pass_listed(
    w: &mut World,
    e: &mut Engine<MemSource>,
    src: &MemSource,
    (withhold, down): (bool, bool),
    listed: Option<Value>,
    now: i64,
) -> Vec<Fault> {
    let home = w.s.home.clone();
    let mut wire = Keeping {
        inner: &mut w.s.sim,
        listed,
        withhold,
        down,
        seen: vec![],
    };
    sync_pass(e, src, &home, &mut wire, &w.s.f.host, now)
}

#[test]
fn an_engine_that_gets_no_further_says_since_when_until_it_does() {
    let mut w = world();
    w.pass(None, NOW);
    let src = device_source(&w.s);
    let mut e = laptop(&w, &src, None, NOW);
    assert!(laptop_pass(&mut w, &mut e, &src, (false, false), NOW).is_empty());
    // The library changes at the home.
    let seed = w.s.f.host.fresh();
    let d = w.s.f.d.clone();
    let rekey = w.owner.account().begin_rekey(&[NOTES.to_string()], &[d], seed).unwrap();
    engine_finish(&mut w.owner, &w.s.f.host, &w.src, rekey);
    w.pass(None, NOW + SEC);
    // A home that can't be reached says nothing about this app.
    assert!(!laptop_pass(&mut w, &mut e, &src, (false, true), NOW + 2 * SEC).is_empty());
    assert_eq!(e.cannot_follow(), None);

    // Nor does one that serves nothing of what it says it has, for however long: it has a fault.
    let mut faulty = laptop(&w, &src, None, NOW);
    for hours in 0..4 {
        let held = w.list(0, READS, NOW + hours * HOUR);
        assert!(!laptop_pass_listed(&mut w, &mut faulty, &src, (true, false), Some(held), NOW + MINUTE + hours * HOUR).is_empty());
        assert_eq!(faulty.cannot_follow(), None);
    }

    // Unless its list has an app that reads more, and has read past this one's place.
    let first = NOW + MINUTE;
    let newer = w.list(0, READS + 1, NOW);
    laptop_pass_listed(&mut w, &mut e, &src, (true, false), Some(newer), first);
    laptop_pass(&mut w, &mut e, &src, (true, false), first);
    assert_eq!(e.cannot_follow().map(|c| c.since_ms), Some(first));
    // One such pass before the app was closed says nothing the next day, until a pass ends so again.
    let saved = e.save([7; 32]).unwrap();
    let day = first + 24 * HOUR;
    let mut e = laptop(&w, &src, Some(&saved), day);
    assert_eq!(e.cannot_follow(), None);
    laptop_pass(&mut w, &mut e, &src, (true, false), day);
    assert_eq!(e.cannot_follow().map(|c| c.since_ms), Some(first));
    assert!(day - first >= STUCK_MS);
    // Seen twice an hour apart, it is known from the start, also offline.
    laptop_pass(&mut w, &mut e, &src, (false, true), day + SEC);
    let saved = e.save([8; 32]).unwrap();
    let mut e = laptop(&w, &src, Some(&saved), day + HOUR);
    assert_eq!(e.cannot_follow().map(|c| c.since_ms), Some(first));
    // It follows again.
    laptop_pass(&mut w, &mut e, &src, (false, false), day + HOUR);
    assert_eq!(e.cannot_follow(), None);
    assert_eq!(e.account().head(), w.owner.account().head());
}

/// What happened to a real library: a newer version writes an entry this build doesn't know.
#[test]
fn an_engine_that_meets_an_entry_it_does_not_know_says_so_also_after_a_restart() {
    for (marker, kind) in [("colophon/authority/5", "later"), ("colophon/authority/7", "rekey")] {
        let mut w = world();
        w.pass(None, NOW);
        let src = device_source(&w.s);
        let mut e = laptop(&w, &src, None, NOW);
        assert!(laptop_pass(&mut w, &mut e, &src, (false, false), NOW).is_empty());
        let seed = w.s.f.host.fresh();
        let d = w.s.f.d.clone();
        let rekey = w.owner.account().begin_rekey(&[NOTES.to_string()], std::slice::from_ref(&d), seed).unwrap();
        let mut body: Value = serde_json::from_slice(rekey.steps()[0].body()).unwrap();
        body["protocol"] = json!(marker);
        body["kind"] = json!(kind);
        let bytes = colophon_core::v05::encoding::canonical(&body).unwrap();
        let signature = b64(&w.s.f.host.ids[&d].sign(&bytes));
        let entry = json!({"body": b64(&bytes), "signature": signature});
        let entry = colophon_core::v05::encoding::canonical(&entry).unwrap();
        w.s.sim.entries.insert(entry_seq(&entry), entry);

        let home = w.s.home.clone();
        let met = NOW + MINUTE;
        // A stopped account ends the pass with an error, any other with a fault.
        e.advance(met).unwrap();
        while let Ok(step) = e.exchange_next(&home) {
            use colophon_core::v05::engine::exchange::Step;
            match step {
                Step::Request(r) => {
                    let a = w.s.sim.call(&w.s.f.host, &r, met);
                    if e.exchange_answer(&home, r.ticket, a).is_err() {
                        break;
                    }
                }
                Step::NeedCall(n) => e.exchange_provide_call(&home, n.ticket, b"call").unwrap(),
                Step::Waiting | Step::Done => break,
            }
        }
        assert_eq!(e.cannot_follow().map(|c| c.since_ms), Some(met), "{marker} {kind}");
        let stopped = e.exchange_next(&home).is_err();
        let saved = e.save([9; 32]).unwrap();
        let e = laptop(&w, &src, Some(&saved), met + HOUR);
        let after = e.cannot_follow().map(|c| c.since_ms);
        assert_eq!(after, stopped.then_some(met), "{marker} {kind}");
    }
}

const BOOKS: &str = "reading.books";

const WRITES: [&str; 4] = ["notes.read", "notes.propose", "notes.write", "notes.accept"];

/// A library from before 1.0 with two devices that write notes and read books, a grant of the laptop's that does both,
/// and rules that ask for two of three keys. Nothing in it is too new for its home, which has an older version. `limited`
/// holds the laptop to its notes, until then (seconds).
fn world_with_rules(limited: Option<u64>) -> World {
    world_with_app(limited, None)
}
/// The same, with a `budget` in the grant of the laptop's app.
fn world_with_app(limited: Option<u64>, budget: Option<u64>) -> World {
    before_v1();
    let mut f = create(&[NOTES, BOOKS]);
    let home = appoint_home(&mut f);
    let mut let_in = |label: &str, seed: u8| {
        let id = f.host.identity(seed);
        let terms = || terms_for(&[(NOTES, "write"), (BOOKS, "read")]);
        admit(&mut f, &id, label, "device", terms(), terms());
        id
    };
    let (phone, laptop) = (let_in("Phone", 31), let_in("Laptop", 32));
    let mut law = in_force(&f.account);
    law.grants.push(Grant {
        id: "app:notes".into(),
        holder: Validator::Key(laptop.clone()),
        acts: WRITES.iter().chain(&["reading.books.read"]).map(|a| (*a).to_owned()).collect(),
        pass_on: false,
        expires: None,
        reach: colophon_law::Level::Use,
        since: 0,
        cap: None,
        budget,
    });
    if limited.is_some() {
        let own = law.grants.iter_mut().find(|g| g.id == laptop).unwrap();
        own.acts.extend(WRITES.map(str::to_owned));
        own.expires = limited;
    }
    let two = two_of(&[&f.d, &f.p, &f.k]);
    (law.use_, law.sensitive, law.veto, law.recovery) = (two.clone(), two.clone(), two.clone(), two.clone());
    let evidence = f.account.begin_law_evidence(LawChange::Amend(law), vec![], std::slice::from_ref(&f.d)).unwrap();
    run(&mut f.account, &f.host, evidence);
    let authority = MemSource::new();
    authority.store_account(&f.account);
    let sim = SimHome::new(&f, &home, "https://home.example", f.account.now_ms());
    let s = Setup { f, home, sim, authority };
    let src = device_source(&s);
    let owner = controller_engine(&s.f, &s.f.host, &src, &s.f.d, NOW);
    let mut w = World { s, owner, src, phone, laptop };
    w.pass(None, NOW);
    w
}
fn in_force(a: &Account) -> Law {
    let (me, world) = a.law_world();
    world.law(&me).unwrap().clone()
}
fn two_of(keys: &[&str]) -> Validator {
    Validator::AtLeast(2, keys.iter().map(|k| Validator::Key((*k).to_owned())).collect())
}
impl World {
    /// Whether the law `new` only takes: then the old home may be left behind and no device is asked about. Any other change
    /// that asks as much waits for that home.
    fn takes(&self, new: Law) -> bool {
        let signers = std::slice::from_ref(&self.s.f.d);
        let evidence = self.owner.account().begin_law_evidence(LawChange::Amend(new), vec![], signers).unwrap();
        let (home, left) = self.owner.law_leaves_behind(&evidence).unwrap();
        let takes = !left.is_empty() && left.iter().all(|l| l.home);
        assert_eq!(home.is_empty(), takes, "it asks for what the home doesn't read: {left:?}");
        takes
    }
    /// The law with the phone out and `change` made: putting the phone out asks for more than 0.7.0 reads, whatever else
    /// the change does.
    fn draft(&self, change: impl FnOnce(&mut Law)) -> Law {
        let mut law = self.owner.account().act_draft("device.remove", &json!({"key": self.phone})).unwrap();
        change(&mut law);
        law
    }
    /// The laptop's grant, or its app's, in `law`.
    fn grant<'a>(&self, law: &'a mut Law, app: bool) -> &'a mut Grant {
        let id = &self.laptop;
        law.grants.iter_mut().find(|g| if app { g.id.starts_with("app:") } else { g.id == *id }).unwrap()
    }
}

/// A key that goes hides no rule that asks for less, nor any other way to give somebody more.
#[test]
fn taking_a_key_out_and_loosening_a_rule_is_no_removal() {
    let w = world_with_rules(None);
    let (d, p, k) = (&w.s.f.d, &w.s.f.p, &w.s.f.k);
    let out = w.owner.account().act_draft("key.remove", &json!({"key": k})).unwrap();
    assert_eq!(out.veto, two_of(&[d, p]), "two voices still");
    let mut base = out;
    base.grants.retain(|g| g.id != w.phone);
    assert!(w.takes(base.clone()), "the key and the phone go, and nothing else");
    let one = Validator::AtLeast(1, vec![Validator::Key(d.clone()), Validator::Key(p.clone())]);
    type Door = fn(&mut Law) -> &mut Validator;
    let looser: [(&str, Door); 4] =
        [("use", |l| &mut l.use_), ("sensitive", |l| &mut l.sensitive), ("veto", |l| &mut l.veto), ("recovery", |l| &mut l.recovery)];
    for (door, of) in looser {
        for less in [one.clone(), Validator::Key(d.clone()), Validator::Anyone] {
            let mut law = base.clone();
            *of(&mut law) = less.clone();
            assert!(!w.takes(law), "{door}: {less:?}");
        }
    }
    // The key gone from one place and given another is no removal either.
    let mut law = base.clone();
    law.use_ = Validator::Key(k.clone());
    assert!(!w.takes(law));
    for change in [
        (|l| l.amend_delay += 1) as fn(&mut Law),
        |l| l.recovery_delay += 1,
        |l| l.prove_new_keys = !l.prove_new_keys,
        |l| l.default_level = colophon_law::Level::Sensitive,
    ] {
        let mut law = base.clone();
        change(&mut law);
        assert!(!w.takes(law));
    }
}

/// Less access is a change that only takes, a member's, an app's or an earlier end; one row that says less hides none
/// that says more.
#[test]
fn narrowing_one_row_and_widening_another_is_no_removal() {
    let w = world_with_rules(None);
    let takes = |own: Option<&[&str]>, app: &[&str]| {
        let listed = |acts: &[&str]| acts.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
        w.takes(w.draft(|law| {
            if let Some(own) = own {
                w.grant(law, false).acts = listed(&[&["member"], own].concat());
            }
            w.grant(law, true).acts = listed(app);
        }))
    };
    let whole = [&WRITES[..], &["reading.books.read"]].concat();
    let wider = [&whole[..], &["reading.books.propose"]].concat();
    let reads = ["notes.read", "reading.books.read"];
    let mixed = ["notes.read", "reading.books.read", "reading.books.propose"];
    assert!(takes(None, &whole));
    assert!(takes(None, &reads));
    assert!(takes(Some(&reads), &whole), "less than its terms give it");
    assert!(takes(Some(&reads), &reads));
    // Its terms let it only read books: a rule that says more is no less, though nothing said it before.
    assert!(!takes(Some(&mixed), &whole));
    assert!(!takes(Some(&mixed), &reads));
    assert!(!takes(None, &mixed));
    assert!(!takes(Some(&reads), &mixed));
    assert!(!takes(None, &wider));

    let ends = u64::try_from(NOW / 1000).unwrap() + 86_400;
    let w = world_with_rules(Some(ends));
    let changed = |app: bool, change: &dyn Fn(&mut Grant)| w.takes(w.draft(|law| change(w.grant(law, app))));
    assert!(changed(false, &|_| ()));
    assert!(changed(false, &|g| g.acts.retain(|a| a != "notes.accept")));
    assert!(changed(false, &|g| g.expires = Some(ends - 60)));
    assert!(changed(true, &|g| g.expires = Some(ends)), "an end where there was none");
    assert!(!changed(false, &|g| g.expires = Some(ends + 60)), "later");
    assert!(!changed(false, &|g| g.expires = None), "for good");
    assert!(!changed(false, &|g| g.acts.push("reading.books.read".into())), "its terms say so, the rules didn't");
    // A grant that lists no records holds a member to nothing: fewer words, and more access.
    assert!(!changed(false, &|g| g.acts.retain(|a| a == "member")));
    assert!(!changed(true, &|g| g.pass_on = true));
    assert!(!changed(true, &|g| g.budget = Some(5)));
    let d = w.s.f.d.clone();
    assert!(!changed(true, &|g| g.holder = Validator::either(g.holder.clone(), Validator::Key(d.clone()))));
    assert!(!changed(true, &|g| g.id = "app:another".into()), "a new row");
}

/// A grant written anew has spent nothing yet, so one with a budget says less only where it stays as it is.
#[test]
fn a_change_that_lifts_a_budget_is_no_removal() {
    let w = world_with_app(None, Some(5));
    let changed = |change: &dyn Fn(&mut Grant)| w.takes(w.draft(|law| change(w.grant(law, true))));
    assert!(changed(&|_| ()));
    for budget in [None, Some(5), Some(4), Some(6)] {
        assert!(!changed(&|g| (g.acts, g.budget) = (vec!["notes.read".into()], budget)), "{budget:?}");
    }
    assert!(!changed(&|g| g.budget = None));
}

/// The home a change puts out needn't read it, and the one that stays has to. The law names a home by a grant of its own
/// (`home:<ID>`).
#[test]
fn a_home_is_not_left_behind_by_its_own_removal() {
    let mut w = world();
    w.finish(true).unwrap();
    w.pass(None, NOW + SEC);
    let old = w.s.home.clone();
    let new = w.owner.account().homes().into_iter().map(|h| h.id).find(|h| *h != old).unwrap();
    let without = |out: &str, main: Option<&str>| {
        let account = w.owner.account();
        let mut law = match main {
            Some(main) => account.act_draft("home.main", &json!({"home": main})).unwrap(),
            None => in_force(account),
        };
        let homes = law.grants.len();
        law.grants.retain(|g| g.id != format!("home:{out}"));
        assert_eq!(law.grants.len(), homes - 1);
        // Asks for more than either home is known to read.
        law.prove_new_keys = false;
        let evidence = account.begin_law_evidence(LawChange::Amend(law), vec![], std::slice::from_ref(&w.s.f.d)).unwrap();
        let (home, left) = w.owner.law_leaves_behind(&evidence).unwrap();
        (home.into_iter().map(|h| h.id).collect::<Vec<_>>(), left.into_iter().filter(|l| l.home).count())
    };
    assert_eq!(without(&new, None), (vec![old.clone()], 0), "the old home stays, and doesn't read it");
    assert_eq!(without(&old, Some(&new)), (vec![], 0), "it goes, and the new one never said");
}

/// Two homes that are too old are both named, by ID, though they have one name: whoever let one go still hears of the other.
#[test]
fn every_home_that_could_not_read_a_change_is_named() {
    let mut w = world();
    w.finish(true).unwrap();
    let homes: Vec<String> = w.owner.account().homes().into_iter().map(|h| h.id).collect();
    assert_eq!(homes.len(), 2);
    for home in &homes {
        if *home == w.s.home {
            w.pass(None, NOW + SEC);
            continue;
        }
        let mut wire = SimHome::of_account(w.owner.account(), home, "https://b.example", NOW + SEC);
        sync_pass(&mut w.owner, &w.src, home, &mut wire, &w.s.f.host, NOW + 2 * SEC);
    }
    let account = w.owner.account();
    let mut law = in_force(account);
    law.prove_new_keys = false;
    let evidence = account.begin_law_evidence(LawChange::Amend(law), vec![], std::slice::from_ref(&w.s.f.d)).unwrap();
    let (behind, _) = w.owner.law_leaves_behind(&evidence).unwrap();
    assert_eq!(behind.into_iter().map(|h| h.id).collect::<Vec<_>>(), homes);
}

/// A row from before its member was let in says nothing of it: a home that lists one is wrong, or its clock is.
#[test]
fn a_row_from_before_a_device_was_let_in_leaves_it_unlisted() {
    let mut w = world();
    let tablet = w.s.f.host.identity(33);
    w.s.f.account.advance(NOW + 2 * SEC).unwrap();
    admit(&mut w.s.f, &tablet, "Tablet", "device", terms_for(&[(NOTES, "write")]), terms_for(&[(NOTES, "write")]));
    w.src.store_account(&w.s.f.account);
    let mut may = |tablet_at: i64, now: i64| {
        let mut listed = w.list(NOW - 2 * IN_USE_MS, READS, now);
        let head = w.owner.account().head().0;
        listed["readers"].as_array_mut().unwrap().push(row(&format!("member:{tablet}"), READS, head, tablet_at));
        let seen = w.pass(Some(listed), now);
        (readers_asked(&seen), w.owner.may_pack())
    };
    assert!(!may(NOW - HOUR, NOW + MINUTE).1);
    assert!(!may(NOW - HOUR, NOW + 13 * MINUTE).1);
    assert_eq!(may(NOW + 20 * MINUTE, NOW + 25 * MINUTE), (1, true));
}

/// No history has one key twice: neither this build nor an entry another writer signs lets a removed key in again. The
/// device comes back with a new one, and its old row says nothing for that.
#[test]
fn a_device_removed_and_let_in_again_is_unlisted_until_it_calls() {
    let mut w = world();
    let (phone, d) = (w.phone.clone(), w.s.f.d.clone());
    let may = |w: &mut World, more: Option<Value>, now: i64| {
        let mut listed = w.list(NOW - 2 * IN_USE_MS, READS, now);
        listed["readers"].as_array_mut().unwrap().extend(more);
        w.pass(Some(listed), now);
        w.owner.may_pack()
    };
    assert!(may(&mut w, None, NOW));
    let value = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
    let body = |entry: &[u8]| value(&decode_base64(value(entry)["body"].as_str().unwrap(), 1 << 20).unwrap());
    let first = w.s.f.account.objects().entries.iter().map(|e| body(e)).find(|b| b["kind"] == "grant").unwrap();

    w.s.f.account.advance(NOW + MINUTE).unwrap();
    let seed = w.s.f.host.fresh();
    let keep = colophon_core::v05::account::RevokeKeep::Nothing;
    let action = w.s.f.account.begin_revoke(&phone, &keep, std::slice::from_ref(&d), seed).unwrap();
    run(&mut w.s.f.account, &w.s.f.host, action);
    w.src.store_account(&w.s.f.account);
    may(&mut w, None, NOW + MINUTE);
    let removed = w.s.f.account.head();
    assert_eq!(w.owner.account().head(), removed);

    // What let it in, signed once more after its removal.
    let mut again = first;
    (again["seq"], again["previous"]) = (json!(removed.0 + 1), json!(removed.1));
    again["issued"] = json!(colophon_core::v05::write::format_date(NOW + MINUTE));
    let bytes = colophon_core::v05::encoding::canonical(&again).unwrap();
    let signed = json!({"body": b64(&bytes), "signature": b64(&w.s.f.host.ids[&d].sign(&bytes))});
    let entry = colophon_core::v05::encoding::canonical(&signed).unwrap();
    let mut objects = w.s.f.account.objects().clone();
    objects.entries.push(entry);
    let read = Account::open(objects, vec![], None, Identity::Controller(d.clone()), NOW + 2 * MINUTE).unwrap();
    assert_eq!(read.head(), removed);
    assert!(read.status().detail.unwrap().contains("already used by a principal"));

    w.s.f.account.advance(NOW + 2 * MINUTE).unwrap();
    let new = w.s.f.host.identity(41);
    let terms = || terms_for(&[(NOTES, "write")]);
    admit(&mut w.s.f, &new, "Phone", "device", terms(), terms());
    w.src.store_account(&w.s.f.account);
    assert!(!may(&mut w, None, NOW + 2 * MINUTE), "only its old key ever called");
    let head = w.s.f.account.head().0;
    let called = row(&format!("member:{new}"), READS, head, NOW + 3 * MINUTE);
    assert!(may(&mut w, Some(called), NOW + 22 * MINUTE));
}

/// A removal that waited comes due beside devices and a home that are too old: what puts it in force asks nothing of them.
#[test]
fn a_removal_that_comes_due_asks_nothing_of_readers() {
    let mut w = world();
    let phone = w.phone.clone();
    let d = [w.s.f.d.clone()];
    let do_act = |w: &mut World, act: &str, args: Value| {
        let seed = w.s.f.host.fresh();
        let evidence = w.owner.account().begin_act(act, &args, vec![], &d, Some(seed)).unwrap();
        let votes = w.s.f.host.vote(&evidence);
        let mut action = w.owner.account().begin_law(evidence, votes).unwrap();
        action.leave_behind();
        engine_finish(&mut w.owner, &w.s.f.host, &w.src, action);
        w.owner.account().head().1
    };
    do_act(&mut w, "delay.set", json!({"seconds": 3600, "veto": {"key": d[0]}}));
    let proposal = do_act(&mut w, "device.remove", json!({"key": phone}));
    let mut listed = w.list(0, 0, NOW);
    listed["readers"][1]["reads"] = json!(0);
    w.pass(Some(listed.clone()), NOW + SEC);
    let due = NOW + 2 * HOUR;
    listed["readers"][1]["at"] = json!(due);
    w.pass(Some(listed), due);
    let enact = w.owner.account().begin_law_enact(&proposal).unwrap();
    assert_eq!((w.owner.homes_behind(&enact), w.owner.left_behind(&enact)), (vec![], vec![]));
    engine_finish(&mut w.owner, &w.s.f.host, &w.src, enact);
    assert!(w.owner.account().members().iter().all(|m| m.member.id != phone || m.member.revoked_at.is_some()));
}

/// What a 1.0 library asks is the format's own number, which stays when a build reads more.
#[test]
fn a_1_0_library_asks_for_what_its_format_does() {
    let (s, _) = setup(NOTES, &[]);
    let owner = controller_engine(&s.f, &s.f.host, &device_source(&s), &s.f.d, NOW);
    assert_eq!(owner.library_needs(), V1_ASKS);
}

/// Who follows is asked beside the pass, but a home that answers it busy is busy: nothing more is asked of it until the
/// time it named, a quarter later at most.
#[test]
fn a_home_that_is_busy_when_asked_who_follows_is_left_alone() {
    struct Busy<'a>(Keeping<'a>);
    impl Wire for Busy<'_> {
        fn call(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response {
            let answer = self.0.call(host, req, now_ms);
            if !req.url.ends_with("/readers") {
                return answer;
            }
            Response { status: 503, headers: vec![("Retry-After".into(), "20".into())], body: vec![] }
        }
    }
    let mut w = world();
    let (listed, home) = (w.list(0, 0, NOW), w.s.home.clone());
    let inner = Keeping { inner: &mut w.s.sim, listed: Some(listed), withhold: false, down: false, seen: vec![] };
    let mut wire = Busy(inner);
    let faults = sync_pass(&mut w.owner, &w.src, &home, &mut wire, &w.s.f.host, NOW);
    assert!(matches!(&faults[..], [Fault::Status { status: 503, .. }]), "{faults:?}");
    assert!(wire.0.seen.last().unwrap().url.ends_with("/readers"), "the last thing asked");
    let at = w.owner.exchange_retry_at(&home).unwrap();
    assert!((NOW + 20_000..=NOW + 25_000).contains(&at), "{at}");
}
