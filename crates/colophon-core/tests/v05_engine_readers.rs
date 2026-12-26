//! Who follows a library, through the engine (`v05::readers`): a change some reader couldn't read
//! waits for a person, the packed format waits for every device in use, a home's list is asked for
//! sparingly and only where it is kept, and an engine that gets no further says since when.
#![allow(clippy::unwrap_used)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use colophon_core::v05::account::{Admission, HomeRequestFetched, Identity};
use colophon_core::v05::encoding::decode_base64;
use colophon_core::v05::engine::exchange::{Fault, Method, Request, Response};
use colophon_core::v05::engine::{Engine, EngineOptions, Saved};
use colophon_core::v05::readers::{Follows, HEADER, IN_USE_MS, LIST_FRESH_MS, READS, STUCK_MS};
use colophon_core::v05::Failure;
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
        let (_, change) =
            home_appointment(&mut self.s.f.host, self.owner.account(), 71, "https://b.example/");
        let appoint = change.0["homes"]["appoint"][0].clone();
        let request = decode_base64(appoint["request"].as_str().unwrap(), 1 << 16).unwrap();
        let account = self.owner.account().id();
        let fetched =
            HomeRequestFetched::from_home(account, "https://b.example/", &request).unwrap();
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
    assert_eq!(w.owner.home_behind(&action).map(|h| h.id), Some(w.s.home.clone()));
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
        assert_eq!(before, (w.owner.home_behind(&action), w.owner.left_behind(&action)), "{act}");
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
    assert_eq!((w.owner.home_behind(&action), w.owner.left_behind(&action)), (None, vec![]));
    // The same devices are named for a change that gives.
    let given = w.new_home();
    assert_eq!(w.owner.left_behind(&given).len(), 2);

    // The home now says it reads nothing of the kind. Nobody is let in, but the phone is put out
    // once a person was shown the home and went ahead.
    w.pass(None, NOW + SEC);
    let given = w.new_home();
    assert!(w.owner.home_behind(&given).is_some());
    assert!(w.finish(true).is_err(), "no choice passes that for another change");
    let left = w.owner.left_behind(&action);
    assert_eq!((w.owner.home_behind(&action), left.len()), (None, 1));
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
    assert_eq!((w.owner.home_behind(&rekey), w.owner.left_behind(&rekey)), (None, vec![]));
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
    assert!(home.is_none());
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
    let called = row(&format!("member:{tablet}"), READS, head, NOW);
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
