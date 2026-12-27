//! A record of a kind that came later (`DomainModule::read_since`), here the listening queue of saved articles, is written
//! only where every app on the library is known to read it: through a write, a tool call, an import and the acceptance of a
//! suggestion alike. A suggestion shows nowhere as fact, so making one waits for nobody.
#![allow(clippy::unwrap_used)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use colophon_core::domain::{AdmittedOperation, AuthorContext, DomainModule, ModuleRegistry, ModuleState, Spec};
use colophon_core::model::Outcome;
use colophon_core::v05::account::{set_fold_snapshot_interval, Identity, PendingAction, ToolCall};
use colophon_core::v05::engine::exchange::{Method, Request, Response};
use colophon_core::v05::engine::{Engine, EngineOptions, OpenMode, Saved};
use colophon_core::v05::readers::{HEADER, IN_USE_MS, LIST_FRESH_MS, QUEUES, READS, V1_ASKS};
use colophon_core::v05::records::Level;
use colophon_core::v05::write::format_date;
use colophon_core::v05::Failure;
use colophon_saved::ReadingSaved;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use support::*;

/// A library old enough for its home to have kept readers for a while.
const NOW: i64 = T0 + 100 * 24 * HOUR;
/// A library made this morning.
const EARLY: i64 = T0 + 3 * HOUR;
const MINUTE: i64 = 60 * SEC;
const SAVED: &str = "reading.saved";
const NOT: &str = "notReadByAll";
const NO_LIST: &str = "noListYet";
const FIRST: &str = "firstIsYours";

/// A home that keeps readers, in front of the simulated one.
struct Keeping<'a>(&'a mut SimHome, Option<Value>);
impl Wire for Keeping<'_> {
    fn call(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response {
        let path = req.url.strip_prefix("https://home.example").unwrap_or("");
        if let (Method::Get, "/readers", Some(listed)) = (req.method, path, &self.1) {
            return Response { status: 200, headers: vec![], body: serde_json::to_vec(listed).unwrap() };
        }
        let mut r = self.0.call(host, req, now_ms);
        if self.1.is_some() {
            r.headers.push((HEADER.into(), READS.to_string()));
        }
        r
    }
}

/// A library with these members, and the first one's engine.
struct World {
    s: Setup,
    e: Engine<MemSource>,
    src: MemSource,
    ids: Vec<String>,
    now: i64,
}
impl World {
    fn new(members: &[(&str, u8, &str)]) -> Self {
        let (s, ids) = setup(SAVED, members);
        Self::over(s, ids)
    }
    /// A person's device and an agent that may write.
    fn with_agent() -> Self {
        let mut f = create(&[SAVED]);
        let home = appoint_home(&mut f);
        let ids = [("Phone", 31, "device"), ("Helper", 32, "agent")].map(|(label, seed, kind)| {
            let id = f.host.identity(seed);
            let terms = terms_for(&[(SAVED, "write")]);
            admit(&mut f, &id, label, kind, terms.clone(), terms);
            id
        });
        let authority = MemSource::new();
        authority.store_account(&f.account);
        let sim = SimHome::new(&f, &home, "https://home.example", f.account.now_ms());
        Self::over(Setup { f, home, sim, authority }, ids.into())
    }
    fn over(s: Setup, ids: Vec<String>) -> Self {
        Self::at(s, ids, NOW)
    }
    fn at(s: Setup, ids: Vec<String>, now: i64) -> Self {
        let src = device_source(&s);
        let e = member_engine(&s.f, &s.f.host, &src, &ids[0], now);
        Self { s, e, src, ids, now }
    }
    fn just_made(members: &[(&str, u8, &str)]) -> Self {
        let (s, ids) = setup(SAVED, members);
        Self::at(s, ids, EARLY)
    }
    fn pass(&mut self, listed: Option<Value>) {
        let home = self.s.home.clone();
        let mut wire = Keeping(&mut self.s.sim, listed);
        let faults = sync_pass(&mut self.e, &self.src, &home, &mut wire, &self.s.f.host, self.now);
        assert!(faults.is_empty(), "{faults:?}");
    }
    /// A home that has kept readers for `since` lists each member as reading this; none leaves it out.
    fn listed(&mut self, since: i64, reads: &[Option<u32>]) {
        self.now += 25 * HOUR;
        let seq = self.e.account().head().0;
        let rows: Vec<Value> = self.ids.iter().zip(reads).filter_map(|(id, reads)| {
            Some(json!({"signer": format!("member:{id}"), "app": "Reader", "version": "1.0", "reads": (*reads)?,
                        "seq": seq, "at": self.now - MINUTE}))
        }).collect();
        self.pass(Some(json!({"since": self.now - since, "readers": rows})));
    }
    fn begin(&mut self, kind: &str, payload: Value, level: Level) -> Result<PendingAction, String> {
        let seed = self.s.f.host.fresh();
        self.e.begin_write(SAVED, kind, payload, level, seed).unwrap().map_err(|d| d.reason)
    }
    fn finish(&mut self, action: PendingAction) -> Result<String, Failure> {
        let signatures = self.s.f.host.sign(action.steps());
        let stores = self.e.finish_write(action, signatures)?.stores;
        self.src.publish_stores(&stores);
        Ok(stores[0].0.rsplit('-').next().unwrap().trim_end_matches(".json").to_owned())
    }
    fn write(&mut self, kind: &str, payload: Value) -> Result<String, String> {
        let action = self.begin(kind, payload, Level::Write)?;
        self.finish(action).map_err(|e| format!("{e:?}"))
    }
    fn queue(&mut self) -> Result<String, String> {
        let expect = self.shown()["revision"].clone();
        self.write("setQueue", json!({"items": ["a"], "expect": expect}))
    }
    fn shown(&self) -> Value {
        let Outcome::Success { value, .. } = self.e.query(SAVED, "queue", json!({})).unwrap() else { panic!("no answer") };
        value["value"].clone()
    }
}

#[test]
fn a_queue_waits_until_every_app_is_known_to_read_it() {
    let mut w = World::new(&[("Phone", 31, "write"), ("Tablet", 32, "write")]);
    assert_eq!(w.queue(), Err(NO_LIST.into()), "no home has said");
    w.pass(None);
    assert_eq!(w.queue(), Err(NO_LIST.into()), "a home that keeps no readers");
    let (all, old) = (Some(READS), Some(QUEUES - 1));
    for (since, tablet, why) in [
        (IN_USE_MS - HOUR, all, "a home that has kept readers for less than a month"),
        (2 * IN_USE_MS, None, "one that never called"),
        (2 * IN_USE_MS, Some(0), "one that doesn't say"),
        (2 * IN_USE_MS, old, "one from before the queue"),
    ] {
        w.listed(since, &[all, tablet]);
        assert_eq!(w.queue(), Err(NOT.into()), "{why}");
    }
    // Everything else is written as before.
    w.write("capture", json!({"id": "a", "title": "One"})).unwrap();

    w.listed(2 * IN_USE_MS, &[all, all]);
    let first = w.queue().unwrap();
    assert_eq!(w.shown()["revision"], json!(first));
    // A list says how things stood when the home gave it.
    w.now += LIST_FRESH_MS;
    w.e.advance(w.now).unwrap();
    assert_eq!(w.queue(), Err(NO_LIST.into()), "a list a day old");
    // An older app that joins, or comes back, stops the next change and none that was made.
    w.listed(2 * IN_USE_MS, &[all, old]);
    assert_eq!(w.queue(), Err(NOT.into()));
    assert_eq!(w.shown()["revision"], json!(first));
}

#[test]
fn it_is_asked_again_when_the_record_is_finished() {
    let mut w = World::new(&[("Phone", 31, "write"), ("Tablet", 32, "write")]);
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(READS)]);
    let action = w.begin("setQueue", json!({"items": [], "expect": null}), Level::Write).unwrap();
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(0)]);
    let refused = w.finish(action).unwrap_err();
    assert!(matches!(&refused, Failure::Unavailable(why) if why.starts_with("notReadByAll: ")), "{refused:?}");
    assert_eq!(w.shown()["revision"], Value::Null);

    // An account finishes no such record by itself: only the engine knows the homes' lists.
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(READS)]);
    let action = w.begin("setQueue", json!({"items": [], "expect": null}), Level::Write).unwrap();
    let signatures = w.s.f.host.sign(action.steps());
    let mut account = member_session(&w.s.f, &w.ids[0]);
    account.advance(w.now).unwrap();
    assert!(matches!(account.finish(action, signatures), Err(Failure::Unavailable(why)) if why.starts_with(NOT)));
}

/// Another app can share the only device's key. A home that has kept readers since the library was made has met it, so a new
/// library has its queue from the first day; without a home nobody can say.
#[test]
fn the_only_device_waits_for_a_list_too() {
    let mut w = World::just_made(&[("Phone", 31, "write")]);
    assert_eq!(w.queue(), Err(NO_LIST.into()), "no home has said");
    w.e.set_app("Reader", "2.0");
    // This app's own row from before it was updated says nothing of this build; another app under its key does.
    let founded = w.now - T0 + 25 * HOUR;
    w.listed(founded, &[Some(0)]);
    let first = w.queue().unwrap();
    w.e.set_app("Player", "1.0");
    assert_eq!(w.queue(), Err(NOT.into()));
    // An app without a name can't tell which row is its own.
    w.e.set_app("", "");
    assert_eq!(w.queue(), Err(NOT.into()));
    assert_eq!(w.shown()["revision"], json!(first));

    // A home that began later can have missed one that hasn't called since.
    w.e.set_app("Reader", "2.0");
    w.listed(HOUR, &[Some(READS)]);
    assert_eq!(w.queue(), Err(NOT.into()));
    w.now += IN_USE_MS;
    w.listed(IN_USE_MS + HOUR, &[Some(READS)]);
    w.queue().unwrap();
    // And a list a day old says nothing of today.
    w.now += LIST_FRESH_MS;
    w.e.advance(w.now).unwrap();
    assert_eq!(w.queue(), Err(NO_LIST.into()));
}

/// Reading the library gives nobody its queue to change.
#[test]
fn who_only_reads_sets_no_queue() {
    let mut w = World::new(&[("Phone", 31, "read"), ("Tablet", 32, "write")]);
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(READS)]);
    for level in [Level::Write, Level::Propose] {
        let refused = w.begin("setQueue", json!({"items": [], "expect": null}), level).err().unwrap();
        assert_ne!(refused, NOT, "for want of access, whoever reads it");
    }
    // Nor does an app that has no access to the section at all.
    let mut f = create(&["notes", SAVED]);
    let id = f.host.identity(33);
    admit(&mut f, &id, "Notes", "app", terms_for(&[("notes", "write")]), terms_for(&[("notes", "write")]));
    let src = MemSource::new();
    src.store_account(&f.account);
    let mut e = member_engine(&f, &f.host, &src, &id, NOW);
    e.set_only_program(true);
    for level in [Level::Write, Level::Propose] {
        let refused = e.begin_write(SAVED, "setQueue", json!({"items": [], "expect": null}), level, f.host.fresh()).unwrap();
        assert!(["notGranted", "outOfScope"].contains(&refused.err().unwrap().reason.as_str()));
    }
}

/// A library made without a home, whose only device's home was let in this much later.
fn homed_later(later: i64) -> World {
    homed(later, None)
}
/// And that home was replaced by another one, this much after that.
fn homed(later: i64, replaced: Option<i64>) -> World {
    let mut f = create(&[SAVED]);
    let id = f.host.identity(31);
    let terms = terms_for(&[(SAVED, "write")]);
    admit(&mut f, &id, "Phone", "device", terms.clone(), terms);
    let made = f.account.now_ms().max(T0);
    f.account.advance(made + later).unwrap();
    let mut home = appoint_home(&mut f);
    if let Some(after) = replaced {
        f.account.advance(made + later + after).unwrap();
        let seed = f.host.fresh();
        let out = f.account.begin_act("home.remove", &json!({"home": home}), vec![], std::slice::from_ref(&f.d), Some(seed)).unwrap();
        run(&mut f.account, &f.host, out);
        home = appoint_home_with(&mut f, 71);
    }
    let now = f.account.now_ms();
    let authority = MemSource::new();
    authority.store_account(&f.account);
    let sim = SimHome::new(&f, &home, "https://home.example", now);
    let s = Setup { f, home, sim, authority };
    let src = device_source(&s);
    let e = member_engine(&s.f, &s.f.host, &src, &id, now);
    World { s, e, src, ids: vec![id], now }
}

/// Another app under the only device's key may have come and gone before the library had a home. So a home that was let in later
/// waits out the month, whatever it says of when it began.
#[test]
fn a_home_that_came_later_has_not_met_everyone() {
    let mut early = homed_later(10 * MINUTE);
    early.listed(early.now - T0 + 25 * HOUR, &[Some(READS)]);
    early.queue().unwrap();

    // It says it began with the library, a month before it, or when it was let in: none of that counts, until a month has gone by
    // since it was let in. No more does it for one that took the place of a home that was there from the start.
    for mut w in [homed_later(2 * HOUR), homed(10 * MINUTE, Some(2 * HOUR))] {
        let let_in = w.now;
        for since in [T0, T0 - 90 * 24 * HOUR, let_in] {
            w.listed(w.now + 25 * HOUR - since, &[Some(READS)]);
            assert_eq!(w.queue(), Err(NOT.into()), "{since}");
        }
        w.now = let_in + IN_USE_MS - 24 * HOUR;
        w.listed(w.now + 25 * HOUR - T0, &[Some(READS)]);
        w.queue().unwrap();
    }
}

/// The list has to have begun within an hour of the library, or before it: its clock may run behind.
#[test]
fn a_list_from_another_time_is_not_from_the_start() {
    let mut w = World::just_made(&[("Phone", 31, "write")]);
    for (since, whole) in [(T0 + 59 * MINUTE, true), (T0 + 2 * HOUR, false), (T0 - 10 * MINUTE, true), (T0 - 90 * 24 * HOUR, true)] {
        w.listed(w.now + 25 * HOUR - since, &[Some(READS)]);
        assert_eq!(w.queue().is_ok(), whole, "{}", (since - T0) / MINUTE);
    }
}

/// Without a home only the host can know that no other program opens the library.
#[test]
fn a_library_without_a_home_asks_its_host() {
    let mut f = create(&[SAVED]);
    let id = f.host.identity(31);
    admit(&mut f, &id, "Phone", "device", terms_for(&[(SAVED, "write")]), terms_for(&[(SAVED, "write")]));
    let src = MemSource::new();
    src.store_account(&f.account);
    let mut e = member_engine(&f, &f.host, &src, &id, NOW);
    // It says that a home is what's missing: no update would help.
    let mut set = |e: &Engine<MemSource>| e.begin_write(SAVED, "setQueue", json!({"items": [], "expect": null}), Level::Write, f.host.fresh()).unwrap();
    assert_eq!(set(&e).err().unwrap().reason, "noHomeToSay");
    e.set_only_program(true);
    assert!(set(&e).is_ok());
    assert!(e.every_app_reads(QUEUES));
    assert!(!e.every_app_reads(READS + 1), "what this build doesn't read itself");
}

/// An app from before the rule asks nobody when it says yes to a suggestion, and an agent can't tell whether one is there.
/// So the first queue is a person's. From then on every app has met one, and an agent may suggest the next.
#[test]
fn the_first_queue_is_never_a_suggestion() {
    let mut w = World::with_agent();
    let order = json!({"items": ["a"], "expect": null});
    let grouped = json!({"children": [{"kind": "setQueue", "payload": order}]});
    assert_eq!(w.begin("setQueue", order.clone(), Level::Propose).err(), Some(FIRST.into()));
    assert_eq!(w.begin("colophon.suggest", grouped.clone(), Level::Propose).err(), Some(FIRST.into()));
    // The agent's own tool call says the same.
    let tool = format!("{SAVED}__setQueue");
    let mut agent = member_engine(&w.s.f, &w.s.f.host, &w.src, &w.ids[1], w.now);
    let call = agent.begin_tool_call(&tool, order, Some("r-0"), w.s.f.host.fresh()).unwrap();
    let Outcome::Failure { reason, .. } = call else { panic!("signed") };
    assert_eq!(reason, FIRST);

    w.listed(2 * IN_USE_MS, &[Some(READS), Some(READS)]);
    let first = w.queue().unwrap();
    w.begin("colophon.suggest", json!({"children": [{"kind": "setQueue", "payload": {"items": [], "expect": first}}]}), Level::Propose).unwrap();

    // The agent's write is refused for what it is, and its tool call is a suggestion.
    let mut agent = member_engine(&w.s.f, &w.s.f.host, &w.src, &w.ids[1], w.now);
    let next = json!({"items": [], "expect": first});
    let refused = agent.begin_write(SAVED, "setQueue", next.clone(), Level::Write, w.s.f.host.fresh()).unwrap();
    assert_eq!(refused.err().unwrap().reason, "proposeOnly");
    let called = agent.begin_tool_call(&tool, next, Some("r-1"), w.s.f.host.fresh()).unwrap();
    let Outcome::Success { value: ToolCall::Sign(pending), .. } = called else { panic!("refused") };
    let signatures = w.s.f.host.sign(pending.steps());
    agent.finish_tool_call(pending, signatures).unwrap();
    let Outcome::Success { value, .. } = agent.query(SAVED, "queue", json!({})).unwrap() else { panic!("no answer") };
    assert_eq!(value["value"]["revision"], json!(first), "nothing changes until somebody says yes");
}

/// What an agent stated as a fact is no queue, on any device, also where the program that signed it asked nobody: only a
/// person's yes makes it one.
#[test]
fn an_agents_word_alone_never_changes_the_queue() {
    // A library without a home, and a host that says no other program is there: nothing is left to ask of readers.
    let mut f = create(&[SAVED]);
    let ids = [("Phone", 31, "device"), ("Helper", 32, "agent")].map(|(label, seed, kind)| {
        let id = f.host.identity(seed);
        let terms = terms_for(&[(SAVED, "write")]);
        admit(&mut f, &id, label, kind, terms.clone(), terms);
        id
    });
    let src = MemSource::new();
    src.store_account(&f.account);
    let ready = |f: &Fixture, id: &String| {
        let mut e = member_engine(f, &f.host, &src, id, NOW);
        e.set_own_keys(ids.clone());
        e.set_only_program(true);
        assert!(e.every_app_reads(QUEUES));
        e
    };
    let (mut phone, agent) = (ready(&f, &ids[0]), ready(&f, &ids[1]));
    let order = json!({"items": ["a"], "expect": null});
    let refused = agent.begin_write(SAVED, "setQueue", order.clone(), Level::Write, f.host.fresh()).unwrap();
    assert_eq!(refused.err().unwrap().reason, "proposeOnly");

    // Signed all the same, by a program without the rule.
    let modules = ModuleRegistry::default().with(&AnyoneSets);
    let options = EngineOptions::new(f.account.id().as_str(), DEVICE_KEY).with_modules(modules);
    let mut careless = Engine::open(src.clone(), src.listing(), Identity::Member(ids[1].clone()), options, None, NOW).unwrap();
    let steps = careless.begin_unlock_epochs();
    careless.finish_unlock_epochs(f.host.answer_epochs(&ids[1], steps)).unwrap();
    let action = careless.begin_write(SAVED, "setQueue", order.clone(), Level::Write, f.host.fresh()).unwrap().unwrap();
    let signatures = f.host.sign(action.steps());
    src.publish_stores(&careless.finish_write(action, signatures).unwrap().stores);
    let shown = |e: &Engine<MemSource>| {
        let Outcome::Success { value, .. } = e.query(SAVED, "queue", json!({})).unwrap() else { panic!("no answer") };
        value["value"]["revision"].clone()
    };
    phone.refresh(src.listing()).unwrap();
    assert_eq!(shown(&phone), Value::Null);
    assert_eq!(shown(&ready(&f, &ids[0])), Value::Null, "opened with it there");
    assert!(phone.account().admitted_operations().unwrap().is_empty(), "and it moves nowhere");
    // Nor does it count as the first one, after which an agent may suggest.
    let suggested = agent.begin_write(SAVED, "setQueue", order.clone(), Level::Propose, f.host.fresh()).unwrap();
    assert_eq!(suggested.err().unwrap().reason, FIRST);
    // Nor once the agent is let go, on a device that was running and on one that opens after.
    let mut owner = controller_engine(&f, &f.host, &src, &f.d, NOW);
    let out = owner.account().begin_end_member(&ids[1], std::slice::from_ref(&f.d)).unwrap();
    engine_finish(&mut owner, &f.host, &src, out);
    phone.refresh(src.listing()).unwrap();
    assert_eq!(shown(&phone), Value::Null);
    assert_eq!(shown(&ready(&f, &ids[0])), Value::Null);
    // The person's own is made as if it weren't there.
    let action = phone.begin_write(SAVED, "setQueue", order, Level::Write, f.host.fresh()).unwrap().unwrap();
    let signatures = f.host.sign(action.steps());
    phone.finish_write(action, signatures).unwrap();
    assert_ne!(shown(&phone), Value::Null);
}

/// Nor does it say yes to a suggestion for the person, its own or another's, alone, in a group or beside others. A person's
/// yes still counts after it, and also once the agent is out.
#[test]
fn no_yes_of_an_agent_or_a_server_changes_the_queue() {
    for kind in ["agent", "server"] {
        let mut f = create(&[SAVED]);
        let ids = [("Phone", 31, "device"), ("Helper", 32, kind)].map(|(label, seed, kind)| {
            let id = f.host.identity(seed);
            let terms = terms_for(&[(SAVED, "write")]);
            admit(&mut f, &id, label, kind, terms.clone(), terms);
            id
        });
        let src = MemSource::new();
        src.store_account(&f.account);
        let open = |f: &Fixture, id: &String, modules: ModuleRegistry| {
            let options = EngineOptions::new(f.account.id().as_str(), DEVICE_KEY).with_modules(modules);
            let mut e = Engine::open(src.clone(), src.listing(), Identity::Member(id.clone()), options, None, NOW).unwrap();
            let steps = e.begin_unlock_epochs();
            e.finish_unlock_epochs(f.host.answer_epochs(id, steps)).unwrap();
            e.set_own_keys(ids.clone());
            e.set_only_program(true);
            e
        };
        let finish = |f: &Fixture, e: &mut Engine<MemSource>, mut action: PendingAction| {
            action.leave_behind();
            let signatures = f.host.sign(action.steps());
            let stores = e.finish_write(action, signatures).unwrap().stores;
            src.publish_stores(&stores);
            stores[0].0.rsplit('-').next().unwrap().trim_end_matches(".json").to_owned()
        };
        let shown = |e: &Engine<MemSource>, query: &str| {
            let Outcome::Success { value, .. } = e.query(SAVED, query, json!({})).unwrap() else { panic!("no answer") };
            value["value"].clone()
        };
        let revision = |e: &Engine<MemSource>| shown(e, "queue")["revision"].clone();
        let careless = || ModuleRegistry::default().with(&AnyoneSets);

        let mut phone = open(&f, &ids[0], data_modules::registry());
        let first = json!({"items": ["a"], "expect": null});
        let action = phone.begin_write(SAVED, "setQueue", first, Level::Write, f.host.fresh()).unwrap().unwrap();
        let first = json!(finish(&f, &mut phone, action));
        assert_eq!(revision(&phone), first);

        let mut helper = open(&f, &ids[1], data_modules::registry());
        let next = json!({"items": [], "expect": first});
        let mut suggested = Vec::new();
        for (kind, payload) in [
            ("setQueue", next.clone()),
            ("colophon.suggest", json!({"children": [{"kind": "setQueue", "payload": next}]})),
            ("capture", json!({"id": "b", "title": "Two"})),
        ] {
            let action = helper.begin_write(SAVED, kind, payload, Level::Propose, f.host.fresh()).unwrap().unwrap();
            suggested.push(finish(&f, &mut helper, action));
        }
        for id in &suggested[..2] {
            let written = helper.begin_write(SAVED, "colophon.accept", json!({"proposals": [id]}), Level::Write, f.host.fresh());
            assert_eq!(written.unwrap().err().unwrap().reason, "proposeOnly");
            let why = helper.account().begin_resolution(SAVED, true, std::slice::from_ref(id), f.host.fresh()).unwrap_err();
            assert!(matches!(&why, Failure::Rule(why) if why.starts_with("proposeOnly: ")), "{why:?}");
        }
        // Signed all the same, by a program without the rule: each alone, and one beside another record's yes. Each from
        // before the others, so that none is stale by the module's own check.
        let named = [vec![suggested[0].clone()], vec![suggested[1].clone()], vec![suggested[0].clone(), suggested[2].clone()]];
        let others = named.map(|named| (open(&f, &ids[1], careless()), named));
        for (mut other, named) in others {
            let yes = other.account().begin_resolution(SAVED, true, &named, f.host.fresh()).unwrap();
            finish(&f, &mut other, yes);
            assert_ne!(revision(&other), first, "the rule is what stops it");
        }
        phone.refresh(src.listing()).unwrap();
        let fresh = open(&f, &ids[0], data_modules::registry());
        for e in [&phone, &fresh] {
            assert_eq!(revision(e), first);
            assert!(shown(e, "items").to_string().contains("Two"), "what it may say yes to is there");
        }

        // The agent is let go: what it said counts no more than before.
        let mut owner = controller_engine(&f, &f.host, &src, &f.d, NOW);
        let out = owner.account().begin_end_member(&ids[1], std::slice::from_ref(&f.d)).unwrap();
        engine_finish(&mut owner, &f.host, &src, out);
        phone.refresh(src.listing()).unwrap();
        assert_eq!(revision(&phone), first);
        let mut later = open(&f, &ids[0], data_modules::registry());
        assert_eq!(revision(&later), first);
        // A person's yes counts, though the agent's came before it.
        let yes = later.account().begin_resolution(SAVED, true, &suggested[..1], f.host.fresh()).unwrap();
        finish(&f, &mut later, yes);
        assert_eq!(revision(&later), json!(suggested[0]));
    }
}

/// What moves in keeps its first writer. So an agent's order that a person said yes to counts where that agent is a member too,
/// brought by a device that may bring records in. The same signed by the agent counts for nothing, whatever it says of whose they
/// were: only a device or an app is ever let bring records in, and one that says it wrongly brings nothing.
#[test]
fn a_moved_order_counts_only_from_who_may_bring_it() {
    moved_order();
}

/// A library from before 1.0 takes the batch in, and only its fold can leave it out.
#[test]
fn nor_does_the_fold_of_an_older_library_take_one_from_an_agent() {
    before_v1();
    moved_order();
}

fn moved_order() {
    let member = |f: &mut Fixture, label: &str, seed: u8, kind: &str, import: bool| {
        let id = f.host.identity(seed);
        let asked = terms_for(&[(SAVED, "write")]);
        let mut granted = asked.clone();
        if import {
            granted["import"] = json!(true);
            granted["expires"] = json!(format_date(NOW + 60 * 24 * HOUR));
        }
        admit(f, &id, label, kind, asked, granted);
        id
    };
    let mut from = create(&[SAVED]);
    let ids = [member(&mut from, "Phone", 41, "device", false), member(&mut from, "Helper", 32, "agent", false)];
    let src = MemSource::new();
    src.store_account(&from.account);
    let finish = |f: &Fixture, e: &mut Engine<MemSource>, src: &MemSource, action: PendingAction| {
        let signatures = f.host.sign(action.steps());
        e.finish_write(action, signatures).map(|written| {
            src.publish_stores(&written.stores);
            written.stores[0].0.rsplit('-').next().unwrap().trim_end_matches(".json").to_owned()
        })
    };
    let open = |f: &Fixture, src: &MemSource, id: &String, keys: &[String]| {
        let mut e = member_engine(f, &f.host, src, id, NOW);
        e.set_own_keys(keys.to_vec());
        e.set_only_program(true);
        e
    };
    let careless = |f: &Fixture, src: &MemSource, id: &String| {
        let options = EngineOptions::new(f.account.id().as_str(), DEVICE_KEY).with_modules(ModuleRegistry::default().with(&AnyoneSets));
        let mut e = Engine::open(src.clone(), src.listing(), Identity::Member(id.clone()), options, None, NOW).unwrap();
        let steps = e.begin_unlock_epochs();
        e.finish_unlock_epochs(f.host.answer_epochs(id, steps)).unwrap();
        e
    };
    let mut phone = open(&from, &src, &ids[0], &ids);
    let order = json!({"items": ["a"], "expect": null});
    let first = phone.begin_write(SAVED, "setQueue", order, Level::Write, from.host.fresh()).unwrap().unwrap();
    let first = finish(&from, &mut phone, &src, first).unwrap();
    let mut agent = open(&from, &src, &ids[1], &ids);
    let next = json!({"items": ["b"], "expect": first});
    let next = agent.begin_write(SAVED, "setQueue", next, Level::Propose, from.host.fresh()).unwrap().unwrap();
    let next = finish(&from, &mut agent, &src, next).unwrap();
    phone.refresh(src.listing()).unwrap();
    let yes = phone.account().begin_resolution(SAVED, true, &[next], from.host.fresh()).unwrap();
    finish(&from, &mut phone, &src, yes).unwrap();
    let brought = phone.account().admitted_operations().unwrap();
    let from_agent = ids[1].clone();

    let order = |e: &Engine<MemSource>| {
        let Outcome::Success { value, .. } = e.query(SAVED, "queue", json!({})).unwrap() else { panic!("no answer") };
        value["value"]["revision"].clone()
    };
    let as_it_is = |_: &mut Value| {};
    let unsaid = |batch: &mut Value| { batch["evidence"].as_object_mut().unwrap().remove("written"); };
    let unread = |batch: &mut Value| batch["evidence"]["written"]["kind"] = json!("somebody");
    let empty = |batch: &mut Value| batch["evidence"]["written"] = json!({});
    let nobody = |batch: &mut Value| batch["evidence"]["written"] = Value::Null;
    // Who brings it: the phone or the agent that wrote it. Without a name it is the bringer's own word.
    type Case = (usize, fn(&mut Value), bool);
    let cases: [Case; 8] = [
        (0, as_it_is, true), (0, unsaid, true), (0, unread, false), (0, empty, false), (0, nobody, false),
        (1, as_it_is, false), (1, unsaid, false), (1, unread, false),
    ];
    for (case, (who, change, counts)) in cases.into_iter().enumerate() {
        // Before 1.0 a device got the right to bring records in another way, and that isn't asked here.
        if old() && who == 0 {
            continue;
        }
        let mut f = create_v(&[SAVED], 1);
        let ids = [
            member(&mut f, "Phone", 31, "device", !old()),
            member(&mut f, "Helper", 32, "agent", false),
        ];
        assert_eq!(ids[1], from_agent, "the same key");
        let src = MemSource::new();
        src.store_account(&f.account);
        let mut e = careless(&f, &src, &ids[who]);
        let ids_there = e.account().import_revisions(&brought).unwrap();
        let batches: Vec<_> = brought.iter().filter_map(|op| e.account().import_operation(op, &ids_there).ok()?).collect();
        assert_eq!(batches.len(), 2);
        let mut orders = std::collections::BTreeSet::from([Value::Null.to_string()]);
        for batch in batches {
            let mut batch = json!(batch);
            change(&mut batch);
            // Past the engine's own check of who may, by a program without the rule.
            let signed = e.account().begin_write(SAVED, "colophon.importBatch", batch, Level::Write, f.host.fresh());
            let action = signed.unwrap().unwrap();
            // Put there as signed, also where this version refuses to finish it: whoever reads it judges for itself.
            let [step] = action.steps() else { panic!("one record") };
            let [signature] = &f.host.sign(action.steps())[..] else { panic!("one signature") };
            let record = json!({"body": b64(step.body()), "signature": b64(&signature.signature)});
            src.put(step.path(), colophon_core::v05::encoding::canonical(&record).unwrap());
            // The next one is made from what is there.
            if counts {
                e.refresh(src.listing()).unwrap();
            }
            orders.insert(order(&open(&f, &src, &ids[0], &ids)).to_string());
        }
        // None yet, the person's own, and then the one that was suggested.
        assert_eq!(orders.len(), if counts { 3 } else { 1 }, "{case}");
    }
}

/// The module without the rule that an agent only suggests a queue, and without the wait for older apps.
struct AnyoneSets;
impl DomainModule for AnyoneSets {
    fn namespace(&self) -> &'static str { SAVED }
    fn display_name(&self) -> &'static str { "Saved" }
    fn write_phrase(&self, _: &str) -> Option<&'static str> { None }
    fn contribution_names(&self, _: &str) -> (&'static str, &'static str) { ("item", "items") }
    fn operations(&self) -> Vec<Spec> { ReadingSaved.operations() }
    fn queries(&self) -> Vec<Spec> { ReadingSaved.queries() }
    fn new_state(&self) -> Box<dyn ModuleState> { ReadingSaved.new_state() }
    fn restore_state(&self, text: &str) -> colophon_core::Result<Box<dyn ModuleState>> { ReadingSaved.restore_state(text) }
    fn fold(&self, _: &[AdmittedOperation]) -> Value { unreachable!() }
}

/// No other way round: a yes to what isn't held, and one hidden in a group, are refused before a signature.
#[test]
fn a_yes_names_what_is_held_and_hides_in_nothing() {
    let mut w = World::new(&[("Phone", 31, "write")]);
    let founded = w.now - T0 + 25 * HOUR;
    w.listed(founded, &[Some(READS)]);
    let unheld = json!({"proposals": ["0".repeat(32)]});
    let seed = w.s.f.host.fresh();
    let why = |refused: Result<(), Failure>| format!("{:?}", refused.unwrap_err());
    let written = |level, kind: &str, payload| why(w.e.begin_write(SAVED, kind, payload, level, seed).map(|_| ()));
    assert_eq!(written(Level::Write, "colophon.accept", unheld.clone()), "Unavailable(\"a named proposal is not held\")");
    assert_eq!(why(w.e.begin_resolution(SAVED, true, &["0".repeat(32)], seed).map(|_| ())), "Unavailable(\"a named proposal is not held\")");
    let queue = json!({"kind": "setQueue", "payload": {"items": [], "expect": null}});
    for child in [json!({"kind": "colophon.accept", "payload": unheld}), json!({"kind": "colophon.suggest", "payload": {"children": [queue]}})] {
        let said = written(Level::Propose, "colophon.suggest", json!({"children": [child]}));
        assert_eq!(said, "Malformed(\"suggestion: a child is a kind and a payload\")");
    }
}

#[test]
fn a_tool_call_an_import_and_a_yes_to_a_suggestion_wait_too() {
    let mut w = World::new(&[("Phone", 31, "write"), ("Tablet", 32, "write")]);
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(0)]);
    let order = json!({"items": ["a"], "expect": null});
    let tool = format!("{SAVED}__setQueue");
    let call = |w: &mut World| {
        let seed = w.s.f.host.fresh();
        w.e.begin_tool_call(&tool, order.clone(), Some("r-1"), seed).unwrap()
    };
    let Outcome::Failure { reason, .. } = call(&mut w) else { panic!("signed") };
    assert_eq!(reason, NOT);
    assert!(w.e.account().tool_ledger().is_empty(), "the request ID is free again");

    // With a queue there, suggesting shows nothing as fact: the yes is what waits.
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(READS)]);
    let first = w.queue().unwrap();
    let order = json!({"items": [], "expect": first});
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(0)]);
    let action = w.begin("setQueue", order.clone(), Level::Propose).unwrap();
    let suggested = w.finish(action).unwrap();
    let grouped = json!({"children": [{"kind": "setQueue", "payload": order}]});
    let action = w.begin("colophon.suggest", grouped, Level::Propose).unwrap();
    let group = w.finish(action).unwrap();
    for id in [&suggested, &group] {
        let seed = w.s.f.host.fresh();
        let yes = w.e.account().begin_resolution(SAVED, true, std::slice::from_ref(id), seed).unwrap();
        let mut refused = yes;
        refused.leave_behind();
        let refused = w.finish(refused).unwrap_err();
        assert!(matches!(&refused, Failure::Unavailable(why) if why.starts_with(NOT)), "{refused:?}");
        assert_eq!(w.write("colophon.accept", json!({"proposals": [id]})), Err(NOT.into()));
    }

    // Everyone was updated: the same steps go through.
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(READS)]);
    let seed = w.s.f.host.fresh();
    let begun = w.e.begin_tool_call(&tool, order.clone(), Some("r-1"), seed).unwrap();
    let Outcome::Success { value: ToolCall::Sign(pending), .. } = begun else { panic!("refused") };
    // Finished after somebody older came back, it lets the request ID go as any refusal does.
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(0)]);
    let signatures = w.s.f.host.sign(pending.steps());
    assert!(w.e.finish_tool_call(pending, signatures).is_err());
    assert!(w.e.account().tool_ledger().is_empty());
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(READS)]);
    let seed = w.s.f.host.fresh();
    let yes = w.e.account().begin_resolution(SAVED, true, std::slice::from_ref(&suggested), seed).unwrap();
    w.finish(yes).unwrap();
    assert_eq!(w.shown()["revision"], json!(suggested));
}

/// What a move brings in is written like anything else: refused whole, before a signature, and brought in by the same
/// move once everyone is updated.
#[test]
fn an_import_waits_like_a_write() {
    // What moves: a queue of another library, by its only device.
    let mut from = World::new(&[("Phone", 41, "write")]);
    from.write("capture", json!({"id": "a", "title": "One"})).unwrap();
    from.listed(from.now - T0 + 25 * HOUR, &[Some(READS)]);
    let first = from.queue().unwrap();
    // One that was suggested and accepted, and one that answers an order that isn't there.
    let action = from.begin("setQueue", json!({"items": [], "expect": first}), Level::Propose).unwrap();
    let suggested = from.finish(action).unwrap();
    from.write("colophon.accept", json!({"proposals": [suggested]})).unwrap();
    from.write("setQueue", json!({"items": ["a"], "expect": suggested, "resolves": ["0".repeat(32)]})).unwrap();
    let brought = from.e.account().admitted_operations().unwrap();

    let mut f = create_v(&[SAVED], 1);
    let home = appoint_home(&mut f);
    let mut ids = Vec::new();
    for (label, seed, import) in [("Phone", 31, true), ("Tablet", 32, false)] {
        let id = f.host.identity(seed);
        let asked = terms_for(&[(SAVED, "write")]);
        let mut granted = asked.clone();
        if import {
            granted["import"] = json!(true);
            granted["expires"] = json!(format_date(NOW + 60 * 24 * HOUR));
        }
        admit(&mut f, &id, label, "device", asked, granted);
        ids.push(id);
    }
    let authority = MemSource::new();
    authority.store_account(&f.account);
    let sim = SimHome::new(&f, &home, "https://home.example", f.account.now_ms());
    let mut w = World::over(Setup { f, home, sim, authority }, ids);
    let mut batches = Vec::new();
    let mut stay = 0;
    for op in &brought {
        match w.e.account().import_operation(op, &Default::default()) {
            Ok(batch) => batches.push(batch.unwrap()),
            // The yes itself doesn't move: what it accepted does.
            Err(why) => stay += usize::from(format!("{why:?}").contains("supported source kind")),
        }
    }
    assert_eq!((brought.len(), batches.len(), stay), (5, 4, 1));
    let queues: Vec<_> = batches.into_iter().filter(|batch| batch.children[0].kind == "setQueue").collect();
    assert_eq!(queues.len(), 3);
    for (tablet, taken) in [(0, false), (READS, true)] {
        w.listed(2 * IN_USE_MS, &[Some(READS), Some(tablet)]);
        for batch in &queues {
            let seed = w.s.f.host.fresh();
            match w.e.begin_import(SAVED, batch, seed).unwrap() {
                Ok(action) => {
                    w.finish(action).unwrap();
                    assert!(taken);
                }
                Err(denial) => assert_eq!((denial.reason.as_str(), taken), (NOT, false)),
            }
        }
        assert_eq!(w.shown()["revision"].is_string(), taken);
    }
    // The format doesn't change with it: a newcomer to a 1.0 library is asked for no more than before.
    const { assert!(QUEUES > V1_ASKS) };
    assert_eq!(w.e.library_needs(), V1_ASKS);
}

/// The module as it was before it had a queue: it passes over the kind, and notes that it did.
struct NoQueue;
struct NoQueueState(Box<dyn ModuleState>);
const LATER: &str = "setQueueLater";
impl DomainModule for NoQueue {
    fn namespace(&self) -> &'static str { SAVED }
    fn display_name(&self) -> &'static str { "Saved" }
    fn write_phrase(&self, _: &str) -> Option<&'static str> { None }
    fn contribution_names(&self, _: &str) -> (&'static str, &'static str) { ("item", "items") }
    fn operations(&self) -> Vec<Spec> {
        ReadingSaved.operations().into_iter().filter(|spec| spec.name != "setQueue").collect()
    }
    fn queries(&self) -> Vec<Spec> { ReadingSaved.queries() }
    fn new_state(&self) -> Box<dyn ModuleState> { Box::new(NoQueueState(ReadingSaved.new_state())) }
    fn restore_state(&self, _: &str) -> colophon_core::Result<Box<dyn ModuleState>> { unreachable!() }
    fn fold(&self, _: &[AdmittedOperation]) -> Value { unreachable!() }
}
impl ModuleState for NoQueueState {
    fn clone_box(&self) -> Box<dyn ModuleState> { Box::new(Self(self.0.clone_box())) }
    fn apply(&mut self, op: &AdmittedOperation, author: &AuthorContext, baseline: bool) {
        let mut op = op.clone();
        if op.kind == "setQueue" {
            op.kind = LATER.into();
        }
        self.0.apply(&op, author, baseline);
    }
    fn query(&self, name: &str, args: &Value) -> colophon_core::Result<Value> { self.0.query(name, args) }
    fn identity_exists(&self, category: &str, id: &str) -> bool { self.0.identity_exists(category, id) }
    fn checkpoint(&self) -> colophon_core::Result<Box<RawValue>> {
        let stored = self.0.checkpoint()?.get().replace(LATER, "setQueue");
        Ok(RawValue::from_string(stored).unwrap())
    }
}

/// An app that held the queue's records before it could show them shows them once it is updated, from what it has stored.
#[test]
fn an_updated_app_shows_the_queue_it_had_passed_over() {
    let mut w = World::new(&[("Phone", 31, "write"), ("Tablet", 32, "write")]);
    w.write("capture", json!({"id": "a", "title": "One"})).unwrap();
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(READS)]);
    let first = w.queue().unwrap();
    let open = |modules, saved: Option<&Saved>| {
        let options = EngineOptions::new(w.s.f.account.id().as_str(), DEVICE_KEY).with_modules(modules);
        let who = Identity::Member(w.ids[1].clone());
        let mut e = Engine::open(w.src.clone(), w.src.listing(), who, options, saved, w.now).unwrap();
        let steps = e.begin_unlock_epochs();
        e.finish_unlock_epochs(w.s.f.host.answer_epochs(&w.ids[1], steps)).unwrap();
        e
    };
    let look = |e: &Engine<MemSource>, query: &str| {
        let Outcome::Success { value, .. } = e.query(SAVED, query, json!({})).unwrap() else { panic!("no answer") };
        value["value"].clone()
    };
    let mut older = open(ModuleRegistry::default().with(&NoQueue), None);
    assert_eq!(look(&older, "queue")["revision"], Value::Null);
    let saved = older.save([7; 32]).unwrap();
    let updated = open(data_modules::registry(), Some(&saved));
    assert_eq!(*updated.open_mode(), OpenMode::Resumed);
    assert_eq!(look(&updated, "queue"), w.shown());
    assert_eq!(look(&updated, "queue")["revision"], json!(first));
}

/// The same app had taken an agent's yes to an order for one, as it knew no better. Updated, it shows what every other device
/// does: its records are read again, and nothing of the yes is kept.
#[test]
fn an_updated_app_forgets_a_yes_that_was_no_yes() {
    set_fold_snapshot_interval(1);
    let mut f = create(&[SAVED]);
    let ids = [("Phone", 31, "device"), ("Helper", 32, "agent")].map(|(label, seed, kind)| {
        let id = f.host.identity(seed);
        let terms = terms_for(&[(SAVED, "write")]);
        admit(&mut f, &id, label, kind, terms.clone(), terms);
        id
    });
    let src = MemSource::new();
    src.store_account(&f.account);
    let open = |f: &Fixture, id: &String, modules, saved: Option<&Saved>| {
        let options = EngineOptions::new(f.account.id().as_str(), DEVICE_KEY).with_modules(modules);
        let mut e = Engine::open(src.clone(), src.listing(), Identity::Member(id.clone()), options, saved, NOW).unwrap();
        let steps = e.begin_unlock_epochs();
        e.finish_unlock_epochs(f.host.answer_epochs(id, steps)).unwrap();
        e
    };
    let look = |e: &Engine<MemSource>, query: &str| {
        let Outcome::Success { value, .. } = e.query(SAVED, query, json!({})).unwrap() else { panic!("no answer") };
        value["value"].clone()
    };
    let finish = |f: &Fixture, e: &mut Engine<MemSource>, action: PendingAction| {
        let signatures = f.host.sign(action.steps());
        let stores = e.finish_write(action, signatures).unwrap().stores;
        src.publish_stores(&stores);
        stores[0].0.rsplit('-').next().unwrap().trim_end_matches(".json").to_owned()
    };
    // Signed by a program without the rule: an order, one suggested by the agent, its own yes, and something after it.
    let careless = || ModuleRegistry::default().with(&AnyoneSets);
    let mut phone = open(&f, &ids[0], careless(), None);
    let order = json!({"items": [], "expect": null});
    let action = phone.begin_write(SAVED, "setQueue", order, Level::Write, f.host.fresh()).unwrap().unwrap();
    let first = finish(&f, &mut phone, action);
    let mut agent = open(&f, &ids[1], careless(), None);
    let next = json!({"items": ["a"], "expect": first});
    let action = agent.begin_write(SAVED, "setQueue", next, Level::Propose, f.host.fresh()).unwrap().unwrap();
    let suggested = finish(&f, &mut agent, action);
    let yes = agent.account().begin_resolution(SAVED, true, std::slice::from_ref(&suggested), f.host.fresh()).unwrap();
    finish(&f, &mut agent, yes);
    assert_eq!(look(&agent, "queue")["revision"], json!(suggested));
    phone.refresh(src.listing()).unwrap();
    let action = phone.begin_write(SAVED, "capture", json!({"id": "b", "title": "Two"}), Level::Write, f.host.fresh()).unwrap().unwrap();
    finish(&f, &mut phone, action);

    let mut older = open(&f, &ids[0], ModuleRegistry::default().with(&NoQueue), None);
    let accepted = |e: &Engine<MemSource>| e.account().proposals(SAVED).iter().filter(|p| p.state == "accepted").count();
    assert_eq!(accepted(&older), 1, "it takes the yes for one");
    let saved = older.save([7; 32]).unwrap();
    let updated = open(&f, &ids[0], data_modules::registry(), Some(&saved));
    let fresh = open(&f, &ids[0], data_modules::registry(), None);
    set_fold_snapshot_interval(0);
    assert!(matches!(updated.open_mode(), OpenMode::Invalidated(_)), "what it had stored is not what its records say now");
    assert_eq!(accepted(&updated), 0);
    assert_eq!(look(&updated, "queue")["revision"], json!(first));
    for query in ["queue", "items"] {
        assert_eq!(look(&updated, query), look(&fresh, query));
    }
}

/// What the rule asks is what a key is, and a key is one thing for good: one that was let go never comes back as another kind.
#[test]
fn an_ended_key_never_comes_back_as_another_kind() {
    for v in [0, 1] {
        let mut f = create_v(&[SAVED], v);
        let id = f.host.identity(32);
        let terms = terms_for(&[(SAVED, "write")]);
        admit(&mut f, &id, "Helper", "agent", terms.clone(), terms.clone());
        let out = f.account.begin_end_member(&id, std::slice::from_ref(&f.d)).unwrap();
        run(&mut f.account, &f.host, out);
        for kind in ["agent", "device"] {
            let request = request_for(&f, &f.host, &id, "Helper", kind, terms.clone(), f.account.now_ms());
            let pairing = paired(&f, &request);
            let seed = f.host.fresh();
            let again = f.account.begin_approve(&request.raw, terms.clone(), &[f.d.clone()], seed, pairing);
            assert!(matches!(&again, Err(Failure::Malformed(why)) if why.starts_with("the member key is already in the account")), "{kind}");
        }
    }
}

/// What a chat app asks for is signed with the device's own key, so no reader could tell. The device makes it a suggestion, and
/// has no tool to say yes with.
#[test]
fn a_chat_app_on_a_device_only_suggests() {
    let mut w = World::new(&[("Phone", 31, "write")]);
    let founded = w.now - T0 + 25 * HOUR;
    w.listed(founded, &[Some(READS)]);
    let first = w.queue().unwrap();
    let order = json!({"items": [], "expect": first});
    let tool = format!("{SAVED}__setQueue");
    let call = w.e.begin_tool_proposal(&tool, order, Some("r-1"), "chat-1", w.s.f.host.fresh()).unwrap();
    let Outcome::Success { value: ToolCall::Sign(pending), .. } = call else { panic!("refused") };
    let signatures = w.s.f.host.sign(pending.steps());
    let stores = w.e.finish_tool_call(pending, signatures).unwrap().0.stores;
    assert_eq!(w.shown()["revision"], json!(first), "it waits for the person");
    let suggested = stores[0].0.rsplit('-').next().unwrap().trim_end_matches(".json").to_owned();
    let waiting = w.e.account().proposals(SAVED);
    assert!(waiting.iter().any(|p| p.id == suggested));
    for (n, tool) in ["colophon.accept", "colophon__accept", "reading.saved__colophon.accept", "reading.saved__accept"].into_iter().enumerate() {
        let call = w.e.begin_tool_proposal(tool, json!({"proposals": [suggested]}), Some(&format!("a-{n}")), "chat-1", w.s.f.host.fresh());
        assert!(!matches!(call, Ok(Outcome::Success { .. })), "{tool}");
    }
}

/// A key that only brings records in is a member like any other: until it has called, nobody knows what calls with it.
#[test]
fn a_key_that_brings_records_in_is_waited_for() {
    let mut f = create_v(&[SAVED], 1);
    let home = appoint_home(&mut f);
    let ids = [("Phone", 31, false), ("Importer", 32, true)].map(|(label, seed, import)| {
        let id = f.host.identity(seed);
        let asked = terms_for(&[(SAVED, "write")]);
        let mut granted = asked.clone();
        if import {
            granted["import"] = json!(true);
            granted["expires"] = json!(format_date(NOW + 60 * 24 * HOUR));
        }
        admit(&mut f, &id, label, "device", asked, granted);
        id
    });
    let authority = MemSource::new();
    authority.store_account(&f.account);
    let sim = SimHome::new(&f, &home, "https://home.example", f.account.now_ms());
    let mut w = World::over(Setup { f, home, sim, authority }, ids.into());
    w.listed(2 * IN_USE_MS, &[Some(READS), None]);
    assert_eq!(w.queue(), Err(NOT.into()));
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(READS)]);
    w.queue().unwrap();
}

/// A third member is asked as ever beside a key of this program.
#[test]
fn a_key_of_this_program_answers_for_no_other_member() {
    let mut w = World::new(&[("Phone", 31, "write"), ("Tablet", 32, "write"), ("Mac", 33, "write")]);
    w.e.set_own_keys([w.ids[1].clone()]);
    w.listed(2 * IN_USE_MS, &[Some(READS), None, None]);
    assert_eq!(w.queue(), Err(NOT.into()), "the third never called");
    w.listed(2 * IN_USE_MS, &[Some(READS), None, Some(QUEUES - 1)]);
    assert_eq!(w.queue(), Err(NOT.into()), "the third is older");
    w.listed(2 * IN_USE_MS, &[Some(READS), None, Some(READS)]);
    w.queue().unwrap();
}

/// Two devices replace the same order at once: whichever each hears of first, both show the same one, and both keep the
/// other aside.
#[test]
fn two_orders_at_once_settle_alike_everywhere() {
    let mut w = World::new(&[("Phone", 31, "write"), ("Tablet", 32, "write")]);
    w.listed(2 * IN_USE_MS, &[Some(READS), Some(READS)]);
    w.write("capture", json!({"id": "a", "title": "One"})).unwrap();
    let first = w.queue().unwrap();
    // The tablet has its own copy of all that, and the home's list.
    let copy = MemSource::new();
    for path in w.src.listing() {
        copy.put(&path, w.src.get(&path).unwrap());
    }
    let mut tablet = member_engine(&w.s.f, &w.s.f.host, &copy, &w.ids[1], w.now);
    let seq = tablet.account().head().0;
    let rows: Vec<Value> = w.ids.iter()
        .map(|id| json!({"signer": format!("member:{id}"), "app": "Reader", "version": "1.0", "reads": READS, "seq": seq, "at": w.now - MINUTE}))
        .collect();
    let home = w.s.home.clone();
    let mut wire = Keeping(&mut w.s.sim, Some(json!({"since": w.now - 2 * IN_USE_MS, "readers": rows})));
    assert!(sync_pass(&mut tablet, &copy, &home, &mut wire, &w.s.f.host, w.now).is_empty());

    let order = |e: &mut Engine<MemSource>, host: &mut Host, items: Value| {
        let action = e.begin_write(SAVED, "setQueue", json!({"items": items, "expect": first}), Level::Write, host.fresh()).unwrap().unwrap();
        let signatures = host.sign(action.steps());
        e.finish_write(action, signatures).unwrap().stores
    };
    let (here, there) = (order(&mut w.e, &mut w.s.f.host, json!([])), order(&mut tablet, &mut w.s.f.host, json!(["a", "b"])));
    // Each stored its own first, and now hears of the other's.
    for (e, src, own, other) in [(&mut w.e, &w.src, &here, &there), (&mut tablet, &copy, &there, &here)] {
        src.publish_stores(own);
        e.refresh(src.listing()).unwrap();
        src.publish_stores(other);
        e.refresh(src.listing()).unwrap();
    }
    let look = |e: &Engine<MemSource>, query: &str, args: Value| {
        let Outcome::Success { value, .. } = e.query(SAVED, query, args).unwrap() else { panic!("no answer") };
        value["value"].clone()
    };
    let aside = |e: &Engine<MemSource>| look(e, "conflicts", json!({"object": "queue"}))["rows"].clone();
    assert_eq!(look(&w.e, "queue", json!({})), look(&tablet, "queue", json!({})));
    assert_ne!(look(&w.e, "queue", json!({}))["revision"], json!(first));
    assert_eq!(aside(&w.e), aside(&tablet));
    assert_eq!(aside(&tablet).as_array().unwrap().len(), 1);
}

/// A computer holds more than one key of a library: the program that calls with each of them is this one.
#[test]
fn the_other_keys_this_program_holds_are_no_other_app() {
    let mut w = World::just_made(&[("Phone", 31, "write"), ("Tablet", 32, "write")]);
    w.e.set_app("Reader", "2.0");
    let tablet = w.ids[1].clone();
    let founded = w.now - T0 + 25 * HOUR;
    w.listed(founded, &[Some(READS), Some(0)]);
    assert_eq!(w.queue(), Err(NOT.into()));
    w.e.set_own_keys([tablet]);
    w.queue().unwrap();
    // What another app said under one of them counts as ever.
    w.e.set_app("Player", "1.0");
    assert_eq!(w.queue(), Err(NOT.into()));
}
