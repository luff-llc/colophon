//! A record of a kind that came later (`DomainModule::read_since`), here the listening queue of saved articles, is written
//! only where every app on the library is known to read it: through a write, a tool call, an import and the acceptance of a
//! suggestion alike. A suggestion shows nowhere as fact, so making one waits for nobody.
#![allow(clippy::unwrap_used)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use colophon_core::model::Outcome;
use colophon_core::v05::account::{PendingAction, ToolCall};
use colophon_core::v05::engine::exchange::{Method, Request, Response};
use colophon_core::v05::engine::Engine;
use colophon_core::v05::readers::{HEADER, IN_USE_MS, LIST_FRESH_MS, QUEUES, READS};
use colophon_core::v05::records::Level;
use colophon_core::v05::write::format_date;
use colophon_core::v05::Failure;
use serde_json::{json, Value};
use support::*;

const NOW: i64 = T0 + 3 * HOUR;
const MINUTE: i64 = 60 * SEC;
const SAVED: &str = "reading.saved";
const NOT: &str = "notReadByAll";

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
    fn over(s: Setup, ids: Vec<String>) -> Self {
        let src = device_source(&s);
        let e = member_engine(&s.f, &s.f.host, &src, &ids[0], NOW);
        Self { s, e, src, ids, now: NOW }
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
    assert_eq!(w.queue(), Err(NOT.into()), "no home has said");
    w.pass(None);
    assert_eq!(w.queue(), Err(NOT.into()), "a home that keeps no readers");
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
    assert_eq!(w.queue(), Err(NOT.into()), "a list a day old");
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

/// Nobody else has an app on it, so a new library has its queue from the first day, home or none.
#[test]
fn the_only_device_waits_for_no_list() {
    let mut w = World::new(&[("Phone", 31, "write")]);
    let first = w.queue().unwrap();
    // This app's own row from before it was updated says nothing of this build; another app under its key does.
    w.e.set_app("Reader", "2.0");
    w.listed(HOUR, &[Some(0)]);
    w.queue().unwrap();
    w.e.set_app("Player", "1.0");
    assert_eq!(w.queue(), Err(NOT.into()));
    assert_ne!(w.shown()["revision"], json!(first));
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

    // Suggesting shows nothing as fact: anyone may, and the yes is what waits.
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
    let Outcome::Success { value: ToolCall::Sign(pending), .. } = call(&mut w) else { panic!("refused") };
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
    from.queue().unwrap();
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
    let batches = brought.iter().map(|op| w.e.account().import_operation(op, &Default::default()).unwrap().unwrap());
    let batch = batches.into_iter().find(|batch| batch.children[0].kind == "setQueue").unwrap();
    for (tablet, taken) in [(0, false), (READS, true)] {
        w.listed(2 * IN_USE_MS, &[Some(READS), Some(tablet)]);
        let seed = w.s.f.host.fresh();
        match w.e.begin_import(SAVED, &batch, seed).unwrap() {
            Ok(action) => {
                w.finish(action).unwrap();
                assert!(taken);
            }
            Err(denial) => assert_eq!((denial.reason.as_str(), taken), (NOT, false)),
        }
        assert_eq!(w.shown()["revision"].is_string(), taken);
    }
}

/// A computer holds more than one key of a library: the program that calls with each of them is this one.
#[test]
fn the_other_keys_this_program_holds_are_no_other_app() {
    let mut w = World::new(&[("Phone", 31, "write"), ("Tablet", 32, "write")]);
    w.e.set_app("Reader", "2.0");
    let tablet = w.ids[1].clone();
    assert_eq!(w.queue(), Err(NOT.into()));
    w.e.set_own_keys([tablet]);
    w.queue().unwrap();
    // What another app said under one of them counts as ever.
    w.listed(HOUR, &[Some(READS), Some(0)]);
    w.queue().unwrap();
    w.e.set_app("Player", "1.0");
    assert_eq!(w.queue(), Err(NOT.into()));
}
