//! What a device wrote under a key the library removed, and never sent (§9.5): the device goes on with a new key, is
//! shown each such change, and writes the ones its person picks again as its own.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use colophon_core::v05::account::{Identity, Unsent, UnsentChanges};
use colophon_core::v05::encoding::canonical;
use colophon_core::v05::engine::exchange::only::SendState;
use colophon_core::v05::engine::{Engine, EngineOptions, Written};
use colophon_core::v05::write::format_date;
use colophon_core::v05::records::{HeldRecord, Level, OperationHeader};
use colophon_core::v05::suggest;
use colophon_core::v05::write::records::NamespaceDeclaration;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use support::*;

const NOW: i64 = T0 + 3 * HOUR;

/// A library with a phone and a laptop that was removed while it had changes no home got, and is let in again with a
/// new key that may do less.
struct World {
    s: Setup,
    host: Host,
    phone: Engine<MemSource>,
    phone_src: MemSource,
    phone_id: String,
    /// The laptop's files from before.
    old_src: MemSource,
    old: String,
    new: String,
    /// What it had not sent, by what it says.
    ids: BTreeMap<&'static str, String>,
    /// What the phone wrote since.
    theirs: BTreeMap<&'static str, String>,
    /// What the laptop sent before it was removed.
    sent: String,
    /// The phone's suggestion for a card that was written since.
    proposal: String,
}

fn unlock(e: &mut Engine<MemSource>, host: &Host, id: &str) {
    let steps = e.begin_unlock_epochs();
    e.finish_unlock_epochs(host.answer_epochs(id, steps)).unwrap();
}

/// The ID of the record a write made.
fn made(written: &Written) -> String {
    let record = written.stores.iter().find(|(path, _)| path.starts_with("ops/")).unwrap();
    OperationHeader::parse(&record.1).unwrap().0.id
}

fn world() -> World {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let kind = |name: &str, merge: &str, fields: Value, rules: Value| {
        let version = if rules.is_null() { 1 } else { 2 };
        let mut kind = json!({"name": name, "version": version, "merge": merge, "required": [], "maxBytes": 400, "fields": fields});
        if !rules.is_null() {
            kind["rules"] = rules;
        }
        kind
    };
    let kinds = vec![
        kind("request", "fields", json!({"text": {"type": "string"}, "basis": {"type": "id"}}), json!({"basis": "basis"})),
        kind("card", "fields", json!({"title": {"type": "string"}, "file": {"type": "string"}}), Value::Null),
        kind("log", "append", json!({"text": {"type": "string"}}), Value::Null),
    ];
    let work = NamespaceDeclaration { namespace: "work".into(), kinds: kinds.clone(), members: vec![] };
    let diary = NamespaceDeclaration { namespace: "diary".into(), kinds, members: vec![] };
    let (d, seed) = (f.d.clone(), f.host.fresh());
    let declared = f.account.begin_add_namespaces(&[work, diary], std::slice::from_ref(&d), seed).unwrap();
    run(&mut f.account, &f.host, declared);
    let all = || terms_for(&[("notes", "write"), ("work", "write"), ("diary", "write")]);
    let [phone_id, old] = [("Phone", 31), ("Laptop", 32)].map(|(label, seed)| {
        let id = f.host.identity(seed);
        admit(&mut f, &id, label, "device", all(), all());
        id
    });
    let authority = MemSource::new();
    authority.store_account(&f.account);
    let sim = SimHome::new(&f, &home, "https://home.example", f.account.now_ms());
    let mut s = Setup { f, home, sim, authority };
    let mut host = std::mem::replace(&mut s.f.host, Host::new());
    let home = s.home.clone();
    let (phone_src, old_src) = (device_source(&s), device_source(&s));
    let mut phone = member_engine(&s.f, &host, &phone_src, &phone_id, NOW);
    let mut laptop = member_engine(&s.f, &host, &old_src, &old, NOW);

    // A suggestion of the phone's that nobody answers yet.
    let children = json!({"children": [{"kind": "card", "payload": {"id": "t", "title": "Suggested"}}]});
    let asks = phone.begin_write("work", suggest::KIND, children, Level::Propose, host.fresh()).unwrap().unwrap();
    let proposal = made(&engine_finish(&mut phone, &host, &phone_src, asks));
    engine_write(&mut phone, &mut host, &phone_src, "work", "card", json!({"id": "t", "title": "Written"}));
    let asked = made(&engine_write(&mut phone, &mut host, &phone_src, "work", "request", json!({"id": "r", "text": "asked"})));
    engine_write(&mut phone, &mut host, &phone_src, "work", "card", json!({"id": "c", "title": "Card"}));
    for (e, src, at) in [(&mut phone, &phone_src, 100), (&mut laptop, &old_src, 200)] {
        let faults = sync_pass(e, src, &home, &mut s.sim, &host, NOW + at);
        assert!(faults.is_empty(), "{faults:?}");
    }

    // One more the laptop sent, which its removal keeps.
    laptop.advance(NOW + 300).unwrap();
    let sent = made(&engine_write(&mut laptop, &mut host, &old_src, "work", "log", json!({"text": "sent"})));
    let faults = sync_pass(&mut laptop, &old_src, &home, &mut s.sim, &host, NOW + 300);
    assert!(faults.is_empty(), "{faults:?}");

    // Offline from here. The phone has a change of its own by then, which the laptop never sees.
    phone.advance(NOW + 500).unwrap();
    let crossed = made(&engine_write(&mut phone, &mut host, &phone_src, "work", "card", json!({"id": "x", "title": "Crossed"})));
    laptop.advance(NOW + 1_000).unwrap();
    let mut ids = BTreeMap::new();
    let mut write = |name: &'static str, ns: &str, kind: &str, payload: Value| {
        let id = made(&engine_write(&mut laptop, &mut host, &old_src, ns, kind, payload));
        ids.insert(name, id.clone());
        id
    };
    write("title", "work", "card", json!({"id": "c", "title": "My card"}));
    let over = write("over", "work", "request", json!({"id": "r", "text": "over", "basis": asked}));
    write("over again", "work", "request", json!({"id": "r", "text": "over again", "basis": over}));
    let first = write("first", "work", "request", json!({"id": "q", "text": "first"}));
    write("second", "work", "request", json!({"id": "q", "text": "second", "basis": first}));
    write("log", "work", "log", json!({"text": "a line"}));
    write("crossed", "work", "card", json!({"id": "x", "title": "Mine, later"}));
    write("answered", "work", "card", json!({"id": "t", "title": "Mine"}));
    write("notebook", "notes", "createNotebook", json!({"id": "n", "title": "Mine"}));
    write("diary", "diary", "log", json!({"text": "secret"}));
    let children = json!({"children": [{"kind": "request", "payload": {"id": "s", "text": "suggested"}}]});
    let asks = laptop.begin_write("work", suggest::KIND, children, Level::Propose, host.fresh()).unwrap().unwrap();
    ids.insert("suggestion", made(&engine_finish(&mut laptop, &host, &old_src, asks)));
    let had: BTreeSet<String> = old_src.listing().into_iter().collect();
    let digest = engine_blob(&mut laptop, &mut host, &old_src, "work", "text/plain", b"a picture", "f", false).digest;
    let file = old_src.listing().into_iter().find(|p| p.starts_with("ops/") && !had.contains(p)).unwrap();
    ids.insert("file", OperationHeader::parse(&old_src.get(&file).unwrap()).unwrap().0.id);
    let with = made(&engine_write(&mut laptop, &mut host, &old_src, "work", "card", json!({"id": "p", "title": "With", "file": digest})));
    ids.insert("card", with);

    // The owner removes it and lets it in again, and the phone writes on two of the same records.
    let owner_src = device_source(&s);
    let mut owner = controller_engine(&s.f, &host, &owner_src, &d, NOW + 2_000);
    sync_pass(&mut owner, &owner_src, &home, &mut s.sim, &host, NOW + 2_000);
    let removal = owner.account().begin_end_member(&old, std::slice::from_ref(&d)).unwrap();
    engine_finish(&mut owner, &host, &owner_src, removal);
    owner.advance(NOW + 3_000).unwrap();
    let new = host.identity(33);
    let terms = terms_for(&[("notes", "read"), ("work", "write")]);
    let request = request_for(&s.f, &host, &new, "Laptop", "device", terms.clone(), NOW + 3_000);
    let seen = paired_on(owner.account(), &request);
    let entry = owner.account().begin_approve(&request.raw, terms, &[d], host.fresh(), seen).unwrap();
    engine_finish(&mut owner, &host, &owner_src, entry);
    let faults = sync_pass(&mut owner, &owner_src, &home, &mut s.sim, &host, NOW + 3_500);
    assert!(faults.is_empty(), "{faults:?}");
    sync_pass(&mut phone, &phone_src, &home, &mut s.sim, &host, NOW + 4_000);
    unlock(&mut phone, &host, &phone_id);
    let mut theirs = BTreeMap::from([("crossed", crossed)]);
    for (name, kind, payload) in [
        ("title", "card", json!({"id": "c", "title": "Their card"})),
        ("over", "request", json!({"id": "r", "text": "theirs", "basis": asked})),
    ] {
        theirs.insert(name, made(&engine_write(&mut phone, &mut host, &phone_src, "work", kind, payload)));
    }
    let faults = sync_pass(&mut phone, &phone_src, &home, &mut s.sim, &host, NOW + 4_500);
    assert!(faults.is_empty(), "{faults:?}");
    World { s, host, phone, phone_src, phone_id, old_src, old, new, ids, theirs, sent, proposal }
}

impl World {
    /// The device with its new key, `in_place`: on the files it had, or on new ones with the earlier records set aside.
    fn laptop(&mut self, in_place: bool) -> (Engine<MemSource>, MemSource, Vec<HeldRecord>, BTreeSet<String>) {
        let src = if in_place { self.old_src.clone() } else { device_source(&self.s) };
        let mut e = member_engine(&self.s.f, &self.host, &src, &self.new, NOW + 5_000);
        self.sync(&mut e, &src, NOW + 5_000);
        let (mut apart, mut files) = (Vec::new(), BTreeSet::new());
        if !in_place {
            for path in self.old_src.listing() {
                if path.starts_with("ops/") {
                    apart.push(HeldRecord { bytes: self.old_src.get(&path).unwrap(), path });
                } else if path.starts_with("blobs/") {
                    files.insert(path);
                }
            }
        }
        (e, src, apart, files)
    }

    fn sync(&mut self, e: &mut Engine<MemSource>, src: &MemSource, at: i64) {
        let id = self.new.clone();
        // The first pass has no key yet to read a position with.
        for _ in 0..2 {
            sync_pass(e, src, &self.s.home, &mut self.s.sim, &self.host, at);
            unlock(e, &self.host, &id);
        }
        let faults = sync_pass(e, src, &self.s.home, &mut self.s.sim, &self.host, at);
        assert!(faults.is_empty(), "{faults:?}");
    }

    fn sent_by(&self, member: &str) -> usize {
        self.s.sim.files.keys().filter(|p| p.starts_with(&format!("ops/{member}/"))).count()
    }

    /// A record of the phone's at the home, so far above all the home has that only what the old key left puts it within the
    /// bound on clocks. Its path, and the highest clock of the rest.
    fn rests_on_the_old_key(&mut self) -> (String, u64) {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let read = |path: &String| OperationHeader::parse(&self.old_src.get(path).unwrap()).unwrap().0;
        let in_work = |p: &&String| p.starts_with("ops/") && p.contains("/work/");
        let clock = |p: &String| p.split('/').nth(3).unwrap()[..12].parse::<u64>().unwrap();
        let top = self.s.sim.files.keys().filter(in_work).map(clock).max().unwrap();
        let seq = self.old_src.listing().iter().filter(in_work).map(read).find(|h| h.id == self.sent).unwrap().authority;
        let (id, far) = ("f".repeat(32), top + 1_025);
        let body = canonical(&json!({
            "protocol": "colophon/operation/5", "account": self.s.f.account.id().as_str(), "namespace": "work", "author": self.phone_id,
            "epoch": 1, "id": id, "clock": far, "authority": seq, "created": format_date(NOW + 4_600), "level": "write",
            "previous": null, "nonce": STANDARD.encode([0; 12]), "ciphertext": STANDARD.encode([0; 16]),
        })).unwrap();
        let signed = json!({"body": STANDARD.encode(&body), "signature": STANDARD.encode(self.host.ids[&self.phone_id].sign(&body))});
        let path = format!("ops/{}/work/{far:012}-{id}.json", self.phone_id);
        self.s.sim.files.insert(path.clone(), canonical(&signed).unwrap());
        self.s.sim.log.push(path.clone());
        (path, top)
    }
}

fn names(ids: &BTreeMap<&'static str, String>, found: &UnsentChanges) -> Vec<&'static str> {
    let name = |id: &String| *ids.iter().find(|(_, had)| *had == id).unwrap().0;
    found.changes.iter().map(|c| name(&c.id)).collect()
}

/// The texts the section `work` shows, by who wrote them.
fn shown(e: &Engine<MemSource>, by: &str) -> Vec<Value> {
    let view = serde_json::to_value(e.view("work").unwrap()).unwrap()["value"]["admitted"].clone();
    view.as_array().unwrap().iter().filter(|o| o["author"] == by && !o["kind"].as_str().unwrap().starts_with("colophon."))
        .map(|o| o["payload"].clone()).collect()
}

#[test]
fn a_removed_device_writes_again_what_its_person_picks() {
    for in_place in [false, true] {
        let mut w = world();
        let (before, old) = (w.sent_by(&w.old), w.old.clone());
        let (mut e, src, apart, files) = w.laptop(in_place);
        assert_eq!(w.sent_by(&old), before, "{in_place}: nothing it wrote under the old key goes to a home");
        assert_eq!(shown(&e, &old), [json!({"text": "sent"})], "{in_place}");

        let earlier = [old.clone()];
        let mut again: BTreeMap<String, String> = BTreeMap::new();
        fn of<'a>(earlier: &'a [String], apart: &'a [HeldRecord], again: &'a BTreeMap<String, String>) -> Unsent<'a> {
            Unsent { earlier, apart, again }
        }
        // Only a key the device noted as its own counts.
        let nobody = Unsent { earlier: &[], ..of(&earlier, &apart, &again) };
        assert_eq!(e.unsent_changes(nobody, &files).unwrap(), UnsentChanges::default());
        let other = [w.phone_id.clone(), w.new.clone()];
        assert_eq!(e.unsent_changes(Unsent { earlier: &other, ..of(&earlier, &apart, &again) }, &files).unwrap(), UnsentChanges::default());

        let found = e.unsent_changes(of(&earlier, &apart, &again), &files).unwrap();
        let order = ["title", "over", "over again", "first", "second", "log", "crossed", "answered", "suggestion", "file", "card"];
        let listed = names(&w.ids, &found);
        assert_eq!(listed.iter().filter(|n| **n != "notebook").copied().collect::<Vec<_>>(), order, "{in_place}");
        assert_eq!(found.unreadable, BTreeMap::from([("diary".to_owned(), 1)]), "{in_place}: the new key may not read it");
        let get = |name: &str| found.changes.iter().find(|c| c.id == w.ids[name]).unwrap().clone();
        for change in &found.changes {
            let code = change.refused.as_ref().map(|r| r.code.as_str());
            assert_eq!(code, (change.id == w.ids["notebook"]).then_some("notAllowed"), "{in_place}: {change:?}");
            assert_eq!(change.suggestion, change.id == w.ids["suggestion"]);
        }
        // What each goes over, and what has to go first.
        for name in ["title", "over", "over again", "crossed"] {
            let (newer, theirs) = (get(name).newer.unwrap(), &w.theirs[if name == "over again" { "over" } else { name }]);
            assert_eq!((&newer.operation, &newer.author), (theirs, &w.phone_id), "{in_place}: {name}");
            assert_eq!(newer.author_label, "Phone");
        }
        assert_eq!(json!(get("title").newer.unwrap().replaces), json!({"title": "Their card"}));
        assert_eq!(json!(get("over again").newer.unwrap().replaces), json!({"text": "theirs"}));
        assert_eq!(json!(get("crossed").newer.unwrap().replaces), json!({"title": "Crossed"}), "{in_place}: written first, unseen");
        for name in ["first", "second", "log", "answered", "suggestion", "file", "card"] {
            assert_eq!(get(name).newer, None, "{in_place}: {name}");
        }
        assert_eq!(get("second").needs, [w.ids["first"].clone()], "{in_place}");
        assert_eq!(get("card").needs, [w.ids["file"].clone()], "{in_place}");
        assert!(get("over again").needs.is_empty(), "{in_place}: it goes over what stands now");

        // The chunks of a picked file are copied over first.
        for path in &files {
            src.put(path, w.old_src.get(path).unwrap());
        }
        e.refresh(src.listing()).unwrap();
        e.advance(NOW + 6_000).unwrap();
        // The person was told of nothing newer: a yes to that is no yes to go over it.
        let blind = BTreeMap::from([(w.ids["title"].clone(), None), (w.ids["second"].clone(), None)]);
        let step = e.begin_unsent(of(&earlier, &apart, &again), &blind, w.host.fresh()).unwrap();
        assert!(step.next.is_none());
        let codes: Vec<_> = step.refused.iter().map(|(id, why)| (id.clone(), why.code.as_str())).collect();
        assert_eq!(codes, [(w.ids["title"].clone(), "newer"), (w.ids["second"].clone(), "needs")], "{in_place}");

        // Everything but what goes over the phone's words, with the one title.
        let picks = ["title", "first", "second", "log", "suggestion", "file", "card", "notebook"];
        let picked: BTreeMap<String, Option<String>> =
            picks.iter().map(|n| (w.ids[n].clone(), get(n).newer.map(|newer| newer.mark))).collect();
        let mut written = Vec::new();
        for round in 0.. {
            // The app stops at any point: after it noted the new ID, or after it stored the write.
            if round % 3 == 0 {
                e = member_engine(&w.s.f, &w.host, &src, &w.new, NOW + 6_000 + round);
                unlock(&mut e, &w.host, &w.new);
            }
            let step = e.begin_unsent(of(&earlier, &apart, &again), &picked, w.host.fresh()).unwrap();
            let Some(action) = step.next else {
                assert_eq!(step.refused.iter().map(|(id, why)| (id, why.code.as_str())).collect::<Vec<_>>(),
                    [(&w.ids["notebook"], "notAllowed")], "{in_place}");
                break;
            };
            let (id, new) = *action.info().again.clone().unwrap();
            again.insert(id.clone(), new.clone());
            if round % 2 == 0 {
                continue;
            }
            let done = engine_finish(&mut e, &w.host, &src, action);
            assert_eq!(made(&done), new, "{in_place}: the ID that was noted");
            written.push(id);
            assert!(round < 40);
        }
        let picked: Vec<_> = order.iter().filter(|n| picks.contains(n)).map(|n| w.ids[n].clone()).collect();
        assert_eq!(written, picked, "{in_place}: each once, in their old order");
        let left = e.unsent_changes(of(&earlier, &apart, &again), &files).unwrap();
        let mut rest = names(&w.ids, &left);
        rest.retain(|n| *n != "notebook");
        assert_eq!(rest, ["over", "over again", "crossed", "answered"], "{in_place}: what was not picked stays");
        // A note is one of what this device wrote: another's record under it leaves the change in the list.
        let mut wrong = again.clone();
        wrong.insert(w.ids["over"].clone(), w.theirs["over"].clone());
        assert_eq!(e.unsent_changes(of(&earlier, &apart, &wrong), &files).unwrap(), left, "{in_place}");

        // Another device has them as this one's, dated today.
        let (home, new) = (w.s.home.clone(), w.new.clone());
        let faults = sync_pass(&mut e, &src, &home, &mut w.s.sim, &w.host, NOW + 7_000);
        assert!(faults.is_empty(), "{in_place}: {faults:?}");
        let phone_src = w.phone_src.clone();
        let faults = sync_pass(&mut w.phone, &phone_src, &home, &mut w.s.sim, &w.host, NOW + 8_000);
        assert!(faults.is_empty(), "{in_place}: {faults:?}");
        assert_eq!(w.sent_by(&old), before, "{in_place}: still nothing");
        let theirs = shown(&w.phone, &new);
        let texts: Vec<_> = theirs.iter().map(|p| p.get("text").or(p.get("title")).unwrap().clone()).collect();
        assert_eq!(texts, ["My card", "first", "second", "a line", "With"], "{in_place}");
        assert_eq!(theirs[2]["basis"], json!(again[&w.ids["first"]]), "{in_place}: it names the new one");
        let view = serde_json::to_value(w.phone.view("work").unwrap()).unwrap()["value"]["admitted"].clone();
        let dates = view.as_array().unwrap().iter().filter(|o| o["author"] == json!(new)).map(|o| o["created"].as_str().unwrap().to_owned());
        assert!(dates.into_iter().all(|d| colophon_core::v05::encoding::parse_date(&d).unwrap() >= NOW + 6_000), "{in_place}");
    }
}

/// Someone writes on the record between the question and the write: the yes was to go over what was shown.
#[test]
fn a_yes_goes_over_only_what_was_shown() {
    let mut w = world();
    let (mut e, src, apart, files) = w.laptop(false);
    let (earlier, again) = ([w.old.clone()], BTreeMap::new());
    let of = Unsent { earlier: &earlier, apart: &apart, again: &again };
    let found = e.unsent_changes(of, &files).unwrap();
    let title = found.changes.iter().find(|c| c.id == w.ids["title"]).unwrap();
    let picked = BTreeMap::from([(title.id.clone(), Some(title.newer.clone().unwrap().mark))]);

    let (home, phone_src) = (w.s.home.clone(), w.phone_src.clone());
    let later = engine_write(&mut w.phone, &mut w.host, &phone_src, "work", "card", json!({"id": "c", "title": "Later"}));
    sync_pass(&mut w.phone, &phone_src, &home, &mut w.s.sim, &w.host, NOW + 6_000);
    w.sync(&mut e, &src, NOW + 6_500);
    let step = e.begin_unsent(of, &picked, w.host.fresh()).unwrap();
    assert!(step.next.is_none());
    assert_eq!(step.refused.iter().map(|(_, why)| (why.code.as_str(), why.detail.clone())).collect::<Vec<_>>(), [("newer", made(&later))]);
    let found = e.unsent_changes(of, &files).unwrap();
    let title = found.changes.iter().find(|c| c.id == w.ids["title"]).unwrap();
    assert_eq!(title.newer.as_ref().unwrap().operation, made(&later), "asked again, it shows that one");
}

/// A suggestion that was made before all the laptop had seen, and said yes to after it was removed, is news to it.
#[test]
fn an_older_suggestion_accepted_since_is_newer() {
    let mut w = world();
    let (home, phone_src) = (w.s.home.clone(), w.phone_src.clone());
    let yes = w.phone.account().begin_resolution("work", true, std::slice::from_ref(&w.proposal), w.host.fresh()).unwrap();
    engine_finish(&mut w.phone, &w.host, &phone_src, yes);
    let faults = sync_pass(&mut w.phone, &phone_src, &home, &mut w.s.sim, &w.host, NOW + 4_700);
    assert!(faults.is_empty(), "{faults:?}");
    for in_place in [false, true] {
        let (mut e, _, apart, files) = w.laptop(in_place);
        let (earlier, again) = ([w.old.clone()], BTreeMap::new());
        let found = e.unsent_changes(Unsent { earlier: &earlier, apart: &apart, again: &again }, &files).unwrap();
        let newer = found.changes.iter().find(|c| c.id == w.ids["answered"]).unwrap().newer.clone().unwrap();
        assert_eq!(newer.operation, suggest::child_id(&w.proposal, 0), "{in_place}");
        assert_eq!(json!(newer.replaces), json!({"title": "Suggested"}), "{in_place}");
    }
}

/// Only what never left this device is its to bring back.
#[test]
fn what_got_to_a_home_is_not_listed_as_unsent() {
    for in_place in [false, true] {
        let mut w = world();
        // Someone with a copy of the old key sent one, and the removal kept none of it.
        let path = |id: &str| w.old_src.listing().into_iter().find(|p| {
            p.starts_with("ops/") && OperationHeader::parse(&w.old_src.get(p).unwrap()).unwrap().0.id == id
        }).unwrap();
        let (log, sent) = (path(&w.ids["log"]), path(&w.sent));
        w.s.sim.files.insert(log.clone(), w.old_src.get(&log).unwrap());
        w.s.sim.log.push(log);
        // And one the removal kept is served one by one no more.
        w.s.sim.files.remove(&sent);
        w.s.sim.log.retain(|p| *p != sent);
        let (mut e, _, apart, files) = w.laptop(in_place);
        let (earlier, again) = ([w.old.clone()], BTreeMap::new());
        let found = e.unsent_changes(Unsent { earlier: &earlier, apart: &apart, again: &again }, &files).unwrap();
        assert!(found.changes.iter().all(|c| c.id != w.ids["log"] && c.id != w.sent), "{in_place}");
        assert_eq!(found.unsettled, BTreeMap::from([("work".to_owned(), 1)]), "{in_place}");
    }
}

/// While the library still lets the earlier key in, what it never sent is only counted: whoever has that key may send it.
#[test]
fn what_waits_on_a_key_that_is_let_in_is_counted() {
    let mut w = world();
    let home = w.s.home.clone();
    let (src, apart) = (w.phone_src.clone(), Vec::new());
    let mut lost = member_engine(&w.s.f, &w.host, &src, &w.phone_id, NOW + 4_600);
    unlock(&mut lost, &w.host, &w.phone_id);
    let faults = sync_pass(&mut lost, &src, &home, &mut w.s.sim, &w.host, NOW + 4_600);
    assert!(faults.is_empty(), "{faults:?}");
    let before = w.sent_by(&w.phone_id);
    let mut paths = Vec::new();
    for text in ["one", "two"] {
        let written = engine_write(&mut lost, &mut w.host, &src, "work", "log", json!({"text": text}));
        paths.extend(written.stores.iter().filter(|(path, _)| path.starts_with("ops/")).cloned());
    }
    // One in a section the new key may not read: no home tells it what is there.
    engine_write(&mut lost, &mut w.host, &src, "diary", "log", json!({"text": "secret"}));
    // And one that has no effect wherever it goes.
    let (no_use, _) = w.rests_on_the_old_key();
    src.put(&no_use, w.s.sim.files.remove(&no_use).unwrap());
    w.s.sim.log.retain(|path| *path != no_use);

    let (earlier, again) = ([w.phone_id.clone(), w.old.clone()], BTreeMap::new());
    let ask = |e: &mut Engine<MemSource>, apart: &[HeldRecord]| {
        e.unsent_changes(Unsent { earlier: &earlier, apart, again: &again }, &BTreeSet::new()).unwrap()
    };
    // On the same files with a new key, first before any home answered.
    let mut e = member_engine(&w.s.f, &w.host, &src, &w.new, NOW + 5_000);
    assert_eq!(ask(&mut e, &apart).waiting, BTreeMap::new());
    w.sync(&mut e, &src, NOW + 5_000);
    let found = ask(&mut e, &apart);
    assert_eq!(found.waiting, BTreeMap::from([(w.phone_id.clone(), 2)]));
    assert!(found.changes.is_empty(), "{:?}", found.changes);
    assert_eq!(w.sent_by(&w.phone_id), before);
    assert!(e.record_verdict(&no_use).unwrap().starts_with("refused:"));

    // Kept in another folder, they count the same. A key nobody noted counts for nothing.
    let (mut other, _, _, _) = w.laptop(false);
    let kept: Vec<_> = paths.iter().map(|(path, bytes)| HeldRecord { path: path.clone(), bytes: bytes.clone() }).collect();
    assert_eq!(ask(&mut other, &kept).waiting, BTreeMap::from([(w.phone_id.clone(), 2)]));
    assert_eq!(ask(&mut e, &kept).waiting, BTreeMap::from([(w.phone_id.clone(), 2)]), "one that lies in both places counts once");
    let mut changed = kept.clone();
    let mut envelope: Value = serde_json::from_slice(&changed[0].bytes).unwrap();
    let mut signature = envelope["signature"].as_str().unwrap().to_owned();
    signature.replace_range(0..1, if signature.starts_with('A') { "B" } else { "A" });
    envelope["signature"] = signature.into();
    changed[0].bytes = canonical(&envelope).unwrap();
    assert_eq!(ask(&mut other, &changed).waiting, BTreeMap::from([(w.phone_id.clone(), 1)]), "that key didn't sign it so");
    let nobody = Unsent { earlier: &[], apart: &kept, again: &again };
    assert_eq!(other.unsent_changes(nobody, &BTreeSet::new()).unwrap(), UnsentChanges::default());

    // Whoever has the key sent one of them.
    let (path, bytes) = paths[0].clone();
    w.s.sim.files.insert(path.clone(), bytes);
    w.s.sim.log.push(path);
    w.sync(&mut e, &src, NOW + 6_000);
    assert_eq!(ask(&mut e, &apart).waiting, BTreeMap::from([(w.phone_id.clone(), 1)]));
}

/// The device signs changes with a key of the library too, on the files it has, and that session hands in all it holds. It
/// sends nothing that an earlier key left, nor of anyone's who is out before the host said which keys those were.
#[test]
fn a_library_key_on_the_device_sends_nothing_unasked() {
    for noted in [None, Some(true), Some(false)] {
        let mut w = world();
        let (path, _) = w.rests_on_the_old_key();
        let (before, old, home) = (w.sent_by(&w.old), w.old.clone(), w.s.home.clone());
        let (mut e, src, apart, files) = w.laptop(true);
        let (earlier, again) = ([old.clone()], BTreeMap::new());
        let of = Unsent { earlier: &earlier, apart: &apart, again: &again };
        let listed = e.unsent_changes(of, &files).unwrap();
        assert_eq!((listed.changes.len(), w.sent_by(&old)), (12, before));

        let d = w.s.f.d.clone();
        let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW + 6_000);
        match noted {
            None => {}
            Some(true) => owner.keep_unsent_of([old.clone()]),
            Some(false) => owner.keep_unsent_of([]),
        }
        for step in 0..2 {
            let at = NOW + 6_000 + step * 1_000;
            owner.advance(at).unwrap();
            let faults = sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, at);
            assert!(faults.is_empty(), "{noted:?} {faults:?}");
            if step == 0 {
                let removal = owner.account().begin_end_member(&w.phone_id, std::slice::from_ref(&d)).unwrap();
                engine_finish(&mut owner, &w.host, &src, removal);
            }
        }
        if noted == Some(false) {
            // Someone else's, as far as this device knows: a library that lived in a folder reaches its home whole.
            assert_eq!(w.sent_by(&old), before + 13);
            continue;
        }
        assert_eq!(w.sent_by(&old), before, "{noted:?}");
        // Their clocks count there as ever: what rests on them isn't out of bounds when a change of law lists what stays.
        // (This one has no payload.)
        assert_eq!(owner.record_verdict(&path).unwrap(), "refused:invalidPayload");

        // They can still be picked, and then go.
        e.advance(NOW + 8_000).unwrap();
        e.refresh(src.listing()).unwrap();
        w.sync(&mut e, &src, NOW + 8_000);
        let left = e.unsent_changes(of, &files).unwrap();
        assert_eq!((left.changes.len(), &left.unsettled), (12, &listed.unsettled), "{noted:?}");
        let log = left.changes.iter().find(|c| c.id == w.ids["log"]).unwrap();
        let picked = BTreeMap::from([(log.id.clone(), None)]);
        let write = e.begin_unsent(of, &picked, w.host.fresh()).unwrap().next.unwrap();
        engine_finish(&mut e, &w.host, &src, write);
        w.sync(&mut e, &src, NOW + 9_000);
        assert_eq!(shown(&e, &w.new), [json!({"text": "a line"})]);
        assert!(w.sent_by(&w.new) > 0);
    }
}

/// Someone's own record that only what the old key left puts within the bound on clocks, and which can be read: the
/// device ends its writer with the library's key. The removal keeps that record, as the owner's session judges it, nothing of
/// the old key goes, and the others see it once the clocks have caught up.
#[test]
fn a_removal_keeps_what_rests_on_a_held_record() {
    let mut w = world();
    let clock = |p: &String| p.split('/').nth(3).unwrap()[..12].parse::<u64>().unwrap();
    let in_work = |p: &&String| p.starts_with("ops/") && p.contains("/work/");
    let top = w.s.sim.files.keys().filter(in_work).map(clock).max().unwrap();
    // The phone had the laptop's files from a shared folder, before it knew of the removal, and wrote on for long.
    let sent = w.old_src.listing().into_iter().find(|p| p.contains(&w.sent)).unwrap();
    let known = OperationHeader::parse(&w.old_src.get(&sent).unwrap()).unwrap().0.authority;
    let folder = MemSource::new();
    for path in w.old_src.listing() {
        let entry = path.strip_prefix("authority/").and_then(|p| p[..8].parse::<u64>().ok());
        if entry.is_none_or(|seq| seq <= known) {
            folder.put(&path, w.old_src.get(&path).unwrap());
        }
    }
    let mut far = member_engine(&w.s.f, &w.host, &folder, &w.phone_id, NOW + 4_600);
    unlock(&mut far, &w.host, &w.phone_id);
    let path = loop {
        let id = made(&engine_write(&mut far, &mut w.host, &folder, "work", "log", json!({"text": "far"})));
        let path = folder.listing().into_iter().find(|p| p.contains(&id)).unwrap();
        if clock(&path) > top + 1_024 {
            break path;
        }
    };
    w.s.sim.files.insert(path.clone(), folder.get(&path).unwrap());
    w.s.sim.log.push(path.clone());

    let (before, old, home) = (w.sent_by(&w.old), w.old.clone(), w.s.home.clone());
    let (mut e, src, apart, files) = w.laptop(true);
    assert_eq!(e.record_verdict(&path).unwrap(), "refused:clockJump");
    let d = w.s.f.d.clone();
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW + 6_000);
    owner.keep_unsent_of([old.clone()]);
    let faults = sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 6_000);
    assert!(faults.is_empty(), "{faults:?}");
    let judged = owner.record_verdict(&path).unwrap();
    let removal = owner.account().begin_end_member(&w.phone_id, std::slice::from_ref(&d)).unwrap();
    engine_finish(&mut owner, &w.host, &src, removal);
    owner.advance(NOW + 7_000).unwrap();
    let faults = sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 7_000);
    assert!(faults.is_empty(), "{faults:?}");
    assert_eq!((judged.as_str(), w.sent_by(&old)), ("admitted", before));

    e.advance(NOW + 8_000).unwrap();
    e.refresh(src.listing()).unwrap();
    w.sync(&mut e, &src, NOW + 8_000);
    let phone = w.phone_id.clone();
    let seen = |e: &Engine<MemSource>| shown(e, &phone).contains(&json!({"text": "far"}));
    assert_eq!((e.record_verdict(&path).unwrap().as_str(), seen(&e)), ("refused:clockJump", false));
    let (earlier, again) = ([old.clone()], BTreeMap::new());
    let of = Unsent { earlier: &earlier, apart: &apart, again: &again };
    assert_eq!(e.unsent_changes(of, &files).unwrap().changes.len(), 12);
    for _ in 0..2 {
        engine_write(&mut e, &mut w.host, &src, "work", "log", json!({"text": "new"}));
    }
    w.sync(&mut e, &src, NOW + 9_000);
    assert_eq!((e.record_verdict(&path).unwrap().as_str(), seen(&e)), ("admitted", true));
}

/// A record that was changed in the folder, or lies at a path that isn't its own, is not this device's word.
#[test]
fn a_record_that_was_tampered_with_is_not_listed() {
    let mut w = world();
    let (mut e, _, mut apart, files) = w.laptop(false);
    let (earlier, again) = ([w.old.clone()], BTreeMap::new());
    let whole = e.unsent_changes(Unsent { earlier: &earlier, apart: &apart, again: &again }, &files).unwrap();
    for record in &mut apart {
        let mut envelope: Value = serde_json::from_slice(&record.bytes).unwrap();
        let mut signature = envelope["signature"].as_str().unwrap().to_owned();
        signature.replace_range(0..1, if signature.starts_with('A') { "B" } else { "A" });
        envelope["signature"] = signature.into();
        record.bytes = colophon_core::v05::encoding::canonical(&envelope).unwrap();
    }
    let of = Unsent { earlier: &earlier, apart: &apart, again: &again };
    assert!(!whole.changes.is_empty());
    assert_eq!(e.unsent_changes(of, &files).unwrap(), UnsentChanges::default());
    let (mut e, _, mut apart, _) = w.laptop(false);
    for record in &mut apart {
        record.path = record.path.replace("/work/", "/notes/");
    }
    let of = Unsent { earlier: &earlier, apart: &apart, again: &again };
    let found = e.unsent_changes(of, &files).unwrap();
    assert!(found.changes.iter().all(|c| c.namespace != "work"), "{:?}", found.changes);
    // A file that isn't whole can't be written, nor what names it.
    let (mut e, _, apart, _) = w.laptop(false);
    let of = Unsent { earlier: &earlier, apart: &apart, again: &again };
    let found = e.unsent_changes(of, &BTreeSet::new()).unwrap();
    let code = |name: &str| found.changes.iter().find(|c| c.id == w.ids[name]).unwrap().refused.clone().unwrap().code;
    assert_eq!((code("file"), code("card")), ("fileMissing".into(), "needs".into()));
}

/// Someone's record lies far above all the home has. Only by what this device's old key never sent would it be within
/// the bound on clocks, and nobody else has that: so it counts here no more than for the others, what this device writes
/// next is measured from what they have too, and nothing of the old key goes out.
#[test]
fn what_an_old_key_never_sent_moves_no_clock() {
    let mut w = world();
    let (path, top) = w.rests_on_the_old_key();
    let clock = |p: &String| p.split('/').nth(3).unwrap()[..12].parse::<u64>().unwrap();
    let (before, old) = (w.sent_by(&w.old), w.old.clone());
    let (mut e, src, apart, files) = w.laptop(true);
    let (earlier, again) = ([old.clone()], BTreeMap::new());
    let of = Unsent { earlier: &earlier, apart: &apart, again: &again };
    let listed = e.unsent_changes(of, &files).unwrap();
    assert_eq!((listed.changes.len(), listed.unsettled.len()), (12, 0));
    assert_eq!(w.sent_by(&old), before, "what others wrote moves nothing out");
    assert_eq!(e.record_verdict(&path).unwrap(), "refused:clockJump");

    e.advance(NOW + 6_000).unwrap();
    let mine = made(&engine_write(&mut e, &mut w.host, &src, "work", "log", json!({"text": "new"})));
    // Sent alone, it says of no record of the old key that it can't go without it.
    let home = w.s.home.clone();
    e.exchange_only(&home, std::slice::from_ref(&mine)).unwrap();
    w.sync(&mut e, &src, NOW + 6_000);
    assert_eq!(e.exchange_only_sent(&home)[0].state, SendState::Sent, "{:?}", e.exchange_only_sent(&home));
    e.exchange_everything(&home).unwrap();
    assert_eq!(w.sent_by(&old), before, "nor does what this device writes");
    // One above what the home had: from there the other's is within the bound, for everyone.
    assert!(w.s.sim.files.keys().any(|p| p.contains(&mine) && clock(p) == top + 1));
    let names_of = |e: &mut Engine<MemSource>| {
        let found = e.unsent_changes(of, &files).unwrap();
        (found.changes.iter().map(|c| c.id.clone()).collect::<Vec<_>>(), found.unsettled)
    };
    let all: Vec<_> = listed.changes.iter().map(|c| c.id.clone()).collect();
    assert_eq!(names_of(&mut e), (all.clone(), BTreeMap::new()));
    // Also after the app was closed, with what it saved and without, and before it reaches a home again.
    let saved = e.save([3; 32]).unwrap();
    let mut last = mine.clone();
    for saved in [Some(&saved), None] {
        let options = EngineOptions::new(w.s.f.account.id().as_str(), DEVICE_KEY).with_modules(data_modules::registry());
        e = Engine::open(src.clone(), src.listing(), Identity::Member(w.new.clone()), options, saved, NOW + 7_000).unwrap();
        unlock(&mut e, &w.host, &w.new);
        e.account().verify_derivation().unwrap();
        assert_eq!(names_of(&mut e).0.len() + names_of(&mut e).1.values().sum::<u64>() as usize, all.len());
        last = made(&engine_write(&mut e, &mut w.host, &src, "work", "log", json!({"text": "later"})));
        w.sync(&mut e, &src, NOW + 7_000);
        assert_eq!((w.sent_by(&old), names_of(&mut e)), (before, (all.clone(), BTreeMap::new())));
    }

    // And what it wrote has effect for the others, which have nothing else of the old key.
    let phone_src = w.phone_src.clone();
    let home = w.s.home.clone();
    let faults = sync_pass(&mut w.phone, &phone_src, &home, &mut w.s.sim, &w.host, NOW + 8_000);
    assert!(faults.is_empty(), "{faults:?}");
    assert_eq!(shown(&w.phone, &w.new), ["new", "later", "later"].map(|text| json!({"text": text})));
    assert!([mine, last].iter().all(|id| w.phone_src.listing().iter().any(|p| p.contains(id))));
}
