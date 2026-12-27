//! A pass that sends the home only the records it is given: what goes, what keeps one here, and what is said of each.
#![allow(clippy::unwrap_used, clippy::too_many_arguments)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use colophon_core::v05::encoding::digest;
use colophon_core::v05::engine::exchange::only::{RecordSend, SendState};
use colophon_core::v05::engine::exchange::{Fault, Method, Request, Response, Step};
use colophon_core::v05::engine::Engine;
use colophon_core::v05::records::OperationHeader;
use serde_json::{json, Value};
use support::*;

const POD: &str = "listening.podcasts";
const SAVED: &str = "reading.saved";
const NOW: i64 = T0 + 3 * HOUR;

/// The home, with every upload written down, and answers of its own for some.
struct Watched<'a> {
    sim: &'a mut SimHome,
    sent: Vec<String>,
    /// For the upload of a record with this ID: the answer instead of taking it.
    instead: Vec<(String, Response)>,
    /// For the upload of a record with this ID: takes it, and answers this.
    after: Vec<(String, Response)>,
}
impl Wire for Watched<'_> {
    fn call(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response {
        if req.method != Method::Get && !req.url.ends_with("/records/batch") {
            self.sent.push(format!("{} {}", req.method.as_str(), req.url.strip_prefix("https://home.example").unwrap()));
        }
        let of = |all: &[(String, Response)]| all.iter().find(|(id, _)| req.method == Method::Put && req.url.contains(id.as_str())).map(|(_, r)| r.clone());
        if let Some(answer) = of(&self.instead) {
            return answer;
        }
        let answer = self.sim.call(host, req, now_ms);
        of(&self.after).unwrap_or(answer)
    }
}

struct World {
    s: Setup,
    host: Host,
    phone: String,
    tablet: String,
    src: MemSource,
    e: Engine<MemSource>,
}
/// A phone and a tablet that write in two sections. The home has what the phone wrote first in each.
fn world() -> (World, [String; 2]) {
    let mut f = create(&[POD, SAVED]);
    let home = appoint_home(&mut f);
    let ids = [41, 42].map(|n| f.host.identity(n));
    for id in &ids {
        let terms = terms_for(&[(POD, "write"), (SAVED, "write")]);
        admit(&mut f, id, "Device", "device", terms.clone(), terms);
    }
    let authority = MemSource::new();
    authority.store_account(&f.account);
    let sim = SimHome::new(&f, &home, "https://home.example", f.account.now_ms());
    let mut s = Setup { f, home, sim, authority };
    let src = device_source(&s);
    let e = member_engine(&s.f, &s.f.host, &src, &ids[0], NOW);
    let host = std::mem::replace(&mut s.f.host, Host::new());
    let [phone, tablet] = ids;
    let mut w = World { s, host, phone, tablet, src, e };
    let first = [w.follow("first"), w.save("first")];
    assert!(w.pass().1.is_empty());
    (w, first)
}
impl World {
    fn write(&mut self, ns: &str, kind: &str, payload: Value) -> String {
        let written = engine_write(&mut self.e, &mut self.host, &self.src, ns, kind, payload);
        let path = written.stores.iter().map(|(p, _)| p).find(|p| p.starts_with("ops/")).unwrap();
        path.rsplit_once('-').unwrap().1.strip_suffix(".json").unwrap().to_owned()
    }
    fn follow(&mut self, id: &str) -> String {
        self.write(POD, "follow", json!({"id": id, "url": "https://example.org/f", "title": id}))
    }
    fn save(&mut self, title: &str) -> String {
        self.write(SAVED, "article", json!({"id": title, "url": "https://example.org/a", "title": title}))
    }
    fn pass_with(&mut self, instead: Vec<(String, Response)>, after: Vec<(String, Response)>) -> (Vec<String>, Vec<Fault>) {
        let mut wire = Watched { sim: &mut self.s.sim, sent: Vec::new(), instead, after };
        let faults = sync_pass(&mut self.e, &self.src, &self.s.home, &mut wire, &self.host, NOW);
        (wire.sent, faults)
    }
    fn pass(&mut self) -> (Vec<String>, Vec<Fault>) {
        self.pass_with(vec![], vec![])
    }
    fn only(&mut self, ids: &[&String]) {
        let ids: Vec<String> = ids.iter().map(|id| (*id).clone()).collect();
        self.e.exchange_only(&self.s.home, &ids).unwrap();
    }
    fn everything(&mut self) {
        self.e.exchange_everything(&self.s.home).unwrap();
    }
    fn said(&self, id: &str) -> RecordSend {
        self.e.exchange_only_sent(&self.s.home).into_iter().find(|r| r.id == id).unwrap()
    }
    fn state(&self, id: &str) -> (SendState, Option<String>, Vec<String>) {
        let r = self.said(id);
        (r.state, r.code, r.needs)
    }
    fn at_home(&self, id: &str) -> bool {
        self.s.sim.files.keys().any(|p| p.contains(id))
    }
    fn path(&self, id: &str) -> String {
        self.src.listing().into_iter().find(|p| p.contains(id)).unwrap()
    }
}
fn answer(status: u16, headers: &[(&str, &str)], body: Value) -> Response {
    let headers = headers.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
    Response { status, headers, body: body.to_string().into_bytes() }
}
fn stays(code: &str, needs: &[&String]) -> (SendState, Option<String>, Vec<String>) {
    (SendState::NotSent, Some(code.into()), needs.iter().map(|id| (*id).clone()).collect())
}

/// One chain: what waits stays, what is listed goes, an ordinary pass sends the rest, and a removal keeps it all.
#[test]
fn only_what_is_listed_goes_and_the_rest_waits_for_an_ordinary_pass() {
    let (mut w, first) = world();
    let elsewhere = w.save("elsewhere");
    let this = w.follow("this");
    let later = w.follow("later");
    engine_live(&mut w.e, &mut w.host, &w.src, json!({"id": "e1", "show": "show", "seconds": 5.0}));
    engine_blob(&mut w.e, &mut w.host, &w.src, SAVED, "application/octet-stream", &[7; 9_000], "image", false);

    w.only(&[&this]);
    assert_eq!(w.state(&this).0, SendState::Waiting);
    let (sent, faults) = w.pass();
    assert!(faults.is_empty(), "{faults:?}");
    assert_eq!(sent, [format!("PUT /records/{}", w.path(&this))]);
    assert_eq!(w.state(&this), (SendState::Sent, None, vec![]));
    // The list holds for the next pass too, and what the home took isn't sent again.
    assert_eq!(w.pass(), (vec![], vec![]));
    assert_eq!(w.state(&this).0, SendState::Sent);
    assert!(!w.at_home(&elsewhere) && !w.at_home(&later));

    w.everything();
    assert!(w.e.exchange_only_sent(&w.s.home).is_empty());
    let (sent, faults) = w.pass();
    assert!(faults.is_empty(), "{faults:?}");
    assert!(w.at_home(&elsewhere) && w.at_home(&later));
    assert!(sent.iter().any(|r| r.contains("/records/state/")) && sent.iter().any(|r| r.contains("/records/blobs/")), "{sent:?}");
    assert!(!sent.iter().any(|r| r.contains(&this)));

    let (kept, _) = removed(&mut w);
    for id in first.iter().chain([&elsewhere, &this, &later]) {
        assert_eq!(kept.record_verdict(&w.path(id)).as_deref(), Some("admitted"), "{id}");
    }
}

/// The owner reads what the home has and removes the phone, keeping what it wrote.
fn removed(w: &mut World) -> (Engine<MemSource>, MemSource) {
    let src = device_source(&w.s);
    let d = w.s.f.d.clone();
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW + HOUR);
    let faults = sync_pass(&mut owner, &src, &w.s.home, &mut w.s.sim, &w.host, NOW + HOUR);
    assert!(faults.is_empty(), "{faults:?}");
    let evidence = owner.account().begin_end_member(&w.phone, std::slice::from_ref(&d)).unwrap();
    engine_finish(&mut owner, &w.host, &src, evidence);
    (owner, src)
}

/// Why an earlier one keeps a later one here. The owner removes the phone while its home has a gap: what the removal
/// keeps is then open at the gap, and a record that nobody but the phone had seen counts once it comes.
#[test]
fn a_gap_leaves_a_removal_open_for_a_record_nobody_saw() {
    for gap in [false, true] {
        let (mut w, first) = world();
        let missing = w.follow("missing");
        let after = w.follow("after");
        if gap {
            let path = w.path(&after);
            w.s.sim.store(&path, w.src.get(&path).unwrap());
        }
        let (mut kept, src) = removed(&mut w);
        assert_eq!(kept.record_verdict(&w.path(&first[0])).as_deref(), Some("admitted"));
        let path = w.path(&missing);
        src.put(&path, w.src.get(&path).unwrap());
        kept.refresh(src.listing()).unwrap();
        assert_eq!(kept.record_verdict(&path).as_deref() == Some("admitted"), gap, "{:?}", kept.record_verdict(&path));
    }
}

#[test]
fn an_earlier_one_that_waits_is_named_and_none_goes() {
    let (mut w, _) = world();
    let one = w.follow("one");
    let two = w.follow("two");
    let three = w.follow("three");
    let apart = w.save("apart");
    // How a record names the one before, which tells it apart also where its clock doesn't.
    let header = |id: &str| OperationHeader::parse(&w.src.get(&w.path(id)).unwrap()).unwrap().0;
    assert_eq!(header(&two).previous, Some(digest(&header(&one).body)));
    w.only(&[&three, &apart]);
    assert_eq!(w.pass(), (vec![], vec![]));
    assert_eq!(w.state(&three), stays("earlier", &[&one, &two]));
    assert_eq!(w.state(&apart), (SendState::Waiting, None, vec![]), "it could go, and the other keeps it");
    w.everything();

    // One of the two listed, the other is still named, by both that follow it.
    w.only(&[&two, &three]);
    assert_eq!(w.pass().0, Vec::<String>::new());
    assert_eq!((w.state(&two), w.state(&three)), (stays("earlier", &[&one]), stays("earlier", &[&one])));
    w.everything();

    w.only(&[&three, &one, &two]);
    let (sent, _) = w.pass();
    assert_eq!(sent, [&one, &two, &three].map(|id| format!("PUT /records/{}", w.path(id))), "in the order they were written");
    assert!(!w.at_home(&apart));
}

/// The home has a gap already, as an ordinary pass leaves one where it refuses a record and takes the next. The names that
/// records give of the one before lead to what the home has, and not to the one that waits.
#[test]
fn an_earlier_one_is_named_also_over_a_gap_at_the_home() {
    let (mut w, _) = world();
    let (one, two) = (w.follow("one"), w.follow("two"));
    let refused = answer(422, &[], json!({"result": "refused:invalidPayload"}));
    w.pass_with(vec![(one.clone(), refused)], vec![]);
    assert!(!w.at_home(&one) && w.at_home(&two));
    let three = w.follow("three");
    w.only(&[&three]);
    assert_eq!(w.pass(), (vec![], vec![]));
    assert_eq!(w.state(&three), stays("earlier", &[&one]));
}

#[test]
fn an_earlier_one_that_cannot_be_read_now_is_named_too() {
    let (mut w, _) = world();
    let (one, two) = (w.follow("one"), w.follow("two"));
    let path = w.path(&one);
    let bytes = w.src.get(&path).unwrap();
    w.src.put(&path, b"other bytes".to_vec());
    w.only(&[&two]);
    assert_eq!(w.pass().0, Vec::<String>::new());
    assert_eq!(w.state(&two), stays("earlier", &[&one]));
    w.src.put(&path, bytes);
    w.everything();
    w.only(&[&one, &two]);
    assert_eq!(w.pass().0.len(), 2);
}

/// A list is taken off also in the middle of a pass, and what else waits goes again.
#[test]
fn a_list_can_always_be_taken_off() {
    let (mut w, _) = world();
    let (this, apart) = (w.follow("this"), w.save("apart"));
    w.only(&[&this]);
    let home = w.s.home.clone();
    let Step::Request(_) = w.e.exchange_next(&home).unwrap() else { panic!() };
    w.everything();
    w.e.exchange_abort(&home).unwrap();
    w.pass();
    assert!(w.at_home(&this) && w.at_home(&apart));
}

/// The owner changed the library on a computer whose files this device got, and no home has the change yet.
#[test]
fn a_change_of_the_library_is_never_sent_along() {
    let (mut w, _) = world();
    let before = w.follow("before");
    std::mem::swap(&mut w.host, &mut w.s.f.host);
    let extra = w.s.f.host.identity(43);
    w.s.f.account.advance(NOW).unwrap();
    admit(&mut w.s.f, &extra, "Extra", "device", terms_for(&[(POD, "read")]), terms_for(&[(POD, "read")]));
    w.src.store_account(&w.s.f.account);
    std::mem::swap(&mut w.host, &mut w.s.f.host);
    w.e.refresh(w.src.listing()).unwrap();
    let after = w.follow("after");

    w.only(&[&before]);
    let (sent, _) = w.pass();
    assert_eq!(sent, [format!("PUT /records/{}", w.path(&before))], "no POST /authority");
    w.everything();
    w.only(&[&after]);
    assert_eq!(w.pass().0, Vec::<String>::new());
    assert_eq!(w.state(&after), stays("libraryChange", &[]));
}

#[test]
fn a_file_is_not_sent_along() {
    let (mut w, _) = world();
    engine_blob(&mut w.e, &mut w.host, &w.src, SAVED, "application/octet-stream", &[7; 9_000], "image", false);
    let listing = w.src.listing();
    let path = listing.iter().filter(|p| p.starts_with(&format!("ops/{}/{SAVED}", w.phone))).max().unwrap();
    let id = path.rsplit_once('-').unwrap().1.strip_suffix(".json").unwrap().to_owned();
    w.only(&[&id]);
    assert_eq!(w.pass().0, Vec::<String>::new());
    assert_eq!(w.state(&id), stays("file", &[]));
}

#[test]
fn an_answer_that_never_came_is_told_apart_and_sending_again_does_no_harm() {
    let (mut w, _) = world();
    let this = w.follow("this");
    w.only(&[&this]);
    let home = w.s.home.clone();
    loop {
        match w.e.exchange_next(&home).unwrap() {
            Step::Request(r) if r.method == Method::Put => {
                // The home takes it, and the answer is lost.
                assert_eq!(w.s.sim.call(&w.host, &r, NOW).status, 201);
                break;
            }
            Step::Request(r) => {
                let a = w.s.sim.call(&w.host, &r, NOW);
                w.e.exchange_answer(&home, r.ticket, a).unwrap();
            }
            Step::NeedCall(n) => w.e.exchange_provide_call(&home, n.ticket, b"call").unwrap(),
            step => panic!("{step:?}"),
        }
    }
    w.e.exchange_abort(&home).unwrap();
    assert_eq!(w.state(&this).0, SendState::NoAnswer);
    assert_eq!(w.pass(), (vec![], vec![]), "the list still holds");
    assert_eq!(w.state(&this).0, SendState::AlreadyThere);
}

#[test]
fn a_refusal_keeps_those_after_it_in_the_section() {
    for (status, body, code) in [
        (422, json!({"result": "refused:invalidPayload", "why": "no such field"}), "refused:invalidPayload"),
        (429, json!({"result": "refused:overQuota"}), "refused:overQuota"),
        (403, json!({"result": "refused:revoked"}), "refused:revoked"),
        (412, json!({}), "conflict"),
        (500, json!({}), "500"),
    ] {
        let (mut w, _) = world();
        let (one, two, apart) = (w.follow("one"), w.follow("two"), w.save("apart"));
        w.only(&[&one, &two, &apart]);
        let headers: &[(&str, &str)] = if status == 429 { &[("Retry-After", "60")] } else { &[] };
        let (sent, _) = w.pass_with(vec![(one.clone(), answer(status, headers, body))], vec![]);
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(w.state(&one), (SendState::Refused, Some(code.into()), vec![]));
        assert_eq!(w.said(&one).why.as_deref(), (status == 422).then_some("no such field"));
        assert_eq!(w.said(&one).retry_after_s, (status == 429).then_some(60));
        assert_eq!(w.state(&two), stays("earlier", &[&one]));
        assert_eq!(w.state(&apart).0, SendState::Sent);
        // It isn't asked again under this list.
        assert_eq!(w.pass().0, Vec::<String>::new());
        assert_eq!((w.state(&one).0, w.state(&two)), (SendState::Refused, stays("earlier", &[&one])));
    }
}

#[test]
fn what_the_home_keeps_without_effect_is_not_called_sent() {
    let (mut w, _) = world();
    let this = w.follow("this");
    w.only(&[&this]);
    let kept = answer(201, &[], json!({"result": "refused:clockJump", "why": "too far ahead"}));
    w.pass_with(vec![], vec![(this.clone(), kept)]);
    let said = w.said(&this);
    assert_eq!((said.state, said.code.as_deref(), said.why.as_deref()), (SendState::SentWithoutEffect, Some("refused:clockJump"), Some("too far ahead")));
}

#[test]
fn a_record_that_names_one_that_waits_says_so_and_goes() {
    let (mut w, _) = world();
    let waits = w.save("waits");
    let this = w.follow(&waits);
    w.only(&[&this]);
    assert_eq!(w.pass().0.len(), 1);
    let said = w.said(&this);
    assert_eq!((said.state, said.names), (SendState::Sent, vec![waits]));
}

/// The tablet wrote so much that this device's next clock is measured from it, and the home has none of it.
#[test]
fn a_record_measured_from_someone_elses_is_kept_here() {
    let (mut w, _) = world();
    let src = device_source(&w.s);
    let mut tablet = member_engine(&w.s.f, &w.host, &src, &w.tablet, NOW);
    for n in 0..1_040 {
        engine_write(&mut tablet, &mut w.host, &src, POD, "follow", json!({"id": "t", "url": "https://example.org/f", "title": n.to_string()}));
    }
    let theirs = format!("ops/{}/", w.tablet);
    for path in src.listing().into_iter().filter(|p| p.starts_with(&theirs)) {
        w.src.put(&path, src.get(&path).unwrap());
    }
    w.e.refresh(w.src.listing()).unwrap();
    let this = w.follow("this");
    w.only(&[&this]);
    assert_eq!(w.pass().0, Vec::<String>::new());
    let (state, code, needs) = w.state(&this);
    assert_eq!((state, code.as_deref(), needs.len()), (SendState::NotSent, Some("clock"), 1));
    assert!(w.path(&needs[0]).starts_with(&theirs));
}

#[test]
fn a_list_names_records_this_device_wrote_and_starts_between_passes() {
    let (mut w, first) = world();
    let src = device_source(&w.s);
    let mut tablet = member_engine(&w.s.f, &w.host, &src, &w.tablet, NOW);
    engine_write(&mut tablet, &mut w.host, &src, POD, "follow", json!({"id": "t", "url": "https://example.org/f", "title": "t"}));
    let path = src.listing().into_iter().find(|p| p.starts_with(&format!("ops/{}/", w.tablet))).unwrap();
    w.src.put(&path, src.get(&path).unwrap());
    w.e.refresh(w.src.listing()).unwrap();
    let theirs = path.rsplit_once('-').unwrap().1.strip_suffix(".json").unwrap().to_owned();
    let this = w.follow("this");
    let home = w.s.home.clone();
    for ids in [vec![], vec!["0".repeat(32)], vec![theirs], vec![this.clone(), this.clone()], vec![this.clone(), "x".into()]] {
        assert!(w.e.exchange_only(&home, &ids).is_err(), "{ids:?}");
    }
    assert!(w.e.exchange_only("another", std::slice::from_ref(&this)).is_err());
    assert!(w.e.exchange_only_sent(&home).is_empty(), "a refused list is no list");
    let Step::Request(_) = w.e.exchange_next(&home).unwrap() else { panic!() };
    assert!(w.e.exchange_only(&home, std::slice::from_ref(&this)).is_err(), "a pass is under way");
    w.e.exchange_abort(&home).unwrap();
    // What the home has already is said to be there.
    w.only(&[&first[0]]);
    assert_eq!(w.pass(), (vec![], vec![]));
    assert_eq!(w.state(&first[0]).0, SendState::AlreadyThere);
}
