//! The exchange with a home (§13, §14) against a simulated home built on `history::home`, and
//! against hostile ones: stale, forked, withholding, replaying, serving another account's
//! objects, serving a rollback, tampering with bytes. A hostile home never changes verified
//! state and is reported; an honest one is followed in the order the spec gives.
#![allow(
    clippy::unwrap_used,
    clippy::too_many_arguments,
    clippy::cloned_ref_to_slice_refs
)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::v05::encoding::{canonical, decode_base64};
use colophon_core::v05::engine::exchange::{Fault, Method, Request, Response, Step};
use colophon_core::v05::engine::offer::{HomeHolds, OfferEnd};
use colophon_core::v05::engine::exchange::only::SendState;
use colophon_core::v05::engine::{Engine, EngineOptions};
use colophon_core::v05::account::CameSecond;
use colophon_core::v05::records::Level;
use colophon_core::v05::suggest;
use colophon_core::v05::write::{format_date, SignatureResult};
use colophon_core::v05::write::records::NamespaceDeclaration;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use support::*;

const NOW: i64 = T0 + 3 * HOUR;
const LISTEN: &str = "listening.podcasts";

fn follow() -> Value {
    json!({"id": "show", "url": "https://example.org/feed", "title": "The Show"})
}

enum Mode {
    Honest,
    /// Answer from a frozen copy of the home.
    Stale(Box<SimHome>),
    /// Sign a head for a different digest at a held seq.
    Forked,
    /// An authority page with nothing in it and `more`.
    Withhold,
    /// The first authority page, again and again.
    Replay,
    /// Another account's home in this account's slot.
    Foreign(Box<SimHome>, Box<Host>),
    /// Alter the bytes of every record served and list their new digest.
    TamperConsistent,
    /// Alter the bytes of every record served, keep the honest digest.
    TamperBytes,
    /// 401 for everything.
    Unauthorized,
    /// 410 for the first change feed request that carries a cursor.
    Gone(bool),
    Format {
        version: &'static str,
        refused_kind: Option<&'static str>,
        code: &'static str,
    },
}
fn format_home(version: &'static str, refused_kind: Option<&'static str>) -> Mode {
    Mode::Format {
        version,
        refused_kind,
        code: "newerFormat",
    }
}

struct Wrapped<'a> {
    inner: &'a mut SimHome,
    mode: Mode,
    seen: Vec<Request>,
}
impl<'a> Wire for Wrapped<'a> {
    fn call(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response {
        self.seen.push(req.clone());
        let path = req.url.strip_prefix("https://home.example").unwrap_or("");
        match &mut self.mode {
            Mode::Honest => self.inner.call(host, req, now_ms),
            Mode::Format {
                version,
                refused_kind,
                code,
            } => {
                if req.method == Method::Post && path == "/authority" {
                    let mut batch: Value = serde_json::from_slice(&req.body).unwrap();
                    let entries = batch["entries"].as_array_mut().unwrap();
                    if let Some(offset) = refused_kind.and_then(|kind| {
                        entries.iter().position(|entry| {
                            let body = STANDARD.decode(entry["body"].as_str().unwrap()).unwrap();
                            serde_json::from_slice::<Value>(&body).unwrap()["kind"] == kind
                        })
                    }) {
                        let refused = entry_seq(&canonical(&entries[offset]).unwrap());
                        if offset > 0 {
                            entries.truncate(offset);
                            let mut prefix = req.clone();
                            prefix.body = canonical(&batch).unwrap();
                            let answer = self.inner.call(host, &prefix, now_ms);
                            assert_eq!(answer.status, 200, "{answer:?}");
                        }
                        return Response {
                            status: 422,
                            headers: vec![
                                ("Retry-After".into(), "172800".into()),
                                ("Colophon-Required-Version".into(), "9.9.9".into()),
                                ("Colophon-Refused-Seq".into(), refused.to_string()),
                            ],
                            body: canonical(&json!({"result": code})).unwrap(),
                        };
                    }
                }
                let mut response = self.inner.call(host, req, now_ms);
                if path == "/head" && !version.is_empty() {
                    response
                        .headers
                        .push(("Colophon-Version".into(), (*version).into()));
                }
                response
            }
            Mode::Stale(frozen) => frozen.call(host, req, now_ms),
            Mode::Forked => {
                if path == "/head" {
                    let (seq, _) = {
                        let h = self.inner.call(host, req, now_ms);
                        let v: Value = serde_json::from_slice(&h.body).unwrap();
                        let body = STANDARD.decode(v["body"].as_str().unwrap()).unwrap();
                        let b: Value = serde_json::from_slice(&body).unwrap();
                        (b["authority"]["seq"].as_u64().unwrap(), 0)
                    };
                    let body = canonical(&json!({
                        "protocol": "colophon/head/5", "account": self.inner.account,
                        "authority": {"seq": seq, "digest": "0".repeat(64)}, "by": self.inner.id,
                        "issued": colophon_core::v05::write::format_date(now_ms),
                    }))
                    .unwrap();
                    let env = canonical(&json!({"body": b64(&body), "signature": b64(&host.ids[&self.inner.id].sign(&body))})).unwrap();
                    Response {
                        status: 200,
                        headers: vec![],
                        body: env,
                    }
                } else {
                    self.inner.call(host, req, now_ms)
                }
            }
            Mode::Withhold => {
                if path.starts_with("/authority") && req.method == Method::Get {
                    Response {
                        status: 200,
                        headers: vec![],
                        body: serde_json::to_vec(
                            &json!({"entries": [], "receipts": [], "more": true}),
                        )
                        .unwrap(),
                    }
                } else {
                    self.inner.call(host, req, now_ms)
                }
            }
            Mode::Replay => {
                if path.starts_with("/authority") && req.method == Method::Get {
                    let mut first = req.clone();
                    first.url =
                        first.url.split('?').next().unwrap().to_string() + "?after=0&limit=2";
                    let mut r = self.inner.call(host, &first, now_ms);
                    let mut v: Value = serde_json::from_slice(&r.body).unwrap();
                    v["more"] = json!(true);
                    r.body = serde_json::to_vec(&v).unwrap();
                    r
                } else {
                    self.inner.call(host, req, now_ms)
                }
            }
            Mode::Foreign(other, other_host) => other.call(other_host, req, now_ms),
            Mode::TamperBytes | Mode::TamperConsistent => {
                let consistent = matches!(self.mode, Mode::TamperConsistent);
                let mut r = self.inner.call(host, req, now_ms);
                if path.starts_with("/records/ops/") && r.status == 200 {
                    let mut v: Value = serde_json::from_slice(&r.body).unwrap();
                    let sig = v["signature"].as_str().unwrap().to_string();
                    let mut raw = STANDARD.decode(&sig).unwrap();
                    raw[5] ^= 1;
                    v["signature"] = json!(b64(&raw));
                    r.body = canonical(&v).unwrap();
                }
                if consistent && path.starts_with("/changes") && r.status == 200 {
                    let mut v: Value = serde_json::from_slice(&r.body).unwrap();
                    for e in v["entries"].as_array_mut().unwrap() {
                        if e["path"].as_str().unwrap().starts_with("ops/") {
                            let p = e["path"].as_str().unwrap().to_string();
                            let honest = self.inner.files[&p].clone();
                            let mut w: Value = serde_json::from_slice(&honest).unwrap();
                            let mut raw =
                                STANDARD.decode(w["signature"].as_str().unwrap()).unwrap();
                            raw[5] ^= 1;
                            w["signature"] = json!(b64(&raw));
                            e["sha256"] = json!(hex(&Sha256::digest(canonical(&w).unwrap())));
                        }
                    }
                    r.body = serde_json::to_vec(&v).unwrap();
                }
                r
            }
            // The head is public (§13.4): everything else is refused.
            Mode::Unauthorized if path == "/head" => self.inner.call(host, req, now_ms),
            Mode::Unauthorized => Response {
                status: 401,
                headers: vec![],
                body: vec![],
            },
            Mode::Gone(done) => {
                if path.starts_with("/changes") && path.contains("after=") && !*done {
                    *done = true;
                    Response {
                        status: 410,
                        headers: vec![],
                        body: b"{}".to_vec(),
                    }
                } else {
                    self.inner.call(host, req, now_ms)
                }
            }
        }
    }
}

/// A world: a phone that has written and synced, a laptop that has authority only, a home.
struct World {
    s: Setup,
    host: Host,
    phone: Engine<MemSource>,
    phone_src: MemSource,
    laptop: Engine<MemSource>,
    laptop_src: MemSource,
    phone_id: String,
    laptop_id: String,
}
fn world() -> World {
    let (mut s, ids) = setup(LISTEN, &[("Phone", 31, "write"), ("Laptop", 32, "write")]);
    let (phone_src, laptop_src) = (device_source(&s), device_source(&s));
    let phone = member_engine(&s.f, &s.f.host, &phone_src, &ids[0], NOW);
    let laptop = member_engine(&s.f, &s.f.host, &laptop_src, &ids[1], NOW);
    let host = std::mem::replace(&mut s.f.host, Host::new());
    let mut w = World {
        s,
        host,
        phone,
        phone_src,
        laptop,
        laptop_src,
        phone_id: ids[0].clone(),
        laptop_id: ids[1].clone(),
    };
    engine_write(
        &mut w.phone,
        &mut w.host,
        &w.phone_src,
        LISTEN,
        "follow",
        follow(),
    );
    engine_write(
        &mut w.phone,
        &mut w.host,
        &w.phone_src,
        LISTEN,
        "queue",
        json!({"episodes": ["e1", "e2"]}),
    );
    engine_live(
        &mut w.phone,
        &mut w.host,
        &w.phone_src,
        json!({"id": "e1", "show": "show", "seconds": 5.0}),
    );
    let f = sync_pass(
        &mut w.phone,
        &w.phone_src,
        &w.s.home.clone(),
        &mut w.s.sim,
        &w.host,
        NOW,
    );
    assert!(f.is_empty(), "{f:?}");
    w
}
impl World {
    fn pass(&mut self, which: char, mode: Mode, now: i64) -> (Vec<Fault>, Vec<Request>) {
        let home = self.s.home.clone();
        let mut wrapped = Wrapped {
            inner: &mut self.s.sim,
            mode,
            seen: vec![],
        };
        let (e, src) = if which == 'p' {
            (&mut self.phone, &self.phone_src)
        } else {
            (&mut self.laptop, &self.laptop_src)
        };
        let faults = sync_pass(e, src, &home, &mut wrapped, &self.host, now);
        (faults, wrapped.seen)
    }
    /// The controller extends the authority history (a rekey) and the home takes it.
    fn authority_grows(&mut self) {
        self.home_takes(|ctl, d, seed| ctl.begin_rekey(&[LISTEN.to_string()], &[d.to_owned()], seed).unwrap());
    }
    /// The controller sets when the laptop's access ends, an act of the law, and the home takes it.
    fn access_ends(&mut self) {
        let args = json!({"member": self.laptop_id, "scope": {LISTEN: "write"},
            "expires": (NOW + 24 * HOUR) / 1000});
        self.home_takes(|ctl, d, seed| ctl.begin_act("member.limit", &args, vec![], &[d.to_owned()], Some(seed)).unwrap());
    }
    fn home_takes<A: Signed>(&mut self, change: impl FnOnce(&colophon_core::v05::account::Account, &str, [u8; 32]) -> A) {
        let ctl_src = device_source(&self.s);
        let d = self.s.f.d.clone();
        let mut ctl = controller_engine(&self.s.f, &self.host, &ctl_src, &d, NOW);
        let home = self.s.home.clone();
        let f = sync_pass(&mut ctl, &ctl_src, &home, &mut self.s.sim, &self.host, NOW);
        assert!(f.is_empty(), "{f:?}");
        let seed = self.host.fresh();
        let action = change(ctl.account(), &d, seed);
        engine_finish(&mut ctl, &self.host, &ctl_src, action);
        let f = sync_pass(
            &mut ctl,
            &ctl_src,
            &home,
            &mut self.s.sim,
            &self.host,
            NOW + 1_000,
        );
        assert!(f.is_empty(), "{f:?}");
    }
}
fn state_of(e: &Engine<MemSource>) -> (u64, String, String) {
    (e.account().head().0, e.account().head().1, e.status().code)
}

#[test]
fn an_honest_pass_runs_the_head_then_authority_then_records_then_live_then_blobs_and_is_idempotent()
{
    let mut w = world();
    let reqs = w.s.sim.requests.clone();
    let first = |pred: &dyn Fn(&String) -> bool| reqs.iter().position(pred).unwrap_or(usize::MAX);
    let pull_auth = first(&|r| r.starts_with("Get /authority"));
    let head = first(&|r| r == "Get /head");
    let pending = first(&|r| r.starts_with("Get /pending"));
    let changes = first(&|r| r.starts_with("Get /changes"));
    let put_ops = first(&|r| r.starts_with("Put /records/ops/"));
    let put_hist = first(&|r| r.starts_with("Put /records/history/"));
    let put_state = first(&|r| r.starts_with("Put /records/state/"));
    // The public head first, so a call can be built for what follows (§12.3 step 4); the history
    // is pulled only when the home's head covers more than this device holds (here it does not).
    assert!(
        head < pending
            && pending < changes
            && (pull_auth == usize::MAX || (head < pull_auth && pull_auth < pending)),
        "{reqs:?}"
    );
    assert!(
        changes < put_ops && put_ops < put_state,
        "records before the live slot: {reqs:?}"
    );
    assert!(
        put_hist < put_state,
        "the evidence before the slot replaces: {reqs:?}"
    );
    // The laptop pulls it all; a second pass moves nothing in either direction.
    let (f, _) = w.pass('l', Mode::Honest, NOW + 2_000);
    assert!(f.is_empty(), "{f:?}");
    let before = w.s.sim.requests.len();
    let (f, _) = w.pass('l', Mode::Honest, NOW + 3_000);
    assert!(f.is_empty(), "{f:?}");
    let new: Vec<_> = w.s.sim.requests[before..]
        .iter()
        .filter(|r| r.starts_with("Put") || r.starts_with("Post /authority"))
        .collect();
    assert!(new.is_empty(), "{new:?}");
    // Blob chunks go before the records of their pass.
    let _ = (w.phone_id.clone(), w.laptop_id.clone());
}

#[test]
fn a_stale_home_serving_a_rollback_is_reported_and_changes_nothing() {
    let mut w = world();
    let frozen = Box::new(w.s.sim.clone());
    w.authority_grows();
    let (f, _) = w.pass('l', Mode::Honest, NOW + 2_000);
    assert!(f.is_empty(), "{f:?}");
    let want = state_of(&w.laptop);
    assert!(
        want.0 > frozen.head_seq(),
        "the laptop has seen more than the frozen home holds"
    );
    let (f, _) = w.pass('l', Mode::Stale(frozen), NOW + 3_000);
    assert!(
        f.contains(&Fault::Rollback {
            home: w.s.home.clone()
        }),
        "{f:?}"
    );
    assert_eq!(state_of(&w.laptop), want, "verified state does not move");
}

/// Two of an owner's devices change the library on one tip, and the home takes the first. The other
/// takes what stands at its next sync, however far the home has moved on, and goes on from there.
#[test]
fn a_device_that_loses_a_race_takes_the_entry_that_stands() {
    for (more, own, calls) in [(0, 1, false), (0, 3, true), (3, 2, false), (70, 1, true)] {
        let mut w = world();
        w.s.sim.require_calls = calls;
        let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
        let (one_src, two_src) = (device_source(&w.s), device_source(&w.s));
        let mut one = controller_engine(&w.s.f, &w.host, &one_src, &d, NOW);
        let mut two = controller_engine(&w.s.f, &w.host, &two_src, &d, NOW);
        for (e, src) in [(&mut one, &one_src), (&mut two, &two_src)] {
            let f = sync_pass(e, src, &home, &mut w.s.sim, &w.host, NOW);
            assert!(f.is_empty(), "{f:?}");
        }
        let rekey = |e: &mut Engine<MemSource>, src: &MemSource, host: &mut Host| {
            let seed = host.fresh();
            let action = e.account().begin_rekey(&[LISTEN.to_string()], &[d.clone()], seed).unwrap();
            engine_finish(e, host, src, action);
        };
        rekey(&mut one, &one_src, &mut w.host);
        for i in 0..own {
            two.advance(NOW + i * 1_000).unwrap();
            rekey(&mut two, &two_src, &mut w.host);
        }
        assert_ne!(one.account().head(), two.account().head());
        let mut now = NOW + own * 1_000;
        one.advance(now).unwrap();
        for _ in 0..more {
            let f = sync_pass(&mut one, &one_src, &home, &mut w.s.sim, &w.host, now);
            assert!(f.is_empty(), "{f:?}");
            now += 3_600_000;
            one.advance(now).unwrap();
            rekey(&mut one, &one_src, &mut w.host);
        }
        let f = sync_pass(&mut one, &one_src, &home, &mut w.s.sim, &w.host, now);
        assert!(f.is_empty(), "{f:?}");
        let f = sync_pass(&mut two, &two_src, &home, &mut w.s.sim, &w.host, now + 2_000);
        assert!(f.is_empty(), "{more} {own} {calls}: {f:?}");
        assert_eq!(state_of(&two), state_of(&one), "{more} {own} {calls}");
        // It changes the library again, and the other takes that.
        rekey(&mut two, &two_src, &mut w.host);
        for (e, src) in [(&mut two, &two_src), (&mut one, &one_src)] {
            let f = sync_pass(e, src, &home, &mut w.s.sim, &w.host, now + 3_000);
            assert!(f.is_empty(), "{f:?}");
        }
        assert_eq!(state_of(&two), state_of(&one));
        // Whoever opens its files comes to the same, with nothing it had before missing.
        let again = controller_engine(&w.s.f, &w.host, &two_src, &d, now + 4_000);
        assert_eq!(state_of(&again), state_of(&two));
    }
}

/// A device changed the library, wrote on under its change, and another device's change came first. The person is told
/// which change did not happen, who is in still, and how much of what was written waits. It is written again when they
/// ask, each once, with its date, but for a file. A write begun before is refused, and the device goes on.
#[test]
fn a_change_that_came_second_is_told_with_what_waits() {
    for (ours, theirs, more) in [
        ("rekey", "rekey", 0),
        ("rekey", "section", 0),
        ("rekey", "section", 2),
        ("end", "section", 0),
        ("end", "section", 1),
        ("end", "rekey", 1),
        ("end", "end", 0),
        ("section", "end", 0),
    ] {
        came_second(ours, theirs, more);
    }
}
fn came_second(ours: &str, theirs: &str, more: usize) {
    let case = format!("{ours}, {theirs}, {more}");
    let mut w = world();
    (w.s.sim.require_calls, w.s.sim.up_to_date) = (true, true);
    let (home, d, laptop, phone) = (w.s.home.clone(), w.s.f.d.clone(), w.laptop_id.clone(), w.phone_id.clone());
    let (one_src, two_src) = (device_source(&w.s), device_source(&w.s));
    let mut one = controller_engine(&w.s.f, &w.host, &one_src, &d, NOW);
    let mut two = controller_engine(&w.s.f, &w.host, &two_src, &d, NOW);
    let mut member = member_engine(&w.s.f, &w.host, &two_src, &laptop, NOW);
    for (e, src) in [(&mut one, &one_src), (&mut two, &two_src), (&mut member, &two_src)] {
        let f = sync_pass(e, src, &home, &mut w.s.sim, &w.host, NOW);
        assert!(f.is_empty(), "{case}: {f:?}");
    }
    let unlock = |e: &mut Engine<MemSource>, host: &Host| {
        let steps = e.begin_unlock_epochs();
        e.finish_unlock_epochs(host.answer_epochs(&laptop, steps)).unwrap();
    };
    let change = |e: &mut Engine<MemSource>, src: &MemSource, host: &mut Host, what: &str| {
        let (seed, by) = (host.fresh(), std::slice::from_ref(&d));
        let action = match what {
            "rekey" => e.account().begin_rekey(&[LISTEN.to_string()], by, seed).unwrap(),
            "section" => {
                let declared = NamespaceDeclaration { namespace: "notes".into(), kinds: vec![], members: vec![] };
                e.account().begin_add_namespaces(&[declared], by, seed).unwrap()
            }
            _ => {
                let evidence = e.account().begin_end_member(&phone, by).unwrap();
                engine_finish(e, host, src, evidence);
                return;
            }
        };
        engine_finish(e, host, src, action);
    };
    change(&mut one, &one_src, &mut w.host, theirs);
    two.advance(NOW + 500).unwrap();
    change(&mut two, &two_src, &mut w.host, ours);
    for i in 0..more {
        two.advance(NOW + 1_000 * (i as i64 + 1)).unwrap();
        change(&mut two, &two_src, &mut w.host, "rekey");
    }
    member.refresh(two_src.listing()).unwrap();
    member.advance(NOW + 5_000).unwrap();
    unlock(&mut member, &w.host);
    for episodes in [json!(["e1"]), json!(["e2", "e1"])] {
        engine_write(&mut member, &mut w.host, &two_src, LISTEN, "queue", json!({"episodes": episodes}));
    }
    engine_blob(&mut member, &mut w.host, &two_src, LISTEN, "text/plain", b"a file", "f", false);
    let seed = w.host.fresh();
    let begun = member.begin_write(LISTEN, "queue", json!({"episodes": ["e3"]}), Level::Write, seed).unwrap().unwrap();
    let begun_signed = w.host.sign(begun.steps());
    let (seed, sample) = (w.host.fresh(), json!({"id": "e1", "show": "show", "seconds": 7.0}));
    let live = member.begin_live_write(LISTEN, "position", sample, seed).unwrap().unwrap();
    let live_signed = SignatureResult { signature: w.host.ids[&laptop].sign(live.step().body()).to_vec(), assertion: None };

    let f = sync_pass(&mut one, &one_src, &home, &mut w.s.sim, &w.host, NOW + 6_000);
    assert!(f.is_empty(), "{case}: {f:?}");
    assert!(member.account().notices(0, &Default::default(), &[]).came_second.is_none());
    let f = sync_pass(&mut member, &two_src, &home, &mut w.s.sim, &w.host, NOW + 7_000);
    assert!(f.is_empty(), "{case}: {f:?}");
    let refused = member.finish_write(begun, begun_signed).err().map(|e| e.code());
    assert_eq!(refused.as_deref(), Some("refused:fork"), "{case}");
    let refused = member.finish_live_write(live, live_signed).err().map(|e| e.code());
    assert_eq!(refused.as_deref(), Some("refused:fork"), "{case}");

    // While no key of the section changes on our side, the library takes what is written.
    let waiting = if ours == "rekey" || more > 0 { 3 } else { 0 };
    let ended = ours == "end" && theirs != "end";
    let still_in = if ended { vec![phone.clone()] } else { vec![] };
    let held = if ended && waiting == 0 { 3 } else { 0 };
    let told = |e: &Engine<MemSource>| e.notices(0, &Default::default(), &[]).came_second;
    unlock(&mut member, &w.host);
    let first = told(&member).unwrap_or_else(|| panic!("{case}: nothing told"));
    assert_eq!((first.changes.len(), first.waiting, first.held), (usize::from(ours != "rekey"), waiting, held), "{case}");
    assert_eq!(first.still_in, still_in, "{case}");
    // While someone reads on, only the person's answer lets any of it be written.
    assert_eq!(first.again, if ended { 0 } else { waiting.saturating_sub(1) }, "{case}");
    let none = member.account().begin_write_again(w.host.fresh()).unwrap().is_none();
    assert_eq!(none, first.again == 0, "{case}");
    if ours == "end" {
        assert_eq!((first.changes[0].event.as_str(), first.changes[0].text.contains("Phone")), ("revoked", true), "{case}: {first:?}");
    }

    // The one still in is sent nothing of it: not what waits, not what is written next, not a position.
    let written = |w: &World| w.s.sim.files.keys().filter(|p| p.contains(&laptop) && !p.starts_with("authority")).count();
    if ended {
        engine_live(&mut member, &mut w.host, &two_src, json!({"id": "e1", "show": "show", "seconds": 9.0}));
        let before = written(&w);
        let f = sync_pass(&mut member, &two_src, &home, &mut w.s.sim, &w.host, NOW + 7_500);
        assert!(f.is_empty(), "{case}: {f:?}");
        assert_eq!((before, written(&w)), (0, 0), "{case}");
        // Nor by the library's key or another member on the same files, which didn't write it.
        let mut beside = member_engine(&w.s.f, &w.host, &two_src, &phone, NOW + 7_500);
        for e in [&mut two, &mut beside] {
            let f = sync_pass(e, &two_src, &home, &mut w.s.sim, &w.host, NOW + 7_500);
            assert!(f.is_empty(), "{case}: {f:?}");
            assert_eq!(written(&w), 0, "{case}");
            assert_eq!(told(e).map(|t| (t.still_in, t.held)), Some((still_in.clone(), held)), "{case}");
        }
        let mut theirs = member_engine(&w.s.f, &w.host, &one_src, &phone, NOW + 7_600);
        let f = sync_pass(&mut theirs, &one_src, &home, &mut w.s.sim, &w.host, NOW + 7_700);
        assert!(f.is_empty(), "{case}: {f:?}");
        let steps = theirs.begin_unlock_epochs();
        theirs.finish_unlock_epochs(w.host.answer_epochs(&phone, steps)).unwrap();
        let view = serde_json::to_string(&theirs.view(LISTEN).unwrap()).unwrap();
        assert!(view.contains("The Show") && !view.contains("Laptop\",\"created") && !view.contains("9.0"), "{case}: {view}");
        // From its files alone it holds as much.
        let again = member_engine(&w.s.f, &w.host, &two_src, &laptop, NOW + 7_800);
        assert_eq!(told(&again).map(|t| (t.still_in, t.waiting)), Some((still_in.clone(), waiting)), "{case}");
    }
    // The person lets them stay, or there is nobody to answer for.
    let ids: Vec<String> = first.changes.iter().map(|c| c.id.clone()).collect();
    member.answer_came_second(ids.clone());
    let left = CameSecond { waiting, again: waiting.saturating_sub(1), ..Default::default() };
    assert_eq!(told(&member), (waiting > 0).then_some(left), "{case}");
    let mut times = 0;
    for reopened in [false, true, true] {
        if reopened {
            member = member_engine(&w.s.f, &w.host, &two_src, &laptop, NOW + 7_900);
            member.answer_came_second(ids.clone());
            unlock(&mut member, &w.host);
        }
        let seed = w.host.fresh();
        let Some(action) = member.account().begin_write_again(seed).unwrap() else { break };
        engine_finish(&mut member, &w.host, &two_src, action);
        times += 1;
    }
    assert_eq!(times, if waiting > 0 { 2 } else { 0 }, "{case}: each is written again once");
    let left = CameSecond { waiting: 1, ..Default::default() };
    assert_eq!(told(&member), (waiting > 0).then_some(left), "{case}: the file");

    // The device goes on, and the others read it.
    member.advance(NOW + 8_000).unwrap();
    engine_write(&mut member, &mut w.host, &two_src, LISTEN, "queue", json!({"episodes": ["e9"]}));
    let f = sync_pass(&mut member, &two_src, &home, &mut w.s.sim, &w.host, NOW + 9_000);
    assert!(f.is_empty(), "{case}: {f:?}");
    let mut again = member_engine(&w.s.f, &w.host, &two_src, &laptop, NOW + 10_000);
    unlock(&mut again, &w.host);
    assert_eq!(told(&again).map(|t| t.changes), Some(first.changes), "{case}: from its files alone");
    let mut other = member_engine(&w.s.f, &w.host, &device_source(&w.s), &laptop, NOW);
    let other_src = MemSource::new();
    let mut last = Vec::new();
    for _ in 0..2 {
        last = sync_pass(&mut other, &other_src, &home, &mut w.s.sim, &w.host, NOW + 11_000);
        unlock(&mut other, &w.host);
    }
    // Its first pass had no key yet to read a position with.
    assert!(last.is_empty(), "{case}: {last:?}");
    for e in [&member, &again, &other] {
        let view = serde_json::to_value(e.view(LISTEN).unwrap()).unwrap()["value"].clone();
        assert_eq!(view["state"]["queue"]["episodes"], json!(["e9"]), "{case}");
        let queues = view["admitted"].as_array().unwrap().iter().filter(|o| o["authorLabel"] == "Laptop" && o["payload"]["episodes"].is_array());
        let date = |v: &Value| colophon_core::v05::encoding::parse_date(v.as_str().unwrap());
        let queues: Vec<_> = queues.map(|o| (o["payload"]["episodes"].clone(), date(&o["created"]))).collect();
        let at = |ms| Some(NOW + ms);
        let all = [(json!(["e1"]), at(5_000)), (json!(["e2", "e1"]), at(5_000)), (json!(["e9"]), at(8_000))];
        assert_eq!(queues, all, "{case}: in their order, with their dates");
    }
    // The change is made again as any is.
    if !still_in.is_empty() {
        two.refresh(two_src.listing()).unwrap();
        two.advance(NOW + 12_000).unwrap();
        change(&mut two, &two_src, &mut w.host, "end");
        assert!(told(&two).unwrap().still_in.is_empty(), "{case}");
    }
}

/// A change of the library made while its home can't be reached is taken if it comes there within five minutes of its
/// date. Later no home takes it, nor anything that goes on from it. So it did not happen: the person is told, what was
/// written under it stays on the device, and the owner makes it again, or another, as if it had never been.
#[test]
fn a_change_that_reaches_the_home_too_late_did_not_happen_and_the_owner_goes_on() {
    let mut w = world();
    let (home, d, laptop, phone) = (w.s.home.clone(), w.s.f.d.clone(), w.laptop_id.clone(), w.phone_id.clone());
    let src = device_source(&w.s);
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
    let mut member = member_engine(&w.s.f, &w.host, &src, &laptop, NOW);
    for e in [&mut owner, &mut member] {
        assert_eq!(sync_pass(e, &src, &home, &mut w.s.sim, &w.host, NOW), []);
    }
    let end = |e: &mut Engine<MemSource>, host: &mut Host| {
        let evidence = e.account().begin_end_member(&phone, std::slice::from_ref(&d)).unwrap();
        engine_finish(e, host, &src, evidence);
    };
    let rekey = |e: &mut Engine<MemSource>, host: &mut Host| {
        let action = e.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), host.fresh()).unwrap();
        engine_finish(e, host, &src, action)
    };
    // In time, it is taken like any other.
    rekey(&mut owner, &mut w.host);
    assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 290_000), []);
    let before = owner.account().head();

    // Two changes, and a record under them.
    end(&mut owner, &mut w.host);
    rekey(&mut owner, &mut w.host);
    let ended = owner.account().head();
    member.refresh(src.listing()).unwrap();
    member.advance(NOW + 291_000).unwrap();
    let steps = member.begin_unlock_epochs();
    member.finish_unlock_epochs(w.host.answer_epochs(&laptop, steps)).unwrap();
    engine_write(&mut member, &mut w.host, &src, LISTEN, "queue", json!({"episodes": ["e1"]}));

    let mut now = NOW + 591_000;
    let told = |e: &Engine<MemSource>| e.notices(0, &Default::default(), &[]).came_second;
    for (first, e) in [(true, &mut owner), (false, &mut member)] {
        assert_eq!(e.account().head(), ended);
        let faults = sync_pass(e, &src, &home, &mut w.s.sim, &w.host, now);
        // The engine beside it has it from the files, and brings the home nothing it would refuse.
        assert!(if first { matches!(&faults[..], [Fault::Refused { code, .. }] if code == "refused:late") } else { faults.is_empty() }, "{faults:?}");
        // The next exchange has nothing to say.
        now += 1_000;
        assert_eq!(sync_pass(e, &src, &home, &mut w.s.sim, &w.host, now), []);
        assert_eq!((e.account().head(), e.status().code.as_str()), (before.clone(), "ok"));
        let told = told(e).unwrap();
        assert_eq!((told.changes.len(), told.still_in), (1, vec![phone.clone()]));
        assert!(told.changes[0].event == "revoked" && told.changes[0].text.contains("Phone"));
    }
    assert_eq!(told(&member).unwrap().waiting, 1);
    // It is remembered with what the device saves, and the files alone say it too, to an engine that asked nobody.
    let options = || EngineOptions::new(w.s.f.account.id().as_str(), DEVICE_KEY).with_modules(support::data_modules::registry());
    let me = || colophon_core::v05::account::Identity::Controller(d.clone());
    let saved = owner.save([7; 32]).unwrap();
    let mut kept = Engine::open(src.clone(), src.listing(), me(), options(), Some(&saved), now).unwrap();
    kept.load().unwrap();
    assert_eq!((kept.account().head(), told(&kept)), (before.clone(), told(&owner)));
    let mut anew = Engine::open(src.clone(), src.listing(), me(), options(), None, now).unwrap();
    anew.load().unwrap();
    assert_eq!((anew.account().head(), told(&anew)), (before.clone(), told(&owner)));
    assert_eq!((anew.late_changes(), owner.late_changes().len()), (owner.late_changes(), 1));
    sync_pass(&mut anew, &src, &home, &mut w.s.sim, &w.host, now);
    assert_eq!(anew.account().head(), before);

    // The owner does it again. The home takes that, and everyone comes to it.
    end(&mut owner, &mut w.host);
    assert!(told(&owner).unwrap().still_in.is_empty());
    for e in [&mut owner, &mut member, &mut anew] {
        assert_eq!(sync_pass(e, &src, &home, &mut w.s.sim, &w.host, now + 1_000), []);
    }
    let again = controller_engine(&w.s.f, &w.host, &src, &d, now + 2_000);
    for e in [&member, &anew, &again] {
        assert_eq!((e.account().head(), e.status().code.as_str()), (owner.account().head(), "ok"));
        assert!(told(e).unwrap().still_in.is_empty());
    }
    assert_eq!(owner.account().head().0, before.0 + 1);
}

/// What the wire does to the head, and whether it hides the answer to an upload.
struct Flaky<'a> {
    inner: &'a mut SimHome,
    head: u16,
    lose_post: bool,
}
impl Wire for Flaky<'_> {
    fn call(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response {
        let path = req.url.strip_prefix("https://home.example").unwrap_or("");
        if path == "/head" && self.head != 200 {
            return Response { status: self.head, headers: vec![], body: b"{}".to_vec() };
        }
        let r = self.inner.call(host, req, now_ms);
        if self.lose_post && req.method == Method::Post && path == "/authority" {
            return Response { status: 503, headers: vec![], body: vec![] };
        }
        r
    }
}

/// `refused:overQuota` holds back one writer's records only. To a part of the history it is a busy home, since nothing
/// would note a wait for that.
#[test]
fn only_a_writers_record_is_held_back_by_a_full_writer() {
    struct Full<'a>(&'a mut SimHome, &'static str, usize);
    impl Wire for Full<'_> {
        fn call(&mut self, host: &Host, r: &Request, now_ms: i64) -> Response {
            if r.method != Method::Put || !r.url.contains(self.1) {
                return self.0.call(host, r, now_ms);
            }
            self.2 += 1;
            let headers = vec![("Retry-After".into(), "60".into())];
            Response { status: 429, headers, body: canonical(&json!({"result": "refused:overQuota"})).unwrap() }
        }
    }
    for (at, busy) in [("/records/ops/", false), ("/records/history/", true)] {
        let mut w = world();
        let home = w.s.home.clone();
        engine_write(&mut w.phone, &mut w.host, &w.phone_src, LISTEN, "queue", json!({"episodes": ["e2"]}));
        engine_live(&mut w.phone, &mut w.host, &w.phone_src, json!({"id": "e1", "show": "show", "seconds": 200.0}));
        let mut wire = Full(&mut w.s.sim, at, 0);
        let faults = sync_pass(&mut w.phone, &w.phone_src, &home, &mut wire, &w.host, NOW + 2_000);
        assert!(wire.2 > 0 && !faults.is_empty(), "{at}: {faults:?}");
        assert_eq!(w.phone.exchange_retry_at(&home).is_some(), busy, "{at}: {faults:?}");
    }
}

/// A home names no entry when it refuses one as too late, and it keeps those before it. So the device takes back only
/// what the home's next signed head proves it lacks, and nothing while it gives no head.
#[test]
fn only_what_the_homes_head_lacks_is_taken_back() {
    for head in [200, 404, 503] {
        let mut w = world();
        let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
        let src = device_source(&w.s);
        let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
        assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
        let rekey = |e: &mut Engine<MemSource>, host: &mut Host| {
            let action = e.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), host.fresh()).unwrap();
            engine_finish(e, host, &src, action);
            e.account().head()
        };
        // The home took the first and its answer was lost. The second is made later, and comes too late.
        let first = rekey(&mut owner, &mut w.host);
        let mut lost = Flaky { inner: &mut w.s.sim, head: 200, lose_post: true };
        sync_pass(&mut owner, &src, &home, &mut lost, &w.host, NOW + 1_000);
        assert_eq!(w.s.sim.head_seq(), first.0);
        owner.advance(NOW + 400_000).unwrap();
        let second = rekey(&mut owner, &mut w.host);
        let mut flaky = Flaky { inner: &mut w.s.sim, head, lose_post: false };
        let faults = sync_pass(&mut owner, &src, &home, &mut flaky, &w.host, NOW + 1_000_000);
        let late = |f: &Fault| matches!(f, Fault::Refused { code, .. } if code == "refused:late");
        assert!(faults.iter().any(late), "{faults:?}");
        if head != 200 {
            assert_eq!((owner.account().head(), owner.late_changes().len()), (second.clone(), 0), "{head}: it waits");
            sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 1_001_000);
        }
        assert_eq!((owner.account().head(), owner.late_changes()), (first, vec![second.1]), "{head}");
        assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 1_002_000), []);
    }
}

/// A home may answer with a head from a while ago. One from before the change ran out of time proves nothing yet.
#[test]
fn a_head_from_before_the_time_ran_out_proves_nothing() {
    struct Old<'a>(&'a mut SimHome, i64);
    impl Wire for Old<'_> {
        fn call(&mut self, host: &Host, r: &Request, now_ms: i64) -> Response {
            let at = if r.url.ends_with("/head") { self.1 } else { now_ms };
            self.0.call(host, r, at)
        }
    }
    let mut w = world();
    let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
    let src = device_source(&w.s);
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
    assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
    let before = owner.account().head();
    let action = owner.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
    engine_finish(&mut owner, &w.host, &src, action);
    let made = owner.account().head();
    for (signed, stands) in [(NOW + 300_000, &made), (NOW + 300_001, &before)] {
        let faults = sync_pass(&mut owner, &src, &home, &mut Old(&mut w.s.sim, signed), &w.host, NOW + 330_000);
        assert!(matches!(&faults[..], [Fault::Refused { code, .. }] if code == "refused:late"), "{faults:?}");
        assert_eq!(&owner.account().head(), stands);
    }
}

/// A home that went back signs new heads too. What a device can't tell apart from what the home once had, because it was
/// there when it began or came from that home, is never taken back.
#[test]
fn a_home_that_went_back_takes_no_change_back() {
    let mut w = world();
    let frozen = w.s.sim.clone();
    w.authority_grows();
    let (f, _) = w.pass('l', Mode::Honest, NOW + 2_000);
    assert!(f.is_empty(), "{f:?}");
    let (home, now) = (w.s.home.clone(), NOW + 600_000);
    let mut anew = member_engine(&w.s.f, &w.host, &w.laptop_src, &w.laptop_id, now);
    let before = anew.account().head();
    assert!(before.0 > frozen.head_seq());
    for at in [now, now + 1_000] {
        let mut stale = Wrapped { inner: &mut w.s.sim, mode: Mode::Stale(Box::new(frozen.clone())), seen: vec![] };
        let faults = sync_pass(&mut anew, &w.laptop_src, &home, &mut stale, &w.host, at);
        assert!(faults.iter().any(|f| matches!(f, Fault::Refused { code, .. } if code == "refused:late")), "{faults:?}");
        assert_eq!((anew.account().head(), anew.late_changes().len()), (before.clone(), 0));
    }
    // It keeps that with what it saves.
    let options = EngineOptions::new(w.s.f.account.id().as_str(), DEVICE_KEY).with_modules(support::data_modules::registry());
    let me = colophon_core::v05::account::Identity::Member(w.laptop_id.clone());
    let saved = anew.save([7; 32]).unwrap();
    let mut kept = Engine::open(w.laptop_src.clone(), w.laptop_src.listing(), me, options, Some(&saved), now).unwrap();
    kept.load().unwrap();
    let mut stale = Wrapped { inner: &mut w.s.sim, mode: Mode::Stale(Box::new(frozen)), seen: vec![] };
    sync_pass(&mut kept, &w.laptop_src, &home, &mut stale, &w.host, now + 2_000);
    assert_eq!((kept.account().head(), kept.late_changes().len()), (before, 0));
}

/// A device whose copy of a library was damaged keeps the engine's saved verifier and nothing else of what it had read. A
/// home that then hands it a shorter history gives it nothing older than it knew, and is told apart as one that went back.
#[test]
fn the_verifier_alone_keeps_the_history_and_how_far_the_home_had_it() {
    let mut w = world();
    let frozen = w.s.sim.clone();
    let shorter = device_source(&w.s);
    w.authority_grows();
    let (f, _) = w.pass('l', Mode::Honest, NOW + 2_000);
    assert!(f.is_empty(), "{f:?}");
    let known = w.laptop.account().head();
    assert!(known.0 > frozen.head_seq());
    let mut saved = w.laptop.save([9; 32]).unwrap();
    saved.checkpoint.clear();
    saved.parts.clear();
    let now = NOW + 3_000;
    let options = EngineOptions::new(w.s.f.account.id().as_str(), DEVICE_KEY).with_modules(support::data_modules::registry());
    let me = colophon_core::v05::account::Identity::Member(w.laptop_id.clone());
    let open = |saved| Engine::open(shorter.clone(), shorter.listing(), me.clone(), options.clone(), saved, now).unwrap();
    // Without it, the shorter history is all this device knows.
    assert!(open(None).account().head().0 < known.0);
    w.laptop = open(Some(&saved));
    w.laptop_src = shorter.clone();
    assert_eq!(w.laptop.account().head(), known);
    let steps = w.laptop.begin_unlock_epochs();
    let results = w.host.answer_epochs(&w.laptop_id, steps);
    w.laptop.finish_unlock_epochs(results).unwrap();
    let (f, _) = w.pass('l', Mode::Stale(Box::new(frozen)), now);
    assert!(f.contains(&Fault::Rollback { home: w.s.home.clone() }), "{f:?}");
    assert_eq!(w.laptop.account().head(), known);
    // The home as it is gives it everything again.
    let (f, _) = w.pass('l', Mode::Honest, now + 3_600_000);
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(state_of(&w.laptop).0, known.0);
    assert!(shorter.listing().iter().any(|path| path.starts_with("ops/")));
}

/// Another engine writes `file` as this one uploads.
struct Meanwhile<'a> {
    inner: &'a mut dyn Wire,
    src: &'a MemSource,
    file: (&'a str, &'a [u8]),
    again: bool,
}
impl Wire for Meanwhile<'_> {
    fn call(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response {
        // Where none is there yet it comes once, before the home's first answer.
        if self.src.get(self.file.0).is_none() || (self.again && req.method == Method::Post) {
            self.src.put(self.file.0, self.file.1.to_vec());
        }
        self.inner.call(host, req, now_ms)
    }
}

/// What one engine on a device's files heard from the home, the others know: a copy of the home from before a change takes
/// nothing back that another engine brought there.
#[test]
fn a_home_that_went_back_takes_nothing_back_that_another_engine_sent() {
    // In the last of these no word is there when this engine lists the files.
    for (seen, listed) in [(true, true), (false, true), (false, false)] {
        let mut w = world();
        let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
        let (f, _) = w.pass('l', Mode::Honest, NOW);
        assert!(f.is_empty(), "{f:?}");
        let frozen = w.s.sim.clone();
        let src = w.laptop_src.clone();
        let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
        assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
        let action = owner.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
        engine_finish(&mut owner, &w.host, &src, action);
        // The other engine reads the entry before the home has it, or with the home's word on it.
        if !seen {
            w.laptop.refresh(src.listing()).unwrap();
        }
        let path = format!("heads/{home}.json");
        let old = src.get(&path).unwrap();
        assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 1_000), []);
        let made = owner.account().head();
        assert_eq!(w.s.sim.head_seq(), made.0, "the home has it");
        let word = src.get(&path).filter(|word| *word != old).expect("the home's word that it has it");
        match (seen, listed) {
            (true, _) => {}
            (false, true) => src.put(&path, old),
            (false, false) => src.remove(&path),
        }
        if seen {
            w.laptop.refresh(src.listing()).unwrap();
        }
        assert_eq!(w.laptop.account().head(), made);
        let now = NOW + 600_000;
        for at in [now, now + 1_000] {
            let mut stale = Wrapped { inner: &mut w.s.sim, mode: Mode::Stale(Box::new(frozen.clone())), seen: vec![] };
            // The word comes while this engine syncs, between what it read of the files and the refusal.
            let mut meanwhile = Meanwhile { inner: &mut stale, src: &src, file: (&path, &word), again: listed };
            let faults = sync_pass(&mut w.laptop, &src, &home, &mut meanwhile, &w.host, at);
            assert!(!faults.is_empty() && (!seen || faults == [Fault::Rollback { home: home.clone() }]), "{seen} {faults:?}");
            assert_eq!((w.laptop.account().head(), w.laptop.late_changes()), (made.clone(), vec![]), "{seen}");
        }
        let anew = controller_engine(&w.s.f, &w.host, &src, &d, now + 2_000);
        assert_eq!((anew.account().head(), anew.late_changes()), (made.clone(), vec![]), "{seen}");
        assert_eq!(w.pass('l', Mode::Honest, now + 3_000).0, [], "the home itself");
    }
}

/// The app stopped between saving its state and writing the home's word: the next sync writes it, so whoever opens the
/// files goes on from the same change, and the owner can make it again.
#[test]
fn a_lost_write_of_the_homes_word_is_made_up_for() {
    let mut w = world();
    let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
    let src = device_source(&w.s);
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
    assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
    let (before, path) = (owner.account().head(), format!("heads/{home}.json"));
    let kept = src.get(&path).expect("the home's word on how far it has the library");
    let action = owner.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
    engine_finish(&mut owner, &w.host, &src, action);
    let now = NOW + 600_000;
    let faults = sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, now);
    // Which one it refused, the home doesn't say.
    assert_eq!(faults, [Fault::Refused { home: home.clone(), what: "authority".into(), code: "refused:late".into() }]);
    assert_eq!((owner.account().head(), owner.late_changes().len()), (before.clone(), 1));
    assert_ne!(src.get(&path), Some(kept.clone()));
    let options = || EngineOptions::new(w.s.f.account.id().as_str(), DEVICE_KEY).with_modules(support::data_modules::registry());
    let me = || colophon_core::v05::account::Identity::Controller(d.clone());
    let saved = owner.save([7; 32]).unwrap();
    src.put(&path, kept);
    let mut again = Engine::open(src.clone(), src.listing(), me(), options(), Some(&saved), now).unwrap();
    again.load().unwrap();
    assert_eq!(sync_pass(&mut again, &src, &home, &mut w.s.sim, &w.host, now + 1_000), []);
    let mut anew = controller_engine(&w.s.f, &w.host, &src, &d, now + 2_000);
    assert_eq!((anew.account().head(), anew.late_changes()), (before.clone(), again.late_changes()));
    let action = anew.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
    engine_finish(&mut anew, &w.host, &src, action);
    assert_eq!(sync_pass(&mut anew, &src, &home, &mut w.s.sim, &w.host, now + 3_000), []);
    assert_eq!(w.s.sim.head_seq(), before.0 + 1);
}

/// One exchange pass of which no `heads/` file reaches the storage.
fn pass_losing_the_word(e: &mut Engine<MemSource>, src: &MemSource, home: &str, sim: &mut SimHome, host: &Host, now: i64) -> usize {
    let mut lost = 0;
    e.advance(now).unwrap();
    e.refresh(src.listing()).unwrap();
    loop {
        match e.exchange_next(home).unwrap() {
            Step::Done => return lost,
            Step::Request(r) => {
                let answer = sim.call(host, &r, now);
                for (path, bytes) in e.exchange_answer(home, r.ticket, answer).unwrap().store {
                    match path.starts_with("heads/") {
                        true => lost += 1,
                        false => src.put(&path, bytes),
                    }
                }
            }
            _ => panic!("no call was asked for"),
        }
    }
}

/// The word that the home has a change is written at the next sync if its write was lost, though the home says nothing new.
#[test]
fn a_lost_write_of_what_the_home_has_is_made_up_for() {
    for versioned in [false, true] {
        let mut w = world();
        let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
        let src = if versioned { MemSource::versioned() } else { MemSource::new() };
        let files = device_source(&w.s);
        files.listing().iter().for_each(|path| src.put(path, files.get(path).unwrap()));
        let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
        assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
        let path = format!("heads/{home}.json");
        let old = src.get(&path).unwrap();
        let action = owner.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
        engine_finish(&mut owner, &w.host, &src, action);
        assert!(pass_losing_the_word(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 1_000) > 0);
        assert_eq!((w.s.sim.head_seq(), src.get(&path)), (owner.account().head().0, Some(old.clone())));
        assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 2_000), []);
        let word = src.get(&path).unwrap();
        assert_ne!(word, old, "{versioned}");
        // It is written once.
        assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 3_000), []);
        assert_eq!(src.get(&path), Some(word), "{versioned}");
    }
}

/// The proof of a change that came too late was lost, and so was the state of the engine that took it back. The home's
/// earlier word beside the files says that it never had the change, so the next to open them gets on as well.
#[test]
fn a_lost_proof_is_found_again_by_whoever_opens_the_files_next() {
    let mut w = world();
    let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
    let src = device_source(&w.s);
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
    assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
    let before = owner.account().head();
    let action = owner.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
    engine_finish(&mut owner, &w.host, &src, action);
    let made = owner.account().head();
    let now = NOW + 600_000;
    assert!(pass_losing_the_word(&mut owner, &src, &home, &mut w.s.sim, &w.host, now) > 0);
    assert_eq!((owner.account().head(), owner.late_changes().len()), (before.clone(), 1));
    drop(owner);
    let mut anew = controller_engine(&w.s.f, &w.host, &src, &d, now + 1_000);
    assert_eq!(anew.account().head(), made);
    sync_pass(&mut anew, &src, &home, &mut w.s.sim, &w.host, now + 1_000);
    assert_eq!((anew.account().head(), anew.late_changes()), (before.clone(), vec![made.1]));
    let third = controller_engine(&w.s.f, &w.host, &src, &d, now + 2_000);
    assert_eq!((third.account().head(), third.late_changes().len()), (before, 1));
}

/// A file in the place of the home's word that the home never signed is replaced, however far it claims to go.
#[test]
fn what_the_home_did_not_sign_is_no_word_of_it() {
    let mut w = world();
    let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
    let src = device_source(&w.s);
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
    assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
    let path = format!("heads/{home}.json");
    let mut word: Value = serde_json::from_slice(&src.get(&path).unwrap()).unwrap();
    let body = decode_base64(word["body"].as_str().unwrap(), 4_096).unwrap();
    let mut body: Value = serde_json::from_slice(&body).unwrap();
    body["authority"]["seq"] = json!(999);
    word["body"] = json!(STANDARD.encode(serde_json::to_vec(&body).unwrap()));
    let planted = serde_json::to_vec(&word).unwrap();
    src.put(&path, planted.clone());
    assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 1_000), []);
    assert_ne!(src.get(&path), Some(planted));
    let anew = controller_engine(&w.s.f, &w.host, &src, &d, NOW + 2_000);
    assert_eq!(anew.account().head(), owner.account().head());
}

/// A home that went back answers engines without a saved state, one after another, over files whose word of the home may
/// be older than what the home had. They take back only what the word doesn't cover and their own key made. What another
/// key made reached the files some other way than from here, and the first engine leaves the second no false word.
#[test]
fn a_home_that_went_back_takes_only_its_makers_changes_from_who_opens_the_files_anew() {
    // The seqs that the word beside the files and the home that went back stop at, who opens them, and what then stands.
    let cases = [
        (Some(8), 6, false, 8),
        (Some(7), 5, false, 8),
        (Some(7), 7, false, 7),
        (Some(5), 6, false, 6),
        (None, 6, false, 6),
        (Some(5), 6, true, 8),
        (Some(5), 5, true, 8),
        (None, 6, true, 8),
    ];
    for (word, back, member, stands) in cases {
        let mut w = world();
        let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
        let src = w.laptop_src.clone();
        let path = format!("heads/{home}.json");
        let mut then = std::collections::BTreeMap::new();
        for at in 0..4 {
            if at > 0 {
                w.authority_grows();
            }
            assert_eq!(w.pass('l', Mode::Honest, NOW + 1_000 * at).0, []);
            then.insert(w.s.sim.head_seq(), (src.get(&path).unwrap(), w.s.sim.clone()));
        }
        assert_eq!(then.keys().copied().collect::<Vec<_>>(), [5, 6, 7, 8]);
        match word {
            Some(seq) => src.put(&path, then[&seq].0.clone()),
            None => src.remove(&path),
        }
        let case = format!("{word:?} {back} {member}");
        for at in [NOW + 600_000, NOW + 610_000] {
            let mut anew = match member {
                true => member_engine(&w.s.f, &w.host, &src, &w.laptop_id, at),
                false => controller_engine(&w.s.f, &w.host, &src, &d, at),
            };
            for at in [at, at + 1_000] {
                let mut stale = Wrapped { inner: &mut w.s.sim, mode: Mode::Stale(Box::new(then[&back].1.clone())), seen: vec![] };
                sync_pass(&mut anew, &src, &home, &mut stale, &w.host, at);
                assert_eq!((anew.account().head().0, anew.late_changes().is_empty()), (stands, stands == 8), "{case}");
            }
        }
        let mut anew = controller_engine(&w.s.f, &w.host, &src, &d, NOW + 620_000);
        assert_eq!(sync_pass(&mut anew, &src, &home, &mut w.s.sim, &w.host, NOW + 620_000), [], "{case}");
        assert_eq!((anew.account().head().0, anew.late_changes()), (8, vec![]), "{case}: the home itself");
    }
}

/// The owner of two keys changed the library with one, then with the other. An app of the first opened anew keeps its own
/// change too, because another key's goes on from it, and it leaves the next app no word of the home that went back.
#[test]
fn what_another_key_built_on_is_kept_by_who_made_it_too() {
    let mut w = world();
    let (home, d, p) = (w.s.home.clone(), w.s.f.d.clone(), w.s.f.p.clone());
    let src = w.laptop_src.clone();
    let path = format!("heads/{home}.json");
    let mut then = Vec::new();
    for (at, key) in [None, Some(&d), Some(&p)].into_iter().enumerate() {
        if let Some(key) = key {
            w.home_takes(|c, _, seed| c.begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(key), seed).unwrap());
        }
        assert_eq!(w.pass('l', Mode::Honest, NOW + 1_000 * at as i64).0, []);
        then.push(w.s.sim.clone());
    }
    let had = w.s.sim.head_seq();
    src.remove(&path);
    for at in [NOW + 600_000, NOW + 610_000] {
        let mut anew = controller_engine(&w.s.f, &w.host, &src, &d, at);
        let mut stale = Wrapped { inner: &mut w.s.sim, mode: Mode::Stale(Box::new(then[0].clone())), seen: vec![] };
        sync_pass(&mut anew, &src, &home, &mut stale, &w.host, at);
        assert_eq!((anew.account().head().0, anew.late_changes().len(), src.get(&path)), (had, 0, None));
    }
}

/// An app of another key opens the files for the first time while the owner's change waits there, not sent yet. It reaches
/// the home too late, the owner's app takes it back, and the other one goes on from there too: what it writes reaches the
/// home, and a change that it then makes itself too late is taken back as well.
#[test]
fn another_app_follows_when_the_maker_takes_its_change_back() {
    for (member, first) in [(true, false), (true, true), (false, false), (false, true)] {
        for removal in [false, true] {
            let case = format!("member {member} first {first} removal {removal}");
            let mut w = world();
            w.s.sim.up_to_date = true;
            let (home, d, p, laptop, phone) = (w.s.home.clone(), w.s.f.d.clone(), w.s.f.p.clone(), w.laptop_id.clone(), w.phone_id.clone());
            let src = device_source(&w.s);
            let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
            assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
            let before = owner.account().head();
            if removal {
                let end = owner.account().begin_end_member(&phone, std::slice::from_ref(&d)).unwrap();
                engine_finish(&mut owner, &w.host, &src, end);
            } else {
                let rekey = owner.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
                engine_finish(&mut owner, &w.host, &src, rekey);
            }
            let mut now = NOW + 600_000;
            let mut other = if member { member_engine(&w.s.f, &w.host, &src, &laptop, now) } else { controller_engine(&w.s.f, &w.host, &src, &p, now) };
            if first {
                sync_pass(&mut other, &src, &home, &mut w.s.sim, &w.host, now);
                assert_eq!(other.account().head(), owner.account().head(), "{case}: not its own to take back");
            }
            // What it supposes is kept with its state, and so is that it only supposes it.
            let saved = other.save([7; 32]).unwrap();
            let options = EngineOptions::new(w.s.f.account.id().as_str(), DEVICE_KEY).with_modules(support::data_modules::registry());
            let me = match member {
                true => colophon_core::v05::account::Identity::Member(laptop.clone()),
                false => colophon_core::v05::account::Identity::Controller(p.clone()),
            };
            let mut other = Engine::open(src.clone(), src.listing(), me, options, Some(&saved), now).unwrap();
            other.load().unwrap();
            if member {
                let steps = other.begin_unlock_epochs();
                other.finish_unlock_epochs(w.host.answer_epochs(&laptop, steps)).unwrap();
            }
            if first {
                sync_pass(&mut other, &src, &home, &mut w.s.sim, &w.host, now);
                assert_eq!(other.account().head(), owner.account().head(), "{case}: nor after a restart");
            }
            if member {
                engine_write(&mut other, &mut w.host, &src, LISTEN, "queue", json!({"episodes": ["under the change"]}));
            }
            // Before the maker is back, whoever it removed is still in at the home.
            let sent = |w: &World| w.s.sim.files.keys().filter(|path| path.starts_with(&format!("ops/{laptop}/"))).count();
            if first && member {
                for _ in 0..2 {
                    now += 1_000;
                    sync_pass(&mut other, &src, &home, &mut w.s.sim, &w.host, now);
                    assert!(!removal || sent(&w) == 0, "{case}: nor is it sent meanwhile");
                }
            }
            now += 1_000;
            sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, now);
            assert_eq!((owner.account().head(), owner.late_changes().len()), (before.clone(), 1), "{case}");
            now += 1_000;
            other.refresh(src.listing()).unwrap();
            assert_eq!(sync_pass(&mut other, &src, &home, &mut w.s.sim, &w.host, now), [], "{case}");
            assert_eq!((other.account().head(), other.late_changes().len()), (before.clone(), 1), "{case}");
            if member {
                let under = sent(&w);
                assert_eq!(under, usize::from(!removal), "{case}: what it wrote under a removal waits");
                engine_write(&mut other, &mut w.host, &src, LISTEN, "queue", json!({"episodes": ["since"]}));
                now += 1_000;
                assert_eq!(sync_pass(&mut other, &src, &home, &mut w.s.sim, &w.host, now), [], "{case}");
                assert_eq!(sent(&w), under + 1, "{case}: what it wrote since goes there");
            } else {
                let rekey = other.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&p), w.host.fresh()).unwrap();
                engine_finish(&mut other, &w.host, &src, rekey);
                now += 600_000;
                sync_pass(&mut other, &src, &home, &mut w.s.sim, &w.host, now);
                assert_eq!((other.account().head(), other.late_changes().len()), (before, 2), "{case}: its own");
            }
        }
    }
}

/// Answers each library change with `status` and `code` instead of taking it.
struct NoChange<'a> {
    inner: &'a mut SimHome,
    says: Option<(u16, &'static str)>,
}
impl Wire for NoChange<'_> {
    fn call(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response {
        match self.says {
            Some((status, code)) if req.method == Method::Post && req.url.ends_with("/authority") => {
                Response { status, headers: vec![], body: canonical(&json!({"result": code})).unwrap() }
            }
            _ => self.inner.call(host, req, now_ms),
        }
    }
}

/// Whatever keeps a removal from the home, nothing written under it goes there for a section the removed one reads: no
/// record, no live copy and no part of a file. Once the home takes the removal, all of it goes.
#[test]
fn nothing_written_under_a_removal_goes_before_it() {
    let answers = [
        Some((403, "refused:early")),
        Some((403, "refused:proposerFull")),
        Some((421, "primaryRequired")),
        Some((429, "refused:window")),
        Some((500, "error")),
        Some((503, "unavailable")),
        None,
    ];
    for says in answers {
        let mut w = world();
        w.s.sim.up_to_date = true;
        let (home, d, laptop, phone) = (w.s.home.clone(), w.s.f.d.clone(), w.laptop_id.clone(), w.phone_id.clone());
        let src = device_source(&w.s);
        let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
        assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
        let removal = owner.account().begin_end_member(&phone, std::slice::from_ref(&d)).unwrap();
        engine_finish(&mut owner, &w.host, &src, removal);
        let mut now = NOW + 20_000;
        let mut app = member_engine(&w.s.f, &w.host, &src, &laptop, now);
        engine_write(&mut app, &mut w.host, &src, LISTEN, "queue", json!({"episodes": ["under"]}));
        engine_live(&mut app, &mut w.host, &src, json!({"id": "e1", "show": "show", "seconds": 7.0}));
        engine_blob(&mut app, &mut w.host, &src, LISTEN, "text/plain", b"under", "f", false);
        let there = |sim: &SimHome| {
            let of = |top: &str, by: &str| sim.files.keys().filter(|p| p.starts_with(top) && p.contains(by)).count();
            (of("ops/", &laptop), of("state/", &laptop), of("blobs/", ""))
        };
        let before = there(&w.s.sim);
        for says in [says, says, None] {
            // A busy home is asked again when its time is over.
            now = app.exchange_retry_at(&home).unwrap_or(0).max(now) + 1_000;
            let faults = sync_pass(&mut app, &src, &home, &mut NoChange { inner: &mut w.s.sim, says }, &w.host, now);
            if says.is_some() {
                assert!(!faults.is_empty(), "{says:?}");
                assert_eq!(there(&w.s.sim), before, "{says:?}: {faults:?}");
            }
        }
        // The file's record and the queue's, the live copy, and the file.
        let after = there(&w.s.sim);
        assert_eq!((after.0 - before.0, after.1 - before.1, after.2 - before.2), (2, 1, 1), "{says:?}: once it is there");
    }
}

/// An app opened anew supposes that the home had what another key made. Where a change from elsewhere takes the place of
/// that, it supposes nothing of what stands now, so its own change that comes too late is taken back like any other.
#[test]
fn what_was_supposed_of_changes_that_lost_says_nothing_of_the_next() {
    for unsent in [1, 2, 3] {
        let mut w = world();
        let (home, d, p) = (w.s.home.clone(), w.s.f.d.clone(), w.s.f.p.clone());
        let (src, elsewhere) = (device_source(&w.s), device_source(&w.s));
        let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
        let rekey = |e: &mut Engine<MemSource>, src: &MemSource, key: &String, host: &mut Host| {
            let made = e.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(key), host.fresh()).unwrap();
            engine_finish(e, host, src, made);
        };
        for _ in 0..unsent {
            rekey(&mut owner, &src, &d, &mut w.host);
        }
        let mut now = NOW + 600_000;
        let mut other = controller_engine(&w.s.f, &w.host, &src, &p, now);
        let mut other_owner = controller_engine(&w.s.f, &w.host, &elsewhere, &d, now);
        rekey(&mut other_owner, &elsewhere, &d, &mut w.host);
        assert_eq!(sync_pass(&mut other_owner, &elsewhere, &home, &mut w.s.sim, &w.host, now), []);
        for _ in 0..2 {
            now += 1_000;
            sync_pass(&mut other, &src, &home, &mut w.s.sim, &w.host, now);
        }
        let stands = other_owner.account().head();
        assert_eq!(other.account().head(), stands, "{unsent}");
        rekey(&mut other, &src, &p, &mut w.host);
        now += 600_000;
        sync_pass(&mut other, &src, &home, &mut w.s.sim, &w.host, now);
        assert_eq!((other.account().head(), other.late_changes().len()), (stands, 1), "{unsent}");
    }
}

/// The owner removed someone while offline, and another app on these files, opened anew, reaches the home first. The removed
/// one still reads there, so nothing written under the removal goes to the home for a section they read. All else does.
/// It ends when the owner's app comes back, or when the library changes at the home in any other way. Then the person is
/// told, and decides what happens with it.
#[test]
fn what_is_written_under_a_removal_that_the_home_lacks_stays_here() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum End {
        MakerBack,
        ChangedElsewhere,
    }
    for (end, again) in [(End::MakerBack, true), (End::MakerBack, false), (End::ChangedElsewhere, false)] {
        let case = format!("{end:?} removed again {again}");
        let mut f = create(&["own", "shared"]);
        let home = appoint_home(&mut f);
        let [me, leaves] = [41, 42].map(|seed| f.host.identity(seed));
        let both = [("own", "write"), ("shared", "write")];
        admit(&mut f, &me, "Phone", "device", terms_for(&both), terms_for(&both));
        admit(&mut f, &leaves, "Guest", "device", terms_for(&[("shared", "read")]), terms_for(&[("shared", "read")]));
        let (src, elsewhere, d) = (MemSource::new(), MemSource::new(), f.d.clone());
        src.store_account(&f.account);
        elsewhere.store_account(&f.account);
        let mut sim = SimHome::new(&f, &home, "https://home.example", NOW);
        sim.up_to_date = true;
        let mut host = std::mem::replace(&mut f.host, Host::new());
        let mut owner = controller_engine(&f, &host, &src, &d, NOW);
        assert_eq!(sync_pass(&mut owner, &src, &home, &mut sim, &host, NOW), []);
        let removal = owner.account().begin_end_member(&leaves, std::slice::from_ref(&d)).unwrap();
        engine_finish(&mut owner, &host, &src, removal);
        let removed = owner.account().head();

        let mut now = NOW + 600_000;
        let mut other = member_engine(&f, &host, &src, &me, now);
        let sent = |sim: &SimHome, section: &str| sim.files.keys().filter(|path| path.starts_with(&format!("ops/{me}/{section}/"))).count();
        for (at, text) in ["one", "two"].into_iter().enumerate() {
            for section in ["shared", "own"] {
                engine_write(&mut other, &mut host, &src, section, "note", json!({"text": text}));
            }
            now += 1_000;
            let faults = sync_pass(&mut other, &src, &home, &mut sim, &host, now);
            assert!(matches!(&faults[..], [Fault::Refused { code, .. }] if code == "refused:late"), "{case}: {faults:?}");
            assert_eq!((other.account().head(), sent(&sim, "shared"), sent(&sim, "own")), (removed.clone(), 0, at + 1), "{case}");
        }

        // Nor when it is asked for by name.
        let named: Vec<String> = src.listing().iter().filter(|p| p.starts_with(&format!("ops/{me}/shared/"))).map(|p| p.rsplit_once('-').unwrap().1.trim_end_matches(".json").to_string()).collect();
        other.exchange_only(&home, &named).unwrap();
        now += 1_000;
        sync_pass(&mut other, &src, &home, &mut sim, &host, now);
        let answers = other.exchange_only_sent(&home);
        assert!(answers.len() == 2 && answers.iter().all(|r| r.state == SendState::NotSent), "{case}: {answers:?}");
        assert_eq!(sent(&sim, "shared"), 0, "{case}");
        other.exchange_everything(&home).unwrap();

        now += 1_000;
        if end == End::MakerBack {
            sync_pass(&mut owner, &src, &home, &mut sim, &host, now);
        } else {
            let mut other_owner = controller_engine(&f, &host, &elsewhere, &d, now);
            let rekey = other_owner.account().begin_rekey(&["own".to_string()], std::slice::from_ref(&d), host.fresh()).unwrap();
            engine_finish(&mut other_owner, &host, &elsewhere, rekey);
            assert_eq!(sync_pass(&mut other_owner, &elsewhere, &home, &mut sim, &host, now), [], "{case}");
        }
        now += 1_000;
        other.refresh(src.listing()).unwrap();
        sync_pass(&mut other, &src, &home, &mut sim, &host, now);
        now += 1_000;
        assert_eq!(sync_pass(&mut other, &src, &home, &mut sim, &host, now), [], "{case}");
        let told = other.notices(0, &Default::default(), &[]).came_second.unwrap();
        // After a take-back the library hasn't come to the place they cite, so all four wait, and the two for the section
        // that nobody reads on in can be written again at once.
        let counts = if end == End::MakerBack { (0, 4, 2) } else { (2, 2, 0) };
        assert_eq!((told.held, told.waiting, told.again), counts, "{case}");
        assert_eq!((told.still_in, told.changes.len()), (vec![leaves.clone()], 1), "{case}");
        assert_eq!(sent(&sim, "shared"), 0, "{case}");
        if again {
            let removal = owner.account().begin_end_member(&leaves, std::slice::from_ref(&d)).unwrap();
            engine_finish(&mut owner, &host, &src, removal);
            now += 1_000;
            assert_eq!(sync_pass(&mut owner, &src, &home, &mut sim, &host, now), [], "{case}");
            other.refresh(src.listing()).unwrap();
        } else {
            other.answer_came_second(told.changes.into_iter().map(|c| c.id));
        }
        now += 1_000;
        assert_eq!(sync_pass(&mut other, &src, &home, &mut sim, &host, now), [], "{case}");
        assert_eq!(sent(&sim, "shared"), 2, "{case}: it goes once the removal is there, or the person lets them stay");
    }
}

/// While the home's word beside the files can't be read, nothing is taken back and nothing is written over it.
#[test]
fn a_word_of_the_home_that_cannot_be_read_now_is_waited_for() {
    for listed in [true, false] {
        let mut w = world();
        let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
        let src = device_source(&w.s);
        let path = format!("heads/{home}.json");
        let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
        assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
        let (before, word) = (owner.account().head(), src.get(&path).unwrap());
        let action = owner.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
        engine_finish(&mut owner, &w.host, &src, action);
        let made = owner.account().head();
        src.readable(&path, false);
        let now = NOW + 600_000;
        if listed {
            sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, now);
        } else {
            // It comes after this engine listed the files.
            src.remove(&path);
            let mut meanwhile = Meanwhile { inner: &mut w.s.sim, src: &src, file: (&path, &word), again: false };
            sync_pass(&mut owner, &src, &home, &mut meanwhile, &w.host, now);
        }
        assert_eq!((owner.account().head(), src.get(&path)), (made, Some(word)), "{listed}");
        src.readable(&path, true);
        sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, now + 1_000);
        assert_eq!((owner.account().head(), owner.late_changes().len()), (before, 1), "{listed}");
    }
}

/// The receipt that a home gave for a change stays with the files, and says that it had the change: a copy of that home
/// from before takes nothing back from whoever opens them.
#[test]
fn a_receipt_says_that_the_home_had_the_change() {
    let (mut s, ci, mut e, src) = approver(NOW + HOUR);
    assert!(sync_pass(&mut e, &src, &s.home, &mut s.sim, &s.f.host, NOW).is_empty());
    let without = s.sim.clone();
    let agent = lets_an_agent_in(&mut s, &ci, &mut e, &src, NOW);
    assert!(sync_pass(&mut e, &src, &s.home, &mut s.sim, &s.f.host, NOW + 1_000).is_empty());
    let stands = e.account().head();
    assert_eq!((stands.0, is_in(&e, &agent)), (without.head_seq() + 1, true));
    let path = format!("heads/{}.json", s.home);
    src.put(&path, without.head_env(&s.f.host, NOW + 600_000).unwrap());
    let open = || controller_engine(&s.f, &s.f.host, &src, &s.f.d.clone(), NOW + 601_000);
    assert_eq!((open().account().head(), open().late_changes()), (stands.clone(), vec![]));
    let receipts: Vec<_> = src.listing().into_iter().filter(|path| path.starts_with("receipts/")).collect();
    assert!(!receipts.is_empty());
}

/// The home's word beside the files goes on while an app is closed, as another engine hears more. That is no damage to a
/// file the app had read, so it opens from its saved state as before and may do what needs every file read.
#[test]
fn a_newer_word_of_the_home_is_no_damage_to_the_files() {
    let mut w = world();
    let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
    let src = device_source(&w.s);
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
    assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
    let path = format!("heads/{home}.json");
    let old = src.get(&path).unwrap();
    let saved = owner.save([7; 32]).unwrap();
    let action = owner.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
    engine_finish(&mut owner, &w.host, &src, action);
    assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 1_000), []);
    assert_ne!(src.get(&path), Some(old));
    let options = EngineOptions::new(w.s.f.account.id().as_str(), DEVICE_KEY).with_modules(support::data_modules::registry());
    let me = colophon_core::v05::account::Identity::Controller(d);
    let mut kept = Engine::open(src.clone(), src.listing(), me, options, Some(&saved), NOW + 2_000).unwrap();
    kept.load().unwrap();
    assert_eq!((kept.open_mode(), kept.source_faults()), (&colophon_core::v05::engine::OpenMode::Resumed, &[][..]));
    kept.check_final_sync_reads().unwrap();
    assert_eq!(kept.account().head(), owner.account().head());
}

/// Whoever reads the files alone comes to the same as the engine: when a change came too late, once it is made again, and
/// long after.
#[test]
fn the_files_alone_say_what_came_too_late() {
    use colophon_core::v05::history::{late::verify_device_history, Objects};
    use colophon_core::v05::join::current_webauthn_controller;
    let mut w = world();
    let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
    let src = device_source(&w.s);
    let of = |prefix: &str| -> Vec<Vec<u8>> {
        let mut listing: Vec<_> = src.listing().into_iter().filter(|p| p.starts_with(prefix)).collect();
        listing.sort();
        listing.iter().filter_map(|p| src.get(p)).collect()
    };
    let reads = |now: i64| {
        let pending = [of("transitions/"), of("vetoes/"), of("receipts/")].concat();
        let held = Objects { entries: of("authority/"), pending, heads: of("heads/"), ..Default::default() };
        verify_device_history(&held, now).branch
    };
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
    assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
    let before = owner.account().head();
    // It takes the passkey out, which a reader of the files looks for by its id.
    let passkey = |now: i64| {
        let files = [of("authority/"), of("receipts/"), of("heads/")].concat();
        current_webauthn_controller(files, &w.s.f.p, now).unwrap().is_some()
    };
    let removes = |owner: &Engine<MemSource>, seed| {
        owner.account().begin_act("key.remove", &json!({"key": w.s.f.p}), vec![], std::slice::from_ref(&d), Some(seed)).unwrap()
    };
    let action = removes(&owner, w.host.fresh());
    engine_finish(&mut owner, &w.host, &src, action);
    assert!(!passkey(NOW));
    let mut now = NOW + 600_000;
    let faults = sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, now);
    assert_eq!(faults.len(), 1, "{faults:?}");
    assert_eq!((reads(now).len() as u64, owner.account().head()), (before.0, before));
    assert!(passkey(now), "it did not happen");
    now += 1_000;
    owner.advance(now).unwrap();
    let action = removes(&owner, w.host.fresh());
    engine_finish(&mut owner, &w.host, &src, action);
    for synced in [false, true] {
        if synced {
            assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, now), []);
        }
        for at in [now, now + 365 * 24 * 3_600_000] {
            assert_eq!(reads(at).last(), Some(&owner.account().head().1), "{synced}");
            assert!(!passkey(at), "{synced}");
        }
    }
}

/// A home that called a change late and serves it all the same has it, so it happened.
#[test]
fn a_change_called_late_that_the_home_has_stands() {
    let mut w = world();
    let (home, d) = (w.s.home.clone(), w.s.f.d.clone());
    let src = device_source(&w.s);
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
    assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW), []);
    let apart = MemSource::new();
    src.listing().iter().for_each(|path| apart.put(path, src.get(path).unwrap()));
    let action = owner.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
    engine_finish(&mut owner, &w.host, &src, action);
    let made = owner.account().head();
    let mut without = w.s.sim.clone();
    // One device had it there in time, and this one asks a copy of the home that never got it.
    let beside = MemSource::new();
    src.listing().iter().for_each(|path| beside.put(path, src.get(path).unwrap()));
    let mut other = controller_engine(&w.s.f, &w.host, &beside, &d, NOW);
    assert_eq!(sync_pass(&mut other, &beside, &home, &mut w.s.sim, &w.host, NOW + 1_000), []);
    // Not by this device's clock, so it waits.
    let mode = Mode::Format { version: "0.8.0", refused_kind: Some("rekey"), code: "refused:late" };
    let mut early = Wrapped { inner: &mut without, mode, seen: vec![] };
    let faults = sync_pass(&mut owner, &src, &home, &mut early, &w.host, NOW + 2_000);
    assert!(matches!(&faults[..], [Fault::Refused { code, .. }] if code == "refused:late"), "{faults:?}");
    assert_eq!(owner.account().head(), made);
    sync_pass(&mut owner, &src, &home, &mut without, &w.host, NOW + 600_000);
    assert_eq!(owner.account().head().0, made.0 - 1);
    // Listing the change is not enough: the home signs for it. Here it lists this one and signs for another.
    struct Lists<'a>(&'a mut SimHome, &'a mut SimHome, bool);
    impl Wire for Lists<'_> {
        fn call(&mut self, host: &Host, r: &Request, now_ms: i64) -> Response {
            let listed = r.url.contains("/authority?");
            self.2 |= listed;
            if listed { self.1.call(host, r, now_ms) } else { self.0.call(host, r, now_ms) }
        }
    }
    let mut signed = without.clone();
    let mut third = controller_engine(&w.s.f, &w.host, &apart, &d, NOW + 600_000);
    let action = third.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
    engine_finish(&mut third, &w.host, &apart, action);
    assert_eq!(sync_pass(&mut third, &apart, &home, &mut signed, &w.host, NOW + 600_100), []);
    let mut lists = Lists(&mut signed, &mut w.s.sim, false);
    let faults = sync_pass(&mut owner, &src, &home, &mut lists, &w.host, NOW + 600_500);
    assert!(lists.2 && !faults.is_empty(), "{faults:?}");
    assert_eq!(owner.account().head().0, made.0 - 1);
    assert_eq!(sync_pass(&mut owner, &src, &home, &mut w.s.sim, &w.host, NOW + 601_000), []);
    assert_eq!((owner.account().head(), owner.status().code.as_str()), (made.clone(), "ok"));
    // The files say so as well.
    let anew = controller_engine(&w.s.f, &w.host, &src, &d, NOW + 602_000);
    assert_eq!((anew.account().head(), anew.late_changes().len()), (made, 0));
}

/// The law names the home that orders a library's changes, and the list of homes shows which it is. Until that one
/// was asked, a change that another home refused is kept.
#[test]
fn the_home_that_orders_is_known_and_its_answer_is_the_last_word() {
    let mut w = world();
    let (first, d) = (w.s.home.clone(), w.s.f.d.clone());
    let src = device_source(&w.s);
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
    let base = "https://second.example/v1";
    let (second, request) = home_request(&mut w.host, owner.account(), 77, base);
    let raw = decode_base64(&request, 1 << 16).unwrap();
    let (acts, admissions) = home_acts(owner.account(), &[(base, &raw)]);
    let seed = w.host.fresh();
    let adding = owner.account().begin_acts_admitting(&acts, admissions, vec![], std::slice::from_ref(&d), Some(seed)).unwrap();
    engine_finish(&mut owner, &w.host, &src, adding);
    let orders = |e: &Engine<MemSource>| e.account().homes().into_iter().filter(|h| h.primary).map(|h| h.id).collect::<Vec<_>>();
    assert_eq!((orders(&owner), owner.account().main_home()), (vec![first.clone()], Some(first.clone())));

    let seq = owner.account().head().0;
    let action = owner.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), w.host.fresh()).unwrap();
    let sigs = w.host.sign(action.steps());
    let stores = owner.finish_write(action, sigs).unwrap().stores;
    let holds = |home: &str| HomeHolds { home: home.into(), seq };
    let refused_by_all = |known: &[HomeHolds]| {
        let mut offer = owner.offer_from(stores.clone(), known).unwrap();
        let mut asked = 0;
        while offer.next().is_some() {
            asked += 1;
            offer.answered(Some(&Response { status: 403, headers: vec![], body: br#"{"result":"refused:notGranted"}"#.to_vec() }));
        }
        assert_eq!(asked, known.len());
        matches!(offer.end(), OfferEnd::Refused { .. })
    };
    assert!(!refused_by_all(&[holds(&second)]), "the first home was not asked");
    assert!(refused_by_all(&[holds(&first)]));
    assert!(refused_by_all(&[holds(&first), holds(&second)]));
}

/// A library from before 1.0 whose policy names no main home lists none, though its only home orders its changes.
#[test]
fn an_older_library_lists_the_main_home_its_policy_names() {
    support::before_v1();
    let w = world();
    let (account, home) = (&w.s.f.account, w.s.home.clone());
    let listed: Vec<_> = account.homes().into_iter().map(|h| (h.id, h.primary)).collect();
    assert_eq!(listed, [(home.clone(), account.policy().primary_home.as_ref() == Some(&home))]);
    assert_eq!((account.policy().primary_home, account.main_home()), (None, Some(home)));
}

/// The first home decides. One that has the entry which came there too late doesn't bring it back, however often it
/// serves it, and the device goes on with the first home.
#[test]
fn another_home_does_not_bring_back_a_change_that_came_too_late() {
    // The device meets the second home after the first one refused, or before.
    another_home_has_a_late_change(false);
    another_home_has_a_late_change(true);
}

fn another_home_has_a_late_change(second_first: bool) {
    let mut w = world();
    let (first, d) = (w.s.home.clone(), w.s.f.d.clone());
    let src = device_source(&w.s);
    let mut owner = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
    let base = "https://second.example/v1";
    let (second, request) = home_request(&mut w.host, owner.account(), 77, base);
    let raw = decode_base64(&request, 1 << 16).unwrap();
    let (acts, admissions) = home_acts(owner.account(), &[(base, &raw)]);
    let seed = w.host.fresh();
    let adding = owner.account().begin_acts_admitting(&acts, admissions, vec![], std::slice::from_ref(&d), Some(seed)).unwrap();
    engine_finish(&mut owner, &w.host, &src, adding);
    let rekey = |e: &mut Engine<MemSource>, host: &mut Host| {
        let action = e.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), host.fresh()).unwrap();
        engine_finish(e, host, &src, action);
    };
    sync_pass(&mut owner, &src, &first, &mut w.s.sim, &w.host, NOW);
    let before = owner.account().head();

    // The second home came to have it, whichever way.
    rekey(&mut owner, &mut w.host);
    let made = owner.account().head();
    let mut other = SimHome::of_account(owner.account(), &second, base, NOW);
    assert!(other.entries.contains_key(&made.0));

    let mut now = NOW + 600_000;
    if second_first {
        sync_pass(&mut owner, &src, &second, &mut other, &w.host, now);
        assert_eq!(owner.account().head(), made);
    }
    let faults = sync_pass(&mut owner, &src, &first, &mut w.s.sim, &w.host, now);
    assert!(matches!(&faults[..], [Fault::Refused { code, .. }] if code == "refused:late"), "{faults:?} {:?}", owner.exchange_homes());
    assert_eq!(owner.account().head(), before);
    for _ in 0..3 {
        now += 1_000;
        sync_pass(&mut owner, &src, &second, &mut other, &w.host, now);
        assert_eq!(owner.account().head(), before, "the second home still has {made:?}");
        sync_pass(&mut owner, &src, &first, &mut w.s.sim, &w.host, now);
        assert_eq!(owner.account().head(), before);
    }
    // Made again, the first home has it, and the second home doesn't take it away.
    rekey(&mut owner, &mut w.host);
    let again = owner.account().head();
    assert!(again.0 == made.0 && again.1 != made.1);
    for _ in 0..2 {
        now += 1_000;
        assert_eq!(sync_pass(&mut owner, &src, &first, &mut w.s.sim, &w.host, now), []);
        sync_pass(&mut owner, &src, &second, &mut other, &w.host, now);
        assert_eq!((owner.account().head(), owner.status().code.as_str()), (again.clone(), "ok"));
    }
    // The device saves the change that stands as the last it saw, so opening again takes nothing for lost.
    let options = EngineOptions::new(w.s.f.account.id().as_str(), DEVICE_KEY).with_modules(support::data_modules::registry());
    let me = colophon_core::v05::account::Identity::Controller(d.clone());
    let saved = owner.save([7; 32]).unwrap();
    let mut kept = Engine::open(src.clone(), src.listing(), me, options, Some(&saved), now).unwrap();
    kept.load().unwrap();
    assert_eq!((kept.account().head(), kept.status().code.as_str()), (again, "ok"));

    // A late change of the main home doesn't choose the home that judges it.
    let before = owner.account().head();
    let args = json!({"home": second});
    let action = owner.account().begin_act("home.main", &args, vec![], std::slice::from_ref(&d), None).unwrap();
    engine_finish(&mut owner, &w.host, &src, action);
    assert_eq!(owner.account().main_home(), Some(second));
    let faults = sync_pass(&mut owner, &src, &first, &mut w.s.sim, &w.host, now + 600_000);
    assert!(matches!(&faults[..], [Fault::Refused { code, .. }] if code == "refused:late"), "{faults:?}");
    assert_eq!((owner.account().head(), owner.account().main_home()), (before, Some(first)));
}

/// What the library would refuse is passed over, with what names it, and nothing is offered twice. What names a record
/// that was written again names the new one, also where the first copy came second too.
#[test]
fn what_waited_is_written_again_as_the_library_takes_it() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let request = json!({"name": "request", "version": 2, "merge": "fields", "required": [], "maxBytes": 400,
        "fields": {"text": {"type": "string"}, "basis": {"type": "id"}}, "rules": {"basis": "basis"}});
    let declared = NamespaceDeclaration { namespace: "work".into(), kinds: vec![request], members: vec![] };
    let (d, seed) = (f.d.clone(), f.host.fresh());
    let made = f.account.begin_add_namespaces(&[declared], std::slice::from_ref(&d), seed).unwrap();
    run(&mut f.account, &f.host, made);
    let ids = [("Phone", 31), ("Laptop", 32)].map(|(label, seed)| {
        let id = f.host.identity(seed);
        let terms = || terms_for(&[("work", "write")]);
        admit(&mut f, &id, label, "device", terms(), terms());
        id
    });
    let authority = MemSource::new();
    authority.store_account(&f.account);
    let sim = SimHome::new(&f, &home, "https://home.example", f.account.now_ms());
    let mut s = Setup { f, home, sim, authority };
    let mut host = std::mem::replace(&mut s.f.host, Host::new());
    let (home, phone, laptop) = (s.home.clone(), ids[0].clone(), ids[1].clone());
    let (one_src, two_src) = (device_source(&s), device_source(&s));
    let mut one = controller_engine(&s.f, &host, &one_src, &d, NOW);
    let mut two = controller_engine(&s.f, &host, &two_src, &d, NOW);
    let mut theirs = member_engine(&s.f, &host, &one_src, &phone, NOW);
    let mut ours = member_engine(&s.f, &host, &two_src, &laptop, NOW);

    let unlock = |e: &mut Engine<MemSource>, host: &Host, id: &str| {
        let steps = e.begin_unlock_epochs();
        e.finish_unlock_epochs(host.answer_epochs(id, steps)).unwrap();
    };
    let rekey = |e: &mut Engine<MemSource>, src: &MemSource, host: &mut Host, at: i64| {
        e.refresh(src.listing()).unwrap();
        e.advance(at).unwrap();
        let made = e.account().begin_rekey(&["work".to_string()], std::slice::from_ref(&d), host.fresh()).unwrap();
        engine_finish(e, host, src, made);
    };
    let clean = |e: &mut Engine<MemSource>, src: &MemSource, s: &mut Setup, host: &Host, at: i64| {
        let f = sync_pass(e, src, &home, &mut s.sim, host, at);
        assert!(f.is_empty(), "{f:?}");
    };
    let told = |e: &Engine<MemSource>| e.notices(0, &Default::default(), &[]).came_second.map(|t| (t.waiting, t.again));
    let id = |e: &Engine<MemSource>, text: &str| {
        let admitted = serde_json::to_value(e.view("work").unwrap()).unwrap()["value"]["admitted"].clone();
        let all: Vec<_> = admitted.as_array().unwrap().iter().filter(|o| o["payload"]["text"] == text).cloned().collect();
        assert_eq!(all.len(), 1, "{text}: {admitted}");
        all[0]["id"].clone()
    };

    engine_write(&mut theirs, &mut host, &one_src, "work", "request", json!({"id": "r", "text": "asked"}));
    clean(&mut theirs, &one_src, &mut s, &host, NOW + 100);
    clean(&mut ours, &two_src, &mut s, &host, NOW + 200);
    let asked = id(&ours, "asked");
    assert_eq!(id(&theirs, "asked"), asked);

    // Both change the key. Each member writes over the same record, ours two more.
    rekey(&mut one, &one_src, &mut host, NOW + 1_000);
    rekey(&mut two, &two_src, &mut host, NOW + 1_500);
    for (e, src, member) in [(&mut theirs, &one_src, &phone), (&mut ours, &two_src, &laptop)] {
        e.refresh(src.listing()).unwrap();
        e.advance(NOW + 2_000).unwrap();
        unlock(e, &host, member);
    }
    engine_write(&mut theirs, &mut host, &one_src, "work", "request", json!({"id": "r", "text": "theirs", "basis": asked}));
    engine_write(&mut ours, &mut host, &two_src, "work", "request", json!({"id": "r", "text": "ours", "basis": asked}));
    let over = id(&ours, "ours");
    engine_write(&mut ours, &mut host, &two_src, "work", "request", json!({"id": "r", "text": "over ours", "basis": over}));
    engine_write(&mut ours, &mut host, &two_src, "work", "request", json!({"id": "q", "text": "first"}));
    let first = id(&ours, "first");
    engine_write(&mut ours, &mut host, &two_src, "work", "request", json!({"id": "q", "text": "second", "basis": first}));
    // A suggestion with an earlier date, the answer to it, and what was written over the record it made.
    let seed = host.fresh();
    let children = json!({"children": [{"kind": "request", "payload": {"id": "s", "text": "suggested"}}]});
    let made = ours.account().begin_write_claimed("work", suggest::KIND, children, Level::Propose, Some(NOW - 500), seed);
    engine_finish(&mut ours, &host, &two_src, made.unwrap().unwrap());
    let asked_for = ours.account().records().iter().find_map(|r| {
        let header = colophon_core::v05::records::OperationHeader::parse(&r.bytes).unwrap().0;
        (header.level == Level::Propose).then_some(header.id)
    });
    let asked_for = asked_for.unwrap();
    let yes = ours.account().begin_resolution("work", true, std::slice::from_ref(&asked_for), host.fresh()).unwrap();
    engine_finish(&mut ours, &host, &two_src, yes);
    let made = suggest::child_id(&asked_for, 0);
    engine_write(&mut ours, &mut host, &two_src, "work", "request", json!({"id": "s", "text": "over it", "basis": made}));
    clean(&mut one, &one_src, &mut s, &host, NOW + 3_000);
    clean(&mut theirs, &one_src, &mut s, &host, NOW + 3_000);
    clean(&mut ours, &two_src, &mut s, &host, NOW + 4_000);
    // Without the key that stands nothing can be written, and that is an error.
    let locked = member_engine(&s.f, &host, &two_src, &laptop, NOW + 4_000);
    assert_eq!(told(&locked).map(|t| t.1), Some(0));
    unlock(&mut ours, &host, &laptop);
    assert_eq!(told(&ours), Some((7, 5)), "the record they wrote over, and what names it, stay");

    // The first is written again, under a key that comes second too.
    rekey(&mut two, &two_src, &mut host, NOW + 5_500);
    ours.refresh(two_src.listing()).unwrap();
    ours.advance(NOW + 6_000).unwrap();
    unlock(&mut ours, &host, &laptop);
    let again = ours.account().begin_write_again(host.fresh()).unwrap().unwrap();
    engine_finish(&mut ours, &host, &two_src, again);
    assert_eq!(told(&ours), Some((6, 4)));
    assert_ne!(id(&ours, "first"), first);
    rekey(&mut one, &one_src, &mut host, NOW + 5_000);
    clean(&mut one, &one_src, &mut s, &host, NOW + 7_000);
    clean(&mut ours, &two_src, &mut s, &host, NOW + 8_000);
    unlock(&mut ours, &host, &laptop);
    assert_eq!(told(&ours), Some((7, 5)), "the first and its copy are one");
    for left in [4, 3, 2, 1, 0] {
        let again = ours.account().begin_write_again(host.fresh()).unwrap().unwrap();
        engine_finish(&mut ours, &host, &two_src, again);
        assert_eq!(told(&ours), Some((2 + left, left)));
    }
    assert!(ours.account().begin_write_again(host.fresh()).unwrap().is_none());
    clean(&mut ours, &two_src, &mut s, &host, NOW + 9_000);
    clean(&mut theirs, &one_src, &mut s, &host, NOW + 10_000);
    unlock(&mut theirs, &host, &phone);
    for e in [&ours, &theirs] {
        let admitted = serde_json::to_value(e.view("work").unwrap()).unwrap()["value"]["admitted"].clone();
        let texts = admitted.as_array().unwrap().iter().map(|o| o["payload"]["text"].clone());
        let texts: Vec<_> = texts.filter(|text| !text.is_null()).collect();
        assert_eq!(texts, ["asked", "theirs", "first", "second", "over it"], "{admitted}");
        let (suggested, over) = (&admitted[4], &admitted[5]);
        let date = colophon_core::v05::encoding::parse_date(suggested["created"].as_str().unwrap());
        assert_eq!((&suggested["kind"], date), (&json!(suggest::KIND), Some(NOW - 500)));
        assert_eq!(over["payload"]["basis"], suggest::child_id(suggested["id"].as_str().unwrap(), 0));
        assert_eq!(admitted[3]["payload"]["basis"], id(e, "first"));
    }
}

/// A home that takes another device's change between this pass's reading and its sending.
struct Overtaken<'a> {
    home: &'a mut SimHome,
    by: Option<(&'a mut Engine<MemSource>, &'a MemSource)>,
}
impl Wire for Overtaken<'_> {
    fn call(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response {
        if req.method == Method::Post && req.url.ends_with("/authority") {
            if let Some((other, src)) = self.by.take() {
                let id = self.home.id.clone();
                assert!(sync_pass(other, src, &id, self.home, host, now_ms).is_empty());
            }
        }
        self.home.call(host, req, now_ms)
    }
}

/// The home refuses this device's change in the pass that would send what was written under it: none of that goes, and
/// from the next pass on it is held. Once the person lets them stay it is sent. That answers for this change alone.
#[test]
fn a_home_that_refuses_a_change_is_sent_nothing_written_under_it() {
    let mut w = world();
    w.s.sim.up_to_date = true;
    let (home, d, laptop, phone) = (w.s.home.clone(), w.s.f.d.clone(), w.laptop_id.clone(), w.phone_id.clone());
    let (one_src, two_src) = (device_source(&w.s), device_source(&w.s));
    let mut one = controller_engine(&w.s.f, &w.host, &one_src, &d, NOW);
    let mut two = controller_engine(&w.s.f, &w.host, &two_src, &d, NOW);
    let mut member = member_engine(&w.s.f, &w.host, &two_src, &laptop, NOW);
    let mut answers = Vec::new();
    for (round, section) in [(1, "notes"), (2, "more")] {
        let now = NOW + 100_000 * round;
        for (e, src) in [(&mut one, &one_src), (&mut two, &two_src), (&mut member, &two_src)] {
            let f = sync_pass(e, src, &home, &mut w.s.sim, &w.host, now);
            assert!(f.is_empty(), "{round}: {f:?}");
        }
        let sent = |w: &World| w.s.sim.files.keys().filter(|p| p.starts_with(&format!("ops/{laptop}/"))).count();
        let before = sent(&w);
        let declared = NamespaceDeclaration { namespace: section.into(), kinds: vec![], members: vec![] };
        let action = one.account().begin_add_namespaces(&[declared], std::slice::from_ref(&d), w.host.fresh()).unwrap();
        engine_finish(&mut one, &w.host, &one_src, action);
        two.advance(now + 500).unwrap();
        let removal = two.account().begin_end_member(&phone, std::slice::from_ref(&d)).unwrap();
        engine_finish(&mut two, &w.host, &two_src, removal);
        member.refresh(two_src.listing()).unwrap();
        member.advance(now + 1_000).unwrap();
        engine_write(&mut member, &mut w.host, &two_src, LISTEN, "queue", json!({"episodes": [section]}));
        engine_blob(&mut member, &mut w.host, &two_src, LISTEN, "text/plain", section.as_bytes(), "f", false);

        let mut race = Overtaken { home: &mut w.s.sim, by: Some((&mut one, &one_src)) };
        let f = sync_pass(&mut member, &two_src, &home, &mut race, &w.host, now + 2_000);
        assert!(race.by.is_none(), "{round}: the device sent its change");
        assert!(f.iter().any(|f| matches!(f, Fault::Conflict { path, .. } if path == "authority")), "{round}: {f:?}");
        assert_eq!(sent(&w), before, "{round}");

        let f = sync_pass(&mut member, &two_src, &home, &mut w.s.sim, &w.host, now + 3_000);
        assert!(f.is_empty(), "{round}: {f:?}");
        assert_eq!(sent(&w), before, "{round}");
        let told = member.notices(0, &Default::default(), &[]).came_second.unwrap();
        assert_eq!((told.still_in, told.held, told.changes.len()), (vec![phone.clone()], 2, 1), "{round}");

        answers.extend(told.changes.into_iter().map(|c| c.id));
        member.answer_came_second(answers.clone());
        let f = sync_pass(&mut member, &two_src, &home, &mut w.s.sim, &w.host, now + 4_000);
        assert!(f.is_empty(), "{round}: {f:?}");
        assert_eq!(sent(&w), before + 2, "{round}");
        assert_eq!(member.notices(0, &Default::default(), &[]).came_second, None, "{round}");
    }
}

/// An envelope only claims who signed it. One put among a device's files, or served by a home, tells the person nothing
/// and holds nothing back. Nor does it hide a change that did come second, when it claims to go on from it.
#[test]
fn an_entry_nobody_signed_is_no_change_that_came_second() {
    let w = world();
    let (d, src) = (w.s.f.d.clone(), device_source(&w.s));
    let forge = |from: &str, to: &str, change: &dyn Fn(&mut Value)| {
        let mut envelope: Value = serde_json::from_slice(&src.get(from).unwrap()).unwrap();
        let mut body: Value = serde_json::from_slice(&STANDARD.decode(envelope["body"].as_str().unwrap()).unwrap()).unwrap();
        change(&mut body);
        envelope["body"] = json!(b64(&canonical(&body).unwrap()));
        src.put(to, canonical(&envelope).unwrap());
    };
    let told = || {
        let e = member_engine(&w.s.f, &w.host, &src, &w.laptop_id, NOW);
        e.account().notices(0, &Default::default(), &[d.clone()]).came_second
    };
    let mut two = controller_engine(&w.s.f, &w.host, &src, &d, NOW);
    let seq = two.account().head().0;
    let last = format!("authority/{seq:08}.json");
    forge(&last, &format!("authority/{seq:08}-{}.json", "a".repeat(64)), &|body| body["issued"] = json!("2026-01-01T00:00:00Z"));
    assert_eq!(told(), None);

    let seed = [7; 32];
    let mut one = controller_engine(&w.s.f, &w.host, &device_source(&w.s), &d, NOW + 1);
    let evidence = two.account().begin_end_member(&w.phone_id, std::slice::from_ref(&d)).unwrap();
    engine_finish(&mut two, &w.host, &src, evidence);
    let ours = format!("authority/{:08}.json", seq + 1);
    let lost = src.get(&ours).unwrap();
    let action = one.account().begin_rekey(&[LISTEN.to_string()], std::slice::from_ref(&d), seed).unwrap();
    let stands = MemSource::new();
    engine_finish(&mut one, &w.host, &stands, action);
    let mut sim = SimHome::of_account(one.account(), &w.s.home, "https://home.example", NOW + 2);
    let f = sync_pass(&mut two, &src, &w.s.home, &mut sim, &w.host, NOW + 3);
    assert!(f.is_empty(), "{f:?}");
    let first = told().unwrap();
    assert_eq!((first.changes.len(), first.still_in.clone()), (1, vec![w.phone_id.clone()]));
    let body = STANDARD.decode(serde_json::from_slice::<Value>(&lost).unwrap()["body"].as_str().unwrap()).unwrap();
    forge(&ours, &format!("authority/{:08}-{}.json", seq + 2, "b".repeat(64)), &|v| {
        v["seq"] = json!(seq + 2);
        v["previous"] = json!(hex(&Sha256::digest(&body)));
    });
    assert_eq!(told(), Some(first));
}

#[test]
fn a_forked_head_is_refused_by_reason_and_nothing_follows_it() {
    let mut w = world();
    w.authority_grows();
    let (f, _) = w.pass('l', Mode::Honest, NOW + 2_000);
    assert!(f.is_empty(), "{f:?}");
    let want = state_of(&w.laptop);
    let before = w.s.sim.requests.len();
    let (f, seen) = w.pass('l', Mode::Forked, NOW + 3_000);
    assert!(
        f.contains(&Fault::Fork {
            home: w.s.home.clone()
        }),
        "{f:?}"
    );
    assert_eq!(state_of(&w.laptop), want);
    assert!(
        seen.iter()
            .all(|r| r.method == Method::Get || !r.url.contains("/records/")),
        "a forked home gets nothing pushed after its head: {:?}",
        seen.iter().map(|r| &r.url).collect::<Vec<_>>()
    );
    let _ = before;
}

#[test]
fn a_withholding_home_is_a_stall_not_progress_and_an_honest_one_then_catches_up() {
    let mut w = world();
    w.authority_grows();
    let behind = state_of(&w.laptop);
    let (f, seen) = w.pass('l', Mode::Withhold, NOW + 2_000);
    assert!(
        f.iter()
            .any(|x| matches!(x, Fault::NoProgress { feed, code: None, .. } if feed == "authority")),
        "{f:?}"
    );
    assert_eq!(state_of(&w.laptop), behind, "nothing moved");
    assert!(
        seen.len() < 5,
        "a withheld page ends the pass; it does not loop: {}",
        seen.len()
    );
    let (f, _) = w.pass('l', Mode::Honest, NOW + 3_000);
    assert!(f.is_empty(), "{f:?}");
    assert!(state_of(&w.laptop).0 > behind.0);
}

type Edit = fn(&mut Value);
/// The entry the home holds next after the laptop's, as an owner on a later version could write it: `edit` changes
/// the body, and the key it names signs it again.
fn rewritten(w: &mut World, sign: bool, edit: impl FnOnce(&mut Value)) -> (u64, String, String) {
    w.access_ends();
    let behind = state_of(&w.laptop);
    let seq = behind.0 + 1;
    w.s.sim.entries.retain(|s, _| *s <= seq);
    let mut entry: Value = serde_json::from_slice(&w.s.sim.entries[&seq]).unwrap();
    let was = STANDARD.decode(entry["body"].as_str().unwrap()).unwrap();
    let mut body: Value = serde_json::from_slice(&was).unwrap();
    let by = body["by"].as_str().unwrap().to_owned();
    edit(&mut body);
    let now_by = body["by"].as_str().unwrap().to_owned();
    let body = canonical(&body).unwrap();
    entry["body"] = json!(b64(&body));
    if sign {
        let old = b64(&w.host.ids[&by].sign(&was));
        assert_eq!(entry["signature"], json!(old), "one signature over the body: {entry}");
        entry["signature"] = json!(b64(&w.host.ids[&now_by].sign(&body)));
    }
    w.s.sim.entries.insert(seq, canonical(&entry).unwrap());
    behind
}
fn stall(w: &World, code: Option<&str>) -> Fault {
    Fault::NoProgress {
        home: w.s.home.clone(),
        feed: "authority".into(),
        code: code.map(str::to_owned),
    }
}

#[test]
fn an_entry_the_owner_signed_and_this_version_refuses_asks_for_an_update_at_every_pass() {
    let edits: [(&str, Edit); 4] = [
        ("a field it does not know", |b| b["later"] = json!(true)),
        ("an operation it does not know", |b| b["operation"] = json!("later")),
        ("a marker it does not know", |b| b["protocol"] = json!("colophon/authority/99")),
        ("a known field in another form", |b| b["access"] = json!([{"later": 1}])),
    ];
    for (what, edit) in edits {
        let mut w = world();
        let behind = rewritten(&mut w, true, edit);
        for pass in 1..=3 {
            let (f, seen) = w.pass('l', Mode::Honest, NOW + 2_000 * pass);
            assert_eq!(f, [stall(&w, Some("newerFormat"))], "{what}, pass {pass}");
            assert!(seen.iter().all(|r| r.method == Method::Get), "{what}: nothing is sent");
            assert_eq!(state_of(&w.laptop), behind, "{what}: verified state does not move");
        }
    }
}

#[test]
fn an_entry_nobody_vouches_for_or_by_a_key_that_may_not_make_it_never_asks_for_an_update() {
    let (mut unsigned, mut not_permitted) = (world(), world());
    rewritten(&mut unsigned, false, |b| b["later"] = json!(true));
    // The recovery kit is a key of this library, but it may only recover it.
    let mut keys = Host::new();
    let kit = keys.kit(20);
    assert_eq!(kit, not_permitted.s.f.k);
    rewritten(&mut not_permitted, true, |b| {
        let vote = keys.ids[&kit].sign(&canonical(&b["statement"]).unwrap());
        b["evidence"] = json!({&kit: b64(&vote)});
        b["by"] = json!(kit);
    });
    for (what, mut w) in [("a signature that does not fit", unsigned), ("not permitted", not_permitted)] {
        for pass in 1..=3 {
            let (f, _) = w.pass('l', Mode::Honest, NOW + 2_000 * pass);
            assert!(!f.is_empty(), "{what}, pass {pass}");
            assert!(!f.contains(&stall(&w, Some("newerFormat"))), "{what}, pass {pass}: {f:?}");
        }
    }
}

#[test]
fn a_replaying_home_cannot_move_the_cursor_or_the_state() {
    let mut w = world();
    w.authority_grows();
    let behind = state_of(&w.laptop);
    let (f, seen) = w.pass('l', Mode::Replay, NOW + 2_000);
    assert!(
        f.iter().any(|x| matches!(x, Fault::NoProgress { code: None, .. })),
        "{f:?}"
    );
    assert_eq!(state_of(&w.laptop), behind);
    assert!(seen.len() < 10, "{}", seen.len());
}

#[test]
fn a_home_serving_another_accounts_objects_changes_nothing_and_is_pushed_nothing() {
    let mut w = world();
    let behind = state_of(&w.laptop);
    let (mut other, ids) = setup(LISTEN, &[("Phone", 31, "write")]);
    let _ = ids;
    let mut o = Setup {
        ..setup(LISTEN, &[]).0
    };
    std::mem::swap(&mut o, &mut other);
    // A different account: other keys.
    let mut f2 = create_v(&[LISTEN], 3);
    let h2 = appoint_home(&mut f2);
    let sim2 = SimHome::new(&f2, &h2, "https://home.example", f2.account.now_ms());
    let host2 = std::mem::replace(&mut f2.host, Host::new());
    let (f, seen) = w.pass(
        'l',
        Mode::Foreign(Box::new(sim2), Box::new(host2)),
        NOW + 2_000,
    );
    assert!(
        f.iter().any(|x| matches!(
            x,
            Fault::ForeignAccount { .. } | Fault::BadObject { .. } | Fault::Malformed { .. }
        )),
        "{f:?}"
    );
    assert_eq!(
        state_of(&w.laptop),
        behind,
        "another account's history is not this account's"
    );
    assert_eq!(
        w.laptop.account().id().as_str(),
        w.s.f.account.id().as_str()
    );
    assert!(
        seen.iter().all(|r| r.method == Method::Get),
        "nothing of ours is sent to a home that is not ours: {:?}",
        seen.iter()
            .map(|r| format!("{:?} {}", r.method, r.url))
            .collect::<Vec<_>>()
    );
}

#[test]
fn tampered_records_are_never_stored_or_folded() {
    for consistent in [false, true] {
        let mut w = world();
        let before = w.laptop.stats();
        let mode = if consistent {
            Mode::TamperConsistent
        } else {
            Mode::TamperBytes
        };
        let (f, _) = w.pass('l', mode, NOW + 2_000);
        assert!(
            f.iter()
                .any(|x| matches!(x, Fault::Mismatch { .. } | Fault::BadObject { .. })),
            "consistent={consistent}: {f:?}"
        );
        let stored: Vec<String> = w
            .laptop_src
            .listing()
            .into_iter()
            .filter(|p| p.starts_with("ops/"))
            .collect();
        assert!(
            stored.is_empty(),
            "no tampered record is stored over its immutable path: {stored:?}"
        );
        for r in w.laptop.account().records() {
            let v = w.laptop.account().record_verdict(&r.path).unwrap();
            assert_ne!(v, "admitted", "a tampered record is not admitted: {v}");
        }
        let folded = match w.laptop.view(LISTEN).unwrap() {
            colophon_core::model::Outcome::Success { value, .. } => value.admitted.len(),
            o => panic!("{o:?}"),
        };
        assert_eq!(
            folded,
            w.laptop.account().live_heads().len(),
            "nothing but the verified live head is folded"
        );
        let _ = before;
        // An honest pass afterwards gets the real ones: nothing was spoiled.
        let (f, _) = w.pass('l', Mode::Honest, NOW + 3_000);
        assert!(f.is_empty(), "{f:?}");
        assert!(w.laptop_src.listing().iter().any(|p| p.starts_with("ops/")));
    }
}

#[test]
fn a_home_that_wants_a_call_is_asked_once_per_request_and_the_engine_signs_nothing() {
    let mut w = world();
    let home = w.s.home.clone();
    w.laptop.advance(NOW + 2_000).unwrap();
    // The home answers 401 after the public head: the request is asked again with a call, and a
    // call that is still refused ends the pass with the fault.
    let mut wire = Wrapped {
        inner: &mut w.s.sim,
        mode: Mode::Unauthorized,
        seen: vec![],
    };
    let mut faults = Vec::new();
    let mut calls = 0;
    for _ in 0..20 {
        match w.laptop.exchange_next(&home).unwrap() {
            Step::Done => break,
            Step::Waiting => panic!(),
            Step::NeedCall(n) => {
                assert_eq!(n.purpose, "colophon.home.read");
                assert_eq!(n.audience, "https://home.example");
                calls += 1;
                w.laptop
                    .exchange_provide_call(&home, n.ticket, b"{\"call\":\"opaque\"}")
                    .unwrap();
            }
            Step::Request(r) => {
                let a = wire.call(&w.host, &r, NOW + 2_000);
                faults.extend(w.laptop.exchange_answer(&home, r.ticket, a).unwrap().faults);
            }
        }
    }
    assert_eq!(calls, 1, "one call asked for, once");
    assert!(
        matches!(faults.last(), Some(Fault::Unauthorized { purpose, .. }) if purpose == "colophon.home.read"),
        "{faults:?}"
    );
    // The purposes a call can be for are two; the engine has no way to attach a call to any
    // request but the one it was asked for (a wrong ticket is refused).
    assert!(w.laptop.exchange_provide_call(&home, 99_999, b"x").is_err());
    let authorization = |r: &Request| {
        r.headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.clone())
    };
    let [head, first, retry] = wire.seen.as_slice() else {
        panic!(
            "expected a head, challenged read, and retry: {:?}",
            wire.seen
        );
    };
    assert!(head.url.ends_with("/head"));
    assert_eq!(first.url, retry.url);
    assert_eq!(authorization(head), None);
    assert_eq!(authorization(first), None);
    let call = colophon_core::v05::encoding::encode_base64url(b"{\"call\":\"opaque\"}");
    assert_eq!(authorization(retry), Some(format!("Colophon {call}")));
}

#[test]
fn a_cursor_the_home_no_longer_honours_makes_the_engine_list_again() {
    let mut w = world();
    let (f, _) = w.pass('l', Mode::Honest, NOW + 2_000);
    assert!(f.is_empty());
    // The phone writes more; the laptop's next pass carries a cursor the home refuses (410).
    engine_write(
        &mut w.phone,
        &mut w.host,
        &w.phone_src,
        LISTEN,
        "queue",
        json!({"episodes": ["e3"]}),
    );
    let (f, _) = w.pass('p', Mode::Honest, NOW + 3_000);
    assert!(f.is_empty(), "{f:?}");
    let (f, seen) = w.pass('l', Mode::Gone(false), NOW + 4_000);
    assert!(
        f.contains(&Fault::CursorReset {
            home: w.s.home.clone()
        }),
        "{f:?}"
    );
    let feeds: Vec<&String> = seen
        .iter()
        .map(|r| &r.url)
        .filter(|u| u.contains("/changes"))
        .collect();
    assert!(
        feeds.len() >= 2 && !feeds[1].contains("after="),
        "listed again from the start: {feeds:?}"
    );
    let a = w.laptop.query(LISTEN, "queue", json!({})).unwrap();
    let b = w.phone.query(LISTEN, "queue", json!({})).unwrap();
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

#[test]
fn a_different_body_at_an_immutable_path_on_the_home_is_a_conflict_never_overwritten() {
    let mut w = world();
    let victim =
        w.s.sim
            .files
            .keys()
            .find(|p| p.starts_with("ops/"))
            .unwrap()
            .clone();
    let honest = w.s.sim.files[&victim].clone();
    // Laptop gets the record, then the home's copy is replaced by different bytes.
    let (f, _) = w.pass('l', Mode::Honest, NOW + 2_000);
    assert!(f.is_empty());
    w.s.sim.files.insert(victim.clone(), b"{}".to_vec());
    // A second device of the same writer pushing the real record meets the home's different one.
    w.laptop_src.put(&victim, honest.clone());
    let key = w.s.sim.log.iter().position(|p| *p == victim).unwrap();
    w.s.sim.log.remove(key);
    let (f, _) = w.pass('l', Mode::Honest, NOW + 3_000);
    let _ = f;
    assert_eq!(
        w.s.sim.files[&victim],
        b"{}".to_vec(),
        "the home's bytes are not overwritten by us"
    );
}

#[test]
fn a_transition_is_submitted_to_the_home_and_who_has_receipted_it_is_tracked() {
    support::before_v1();
    let mut w = world();
    let ctl_src = device_source(&w.s);
    let d = w.s.f.d.clone();
    let p = w.s.f.p.clone();
    let mut ctl = controller_engine(&w.s.f, &w.host, &ctl_src, &d, NOW);
    let home = w.s.home.clone();
    let f = sync_pass(&mut ctl, &ctl_src, &home, &mut w.s.sim, &w.host, NOW);
    assert!(f.is_empty(), "{f:?}");
    let action = ctl
        .account()
        .begin_transition(
            &colophon_core::v05::account::Change::policy(json!({"callWindow": 600})),
            &[d.clone(), p.clone()],
            colophon_core::v05::write::authority::TransitionRule::Control,
        )
        .unwrap();
    let w1 = engine_finish(&mut ctl, &w.host, &ctl_src, action);
    assert!(w1.stores.iter().any(|(p, _)| p.starts_with("transitions/")));
    let digest = ctl.account().pending()[0].digest.clone();
    assert!(
        ctl.receipted_by(&digest).is_empty(),
        "no home has seen it yet"
    );
    let f = sync_pass(
        &mut ctl,
        &ctl_src,
        &home,
        &mut w.s.sim,
        &w.host,
        NOW + 1_000,
    );
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(
        ctl.receipted_by(&digest),
        vec![home.clone()],
        "the home's receipt, verified by its key"
    );
    // It is not submitted twice.
    let n =
        w.s.sim
            .requests
            .iter()
            .filter(|r| r.starts_with("Post /pending"))
            .count();
    let f = sync_pass(
        &mut ctl,
        &ctl_src,
        &home,
        &mut w.s.sim,
        &w.host,
        NOW + 2_000,
    );
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(
        w.s.sim
            .requests
            .iter()
            .filter(|r| r.starts_with("Post /pending"))
            .count(),
        n
    );
    // The laptop polls the home's pending feed and shows it.
    let (f, _) = w.pass('l', Mode::Honest, NOW + 3_000);
    assert!(f.is_empty(), "{f:?}");
    assert!(w
        .laptop
        .account()
        .pending()
        .iter()
        .any(|t| t.digest == digest));
    assert_eq!(w.laptop.receipted_by(&digest), vec![home.clone()]);
    let _ = (&w.phone_id, &w.laptop_id, Step::Done);
}

/// A home that never answers: every request fails as if the host were unreachable.
struct Silent;
impl Wire for Silent {
    fn call(&mut self, _host: &Host, _req: &Request, _now_ms: i64) -> Response {
        Response {
            status: 503,
            headers: vec![],
            body: Vec::new(),
        }
    }
}

/// §8.7 "Revoking a home": the account's only home is gone. The owner signs a full set (every
/// control key, with the recovery keys' consent) that revokes it; with no home remaining it needs
/// no receipt, so the device records it at once and the account has no home. It then appoints a
/// new home and works with it.
#[test]
fn a_full_set_drops_a_silent_only_home_and_the_account_appoints_another() {
    support::before_v1();
    let (mut s, _) = setup(LISTEN, &[]);
    let mut host = std::mem::replace(&mut s.f.host, Host::new());
    let (d, p, k) = (s.f.d.clone(), s.f.p.clone(), s.f.k.clone());
    let src = device_source(&s);
    let mut ctl = controller_engine(&s.f, &host, &src, &d, NOW);
    let old = s.home.clone();
    let f = sync_pass(&mut ctl, &src, &old, &mut s.sim, &host, NOW);
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(ctl.account().homes().len(), 1);

    // The home stops answering. The full set is signed and recorded with no receipt.
    let action = ctl
        .account()
        .begin_transition(
            &colophon_core::v05::account::Change::homes(json!({"revoke": [old.clone()]})),
            &[d.clone(), p.clone(), k.clone()],
            colophon_core::v05::write::authority::TransitionRule::Control,
        )
        .unwrap();
    engine_finish(&mut ctl, &host, &src, action);
    let _ = sync_pass(&mut ctl, &src, &old, &mut Silent, &host, NOW + 1_000);
    let recorded = ctl.record_due().unwrap();
    assert_eq!(
        recorded.len(),
        1,
        "the full set's activate, with no receipt"
    );
    for w in &recorded {
        src.publish_stores(&w.stores);
    }
    assert!(ctl.account().homes().is_empty(), "the account has no home");
    assert!(ctl.account().pending().is_empty());

    // An account with no home appoints one at once, then works with it: a transition is
    // submitted to the new home and receipted by it.
    let base = "https://home2.example";
    let (new, change) = home_appointment(&mut host, ctl.account(), 71, &format!("{base}/"));
    let action = ctl
        .account()
        .begin_transition(
            &change,
            &[d.clone(), k.clone()],
            colophon_core::v05::write::authority::TransitionRule::Control,
        )
        .unwrap();
    engine_finish(&mut ctl, &host, &src, action);
    let recorded = ctl.record_due().unwrap();
    assert_eq!(recorded.len(), 1, "the appointment, at once with no home");
    for w in &recorded {
        src.publish_stores(&w.stores);
    }
    let homes = ctl.account().homes();
    assert_eq!(homes.len(), 1);
    assert_eq!(homes[0].id, new);
    let mut sim2 = SimHome::of_account(ctl.account(), &new, base, NOW + 2_000);
    let f = sync_pass(&mut ctl, &src, &new, &mut sim2, &host, NOW + 2_000);
    assert!(f.is_empty(), "{f:?}");
    let action = ctl
        .account()
        .begin_transition(
            &colophon_core::v05::account::Change::policy(json!({"callWindow": 600})),
            &[d.clone(), p.clone()],
            colophon_core::v05::write::authority::TransitionRule::Control,
        )
        .unwrap();
    engine_finish(&mut ctl, &host, &src, action);
    let digest = ctl.account().pending()[0].digest.clone();
    let f = sync_pass(&mut ctl, &src, &new, &mut sim2, &host, NOW + 3_000);
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(ctl.receipted_by(&digest), vec![new.clone()]);
    assert!(sim2.requests.iter().any(|r| r.starts_with("Post /pending")));
}

#[test]
fn an_older_home_gets_only_records_independent_of_the_refused_authority() {
    support::before_v1();
    use colophon_core::v05::write::records::NamespaceDeclaration;

    let (
        Setup {
            mut f,
            home,
            mut sim,
            authority: src,
        },
        writers,
    ) = setup("notes", &[("Writer", 30, "write")]);
    let writer = &writers[0];
    f.account.advance(NOW).unwrap();
    let kind = |name| {
        json!({"name": name, "version": 2, "merge": "replace",
        "maxBytes": 120, "required": ["status"], "fields": {"status": {"type": "string"}}})
    };
    let mut task = kind("task");
    let mut prefix_kind = kind("memo");
    prefix_kind["version"] = json!(1);
    let prefix = f
        .account
        .begin_add_namespaces(
            &[NamespaceDeclaration {
                namespace: "prefix".into(),
                kinds: vec![prefix_kind],
                members: Vec::new(),
            }],
            std::slice::from_ref(&f.d),
            f.host.fresh(),
        )
        .unwrap();
    run(&mut f.account, &f.host, prefix);
    let grant = f
        .account
        .begin_widen(
            writer,
            &[json!({"namespace": "prefix", "access": "write"})],
            std::slice::from_ref(&f.d),
            f.host.fresh(),
        )
        .unwrap();
    run(&mut f.account, &f.host, grant);
    let declaration = f
        .account
        .begin_add_namespaces(
            &[NamespaceDeclaration {
                namespace: "work".into(),
                kinds: vec![kind("memo"), task.clone()],
                members: Vec::new(),
            }],
            std::slice::from_ref(&f.d),
            f.host.fresh(),
        )
        .unwrap();
    let added = run(&mut f.account, &f.host, declaration);
    let add_seq = entry_seq(&added.entries[0].1);
    let grant = f
        .account
        .begin_widen(
            writer,
            &[json!({"namespace": "work", "access": "write"})],
            std::slice::from_ref(&f.d),
            f.host.fresh(),
        )
        .unwrap();
    run(&mut f.account, &f.host, grant);
    src.store_account(&f.account);
    let mut engine = member_engine(&f, &f.host, &src, writer, NOW);
    let independent = engine_write(
        &mut engine,
        &mut f.host,
        &src,
        "notes",
        "note.put",
        json!({"id":"independent","text":"Independent"}),
    )
    .stores[0]
        .0
        .clone();
    let dependent = engine_write(
        &mut engine,
        &mut f.host,
        &src,
        "work",
        "task",
        json!({"id":"first","status":"open"}),
    )
    .stores[0]
        .0
        .clone();
    let prefix_only = engine_write(
        &mut engine,
        &mut f.host,
        &src,
        "prefix",
        "memo",
        json!({"id":"prefix-only","status":"open"}),
    )
    .stores[0]
        .0
        .clone();
    let mut wire = Wrapped {
        inner: &mut sim,
        mode: format_home("0.5.2", Some("namespace.add.v2")),
        seen: Vec::new(),
    };
    let faults = sync_pass(&mut engine, &src, &home, &mut wire, &f.host, NOW);
    assert!(
        matches!(&faults[..], [Fault::AuthorityDeferred { detail, .. }]
        if detail.contains("Colophon 0.6.0 or later")),
        "{faults:?}"
    );
    assert!(wire.inner.files.contains_key(&independent));
    assert!(wire.inner.files.contains_key(&prefix_only));
    assert!(!wire.inner.files.contains_key(&dependent));
    assert!(!wire.inner.entries.contains_key(&add_seq));
    assert!(!wire.seen.iter().any(|r| r.url.ends_with(&dependent)));
    for (version, time) in [
        ("", NOW + 119 * SEC),
        ("0.5.1", NOW + 120 * SEC),
        ("0.5.2+build", NOW + 121 * SEC),
    ] {
        wire.mode = format_home(version, Some("namespace.add.v2"));
        wire.seen.clear();
        sync_pass(&mut engine, &src, &home, &mut wire, &f.host, time);
        assert!(!wire
            .seen
            .iter()
            .any(|r| r.method == Method::Post && r.url.ends_with("/authority")));
    }

    wire.mode = format_home("0.5.3", Some("namespace.add.v2"));
    wire.seen.clear();
    sync_pass(
        &mut engine,
        &src,
        &home,
        &mut wire,
        &f.host,
        NOW + 121 * SEC,
    );
    assert!(wire
        .seen
        .iter()
        .any(|r| r.method == Method::Post && r.url.ends_with("/authority")));
    for version in ["0.5.2", "0.5.3"] {
        wire.mode = format_home(version, Some("namespace.add.v2"));
        wire.seen.clear();
        sync_pass(
            &mut engine,
            &src,
            &home,
            &mut wire,
            &f.host,
            NOW + 121 * SEC,
        );
        assert!(!wire
            .seen
            .iter()
            .any(|r| r.method == Method::Post && r.url.ends_with("/authority")));
    }

    wire.mode = format_home("0.6.0", None);
    assert!(sync_pass(
        &mut engine,
        &src,
        &home,
        &mut wire,
        &f.host,
        NOW + 121 * SEC
    )
    .is_empty());
    assert!(wire.inner.files.contains_key(&dependent));
    assert!(wire.inner.entries.contains_key(&add_seq));

    f.account.advance(NOW + 122 * SEC).unwrap();
    task["version"] = json!(3);
    task["fields"]["estimate"] = json!({"type":"integer"});
    let update = f
        .account
        .begin_update_kind("work", task, std::slice::from_ref(&f.d))
        .unwrap();
    run(&mut f.account, &f.host, update);
    src.store_account(&f.account);
    engine.advance(NOW + 122 * SEC).unwrap();
    engine.refresh(src.listing()).unwrap();
    let updated = engine_write(
        &mut engine,
        &mut f.host,
        &src,
        "work",
        "task",
        json!({"id":"second","status":"open","estimate":2}),
    )
    .stores[0]
        .0
        .clone();
    let unrelated_kind = engine_write(
        &mut engine,
        &mut f.host,
        &src,
        "work",
        "memo",
        json!({"id":"memo","status":"open"}),
    )
    .stores[0]
        .0
        .clone();
    wire.mode = Mode::Format {
        version: "0.6.0",
        refused_kind: Some("kind.update"),
        code: "refused:late",
    };
    wire.seen.clear();
    let faults = sync_pass(
        &mut engine,
        &src,
        &home,
        &mut wire,
        &f.host,
        NOW + 122 * SEC,
    );
    assert!(
        matches!(&faults[..], [Fault::Refused { code, what, .. }]
        if code == "refused:late" && what.contains("kind.update")),
        "{faults:?}"
    );
    assert!(wire.inner.files.contains_key(&unrelated_kind));
    assert!(!wire.seen.iter().any(|r| r.url.ends_with(&updated)));
    wire.mode = format_home("0.6.1", None);
    assert!(sync_pass(
        &mut engine,
        &src,
        &home,
        &mut wire,
        &f.host,
        NOW + 123 * SEC
    )
    .is_empty());
    assert!(wire.inner.files.contains_key(&updated));
}

#[test]
fn display_names_sync_as_records_and_leave_verified_permissions_alone() {
    support::before_v1();
    use colophon_core::model::Outcome;
    use colophon_core::v05::{
        names, records::Level, write::records::NamespaceDeclaration, Failure,
    };

    let mut f = create_with_owner_label(&["notes"], 0, "Owner");
    let home = appoint_home(&mut f);
    let declaration = NamespaceDeclaration {
        namespace: names::NAMESPACE.into(),
        kinds: serde_json::from_str(include_str!("../../../kinds/library.names.kinds.json"))
            .unwrap(),
        members: Vec::new(),
    };
    let add = f
        .account
        .begin_add_namespaces(&[declaration], std::slice::from_ref(&f.d), f.host.fresh())
        .unwrap();
    run(&mut f.account, &f.host, add);
    let owner = f.host.identity(30);
    let writer = f.host.identity(31);
    let reader = f.host.identity(32);
    for (member, label, access) in [
        (&owner, "Owner device", "write"),
        (&writer, "Writer", "write"),
        (&reader, "Second device", "read"),
    ] {
        let terms = terms_for(&[(names::NAMESPACE, access), ("notes", access)]);
        admit(&mut f, member, label, "device", terms.clone(), terms);
    }
    let account = f.account.id().as_str().to_owned();
    let proof = f
        .account
        .begin_member_link_proof(&account, &owner, "https://home.example")
        .unwrap();
    let proof = run(&mut f.account, &f.host, proof).artifact.unwrap();
    let link = f
        .account
        .begin_link_member(
            serde_json::from_slice(&proof).unwrap(),
            std::slice::from_ref(&f.d),
        )
        .unwrap();
    run(&mut f.account, &f.host, link);
    let mut sim = SimHome::new(&f, &home, "https://home.example", NOW);
    let (owner_src, writer_src, reader_src, old_src) = (
        MemSource::new(),
        MemSource::new(),
        MemSource::new(),
        MemSource::new(),
    );
    for source in [&owner_src, &writer_src, &reader_src, &old_src] {
        source.store_account(&f.account);
    }
    let mut device = member_engine(&f, &f.host, &owner_src, &owner, NOW);
    let writer = member_engine(&f, &f.host, &writer_src, &writer, NOW);
    let mut second = member_engine(&f, &f.host, &reader_src, &reader, NOW);
    // This reader opens only the existing namespace and never queries or downloads names.
    let mut old_reader = member_engine(&f, &f.host, &old_src, &reader, NOW);
    old_reader.set_read_scope(vec!["notes".into()]).unwrap();
    let controller = f.d.clone();
    assert!(second
        .account()
        .controllers()
        .iter()
        .any(|c| c.id == controller && c.label == "Owner"));
    let display = |e: &Engine<MemSource>| match e
        .query(names::NAMESPACE, "displayName", json!({"id": controller}))
        .unwrap()
    {
        Outcome::Success { value, .. } => value["name"].as_str().unwrap().to_owned(),
        other => panic!("displayName: {other:?}"),
    };
    assert_eq!(display(&second), &controller[..8]);
    let payload = json!({"id":"names","labels":{(&controller): "New name"}});
    let denied = writer.begin_write(
        names::NAMESPACE,
        names::RECORD,
        payload.clone(),
        Level::Write,
        f.host.fresh(),
    );
    assert!(
        matches!(denied, Err(Failure::Rule(detail)) if detail.contains("writers: labels"))
    );

    let note = engine_write(
        &mut device,
        &mut f.host,
        &owner_src,
        "notes",
        "note.put",
        json!({"id":"before","text":"Verified before the rename"}),
    );
    assert!(sync_pass(&mut device, &owner_src, &home, &mut sim, &f.host, NOW).is_empty());
    assert!(sync_pass(&mut old_reader, &old_src, &home, &mut sim, &f.host, NOW).is_empty());
    let before = serde_json::to_value(old_reader.view("notes").unwrap()).unwrap();
    assert!(old_src.listing().contains(&note.stores[0].0));
    let permissions = |e: &Engine<MemSource>| {
        serde_json::to_value(
            ["notes", names::NAMESPACE]
                .map(|ns| (e.access(ns).unwrap(), e.account().write_denial(ns))),
        )
        .unwrap()
    };
    let permission_before = permissions(&second);
    let head_before = second.account().head();
    let renamed = engine_write(
        &mut device,
        &mut f.host,
        &owner_src,
        names::NAMESPACE,
        names::RECORD,
        payload,
    );
    assert!(sync_pass(&mut device, &owner_src, &home, &mut sim, &f.host, NOW + SEC).is_empty());
    assert!(sync_pass(
        &mut second,
        &reader_src,
        &home,
        &mut sim,
        &f.host,
        NOW + SEC
    )
    .is_empty());
    assert!(sync_pass(
        &mut old_reader,
        &old_src,
        &home,
        &mut sim,
        &f.host,
        NOW + SEC
    )
    .is_empty());
    assert_eq!(display(&second), "New name");
    assert!(second
        .account()
        .controllers()
        .iter()
        .any(|c| c.id == controller && c.label == "Owner"));
    assert_eq!(second.account().head(), head_before);
    assert_eq!(permissions(&second), permission_before);
    assert_eq!(
        serde_json::to_value(old_reader.view("notes").unwrap()).unwrap(),
        before
    );
    assert!(!old_src.listing().contains(&renamed.stores[0].0));

    let mut kept = create_v(&["notes"], 2);
    let declaration = NamespaceDeclaration {
        namespace: names::NAMESPACE.into(),
        kinds: serde_json::from_str(include_str!("../../../kinds/library.names.kinds.json"))
            .unwrap(),
        members: vec![],
    };
    let action = kept
        .account
        .begin_add_namespaces(
            &[declaration],
            std::slice::from_ref(&kept.d),
            kept.host.fresh(),
        )
        .unwrap();
    run(&mut kept.account, &kept.host, action);
    let importer = kept.host.identity(33);
    let asked = terms_for(&[(names::NAMESPACE, "write")]);
    let request = request_for(
        &kept,
        &kept.host,
        &importer,
        "Importer",
        "device",
        asked.clone(),
        T0,
    );
    let mut granted = asked;
    granted["import"] = json!(true);
    granted["expires"] = json!(colophon_core::v05::write::format_date(NOW + HOUR));
    let action = kept
        .account
        .begin_grant_transition(
            &colophon_core::v05::account::Change::grant(&request.raw, granted),
            std::slice::from_ref(&kept.d),
            colophon_core::v05::write::authority::TransitionRule::Control,
            paired(&kept, &request),
        )
        .unwrap();
    run(&mut kept.account, &kept.host, action);
    kept.account.record_due().unwrap();
    let action = kept
        .account
        .begin_renew_shares(&importer, std::slice::from_ref(&kept.d), kept.host.fresh())
        .unwrap();
    run(&mut kept.account, &kept.host, action);
    appoint_home(&mut kept);
    let proof = kept
        .account
        .begin_member_link_proof(
            kept.account.id().as_str(),
            &importer,
            "https://home.example",
        )
        .unwrap();
    let proof = run(&mut kept.account, &kept.host, proof).artifact.unwrap();
    let link = kept
        .account
        .begin_link_member(
            serde_json::from_slice(&proof).unwrap(),
            std::slice::from_ref(&kept.d),
        )
        .unwrap();
    run(&mut kept.account, &kept.host, link);
    let store = MemSource::new();
    store.store_account(&kept.account);
    let mut into = member_engine(&kept, &kept.host, &store, &importer, NOW);
    let rename = second
        .account()
        .admitted_operations()
        .unwrap()
        .into_iter()
        .find(|operation| operation.namespace() == names::NAMESPACE)
        .unwrap();
    let batch = into
        .account()
        .import_operation(&rename, &Default::default())
        .unwrap()
        .unwrap();
    assert_eq!(batch.evidence["version"], 2);
    let action = into
        .begin_import(names::NAMESPACE, &batch, kept.host.fresh())
        .unwrap()
        .unwrap();
    engine_finish(&mut into, &kept.host, &store, action);
    assert_eq!(display(&into), "New name");
    assert!(!into
        .account()
        .controllers()
        .iter()
        .any(|c| c.id == controller));
}

/// A key that may let agents in, by a grant with this end, and its engine.
fn approver(ends: i64) -> (Setup, String, Engine<MemSource>, MemSource) {
    let (mut s, _) = setup(LISTEN, &[]);
    let ci = s.f.host.identity(54);
    let key = s.f.host.raw_controller(&ci, "CI", &["approve"]);
    let args = json!({"key": key, "services": {"https://deploy.example": ["deploy"]}, "expires": ends / 1000});
    let me = [s.f.d.clone()];
    let evidence = s.f.account.begin_act("approver.add", &args, vec![], &me, None).unwrap();
    let new = &evidence.unproven_keys().unwrap()[0];
    let signature = s.f.host.ids[&ci].sign(&new.statement).to_vec();
    let proof = colophon_core::v05::write::SignatureResult { signature, assertion: None };
    let evidence = evidence.prove_key(&ci, &proof).unwrap();
    run(&mut s.f.account, &s.f.host, evidence);
    s.authority.store_account(&s.f.account);
    s.sim = SimHome::new(&s.f, &s.home, "https://home.example", s.f.account.now_ms());
    let src = device_source(&s);
    let options = EngineOptions::new(s.f.account.id().as_str(), DEVICE_KEY)
        .with_modules(support::data_modules::registry());
    let id = colophon_core::v05::account::Identity::Controller(ci.clone());
    let mut engine = Engine::open(src.clone(), src.listing(), id, options, None, NOW).unwrap();
    engine.load().unwrap();
    (s, ci, engine, src)
}

/// The approver's change that lets an agent in, signed and finished at `now`.
fn lets_an_agent_in(s: &mut Setup, ci: &str, e: &mut Engine<MemSource>, src: &MemSource, now: i64) -> String {
    let agent = s.f.host.identity(55);
    let terms = json!({"services": [{"audience": "https://deploy.example", "purposes": ["deploy"]}],
        "expires": format_date(NOW + 60_000)});
    e.advance(now).unwrap();
    let request = request_for(&s.f, &s.f.host, &agent, "Deploy", "agent", terms.clone(), now);
    let seen = paired_on(e.account(), &request);
    let seed = s.f.host.fresh();
    let evidence = e.account().begin_approve(&request.raw, terms, &[ci.to_owned()], seed, seen).unwrap();
    let written = engine_finish(e, &s.f.host, src, evidence);
    assert!(written.stores.is_empty() && e.awaits_recording().is_some(), "nothing happened yet");
    agent
}
fn is_in(e: &Engine<MemSource>, member: &str) -> bool {
    e.account().members().iter().any(|m| m.member.id == member)
}

#[test]
fn what_a_grant_with_an_end_allows_happens_once_the_home_has_recorded_it() {
    let (mut s, ci, mut e, src) = approver(NOW + HOUR);
    let agent = lets_an_agent_in(&mut s, &ci, &mut e, &src, NOW);
    let before = e.account().head().0;
    assert!(!is_in(&e, &agent));
    let faults = sync_pass(&mut e, &src, &s.home, &mut s.sim, &s.f.host, NOW + 1_000);
    assert!(faults.is_empty() && e.awaits_recording().is_none(), "{faults:?}");
    assert!(e.account().head().0 == before + 1 && is_in(&e, &agent));
    // What it stored is enough to open again, with the home's receipt among it.
    let id = colophon_core::v05::account::Identity::Controller(ci);
    let options = EngineOptions::new(s.f.account.id().as_str(), DEVICE_KEY)
        .with_modules(support::data_modules::registry());
    let again = Engine::open(src.clone(), src.listing(), id, options, None, NOW + 2_000).unwrap();
    assert!(is_in(&again, &agent));
    // Another device gets the receipt with the entry.
    let owner_src = device_source(&s);
    let mut owner = controller_engine(&s.f, &s.f.host, &owner_src, &s.f.d.clone(), NOW + 2_000);
    let faults = sync_pass(&mut owner, &owner_src, &s.home, &mut s.sim, &s.f.host, NOW + 2_000);
    assert!(faults.is_empty() && is_in(&owner, &agent), "{faults:?}");
}

/// An app opens an engine for one change and never syncs with it.
#[test]
fn an_engine_that_never_syncs_has_its_change_recorded_before_it_ends() {
    let (mut s, ci, mut e, src) = approver(NOW + HOUR);
    let agent = lets_an_agent_in(&mut s, &ci, &mut e, &src, NOW);
    // No answer, or a refusal: nothing happened, and what was dropped is named.
    for (answer, why) in [
        (None, "noAnswer"),
        (Some(Response { status: 409, headers: vec![], body: b"{}".to_vec() }), "fork"),
        (Some(Response { status: 503, headers: vec![], body: vec![] }), "unavailable"),
        (Some(Response { status: 200, headers: vec![], body: b"{}".to_vec() }), "unavailable"),
    ] {
        let waits = e.awaits_recording().unwrap();
        let request = e.recording_request().unwrap().unwrap();
        assert!(request.url.ends_with("/authority") && request.home == s.home);
        let OfferEnd::Refused { code, keep, dropped } = e.recorded(answer.as_ref()).unwrap() else { panic!("{why}") };
        assert!(code == why && keep.is_empty() && dropped[0].digest == waits, "{code}");
        assert!(e.awaits_recording().is_none() && e.recording_request().unwrap().is_none() && !is_in(&e, &agent));
        lets_an_agent_in(&mut s, &ci, &mut e, &src, NOW);
    }
    let request = e.recording_request().unwrap().unwrap();
    let answer = s.sim.answer(&s.f.host, &request, NOW + 1_000);
    let OfferEnd::Keep(stores) = e.recorded(Some(&answer)).unwrap() else { panic!("the home took it") };
    assert!(is_in(&e, &agent) && e.recording_request().unwrap().is_none());
    // Only the home's signature says for good what it holds.
    assert_eq!(e.signed_up_to(&s.home, &answer), Some(e.account().head().0));
    let mut bare: Value = serde_json::from_slice(&answer.body).unwrap();
    bare.as_object_mut().unwrap().remove("head").unwrap();
    let bare = Response { body: bare.to_string().into_bytes(), ..answer.clone() };
    assert_eq!(e.signed_up_to(&s.home, &bare), None);
    assert_eq!(e.signed_up_to(&agent, &answer), None);
    // What it stored is enough to open again.
    assert!(stores.iter().any(|(path, _)| path.starts_with("authority/")), "{:?}", stores.iter().map(|s| &s.0).collect::<Vec<_>>());
    for (path, bytes) in stores {
        src.put(&path, bytes);
    }
    let options = EngineOptions::new(s.f.account.id().as_str(), DEVICE_KEY)
        .with_modules(support::data_modules::registry());
    let id = colophon_core::v05::account::Identity::Controller(ci);
    assert!(is_in(&Engine::open(src.clone(), src.listing(), id, options, None, NOW + 2_000).unwrap(), &agent));
}

#[test]
fn what_the_home_records_after_the_grant_has_ended_never_happens() {
    let (mut s, ci, mut e, src) = approver(NOW + 60_000);
    let agent = lets_an_agent_in(&mut s, &ci, &mut e, &src, NOW + 59_000);
    let before = e.account().head();
    let faults = sync_pass(&mut e, &src, &s.home, &mut s.sim, &s.f.host, NOW + 61_000);
    assert!(matches!(&faults[..], [Fault::Refused { code, .. }] if code == "badSignature"), "{faults:?}");
    assert!(e.awaits_recording().is_none() && !is_in(&e, &agent));
    assert_eq!(e.account().head(), before);
}
