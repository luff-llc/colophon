//! Engine admission with a home that has records ahead of the verified authority.
#![allow(clippy::unwrap_used)]
#[path = "v05_engine_support/mod.rs"]
mod support;

use colophon_core::v05::account::Identity;
use colophon_core::v05::encoding::canonical;
use colophon_core::v05::engine::exchange::{Request, Response};
use colophon_core::v05::engine::{Engine, EngineOptions};
use serde_json::{json, Value};
use support::*;

struct PendingPage<'a> {
    home: &'a mut SimHome,
    receipts: Vec<Value>,
    served: bool,
}

impl Wire for PendingPage<'_> {
    fn call(&mut self, host: &Host, request: &Request, now: i64) -> Response {
        if request.url.contains("/pending?after=0") {
            self.served = true;
            let objects: Vec<_> = self
                .receipts
                .iter()
                .enumerate()
                .map(|(i, receipt)| json!({"seq": i + 1, "envelope": receipt}))
                .collect();
            return Response {
                status: 200,
                headers: vec![],
                body: canonical(&json!({"objects": objects,"more": false})).unwrap(),
            };
        }
        self.home.call(host, request, now)
    }
}

#[test]
fn unknown_records_and_orphan_receipts_do_not_survive_intake_or_reload() {
    let ns = "listening.podcasts";
    let now = T0 + 3 * HOUR;
    let (mut s, members) = setup(ns, &[("Reader", 31, "write")]);
    let src = device_source(&s);
    let mut reader = member_engine(&s.f, &s.f.host, &src, &members[0], now);
    let outsider = s.f.host.identity(32);
    let terms = terms_for(&[(ns, "write")]);
    admit(
        &mut s.f,
        &outsider,
        "Writer",
        "device",
        terms.clone(),
        terms,
    );
    let writer_src = MemSource::new();
    writer_src.store_account(&s.f.account);
    let mut writer = member_engine(&s.f, &s.f.host, &writer_src, &outsider, now);
    let mut unknown = Vec::new();
    for i in 0..64 {
        let w = engine_write(
            &mut writer,
            &mut s.f.host,
            &writer_src,
            ns,
            "queue",
            json!({"episodes": [format!("e{i}")]}),
        );
        for (p, b) in w.stores {
            s.sim.log.push(p.clone());
            s.sim.files.insert(p.clone(), b);
            unknown.push(p);
        }
    }
    let mut receipts = Vec::new();
    for i in 0..64 {
        let body = canonical(&json!({"protocol": "colophon/receipt/5", "account": s.sim.account,
            "object": format!("{i:064x}"), "by": s.home, "received": colophon_core::v05::write::format_date(now)})).unwrap();
        receipts.push(
            json!({"body": b64(&body), "signature": b64(&s.f.host.ids[&s.home].sign(&body))}),
        );
    }
    let pending = reader.account().objects().pending.len();
    let mut page = PendingPage {
        home: &mut s.sim,
        receipts: receipts.clone(),
        served: false,
    };
    sync_pass(&mut reader, &src, &s.home, &mut page, &s.f.host, now);
    assert!(page.served);
    assert!(s
        .sim
        .requests
        .iter()
        .any(|r| r.starts_with("Get /records/ops/")));
    assert_eq!(reader.account().objects().pending.len(), pending);
    assert!(unknown
        .iter()
        .all(|p| src.get(p).is_none() && !reader.account().holds_path(p)));
    for i in 0..receipts.len() {
        assert!(src
            .get(&format!("receipts/{i:064x}/{}.receipt.json", s.home))
            .is_none());
    }
    let clean_paths = reader.stats().held_paths;
    // A shared folder from an older reader may already contain the same discarded bytes.
    for p in &unknown {
        src.put(p, writer_src.get(p).unwrap());
    }
    for (i, r) in receipts.iter().enumerate() {
        src.put(
            &format!("receipts/{i:064x}/{}.receipt.json", s.home),
            canonical(r).unwrap(),
        );
    }
    reader.apply_paths(src.listing()).unwrap();
    assert_eq!(reader.stats().held_paths, clean_paths);
    engine_write(
        &mut reader,
        &mut s.f.host,
        &src,
        ns,
        "queue",
        json!({"episodes": ["before"]}),
    );
    let saved = reader.save([0x43; 32]).unwrap();
    let mut reopened = Engine::open(
        src.clone(),
        src.listing(),
        Identity::Member(members[0].clone()),
        EngineOptions::new(s.f.account.id().as_str(), DEVICE_KEY),
        Some(&saved),
        now,
    )
    .unwrap();
    let keys =
        s.f.host
            .answer_epochs(&members[0], reopened.begin_unlock_epochs());
    reopened.finish_unlock_epochs(keys).unwrap();
    assert_eq!(reopened.account().objects().pending.len(), pending);
    assert!(unknown.iter().all(|p| !reopened.account().holds_path(p)));
    engine_write(
        &mut reopened,
        &mut s.f.host,
        &src,
        ns,
        "queue",
        json!({"episodes": ["after"]}),
    );
    assert_eq!(reopened.account().records().len(), 2);
    // The original reader must also retry the remote listing once the grant arrives.
    for p in &unknown {
        src.remove(p);
    }
    for e in &s.f.account.objects().entries {
        s.sim.entries.insert(entry_seq(e), e.clone());
    }
    sync_pass(&mut reader, &src, &s.home, &mut s.sim, &s.f.host, now + SEC);
    assert!(unknown
        .iter()
        .all(|p| src.get(p).is_some() && reader.account().holds_path(p)));
    for e in &s.f.account.objects().entries {
        src.put(&format!("authority/{:08}.json", entry_seq(e)), e.clone());
    }
    reopened.refresh(src.listing()).unwrap();
    assert!(unknown.iter().all(|p| reopened.account().holds_path(p)));
}

#[test]
fn discarded_records_do_not_use_the_open_or_merge_count_budget() {
    use colophon_core::v05::account::{Account, Incoming, MAX_OBJECTS};
    use colophon_core::v05::records::HeldRecord;
    let f = create(&["notes"]);
    let discarded = HeldRecord {
        path: format!("ops/{:032x}/notes/000000000001-{:032x}.json", 1, 2),
        bytes: Vec::new(),
    };
    let mut account = Account::open(
        f.account.objects().clone(),
        vec![discarded.clone(); MAX_OBJECTS + 1],
        None,
        Identity::Controller(f.d),
        T0,
    )
    .unwrap();
    account
        .merge(
            Incoming {
                records: vec![discarded; MAX_OBJECTS + 1],
                ..Default::default()
            },
            T0,
        )
        .unwrap();
    assert!(account.records().is_empty());
}

#[test]
fn evicted_records_converge_after_a_relist() {
    use colophon_core::v05::account::WaitingLimits;

    let ns = "listening.podcasts";
    let now = T0 + 3 * HOUR;
    let (mut s, members) = setup(ns, &[("Reader", 31, "write")]);
    let src = device_source(&s);
    let mut options = EngineOptions::new(s.f.account.id().as_str(), DEVICE_KEY);
    options.waiting = WaitingLimits {
        objects: 1,
        bytes: 4 * 1024 * 1024,
    };
    let mut reader = Engine::open(
        src.clone(),
        src.listing(),
        Identity::Member(members[0].clone()),
        options,
        None,
        now,
    )
    .unwrap();
    let keys =
        s.f.host
            .answer_epochs(&members[0], reader.begin_unlock_epochs());
    reader.finish_unlock_epochs(keys).unwrap();

    let author = s.f.host.identity(32);
    let terms = terms_for(&[(ns, "write")]);
    admit(&mut s.f, &author, "Writer", "device", terms.clone(), terms);
    let writer_src = MemSource::new();
    writer_src.store_account(&s.f.account);
    let mut writer = member_engine(&s.f, &s.f.host, &writer_src, &author, now);
    let mut paths = Vec::new();
    for episode in ["first", "second"] {
        let written = engine_write(
            &mut writer,
            &mut s.f.host,
            &writer_src,
            ns,
            "queue",
            json!({"episodes": [episode]}),
        );
        for (path, bytes) in written.stores {
            s.sim.log.push(path.clone());
            s.sim.files.insert(path.clone(), bytes);
            paths.push(path);
        }
    }
    sync_pass(&mut reader, &src, &s.home, &mut s.sim, &s.f.host, now);
    assert!(paths
        .iter()
        .all(|p| !reader.account().holds_path(p) && src.get(p).is_none()));

    s.sim.requests.clear();
    for e in &s.f.account.objects().entries {
        s.sim.entries.insert(entry_seq(e), e.clone());
    }
    sync_pass(&mut reader, &src, &s.home, &mut s.sim, &s.f.host, now + SEC);
    let requested = |path: &str| {
        s.sim
            .requests
            .iter()
            .any(|r| r == &format!("Get /records/{path}"))
    };
    assert!(requested(&paths[0]), "the oldest item was fetched again");
    assert!(
        !requested(&paths[1]),
        "the remaining item was promoted from memory"
    );
    assert!(paths
        .iter()
        .all(|p| reader.account().holds_path(p) && src.get(p).is_some()));
    let view = serde_json::to_value(reader.view(ns).unwrap()).unwrap();
    assert!(view.to_string().contains("second"), "{view}");
}

#[test]
fn an_early_receipt_is_stored_when_its_transition_arrives() {
    use colophon_core::v05::account::Change;
    use colophon_core::v05::write::authority::TransitionRule;
    let (mut s, members) = setup("notes", &[("Reader", 31, "write")]);
    let now = T0 + 3 * HOUR;
    let src = device_source(&s);
    let mut reader = member_engine(&s.f, &s.f.host, &src, &members[0], now);
    s.f.account.advance(now).unwrap();
    let transition =
        s.f.account
            .begin_transition(
                &Change::policy(json!({"callWindow": 600})),
                &[s.f.d.clone(), s.f.p.clone()],
                TransitionRule::Control,
            )
            .unwrap();
    let done = run(&mut s.f.account, &s.f.host, transition);
    let t = &done.pending[0];
    let path = pending_path(t);
    let target = path
        .strip_prefix("transitions/")
        .unwrap()
        .strip_suffix(".json")
        .unwrap();
    let body = canonical(&json!({
        "protocol": "colophon/receipt/5",
        "account": s.sim.account,
        "object": target,
        "by": s.home,
        "received": colophon_core::v05::write::format_date(now),
    }))
    .unwrap();
    let receipt = json!({"body": b64(&body), "signature": b64(&s.f.host.ids[&s.home].sign(&body))});
    let bytes = canonical(&receipt).unwrap();
    let path = pending_path(&bytes);
    let mut page = PendingPage {
        home: &mut s.sim,
        receipts: vec![receipt],
        served: false,
    };
    sync_pass(&mut reader, &src, &s.home, &mut page, &s.f.host, now);
    assert!(page.served);
    assert!(!reader.account().objects().pending.contains(&bytes));
    assert!(src.get(&path).is_none());

    struct NextPending<'a> {
        home: &'a mut SimHome,
        transition: &'a [u8],
    }
    impl Wire for NextPending<'_> {
        fn call(&mut self, host: &Host, request: &Request, now: i64) -> Response {
            if request.url.contains("/pending?after=1") {
                return Response { status: 200, headers: vec![], body: canonical(&json!({
                    "objects": [{"seq": 2, "envelope": serde_json::from_slice::<Value>(self.transition).unwrap()}],
                    "more": false,
                })).unwrap() };
            }
            self.home.call(host, request, now)
        }
    }
    let mut page = NextPending {
        home: &mut s.sim,
        transition: t,
    };
    sync_pass(&mut reader, &src, &s.home, &mut page, &s.f.host, now + SEC);
    assert!(reader.account().objects().pending.contains(t));
    assert!(reader.account().objects().pending.contains(&bytes));
    assert_eq!(src.get(&path), Some(bytes));
    assert_eq!(reader.receipted_by(target), [s.home]);
}
