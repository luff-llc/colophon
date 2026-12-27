//! What a home of a 1.0 library keeps, at the real relay (`relay/server.js` on Bun, the Rust home
//! module in WebAssembly): every signed record of someone who is or was a member, whatever the law
//! says of it, for the clocks of later records are measured from it (`recordClocks` in
//! `conformance/1.0/format.json`). So whoever reads at one home says what a reader at another does.
#![allow(clippy::unwrap_used, clippy::too_many_arguments, clippy::cloned_ref_to_slice_refs)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;
mod support_relay;
use colophon_core::v05::encoding::canonical;
use colophon_core::v05::account::Identity;
use colophon_core::v05::engine::{Engine, EngineOptions};
use colophon_core::v05::write::format_date;
use serde_json::{json, Value};
use sha2::Digest as _;
use support::*;
use support_relay::*;

const NS: &str = "listening.podcasts";

/// A signed record of `by` that no one can open, which is refused and counts all the same.
fn record(f: &Fixture, by: &str, level: &str, clock: u64, at: i64) -> (String, Vec<u8>) {
    let id = format!("{clock:032x}");
    let body = canonical(&json!({
        "protocol": "colophon/operation/5", "account": f.account.id().as_str(), "namespace": NS, "author": by,
        "epoch": 1, "id": id, "clock": clock, "authority": f.account.status().seq, "created": format_date(at),
        "level": level, "previous": null, "nonce": b64(&[0; 12]), "ciphertext": b64(&[0; 16]),
    }))
    .unwrap();
    let signed = json!({"body": b64(&body), "signature": b64(&f.host.ids[by].sign(&body))});
    (format!("ops/{by}/{NS}/{clock:012}-{id}.json"), canonical(&signed).unwrap())
}

/// The home's answer to `by`, who sends it a record.
fn sent(relay: &Relay, f: &Fixture, by: &str, record: &(String, Vec<u8>), at: i64) -> (u16, Value) {
    relay.set_clock(at);
    relay.tick();
    let path = format!("/records/{}", record.0);
    let digest = hex(&sha2::Sha256::digest(&record.1));
    let args = json!({"method": "PUT", "path": path, "body": digest});
    let request = fresh_request_id();
    let call = call_as(&f.host, &f.account, "member", by, &relay.base, "colophon.home.write", args, at, request);
    use base64::Engine as _;
    let call = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(call);
    let headers = [("Authorization".to_owned(), format!("Colophon {call}")), ("If-None-Match".to_owned(), "*".to_owned())];
    let (status, _, body) = http(relay.port, "PUT", &relay.url(&path), &headers, &record.1);
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// `early` reached one home and one device before its writer was `out`. The device wrote `later`
/// on it, and an owner carries both to the other home, where a laptop that knows no other reads.
fn at_the_other_home(name: &str, access: &str, out: bool) {
    if prerequisites().is_none() {
        return;
    }
    let (ka, kb) = (HomeKeys::new(0x77), HomeKeys::new(0x78));
    let mut f = create_public(&[NS]);
    appoint_homes(&mut f, &[(&ka, BASE_A), (&kb, BASE_B)]);
    let (agent, phone, laptop) = (f.host.identity(31), f.host.identity(32), f.host.identity(33));
    for (id, access) in [(&agent, access), (&phone, "write"), (&laptop, "read")] {
        admit(&mut f, id, "Device", "device", terms_for(&[(NS, access)]), terms_for(&[(NS, access)]));
    }
    let account = f.account.id().as_str().to_owned();
    let scratch = [Scratch::new(&format!("{name}-a")), Scratch::new(&format!("{name}-b"))];
    let start = f.account.now_ms();
    let a = Relay::start(&ka, &account, BASE_A, scratch[0].path(), start, &[]);
    let b = Relay::start(&kb, &account, BASE_B, scratch[1].path(), start, &[]);
    a.set_resolve(&[(BASE_B, b.port)]);
    b.set_resolve(&[(BASE_A, a.port)]);
    first_upload(&a, &f, start + SEC);
    let at = start + 60 * SEC;

    let early = record(&f, &agent, "write", 1000, at);
    let later = record(&f, &phone, "write", 2000, at);
    assert_eq!(sent(&a, &f, &agent, &early, at).0, 201);
    assert_eq!(sent(&a, &f, &phone, &later, at + SEC).0, 201);

    f.account.advance(at + 2 * SEC).unwrap();
    if out {
        act(&mut f, "device.remove", json!({"key": agent}));
    }
    let src = MemSource::new();
    src.store_account(&f.account);
    for (path, bytes) in [&early, &later] {
        src.put(path, bytes.clone());
    }
    let mut owner = controller_engine(&f, &f.host, &src, &f.d.clone(), at + 3 * SEC);
    for (relay, home, at) in [(&a, &ka.id, at), (&b, &kb.id, at + 200 * SEC)] {
        // The home that orders the history gives it to the other.
        b.set_clock(at);
        forwarded("both homes hold the history", &[&a, &b], || std::ptr::eq(relay, &a) || kinds(&b) == kinds(&a));
        let faults = relay_pass(&mut owner, &src, home, &mut RealRelay::new(relay), &f.host, at + 4 * SEC);
        assert!(faults.is_empty(), "{faults:?}");
    }

    let own = MemSource::new();
    own.store_account(&f.account);
    let mut reader: Engine<MemSource> = member_engine(&f, &f.host, &own, &laptop, at + 300 * SEC);
    let faults = relay_pass(&mut reader, &own, &kb.id, &mut RealRelay::new(&b), &f.host, at + 400 * SEC);
    assert!(faults.is_empty(), "{faults:?}");
    let says = |e: &mut Engine<MemSource>, path: &str| e.record_verdict(path).unwrap();
    for (path, _) in [&early, &later] {
        assert!(own.get(path).is_some(), "{path} isn't at the other home");
        assert_eq!(says(&mut reader, path), says(&mut owner, path));
    }
    assert_eq!(says(&mut reader, &later.0), "refused:invalidPayload");
}

/// `gone` wrote `early`, which reached one device and no home. That device, a member like any other, wrote `later`
/// on it. Once `gone` is out, or may only read, no one but that device has both.
#[test]
fn a_member_hands_in_what_its_own_records_build_on() {
    if prerequisites().is_none() {
        return;
    }
    let key = HomeKeys::new(0x77);
    let mut f = create_public(&[NS]);
    appoint_homes(&mut f, &[(&key, BASE_A)]);
    let (gone, phone, laptop) = (f.host.identity(31), f.host.identity(32), f.host.identity(33));
    for (id, access) in [(&gone, "write"), (&phone, "write"), (&laptop, "read")] {
        admit(&mut f, id, "Device", "device", terms_for(&[(NS, access)]), terms_for(&[(NS, access)]));
    }
    let account = f.account.id().as_str().to_owned();
    let scratch = Scratch::new("member-carries");
    let start = f.account.now_ms();
    let home = Relay::start(&key, &account, BASE_A, scratch.path(), start, &[]);
    first_upload(&home, &f, start + SEC);
    let at = start + 60 * SEC;
    let early = record(&f, &gone, "write", 1000, at);
    let later = record(&f, &phone, "write", 2000, at);
    let src = MemSource::new();
    src.store_account(&f.account);
    for (path, bytes) in [&early, &later] {
        src.put(path, bytes.clone());
    }
    let mut writer = member_engine(&f, &f.host, &src, &phone, at + 2 * SEC);
    let judged = writer.record_verdict(&later.0).unwrap();
    f.account.advance(at + 2 * SEC).unwrap();
    act(&mut f, "device.remove", json!({"key": gone}));
    let owners = MemSource::new();
    owners.store_account(&f.account);
    let mut owner = controller_engine(&f, &f.host, &owners, &f.d.clone(), at + 3 * SEC);
    let faults = relay_pass(&mut owner, &owners, &key.id, &mut RealRelay::new(&home), &f.host, at + 4 * SEC);
    assert!(faults.is_empty(), "{faults:?}");

    // Whoever may only read the section hands in nothing that others signed.
    assert_eq!(sent(&home, &f, &laptop, &early, at + 5 * SEC).0, 403);
    // The device learns of the removal, which keeps nothing of `gone`, saves its state, and opens again from that.
    src.store_account(&f.account);
    writer.advance(at + 5 * SEC).unwrap();
    writer.refresh(src.listing()).unwrap();
    assert!(writer.record_verdict(&early.0).unwrap().starts_with("held"), "nothing of it was kept");
    let saved = writer.save([3; 32]).unwrap();
    drop(writer);
    assert!(src.get(&early.0).is_some());
    let options = EngineOptions::new(&account, DEVICE_KEY).with_modules(data_modules::registry());
    let me = Identity::Member(phone.clone());
    let mut writer = Engine::open(src.clone(), src.listing(), me, options, Some(&saved), at + 6 * SEC).unwrap();
    let steps = writer.begin_unlock_epochs();
    writer.finish_unlock_epochs(f.host.answer_epochs(&phone, steps)).unwrap();
    assert_eq!(writer.record_verdict(&later.0).unwrap(), judged);
    let faults = relay_pass(&mut writer, &src, &key.id, &mut RealRelay::new(&home), &f.host, at + 7 * SEC);
    assert!(faults.is_empty(), "{faults:?}");
    let own = MemSource::new();
    own.store_account(&f.account);
    let mut reader = member_engine(&f, &f.host, &own, &laptop, at + 8 * SEC);
    let faults = relay_pass(&mut reader, &own, &key.id, &mut RealRelay::new(&home), &f.host, at + 9 * SEC);
    assert!(faults.is_empty(), "{faults:?}");
    for (path, _) in [&early, &later] {
        assert!(own.get(path).is_some(), "{path} isn't at the home");
        assert_eq!(reader.record_verdict(path).unwrap(), writer.record_verdict(path).unwrap());
    }
}

#[test]
fn a_home_takes_what_someone_who_left_had_written() {
    at_the_other_home("left", "write", true);
}

#[test]
fn a_home_takes_what_goes_beyond_its_writers_terms() {
    at_the_other_home("beyond", "propose", false);
    at_the_other_home("beyond-left", "propose", true);
}

/// A key that a later law names for recovery and for nothing else. Its device has the history from the day it was
/// named, takes the rest from the home, and hands in its change of law there.
#[test]
fn a_recovery_key_alone_takes_a_library_back_through_its_home() {
    use colophon_core::v05::account::LawChange;
    use colophon_law::{Law, Validator};
    if prerequisites().is_none() {
        return;
    }
    let keys = HomeKeys::new(0x77);
    let mut f = create_with(&[NS], "members", 1);
    let home = appoint_home_keys(&mut f, &keys, BASE_A);
    let account = f.account.id().as_str().to_owned();
    let scratch = Scratch::new("recovery");
    let start = f.account.now_ms();
    let relay = Relay::start(&keys, &account, BASE_A, scratch.path(), start, &[]);
    first_upload(&relay, &f, start + SEC);

    let paper = f.host.identity(61);
    let law_of = |account: &colophon_core::v05::account::Account| -> Law {
        let (me, world) = account.law_world();
        world.law(&me).unwrap().clone()
    };
    let begin = |account: &colophon_core::v05::account::Account, host: &Host, change: LawChange, keys: Vec<Value>, by: &String| {
        let mut evidence = account.begin_law_evidence(change, keys, std::slice::from_ref(by)).unwrap();
        for key in evidence.unproven_keys().unwrap() {
            let signature = host.ids[&key.id].sign(&key.statement).to_vec();
            let proof = colophon_core::v05::write::SignatureResult { signature, assertion: None };
            evidence = evidence.prove_key(&key.id, &proof).unwrap();
        }
        let proofs = host.vote(&evidence);
        account.begin_law(evidence, proofs).unwrap()
    };
    let owners = MemSource::new();
    owners.store_account(&f.account);
    let mut at = start + 60 * SEC;
    let mut owner = controller_engine(&f, &f.host, &owners, &f.d.clone(), at);
    let mut law = law_of(owner.account());
    law.recovery = Validator::Key(paper.clone());
    law.recovery_delay = 3_600;
    let descriptor = f.host.raw_controller(&paper, "Paper", &["recover"]);
    let action = begin(owner.account(), &f.host, LawChange::Amend(law), vec![descriptor], &f.d);
    engine_finish(&mut owner, &f.host, &owners, action);
    let faults = relay_pass(&mut owner, &owners, &home, &mut RealRelay::new(&relay), &f.host, at);
    assert!(faults.is_empty(), "{faults:?}");
    let (src, other) = (MemSource::new(), MemSource::new());
    src.store_account(owner.account());
    other.store_account(owner.account());
    at += 60 * SEC;
    owner.advance(at).unwrap();
    let mut law = law_of(owner.account());
    law.recovery_delay = 7_200;
    let action = begin(owner.account(), &f.host, LawChange::Amend(law), vec![], &f.d);
    engine_finish(&mut owner, &f.host, &owners, action);
    let faults = relay_pass(&mut owner, &owners, &home, &mut RealRelay::new(&relay), &f.host, at);
    assert!(faults.is_empty(), "{faults:?}");
    drop(owner);

    // It opens no vault: it holds no key to what is sealed.
    let open = |src: &MemSource, at: i64| {
        let options = EngineOptions::new(&account, DEVICE_KEY).with_modules(data_modules::registry());
        let mut engine = Engine::open(src.clone(), src.listing(), Identity::Controller(paper.clone()), options, None, at).unwrap();
        engine.load().unwrap();
        engine
    };
    let mut rescuer = open(&src, at);
    let pass = |rescuer: &mut Engine<MemSource>, src: &MemSource, at: i64| {
        relay.tick();
        let faults = relay_pass(rescuer, src, &home, &mut RealRelay::new(&relay), &f.host, at);
        assert!(faults.is_empty(), "{faults:?}");
    };
    at += 60 * SEC;
    pass(&mut rescuer, &src, at);
    let mut law = law_of(rescuer.account());
    assert_eq!(law.recovery_delay, 7_200, "what came since was at the home alone");
    let only = Validator::Key(paper.clone());
    (law.use_, law.sensitive, law.amend) = (only.clone(), only.clone(), only.clone());
    let action = begin(rescuer.account(), &f.host, LawChange::ProposeRecovery(law), vec![], &paper);
    engine_finish(&mut rescuer, &f.host, &src, action);
    let proposal = rescuer.account().head().1;
    at += 60 * SEC;
    pass(&mut rescuer, &src, at);
    at += 7_300 * SEC;
    pass(&mut rescuer, &src, at);
    let enact = rescuer.account().begin_law_enact(&proposal).unwrap();
    engine_finish(&mut rescuer, &f.host, &src, enact);
    pass(&mut rescuer, &src, at + SEC);
    drop(rescuer);

    // The home took all of it: with the same old copy, another device of the key finds itself the owner.
    let mut again = open(&other, at + 60 * SEC);
    pass(&mut again, &other, at + 60 * SEC);
    assert_eq!(law_of(again.account()).amend, only);
}

#[test]
fn a_home_takes_only_so_much_of_what_others_wrote_from_one_member_a_day() {
    if prerequisites().is_none() {
        return;
    }
    let key = HomeKeys::new(0x78);
    let mut f = create_public(&[NS]);
    appoint_homes(&mut f, &[(&key, BASE_A)]);
    let (one, phone) = (f.host.identity(31), f.host.identity(32));
    for id in [&one, &phone] {
        admit(&mut f, id, "Device", "device", terms_for(&[(NS, "write")]), terms_for(&[(NS, "write")]));
    }
    let scratch = Scratch::new("carried-a-day");
    let start = f.account.now_ms();
    let at = start + 60 * SEC;
    let theirs = [1000, 2000, 3000].map(|n| record(&f, &one, "write", n, at));
    let own = record(&f, &phone, "write", 4000, at);
    let limits = json!({"carriedBytesPerDay": theirs[0].1.len() + 10});
    let account = f.account.id().as_str().to_owned();
    let home = Relay::start_with(&key, &account, BASE_A, scratch.path(), start, &[], 0, limits);
    first_upload(&home, &f, start + SEC);
    assert_eq!(sent(&home, &f, &phone, &theirs[0], at + SEC).0, 201);
    // What the home has already costs nothing.
    assert_eq!(sent(&home, &f, &phone, &theirs[0], at + 2 * SEC).0, 200);
    let (status, answer) = sent(&home, &f, &phone, &theirs[1], at + 3 * SEC);
    assert_eq!((status, answer["result"].as_str()), (429, Some("refused:overQuota")), "{answer}");
    // Its own records aren't counted, and neither is what their writer hands in.
    assert_eq!(sent(&home, &f, &phone, &own, at + 4 * SEC).0, 201);
    assert_eq!(sent(&home, &f, &one, &theirs[1], at + 5 * SEC).0, 201);
    assert_eq!(sent(&home, &f, &phone, &theirs[2], at + 25 * 3600 * SEC).0, 201);
}
