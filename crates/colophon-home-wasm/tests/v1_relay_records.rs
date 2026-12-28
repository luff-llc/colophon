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
    asks(relay, &f.host, &f.account, ("member", by), "home.write", ("PUT", &format!("/records/{}", record.0), &record.1), at)
}

/// The home's answer to a request of this key's, for `purpose` without its `colophon.`.
fn asks(
    relay: &Relay,
    host: &Host,
    account: &colophon_core::v05::account::Account,
    by: (&str, &str),
    purpose: &str,
    (method, path, body): (&str, &str, &[u8]),
    at: i64,
) -> (u16, Value) {
    use base64::Engine as _;
    relay.set_clock(at);
    relay.tick();
    let args = json!({"method": method, "path": path, "body": hex(&sha2::Sha256::digest(body))});
    let purpose = format!("colophon.{purpose}");
    let call = call_as(host, account, by.0, by.1, &relay.base, &purpose, args, at, fresh_request_id());
    let call = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(call);
    let mut headers = vec![("Authorization".to_owned(), format!("Colophon {call}"))];
    if method == "PUT" {
        headers.push(("If-None-Match".to_owned(), "*".to_owned()));
    }
    let (status, _, body) = http(relay.port, method, &relay.url(path), &headers, body);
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
/// It hands in the record of someone who is still let in, and not that of one whose removal kept nothing of it: that stays
/// on the device, and what was written above it has no effect until the clocks there catch up.
#[test]
fn a_member_hands_in_what_its_own_records_build_on() {
    for removed in [false, true] {
        hands_in(removed);
    }
}

fn hands_in(removed: bool) {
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
    let scratch = Scratch::new(if removed { "member-carries-out" } else { "member-carries" });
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
    if removed {
        act(&mut f, "device.remove", json!({"key": gone}));
    }
    let owners = MemSource::new();
    owners.store_account(&f.account);
    let mut owner = controller_engine(&f, &f.host, &owners, &f.d.clone(), at + 3 * SEC);
    let faults = relay_pass(&mut owner, &owners, &key.id, &mut RealRelay::new(&home), &f.host, at + 4 * SEC);
    assert!(faults.is_empty(), "{faults:?}");

    // Whoever may only read the section hands in nothing that others signed.
    assert_eq!(sent(&home, &f, &laptop, &early, at + 5 * SEC).0, 403);
    // A live value, or an earlier one of it, is its writer's to hand in, where it may write.
    let id = "0".repeat(32);
    for (by, path) in [
        (&phone, format!("history/{gone}/{NS}/000000001000-{id}.json")),
        (&phone, format!("state/{gone}/{NS}/{id}.json")),
        (&laptop, format!("history/{laptop}/{NS}/000000001000-{id}.json")),
    ] {
        let (status, answer) = sent(&home, &f, by, &(path.clone(), early.1.clone()), at + 5 * SEC);
        assert_eq!((status, answer["result"].as_str()), (403, Some("refused:outOfScope")), "{path}");
    }
    // The device learns of the removal, which keeps nothing of `gone`, saves its state, and opens again from that.
    src.store_account(&f.account);
    writer.advance(at + 5 * SEC).unwrap();
    writer.refresh(src.listing()).unwrap();
    assert_eq!(writer.record_verdict(&early.0).unwrap().starts_with("held"), removed, "nothing of it was kept");
    let saved = writer.save([3; 32]).unwrap();
    drop(writer);
    assert!(src.get(&early.0).is_some());
    let options = EngineOptions::new(&account, DEVICE_KEY).with_modules(data_modules::registry());
    let me = Identity::Member(phone.clone());
    let mut writer = Engine::open(src.clone(), src.listing(), me, options, Some(&saved), at + 6 * SEC).unwrap();
    let steps = writer.begin_unlock_epochs();
    writer.finish_unlock_epochs(f.host.answer_epochs(&phone, steps)).unwrap();
    let far = "refused:clockJump";
    assert_eq!(writer.record_verdict(&later.0).unwrap(), if removed { far } else { &judged });
    let faults = relay_pass(&mut writer, &src, &key.id, &mut RealRelay::new(&home), &f.host, at + 7 * SEC);
    assert!(faults.is_empty(), "{faults:?}");
    let own = MemSource::new();
    own.store_account(&f.account);
    let mut reader = member_engine(&f, &f.host, &own, &laptop, at + 8 * SEC);
    let faults = relay_pass(&mut reader, &own, &key.id, &mut RealRelay::new(&home), &f.host, at + 9 * SEC);
    assert!(faults.is_empty(), "{faults:?}");
    assert!(own.get(&later.0).is_some());
    assert_eq!(own.get(&early.0).is_some(), !removed);
    assert_eq!(reader.record_verdict(&later.0).unwrap(), writer.record_verdict(&later.0).unwrap());
    if !removed {
        let path = &early.0;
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
    // It takes the history and hands in its change. Whoever has the paper can fill no home and read no record.
    let theirs = record(&f, &f.d, "write", 1000, at);
    let (ops, blob) = (format!("/records/{}", theirs.0), format!("/records/blobs/{}", hex(&sha2::Sha256::digest(b"x"))));
    for (purpose, request) in [
        ("home.write", ("PUT", ops.as_str(), theirs.1.as_slice())),
        ("home.write", ("PUT", blob.as_str(), b"x".as_slice())),
        ("home.write", ("DELETE", &format!("/routes/{}", "0".repeat(64)), b"")),
        ("home.read", ("GET", ops.as_str(), b"")),
        ("history.read", ("GET", ops.as_str(), b"")),
        ("home.read", ("GET", "/changes?limit=10", b"")),
        ("home.stream", ("POST", "/stream/ticket", b"")),
    ] {
        let (status, answer) = asks(&relay, &f.host, rescuer.account(), ("controller", &paper), purpose, request, at);
        assert_eq!((status, answer["result"].as_str()), (403, Some("refused:outOfScope")), "{purpose} {request:?}");
    }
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

/// Of records without effect a home takes so many a day from each writer, whoever hands them in. The rest, and what
/// others wrote, goes on; a device asks again when the home said it may.
#[test]
fn a_home_takes_only_so_many_records_without_effect_a_day() {
    if prerequisites().is_none() {
        return;
    }
    let key = HomeKeys::new(0x78);
    let mut f = create_public(&[NS]);
    appoint_homes(&mut f, &[(&key, BASE_A)]);
    let [one, two, phone, desk, helper] = [31, 32, 33, 34, 35].map(|n| f.host.identity(n));
    for (id, access) in [(&one, "write"), (&two, "write"), (&phone, "write"), (&desk, "write"), (&helper, "propose")] {
        let mut terms = terms_for(&[(NS, access)]);
        if *id == phone {
            terms["services"] = json!([{"audience": BASE_A, "purposes": ["colophon.home.write"]}]);
        }
        admit(&mut f, id, "Device", "device", terms.clone(), terms);
    }
    let scratch = Scratch::new("a-day");
    let start = f.account.now_ms();
    let at = start + 60 * SEC;
    let of = |f: &Fixture, by: &str, clocks: [u64; 4]| clocks.map(|n| record(f, by, "write", n, at));
    let (ones, twos) = (of(&f, &one, [1_000, 2_000, 3_000, 4_000]), of(&f, &two, [5_000, 6_000, 7_000, 8_000]));
    let (own, desks, helpers) = (of(&f, &phone, [9_000, 9_001, 9_002, 9_003]), of(&f, &desk, [400, 401, 402, 403]), of(&f, &helper, [500, 501, 502, 503]));
    f.account.advance(at).unwrap();
    for id in [&one, &two] {
        act(&mut f, "device.remove", json!({"key": id}));
    }
    let account = f.account.id().as_str().to_owned();
    let limits = json!({"refusedRecordsPerDay": 2});
    let home = Relay::start_with(&key, &account, BASE_A, scratch.path(), start, &[], 0, limits);
    first_upload(&home, &f, at + SEC);
    let full = |(status, answer): (u16, Value)| assert_eq!((status, answer["result"].as_str()), (429, Some("refused:overQuota")), "{answer}");

    // One that may only suggest there wrote as if it could do more.
    for record in &helpers[..2] {
        assert_eq!(sent(&home, &f, &helper, record, at + 2 * SEC).0, 201);
    }
    full(sent(&home, &f, &helper, &helpers[2], at + 3 * SEC));
    // What the home has already is no more, and what another may write there now isn't counted.
    assert_eq!(sent(&home, &f, &helper, &helpers[0], at + 3 * SEC).0, 200);
    for record in &desks {
        assert_eq!(sent(&home, &f, &phone, record, at + 3 * SEC), (201, Value::Null));
    }

    // The phone's terms let it hand in all it holds, also by the two that are out. One with more than the home takes sends all the rest, and doesn't ask again before the day is over.
    let src = MemSource::new();
    src.store_account(&f.account);
    for (path, bytes) in ones.iter().chain(&twos).chain(&own) {
        src.put(path, bytes.clone());
    }
    let mut device = member_engine(&f, &f.host, &src, &phone, at + 4 * SEC);
    // Neither of the two was this phone.
    device.keep_unsent_of([]);
    let faults = relay_pass(&mut device, &src, &key.id, &mut RealRelay::new(&home), &f.host, at + 4 * SEC);
    assert_eq!(faults.len(), 2, "one for each writer: {faults:?}");
    let there = |records: &[(String, Vec<u8>)], at: i64| {
        // Whoever asks a home for a record it has gets it.
        records.iter().filter(|(path, _)| {
            asks(&home, &f.host, &f.account, ("member", &desk), "home.read", ("GET", &format!("/records/{path}"), b""), at).0 == 200
        }).count()
    };
    assert_eq!((there(&ones, at + 5 * SEC), there(&twos, at + 5 * SEC), there(&own, at + 5 * SEC)), (2, 2, 4));
    let faults = relay_pass(&mut device, &src, &key.id, &mut RealRelay::new(&home), &f.host, at + 6 * SEC);
    assert!(faults.is_empty(), "{faults:?}");
    let next = at + 86_405 * SEC;
    let faults = relay_pass(&mut device, &src, &key.id, &mut RealRelay::new(&home), &f.host, next);
    assert!(faults.is_empty(), "{faults:?}");
    assert_eq!((there(&ones, next + SEC), there(&twos, next + SEC)), (4, 4));
}
