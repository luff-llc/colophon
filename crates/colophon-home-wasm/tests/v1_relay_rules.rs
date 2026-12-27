//! A library whose law asks installed rules, at the real relay (`relay/server.js` on Bun, the Rust
//! home module in WebAssembly): the home and a second device give the same answer to a record, a
//! call and an entry, whether the rule says yes, says no, or cannot be run here.
#![allow(
    clippy::unwrap_used,
    clippy::too_many_arguments,
    clippy::cloned_ref_to_slice_refs
)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;
mod support_relay;
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine as _};
use colophon_core::v05::account::LawChange;
use colophon_core::v05::engine::Engine;
use colophon_core::v05::history::law as authority;
use colophon_core::v05::records::RecordAuthority;
use colophon_core::v05::write::{envelope, Signature, SignatureResult};
use colophon_law::rules::RuleDocument;
use colophon_law::{evidence, file};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use support::*;
use support_relay::*;

const LISTEN: &str = "listening.podcasts";
/// The library is founded at eight; the office opens at nine.
const CLOSED: i64 = T0 + 30 * MINUTE;
const OPEN: i64 = T0 + 2 * HOUR;
const LATER: i64 = T0 + 3 * HOUR;
const MINUTE: i64 = 60 * SEC;
const HOURS: &str = "permit(principal, action, resource) when {\n  context.now.offset(duration(context.settings.offset)).toTime() >= duration(context.settings.from) &&\n  context.now.offset(duration(context.settings.offset)).toTime() < duration(context.settings.to)\n};";

fn document(value: Value) -> RuleDocument {
    RuleDocument::read(&value).unwrap()
}
fn hours() -> RuleDocument {
    RuleDocument::cedar(HOURS).unwrap()
}
/// A rule for an engine this version does not have.
fn foreign() -> RuleDocument {
    document(json!({"format": "colophon/rule/1", "engine": "abacus/9", "beads": 100}))
}
fn office(from: &str) -> Value {
    json!({"rule": hours().digest(), "with": {"from": from, "offset": "0h", "to": "17h"}})
}
fn unknown() -> Value {
    json!({"rule": foreign().digest(), "with": {}})
}

type Device = Engine<MemSource>;

fn law_of(e: &Device) -> Value {
    let (me, world) = e.account().law_world();
    file::law_json(world.law(&me).unwrap())
}
fn grant<'a>(law: &'a mut Value, starts: &str) -> &'a mut Value {
    let grants = law["grants"].as_array_mut().unwrap();
    grants.iter_mut().find(|g| g["id"].as_str().unwrap().starts_with(starts)).unwrap()
}

/// The owner's change of law, recorded by the home.
struct Owner<'a> {
    engine: Device,
    src: MemSource,
    home: String,
    me: String,
    relay: &'a Relay,
}
impl Owner<'_> {
    fn amend(&mut self, host: &Host, law: &Value, keys: Vec<Value>, rules: &[RuleDocument], at: i64) {
        let before = self.engine.account().law_world().1;
        self.engine.advance(at).unwrap();
        let mut evidence = self
            .engine
            .account()
            .begin_law_evidence(
                LawChange::Amend(file::parse_law(law).unwrap()),
                keys,
                std::slice::from_ref(&self.me),
            )
            .unwrap()
            .with_rules(rules.iter().map(RuleDocument::to_json));
        for key in evidence.unproven_keys().unwrap() {
            let signature = host.ids[&key.id].sign(&key.statement).to_vec();
            evidence = evidence.prove_key(&key.id, &SignatureResult { signature, assertion: None }).unwrap();
        }
        let proofs = host.vote(&evidence);
        let action = self.engine.account().begin_law(evidence, proofs).unwrap();
        engine_finish(&mut self.engine, host, &self.src, action);
        let faults = relay_pass(&mut self.engine, &self.src, &self.home, &mut RealRelay::new(self.relay), host, at);
        assert!(faults.is_empty(), "{faults:?}");
        let (me, after) = self.engine.account().law_world();
        assert_eq!(after.law(&me).unwrap().revision, before.law(&me).unwrap().revision + 1);
    }
}

/// The home's answer to one signed request.
fn asked(relay: &Relay, host: &Host, who: (&str, &str), asof: &Device, request: (&str, &str, &[u8]), at: i64) -> (u16, Value) {
    use sha2::Digest as _;
    let (method, path, body) = request;
    relay.set_clock(at);
    relay.tick(); // the home signs its head again
    let digest: String = sha2::Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect();
    let purpose = if method == "GET" { "colophon.home.read" } else { "colophon.home.write" };
    let args = json!({"method": method, "path": path, "body": digest});
    let call = call_as(host, asof.account(), who.0, who.1, &relay.base, purpose, args, at, fresh_request_id());
    let mut headers = vec![("Authorization".to_owned(), format!("Colophon {}", URL_SAFE_NO_PAD.encode(call)))];
    if method == "PUT" {
        headers.push(("If-None-Match".to_owned(), "*".to_owned()));
    }
    let (status, _, body) = http(relay.port, method, &relay.url(path), &headers, body);
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[test]
fn a_home_and_a_second_device_agree_on_what_an_installed_rule_says() {
    if prerequisites().is_none() {
        return;
    }
    let keys = HomeKeys::new(0x71);
    let mut f = create_public(&[LISTEN]);
    let home = appoint_home_keys(&mut f, &keys, BASE_A);
    let (player, laptop_id, desk) = (f.host.identity(31), f.host.identity(32), f.host.identity(33));
    for (id, access) in [(&player, "write"), (&laptop_id, "read")] {
        admit(&mut f, id, "Device", "device", terms_for(&[(LISTEN, access)]), terms_for(&[(LISTEN, access)]));
    }
    let args = json!({"keys": [player], "nonce": "player", "scope": {(LISTEN): "write"}});
    let evidence = f.account.begin_act("app.add", &args, vec![], std::slice::from_ref(&f.d), None).unwrap();
    let proofs = f.host.vote(&evidence);
    let action = f.account.begin_law(evidence, proofs).unwrap();
    run(&mut f.account, &f.host, action);

    let store = |f: &Fixture| {
        let src = MemSource::new();
        src.store_account(&f.account);
        src
    };
    let scratch = Scratch::new("rules");
    let relay = Relay::start(&keys, f.account.id().as_str(), BASE_A, scratch.path(), f.account.now_ms(), &[]);
    first_upload(&relay, &f, f.account.now_ms() + 1_000);
    let start = f.account.now_ms() + MINUTE;

    // The player app's device never hears of the changes below, so it signs what a device that
    // knew the law would not.
    let (app_src, laptop_src, owner_src) = (store(&f), store(&f), store(&f));
    let mut app = member_engine(&f, &f.host, &app_src, &player, start);
    let mut laptop = member_engine(&f, &f.host, &laptop_src, &laptop_id, start);
    let engine = controller_engine(&f, &f.host, &owner_src, &f.d, start);
    let mut owner = Owner { engine, src: owner_src, home: home.clone(), me: f.d.clone(), relay: &relay };
    let mut host = std::mem::replace(&mut f.host, Host::new());

    // The app writes in office hours, and the front desk's key lets people in then.
    let mut law = law_of(&owner.engine);
    let app_holder = grant(&mut law, "app:")["holder"].clone();
    grant(&mut law, "app:")["holder"] = json!({"both": [app_holder, office("9h")]});
    let front = |rule: Value| json!({
        "id": "front-desk", "holder": {"both": [{"key": desk}, rule]}, "acts": ["member.add"],
        "passOn": false, "reach": "sensitive", "since": 0,
    });
    law["grants"].as_array_mut().unwrap().push(front(office("9h")));
    let descriptor = host.raw_controller(&desk, "Front desk", &["approve"]);
    owner.amend(&host, &law, vec![descriptor], &[hours()], start);

    let me = f.d.clone();
    let mut n = 0;
    // One record of the app's, at the home and then on the laptop.
    let mut written = |host: &mut Host, laptop: &mut Device, at: i64| {
        n += 1;
        app.advance(at).unwrap();
        let payload = json!({"id": format!("show{n}"), "url": "https://example.org/feed", "title": "The Show"});
        let stored = engine_write(&mut app, host, &app_src, LISTEN, "follow", payload).stores;
        let (path, bytes) = stored.into_iter().find(|(p, _)| p.starts_with("ops/")).unwrap();
        let answer = asked(&relay, host, ("member", &player), &app, ("PUT", &format!("/records/{path}"), &bytes), at);
        let faults = relay_pass(laptop, &laptop_src, &home, &mut RealRelay::new(&relay), host, at);
        assert!(faults.is_empty(), "{faults:?}");
        laptop_src.put(&path, bytes);
        laptop.refresh(laptop_src.listing()).unwrap();
        // The clocks of later records are measured from it whatever the law says, so the home
        // takes from an owner what it refused the writer.
        if answer.0 == 422 {
            let body = laptop_src.get(&path).unwrap();
            let carried = asked(&relay, host, ("controller", &me), laptop, ("PUT", &format!("/records/{path}"), &body), at + SEC);
            assert_eq!(carried.0, 201, "{}", carried.1);
        }
        (answer, laptop.record_verdict(&path).unwrap())
    };
    let desk_reads = |host: &Host, asof: &Device, at: i64| {
        asked(&relay, host, ("controller", &desk), asof, ("GET", "/changes?limit=10", b""), at)
    };

    // Before nine the rule says no.
    let ((status, body), seen) = written(&mut host, &mut laptop, CLOSED);
    assert_eq!((status, &body["result"]), (422, &json!("notGranted")), "{body}");
    assert_eq!(seen, "refused:notGranted");
    let (status, body) = desk_reads(&host, &laptop, CLOSED);
    assert_eq!(status, 403, "{body}");

    // After nine it says yes.
    let ((status, body), seen) = written(&mut host, &mut laptop, OPEN);
    assert!((200..300).contains(&status), "{status} {body}");
    assert_eq!(seen, "admitted");
    let (status, body) = desk_reads(&host, &laptop, OPEN);
    assert_eq!(status, 200, "{body}");

    // A rule no engine here can run: nobody takes it for a yes, and the home says why.
    let mut law = law_of(&owner.engine);
    grant(&mut law, "app:")["holder"] = json!({"both": [app_holder, unknown()]});
    *grant(&mut law, "front-desk") = front(unknown());
    law["amend"] = json!({"either": [law["amend"], {"both": [{"key": desk}, unknown()]}]});
    owner.amend(&host, &law, vec![], &[foreign()], OPEN + MINUTE);
    let ((status, body), seen) = written(&mut host, &mut laptop, OPEN + 2 * MINUTE);
    assert_eq!((status, &body["result"]), (422, &json!("newerFormat")), "{body}");
    assert_eq!(body["why"], authority::RULE_NOT_RUN);
    assert!(seen.contains("newerFormat"), "{seen}");
    let (status, body) = desk_reads(&host, &laptop, OPEN + 2 * MINUTE);
    assert_eq!((status, &body["result"], &body["why"]), (403, &json!("newerFormat"), &json!(authority::RULE_NOT_RUN)));

    // As many rules as a law may ask, 64 with the front desk's: all are run, and soon.
    let many: Vec<Value> = (0..63).map(|i| office(&format!("{i}m"))).collect();
    let mut law = law_of(&owner.engine);
    grant(&mut law, "app:")["holder"] = json!({"both": [app_holder, {"atLeast": 63, "of": many}]});
    owner.amend(&host, &law, vec![], &[], LATER);
    let began = std::time::Instant::now();
    let ((status, body), seen) = written(&mut host, &mut laptop, LATER + MINUTE);
    eprintln!("a record under 63 rules, at the home and on the laptop: {:?}", began.elapsed());
    assert!((200..300).contains(&status), "{status} {body}");
    assert_eq!(seen, "admitted");

    // An entry the front desk signs, which only the unknown rule could make lawful: the laptop
    // waits for the home to record it, and the home, which can't tell, takes the owner's next
    // change as before.
    let objects = laptop.account().objects().clone();
    let at = LATER + 2 * MINUTE;
    let history = RecordAuthority::from_objects(&objects, at).unwrap();
    let state = history.state();
    let mut wanted = state.law_in_force().clone();
    wanted.grants.retain(|g| g.id != "front-desk");
    let statement = authority::statement(state, &wanted);
    let proof = STANDARD.encode(host.ids[&desk].sign(&evidence::statement_bytes(&statement)));
    let body = authority::signed_body_with(
        state,
        authority::Change::Amend(&wanted),
        &authority::Carried::default(),
        &statement,
        &[],
        &BTreeMap::from([(desk.clone(), proof)]),
        &desk,
        at,
    )
    .unwrap();
    let signature = Signature {
        signer: desk.clone(),
        signature: host.ids[&desk].sign(&body).to_vec(),
        assertion: None,
    };
    let entry = envelope(&body, Some(&signature), &[], &[]).unwrap();
    let mut objects = objects;
    objects.entries.push(entry.clone());
    let read = colophon_core::v05::history::verify_history(&objects, &Default::default(), at);
    assert_eq!((read.code().as_str(), read.stopped), ("held", None), "{:?}", read.stop);
    relay.set_clock(at);
    let entry: Value = serde_json::from_slice(&entry).unwrap();
    let (status, answer) = relay.post(
        "/authority",
        &json!({"from": history.authority_seq() + 1, "entries": [entry], "receipts": []}),
    );
    assert_eq!((status, &answer["result"]), (422, &json!("newerFormat")), "{answer}");
    assert_eq!(answer["why"], authority::RULE_NOT_RUN);
    let mut law = law_of(&owner.engine);
    grant(&mut law, "app:")["holder"] = app_holder;
    owner.amend(&host, &law, vec![], &[], at);
    let ((status, body), seen) = written(&mut host, &mut laptop, at + MINUTE);
    assert!((200..300).contains(&status), "{status} {body}");
    assert_eq!(seen, "admitted");
}
