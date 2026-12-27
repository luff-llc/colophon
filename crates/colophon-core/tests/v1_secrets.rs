//! The secrets that recover a library, in `conformance/1.0/second/secrets.json`: keys made from
//! bytes, the ways into a vault, a seed handed to a new device, and a library that a recovery kit
//! alone reads. The core makes and answers each here; `conformance/1.0/second/secrets.mjs`
//! answers them from the text of the format, with no code in common.
//!
//! ```sh
//! COLOPHON_WRITE_V1=vectors cargo test -p colophon-core --test v1_secrets   # rewrite the file
//! ```
#![allow(clippy::unwrap_used, clippy::cloned_ref_to_slice_refs)]
#[path = "data_modules/mod.rs"]
mod data_modules;
#[allow(dead_code)]
mod v05_account_support;

use colophon_core::crypto::Entropy;
use colophon_core::v05::account::{Incoming, LawEvidence};
use colophon_core::v05::descriptor::Controller;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::pairing::{
    code, commitment, seal_seed_for_transfer, ExistingWaiting, FailureLimiter, PairingAbort, QrJoiner, QrPayload, TransferKey,
};
use colophon_core::v05::records::Level;
use colophon_core::v05::slots::{OpeningInput, OpeningSecret, Slot, SlotBuild, SlotPlan, SlotTarget};
use colophon_core::v05::vault::{kit_identity, PrfOutput, SealedBox, SoftwareIdentity, VaultPublic, VaultSeed};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use v05_account_support::*;

const LOCKED: &str = "refused:vaultLocked";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn bytes32(v: &Value) -> [u8; 32] {
    unhex(v).try_into().unwrap()
}
fn unb64(v: &Value) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(v.as_str().unwrap()).unwrap()
}
fn sha(over: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(over).into()
}
/// Bytes with nothing in common from one name to the next.
fn some(name: &str) -> [u8; 32] {
    sha(&format!("second/secrets/{name}"))
}
fn with(v: &Value, pointer: &str, x: Value) -> Value {
    let mut v = v.clone();
    *v.pointer_mut(pointer).unwrap() = x;
    v
}
/// The same text in base64 with one bit of the byte at `at` turned.
fn bent(v: &Value, pointer: &str, at: usize) -> Value {
    let mut raw = unb64(v.pointer(pointer).unwrap());
    raw[at] ^= 1;
    with(v, pointer, json!(b64(&raw)))
}

fn public(kind: &str, seed: &[u8; 32]) -> VaultPublic {
    match kind {
        "vault" => VaultSeed::from_host_random(*seed).public().unwrap(),
        "kit" => kit_identity(seed).unwrap().public(),
        _ => SoftwareIdentity::from_seed(seed).unwrap().public(),
    }
}

// ---------------------------------------------------------------------------------------------
// Making the cases.

/// The first seed of many, by number, whose keys have what `wanted` asks for: a zero where a
/// reader that drops leading zeros loses one.
fn first(name: &str, wanted: impl Fn(&[u8; 32]) -> bool) -> [u8; 32] {
    (0..100_000).map(|n| some(&format!("{name}/{n}"))).find(|seed| wanted(seed)).unwrap()
}

/// The first number made from these bytes is past the order of the curve, which happens once in
/// 2^32 times, so the keys are the two after it. Found by trying 1.9 billion.
const FIRST_IS_NO_KEY: [u8; 32] = *b"second/secrets: \0\0\0\0\x6f\x81\x0d\xbe billion";

fn identities() -> Value {
    let mut rows = Vec::new();
    for kind in ["device", "kit", "vault"] {
        for (why, seed) in [
            ("bytes whose first number is no key of a device", FIRST_IS_NO_KEY),
            ("any bytes", some(kind)),
            ("bytes that are all zero", [0; 32]),
            ("bytes that are all ones", [255; 32]),
            ("the first half of a public point starts with zero", first(kind, |s| public(kind, s).signing[1] == 0)),
            ("the second half does", first(kind, |s| public(kind, s).agreement[33] == 0)),
        ] {
            let p = public(kind, &seed);
            rows.push(json!({"why": why, "kind": kind, "seed": hex(&seed), "signing": b64(&p.signing), "agreement": b64(&p.agreement)}));
        }
    }
    json!(rows)
}

/// The keys of the slots here: a device, a kit and a passkey.
struct Keys {
    controllers: BTreeMap<String, Controller>,
    ids: [String; 3],
    host: Host,
}
fn keys() -> Keys {
    let mut host = Host::new();
    let device = SoftwareIdentity::from_seed(&some("device")).unwrap();
    let kit = kit_identity(&some("kit")).unwrap();
    let raw = |id: &SoftwareIdentity, label: &str| {
        let p = id.public();
        json!({"key": {"form": "raw", "signing": b64(&p.signing), "agreement": b64(&p.agreement)}, "label": label, "roles": ["recover"]})
    };
    let passkey = host.passkey();
    let all = [raw(&device, "Mac"), raw(&kit, "Kit"), host.passkey_controller("Passkey", &["recover"])];
    let controllers = all.iter().map(|c| Controller::parse(c.clone(), "controller").unwrap()).map(|c| (c.id(), c)).collect();
    Keys { controllers, ids: [device.id(), kit.id(), passkey], host }
}
/// What each key of a slot gives, in the slot's order, as the file has it.
fn given(k: &Keys, slot: &Value) -> Vec<Value> {
    let ways: Vec<&Value> = slot["parts"].as_array().map_or(vec![slot], |p| p.iter().collect());
    slot["controllers"].as_array().unwrap().iter().zip(ways).map(|(id, way)| {
        if *id == k.ids[0] {
            json!({"device": hex(&some("device"))})
        } else if *id == k.ids[1] {
            json!({"kit": hex(&some("kit"))})
        } else {
            json!({"prf": hex(&prf_of(&unb64(&way["salt"])))})
        }
    }).collect()
}
/// What the passkey of these tests answers to a salt: `Host::prf`, as bytes.
fn prf_of(salt: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new().chain_update(b"test-prf").chain_update(salt).finalize().into()
}

fn slots() -> Value {
    let k = keys();
    let seed = some("vault of the slots");
    let vault = public("vault", &seed);
    let [d, kit, p] = &k.ids;
    let mut rows = Vec::new();
    let mut built = BTreeMap::new();
    for (name, ids) in [
        ("a device", vec![d]), ("a kit", vec![kit]), ("a passkey", vec![p]),
        ("a device and a passkey", vec![d, p]), ("a passkey and a kit", vec![p, kit]), ("a device and a kit", vec![d, kit]),
        ("a kit, a device and a passkey", vec![kit, d, p]),
    ] {
        let plan = SlotPlan { controllers: ids.into_iter().cloned().collect(), label: "Way in".into() };
        let target = SlotTarget::genesis(&VaultSeed::from_host_random(seed), &k.controllers).unwrap();
        let build = SlotBuild::begin(&plan, &target, some(name)).unwrap();
        let proofs = k.host.answer_prf(build.prf_requests());
        let slot = build.finish(&VaultSeed::from_host_random(seed), &proofs).unwrap().to_value().unwrap();
        rows.push(json!({"why": name, "slot": slot, "gives": given(&k, &slot), "opens": hex(&seed)}));
        built.insert(name, slot);
    }
    let mut not = |why: &str, slot: &Value, gives: Vec<Value>| rows.push(json!({"why": why, "slot": slot, "gives": gives, "opens": LOCKED}));
    let (one, pass, two) = (&built["a device"], &built["a passkey"], &built["a kit, a device and a passkey"]);
    let own = |slot: &Value| given(&k, slot);
    not("a kit's bytes where the device's belong", one, vec![json!({"kit": hex(&some("kit"))})]);
    not("the bytes of another device", one, vec![json!({"device": hex(&some("another"))})]);
    not("the kit's bytes, made into keys as a device's are", &built["a kit"], vec![json!({"device": hex(&some("kit"))})]);
    not("the passkey's answer to something else", pass, vec![json!({"prf": hex(&prf_of(b"another"))})]);
    not("a sealed seed with one bit turned", &bent(one, "/sealed/ciphertext", 0), own(one));
    not("its tag with one bit turned", &bent(one, "/sealed/ciphertext", 47), own(one));
    not("another's sealed seed", &with(one, "/sealed", built["a kit"]["sealed"].clone()), own(one));
    not("a nonce with one bit turned", &bent(pass, "/box", 11), own(pass));
    not("a tag with one bit turned", &bent(pass, "/box", 59), own(pass));
    // The salt is asked of the passkey and named in the key: both change with it.
    not("a salt with one bit turned, and the answer to the one before", &bent(pass, "/salt", 5), own(pass));
    let last = own(two);
    for i in 0..3 {
        let mut wrong = last.clone();
        wrong[i] = if i == 2 { json!({"prf": hex(&some("wrong"))}) } else { json!({"device": hex(&some("wrong"))}) };
        not(&format!("a slot of three without its key number {}", i + 1), two, wrong);
    }
    not("the keys of a slot of three in another order", &with(two, "/controllers", json!([d, kit, p])), vec![last[1].clone(), last[0].clone(), last[2].clone()]);
    not("its parts in another order", &with(&with(two, "/parts/0", two["parts"][1].clone()), "/parts/1", two["parts"][0].clone()), last);
    // The label is for people, and seals nothing.
    let renamed = with(one, "/label", json!("Another name"));
    rows.push(json!({"why": "a slot with another name", "slot": renamed, "gives": own(one), "opens": hex(&seed)}));
    json!({"vault": vault.to_value(), "another": public("vault", &some("another vault")).to_value(), "cases": rows})
}

fn boxed(b: &SealedBox) -> Value {
    b.to_value()
}
fn unboxed(v: &Value) -> SealedBox {
    SealedBox { enc: unb64(&v["enc"]), ciphertext: unb64(&v["ciphertext"]) }
}

fn previous() -> Value {
    let [oldest, old, new] = ["oldest", "old", "new"].map(some);
    let vault = |s: &[u8; 32]| public("vault", s).to_value();
    let seal = |from: &[u8; 32], to: &[u8; 32]| {
        boxed(&VaultSeed::from_host_random(*from).seal_previous(&VaultSeed::from_host_random(*to), &mut Entropy::new(some("seal"))).unwrap())
    };
    let row = |why: &str, sealed: Value, seed: &[u8; 32], before: &[u8; 32], opens: String| {
        json!({"why": why, "sealed": sealed, "seed": hex(seed), "before": vault(before), "opens": opens})
    };
    let mut half = row("a vault that has the first key of it and another's second", seal(&old, &new), &new, &old, LOCKED.into());
    half["before"]["agreement"] = vault(&oldest)["agreement"].clone();
    json!([
        half,
        row("the vault before", seal(&old, &new), &new, &old, hex(&old)),
        row("and the one before that", seal(&oldest, &old), &old, &oldest, hex(&oldest)),
        row("not two at once", seal(&oldest, &old), &new, &oldest, LOCKED.into()),
        row("another vault than it says", seal(&old, &new), &new, &oldest, LOCKED.into()),
        row("not from the vault before to the one after", seal(&old, &new), &old, &new, LOCKED.into()),
        row("one bit turned", bent(&json!({"s": seal(&old, &new)}), "/s/ciphertext", 9)["s"].clone(), &new, &old, LOCKED.into()),
    ])
}

fn pairings() -> Value {
    let account = AccountId::parse(&hex(&some("library"))).unwrap();
    let e = TransferKey::new(some("e")).unwrap().public();
    let other = TransferKey::new(some("other e")).unwrap().public();
    let row = |why: &str, na: [u8; 32], nb: [u8; 32], (shown, with): (&[u8], [u8; 32]), says: &str| {
        let held = commitment(&account, &e, &nb).unwrap();
        json!({"why": why, "account": account.as_str(), "commitment": hex(&held), "nA": hex(&na), "e": b64(shown), "nB": hex(&with), "says": says})
    };
    let (na, nb) = (some("nA"), some("nB"));
    let shows = |na: &[u8; 32]| code(&account, &e, na, &nb).unwrap();
    // Six digits, with the zeros in front.
    let zeros = first("nA", |na| shows(na).starts_with("00"));
    let mut off = e.clone();
    off[64] ^= 1;
    json!([
        row("a code", na, nb, (&e, nb), &shows(&na)),
        row("a code that starts with zeros", zeros, nb, (&e, nb), &shows(&zeros)),
        row("another key than it committed to", na, nb, (&other, nb), "abort"),
        row("another nonce than it committed to", na, nb, (&e, na), "abort"),
        row("a point off the curve", na, nb, (&off, nb), "malformed"),
        row("a point written short", na, nb, (&e[..33], nb), "malformed"),
    ])
}

fn transfers() -> Value {
    let account = AccountId::parse(&hex(&some("library"))).unwrap();
    let seed = some("vault of the slots");
    let vault = public("vault", &seed).to_value();
    let key = TransferKey::new(some("e")).unwrap();
    let (na, nb) = (some("nA"), some("nB"));
    let paired = QrJoiner::begin(&account, &key.public(), nb).unwrap().receive_nonce(na);
    let sealed = boxed(&seal_seed_for_transfer(&VaultSeed::from_host_random(seed), &paired, &mut Entropy::new(some("handed over"))).unwrap());
    let good = json!({"why": "the seed handed over", "e": hex(&some("e")), "account": account.as_str(), "nA": hex(&na), "nB": hex(&nb),
                      "vault": vault, "sealed": sealed, "opens": hex(&seed)});
    let mut rows = vec![good.clone()];
    for (why, field, value) in [
        ("another library", "account", json!(hex(&some("another library")))),
        ("another nonce of the device that has it", "nA", json!(hex(&nb))),
        ("another nonce of the new device", "nB", json!(hex(&na))),
        ("another transfer key", "e", json!(hex(&some("other e")))),
        ("another vault", "vault", public("vault", &some("another vault")).to_value()),
    ] {
        rows.push(with(&with(&with(&good, "/why", json!(why)), "/opens", json!(LOCKED)), &format!("/{field}"), value));
    }
    json!(rows)
}

/// The text of a QR code. Whoever scans it reads one spelling, and nothing that is only like it.
fn codes() -> Value {
    let account = hex(&some("library"));
    let e = b64(&TransferKey::new(some("e")).unwrap().public());
    // A nonce whose last group has spare bits: 32 bytes end in one `=`.
    let nb = b64(&some("nB"));
    let code = |account: &str, e: &str, nb: &str, protocol: &str| format!(r#"{{"account":"{account}","e":"{e}","nB":"{nb}","protocol":"{protocol}"}}"#);
    const P: &str = "colophon/pair-qr/5";
    let good = code(&account, &e, &nb, P);
    let spare = {
        const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let last = nb.chars().nth(42).unwrap();
        let next = ALPHABET.chars().nth(ALPHABET.find(last).unwrap() + 1).unwrap();
        format!("{}{next}=", &nb[..42])
    };
    let mut off = unb64(&json!(e));
    off[64] ^= 1;
    let mut rows = vec![json!({"why": "a code", "text": good, "reads": {"account": account, "e": e, "nB": nb}})];
    for (why, text) in [
        ("a space", good.replacen(':', ": ", 1)),
        ("a line after it", format!("{good}\n")),
        ("a mark before it", format!("\u{feff}{good}")),
        ("members in another order", format!(r#"{{"e":"{e}","account":"{account}","nB":"{nb}","protocol":"{P}"}}"#)),
        ("a member more", good.replacen("\"protocol\"", "\"note\":1,\"protocol\"", 1)),
        ("a member twice", good.replacen("\"e\"", &format!("\"account\":\"{account}\",\"e\""), 1)),
        ("a member that is missing", good.replacen(&format!(",\"nB\":\"{nb}\""), "", 1)),
        ("a letter written as its number", good.replacen("colophon", "\\u0063olophon", 1)),
        ("a slash written with another before it", good.replacen("pair-qr/5", "pair-qr\\/5", 1)),
        ("another protocol", code(&account, &e, &nb, "colophon/pair-qr/6")),
        ("a library ID in capitals", code(&account.to_uppercase(), &e, &nb, P)),
        ("a library ID too short", code(&account[..63], &e, &nb, P)),
        ("a point off the curve", code(&account, &b64(&off), &nb, P)),
        ("a point written short", code(&account, &b64(&off[..33]), &nb, P)),
        ("no point at all", code(&account, "", &nb, P)),
        ("a nonce of 31 bytes", code(&account, &e, &b64(&some("nB")[..31]), P)),
        ("a nonce of 33 bytes", code(&account, &e, &b64(&[1; 33]), P)),
        ("base64 without its end", code(&account, &e, nb.trim_end_matches('='), P)),
        ("base64 with a bit that says nothing", code(&account, &e, &spare, P)),
        ("a number for a member", good.replacen(&format!("\"{nb}\""), "5", 1)),
        ("a list", format!("[{good}]")),
        ("nothing", String::new()),
        ("null", "null".into()),
    ] {
        rows.push(json!({"why": why, "text": text, "reads": "malformed"}));
    }
    json!(rows)
}

/// A library made by the core as an app makes one, with a phone that writes. The passkey is put
/// out and the vault changed, and the phone writes again. What each key alone then reads.
fn library() -> Value {
    let mut f = create_with_modules(&["notes"], 0, data_modules::registry());
    let phone = f.host.identity(30);
    let terms = json!({"records": [{"namespace": "notes", "access": "write"}]});
    admit(&mut f, &phone, "Phone", "device", terms.clone(), terms);
    let mut wrote = Vec::new();
    let write = |f: &mut Fixture, id: &str| {
        let mut m = member_session(f, &phone);
        let seed = f.host.fresh();
        let payload = json!({"id": id, "title": id});
        let action = m.begin_write("notes", "createNotebook", payload, Level::Write, seed).unwrap().unwrap();
        let records = run(&mut m, &f.host, action).records;
        let now = f.account.now_ms();
        f.account.merge(Incoming { records, ..Default::default() }, now).unwrap();
    };
    write(&mut f, "before");
    let me = [f.d.clone()];
    let removal: LawEvidence = f.account.begin_act("key.remove", &json!({"key": f.p}), vec![], &me, None).unwrap();
    run(&mut f.account, &f.host, removal);
    let (seed, entropy) = (f.host.fresh(), f.host.fresh());
    let rotate = f.account.begin_rotate_vault(&f.d, seed, None, entropy).unwrap();
    run(&mut f.account, &f.host, rotate);
    let seed = f.host.fresh();
    let rekey = f.account.begin_rekey(&["notes".into()], &me, seed).unwrap();
    run(&mut f.account, &f.host, rekey);
    write(&mut f, "after");
    for r in f.account.records() {
        wrote.push(serde_json::from_slice::<Value>(&r.bytes).unwrap());
    }
    let entries: Vec<Value> = f.account.objects().entries.iter().map(|e| serde_json::from_slice(e).unwrap()).collect();
    json!({
        "entries": entries, "records": wrote,
        "readers": [
            {"why": "the recovery kit alone", "key": f.k, "gives": {"kit": hex(&[20; 32])}, "reads": ["after", "before"]},
            {"why": "the Mac alone", "key": f.d, "gives": {"device": hex(&[10; 32])}, "reads": ["after", "before"]},
            {"why": "the Mac, by its way into the last vault alone", "key": f.d, "gives": {"device": hex(&[10; 32])}, "vaults": 1, "reads": ["after", "before"]},
            {"why": "the passkey that was put out", "key": f.p, "gives": {"passkey": "test-prf"}, "reads": ["before"]},
        ],
    })
}

// ---------------------------------------------------------------------------------------------
// The core's answers.

fn opened(r: colophon_core::v05::Result<VaultSeed>, seed: &Value) -> bool {
    match r {
        // The seed itself is never given out: it is the one whose keys these are.
        Ok(got) => seed != LOCKED && got.public().unwrap() == public("vault", &bytes32(seed)),
        Err(e) => seed.as_str() == Some(&e.code()),
    }
}
fn point(v: &Value) -> VaultPublic {
    VaultPublic { signing: unb64(&v["signing"]), agreement: unb64(&v["agreement"]) }
}

#[test]
fn the_core_answers_the_secrets_of_the_second_reader() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/1.0/second/secrets.json");
    let built = json!({
        "about": "Secrets that recover a library: made by the core (crates/colophon-core/tests/v1_secrets.rs), answered by it and by secrets.mjs. Every key here is public and for tests.",
        "identities": identities(), "slots": slots(), "previous": previous(), "pairings": pairings(),
        "transfers": transfers(), "codes": codes(), "library": library(),
    });
    if std::env::var("COLOPHON_WRITE_V1").as_deref() == Ok("vectors") {
        std::fs::write(&path, serde_json::to_vec(&built).unwrap()).unwrap();
        return;
    }
    let c: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(c == built, "second/secrets.json differs from what the core makes");

    let k = keys();
    let vault = point(&c["slots"]["vault"]);
    for row in c["slots"]["cases"].as_array().unwrap() {
        let slot = Slot::from_value(&row["slot"]).unwrap();
        let secrets = slot.begin_open(&k.controllers).unwrap().iter().zip(row["gives"].as_array().unwrap()).map(|(input, gives)| {
            let (kind, bytes) = gives.as_object().unwrap().iter().next().unwrap();
            match (input, kind.as_str()) {
                (OpeningInput::Ecdh { enc, .. }, "device") => OpeningSecret::Ecdh(SoftwareIdentity::from_seed(&bytes32(bytes)).unwrap().agree(enc).unwrap()),
                (OpeningInput::Ecdh { enc, .. }, "kit") => OpeningSecret::Ecdh(kit_identity(&bytes32(bytes)).unwrap().agree(enc).unwrap()),
                _ => OpeningSecret::Prf(PrfOutput::from_host(&unhex(bytes)).unwrap()),
            }
        }).collect::<Vec<_>>();
        let account = AccountId::parse(&hex(&some("library"))).unwrap();
        assert!(opened(slot.finish_open(&account, &vault, &k.controllers, &secrets), &row["opens"]), "{}", row["why"]);
        assert!(slot.finish_open(&account, &point(&c["slots"]["another"]), &k.controllers, &secrets).is_err(), "{}", row["why"]);
    }
    for row in c["previous"].as_array().unwrap() {
        let account = AccountId::parse(&hex(&some("library"))).unwrap();
        let got = VaultSeed::from_host_random(bytes32(&row["seed"])).open_previous(&unboxed(&row["sealed"]), &point(&row["before"]), &account);
        assert!(opened(got, &row["opens"]), "{}", row["why"]);
    }
    for row in c["pairings"].as_array().unwrap() {
        let account = AccountId::parse(row["account"].as_str().unwrap()).unwrap();
        let permit = FailureLimiter::new().permit(T0).unwrap();
        let (waits, _) = ExistingWaiting::receive_commitment(&account, bytes32(&row["commitment"]), permit).send_nonce(bytes32(&row["nA"]));
        let says = match waits.finish(&unb64(&row["e"]), &bytes32(&row["nB"])) {
            Ok(code) => code.digits().to_owned(),
            Err(PairingAbort::CommitmentMismatch) => "abort".into(),
            Err(PairingAbort::InvalidPoint) => "malformed".into(),
            Err(other) => other.to_string(),
        };
        assert_eq!(row["says"], says, "{}", row["why"]);
    }
    for row in c["transfers"].as_array().unwrap() {
        let account = AccountId::parse(row["account"].as_str().unwrap()).unwrap();
        let key = TransferKey::new(bytes32(&row["e"])).unwrap();
        let paired = QrJoiner::begin(&account, &key.public(), bytes32(&row["nB"])).unwrap().receive_nonce(bytes32(&row["nA"]));
        assert!(opened(key.open_seed(&unboxed(&row["sealed"]), &paired, &point(&row["vault"])), &row["opens"]), "{}", row["why"]);
    }
    for row in c["codes"].as_array().unwrap() {
        let reads = QrPayload::from_bytes(row["text"].as_str().unwrap().as_bytes())
            .map_or_else(|e| json!(e.code()), |q| json!({"account": q.account.as_str(), "e": b64(&q.e), "nB": b64(&q.nb)}));
        assert_eq!(reads, row["reads"], "{}", row["why"]);
    }
}
