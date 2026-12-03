//! Tests of the 0.5 authority builders (`v05::write::authority`): each entry kind builds
//! through prepare and finish and verifies; signatures that don't meet the rule return nothing;
//! and the builders reproduce the candidate vectors' entry bytes from their published keys.
//!
//! The signing here is the host's side of the interface: it holds the scalars and signs the
//! exact bodies the steps carry. Nothing in this file shares encoding code with the vector
//! generator (`tests/v5_candidate/`).
#![allow(clippy::unwrap_used)]
use base64::{engine::general_purpose::STANDARD, Engine};
use colophon_core::v05::encoding::{canonical, digest, parse_date};
use colophon_core::v05::history::{verify_history, Objects, Persisted, State};
use colophon_core::v05::ids::key_id;
use colophon_core::v05::records::{EpochKeys, RecordAuthority};
use colophon_core::v05::vault::EcdhOutput;
use colophon_core::v05::write::authority::*;
use colophon_core::v05::write::records::{prepare_rekey, prepare_renew_shares};
use colophon_core::v05::write::*;
use colophon_core::v05::Failure;
use p256::ecdsa::{signature::Signer, Signature as P256Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

const T0: i64 = 1_794_384_000_000; // 2026-11-11T08:00:00Z
const SEC: i64 = 1_000;
const RP: &str = "id.luff.works";

fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

// ---------------------------------------------------------------------------------------------
// The host's side: keys and signing.

#[derive(Clone)]
struct Key {
    sk: SigningKey,
    point: Vec<u8>,
    id: String,
}
fn key_from_scalar(scalar: &[u8]) -> Key {
    let sk = SigningKey::from_slice(scalar).unwrap();
    let point = sk
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let id = key_id(&point);
    Key { sk, point, id }
}
fn key(n: u8) -> Key {
    key_from_scalar(&[n; 32])
}
fn der_int(x: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = x.iter().copied().skip_while(|b| *b == 0).collect();
    if v.is_empty() {
        v.push(0);
    }
    if v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    let mut out = vec![2, v.len() as u8];
    out.extend(v);
    out
}
fn der(raw: &[u8]) -> Vec<u8> {
    let mut inner = der_int(&raw[..32]);
    inner.extend(der_int(&raw[32..]));
    let mut out = vec![0x30, inner.len() as u8];
    out.extend(inner);
    out
}
impl Key {
    fn sign_raw(&self, body: &[u8]) -> Vec<u8> {
        let s: P256Signature = self.sk.sign(body);
        s.to_bytes().to_vec()
    }
    fn sign_webauthn(&self, auth: &[u8], client: &[u8]) -> Vec<u8> {
        let mut m = auth.to_vec();
        m.extend(Sha256::digest(client));
        der(&self.sign_raw(&m))
    }
}

/// A host holding keys by ID.
#[derive(Default)]
struct Host {
    keys: BTreeMap<String, Key>,
}
impl Host {
    fn add(&mut self, k: &Key) {
        self.keys.insert(k.id.clone(), k.clone());
    }
    /// Sign every step: raw keys over the body, WebAuthn keys with a synthetic authenticator
    /// (UP and UV set, the step's challenge, the account's ceremony origin).
    fn sign(&self, steps: &[SigningStep]) -> Vec<SignatureResult> {
        steps
            .iter()
            .map(|s| {
                let k = &self.keys[s.signer()];
                match s.challenge() {
                    None => SignatureResult {
                        signature: k.sign_raw(s.body()),
                        assertion: None,
                    },
                    Some(ch) => {
                        let ch = ch.to_string();
                        let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
                        auth.push(0x05);
                        auth.extend([0, 0, 0, 1]);
                        let client = canonical(&json!({
                            "type": "webauthn.get",
                            "challenge": ch,
                            "origin": format!("https://{RP}"),
                        }))
                        .unwrap();
                        SignatureResult {
                            signature: k.sign_webauthn(&auth, &client),
                            assertion: Some((auth, client)),
                        }
                    }
                }
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// Fixtures: controllers, keyrings, requests, receipts, heads.

fn raw_controller(k: &Key, agreement: &Key, label: &str, roles: &[&str]) -> Value {
    json!({
        "key": {"form": "raw", "signing": b64(&k.point), "agreement": b64(&agreement.point)},
        "label": label,
        "roles": roles,
    })
}
fn passkey_controller(k: &Key, label: &str, roles: &[&str]) -> Value {
    json!({
        "key": {"form": "webauthn", "signing": b64(&k.point), "rp": RP, "credential": "AQ=="},
        "label": label,
        "roles": roles,
        "verification": true,
    })
}
fn slot_for(id: &str, label: &str) -> Value {
    // Opaque slot values (package E2 builds real ones): right sizes, never opened here.
    json!({
        "kind": "sealed",
        "controllers": [id],
        "label": label,
        "sealed": {"enc": b64(&key(0x70).point), "ciphertext": b64(&[7u8; 48])},
    })
}
fn controller_id(c: &Value) -> String {
    let p = STANDARD
        .decode(c["key"]["signing"].as_str().unwrap())
        .unwrap();
    key_id(&p)
}
fn policy() -> Value {
    json!({
        "callWindow": 300, "headMaxAge": 300, "headQuorum": 1, "history": "members",
        "linkMaxAge": 86400, "memberRule": "single",
        "rate": {"account": {"bytes": 16777216, "entries": 256},
                 "signer": {"bytes": 4194304, "entries": 64}},
        "recoveryDelay": 3600
    })
}
fn keyring(controllers: Vec<Value>, slots: Vec<Value>, threshold: u64, recover: u64) -> Value {
    let mut c = controllers;
    c.sort_by_key(controller_id);
    json!({
        "controllers": c, "threshold": threshold, "recoverThreshold": recover,
        "addThreshold": 1, "countBy": "keys", "policy": policy(),
        "vault": {"signing": b64(&key(0x60).point), "agreement": b64(&key(0x61).point)},
        "slots": slots,
    })
}

struct Fixture {
    a: Key,
    b: Key,
    host: Host,
}
/// A (approve, control, recover) and B (control), both with slots, threshold 1.
fn fixture() -> Fixture {
    let (a, b) = (key(1), key(3));
    let mut host = Host::default();
    host.add(&a);
    host.add(&b);
    Fixture { a, b, host }
}
fn fixture_keyring(f: &Fixture) -> Value {
    keyring(
        vec![
            raw_controller(&f.a, &key(2), "A", &["approve", "control", "recover"]),
            raw_controller(&f.b, &key(4), "B", &["control"]),
        ],
        vec![slot_for(&f.a.id, "A"), slot_for(&f.b.id, "B")],
        1,
        1,
    )
}

/// An account under construction: the held objects and the clock.
struct Chain {
    objects: Objects,
    now: i64,
}
impl Chain {
    fn new(now: i64) -> Self {
        Self {
            objects: Objects::default(),
            now,
        }
    }
    fn verdict(&self) -> colophon_core::v05::history::Verdict {
        verify_history(&self.objects, &Persisted::default(), self.now)
    }
    fn state(&self) -> State {
        let v = self.verdict();
        assert!(v.stop.is_none(), "history stops: {:?}", v.stop);
        v.state.unwrap()
    }
    /// The account ID from the first held entry, even when the history forks.
    fn account_of_genesis(&self) -> String {
        body_digest_of_env(&self.objects.entries[0])
    }
    fn account(&self) -> String {
        self.state().account().as_str().to_string()
    }
    fn seq(&self) -> u64 {
        self.state().history().len() as u64
    }
    /// Finish a batch with the host's signatures and hold what it returns.
    fn run(&mut self, host: &Host, batch: PendingBatch) -> Records {
        let sigs = host.sign(batch.steps());
        let r = batch.finish(sigs).unwrap_or_else(|e| panic!("finish: {e}"));
        self.hold(&r);
        r
    }
    fn hold(&mut self, r: &Records) {
        self.objects
            .entries
            .extend(r.entries.iter().map(|(_, b)| b.clone()));
        self.objects.pending.extend(r.pending.iter().cloned());
    }
    fn genesis(&mut self, host: &Host, label: &str, ns: &[&str], kr: Value, signers: &[String]) {
        let batch = prepare_genesis(
            &GenesisParams {
                label: label.into(),
                namespaces: ns.iter().map(|s| s.to_string()).collect(),
                keyring: kr,
                issued_ms: T0,
                signers: signers.to_vec(),
            },
            self.now,
        )
        .unwrap();
        self.run(host, batch);
    }
    fn signed(&mut self, host: &Host, kind: Kind, issued: i64, signers: &[&Key]) -> Records {
        let ids: Vec<String> = signers.iter().map(|k| k.id.clone()).collect();
        let batch = prepare_signed(&self.objects, self.now, kind, issued, &ids).unwrap();
        self.run(host, batch)
    }
}

/// A membership request (§9.1), signed raw by the member's signing key.
fn request(account: &str, m: &Key, magree: &Key, label: &str, kind: &str, terms: Value) -> Vec<u8> {
    let mut body = json!({
        "protocol": "colophon/request/5", "account": account,
        "member": {"signing": b64(&m.point), "agreement": b64(&magree.point)},
        "label": label, "kind": kind, "terms": terms, "created": "2026-11-11T07:59:00Z",
    });
    if kind == "server" {
        body["service"] =
            json!({"endpoints": [format!("https://home.example/v1/accounts/{account}")]});
    }
    let body = canonical(&body).unwrap();
    canonical(&json!({"body": b64(&body), "signature": b64(&m.sign_raw(&body))})).unwrap()
}
fn agent_terms() -> Value {
    json!({"services": [{"audience": "https://projects.example/scopes/7", "purposes": ["task.read"]}]})
}
fn granted_terms(expires: &str) -> Value {
    json!({"services": [{"audience": "https://projects.example/scopes/7", "purposes": ["task.read"]}],
           "expires": expires, "depth": 1})
}
fn home_terms() -> Value {
    json!({"serves": ["home"]})
}

/// A home's receipt (§13.5) of an object, signed raw by the home.
fn receipt(account: &str, home: &Key, object: &str, received_ms: i64) -> Vec<u8> {
    let body = canonical(&json!({
        "protocol": "colophon/receipt/5", "account": account, "object": object,
        "received": format_date(received_ms), "by": home.id,
    }))
    .unwrap();
    canonical(&json!({"body": b64(&body), "signature": b64(&home.sign_raw(&body))})).unwrap()
}
/// A home's head (§13.2) over a seq and digest.
fn head(account: &str, home: &Key, seq: u64, dg: &str, issued_ms: i64) -> Vec<u8> {
    let body = canonical(&json!({
        "protocol": "colophon/head/5", "account": account,
        "authority": {"seq": seq, "digest": dg}, "by": home.id, "issued": format_date(issued_ms),
    }))
    .unwrap();
    canonical(&json!({"body": b64(&body), "signature": b64(&home.sign_raw(&body))})).unwrap()
}
fn body_digest_of_env(env: &[u8]) -> String {
    let v: Value = serde_json::from_slice(env).unwrap();
    digest(&STANDARD.decode(v["body"].as_str().unwrap()).unwrap())
}

fn signed_candidate(chain: &Chain, kind: Kind, issued: i64, signer: &Key) -> Vec<u8> {
    let header = Header {
        seq: chain.seq() + 1,
        previous: chain.state().history().last().cloned(),
        issued: format_date(issued),
        by: signer.id.clone(),
    };
    let body = kind.body(&header).unwrap();
    canonical(&json!({"body": b64(&body), "signature": b64(&signer.sign_raw(&body))})).unwrap()
}

fn incomplete_entry(seq: u64) -> Vec<u8> {
    canonical(&json!({"body": b64(&canonical(&json!({"seq":seq})).unwrap())})).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Genesis.

#[test]
fn genesis_single_signer_verifies() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 60 * SEC);
    let ids = vec![f.a.id.clone()];
    // B's possession proof is needed too: B is a controller other than `by`.
    let batch = prepare_genesis(
        &GenesisParams {
            label: "Test".into(),
            namespaces: vec![],
            keyring: fixture_keyring(&f),
            issued_ms: T0,
            signers: ids,
        },
        chain.now,
    )
    .unwrap();
    let roles: Vec<_> = batch
        .steps()
        .iter()
        .map(|s| (s.signer().to_string(), s.role()))
        .collect();
    assert_eq!(roles[0], (f.a.id.clone(), StepRole::Primary));
    assert!(roles.contains(&(f.b.id.clone(), StepRole::Possession)));
    assert!(batch.steps().iter().all(|s| s.challenge().is_none()));
    chain.run(&f.host, batch);
    let st = chain.state();
    assert_eq!(st.history().len(), 1);
    assert_eq!(st.keyring().controllers.len(), 2);
}

#[test]
fn genesis_refuses_signers_below_the_control_rule() {
    let f = fixture();
    // Threshold 2 over two control keys; one signer cannot meet it.
    let kr = keyring(
        vec![
            raw_controller(&f.a, &key(2), "A", &["approve", "control", "recover"]),
            raw_controller(&f.b, &key(4), "B", &["control"]),
        ],
        vec![slot_for(&f.a.id, "A")],
        2,
        1,
    );
    let r = prepare_genesis(
        &GenesisParams {
            label: "x".into(),
            namespaces: vec![],
            keyring: kr.clone(),
            issued_ms: T0,
            signers: vec![f.a.id.clone()],
        },
        T0,
    );
    assert!(matches!(r, Err(Failure::BadSignature(_))));
    // Both sign: accepted.
    let mut chain = Chain::new(T0 + 60 * SEC);
    chain.genesis(&f.host, "x", &[], kr, &[f.a.id.clone(), f.b.id.clone()]);
    assert_eq!(chain.state().history().len(), 1);
}

#[test]
fn genesis_with_a_webauthn_signer_carries_an_assertion() {
    let f = fixture();
    let w = key(9);
    let mut host = Host::default();
    host.add(&w);
    let kr = keyring(
        vec![passkey_controller(
            &w,
            "Passkey",
            &["approve", "control", "recover"],
        )],
        vec![
            json!({"kind": "prf", "controllers": [w.id], "label": "Passkey",
                    "salt": b64(&[1u8; 32]), "box": b64(&[2u8; 60])}),
        ],
        1,
        1,
    );
    let batch = prepare_genesis(
        &GenesisParams {
            label: "Passkey account".into(),
            namespaces: vec![],
            keyring: kr,
            issued_ms: T0,
            signers: vec![w.id.clone()],
        },
        T0 + 60 * SEC,
    )
    .unwrap();
    let step = &batch.steps()[0];
    assert!(step.uv());
    assert_eq!(
        step.challenge(),
        Some(colophon_core::v05::signature::challenge(step.body()).as_str())
    );
    let sigs = host.sign(batch.steps());
    assert!(sigs[0].assertion.is_some());
    let r = batch.finish(sigs).unwrap();
    assert_eq!(r.entries.len(), 1);
    let _ = f;
}

#[test]
fn a_bad_signature_returns_nothing() {
    let f = fixture();
    let batch = prepare_genesis(
        &GenesisParams {
            label: "x".into(),
            namespaces: vec![],
            keyring: fixture_keyring(&f),
            issued_ms: T0,
            signers: vec![f.a.id.clone()],
        },
        T0 + 60 * SEC,
    )
    .unwrap();
    let mut sigs = f.host.sign(batch.steps());
    sigs[0].signature[10] ^= 1;
    assert!(matches!(batch.finish(sigs), Err(Failure::BadSignature(_))));
}

// ---------------------------------------------------------------------------------------------
// The immediate entries.

#[test]
fn immediate_entries_each_verify() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(
        &f.host,
        "Identity",
        &[],
        fixture_keyring(&f),
        std::slice::from_ref(&f.a.id),
    );
    let account = chain.account();
    let (m, magree) = (key(20), key(21));
    let mut host = Host::default();
    host.keys = f.host.keys.clone();
    host.add(&m);

    // grant
    let req = request(&account, &m, &magree, "Agent", "agent", agent_terms());
    chain.signed(
        &host,
        Kind::Grant {
            request: req,
            terms: granted_terms("2026-11-18T08:00:00Z"),
            shares: vec![],
        },
        T0 + SEC,
        &[&f.a],
    );
    // renew
    chain.signed(
        &host,
        Kind::Renew {
            member: m.id.clone(),
            expires: Some("2026-11-25T08:00:00Z".into()),
            shares: vec![],
        },
        T0 + 2 * SEC,
        &[&f.a],
    );
    // endSessions by a controller under the single rule
    chain.signed(
        &host,
        Kind::EndSessions {
            member: m.id.clone(),
        },
        T0 + 3 * SEC,
        &[&f.a],
    );
    // endSessions by the member itself (raw, one signer)
    let batch =
        prepare_end_sessions_by_member(&chain.objects, chain.now, &m.id, T0 + 4 * SEC).unwrap();
    assert_eq!(batch.steps().len(), 1);
    assert_eq!(batch.steps()[0].signer(), m.id);
    chain.run(&host, batch);
    // keyring: add an approve controller C (possession proof by C, signed by A)
    let c = key(30);
    host.add(&c);
    let mut kr = chain.state().keyring().raw.clone();
    let mut ctrls = kr["controllers"].as_array().unwrap().clone();
    ctrls.push(raw_controller(&c, &key(31), "C", &["approve"]));
    ctrls.sort_by_key(controller_id);
    kr["controllers"] = Value::Array(ctrls);
    let mut slots = kr["slots"].as_array().unwrap().clone();
    slots.push(slot_for(&c.id, "C"));
    kr["slots"] = Value::Array(slots);
    let batch = prepare_signed(
        &chain.objects,
        chain.now,
        Kind::Keyring { keyring: kr },
        T0 + 5 * SEC,
        std::slice::from_ref(&f.a.id),
    )
    .unwrap();
    assert!(batch
        .steps()
        .iter()
        .any(|s| s.signer() == c.id && s.role() == StepRole::Possession));
    chain.run(&host, batch);
    // revoke
    chain.signed(
        &host,
        Kind::Revoke {
            member: m.id.clone(),
            kept: vec![],
            heads: vec![],
            epochs: vec![],
        },
        T0 + 6 * SEC,
        &[&f.a],
    );
    let st = chain.state();
    assert_eq!(st.history().len(), 7);
    assert!(st.keyring().controllers.contains_key(&c.id));
    let mem = &st.members()[0];
    assert_eq!(mem.revoked_seq, Some(7));
    assert_eq!(mem.end_sessions, vec![4, 5]);
    assert_eq!(mem.renewals.len(), 1);
}

#[test]
fn entries_the_signers_cannot_make_are_refused_at_prepare() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(
        &f.host,
        "Identity",
        &[],
        fixture_keyring(&f),
        std::slice::from_ref(&f.a.id),
    );
    let account = chain.account();
    let (m, magree) = (key(20), key(21));
    let req = request(&account, &m, &magree, "Agent", "agent", agent_terms());
    let grant = Kind::Grant {
        request: req,
        terms: granted_terms("2026-11-18T08:00:00Z"),
        shares: vec![],
    };
    // B holds control, not approve: the single rule is not met.
    let r = prepare_signed(
        &chain.objects,
        chain.now,
        grant.clone(),
        T0 + SEC,
        std::slice::from_ref(&f.b.id),
    );
    assert!(matches!(r, Err(Failure::BadSignature(_))));
    // Two signers are not "exactly one signer holding approve".
    let r = prepare_signed(
        &chain.objects,
        chain.now,
        grant.clone(),
        T0 + SEC,
        &[f.a.id.clone(), f.b.id.clone()],
    );
    assert!(matches!(r, Err(Failure::BadSignature(_))));
    // A foreign key is not a signer.
    let r = prepare_signed(
        &chain.objects,
        chain.now,
        grant.clone(),
        T0 + SEC,
        &[key(99).id],
    );
    assert!(matches!(r, Err(Failure::BadSignature(_))));
    // A vault entry while the vault is not retiring.
    let r = prepare_signed(
        &chain.objects,
        chain.now,
        Kind::Vault {
            vault: json!({"signing": b64(&key(0x62).point), "agreement": b64(&key(0x63).point)}),
            slots: vec![slot_for(&f.a.id, "A")],
            previous_vault: json!({"enc": b64(&key(0x70).point), "ciphertext": b64(&[1u8; 48])}),
        },
        T0 + SEC,
        std::slice::from_ref(&f.a.id),
    );
    assert!(matches!(r, Err(Failure::BadSignature(_))));
    // A rule the signers meet but a body the verifier refuses: finish returns nothing.
    let bad = Kind::Rekey {
        epochs: vec![json!({"namespace": "undeclared", "epoch": 1, "seals": {}})],
    };
    let batch = prepare_signed(
        &chain.objects,
        chain.now,
        bad,
        T0 + SEC,
        std::slice::from_ref(&f.a.id),
    )
    .unwrap();
    let sigs = f.host.sign(batch.steps());
    assert!(matches!(batch.finish(sigs), Err(Failure::Malformed(_))));
    // issued earlier than the preceding entry is refused up front.
    let r = prepare_signed(
        &chain.objects,
        chain.now,
        grant,
        T0 - SEC,
        std::slice::from_ref(&f.a.id),
    );
    assert!(matches!(r, Err(Failure::Malformed(_))));
}

#[test]
fn seq_two_is_a_rekey_when_namespaces_are_declared() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(
        &f.host,
        "Notes",
        &["notes"],
        fixture_keyring(&f),
        std::slice::from_ref(&f.a.id),
    );
    // A grant at seq 2 is refused by the verifier: finish returns nothing.
    let account = chain.account();
    let (m, magree) = (key(20), key(21));
    let req = request(&account, &m, &magree, "Agent", "agent", agent_terms());
    let batch = prepare_signed(
        &chain.objects,
        chain.now,
        Kind::Grant {
            request: req,
            terms: granted_terms("2026-11-18T08:00:00Z"),
            shares: vec![],
        },
        T0 + SEC,
        std::slice::from_ref(&f.a.id),
    )
    .unwrap();
    let sigs = f.host.sign(batch.steps());
    assert!(batch.finish(sigs).is_err());
    // The rekey introducing epoch 1 is accepted. Seals are opaque values from package E4.
    let epoch = json!({"namespace": "notes", "epoch": 1,
        "seals": {f.a.id.clone(): {"enc": b64(&key(0x70).point), "ciphertext": b64(&[3u8; 48])}}});
    chain.signed(
        &f.host,
        Kind::Rekey {
            epochs: vec![epoch],
        },
        T0 + SEC,
        &[&f.a],
    );
    assert_eq!(chain.seq(), 2);
}

// ---------------------------------------------------------------------------------------------
// Transitions, vault rotation, homes, vetoes, suspend, activation and finality.

fn transition_params(
    _chain: &Chain,
    issued: i64,
    signers: &[&Key],
    change: Value,
) -> TransitionParams {
    TransitionParams {
        anchor: None,
        issued_ms: issued,
        signers: signers.iter().map(|k| k.id.clone()).collect(),
        rule: TransitionRule::Control,
        change,
    }
}

#[test]
fn genesis_and_keyring_builders_validate_slots_with_the_slot_module() {
    let f = fixture();
    // A slot the verifier's own keyring check lets through but E2's validation refuses: a
    // sealed box of the wrong length.
    let mut short = slot_for(&f.a.id, "A");
    short["sealed"]["ciphertext"] = json!(b64(&[7u8; 47]));
    let kr = keyring(
        vec![
            raw_controller(&f.a, &key(2), "A", &["approve", "control", "recover"]),
            raw_controller(&f.b, &key(4), "B", &["control"]),
        ],
        vec![short.clone()],
        1,
        1,
    );
    let r = prepare_genesis(
        &GenesisParams {
            label: "x".into(),
            namespaces: vec![],
            keyring: kr,
            issued_ms: T0,
            signers: vec![f.a.id.clone()],
        },
        T0,
    );
    assert!(matches!(r, Err(Failure::Malformed(_))), "{r:?}");
    // The same on a keyring entry that adds a slot.
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(
        &f.host,
        "Slots",
        &[],
        fixture_keyring(&f),
        std::slice::from_ref(&f.a.id),
    );
    let mut kr = chain.state().keyring().raw.clone();
    let mut slots = kr["slots"].as_array().unwrap().clone();
    let mut bad = slot_for(&f.b.id, "B2");
    bad["sealed"]["ciphertext"] = json!(b64(&[7u8; 47]));
    slots.push(bad);
    kr["slots"] = Value::Array(slots);
    let r = prepare_signed(
        &chain.objects,
        chain.now,
        Kind::Keyring { keyring: kr },
        T0 + SEC,
        std::slice::from_ref(&f.a.id),
    );
    assert!(matches!(r, Err(Failure::Malformed(_))), "{r:?}");
}

#[test]
fn removing_a_slotted_key_retires_the_vault_and_a_vault_entry_ends_it() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(
        &f.host,
        "Vault",
        &[],
        fixture_keyring(&f),
        std::slice::from_ref(&f.a.id),
    );
    // No home: no delay, no veto. A removes B (a slotted key) by the control rule.
    let change = json!({"keyring": {"remove": [f.b.id]}});
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(&chain, T0 + 10 * SEC, &[&f.a], change),
    )
    .unwrap();
    let r = chain.run(&f.host, batch);
    assert_eq!(r.pending.len(), 1);
    let t_digest = body_digest_of_env(&r.pending[0]);
    let act = prepare_activate(&chain.objects, chain.now, &t_digest).unwrap();
    assert!(
        act.steps().is_empty(),
        "a recording entry needs no signature"
    );
    chain.run(&f.host, act);
    let st = chain.state();
    assert!(st.vault_retiring());
    assert_eq!(st.keyring().controllers.len(), 1);
    // A, holding the seed, rotates the vault. Unknown content in a rotation is
    // a failed entry, never a format stop a single retiring-vault signer can set.
    let mut previous = json!({"enc": b64(&key(0x70).point), "ciphertext": b64(&[1u8; 48])});
    let rotation = |previous_vault| Kind::Vault {
        vault: json!({"signing": b64(&key(0x62).point), "agreement": b64(&key(0x63).point)}),
        slots: vec![slot_for(&f.a.id, "A")],
        previous_vault,
    };
    let valid = rotation(previous.clone());
    previous["future"] = json!(1);
    let mut objects = chain.objects.clone();
    objects.entries.push(signed_candidate(&chain, rotation(previous), chain.now, &f.a));
    let verdict = verify_history(&objects, &Persisted::default(), chain.now);
    assert_eq!(verdict.code(), "malformed");
    assert_eq!(verdict.stopped, None);
    assert!(verdict.state.unwrap().vault_retiring());
    let issued = chain.now;
    chain.signed(&f.host, valid, issued, &[&f.a]);
    assert!(!chain.state().vault_retiring());
}

#[test]
fn activate_before_its_due_time_is_held() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(
        &f.host,
        "Held",
        &[],
        fixture_keyring(&f),
        std::slice::from_ref(&f.a.id),
    );
    // `issued` is 60 s in the future of the clock but within the allowed 60 s skew.
    let change = json!({"keyring": {"remove": [f.b.id]}});
    let issued = chain.now + 30 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(&chain, issued, &[&f.a], change),
    )
    .unwrap();
    let r = chain.run(&f.host, batch);
    let t = body_digest_of_env(&r.pending[0]);
    let early = prepare_activate(&chain.objects, chain.now, &t);
    assert!(matches!(early, Err(Failure::Unavailable(_))), "{early:?}");
    let ok = prepare_activate(&chain.objects, issued + SEC, &t).unwrap();
    let rec = ok.finish(vec![]).unwrap();
    assert_eq!(rec.entries[0].0, 2);
}

#[test]
fn a_transition_the_signers_cannot_propose_is_refused() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(
        &f.host,
        "Rules",
        &[],
        fixture_keyring(&f),
        std::slice::from_ref(&f.a.id),
    );
    let change = json!({"keyring": {"remove": [f.b.id]}});
    // B holds no recover role: it cannot meet the recovery rule.
    let mut p = transition_params(&chain, T0 + SEC, &[&f.b], change.clone());
    p.rule = TransitionRule::Recovery;
    assert!(matches!(
        prepare_transition(&chain.objects, chain.now, &p),
        Err(Failure::BadSignature(_))
    ));
    // A wrong anchor.
    let mut p = transition_params(&chain, T0 + SEC, &[&f.a], change.clone());
    p.anchor = Some((1, "0".repeat(64)));
    assert!(prepare_transition(&chain.objects, chain.now, &p).is_err());
    // Removing every controller would be void at activation (§6, §8.7 "Delta at
    // activation"): finish runs the admission delta check, so nothing is returned.
    let change = json!({"keyring": {"remove": [f.a.id, f.b.id]}});
    let p = transition_params(&chain, T0 + SEC, &[&f.a], change);
    let batch = prepare_transition(&chain.objects, chain.now, &p).unwrap();
    let sigs = f.host.sign(batch.steps());
    match batch.finish(sigs) {
        Err(Failure::Malformed(m)) => assert!(m.contains("void"), "{m}"),
        other => panic!("a void transition must return nothing: {other:?}"),
    }
}

#[test]
fn prepare_refuses_a_transition_lacking_consent_escalation_or_the_right_rule() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(
        &f.host,
        "Consent",
        &[],
        fixture_keyring(&f),
        std::slice::from_ref(&f.a.id),
    );
    // B (control, no recover) alone changing recoveryDelay: the verifier needs recovery-set
    // consent, so a host is never asked to sign it.
    let p = transition_params(
        &chain,
        T0 + SEC,
        &[&f.b],
        json!({"policy": {"recoveryDelay": 7200}}),
    );
    assert!(matches!(
        prepare_transition(&chain.objects, chain.now, &p),
        Err(Failure::BadSignature(_))
    ));
    // A holds recover: consent is met, and the change verifies.
    let p = transition_params(
        &chain,
        T0 + SEC,
        &[&f.a],
        json!({"policy": {"recoveryDelay": 7200}}),
    );
    let batch = prepare_transition(&chain.objects, chain.now, &p).unwrap();
    let sigs = f.host.sign(batch.steps());
    assert_eq!(batch.finish(sigs).unwrap().pending.len(), 1);
    // `keep` needs the recovery rule: under the control rule it is refused up front.
    let p = transition_params(
        &chain,
        T0 + SEC,
        &[&f.a],
        json!({"keyring": {"remove": [f.b.id], "keep": []}}),
    );
    assert!(matches!(
        prepare_transition(&chain.objects, chain.now, &p),
        Err(Failure::BadSignature(_))
    ));
    // Under the recovery rule a policy change is not open.
    let mut p = transition_params(
        &chain,
        T0 + SEC,
        &[&f.a],
        json!({"policy": {"callWindow": 600}}),
    );
    p.rule = TransitionRule::Recovery;
    assert!(matches!(
        prepare_transition(&chain.objects, chain.now, &p),
        Err(Failure::BadSignature(_))
    ));
}

/// An account with A and B and a home H appointed by an activated transition.
fn account_with_home(f: &Fixture) -> (Chain, Key, Host) {
    let mut chain = Chain::new(T0 + 10 * 86_400 * SEC);
    chain.genesis(
        &f.host,
        "Home",
        &[],
        fixture_keyring(f),
        std::slice::from_ref(&f.a.id),
    );
    let account = chain.account();
    let h = key(40);
    let hagree = key(41);
    let mut host = Host::default();
    host.keys = f.host.keys.clone();
    host.add(&h);
    let req = request(&account, &h, &hagree, "Home", "server", home_terms());
    let change = json!({"homes": {"appoint": [{
        "request": b64(&req), "terms": home_terms()}]}});
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(&chain, T0 + 10 * SEC, &[&f.a], change),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t = body_digest_of_env(&r.pending[0]);
    let act = prepare_activate(&chain.objects, chain.now, &t).unwrap();
    chain.run(&host, act);
    assert_eq!(chain.state().current_homes().len(), 1);
    (chain, h, host)
}

#[test]
fn home_appointment_transition_and_activation_verify() {
    let f = fixture();
    let (chain, h, _) = account_with_home(&f);
    assert_eq!(chain.seq(), 2);
    assert_eq!(chain.state().current_homes()[0].request.member_id(), h.id);
}

#[test]
fn veto_suspend_vetoed_activate_and_final_verify() {
    let f = fixture();
    let (mut chain, h, host) = account_with_home(&f);
    let account = chain.account();
    // T2: A proposes removing B. The home receipts it.
    let t2_issued = T0 + 100 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(
            &chain,
            t2_issued,
            &[&f.a],
            json!({"keyring": {"remove": [f.b.id]}}),
        ),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t2 = r.pending[0].clone();
    let t2_digest = body_digest_of_env(&t2);
    let r2 = receipt(&account, &h, &t2_digest, t2_issued + 10 * SEC);
    chain.objects.pending.push(r2.clone());

    // Before its due time it can't be activated.
    assert!(prepare_activate(&chain.objects, t2_issued + 60 * SEC, &t2_digest).is_err());

    // A suspends B while T2 is pending.
    chain.signed_suspend(&host, &f, &t2_digest, t2_issued + 20 * SEC);
    let during = t2_issued + 60 * SEC;
    assert_eq!(chain.state().active_suspensions(during).len(), 1);

    // B (suspended, but a suspended key may veto) vetoes. The home receipts the veto.
    let v_issued = t2_issued + 30 * SEC;
    let batch = prepare_veto(
        &chain.objects,
        chain.now,
        &VetoParams {
            transition: t2.clone(),
            transition_receipts: vec![r2.clone()],
            issued_ms: v_issued,
            signers: vec![f.b.id.clone()],
        },
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let veto = r.pending[0].clone();
    let v_digest = body_digest_of_env(&veto);
    chain
        .objects
        .pending
        .push(receipt(&account, &h, &v_digest, v_issued + 5 * SEC));

    // The home builds the `vetoed`; the suspension ends with it.
    let batch = prepare_vetoed(&chain.objects, chain.now, &t2_digest, &v_digest).unwrap();
    assert!(batch.steps().is_empty());
    chain.run(&host, batch);
    let st = chain.state();
    assert!(st.active_suspensions(during).is_empty());
    assert_eq!(st.veto_counts().get(&f.a.id), Some(&1));

    // Escalation: A now needs two units. A and B propose a policy change; due after the delay.
    let t3_issued = T0 + 200 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(
            &chain,
            t3_issued,
            &[&f.a, &f.b],
            json!({"policy": {"callWindow": 600}}),
        ),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t3_digest = body_digest_of_env(&r.pending[0]);
    chain
        .objects
        .pending
        .push(receipt(&account, &h, &t3_digest, t3_issued + 10 * SEC));
    let act = prepare_activate(&chain.objects, chain.now, &t3_digest).unwrap();
    let rec = act.finish(vec![]).unwrap();
    chain.hold(&rec);
    let st = chain.state();
    let a = st.activations().last().unwrap().clone();
    assert!(
        !a.final_,
        "the home is a witness: provisional until a final"
    );
    assert!(a.witnesses.contains(&h.id));

    // The home's head over the activation; the `final` records it.
    chain
        .objects
        .heads
        .push(head(&account, &h, a.seq, &a.digest, T0 + 5_000 * SEC));
    let fin = prepare_final(&chain.objects, chain.now, a.seq).unwrap();
    chain.run(&host, fin);
    let st = chain.state();
    assert!(st.activations().last().unwrap().final_);

    // The honest home must not be convicted: H receipted the veto of T2, which was recorded as
    // `vetoed`, and signed the head for the `final` of T3, a different transition.
    let final_entry = chain.objects.entries.last().unwrap().clone();
    let activation = rec.entries[0].1.clone();
    let rcpt = receipt(&account, &h, &v_digest, v_issued + 5 * SEC);
    let ctx = EvidenceContext {
        objects: &chain.objects,
        now_ms: chain.now,
    };
    assert!(
        equivocation_of_veto(&account, &activation, &veto, &rcpt, &final_entry, &ctx).is_err(),
        "a veto of T2 and the final of T3 convict nobody"
    );
}

impl Chain {
    fn signed_suspend(&mut self, host: &Host, f: &Fixture, t: &str, issued: i64) {
        let batch = prepare_suspend(&self.objects, self.now, &f.b.id, t, issued, &f.a.id).unwrap();
        self.run(host, batch);
    }
}

/// A member added by a transition is provisional until its activation is final, so an epoch made
/// meanwhile is not sealed to it (§7.1); a transition's `grant` carries no shares at all. Once the
/// activation is final it catches up with the shares-only `renew` (§9.4), which leaves its expiry
/// (none) as it is.
#[test]
fn a_member_provisional_when_an_epoch_was_made_catches_up_by_a_shares_only_renew() {
    let f = fixture();
    let a = [f.a.id.clone()];
    let mut chain = Chain::new(T0 + 10 * 86_400 * SEC);
    chain.genesis(&f.host, "Shares", &["notes"], fixture_keyring(&f), &a);
    let account = chain.account();
    let mut keys = EpochKeys::new();
    let absorb = |keys: &mut EpochKeys, from: EpochKeys, chain: &Chain| {
        let acct = RecordAuthority::from_objects(&chain.objects, chain.now)
            .unwrap()
            .account()
            .clone();
        for e in 1..=4 {
            if let Some(k) = from.get(&acct, "notes", e) {
                keys.insert(k.clone()).unwrap();
            }
        }
    };
    let (batch, k) = prepare_rekey(
        &chain.objects,
        chain.now,
        &a,
        T0 + 5 * SEC,
        &["notes".into()],
        [1; 32],
    )
    .unwrap();
    chain.run(&f.host, batch);
    absorb(&mut keys, k, &chain);
    // A home, appointed by an activated transition (no witness exists yet, so it is final).
    let (h, hagree) = (key(40), key(41));
    let req = request(&account, &h, &hagree, "Home", "server", home_terms());
    let change = json!({"homes": {"appoint": [{"request": b64(&req), "terms": home_terms()}]}});
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(&chain, T0 + 10 * SEC, &[&f.a], change),
    )
    .unwrap();
    let r = chain.run(&f.host, batch);
    let t = body_digest_of_env(&r.pending[0]);
    let act = prepare_activate(&chain.objects, chain.now, &t).unwrap();
    chain.run(&f.host, act);
    // A transition admits a member with records on `notes`: provisional, witnessed by the home.
    let (m, magree) = (key(50), key(51));
    let mterms = json!({"records": [{"namespace": "notes", "access": "write"}]});
    let req = request(&account, &m, &magree, "Dev", "device", mterms.clone());
    let change = json!({"grant": {"request": b64(&req), "terms": mterms}});
    let t_issued = T0 + 200 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(&chain, t_issued, &[&f.a], change),
    )
    .unwrap();
    let r = chain.run(&f.host, batch);
    let td = body_digest_of_env(&r.pending[0]);
    chain
        .objects
        .pending
        .push(receipt(&account, &h, &td, t_issued + 10 * SEC));
    let act = prepare_activate(&chain.objects, chain.now, &td).unwrap();
    let rec = act.finish(vec![]).unwrap();
    chain.hold(&rec);
    let st = chain.state();
    let member = |chain: &Chain| {
        chain
            .state()
            .members()
            .iter()
            .find(|x| x.request.member_id() == m.id)
            .unwrap()
            .clone()
    };
    assert!(member(&chain).provisional.is_some());
    let act_info = st.activations().last().unwrap().clone();
    assert!(!act_info.final_);
    // An epoch made now is not sealed to the provisional member.
    let (batch, k) = prepare_rekey(
        &chain.objects,
        chain.now,
        &a,
        T0 + 6_000 * SEC,
        &["notes".into()],
        [2; 32],
    )
    .unwrap();
    chain.run(&f.host, batch);
    absorb(&mut keys, k, &chain);
    let auth = RecordAuthority::from_objects(&chain.objects, chain.now).unwrap();
    assert!(!auth.sealed_to("notes", 2).contains(&m.id));
    let owed = auth.owed_shares();
    assert_eq!(
        owed.len(),
        2,
        "epochs 1 and 2: a transition's grant carries no shares"
    );
    assert!(owed.iter().all(|o| o.provisional && o.shares_only));
    // While provisional, the shares-only renew is refused (the member is not current).
    let batch = prepare_renew_shares(
        &chain.objects,
        chain.now,
        &a,
        T0 + 6_100 * SEC,
        &m.id,
        &keys,
        [3; 32],
    )
    .unwrap();
    let sigs = f.host.sign(batch.steps());
    let e = batch.finish(sigs).map(|_| ()).unwrap_err().to_string();
    assert!(e.contains("isn't current"), "{e}");
    // The home's head over the activation; the `final` makes the member current.
    chain.objects.heads.push(head(
        &account,
        &h,
        act_info.seq,
        &act_info.digest,
        T0 + 7_000 * SEC,
    ));
    let fin = prepare_final(&chain.objects, chain.now, act_info.seq).unwrap();
    chain.run(&f.host, fin);
    assert!(member(&chain).provisional.is_none());
    // Shares-only renew: epochs 1 and 2, no `expires`.
    let batch = prepare_renew_shares(
        &chain.objects,
        chain.now,
        &a,
        T0 + 7_100 * SEC,
        &m.id,
        &keys,
        [4; 32],
    )
    .unwrap();
    chain.run(&f.host, batch);
    let after = member(&chain);
    assert_eq!(after.expires_ms, None, "the expiry is left as it was: none");
    assert!(after.renewals.is_empty());
    let auth = RecordAuthority::from_objects(&chain.objects, chain.now).unwrap();
    assert!(auth.owed_shares().is_empty());
    for e in [1u64, 2] {
        assert!(auth.sealed_to("notes", e).contains(&m.id));
        let r = auth.epoch_seal_request("notes", e, &m.id).unwrap();
        let sk = p256::SecretKey::from_slice(&[51u8; 32]).unwrap();
        let pk = p256::PublicKey::from_sec1_bytes(&r.enc).unwrap();
        let dh = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
        let ecdh = EcdhOutput::from_host(dh.raw_secret_bytes().as_slice()).unwrap();
        let opened = auth.open_epoch("notes", e, &m.id, &ecdh).unwrap();
        assert_eq!(opened.epoch(), e);
    }
    // Nothing is owed any more: a second shares-only renew carries an epoch it already has.
    let again = prepare_renew_shares(
        &chain.objects,
        chain.now,
        &a,
        T0 + 7_200 * SEC,
        &m.id,
        &keys,
        [5; 32],
    );
    assert!(again.is_err());
}

#[test]
fn receipts_are_chosen_by_lowest_home_then_lowest_digest() {
    let f = fixture();
    let (chain, h, _) = account_with_home(&f);
    let st = chain.state();
    let account = chain.account();
    let object = "a".repeat(64);
    let issued = T0 + 100 * SEC;
    // Two valid receipts by the one home; the lower body digest is chosen, in either order.
    let r1 = receipt(&account, &h, &object, issued + 10 * SEC);
    let r2 = receipt(&account, &h, &object, issued + 20 * SEC);
    let want = if body_digest_of_env(&r1) < body_digest_of_env(&r2) {
        r1.clone()
    } else {
        r2.clone()
    };
    let a = choose_receipts(&st, &[r1.clone(), r2.clone()], &object, issued, None).unwrap();
    let b = choose_receipts(&st, &[r2.clone(), r1.clone()], &object, issued, None).unwrap();
    assert_eq!(a, vec![want.clone()]);
    assert_eq!(a, b);
    // A receipt outside its window, by a stranger, or of another object does not count.
    let late = receipt(&account, &h, &object, issued + 301 * SEC);
    let stranger = receipt(&account, &key(55), &object, issued + 10 * SEC);
    let other = receipt(&account, &h, &"b".repeat(64), issued + 10 * SEC);
    let r = choose_receipts(&st, &[late, stranger, other], &object, issued, None);
    assert!(matches!(r, Err(Failure::Unavailable(_))));
}

// ---------------------------------------------------------------------------------------------
// Resolve and equivocation evidence.

fn two_grants_at_seq_two(f: &Fixture) -> (Chain, Host, Vec<Vec<u8>>) {
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(
        &f.host,
        "Fork",
        &[],
        fixture_keyring(f),
        std::slice::from_ref(&f.a.id),
    );
    let account = chain.account();
    let mut host = Host::default();
    host.keys = f.host.keys.clone();
    // Two different grants at seq 2 (no home: an unresolved fork).
    let mut branches = Vec::new();
    for n in [20u8, 22] {
        let (m, magree) = (key(n), key(n + 1));
        host.add(&m);
        let req = request(&account, &m, &magree, "Agent", "agent", agent_terms());
        let batch = prepare_signed(
            &chain.objects,
            chain.now,
            Kind::Grant {
                request: req,
                terms: granted_terms("2026-11-18T08:00:00Z"),
                shares: vec![],
            },
            T0 + SEC,
            std::slice::from_ref(&f.a.id),
        )
        .unwrap();
        let sigs = host.sign(batch.steps());
        let rec = batch.finish(sigs).unwrap();
        branches.push(rec.entries[0].1.clone());
    }
    chain.objects.entries.extend(branches.iter().cloned());
    assert_eq!(chain.verdict().code(), "refused:fork");
    (chain, host, branches)
}

#[test]
fn entries_evidence_is_built_from_two_valid_conflicting_entries() {
    let f = fixture();
    let (chain, _host, branches) = two_grants_at_seq_two(&f);
    let account = chain.account_of_genesis();
    let ctx = EvidenceContext {
        objects: &chain.objects,
        now_ms: chain.now,
    };
    let ev = equivocation_of_entries(&account, &branches[0], &branches[1], &ctx).unwrap();
    assert_eq!(
        verify_evidence(&ev, &account, &ctx).unwrap(),
        Evidence::Entries {
            seq: 2,
            units: vec![f.a.id.clone()]
        }
    );
    assert_eq!(
        ev,
        equivocation_of_entries(&account, &branches[1], &branches[0], &ctx).unwrap()
    );
    assert!(equivocation_of_entries(&account, &branches[0], &branches[0], &ctx).is_err());
}

#[test]
fn entries_evidence_from_fabricated_entries_convicts_nobody() {
    // The checker's H2: two made-up envelopes with garbage signatures at one seq and previous.
    let f = fixture();
    let (chain, _host, _branches) = two_grants_at_seq_two(&f);
    let account = chain.account_of_genesis();
    let genesis_digest = body_digest_of_env(&chain.objects.entries[0]);
    let ctx = EvidenceContext {
        objects: &chain.objects,
        now_ms: chain.now,
    };
    let mk = |previous: &str, member: &str| {
        let b = canonical(&json!({"protocol": "colophon/authority/5", "seq": 2,
            "previous": previous, "issued": "2026-11-11T09:00:00Z", "by": f.a.id,
            "kind": "endSessions", "member": member}))
        .unwrap();
        canonical(&json!({"body": b64(&b), "signature": b64(&[1u8; 64])})).unwrap()
    };
    // Previous not held: unavailable, never a conviction.
    let (a, b) = (
        mk(&"33".repeat(32), &"55".repeat(16)),
        mk(&"33".repeat(32), &"66".repeat(16)),
    );
    assert!(matches!(
        equivocation_of_entries(&account, &a, &b, &ctx),
        Err(Failure::Unavailable(_))
    ));
    // Previous held, signatures garbage: badSignature.
    let (a, b) = (
        mk(&genesis_digest, &"55".repeat(16)),
        mk(&genesis_digest, &"66".repeat(16)),
    );
    assert!(matches!(
        equivocation_of_entries(&account, &a, &b, &ctx),
        Err(Failure::BadSignature(_))
    ));
}

/// The determined `activate` of a held transition on the branch ending at `previous`, built
/// by hand: the builders fold one branch of a fork and cannot see the other.
fn activate_on(seq: u64, previous: &str, transition: &[u8], issued_ms: i64, by: &str) -> Vec<u8> {
    use colophon_core::v05::write::{envelope, Header, Kind};
    let header = Header {
        seq,
        previous: Some(previous.to_string()),
        issued: format_date(issued_ms),
        by: by.to_string(),
    };
    let body = Kind::Activate {
        transition: transition.to_vec(),
        receipts: vec![],
    }
    .body(&header)
    .unwrap();
    envelope(&body, None, &[], &[], &[]).unwrap()
}

/// A resolve transition keeping `kept` (its branch's entry at seq 2), signed by `signers`,
/// finished by the builder; and its activation at the next seq of that branch.
fn resolved(
    f: &Fixture,
    chain: &Chain,
    host: &Host,
    kept: &[u8],
    _other: &[u8],
    signers: &[&Key],
) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let dk = body_digest_of_env(kept);
    let batch = prepare_resolve(
        &chain.objects,
        chain.now,
        (2, dk.clone()),
        (2, dk.clone()),
        T0 + 10 * SEC,
        signers.iter().map(|k| k.id.clone()).collect(),
        TransitionRule::Control,
    )
    .unwrap();
    let sigs = host.sign(batch.steps());
    let r = batch.finish(sigs)?;
    let t = r.pending[0].clone();
    let _ = f;
    let act = activate_on(3, &dk, &t, T0 + 10 * SEC, &signers[0].id);
    Ok((t, act))
}

#[test]
fn resolve_finish_returns_the_transition_and_the_verifier_applies_its_activation() {
    // §8.6 rule 3, §8.7: a resolve built on one branch, signed under the control rule with
    // consent, finishes; held with its activation on that branch beside both branches, the
    // verifier chooses that branch and reports the fork resolved. (Revision 13: before, the
    // verifier answered `refused:fork` and the activation was void.)
    let f = fixture();
    let (chain, host, branches) = two_grants_at_seq_two(&f);
    let batch = prepare_resolve(
        &chain.objects,
        chain.now,
        (2, body_digest_of_env(&branches[0])),
        (2, body_digest_of_env(&branches[0])),
        T0 + 10 * SEC,
        vec![f.a.id.clone()],
        TransitionRule::Control,
    )
    .unwrap();
    assert!(
        batch.finish(vec![]).is_err(),
        "no signatures: nothing returned"
    );
    let (t, act) = resolved(&f, &chain, &host, &branches[0], &branches[1], &[&f.a]).unwrap();
    let mut objects = chain.objects.clone();
    objects.pending.push(t);
    // Without the activation the fork stands.
    assert_eq!(
        verify_history(&objects, &Persisted::default(), chain.now).code(),
        "refused:fork"
    );
    objects.entries.push(act);
    let v = verify_history(&objects, &Persisted::default(), chain.now);
    assert_eq!(v.code(), "ok", "{:?}", v.stop);
    assert_eq!(v.branch.len(), 3);
    assert_eq!(v.branch[1], body_digest_of_env(&branches[0]));
    assert_eq!(
        v.conflicts,
        vec![(
            2,
            body_digest_of_env(&branches[0]),
            vec![body_digest_of_env(&branches[1])]
        )]
    );
    assert_eq!(
        v.state.unwrap().resolved_forks(),
        &[(2, body_digest_of_env(&branches[0]))]
    );
    // The same verdict whichever order the objects came in, and from a saved checkpoint.
    let mut reversed = objects.clone();
    reversed.entries.reverse();
    let r = verify_history(&reversed, &Persisted::default(), chain.now);
    assert_eq!((r.code(), r.branch.len()), ("ok".to_string(), 3));
    let saved = Persisted::checkpoint(&objects, &Persisted::default(), chain.now);
    let saved = Persisted::from_bytes(&saved.to_bytes().unwrap()).unwrap();
    let again = verify_history(&Objects::default(), &saved, chain.now + SEC);
    assert_eq!((again.code(), again.branch.len()), ("ok".to_string(), 3));
}

#[test]
fn two_resolves_one_on_each_branch_leave_the_fork() {
    // §8.6 rule 3 gives no order between resolves: when each branch activates one that
    // discards the other, neither is "the" resolution and the fork stands.
    let f = fixture();
    let (chain, host, branches) = two_grants_at_seq_two(&f);
    let (t1, act1) = resolved(&f, &chain, &host, &branches[0], &branches[1], &[&f.a]).unwrap();
    let (t2, act2) = resolved(&f, &chain, &host, &branches[1], &branches[0], &[&f.a]).unwrap();
    let mut objects = chain.objects.clone();
    objects.pending.extend([t1, t2]);
    objects.entries.extend([act1.clone(), act2]);
    let v = verify_history(&objects, &Persisted::default(), chain.now);
    assert_eq!(v.code(), "refused:fork");
    assert_eq!(v.seq(), 2);
    // With one of the two held, that one resolves.
    objects.entries.pop();
    let v = verify_history(&objects, &Persisted::default(), chain.now);
    assert_eq!(v.code(), "ok", "{:?}", v.stop);
    assert_eq!(v.branch[1], body_digest_of_env(&branches[0]));
}

#[test]
fn a_resolve_is_judged_by_the_keyring_before_the_fork() {
    // §8.4: `resolve` needs the control rule of the keyring before the fork. Threshold 2 (A and
    // B). Branch X adds N as a control key and activates it (no home: final at once), then a
    // resolve signed by A and N meets the rule in X's own keyring but not in the pre-fork one:
    // the fork stands. Signed by A and B it resolves.
    let (a, b, n) = (key(1), key(3), key(60));
    let mut host = Host::default();
    for k in [&a, &b, &n] {
        host.add(k);
    }
    let kr = keyring(
        vec![
            raw_controller(&a, &key(2), "A", &["approve", "control", "recover"]),
            raw_controller(&b, &key(4), "B", &["control"]),
        ],
        vec![slot_for(&a.id, "A"), slot_for(&b.id, "B")],
        2,
        1,
    );
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(&host, "Pre-fork", &[], kr, &[a.id.clone(), b.id.clone()]);
    let account = chain.account();
    let grant = |objects: &Objects, n: u8| {
        let (m, magree) = (key(n), key(n + 1));
        let req = request(&account, &m, &magree, "Agent", "agent", agent_terms());
        let batch = prepare_signed(
            objects,
            chain.now,
            Kind::Grant {
                request: req,
                terms: granted_terms("2026-11-18T08:00:00Z"),
                shares: vec![],
            },
            T0 + SEC,
            std::slice::from_ref(&a.id),
        )
        .unwrap();
        let sigs = host.sign(batch.steps());
        batch.finish(sigs).unwrap().entries[0].1.clone()
    };
    let x2 = grant(&chain.objects, 20);
    let y2 = grant(&chain.objects, 22);
    let mut on_x = chain.objects.clone();
    on_x.entries.push(x2.clone());
    // X adds N with the control role, signed by both control keys.
    let add_n = json!({"keyring": {"add": [raw_controller(&n, &key(61), "N", &["control"])]}});
    let mut cx = Chain::new(chain.now);
    cx.objects = on_x.clone();
    let batch = prepare_transition(
        &cx.objects,
        cx.now,
        &transition_params(&cx, T0 + 5 * SEC, &[&a, &b], add_n),
    )
    .unwrap();
    let r = cx.run(&host, batch);
    let t_add = body_digest_of_env(&r.pending[0]);
    let act = prepare_activate(&cx.objects, cx.now, &t_add).unwrap();
    cx.run(&host, act);
    assert_eq!(cx.seq(), 3);
    assert!(cx.state().keyring().controllers.contains_key(&n.id));
    let tip = cx.objects.entries.last().unwrap().clone();
    let try_resolve = |signers: &[&Key]| {
        let batch = prepare_resolve(
            &cx.objects,
            cx.now,
            (3, body_digest_of_env(&tip)),
            (2, body_digest_of_env(&x2)),
            T0 + 20 * SEC,
            signers.iter().map(|k| k.id.clone()).collect(),
            TransitionRule::Control,
        )
        .unwrap();
        let sigs = host.sign(batch.steps());
        let r = match batch.finish(sigs) {
            Ok(r) => r,
            Err(e) => return Err(e),
        };
        let act = activate_on(
            4,
            &body_digest_of_env(&tip),
            &r.pending[0],
            T0 + 20 * SEC,
            &signers[0].id,
        );
        let mut all = cx.objects.clone();
        all.entries.push(y2.clone());
        all.entries.push(act);
        all.pending.push(r.pending[0].clone());
        Ok(verify_history(&all, &Persisted::default(), cx.now))
    };
    // Signed by A and N: the ordinary control rule in X's own keyring holds (threshold 2), the
    // rule of the keyring before the fork does not (N was added after it): refused at finish.
    assert!(matches!(
        try_resolve(&[&a, &n]),
        Err(Failure::BadSignature(_))
    ));
    let v = try_resolve(&[&a, &b]).unwrap();
    assert_eq!(v.code(), "ok", "{:?}", v.stop);
    assert_eq!(v.branch.len(), 4);
    assert_eq!(v.branch[1], body_digest_of_env(&x2));
}

#[test]
fn a_verifier_without_the_losing_branch_follows_the_resolved_one() {
    // H5: a `resolve` with no other candidate held is valid and changes nothing, so a verifier
    // that never saw the losing entry is not stopped, and the owner's later entries verify.
    let f = fixture();
    let (chain, host, branches) = two_grants_at_seq_two(&f);
    let (t, act) = resolved(&f, &chain, &host, &branches[0], &branches[1], &[&f.a]).unwrap();
    let account = chain.account_of_genesis();
    let mut all = chain.objects.clone();
    all.pending.push(t);
    all.entries.push(act);
    let e4 = grant_entry(&all, chain.now, &host, &account, 30, T0 + 20 * SEC, &f.a);
    all.entries.push(e4);
    let with = verify_history(&all, &Persisted::default(), chain.now);
    assert_eq!(
        (with.code().as_str(), with.branch.len()),
        ("ok", 4),
        "{:?}",
        with.stop
    );
    let mut without = all.clone();
    without.entries.retain(|e| e != &branches[1]);
    let v = verify_history(&without, &Persisted::default(), chain.now);
    assert_eq!(
        (v.code().as_str(), v.branch.len()),
        ("ok", 4),
        "{:?}",
        v.stop
    );
    assert_eq!(v.branch, with.branch);
}

#[test]
fn one_resolve_settles_a_fork_of_three_candidates() {
    // H6: `kept` names the entry to keep, so one resolve settles any number of candidates.
    let f = fixture();
    let (chain, mut host, branches) = two_grants_at_seq_two(&f);
    let account = chain.account_of_genesis();
    host.add(&key(24));
    let g = Objects {
        entries: vec![chain.objects.entries[0].clone()],
        ..Default::default()
    };
    let z2 = grant_entry(&g, chain.now, &host, &account, 24, T0 + SEC, &f.a);
    let mut all = chain.objects.clone();
    all.entries.push(z2.clone());
    assert_eq!(
        verify_history(&all, &Persisted::default(), chain.now).code(),
        "refused:fork"
    );
    let (t, act) = resolved(&f, &chain, &host, &branches[0], &branches[1], &[&f.a]).unwrap();
    all.pending.push(t);
    all.entries.push(act);
    let v = verify_history(&all, &Persisted::default(), chain.now);
    assert_eq!(
        (v.code().as_str(), v.branch.len()),
        ("ok", 3),
        "{:?}",
        v.stop
    );
    assert_eq!(v.branch[1], body_digest_of_env(&branches[0]));
    assert_eq!(v.conflicts[0].2.len(), 2, "both other candidates lose");
}

#[test]
fn a_second_fork_later_on_a_resolved_branch_is_resolved_the_same_way() {
    // M1: prepare_resolve folds a branch that already holds a resolve, and the verifier
    // resolves the later fork the same way.
    let f = fixture();
    let (chain, mut host, branches) = two_grants_at_seq_two(&f);
    let account = chain.account_of_genesis();
    for n in [24u8, 26] {
        host.add(&key(n));
    }
    let (t1, act1) = resolved(&f, &chain, &host, &branches[0], &branches[1], &[&f.a]).unwrap();
    let mut base = chain.objects.clone();
    base.pending.push(t1);
    base.entries.push(act1.clone());
    // A second fork at seq 4 on the resolved branch.
    let p4 = grant_entry(&base, chain.now, &host, &account, 24, T0 + 20 * SEC, &f.a);
    let q4 = grant_entry(&base, chain.now, &host, &account, 26, T0 + 20 * SEC, &f.a);
    let mut all = base.clone();
    all.entries.extend([p4.clone(), q4.clone()]);
    let v = verify_history(&all, &Persisted::default(), chain.now);
    assert_eq!((v.code().as_str(), v.seq()), ("refused:fork", 4));
    let batch = prepare_resolve(
        &all.clone(),
        chain.now,
        (4, body_digest_of_env(&p4)),
        (4, body_digest_of_env(&p4)),
        T0 + 30 * SEC,
        vec![f.a.id.clone()],
        TransitionRule::Control,
    )
    .unwrap();
    let sigs = host.sign(batch.steps());
    let t2 = batch.finish(sigs).unwrap().pending[0].clone();
    all.pending.push(t2.clone());
    all.entries.push(activate_on(
        5,
        &body_digest_of_env(&p4),
        &t2,
        T0 + 30 * SEC,
        &f.a.id,
    ));
    let v = verify_history(&all, &Persisted::default(), chain.now);
    assert_eq!(
        (v.code().as_str(), v.branch.len()),
        ("ok", 5),
        "{:?}",
        v.stop
    );
    assert_eq!(v.branch[3], body_digest_of_env(&p4));
    assert_eq!(v.state.unwrap().resolved_forks().len(), 2);
}

/// A transition T2 (A removes B) receipted by H, vetoed by B; the veto receipted by H.
fn vetoable(
    f: &Fixture,
    v_offset: i64,
    v_receipt_offset: i64,
) -> (Chain, Key, Host, String, String, i64) {
    let (mut chain, h, host) = account_with_home(f);
    let account = chain.account();
    let t2_issued = T0 + 100 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(
            &chain,
            t2_issued,
            &[&f.a],
            json!({"keyring": {"remove": [f.b.id]}}),
        ),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t2 = r.pending[0].clone();
    let t2_digest = body_digest_of_env(&t2);
    let r2 = receipt(&account, &h, &t2_digest, t2_issued + 10 * SEC);
    chain.objects.pending.push(r2.clone());
    let v_issued = t2_issued + v_offset;
    let batch = prepare_veto(
        &chain.objects,
        chain.now,
        &VetoParams {
            transition: t2,
            transition_receipts: vec![r2],
            issued_ms: v_issued,
            signers: vec![f.b.id.clone()],
        },
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let v_digest = body_digest_of_env(&r.pending[0]);
    chain.objects.pending.push(receipt(
        &account,
        &h,
        &v_digest,
        v_issued + v_receipt_offset,
    ));
    (chain, h, host, t2_digest, v_digest, t2_issued)
}

#[test]
fn heads_evidence_does_not_convict_an_honest_displacement() {
    // The checker's H3. An honest home signs a head over a provisional `activate`, then
    // receives the `vetoed` that displaces it (§8.6 rule 1) and signs a head over that.
    let f = fixture();
    let (chain, h, _host, t2, v, _) = vetoable(&f, 30 * SEC, 5 * SEC);
    let account = chain.account();
    let act = prepare_activate(&chain.objects, chain.now, &t2)
        .unwrap()
        .finish(vec![])
        .unwrap();
    let vet = prepare_vetoed(&chain.objects, chain.now, &t2, &v)
        .unwrap()
        .finish(vec![])
        .unwrap();
    let (x, y) = (act.entries[0].1.clone(), vet.entries[0].1.clone());
    assert_eq!((act.entries[0].0, vet.entries[0].0), (3, 3));
    let mut all = chain.objects.clone();
    all.entries.extend([x.clone(), y.clone()]);
    let verdict = verify_history(&all, &Persisted::default(), chain.now);
    assert!(verdict.stop.is_none(), "{:?}", verdict.stop);
    assert_eq!(
        verdict.branch[2],
        body_digest_of_env(&y),
        "the vetoed stands"
    );
    let ctx = EvidenceContext {
        objects: &all,
        now_ms: chain.now,
    };
    let early_over_x = head(&account, &h, 3, &body_digest_of_env(&x), T0 + 5_000 * SEC);
    let later_over_y = head(&account, &h, 3, &body_digest_of_env(&y), T0 + 5_100 * SEC);
    let r = equivocation_of_heads(&account, &early_over_x, &later_over_y, &ctx);
    assert!(
        matches!(r, Err(Failure::Malformed(ref m)) if m.contains("rule 1")),
        "{r:?}"
    );
    // The other order is a regression, not a displacement: the home signed over the entry
    // that stands and later over the one it displaced.
    let early_over_y = head(&account, &h, 3, &body_digest_of_env(&y), T0 + 5_000 * SEC);
    let later_over_x = head(&account, &h, 3, &body_digest_of_env(&x), T0 + 5_100 * SEC);
    let ev = equivocation_of_heads(&account, &early_over_y, &later_over_x, &ctx).unwrap();
    assert_eq!(
        verify_evidence(&ev, &account, &ctx).unwrap(),
        Evidence::Heads {
            home: h.id.clone(),
            seq: 3
        }
    );
    // The two orders of arguments build the same evidence.
    assert_eq!(
        ev,
        equivocation_of_heads(&account, &later_over_x, &early_over_y, &ctx).unwrap()
    );
}

/// A reformatted copy of an envelope: the same two fields, pretty-printed and reordered. It is
/// valid JSON with the same body bytes, but not the canonical encoding.
fn reformatted(env: &[u8]) -> Vec<u8> {
    let v: Value = serde_json::from_slice(env).unwrap();
    let out = format!(
        "{{\n  \"signature\": {},\n  \"body\": {}\n}}\n",
        v["signature"], v["body"]
    )
    .into_bytes();
    assert_ne!(out, env);
    out
}

/// E1's receipt chooser canonicalizes a held receipt; `history/home.rs` `chosen_receipts` calls
/// `check_receipt` (which also canonicalizes) and then parses the held bytes as they are. Give
/// both a reformatted receipt and see whether they choose the same set.
#[test]
fn builder_and_home_choose_the_same_receipts_for_a_reformatted_one() {
    use colophon_core::v05::history::home::{admit, HomeState, ServingInterval};
    let f = fixture();
    let (mut chain, h, host) = account_with_home(&f);
    let account = chain.account();
    let t2_issued = T0 + 1_000 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(
            &chain,
            t2_issued,
            &[&f.a],
            json!({"keyring": {"remove": [f.b.id]}}),
        ),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t2 = r.pending[0].clone();
    let t2_digest = body_digest_of_env(&t2);
    let canon = receipt(&account, &h, &t2_digest, t2_issued + 10 * SEC);
    let reform = reformatted(&canon);
    // Builder side.
    let state = chain.state();
    let by_builder = |held: &[Vec<u8>]| {
        choose_receipts(&state, held, &t2_digest, t2_issued, None)
            .map(|v| v.len())
            .map_err(|e| format!("{e:?}"))
    };
    let builder_canon = by_builder(std::slice::from_ref(&canon));
    let builder_reform = by_builder(std::slice::from_ref(&reform));
    let chosen = choose_receipts(
        &state,
        std::slice::from_ref(&reform),
        &t2_digest,
        t2_issued,
        None,
    )
    .unwrap();
    assert_eq!(
        chosen,
        vec![canon.clone()],
        "the builder keeps canonical bytes"
    );
    // Home side: the chooser runs when a veto arrives and needs the transition's receipt
    // quorum. The home stores the receipt as admitted.
    let batch = prepare_veto(
        &chain.objects,
        chain.now,
        &VetoParams {
            transition: t2.clone(),
            transition_receipts: vec![canon.clone()],
            issued_ms: t2_issued + 30 * SEC,
            signers: vec![f.b.id.clone()],
        },
    )
    .unwrap();
    let veto = chain.run(&host, batch).pending[0].clone();
    let at = |ms: i64| format_date(ms);
    let home_with = |held: Option<&[u8]>| {
        let objects = Objects {
            entries: chain.objects.entries.clone(),
            ..Default::default()
        };
        let serving = vec![ServingInterval {
            from_ms: i64::MIN,
            through_ms: None,
        }];
        let home = HomeState::new(h.id.clone(), &objects, serving, t2_issued).unwrap();
        let a = admit(&home, &t2, &at(t2_issued + 10 * SEC));
        assert_eq!(format!("{:?}", a.result), "Ok(())", "transition admitted");
        let b = match held {
            Some(held) => admit(&a.state, held, &at(t2_issued + 11 * SEC)),
            None => a,
        };
        let receipt_admit = format!("{:?}", b.result);
        let c = admit(&b.state, &veto, &at(t2_issued + 35 * SEC));
        (receipt_admit, format!("{:?}", c.result))
    };
    let home_canon = home_with(Some(&canon));
    let home_reform = home_with(Some(&reform));
    // Control: with no receipt held the veto is not admitted, so the veto step does test the
    // chooser.
    assert_ne!(home_with(None).1, "Ok(())");
    eprintln!("builder: canonical {builder_canon:?}, reformatted {builder_reform:?}");
    eprintln!("home:    canonical {home_canon:?}, reformatted {home_reform:?}");
    assert_eq!(builder_canon, Ok(1));
    assert_eq!(builder_reform, builder_canon);
    assert_eq!(home_canon.1, "Ok(())");
    assert_eq!(
        home_reform, home_canon,
        "the home and the builder disagree on a reformatted receipt"
    );
}

/// The checker's N4: two heads at seq 0 by a current home used to underflow `seq - 1`.
#[test]
fn heads_evidence_at_seq_zero_is_malformed_not_a_panic() {
    let f = fixture();
    let (chain, h, _) = account_with_home(&f);
    let account = chain.account();
    let ctx = EvidenceContext {
        objects: &chain.objects,
        now_ms: chain.now,
    };
    let a = head(&account, &h, 0, &"1".repeat(64), T0 + 100 * SEC);
    let b = head(&account, &h, 0, &"2".repeat(64), T0 + 101 * SEC);
    let mut pair = [
        (body_digest_of_env(&a), a.clone()),
        (body_digest_of_env(&b), b.clone()),
    ];
    pair.sort_by(|x, y| x.0.cmp(&y.0));
    let ev = canonical(
        &json!({"protocol": "colophon/equivocation/5", "account": account,
        "heads": [b64(&pair[0].1), b64(&pair[1].1)]}),
    )
    .unwrap();
    let r = verify_evidence(&ev, &account, &ctx);
    assert!(matches!(r, Err(Failure::Malformed(_))), "{r:?}");
    assert!(equivocation_of_heads(&account, &a, &b, &ctx).is_err());
}

fn grant_kind(account: &str, n: u8) -> Kind {
    let (m, magree) = (key(n), key(n + 1));
    Kind::Grant {
        request: request(account, &m, &magree, "Agent", "agent", agent_terms()),
        terms: granted_terms("2026-12-31T00:00:00Z"),
        shares: vec![],
    }
}

/// The checker's N1. Home `hi` never saw the veto: it appends the activation A3, then a grant
/// E4, and signs a head over E4. The `vetoed` V3 (receipted by `lo`) displaces A3 and E4 under
/// §8.6 rule 1, the branch grows F4 and `hi` signs a head over F4. That is a home following a
/// displacement one seq after it, not equivocation.
struct AfterDisplacement {
    account: String,
    hi: Key,
    ctx_objects: Objects,
    now: i64,
    head_e4: Vec<u8>,
    head_f4: Vec<u8>,
    head_e4_late: Vec<u8>,
    head_f4_early: Vec<u8>,
    head_e4_same: Vec<u8>,
    head_f4_same: Vec<u8>,
}
fn after_displacement() -> AfterDisplacement {
    let f = fixture();
    let (mut chain, lo, hi, host) = account_with_two_homes(&f);
    let account = chain.account();
    let t2_issued = T0 + 100 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(
            &chain,
            t2_issued,
            &[&f.a],
            json!({"keyring": {"remove": [f.b.id]}}),
        ),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t2 = r.pending[0].clone();
    let t2_digest = body_digest_of_env(&t2);
    let r2 = receipt(&account, &lo, &t2_digest, t2_issued + 10 * SEC);
    chain.objects.pending.push(r2.clone());
    let mut hi_view = chain.objects.clone();
    let a3 = prepare_activate(&hi_view, chain.now, &t2_digest)
        .unwrap()
        .finish(vec![])
        .unwrap();
    assert_eq!(a3.entries[0].0, 3);
    hi_view.entries.push(a3.entries[0].1.clone());
    let b = prepare_signed(
        &hi_view,
        chain.now,
        grant_kind(&account, 20),
        t2_issued + 4_000 * SEC,
        std::slice::from_ref(&f.a.id),
    )
    .unwrap();
    let sigs = host.sign(b.steps());
    let e4 = b.finish(sigs).unwrap();
    assert_eq!(e4.entries[0].0, 4);
    let batch = prepare_veto(
        &chain.objects,
        chain.now,
        &VetoParams {
            transition: t2.clone(),
            transition_receipts: vec![r2],
            issued_ms: t2_issued + 30 * SEC,
            signers: vec![f.b.id.clone()],
        },
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let v_digest = body_digest_of_env(&r.pending[0]);
    chain
        .objects
        .pending
        .push(receipt(&account, &lo, &v_digest, t2_issued + 35 * SEC));
    let v3 = prepare_vetoed(&chain.objects, chain.now, &t2_digest, &v_digest)
        .unwrap()
        .finish(vec![])
        .unwrap();
    let mut all = chain.objects.clone();
    all.entries.extend([
        a3.entries[0].1.clone(),
        e4.entries[0].1.clone(),
        v3.entries[0].1.clone(),
    ]);
    let verdict = verify_history(&all, &Persisted::default(), chain.now);
    assert!(verdict.stop.is_none(), "{:?}", verdict.stop);
    assert_eq!(
        verdict.branch[2],
        body_digest_of_env(&v3.entries[0].1),
        "the vetoed stands"
    );
    let b = prepare_signed(
        &all,
        chain.now,
        grant_kind(&account, 22),
        t2_issued + 4_100 * SEC,
        std::slice::from_ref(&f.a.id),
    )
    .unwrap();
    let sigs = host.sign(b.steps());
    let f4 = b.finish(sigs).unwrap();
    assert_eq!(f4.entries[0].0, 4);
    all.entries.push(f4.entries[0].1.clone());
    let (de, df) = (
        body_digest_of_env(&e4.entries[0].1),
        body_digest_of_env(&f4.entries[0].1),
    );
    let at = t2_issued + 4_010 * SEC;
    AfterDisplacement {
        head_e4: head(&account, &hi, 4, &de, at),
        head_f4: head(&account, &hi, 4, &df, at + 190 * SEC),
        head_e4_late: head(&account, &hi, 4, &de, at + 400 * SEC),
        head_f4_early: head(&account, &hi, 4, &df, at - 10 * SEC),
        head_e4_same: head(&account, &hi, 4, &de, at),
        head_f4_same: head(&account, &hi, 4, &df, at),
        account,
        hi,
        ctx_objects: all,
        now: chain.now,
    }
}

#[test]
fn heads_evidence_does_not_convict_a_home_one_seq_after_a_displacement() {
    let d = after_displacement();
    let ctx = EvidenceContext {
        objects: &d.ctx_objects,
        now_ms: d.now,
    };
    // Earlier head over E4 (displaced), later over F4 (the standing branch).
    let r = equivocation_of_heads(&d.account, &d.head_e4, &d.head_f4, &ctx);
    assert!(
        matches!(r, Err(Failure::Malformed(ref m)) if m.contains("rule 1")),
        "{r:?}"
    );
    // The other way round the home went back to what had been displaced: equivocation.
    let ev = equivocation_of_heads(&d.account, &d.head_f4_early, &d.head_e4_late, &ctx).unwrap();
    assert_eq!(
        verify_evidence(&ev, &d.account, &ctx).unwrap(),
        Evidence::Heads {
            home: d.hi.id.clone(),
            seq: 4
        }
    );
    // Equal `issued` over a rule 1 divergence is not equivocation either way round.
    for (a, b) in [
        (&d.head_e4_same, &d.head_f4_same),
        (&d.head_f4_same, &d.head_e4_same),
    ] {
        let r = equivocation_of_heads(&d.account, a, b, &ctx);
        assert!(
            matches!(r, Err(Failure::Malformed(ref m)) if m.contains("rule 1")),
            "{r:?}"
        );
    }
}

#[test]
fn heads_evidence_needs_the_history_back_to_the_divergence() {
    let d = after_displacement();
    // Drop the displaced branch's seq 3 entry (the activation) from the held objects: the walk
    // from E4 cannot reach the divergence.
    let mut objects = d.ctx_objects.clone();
    let before = objects.entries.len();
    objects.entries.retain(|e| {
        let v: Value = serde_json::from_slice(e).unwrap();
        let body: Value =
            serde_json::from_slice(&STANDARD.decode(v["body"].as_str().unwrap()).unwrap()).unwrap();
        !(body["kind"] == "activate" && body["seq"] == 3)
    });
    assert_eq!(objects.entries.len(), before - 1);
    let ctx = EvidenceContext {
        objects: &objects,
        now_ms: d.now,
    };
    let r = equivocation_of_heads(&d.account, &d.head_f4_early, &d.head_e4_late, &ctx);
    assert!(matches!(r, Err(Failure::Unavailable(_))), "{r:?}");
}

/// The checker's N2: pairs §8.6 rule 1 settles are not equivocation.
#[test]
fn entries_evidence_is_not_built_from_pairs_rule_1_settles() {
    let f = fixture();
    let (chain, _h, host, t2, v, t2_issued) = vetoable(&f, 30 * SEC, 5 * SEC);
    let account = chain.account();
    let act = prepare_activate(&chain.objects, chain.now, &t2)
        .unwrap()
        .finish(vec![])
        .unwrap();
    let vet = prepare_vetoed(&chain.objects, chain.now, &t2, &v)
        .unwrap()
        .finish(vec![])
        .unwrap();
    let b = prepare_signed(
        &chain.objects,
        chain.now,
        grant_kind(&account, 20),
        t2_issued + 5_000 * SEC,
        std::slice::from_ref(&f.a.id),
    )
    .unwrap();
    let sigs = host.sign(b.steps());
    let grant = b.finish(sigs).unwrap();
    let (x, y, g) = (
        act.entries[0].1.clone(),
        vet.entries[0].1.clone(),
        grant.entries[0].1.clone(),
    );
    let mut all = chain.objects.clone();
    all.entries.extend([x.clone(), y.clone(), g.clone()]);
    let ctx = EvidenceContext {
        objects: &all,
        now_ms: chain.now,
    };
    for (p, q) in [(&x, &y), (&y, &x), (&x, &g), (&g, &x), (&y, &g)] {
        let r = equivocation_of_entries(&account, p, q, &ctx);
        assert!(
            matches!(r, Err(Failure::Malformed(ref m)) if m.contains("rule 1")),
            "{r:?}"
        );
    }
    // Hand-built evidence is refused the same way.
    let mut pair = [x.clone(), y.clone()];
    pair.sort_by_key(|e| body_digest_of_env(e));
    let ev = canonical(
        &json!({"protocol": "colophon/equivocation/5", "account": account,
        "entries": [b64(&pair[0]), b64(&pair[1])]}),
    )
    .unwrap();
    assert!(verify_evidence(&ev, &account, &ctx).is_err());
}

/// Entries evidence convicts exactly the signer units on both entries.
#[test]
fn entries_evidence_convicts_only_the_units_on_both_entries() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(
        &f.host,
        "Units",
        &[],
        keyring(
            vec![
                raw_controller(&f.a, &key(2), "A", &["approve", "control", "recover"]),
                raw_controller(&f.b, &key(4), "B", &["approve", "control"]),
            ],
            vec![slot_for(&f.a.id, "A"), slot_for(&f.b.id, "B")],
            1,
            1,
        ),
        std::slice::from_ref(&f.a.id),
    );
    let account = chain.account();
    let grant_by = |n: u8, signer: &Key| {
        let b = prepare_signed(
            &chain.objects,
            chain.now,
            grant_kind(&account, n),
            T0 + SEC,
            std::slice::from_ref(&signer.id),
        )
        .unwrap();
        let sigs = f.host.sign(b.steps());
        b.finish(sigs).unwrap().entries[0].1.clone()
    };
    let (by_a1, by_a2, by_b) = (grant_by(20, &f.a), grant_by(22, &f.a), grant_by(24, &f.b));
    let mut objects = chain.objects.clone();
    objects
        .entries
        .extend([by_a1.clone(), by_a2.clone(), by_b.clone()]);
    let ctx = EvidenceContext {
        objects: &objects,
        now_ms: chain.now,
    };
    let ev = equivocation_of_entries(&account, &by_a1, &by_a2, &ctx).unwrap();
    assert_eq!(
        verify_evidence(&ev, &account, &ctx).unwrap(),
        Evidence::Entries {
            seq: 2,
            units: vec![f.a.id.clone()]
        }
    );
    // A and B each signed one: no unit is on both, so there is no equivocation.
    let r = equivocation_of_entries(&account, &by_a1, &by_b, &ctx);
    assert!(
        matches!(r, Err(Failure::Malformed(ref m)) if m.contains("no signer unit")),
        "{r:?}"
    );
}

#[test]
fn heads_evidence_needs_the_history_and_verified_heads() {
    let f = fixture();
    let (chain, h, _) = account_with_home(&f);
    let account = chain.account();
    let ctx = EvidenceContext {
        objects: &chain.objects,
        now_ms: chain.now,
    };
    let a = head(&account, &h, 3, &"1".repeat(64), T0 + 100 * SEC);
    let b = head(&account, &h, 3, &"2".repeat(64), T0 + 101 * SEC);
    // The held history stops at seq 2: unavailable, never a conviction.
    assert!(matches!(
        equivocation_of_heads(&account, &a, &b, &ctx),
        Err(Failure::Unavailable(_))
    ));
    // Refusals: the same entry, different seqs, a stranger, a forged signature.
    let same = head(&account, &h, 3, &"1".repeat(64), T0 + 102 * SEC);
    assert!(equivocation_of_heads(&account, &a, &same, &ctx).is_err());
    let other_seq = head(&account, &h, 4, &"2".repeat(64), T0 + 101 * SEC);
    assert!(equivocation_of_heads(&account, &a, &other_seq, &ctx).is_err());
    let stranger = key(56);
    let sa = head(&account, &stranger, 3, &"1".repeat(64), T0 + 100 * SEC);
    let sb = head(&account, &stranger, 3, &"2".repeat(64), T0 + 101 * SEC);
    assert!(matches!(
        equivocation_of_heads(&account, &sa, &sb, &ctx),
        Err(Failure::BadSignature(_))
    ));
    assert!(equivocation_of_heads(&account, &a, &sb, &ctx).is_err());
    let mut forged = b.clone();
    let n = forged.len();
    forged[n - 6] ^= 1;
    assert!(equivocation_of_heads(&account, &a, &forged, &ctx).is_err());
    // Entries a head covers that are not held: unavailable even when the history reaches.
    let (chain, h, _host, t2, _v, _) = vetoable(&f, 30 * SEC, 5 * SEC);
    let act = prepare_activate(&chain.objects, chain.now, &t2)
        .unwrap()
        .finish(vec![])
        .unwrap();
    let mut held = chain.objects.clone();
    held.entries.push(act.entries[0].1.clone());
    let ctx = EvidenceContext {
        objects: &held,
        now_ms: chain.now,
    };
    let account = chain.account();
    let x = head(
        &account,
        &h,
        3,
        &body_digest_of_env(&act.entries[0].1),
        T0 + 5_000 * SEC,
    );
    let unknown = head(&account, &h, 3, &"2".repeat(64), T0 + 5_100 * SEC);
    assert!(matches!(
        equivocation_of_heads(&account, &x, &unknown, &ctx),
        Err(Failure::Unavailable(_))
    ));
    // Evidence over the wrong account does not verify.
    assert!(verify_evidence(b"{}", &"c".repeat(64), &ctx).is_err());
}

/// An activation of T2 (removing B) that H witnesses with a head, recorded by a `final`, with
/// B's veto of T2 receipted by H `v_receipt_offset` after the veto's `issued`.
fn final_over_a_vetoed_activation(
    f: &Fixture,
    v_offset: i64,
    v_receipt_offset: i64,
) -> (Chain, Key, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let (mut chain, h, host, t2, v, _) = vetoable(f, v_offset, v_receipt_offset);
    let account = chain.account();
    let veto = chain
        .objects
        .pending
        .iter()
        .find(|b| body_digest_of_env(b) == v)
        .unwrap()
        .clone();
    let rcpt = chain
        .objects
        .pending
        .iter()
        .find(|b| {
            let e: Value = serde_json::from_slice(b).unwrap();
            let body: Value =
                serde_json::from_slice(&STANDARD.decode(e["body"].as_str().unwrap()).unwrap())
                    .unwrap();
            body["protocol"] == "colophon/receipt/5" && body["object"] == v.as_str()
        })
        .unwrap()
        .clone();
    let act = prepare_activate(&chain.objects, chain.now, &t2).unwrap();
    let r = chain.run(&host, act);
    let activation = r.entries[0].1.clone();
    let a = chain.state().activations().last().unwrap().clone();
    chain
        .objects
        .heads
        .push(head(&account, &h, a.seq, &a.digest, T0 + 5_000 * SEC));
    let fin = prepare_final(&chain.objects, chain.now, a.seq).unwrap();
    let r = chain.run(&host, fin);
    (chain, h, activation, veto, rcpt, r.entries[0].1.clone())
}

#[test]
fn veto_evidence_convicts_only_a_home_that_receipted_in_time_and_witnessed_the_final() {
    let f = fixture();
    let (chain, h, activation, veto, rcpt, fin) =
        final_over_a_vetoed_activation(&f, 30 * SEC, 5 * SEC);
    let account = chain.account();
    let ctx = EvidenceContext {
        objects: &chain.objects,
        now_ms: chain.now,
    };
    let ev = equivocation_of_veto(&account, &activation, &veto, &rcpt, &fin, &ctx).unwrap();
    assert_eq!(
        verify_evidence(&ev, &account, &ctx).unwrap(),
        Evidence::Veto { home: h.id.clone() }
    );
    // A final whose head is forged does not convict (the checker's H1: heads were never
    // signature-checked).
    let fin_body: Value = serde_json::from_slice(
        &STANDARD
            .decode(
                serde_json::from_slice::<Value>(&fin).unwrap()["body"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    let real_head = dec(fin_body["heads"][0].as_str().unwrap()).unwrap();
    let mut hv: Value = serde_json::from_slice(&real_head).unwrap();
    hv["signature"] = json!(b64(&[0u8; 64]));
    let fake_head = canonical(&hv).unwrap();
    let header = Header {
        seq: fin_body["seq"].as_u64().unwrap(),
        previous: fin_body["previous"].as_str().map(str::to_string),
        issued: fin_body["issued"].as_str().unwrap().to_string(),
        by: fin_body["by"].as_str().unwrap().to_string(),
    };
    let forged_body = Kind::Final {
        activation_seq: fin_body["activation"]["seq"].as_u64().unwrap(),
        activation_digest: fin_body["activation"]["digest"]
            .as_str()
            .unwrap()
            .to_string(),
        heads: vec![fake_head],
    }
    .body(&header)
    .unwrap();
    let forged_final = envelope(&forged_body, None, &[], &[], &[]).unwrap();
    assert!(matches!(
        equivocation_of_veto(&account, &activation, &veto, &rcpt, &forged_final, &ctx),
        Err(Failure::BadSignature(_))
    ));
    // A receipt of another veto, a veto of another transition: no link, no conviction.
    let other_rcpt = receipt(&account, &h, &"9".repeat(64), T0 + 150 * SEC);
    assert!(equivocation_of_veto(&account, &activation, &veto, &other_rcpt, &fin, &ctx).is_err());
}

#[test]
fn veto_evidence_refuses_a_receipt_after_the_deadline() {
    // T2's veto deadline is its `issued` + 3,600 s. The veto is issued at +3,500 s and the
    // home receipts it at +3,700 s: too late to have stopped anything.
    let f = fixture();
    let (chain, _h, activation, veto, rcpt, fin) =
        final_over_a_vetoed_activation(&f, 3_500 * SEC, 200 * SEC);
    let account = chain.account();
    let ctx = EvidenceContext {
        objects: &chain.objects,
        now_ms: chain.now,
    };
    match equivocation_of_veto(&account, &activation, &veto, &rcpt, &fin, &ctx) {
        Err(Failure::Malformed(m)) => assert!(m.contains("deadline"), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn vetoed_skips_a_receipt_after_the_deadline() {
    // The checker's H4. The lowest home's receipt of the veto is late; the other home's is
    // timely. The late one is skipped, not chosen, and the `vetoed` verifies.
    let f = fixture();
    let (mut chain, lo, hi, host) = account_with_two_homes(&f);
    let account = chain.account();
    let t2_issued = T0 + 100 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(
            &chain,
            t2_issued,
            &[&f.a],
            json!({"keyring": {"remove": [f.b.id]}}),
        ),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t2 = r.pending[0].clone();
    let t2_digest = body_digest_of_env(&t2);
    let r2 = receipt(&account, &lo, &t2_digest, t2_issued + 10 * SEC);
    chain.objects.pending.push(r2.clone());
    let v_issued = t2_issued + 3_500 * SEC;
    let batch = prepare_veto(
        &chain.objects,
        chain.now,
        &VetoParams {
            transition: t2,
            transition_receipts: vec![r2],
            issued_ms: v_issued,
            signers: vec![f.b.id.clone()],
        },
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let v_digest = body_digest_of_env(&r.pending[0]);
    let late = receipt(&account, &lo, &v_digest, v_issued + 200 * SEC);
    let timely = receipt(&account, &hi, &v_digest, v_issued + 10 * SEC);
    chain.objects.pending.extend([late, timely]);
    let rec = prepare_vetoed(&chain.objects, chain.now, &t2_digest, &v_digest)
        .unwrap()
        .finish(vec![])
        .expect("one late receipt must not block a valid vetoed");
    assert_eq!(rec.entries[0].0, 3);
}

fn account_with_two_homes(f: &Fixture) -> (Chain, Key, Key, Host) {
    let mut chain = Chain::new(T0 + 10 * 86_400 * SEC);
    chain.genesis(
        &f.host,
        "Homes",
        &[],
        fixture_keyring(f),
        std::slice::from_ref(&f.a.id),
    );
    let account = chain.account();
    let (h1, h2) = (key(40), key(42));
    let mut host = Host::default();
    host.keys = f.host.keys.clone();
    host.add(&h1);
    host.add(&h2);
    let mut appoint: Vec<(String, Value)> = [(&h1, key(41)), (&h2, key(43))]
        .iter()
        .map(|(h, ag)| {
            (
                h.id.clone(),
                json!({"request": b64(&request(&account, h, ag, "Home", "server", home_terms())),
                       "terms": home_terms()}),
            )
        })
        .collect();
    appoint.sort_by(|a, b| a.0.cmp(&b.0));
    let change =
        json!({"homes": {"appoint": appoint.into_iter().map(|x| x.1).collect::<Vec<_>>()}});
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(&chain, T0 + 10 * SEC, &[&f.a], change),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t = body_digest_of_env(&r.pending[0]);
    let act = prepare_activate(&chain.objects, chain.now, &t).unwrap();
    chain.run(&host, act);
    assert_eq!(chain.state().current_homes().len(), 2);
    let (lo, hi) = if h1.id < h2.id { (h1, h2) } else { (h2, h1) };
    (chain, lo, hi, host)
}

#[test]
fn the_chooser_treats_a_reformatted_receipt_like_the_canonical_one() {
    // Like a home: canonicalize a held receipt rather than skip it.
    let f = fixture();
    let (chain, h, _) = account_with_home(&f);
    let st = chain.state();
    let account = chain.account();
    let object = "a".repeat(64);
    let issued = T0 + 100 * SEC;
    let canonical_receipt = receipt(&account, &h, &object, issued + 10 * SEC);
    let pretty =
        serde_json::to_vec_pretty(&serde_json::from_slice::<Value>(&canonical_receipt).unwrap())
            .unwrap();
    assert_ne!(pretty, canonical_receipt);
    let chosen = choose_receipts(&st, &[pretty], &object, issued, None).unwrap();
    assert_eq!(chosen, vec![canonical_receipt]);
}

#[test]
fn prepare_refuses_what_only_finish_would_refuse() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(
        &f.host,
        "Early",
        &[],
        fixture_keyring(&f),
        std::slice::from_ref(&f.a.id),
    );
    // An issued time that is no §2.2 date.
    for bad in [i64::MAX, i64::MIN, 253_402_300_800_000] {
        let r = prepare_signed(
            &chain.objects,
            chain.now,
            Kind::EndSessions { member: key(77).id },
            bad,
            std::slice::from_ref(&f.a.id),
        );
        assert!(matches!(r, Err(Failure::Malformed(_))), "{bad}: {r:?}");
    }
    assert!(prepare_genesis(
        &GenesisParams {
            label: "x".into(),
            namespaces: vec![],
            keyring: fixture_keyring(&f),
            issued_ms: i64::MAX,
            signers: vec![f.a.id.clone()],
        },
        chain.now
    )
    .is_err());
    // endSessions, renew and revoke of a member that does not exist.
    let ghost = key(77).id;
    for kind in [
        Kind::EndSessions {
            member: ghost.clone(),
        },
        Kind::Revoke {
            member: ghost.clone(),
            kept: vec![],
            heads: vec![],
            epochs: vec![],
        },
    ] {
        let r = prepare_signed(
            &chain.objects,
            chain.now,
            kind,
            T0 + SEC,
            std::slice::from_ref(&f.a.id),
        );
        assert!(matches!(r, Err(Failure::Malformed(_))), "{r:?}");
    }
    assert!(prepare_end_sessions_by_member(&chain.objects, chain.now, &ghost, T0 + SEC).is_err());
    // A body over the bound is refused from its embedded objects, before serializing.
    let big = Kind::Grant {
        request: vec![0u8; 800_000],
        terms: json!({}),
        shares: vec![],
    };
    let header = Header {
        seq: 2,
        previous: Some("0".repeat(64)),
        issued: "2026-11-11T08:00:00Z".into(),
        by: f.a.id.clone(),
    };
    assert!(matches!(big.body(&header), Err(Failure::Malformed(_))));
}

#[test]
fn final_ignores_a_head_dated_ahead_of_the_clock() {
    // The checker's L5. A witness's future-dated head with the lower digest must not hold
    // back a `final` when a usable head exists.
    let f = fixture();
    let (mut chain, h, host, _t2, _v, _) = vetoable(&f, 30 * SEC, 5 * SEC);
    let account = chain.account();
    // A transition T3 by A and B, activated; H is its witness.
    let t3_issued = T0 + 200 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(
            &chain,
            t3_issued,
            &[&f.a, &f.b],
            json!({"policy": {"callWindow": 600}}),
        ),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t3 = body_digest_of_env(&r.pending[0]);
    chain
        .objects
        .pending
        .push(receipt(&account, &h, &t3, t3_issued + 10 * SEC));
    let act = prepare_activate(&chain.objects, chain.now, &t3).unwrap();
    chain.run(&host, act);
    let a = chain.state().activations().last().unwrap().clone();
    let good = head(&account, &h, a.seq, &a.digest, T0 + 5_000 * SEC);
    // Several future-dated heads: one of them is sure to have the lowest digest.
    let mut futures = Vec::new();
    for n in 0..6 {
        futures.push(head(
            &account,
            &h,
            a.seq,
            &a.digest,
            chain.now + 3_600 * SEC + n * SEC,
        ));
    }
    chain.objects.heads.extend(futures);
    chain.objects.heads.push(good.clone());
    let rec = prepare_final(&chain.objects, chain.now, a.seq)
        .unwrap()
        .finish(vec![])
        .unwrap();
    let body: Value = serde_json::from_slice(
        &STANDARD
            .decode(
                serde_json::from_slice::<Value>(&rec.entries[0].1).unwrap()["body"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(dec(body["heads"][0].as_str().unwrap()).unwrap(), good);
}

// ---------------------------------------------------------------------------------------------
// The determined bodies are a function of the held objects.

#[test]
fn recording_bodies_do_not_depend_on_the_order_objects_were_held() {
    let f = fixture();
    let (chain, h, host) = account_with_home(&f);
    let account = chain.account();
    let issued = T0 + 100 * SEC;
    let mut c = Chain::new(chain.now);
    c.objects = chain.objects.clone();
    let batch = prepare_transition(
        &c.objects,
        c.now,
        &transition_params(&c, issued, &[&f.a], json!({"policy": {"callWindow": 900}})),
    )
    .unwrap();
    let r = c.run(&host, batch);
    let t = body_digest_of_env(&r.pending[0]);
    let r1 = receipt(&account, &h, &t, issued + 10 * SEC);
    let r2 = receipt(&account, &h, &t, issued + 20 * SEC);
    let mut a = c.objects.clone();
    a.pending.extend([r1.clone(), r2.clone()]);
    let mut b = c.objects.clone();
    b.pending.extend([r2, r1]);
    b.pending.reverse();
    let ra = prepare_activate(&a, c.now, &t)
        .unwrap()
        .finish(vec![])
        .unwrap();
    let rb = prepare_activate(&b, c.now, &t)
        .unwrap()
        .finish(vec![])
        .unwrap();
    assert_eq!(
        ra, rb,
        "two homes holding the same objects build identical bytes"
    );
}

// ---------------------------------------------------------------------------------------------
// Candidate vectors: the builders reproduce the published entries.

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn read_json(p: &std::path::Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}
fn dec(s: &str) -> Option<Vec<u8>> {
    STANDARD.decode(s).ok()
}

fn published_scalars() -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut put = |public: &str, scalar: &str| {
        if let (Some(p), Some(s)) = (dec(public), dec(scalar)) {
            out.insert(key_id(&p), s);
        }
    };
    let c = repo().join("conformance/0.5");
    for f in ["keys.json", "rules/keys-r4.json"] {
        let v = read_json(&c.join(f));
        for k in v["keys"].as_object().unwrap().values() {
            put(
                k["signing"].as_str().unwrap(),
                k["scalar"].as_str().unwrap(),
            );
        }
    }
    let v = read_json(&repo().join("conformance/0.4/keys/keys.json"));
    for a in v["authenticators"].as_array().unwrap() {
        put(
            a["descriptor"]["signing"].as_str().unwrap(),
            a["signingScalar"].as_str().unwrap(),
        );
    }
    for s in v["software"].as_array().unwrap() {
        put(
            s["public"]["signing"].as_str().unwrap(),
            s["signingScalar"].as_str().unwrap(),
        );
    }
    out
}

fn files_named(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "authority") {
                let mut v: Vec<PathBuf> = std::fs::read_dir(&p)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .filter(|p| p.extension().is_some_and(|x| x == "json"))
                    .collect();
                v.sort();
                out.extend(v);
            } else {
                files_named(&p, out);
            }
        }
    }
}

fn list(v: &Value) -> Option<Vec<Vec<u8>>> {
    v.as_array()?.iter().map(|x| dec(x.as_str()?)).collect()
}
fn strs(v: &Value) -> Option<Vec<String>> {
    v.as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_string))
        .collect()
}
fn vals(v: &Value) -> Option<Vec<Value>> {
    v.as_array().cloned()
}

/// The builder's kind and the set of body fields it can carry, from a vector body.
fn kind_of(b: &Value) -> Option<(Kind, &'static [&'static str])> {
    let kind = b["kind"].as_str()?;
    Some(match kind {
        "genesis" => (
            Kind::Genesis {
                label: b["label"].as_str()?.into(),
                namespaces: strs(&b["namespaces"])?,
                keyring: b["keyring"].clone(),
                predecessor: b.get("predecessor").cloned(),
            },
            &["label", "namespaces", "keyring", "predecessor"],
        ),
        "rekey" => (
            Kind::Rekey {
                epochs: vals(&b["epochs"])?,
            },
            &["epochs"],
        ),
        "grant" => (
            Kind::Grant {
                request: dec(b["request"].as_str()?)?,
                terms: b["terms"].clone(),
                shares: vals(&b["shares"])?,
            },
            &["request", "terms", "shares"],
        ),
        "renew" => (
            Kind::Renew {
                member: b["member"].as_str()?.into(),
                expires: b.get("expires").and_then(|x| x.as_str()).map(String::from),
                shares: vals(&b["shares"])?,
            },
            &["member", "expires", "shares"],
        ),
        "revoke" => (
            Kind::Revoke {
                member: b["member"].as_str()?.into(),
                kept: strs(&b["kept"])?,
                heads: b["heads"]
                    .as_array()?
                    .iter()
                    .map(|h| {
                        Some(KeptHead {
                            namespace: h["namespace"].as_str()?.into(),
                            digest: h["digest"].as_str()?.into(),
                        })
                    })
                    .collect::<Option<_>>()?,
                epochs: vals(&b["epochs"])?,
            },
            &["member", "kept", "heads", "epochs"],
        ),
        "endSessions" => (
            Kind::EndSessions {
                member: b["member"].as_str()?.into(),
            },
            &["member"],
        ),
        "keyring" => (
            Kind::Keyring {
                keyring: b["keyring"].clone(),
            },
            &["keyring"],
        ),
        "vault" => (
            Kind::Vault {
                vault: b["vault"].clone(),
                slots: vals(&b["slots"])?,
                previous_vault: b["previousVault"].clone(),
            },
            &["vault", "slots", "previousVault"],
        ),
        "suspend" => (
            Kind::Suspend {
                key: b["key"].as_str()?.into(),
                transition: dec(b["transition"].as_str()?)?,
                receipts: list(&b["receipts"])?,
            },
            &["key", "transition", "receipts"],
        ),
        "activate" => (
            Kind::Activate {
                transition: dec(b["transition"].as_str()?)?,
                receipts: list(&b["receipts"])?,
            },
            &["transition", "receipts"],
        ),
        "vetoed" => (
            Kind::Vetoed {
                transition: dec(b["transition"].as_str()?)?,
                transition_receipts: list(&b["transitionReceipts"])?,
                veto: dec(b["veto"].as_str()?)?,
                receipts: list(&b["receipts"])?,
            },
            &["transition", "transitionReceipts", "veto", "receipts"],
        ),
        "final" => (
            Kind::Final {
                activation_seq: b["activation"]["seq"].as_u64()?,
                activation_digest: b["activation"]["digest"].as_str()?.into(),
                heads: list(&b["heads"])?,
            },
            &["activation", "heads"],
        ),
        "successionVetoed" => (
            Kind::SuccessionVetoed {
                veto: dec(b["veto"].as_str()?)?,
                receipts: list(&b["receipts"])?,
                genesis_receipts: list(&b["genesisReceipts"])?,
            },
            &["veto", "receipts", "genesisReceipts"],
        ),
        _ => return None,
    })
}

#[test]
fn kind_body_round_trips_the_candidate_vectors_field_names_and_encoding() {
    // What this proves, and no more: `Kind::body` puts the vector's own field values under the
    // right names, spells the header and `kind`, base64-embeds objects and encodes canonically.
    // Keyrings, terms, receipts and heads are copied from the vector as opaque values here; the
    // state-aware replay test below is the one that builds from held objects.
    let scalars = published_scalars();
    let mut files = Vec::new();
    files_named(&repo().join("conformance/0.5"), &mut files);
    let (mut total, mut body_same, mut env_same) = (0, 0, 0);
    let mut by_kind: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    let mut skipped: BTreeMap<&str, usize> = BTreeMap::new();
    let mut body_mismatch = Vec::new();
    let mut env_mismatch = Vec::new();
    for p in files {
        total += 1;
        let mut raw = std::fs::read(&p).unwrap();
        // Some vector files end with a newline: file formatting, not envelope content.
        if raw.last() == Some(&b'\n') {
            raw.pop();
        }
        let rel = p.strip_prefix(repo()).unwrap().display().to_string();
        if rel.contains("garbage-twin") {
            // A deliberately unsigned twin over a real body (§2.2): not a builder output.
            *skipped.entry("a garbage-signature twin").or_default() += 1;
            continue;
        }
        let Ok(env): Result<Value, _> = serde_json::from_slice(&raw) else {
            *skipped.entry("not json").or_default() += 1;
            continue;
        };
        let Some(body) = env["body"].as_str().and_then(dec) else {
            *skipped.entry("no body").or_default() += 1;
            continue;
        };
        let Ok(bv) = serde_json::from_slice::<Value>(&body) else {
            *skipped.entry("body not json").or_default() += 1;
            continue;
        };
        if bv["protocol"] != "colophon/authority/5" {
            *skipped
                .entry("not a /5 entry (0.4 or Swift, package E7)")
                .or_default() += 1;
            continue;
        }
        if canonical(&bv).ok().as_deref() != Some(&body[..]) {
            *skipped
                .entry("body is not canonical on purpose (a negative vector)")
                .or_default() += 1;
            continue;
        }
        let Some((kind, fields)) = kind_of(&bv) else {
            *skipped.entry("kind not built here").or_default() += 1;
            continue;
        };
        let header_keys = ["by", "issued", "kind", "previous", "protocol", "seq"];
        let extra = bv
            .as_object()
            .unwrap()
            .keys()
            .any(|k| !header_keys.contains(&k.as_str()) && !fields.contains(&k.as_str()));
        if extra {
            *skipped
                .entry("body carries unknown fields (vector tests unknown content)")
                .or_default() += 1;
            continue;
        }
        let header = Header {
            seq: bv["seq"].as_u64().unwrap(),
            previous: bv["previous"].as_str().map(str::to_string),
            issued: bv["issued"].as_str().unwrap().to_string(),
            by: bv["by"].as_str().unwrap().to_string(),
        };
        let name = kind.name().to_string();
        let e = by_kind.entry(name).or_default();
        e.0 += 1;
        match kind.body(&header) {
            Ok(b) if b == body => {
                body_same += 1;
                e.1 += 1;
            }
            other => {
                body_mismatch.push(format!("{rel}: {:?}", other.map(|b| b.len())));
                continue;
            }
        }
        // Signatures: reproduce every item from the published scalar; a WebAuthn item reuses
        // the vector's assertion (the host's input) and signs over it.
        let resign = |signer: &str, item: &Value| -> Option<Signature> {
            let k = key_from_scalar(scalars.get(signer)?);
            Some(match item.get("assertion") {
                None => Signature {
                    signer: signer.to_string(),
                    signature: k.sign_raw(&body),
                    assertion: None,
                },
                Some(a) => {
                    let (d, c) = (
                        dec(a["authenticatorData"].as_str()?)?,
                        dec(a["clientData"].as_str()?)?,
                    );
                    Signature {
                        signer: signer.to_string(),
                        signature: k.sign_webauthn(&d, &c),
                        assertion: Some((d, c)),
                    }
                }
            })
        };
        if kind.is_recording() {
            let rebuilt = envelope(&body, None, &[], &[], &[]).unwrap();
            if rebuilt == raw {
                env_same += 1;
                by_kind.get_mut(kind.name()).unwrap().2 += 1;
            } else {
                env_mismatch.push(format!("{rel}: unsigned"));
            }
            continue;
        }
        if env.get("handover").is_some() {
            *skipped
                .entry("handover (successor genesis, package E7)")
                .or_default() += 1;
            continue;
        }
        let items = |f: &str| -> Option<Vec<Signature>> {
            env.get(f)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|i| resign(i["signer"].as_str()?, i))
                .collect()
        };
        let primary = resign(bv["by"].as_str().unwrap(), &env);
        let (cos, add) = (items("cosignatures"), items("additions"));
        let (Some(primary), Some(cos), Some(add)) = (primary, cos, add) else {
            *skipped
                .entry("a signer's scalar is not published")
                .or_default() += 1;
            continue;
        };
        match envelope(&body, Some(&primary), &cos, &add, &[]) {
            Ok(r) if r == raw => {
                env_same += 1;
                by_kind.get_mut(kind.name()).unwrap().2 += 1;
            }
            Ok(_) => env_mismatch.push(format!("{rel}: signature or envelope bytes differ")),
            Err(e) => env_mismatch.push(format!("{rel}: {e}")),
        }
    }
    println!("vector entries: {total}; body bytes reproduced: {body_same}; envelopes reproduced: {env_same}");
    for (k, (n, b, e)) in &by_kind {
        println!("  {k}: {n} built, {b} bodies, {e} envelopes identical");
    }
    for (why, n) in &skipped {
        println!("  skipped {n}: {why}");
    }
    for m in &env_mismatch {
        println!("  ENVELOPE DIFFERS {m}");
    }
    assert!(
        body_mismatch.is_empty(),
        "body bytes differ: {body_mismatch:#?}"
    );
    assert!(
        env_mismatch.is_empty(),
        "envelope bytes differ: {env_mismatch:#?}"
    );
    assert!(body_same > 0);
    let _ = parse_date;
}

#[test]
fn the_account_vector_rebuilds_through_prepare_and_finish() {
    // Genesis, grant and the determined `activate` of the identity account, built from the
    // vector's inputs and the published keys, and verified: the same bytes at every step.
    let dir = repo().join("conformance/0.5/account/records/authority");
    let read = |n: &str| std::fs::read(dir.join(n)).unwrap();
    let scalars = published_scalars();
    let g_env: Value = serde_json::from_slice(&read("00000001.json")).unwrap();
    let g_body: Value =
        serde_json::from_slice(&STANDARD.decode(g_env["body"].as_str().unwrap()).unwrap()).unwrap();
    let by = g_body["by"].as_str().unwrap().to_string();
    let mut host = Host::default();
    host.add(&key_from_scalar(&scalars[&by]));
    let now = parse_date("2026-11-11T09:01:00Z").unwrap();
    let mut chain = Chain::new(now);
    let batch = prepare_genesis(
        &GenesisParams {
            label: g_body["label"].as_str().unwrap().into(),
            namespaces: vec![],
            keyring: g_body["keyring"].clone(),
            issued_ms: parse_date(g_body["issued"].as_str().unwrap()).unwrap(),
            signers: vec![by.clone()],
        },
        now,
    )
    .unwrap();
    let r = chain.run(&host, batch);
    assert_eq!(r.entries[0].1, read("00000001.json"), "genesis bytes");

    let grant: Value = serde_json::from_slice(
        &STANDARD
            .decode(
                serde_json::from_slice::<Value>(&read("00000002.json")).unwrap()["body"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    let batch = prepare_signed(
        &chain.objects,
        now,
        Kind::Grant {
            request: dec(grant["request"].as_str().unwrap()).unwrap(),
            terms: grant["terms"].clone(),
            shares: vec![],
        },
        parse_date(grant["issued"].as_str().unwrap()).unwrap(),
        std::slice::from_ref(&by),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    assert_eq!(r.entries[0].1, read("00000002.json"), "grant bytes");

    // The activate: the transition is embedded in the vector's entry; the builder picks it
    // up as a held object and produces the determined entry.
    let act: Value = serde_json::from_slice(
        &STANDARD
            .decode(
                serde_json::from_slice::<Value>(&read("00000003.json")).unwrap()["body"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    chain
        .objects
        .pending
        .push(dec(act["transition"].as_str().unwrap()).unwrap());
    let t_digest = body_digest_of_env(&dec(act["transition"].as_str().unwrap()).unwrap());
    let batch = prepare_activate(&chain.objects, now, &t_digest).unwrap();
    let r = batch.finish(vec![]).unwrap();
    assert_eq!(r.entries[0].1, read("00000003.json"), "activate bytes");
}

// ---------------------------------------------------------------------------------------------
// The state-aware replay: prepare and finish from held objects against the vectors.

fn client_challenge(client: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(client)
        .ok()?
        .get("challenge")?
        .as_str()
        .map(str::to_string)
}

/// Replay one vector's primary chain through the state-aware builders. Each entry's inputs are
/// held objects and fields (the transition and receipts of an `activate` are pending objects,
/// the heads of a `final` are held heads), never the vector's finished bytes; the vector's
/// bytes are held afterwards so the next entry has its history. Returns per kind
/// (identical, refused by the builder, different bytes, skipped).
fn replay_vector(
    dir: &std::path::Path,
    scalars: &BTreeMap<String, Vec<u8>>,
    stats: &mut BTreeMap<String, [usize; 4]>,
    notes: &mut Vec<String>,
) {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir.join("records/authority"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let case = read_json(&dir.join("case.json"));
    let base_now = case["verifier"]["now"]
        .as_str()
        .and_then(parse_date)
        .unwrap_or_else(|| parse_date("2026-11-20T00:00:00Z").unwrap());
    // The rate-limit vectors hold 60+ entries; replaying each against its whole history is
    // quadratic. Their earlier entries are only held; the last three are replayed.
    let replay_from = if files.len() > 12 { files.len() - 3 } else { 0 };
    let expected_ok_through = match (
        case["expected"]["result"].as_str(),
        case["expected"]["seq"].as_u64(),
    ) {
        (Some("ok"), Some(n)) => n,
        _ => 0,
    };
    let mut objects = Objects::default();
    for (idx, p) in files.into_iter().enumerate() {
        let mut raw = std::fs::read(&p).unwrap();
        if raw.last() == Some(&b'\n') {
            raw.pop();
        }
        if idx < replay_from {
            objects.entries.push(raw);
            continue;
        }
        let rel = p.strip_prefix(repo()).unwrap().display().to_string();
        let env: Value = serde_json::from_slice(&raw).unwrap();
        let body_bytes = dec(env["body"].as_str().unwrap()).unwrap();
        let bv: Value = serde_json::from_slice(&body_bytes).unwrap();
        let kind_name = bv["kind"].as_str().unwrap_or("?").to_string();
        let cell = stats.entry(kind_name.clone()).or_default();
        let hold = |objects: &mut Objects| objects.entries.push(raw.clone());
        // A body that is not canonical on purpose is a negative vector for the verifier; a
        // builder only writes canonical bytes.
        if canonical(&bv).ok().as_deref() != Some(&body_bytes[..]) {
            cell[3] += 1;
            hold(&mut objects);
            continue;
        }
        if bv["protocol"] != "colophon/authority/5" || env.get("handover").is_some() {
            cell[3] += 1;
            hold(&mut objects);
            continue;
        }
        let issued = bv["issued"].as_str().and_then(parse_date).unwrap_or(0);
        let now = base_now.max(issued);
        let by = bv["by"].as_str().unwrap().to_string();
        let ids = |f: &str| -> Vec<String> {
            env.get(f)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|i| i["signer"].as_str().map(str::to_string))
                .collect()
        };
        let mut signers = vec![by.clone()];
        signers.extend(ids("cosignatures"));
        // Prepare from held objects.
        let mut held = objects.clone();
        let prepared = (|| -> Option<Result<PendingBatch, Failure>> {
            let bytes = |f: &str| dec(bv[f].as_str()?);
            Some(match kind_name.as_str() {
                "genesis" => prepare_genesis(
                    &GenesisParams {
                        label: bv["label"].as_str()?.into(),
                        namespaces: strs(&bv["namespaces"])?,
                        keyring: bv["keyring"].clone(),
                        issued_ms: issued,
                        signers: signers.clone(),
                    },
                    now,
                ),
                "activate" => {
                    let t = bytes("transition")?;
                    held.pending.push(t.clone());
                    held.pending.extend(list(&bv["receipts"])?);
                    prepare_activate(&held, now, &body_digest_of_env(&t))
                }
                "vetoed" => {
                    let (t, v) = (bytes("transition")?, bytes("veto")?);
                    held.pending.extend([t.clone(), v.clone()]);
                    held.pending.extend(list(&bv["transitionReceipts"])?);
                    held.pending.extend(list(&bv["receipts"])?);
                    prepare_vetoed(&held, now, &body_digest_of_env(&t), &body_digest_of_env(&v))
                }
                "final" => {
                    held.heads.extend(list(&bv["heads"])?);
                    prepare_final(&held, now, bv["activation"]["seq"].as_u64()?)
                }
                "suspend" => {
                    let t = bytes("transition")?;
                    held.pending.push(t.clone());
                    held.pending.extend(list(&bv["receipts"])?);
                    prepare_suspend(
                        &held,
                        now,
                        bv["key"].as_str()?,
                        &body_digest_of_env(&t),
                        issued,
                        &by,
                    )
                }
                "endSessions" if !env["cosignatures"].is_array() => {
                    // Signed by the member itself under the member rule, or by a controller.
                    match prepare_end_sessions_by_member(&held, now, &by, issued) {
                        Ok(b) => Ok(b),
                        Err(_) => {
                            let (kind, _) = kind_of(&bv)?;
                            prepare_signed(&held, now, kind, issued, &signers)
                        }
                    }
                }
                _ => {
                    let (kind, _) = kind_of(&bv)?;
                    if matches!(kind, Kind::Genesis { .. }) || kind.is_recording() {
                        return None;
                    }
                    prepare_signed(&held, now, kind, issued, &signers)
                }
            })
        })();
        let Some(prepared) = prepared else {
            cell[3] += 1;
            hold(&mut objects);
            continue;
        };
        let outcome = (|| -> Result<Vec<u8>, String> {
            let batch = prepared.map_err(|e| format!("prepare: {e}"))?;
            // The vector item for each step, by role and signer.
            let item = |step: &SigningStep| -> Option<Value> {
                if step.role() == StepRole::Primary {
                    return Some(env.clone());
                }
                let list = if step.role() == StepRole::Cosignature {
                    "cosignatures"
                } else {
                    "additions"
                };
                env.get(list)?
                    .as_array()?
                    .iter()
                    .find(|i| i["signer"] == step.signer())
                    .cloned()
            };
            let mut sigs = Vec::new();
            for step in batch.steps() {
                let k = key_from_scalar(scalars.get(step.signer()).ok_or("scalar not published")?);
                let it = item(step).ok_or("the vector has no such signature item")?;
                match step.challenge() {
                    None => sigs.push(SignatureResult {
                        signature: k.sign_raw(step.body()),
                        assertion: None,
                    }),
                    Some(ch) => {
                        let a = it.get("assertion").ok_or("no vector assertion")?;
                        let (d, c) = (
                            dec(a["authenticatorData"].as_str().unwrap()).unwrap(),
                            dec(a["clientData"].as_str().unwrap()).unwrap(),
                        );
                        // The step's challenge is the challenge the vector's clientData carries.
                        if client_challenge(&c).as_deref() != Some(ch) {
                            return Err("DIFFERENT: the WebAuthn challenge differs".into());
                        }
                        sigs.push(SignatureResult {
                            signature: k.sign_webauthn(&d, &c),
                            assertion: Some((d, c)),
                        });
                    }
                }
            }
            let rec = batch.finish(sigs).map_err(|e| format!("finish: {e}"))?;
            Ok(rec.entries[0].1.clone())
        })();
        match outcome {
            Ok(built) if built == raw => cell[0] += 1,
            Ok(_) => {
                cell[2] += 1;
                notes.push(format!(
                    "DIFFERENT {rel}: finish succeeded with other bytes"
                ));
            }
            Err(e) if e.starts_with("DIFFERENT") => {
                cell[2] += 1;
                notes.push(format!("{e} {rel}"));
            }
            Err(e) if e == "scalar not published" || e.starts_with("the vector has no") => {
                cell[3] += 1
            }
            Err(e) => {
                cell[1] += 1;
                // The builder may refuse only what the case says is refused.
                if bv["seq"].as_u64().unwrap_or(0) <= expected_ok_through {
                    notes.push(format!("DIFFERENT {rel}: refused a valid entry: {e}"));
                } else {
                    notes.push(format!("refused {rel}: {e}"));
                }
            }
        }
        hold(&mut objects);
    }
}

#[test]
fn state_aware_builders_reproduce_vector_entries_from_held_objects() {
    let scalars = published_scalars();
    let mut stats: BTreeMap<String, [usize; 4]> = BTreeMap::new();
    let mut notes = Vec::new();
    let root = repo().join("conformance/0.5");
    let mut dirs = vec![root.join("account")];
    for e in std::fs::read_dir(root.join("rules")).unwrap() {
        let p = e.unwrap().path();
        if p.join("records/authority").is_dir() && p.join("case.json").exists() {
            dirs.push(p);
        }
    }
    dirs.sort();
    for d in &dirs {
        replay_vector(d, &scalars, &mut stats, &mut notes);
    }
    println!("replayed {} vector histories", dirs.len());
    for (k, [same, refused, diff, skipped]) in &stats {
        println!(
            "  {k}: {same} identical, {refused} refused by the builder, {diff} different, {skipped} skipped"
        );
    }
    for n in notes.iter().take(60) {
        println!("  {n}");
    }
    let different: Vec<_> = notes
        .iter()
        .filter(|n| n.starts_with("DIFFERENT"))
        .collect();
    assert!(
        different.is_empty(),
        "bytes differ from the vectors: {different:#?}"
    );
    for kind in [
        "genesis", "grant", "activate", "keyring", "rekey", "revoke", "vault", "suspend", "vetoed",
        "final",
    ] {
        assert!(
            stats.get(kind).is_some_and(|c| c[0] > 0),
            "no {kind} entry was reproduced through prepare and finish"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// The seed (the checker's N3). The core never returns seed bytes or a raw ECDH output. An
// opened seed is sealed only to controllers of its own account's verified keyring, to a new
// vault the host itself creates at rotation, or to a device the person confirmed by pairing.
// The host is trusted with the seed during rotation and transfer: it supplies the new seed's
// entropy and performs the QR scan, so paths 2 and 3 below are its own powers, not leaks.

mod seed_paths {
    use super::*;
    use colophon_core::crypto::Entropy;
    use colophon_core::hpke::SealedKey;
    use colophon_core::v05::ids::AccountId;
    use colophon_core::v05::pairing::{
        seal_seed_for_transfer, FailureLimiter, QrPayload, ScannedQr,
    };
    use colophon_core::v05::slots::{Slot, SlotBuild, SlotPlan, SlotTarget};
    use colophon_core::v05::vault::VaultSeed;

    fn dh(scalar: [u8; 32], peer: &[u8]) -> Vec<u8> {
        let k = p256::SecretKey::from_slice(&scalar).unwrap();
        let peer = p256::PublicKey::from_sec1_bytes(peer).unwrap();
        p256::ecdh::diffie_hellman(k.to_nonzero_scalar(), peer.as_affine())
            .raw_secret_bytes()
            .to_vec()
    }
    fn victim_account() -> AccountId {
        AccountId::parse(&"cd".repeat(32)).unwrap()
    }
    /// Stands for a seed opened from a slot of the victim's account in this session.
    fn opened_victim() -> (VaultSeed, Vec<u8>) {
        let bytes = [0x42u8; 32];
        let public = VaultSeed::from_host_random(bytes).public().unwrap();
        let opened = VaultSeed::check(&bytes, &public, &victim_account()).unwrap();
        assert!(!opened.is_new());
        assert_eq!(opened.account(), Some(&victim_account()));
        (opened, bytes.to_vec())
    }

    /// Path 1, fixed. An attacker's genesis copies the victim vault's public keys; it verifies,
    /// but it is another account, so the opened seed is not sealed to its controller.
    #[test]
    fn an_opened_seed_is_not_sealed_to_a_genesis_of_another_account() {
        let (opened, _) = opened_victim();
        let vault = opened.public().unwrap();
        let x = key(50);
        let mut host = Host::default();
        host.add(&x);
        let ctrl = raw_controller(&x, &key(51), "X", &["approve", "control", "recover"]);
        let kr = json!({
            "controllers": [ctrl], "threshold": 1, "recoverThreshold": 1, "addThreshold": 1,
            "countBy": "keys", "policy": policy(), "vault": vault.to_value(),
            "slots": [slot_for(&x.id, "X")],
        });
        let mut chain = Chain::new(T0 + 3_600 * SEC);
        chain.genesis(
            &host,
            "Not the victim",
            &[],
            kr,
            std::slice::from_ref(&x.id),
        );
        let state = chain.state();
        assert_ne!(state.account(), &victim_account());
        let r = SlotTarget::verified(&state, &opened);
        assert!(
            matches!(r, Err(Failure::Malformed(ref m)) if m.contains("another account")),
            "{r:?}"
        );
        // Neither a rotation nor an addition lets it in.
        let new_seed = VaultSeed::from_host_random([0x77; 32]);
        assert!(SlotTarget::rotation(&state, &new_seed, &opened).is_err());
        // The same genesis does accept a seed opened under its own account.
        let own = VaultSeed::check(&[0x42; 32], &vault, state.account()).unwrap();
        let target = SlotTarget::verified(&state, &own).unwrap();
        let slot = SlotBuild::begin(
            &SlotPlan {
                controllers: vec![x.id.clone()],
                label: "x".into(),
            },
            &target,
            [3; 32],
        )
        .unwrap()
        .finish(&own, &[])
        .unwrap();
        assert!(matches!(slot, Slot::Sealed { .. }));
        // A seed opened under the victim's account is refused again at `finish`.
        let target_own = SlotTarget::verified(&state, &own).unwrap();
        let b = SlotBuild::begin(
            &SlotPlan {
                controllers: vec![x.id.clone()],
                label: "x".into(),
            },
            &target_own,
            [3; 32],
        )
        .unwrap();
        assert!(b.finish(&opened, &[]).is_err());
    }

    /// Path 2, by design. `seal_previous` seals the old seed to a new seed made from bytes the
    /// host chose: the host that creates the new vault at rotation can read the old seed.
    #[test]
    fn the_host_that_makes_the_new_seed_can_read_the_old_one() {
        let (opened, want) = opened_victim();
        let mine = [0x99u8; 32];
        let my_new = VaultSeed::from_host_random(mine);
        let my_public = my_new.public().unwrap();
        let sealed = opened
            .seal_previous(&my_new, &mut Entropy::new([1; 32]))
            .unwrap();
        let keys = colophon_core::vault::derive(mine).unwrap();
        let info = format!(
            "colophon/vault-previous/5\n{}\n{}",
            my_public.id(),
            opened.public().unwrap().id()
        );
        let shared = keys.agree(&sealed.enc).unwrap();
        let plain = SealedKey {
            enc: sealed.enc.clone(),
            ciphertext: sealed.ciphertext.clone(),
        }
        .finish_open(&my_public.agreement, &shared, info.as_bytes())
        .unwrap();
        assert_eq!(plain, want);
    }

    /// Path 3, by design. The host performs the QR scan, so a payload it built is a pairing it
    /// confirmed; the transfer then goes to the key it named.
    #[test]
    fn the_host_that_performs_the_scan_can_name_the_transfer_key() {
        let (opened, want) = opened_victim();
        let acct = victim_account();
        let mut lim = FailureLimiter::new();
        let payload = QrPayload {
            account: acct.clone(),
            e: key(52).point.clone(),
            nb: [0; 32],
        };
        let (pairing, _) = ScannedQr::scan(&acct, &payload, lim.permit(0).unwrap())
            .unwrap()
            .send_nonce([0; 32]);
        let sealed = seal_seed_for_transfer(&opened, &pairing, &mut Entropy::new([2; 32])).unwrap();
        let plain = SealedKey {
            enc: sealed.enc.clone(),
            ciphertext: sealed.ciphertext.clone(),
        }
        .finish_open(
            &key(52).point,
            &dh([52; 32], &sealed.enc),
            &pairing.transfer_info(),
        )
        .unwrap();
        assert_eq!(plain, want);
        // The failure limiter is the host's ledger: a fresh one always grants a permit.
        let mut full = FailureLimiter::new();
        for t in 0..6 {
            full.record_failure(t);
        }
        assert!(full.permit(10).is_err());
        assert!(FailureLimiter::new().permit(10).is_ok());
    }
}

// ---------------------------------------------------------------------------------------------
// Revision 13 fix round: the checker's probes (r13 check), ported with their corrected outcomes.

fn grant_entry(
    objects: &Objects,
    now: i64,
    host: &Host,
    account: &str,
    n: u8,
    issued: i64,
    by: &Key,
) -> Vec<u8> {
    let (m, magree) = (key(n), key(n + 1));
    let req = request(account, &m, &magree, "Agent", "agent", agent_terms());
    let batch = prepare_signed(
        objects,
        now,
        Kind::Grant {
            request: req,
            terms: granted_terms("2026-11-18T08:00:00Z"),
            shares: vec![],
        },
        issued,
        std::slice::from_ref(&by.id),
    )
    .unwrap();
    let sigs = host.sign(batch.steps());
    batch.finish(sigs).unwrap().entries[0].1.clone()
}

#[test]
fn a_second_receipt_of_one_veto_never_makes_a_recorded_vetoed_refused() {
    // H3: a home signs a second, lower-digest receipt of a veto after the `vetoed` was
    // recorded. Before the fix a verifier holding it answered `malformed`, one without it `ok`.
    let f = fixture();
    let (mut chain, h, host) = account_with_home(&f);
    let account = chain.account();
    let t2_issued = T0 + 100 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(
            &chain,
            t2_issued,
            &[&f.a],
            json!({"keyring": {"remove": [f.b.id]}}),
        ),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t2 = r.pending[0].clone();
    let t2_digest = body_digest_of_env(&t2);
    let r2 = receipt(&account, &h, &t2_digest, t2_issued + 10 * SEC);
    chain.objects.pending.push(r2.clone());
    let v_issued = t2_issued + 30 * SEC;
    let batch = prepare_veto(
        &chain.objects,
        chain.now,
        &VetoParams {
            transition: t2.clone(),
            transition_receipts: vec![r2.clone()],
            issued_ms: v_issued,
            signers: vec![f.b.id.clone()],
        },
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let veto = r.pending[0].clone();
    let v_digest = body_digest_of_env(&veto);
    let honest_receipt = receipt(&account, &h, &v_digest, v_issued + 5 * SEC);
    chain.objects.pending.push(honest_receipt.clone());
    let act = prepare_activate(&chain.objects, chain.now, &t2_digest)
        .unwrap()
        .finish(vec![])
        .unwrap();
    let batch = prepare_vetoed(&chain.objects, chain.now, &t2_digest, &v_digest).unwrap();
    chain.run(&host, batch);
    let honest_d = body_digest_of_env(&honest_receipt);
    let forged = (0..5_000)
        .map(|ms| receipt(&account, &h, &v_digest, v_issued + ms))
        .find(|r| body_digest_of_env(r) < honest_d)
        .expect("a lower digest within 5,000 tries");
    let mut split = chain.objects.clone();
    split.pending.push(forged);
    split
        .entries
        .extend(act.entries.iter().map(|(_, b)| b.clone()));
    let v = verify_history(&split, &Persisted::default(), chain.now);
    assert_eq!(v.code(), "ok", "{:?}", v.stop);
    assert!(
        v.state.unwrap().keyring().controllers.contains_key(&f.b.id),
        "the veto holds whichever receipts a verifier holds: B stays"
    );
}

#[test]
fn a_second_head_of_a_witness_never_makes_a_recorded_final_refused() {
    // H4: a witness's routine refresh head, held by a verifier but not the recorder.
    let f = fixture();
    let (mut chain, h, host) = account_with_home(&f);
    let account = chain.account();
    let t3_issued = T0 + 200 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(
            &chain,
            t3_issued,
            &[&f.a],
            json!({"policy": {"callWindow": 600}}),
        ),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t3_digest = body_digest_of_env(&r.pending[0]);
    chain
        .objects
        .pending
        .push(receipt(&account, &h, &t3_digest, t3_issued + 10 * SEC));
    let act = prepare_activate(&chain.objects, chain.now, &t3_digest).unwrap();
    chain.run(&host, act);
    let a = chain.state().activations().last().unwrap().clone();
    let h1 = head(&account, &h, a.seq, &a.digest, T0 + 5_000 * SEC);
    chain.objects.heads.push(h1.clone());
    let fin = prepare_final(&chain.objects, chain.now, a.seq).unwrap();
    chain.run(&host, fin);
    let d1 = body_digest_of_env(&h1);
    let other = (1..5_000)
        .map(|s| head(&account, &h, a.seq, &a.digest, T0 + 5_000 * SEC - s))
        .find(|h2| body_digest_of_env(h2) < d1)
        .unwrap();
    let mut split = chain.objects.clone();
    split.heads.push(other);
    let v = verify_history(&split, &Persisted::default(), chain.now);
    assert_eq!(v.code(), "ok", "{:?}", v.stop);
}

/// `activate` of a held transition with its receipts, by hand (the builders fold one branch).
fn activate_with(
    seq: u64,
    previous: &str,
    transition: &[u8],
    receipts: Vec<Vec<u8>>,
    issued_ms: i64,
    by: &str,
) -> Vec<u8> {
    use colophon_core::v05::write::{envelope, Header, Kind};
    let header = Header {
        seq,
        previous: Some(previous.to_string()),
        issued: format_date(issued_ms),
        by: by.to_string(),
    };
    let body = Kind::Activate {
        transition: transition.to_vec(),
        receipts,
    }
    .body(&header)
    .unwrap();
    envelope(&body, None, &[], &[], &[]).unwrap()
}

fn chain_of(base: &Chain) -> Chain {
    let mut c = Chain::new(base.now);
    c.objects = base.objects.clone();
    c
}

#[test]
fn a_final_activation_stands_against_an_earlier_due_activate_of_another_transition() {
    // H2 (§8.6 rule 1): with homes, X's activation of T1 is final on its branch (a `final`
    // with the home's head). Y activates a different transition T2 whose due time is earlier.
    // Before the fix the earlier due time displaced the final activation.
    let f = fixture();
    let (base, h, host) = account_with_home(&f);
    let account = base.account();
    let policy_t = |chain: &mut Chain, issued: i64, cw: u64| -> String {
        let batch = prepare_transition(
            &chain.objects,
            chain.now,
            &transition_params(
                chain,
                issued,
                &[&f.a],
                json!({"policy": {"callWindow": cw}}),
            ),
        )
        .unwrap();
        let r = chain.run(&host, batch);
        let t = body_digest_of_env(&r.pending[0]);
        chain
            .objects
            .pending
            .push(receipt(&account, &h, &t, issued + 10 * SEC));
        t
    };
    let mut cx = chain_of(&base);
    let t1 = policy_t(&mut cx, T0 + 200 * SEC, 600);
    let act = prepare_activate(&cx.objects, cx.now, &t1).unwrap();
    cx.run(&host, act);
    let a3 = cx.state().activations().last().unwrap().clone();
    cx.objects
        .heads
        .push(head(&account, &h, a3.seq, &a3.digest, T0 + 5_000 * SEC));
    let fin = prepare_final(&cx.objects, cx.now, a3.seq).unwrap();
    cx.run(&host, fin);
    assert!(cx.state().activations().last().unwrap().final_);
    let mut cy = chain_of(&base);
    let t2 = policy_t(&mut cy, T0 + 100 * SEC, 700);
    let act = prepare_activate(&cy.objects, cy.now, &t2).unwrap();
    cy.run(&host, act);
    let (x3, y3) = (cx.objects.entries[2].clone(), cy.objects.entries[2].clone());
    let mut all = cx.objects.clone();
    all.heads.clear();
    all.pending.extend(cy.objects.pending.iter().cloned());
    all.entries.push(y3);
    let v = verify_history(&all, &Persisted::default(), cx.now);
    assert_eq!(v.code(), "ok", "{:?}", v.stop);
    assert_eq!(
        v.branch[2],
        body_digest_of_env(&x3),
        "the final activation stands"
    );
}

#[test]
fn a_resolve_never_discards_a_branch_whose_later_activation_homes_witnessed() {
    // H1(a): the honest branch X holds an activation after the fork point that a `final` with
    // the home's head witnessed. A late fork Y and a `resolve` on it (even receipted by the
    // home) does not win; the owner's own `resolve` keeping X does.
    let f = fixture();
    let (base, h, host) = account_with_home(&f);
    let account = base.account();
    let mut host = host;
    for n in [20u8, 22] {
        host.add(&key(n));
    }
    let mut cx = chain_of(&base);
    let x3 = grant_entry(
        &cx.objects,
        cx.now,
        &host,
        &account,
        20,
        T0 + 20 * SEC,
        &f.a,
    );
    cx.objects.entries.push(x3.clone());
    let batch = prepare_transition(
        &cx.objects,
        cx.now,
        &transition_params(
            &cx,
            T0 + 200 * SEC,
            &[&f.a],
            json!({"policy": {"callWindow": 600}}),
        ),
    )
    .unwrap();
    let r = cx.run(&host, batch);
    let t = body_digest_of_env(&r.pending[0]);
    cx.objects
        .pending
        .push(receipt(&account, &h, &t, T0 + 210 * SEC));
    let act = prepare_activate(&cx.objects, cx.now, &t).unwrap();
    cx.run(&host, act);
    let a4 = cx.state().activations().last().unwrap().clone();
    cx.objects
        .heads
        .push(head(&account, &h, a4.seq, &a4.digest, T0 + 5_000 * SEC));
    let fin = prepare_final(&cx.objects, cx.now, a4.seq).unwrap();
    cx.run(&host, fin);
    assert_eq!(cx.seq(), 5);
    assert!(cx.state().activations().last().unwrap().witnessed);
    // The late fork: Y3 by A beside X3, then a resolve keeping Y3, receipted by the home.
    let y3 = grant_entry(
        &base.objects,
        cx.now,
        &host,
        &account,
        22,
        T0 + 21 * SEC,
        &f.a,
    );
    let mut all = cx.objects.clone();
    all.heads.clear();
    all.entries.push(y3.clone());
    let dy = body_digest_of_env(&y3);
    let resolve_on = |all: &Objects, anchor: (u64, String), kept: (u64, String), at: i64| {
        let batch = prepare_resolve(
            all,
            cx.now,
            anchor.clone(),
            kept,
            at,
            vec![f.a.id.clone()],
            TransitionRule::Control,
        )
        .unwrap();
        let sigs = host.sign(batch.steps());
        let t = batch.finish(sigs).unwrap().pending[0].clone();
        let td = body_digest_of_env(&t);
        let rc = receipt(&account, &h, &td, at + 10 * SEC);
        let issued = at + 300 * SEC + 3_600 * SEC;
        let act = activate_with(
            anchor.0 + 1,
            &anchor.1,
            &t,
            vec![rc.clone()],
            issued,
            &f.a.id,
        );
        (t, rc, act)
    };
    let (t, rc, act) = resolve_on(&all, (3, dy.clone()), (3, dy.clone()), T0 + 400 * SEC);
    all.pending.extend([t, rc]);
    all.entries.push(act);
    let v = verify_history(&all, &Persisted::default(), cx.now);
    assert_eq!(
        (v.code().as_str(), v.seq()),
        ("refused:fork", 3),
        "{:?}",
        v.stop
    );
    // The owner's resolve on X keeping X3: X stands, Y3 and its resolve lose.
    let tip = body_digest_of_env(cx.objects.entries.last().unwrap());
    let (t, rc, act) = resolve_on(
        &all,
        (5, tip),
        (3, body_digest_of_env(&x3)),
        T0 + 6_000 * SEC,
    );
    all.pending.extend([t, rc]);
    all.entries.push(act);
    let v = verify_history(&all, &Persisted::default(), cx.now);
    assert_eq!(
        (v.code().as_str(), v.branch.len()),
        ("ok", 6),
        "{:?}",
        v.stop
    );
    assert_eq!(v.branch[2], body_digest_of_env(&x3));
}

// ---------------------------------------------------------------------------------------------
// Joining at a history head (`v05::join`): the owner's passkey only for a current WebAuthn
// controller, and a head only from a current home.

/// A, raw (approve, control, recover), and P, a passkey (control), both with slots.
fn passkey_keyring(f: &Fixture, p: &Key) -> Value {
    keyring(
        vec![
            raw_controller(&f.a, &key(2), "A", &["approve", "control", "recover"]),
            passkey_controller(p, "P", &["control"]),
        ],
        vec![
            slot_for(&f.a.id, "A"),
            json!({"kind": "prf", "controllers": [p.id], "label": "P",
                    "salt": b64(&[1u8; 32]), "box": b64(&[2u8; 60])}),
        ],
        1,
        1,
    )
}

#[test]
fn join_reads_a_passkey_only_from_a_current_webauthn_controller() {
    use colophon_core::v05::join::current_webauthn_controller;
    let f = fixture();
    let p = key(5);
    let mut host = Host::default();
    host.keys = f.host.keys.clone();
    host.add(&p);
    let entries = |c: &Chain| c.objects.entries.clone();

    // Current: the descriptor comes back; a raw controller and an unknown ID give nothing.
    let mut chain = Chain::new(T0 + 3_600 * SEC);
    chain.genesis(&host, "Passkey", &[], passkey_keyring(&f, &p), std::slice::from_ref(&f.a.id));
    let d = current_webauthn_controller(entries(&chain), &p.id, chain.now).unwrap().unwrap();
    assert_eq!(d.webauthn().map(|w| w.rp()), Some(RP));
    assert!(current_webauthn_controller(entries(&chain), &f.a.id, chain.now).unwrap().is_none());
    assert!(current_webauthn_controller(entries(&chain), &"0".repeat(32), chain.now).unwrap().is_none());

    // Removed: A removes P (no home, so at once).
    let mut removed = Chain::new(chain.now);
    removed.objects = chain.objects.clone();
    let batch = prepare_transition(
        &removed.objects,
        removed.now,
        &transition_params(&removed, T0 + 10 * SEC, &[&f.a], json!({"keyring": {"remove": [p.id]}})),
    )
    .unwrap();
    let r = removed.run(&host, batch);
    let t = body_digest_of_env(&r.pending[0]);
    let act = prepare_activate(&removed.objects, removed.now, &t).unwrap();
    removed.run(&host, act);
    assert!(!removed.state().keyring().controllers.contains_key(&p.id));
    assert!(current_webauthn_controller(entries(&removed), &p.id, removed.now).unwrap().is_none());

    // Suspended and provisional: an account with a home, so changes wait and need witnesses.
    let mut homed = Chain::new(T0 + 10 * 86_400 * SEC);
    homed.genesis(&host, "Homed", &[], passkey_keyring(&f, &p), std::slice::from_ref(&f.a.id));
    let account = homed.account();
    let h = key(40);
    host.add(&h);
    let req = request(&account, &h, &key(41), "Home", "server", home_terms());
    let batch = prepare_transition(
        &homed.objects,
        homed.now,
        &transition_params(&homed, T0 + 10 * SEC, &[&f.a],
            json!({"homes": {"appoint": [{"request": b64(&req), "terms": home_terms()}]}})),
    )
    .unwrap();
    let r = homed.run(&host, batch);
    let t = body_digest_of_env(&r.pending[0]);
    let act = prepare_activate(&homed.objects, homed.now, &t).unwrap();
    homed.run(&host, act);
    assert_eq!(homed.state().current_homes().len(), 1);

    // A proposes removing P and suspends it while that waits: suspended, nothing comes back.
    let t2_issued = T0 + 100 * SEC;
    let batch = prepare_transition(
        &homed.objects,
        homed.now,
        &transition_params(&homed, t2_issued, &[&f.a], json!({"keyring": {"remove": [p.id]}})),
    )
    .unwrap();
    let r = homed.run(&host, batch);
    let t2 = body_digest_of_env(&r.pending[0]);
    homed.objects.pending.push(receipt(&account, &h, &t2, t2_issued + 10 * SEC));
    let batch = prepare_suspend(&homed.objects, homed.now, &p.id, &t2, t2_issued + 20 * SEC, &f.a.id).unwrap();
    homed.run(&host, batch);
    let during = t2_issued + 60 * SEC;
    let mut suspended = homed.objects.clone();
    suspended.pending.clear();
    let v = verify_history(&suspended, &Persisted::default(), during);
    assert!(v.state.as_ref().unwrap().active_suspensions(during).iter().any(|s| s.key == p.id));
    assert!(current_webauthn_controller(suspended.entries.clone(), &p.id, during).unwrap().is_none());

    // Provisional: a passkey Q added by an activation the home has not made final yet.
    let q = key(7);
    host.add(&q);
    let mut prov = Chain::new(homed.now);
    prov.objects = homed.objects.clone();
    let t3_issued = T0 + 200 * SEC;
    let batch = prepare_transition(
        &prov.objects,
        prov.now,
        &transition_params(&prov, t3_issued, &[&f.a],
            json!({"keyring": {"add": [passkey_controller(&q, "Q", &["control"])]}})),
    )
    .unwrap();
    let r = prov.run(&host, batch);
    let t3 = body_digest_of_env(&r.pending[0]);
    prov.objects.pending.push(receipt(&account, &h, &t3, t3_issued + 10 * SEC));
    let act = prepare_activate(&prov.objects, prov.now, &t3).unwrap();
    let rec = act.finish(vec![]).unwrap();
    prov.hold(&rec);
    let st = prov.state();
    assert!(st.keyring().controllers.contains_key(&q.id));
    assert!(!st.activations().last().unwrap().final_, "provisional until the home's final");
    assert!(current_webauthn_controller(entries(&prov), &q.id, prov.now).unwrap().is_none());
}

#[test]
fn join_refuses_a_head_signed_by_a_home_that_was_removed() {
    use colophon_core::v05::ids::AccountId;
    use colophon_core::v05::join::verify_at_head;
    let f = fixture();
    let (mut chain, h, host) = account_with_home(&f);
    let account = chain.account();
    let base = format!("https://home.example/v1/accounts/{account}");
    let m = key(50);
    let joiner = request(&account, &m, &key(51), "Joiner", "agent", agent_terms());
    let id = AccountId::parse(&account).unwrap();
    let verify = |c: &Chain, head_env: &[u8]| {
        let (seq, dg) = (1, body_digest_of_env(&c.objects.entries[0]));
        verify_at_head(&id, seq, &dg, &m.id, &joiner, &base, head_env, c.objects.entries.clone(), c.now)
    };
    let tip = |c: &Chain| (c.objects.entries.len() as u64, body_digest_of_env(c.objects.entries.last().unwrap()));

    // While H is appointed, its head over the tip passes the head check (the joiner, never
    // granted, is then not admitted).
    let (s, d) = tip(&chain);
    let ok = verify(&chain, &head(&account, &h, s, &d, chain.now - 10 * SEC));
    assert!(matches!(ok, Ok(colophon_core::v05::join::AtHead::NotAdmitted)), "{ok:?}");

    // A removes H; H receipts it; after the delay the activation is recorded, H signs a head over
    // it and the `final` makes the removal final.
    let t_issued = T0 + 100 * SEC;
    let batch = prepare_transition(
        &chain.objects,
        chain.now,
        &transition_params(&chain, t_issued, &[&f.a], json!({"homes": {"revoke": [h.id]}})),
    )
    .unwrap();
    let r = chain.run(&host, batch);
    let t = body_digest_of_env(&r.pending[0]);
    chain.objects.pending.push(receipt(&account, &h, &t, t_issued + 10 * SEC));
    let act = prepare_activate(&chain.objects, chain.now, &t).unwrap();
    let rec = act.finish(vec![]).unwrap();
    chain.hold(&rec);
    let a = chain.state().activations().last().unwrap().clone();
    if !a.final_ {
        chain.objects.heads.push(head(&account, &h, a.seq, &a.digest, T0 + 5_000 * SEC));
        let fin = prepare_final(&chain.objects, chain.now, a.seq).unwrap();
        chain.run(&host, fin);
    }
    assert!(chain.state().current_homes().is_empty(), "H is no longer a current home");

    // H's head over the new tip: signed by a home the verified history no longer appoints.
    let (s, d) = tip(&chain);
    let refused = verify(&chain, &head(&account, &h, s, &d, chain.now - 10 * SEC));
    assert!(matches!(refused, Err(Failure::BadSignature(_))), "{refused:?}");

    // A request of another member, read with this key: refused:conflict before any grant.
    let (s, d) = tip(&chain);
    let other = request(&account, &key(52), &key(53), "Other", "agent", agent_terms());
    let mismatched = verify_at_head(
        &id, 1, &body_digest_of_env(&chain.objects.entries[0]), &m.id, &other, &base,
        &head(&account, &h, s, &d, chain.now - 10 * SEC), chain.objects.entries.clone(), chain.now,
    );
    assert!(mismatched.is_err());
}

#[test]
fn home_appointment_refuses_data_and_service_access() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3600 * SEC);
    chain.genesis(
        &f.host,
        "Identity",
        &["notes"],
        fixture_keyring(&f),
        std::slice::from_ref(&f.a.id),
    );
    for extra in [
        agent_terms(),
        json!({"records":[{"namespace":"notes","access":"read"}]}),
    ] {
        let mut terms = extra;
        terms["serves"] = json!(["home"]);
        let req = request(
            &chain.account(),
            &key(40),
            &key(41),
            "Home",
            "server",
            terms.clone(),
        );
        let change = json!({"homes":{"appoint":[{"request":b64(&req),"terms":terms}]}});
        let p = transition_params(&chain, T0 + SEC, &[&f.a], change);
        let batch = prepare_transition(&chain.objects, chain.now, &p).unwrap();
        let signatures = f.host.sign(batch.steps());
        assert!(matches!(
            batch.finish(signatures),
            Err(Failure::Malformed(_))
        ));
    }
}

#[test]
fn membership_shares_are_bound_to_the_recipient_scope_and_epoch() {
    let f = fixture();
    let signers = [f.a.id.clone()];
    let mut chain = Chain::new(T0 + 3600 * SEC);
    chain.genesis(&f.host, "Shares", &["notes"], fixture_keyring(&f), &signers);
    let (batch, _) = prepare_rekey(
        &chain.objects,
        chain.now,
        &signers,
        T0 + SEC,
        &["notes".into()],
        [1; 32],
    )
    .unwrap();
    chain.run(&f.host, batch);
    let member = key(40);
    let scope = json!({"records":[{"namespace":"notes","access":"read"}]});
    let req = request(
        &chain.account(),
        &member,
        &key(41),
        "Reader",
        "device",
        scope.clone(),
    );
    let mut terms = scope;
    terms["expires"] = json!("2026-11-18T08:00:00Z");
    let seal = json!({"enc":b64(&key(42).point),"ciphertext":b64(&[0;48])});
    let share = json!({"namespace":"notes","epoch":1,"seals":{(member.id.clone()):seal}});
    let mut future = share.clone();
    future["epoch"] = json!(2);
    let mut extra = share.clone();
    extra["seals"][&f.a.id] = seal;
    let grant = |shares| Kind::Grant {
        request: req.clone(),
        terms: terms.clone(),
        shares,
    };
    let rejected = |chain: &Chain, kind| {
        let result = prepare_signed(&chain.objects, chain.now, kind, T0 + 3 * SEC, &signers)
            .and_then(|batch| {
                let signatures = f.host.sign(batch.steps());
                batch.finish(signatures)
            });
        assert!(matches!(result, Err(Failure::Malformed(_))));
    };
    rejected(&chain, grant(vec![share.clone(), future.clone()]));
    rejected(&chain, grant(vec![extra.clone()]));
    chain.signed(&f.host, grant(vec![share.clone()]), T0 + 2 * SEC, &[&f.a]);
    let mut outside = share;
    outside["namespace"] = json!("other");
    for invalid in [future, extra, outside] {
        for expires in [None, Some("2026-11-25T08:00:00Z".to_string())] {
            rejected(
                &chain,
                Kind::Renew {
                    member: member.id.clone(),
                    expires,
                    shares: vec![invalid.clone()],
                },
            );
        }
    }
}

#[test]
fn approve_only_self_slot_unknown_content_does_not_stop_history() {
    let mut f = fixture();
    let approver = key(40);
    f.host.add(&approver);
    let mut kr = keyring(
        vec![
            raw_controller(&f.a, &key(2), "A", &["approve", "control", "recover"]),
            raw_controller(&f.b, &key(4), "B", &["control"]),
            raw_controller(&approver, &key(41), "Approver", &["approve"]),
        ],
        vec![slot_for(&f.a.id, "A"), slot_for(&f.b.id, "B")],
        2,
        1,
    );
    kr["addThreshold"] = json!(2);
    kr["policy"]["memberRule"] = json!("control");
    let mut chain = Chain::new(T0 + 3600 * SEC);
    chain.genesis(&f.host, "Self slot", &[], kr.clone(), &[f.a.id.clone(), f.b.id.clone()]);
    kr["slots"].as_array_mut().unwrap().push(slot_for(&approver.id, "Own"));
    let valid = signed_candidate(&chain, Kind::Keyring { keyring: kr.clone() }, T0 + SEC, &approver);
    kr["future"] = json!(1);
    let unknown = signed_candidate(&chain, Kind::Keyring { keyring: kr }, T0 + SEC, &approver);
    chain.objects.entries.push(unknown);
    let rejected = chain.verdict();
    assert_eq!(rejected.code(), "malformed");
    assert_eq!(rejected.branch.len(), 1);
    assert_eq!(rejected.stopped, None);
    chain.objects.entries.push(valid.clone());
    let accepted = chain.verdict();
    assert_eq!(accepted.code(), "ok");
    assert_eq!(accepted.branch[1], body_digest_of_env(&valid));
}

#[test]
fn malformed_member_entries_outside_the_member_rule_leave_revoke_available() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3600 * SEC);
    chain.genesis(&f.host, "Members", &[], fixture_keyring(&f), &[f.a.id.clone()]);
    let expired = key(40);
    let account = chain.account();
    let mut expiring = grant_kind(&account, 40);
    if let Kind::Grant { terms, .. } = &mut expiring {
        terms["expires"] = json!(format_date(T0 + 60 * SEC));
    }
    chain.signed(&f.host, expiring, T0 + SEC, &[&f.a]);
    let current = key(42);
    chain.signed(&f.host, grant_kind(&account, 42), T0 + 120 * SEC, &[&f.a]);

    let candidates = [
        signed_candidate(
            &chain, Kind::EndSessions { member: expired.id.clone() }, T0 + 30 * SEC, &expired,
        ),
        signed_candidate(
            &chain, Kind::EndSessions { member: expired.id.clone() }, T0 + 130 * SEC, &current,
        ),
        signed_candidate(
            &chain, Kind::EndSessions { member: current.id.clone() }, T0 + 80 * SEC, &current,
        ),
    ];
    for candidate in candidates {
        let mut objects = chain.objects.clone();
        objects.entries.push(candidate);
        let verdict = verify_history(&objects, &Persisted::default(), chain.now);
        assert_eq!(verdict.code(), "malformed");
        assert!(verdict.has_unverified_suffix());
        let batch = prepare_signed(
            &objects,
            chain.now,
            Kind::Revoke { member: expired.id.clone(), kept: vec![], heads: vec![], epochs: vec![] },
            chain.now,
            &[f.a.id.clone()],
        ).unwrap();
        let signed = f.host.sign(batch.steps());
        assert_eq!(batch.finish(signed).unwrap().entries[0].0, chain.seq() + 1);
    }
}

#[test]
fn sign_only_and_suspended_controllers_cannot_block_an_authority_write() {
    let mut f = fixture();
    let sign_only = key(40);
    f.host.add(&sign_only);
    let mut kr = fixture_keyring(&f);
    let controllers = kr["controllers"].as_array_mut().unwrap();
    let mut signer = raw_controller(&sign_only, &key(41), "Sign only", &["sign"]);
    signer["audiences"] = json!(["https://projects.example"]);
    controllers.push(signer);
    controllers.sort_by_key(controller_id);
    let (mut chain, h, host) = account_with_home(&f);
    let mut with_signer = Chain::new(chain.now);
    with_signer.genesis(&f.host, "Signing role", &[], kr, &[f.a.id.clone()]);
    let account = with_signer.account();
    with_signer.signed(&f.host, grant_kind(&account, 42), T0 + SEC, &[&f.a]);
    let wrong_role = signed_candidate(&with_signer, Kind::Rekey { epochs: vec![] }, T0 + 2 * SEC, &sign_only);
    with_signer.objects.entries.push(wrong_role);
    let verdict = with_signer.verdict();
    assert_eq!(verdict.code(), "badSignature");
    assert!(verdict.has_unverified_suffix());

    let account = chain.account();
    let kind = grant_kind(&account, 42);
    chain.signed(&host, kind, T0 + 50 * SEC, &[&f.a]);
    let issued = T0 + 100 * SEC;
    let p = transition_params(&chain, issued, &[&f.a], json!({"keyring":{"remove":[f.b.id]}}));
    let b = prepare_transition(&chain.objects, chain.now, &p).unwrap();
    let r = chain.run(&host, b);
    let t = body_digest_of_env(&r.pending[0]);
    chain.objects.pending.push(receipt(&account, &h, &t, issued + SEC));
    chain.signed_suspend(&host, &f, &t, issued + 2 * SEC);
    let ends = chain.state().active_suspensions(issued + 2 * SEC)[0].ends_ms();
    let future = signed_candidate(&chain, Kind::Rekey { epochs: vec![] }, ends + SEC, &f.b);
    chain.objects.entries.push(future);
    let verdict = chain.verdict();
    assert_eq!(verdict.code(), "malformed");
    assert!(verdict.has_unverified_suffix());

    for (chain, host) in [(&chain, &host), (&with_signer, &f.host)] {
        let batch = prepare_signed(
            &chain.objects,
            chain.now,
            Kind::Revoke { member: key(42).id, kept: vec![], heads: vec![], epochs: vec![] },
            chain.now,
            &[f.a.id.clone()],
        ).unwrap();
        let sigs = host.sign(batch.steps());
        assert_eq!(batch.finish(sigs).unwrap().entries[0].0, chain.verdict().branch.len() as u64 + 1);
    }
}

#[test]
fn junk_never_hides_a_valid_held_or_newer_format_candidate() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3600 * SEC);
    chain.genesis(&f.host, "Candidates", &[], fixture_keyring(&f), &[f.a.id.clone()]);
    let account = chain.account();
    let grant = grant_kind(&account, 40);
    let valid = signed_candidate(&chain, grant.clone(), T0 + SEC, &f.a);
    let held = signed_candidate(&chain, grant.clone(), chain.now + 61 * SEC, &f.a);
    // Unknown kinds use the control rule, even when memberRule is single.
    let body = canonical(&json!({
        "protocol":"colophon/authority/5", "seq":2, "previous":chain.state().history()[0],
        "issued":format_date(T0 + SEC), "by":f.a.id, "kind":"future"
    })).unwrap();
    let newer = canonical(&json!({"body":b64(&body), "signature":b64(&f.a.sign_raw(&body))})).unwrap();
    for (entry, code, head) in [(valid, "ok", 2), (held, "held", 1), (newer, "newerFormat", 1)] {
        let mut objects = chain.objects.clone();
        objects.entries.extend([incomplete_entry(2), entry]);
        let verdict = verify_history(&objects, &Persisted::default(), chain.now);
        assert_eq!(verdict.code(), code);
        assert_eq!(verdict.branch.len(), head);
        assert!(!verdict.has_unverified_suffix());
        if head == 1 {
            assert!(prepare_signed(&objects, chain.now, grant.clone(), T0 + 2 * SEC, &[f.a.id.clone()]).is_err());
        }
    }
}

#[test]
fn veto_recording_can_finish_before_an_unauthenticated_suffix() {
    let f = fixture();
    let (mut chain, _, _, transition, veto, _) = vetoable(&f, 30 * SEC, 5 * SEC);
    let seq = chain.seq() + 1;
    chain.objects.entries.extend([incomplete_entry(seq), incomplete_entry(seq + 1)]);
    let batch = prepare_vetoed(&chain.objects, chain.now, &transition, &veto).unwrap();
    assert_eq!(batch.finish(vec![]).unwrap().entries[0].0, seq);
}

#[test]
fn unknown_member_content_sets_no_new_stop_but_a_saved_home_floor_still_applies() {
    use colophon_core::v05::history::home::{admit, HomeState, ServingInterval};
    let f = fixture();
    let (mut chain, h, host) = account_with_home(&f);
    let account = chain.account();
    let member = key(42);
    chain.signed(&host, grant_kind(&account, 42), T0 + 100 * SEC, &[&f.a]);
    let seq = chain.seq() + 1;
    let issued = T0 + 101 * SEC;
    let valid = signed_candidate(&chain, Kind::EndSessions { member: member.id.clone() }, issued, &member);
    let envelope: Value = serde_json::from_slice(&valid).unwrap();
    let mut body: Value = serde_json::from_slice(&STANDARD.decode(envelope["body"].as_str().unwrap()).unwrap()).unwrap();
    body["future"] = json!(1);
    let body = canonical(&body).unwrap();
    let unknown = canonical(&json!({"body":b64(&body), "signature":b64(&member.sign_raw(&body))})).unwrap();

    let home = HomeState::new(
        h.id, &chain.objects, vec![ServingInterval { from_ms: i64::MIN, through_ms: None }], issued,
    ).unwrap();
    let rejected = admit(&home, &unknown, &format_date(issued));
    assert_eq!(rejected.result.unwrap_err().code(), "malformed");
    assert!(!rejected.state.is_stopped(issued).unwrap());
    assert!(admit(&rejected.state, &valid, &format_date(issued)).result.is_ok());

    // This is the local state an older home could have persisted after refusing
    // the unknown body. The body itself was never stored by the home.
    let old = home.persisted().unwrap().with_stop_floor(seq, None).to_bytes().unwrap();
    let mut stored: Value = serde_json::from_slice(&home.to_bytes().unwrap()).unwrap();
    stored["checkpoint"] = json!(b64(&old));
    let old_home = HomeState::from_bytes(&canonical(&stored).unwrap()).unwrap();
    assert_eq!(old_home.verified_history(issued).unwrap().1.stopped, Some(seq));
    assert_eq!(admit(&old_home, &valid, &format_date(issued)).result.unwrap_err().code(), "newerFormat");
}

#[test]
fn only_a_home_appointment_can_grant_home_service() {
    let f = fixture();
    let mut chain = Chain::new(T0 + 3600 * SEC);
    chain.genesis(&f.host, "Home", &[], fixture_keyring(&f), &[f.a.id.clone()]);
    let account = chain.account();
    let terms = json!({"serves":["home"], "services":[{"audience":"https://projects.example/scopes/7","purposes":["task.read"]}]});
    let req = request(&account, &key(40), &key(41), "Home", "server", terms.clone());
    let p = transition_params(&chain, T0 + SEC, &[&f.a], json!({"grant":{"request":b64(&req), "terms":terms}}));
    let result = prepare_transition(&chain.objects, chain.now, &p).and_then(|batch| {
        let sigs = f.host.sign(batch.steps());
        batch.finish(sigs)
    });
    assert!(matches!(result, Err(Failure::Malformed(_))), "{result:?}");
}
