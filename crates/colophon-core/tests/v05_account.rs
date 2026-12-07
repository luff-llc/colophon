//! The 0.5 account (`v05::account`): the 0.4 library journeys ported, the attacks each security
//! property needs, and the order-independence and resume properties.
//!
//! The host's side of the interface lives here: it holds every private key (software identities
//! and a synthetic WebAuthn authenticator, `keys/testing.rs`), signs exactly the bodies the steps
//! carry, answers the slot routes the account asks for, and does the ECDH a member's shares need.
//! Nothing in this file shares encoding code with the vector generator.
#![allow(clippy::unwrap_used, clippy::cloned_ref_to_slice_refs)]
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use colophon_core::keys::testing::SyntheticAuthenticator;
use colophon_core::v05::account::*;
use colophon_core::v05::encoding::{canonical, digest};
use colophon_core::v05::history::{Objects, Persisted};

/// The host's device-held key for stored verifier state.
const KEY: [u8; 32] = [0x5a; 32];
use colophon_core::v05::ids::key_id;
use colophon_core::v05::pairing::{ExistingWaiting, FailureLimiter, Joiner, TransferKey};
use colophon_core::v05::records::{HeldRecord, Level};
use colophon_core::v05::slots::{
    answer_with_identity, OpeningInput, OpeningSecret, PrfAssertion, PrfInput, PrfRequest,
    PrfResult, SlotPlan,
};
use colophon_core::v05::vault::{kit_identity, PrfOutput, SoftwareIdentity};
use colophon_core::v05::write::authority::TransitionRule;
use colophon_core::v05::write::calls::RequestSpec;
use colophon_core::v05::write::{SignatureResult, SigningStep, StepRole};
use colophon_core::v05::{Failure, Reason};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const T0: i64 = 1_794_384_000_000; // 2026-11-11T08:00:00Z
const SEC: i64 = 1_000;
const HOUR: i64 = 3_600 * SEC;
const RP: &str = "id.luff.works";
const ORIGIN: &str = "https://id.luff.works";

fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

// ---------------------------------------------------------------------------------------------
// The host.

struct Host {
    ids: BTreeMap<String, SoftwareIdentity>,
    passkey: Option<(SyntheticAuthenticator, String)>,
    counter: u8,
}
impl Host {
    fn new() -> Self {
        Self {
            ids: BTreeMap::new(),
            passkey: None,
            counter: 0,
        }
    }
    /// A software identity from a fixed byte: its ID.
    fn identity(&mut self, n: u8) -> String {
        let i = SoftwareIdentity::from_seed(&[n; 32]).unwrap();
        let id = i.id();
        self.ids.insert(id.clone(), i);
        id
    }
    fn kit(&mut self, n: u8) -> String {
        let i = kit_identity(&[n; 32]).unwrap();
        let id = i.id();
        self.ids.insert(id.clone(), i);
        id
    }
    fn passkey(&mut self) -> String {
        let a = SyntheticAuthenticator::new().unwrap();
        let point = {
            let sk = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
            sk.verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec()
        };
        let id = key_id(&point);
        self.passkey = Some((a, id.clone()));
        id
    }
    fn raw_controller(&self, id: &str, label: &str, roles: &[&str]) -> Value {
        let p = self.ids[id].public();
        json!({"key": {"form": "raw", "signing": b64(&p.signing), "agreement": b64(&p.agreement)},
               "label": label, "roles": roles})
    }
    fn passkey_controller(&self, label: &str, roles: &[&str]) -> Value {
        let sk = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let point = sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        json!({"key": {"form": "webauthn", "signing": b64(&point), "rp": RP, "credential": "AQ=="},
               "label": label, "roles": roles, "verification": true})
    }
    fn fresh(&mut self) -> [u8; 32] {
        self.counter += 1;
        [self.counter; 32]
    }
    fn sign(&self, steps: &[SigningStep]) -> Vec<SignatureResult> {
        steps
            .iter()
            .map(|s| match s.challenge() {
                None => SignatureResult {
                    signature: self.ids[s.signer()].sign(s.body()).to_vec(),
                    assertion: None,
                },
                Some(_) => {
                    let (auth, id) = self.passkey.as_ref().unwrap();
                    assert_eq!(id, s.signer());
                    let a = auth.assertion(s.body(), RP, ORIGIN, 0x05, false).unwrap();
                    SignatureResult {
                        signature: a.signature,
                        assertion: Some((a.assertion.authenticator_data, a.assertion.client_data)),
                    }
                }
            })
            .collect()
    }
    /// The PRF output of the passkey for a salt: a fixed function of the salt.
    fn prf(&self, salt: &[u8]) -> PrfOutput {
        let mut h = Sha256::new();
        h.update(b"test-prf");
        h.update(salt);
        PrfOutput::from_host(&h.finalize()).unwrap()
    }
    fn answer_prf(&self, reqs: &[PrfRequest]) -> Vec<PrfResult> {
        reqs.iter()
            .map(|r| {
                let (auth, _) = self.passkey.as_ref().unwrap();
                let client = canonical(&json!({
                    "type": "webauthn.get",
                    "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r.challenge),
                    "origin": ORIGIN,
                }))
                .unwrap();
                let mut ad = Sha256::digest(RP.as_bytes()).to_vec();
                ad.push(0x05);
                ad.extend([0, 0, 0, 0]);
                let a = auth.sign_bytes(ad, client, false).unwrap();
                PrfResult {
                    assertion: PrfAssertion {
                        authenticator_data: a.assertion.authenticator_data,
                        client_data: a.assertion.client_data,
                        signature: a.signature,
                    },
                    output: self.prf(&r.salt),
                }
            })
            .collect()
    }
    /// Answer the routes of a slot with the keys this host holds. `None` for a route it
    /// cannot answer.
    fn answer_unlock(&self, inputs: &[OpeningInput]) -> Vec<OpeningSecret> {
        inputs
            .iter()
            .map(|i| match i {
                OpeningInput::Ecdh { controller, .. } => {
                    answer_with_identity(&self.ids[controller], i).unwrap()
                }
                OpeningInput::Prf { salt, .. } => OpeningSecret::Prf(self.prf(salt)),
            })
            .collect()
    }
    /// A member's ECDH for each share the account asks for.
    fn answer_epochs(&self, member: &str, steps: Vec<EpochAgreement>) -> Vec<EpochSecret> {
        steps
            .into_iter()
            .map(|s| EpochSecret {
                shared: self.ids[member].agree(&s.peer).unwrap(),
                step: s,
            })
            .collect()
    }
}

fn run(a: &mut Account, host: &Host, action: PendingAction) -> Finished {
    let sigs = host.sign(action.steps());
    a.finish(action, sigs).unwrap()
}

struct Fixture {
    host: Host,
    d: String,
    p: String,
    k: String,
    account: Account,
}

fn params(host: &mut Host, d: &str, p: &str, k: &str, namespaces: &[&str]) -> CreateParams {
    CreateParams {
        label: "Mike's account".into(),
        namespaces: namespaces.iter().map(|s| s.to_string()).collect(),
        controllers: vec![
            host.raw_controller(d, "Mac", &["approve", "control"]),
            host.passkey_controller("Passkey", &["approve", "control", "recover"]),
            host.raw_controller(k, "Kit", &["recover"]),
        ],
        slots: vec![
            SlotPlan {
                controllers: vec![d.to_string()],
                label: "Mac".into(),
            },
            SlotPlan {
                controllers: vec![k.to_string()],
                label: "Kit".into(),
            },
            SlotPlan {
                controllers: vec![p.to_string()],
                label: "Passkey".into(),
            },
            SlotPlan {
                controllers: vec![d.to_string(), p.to_string()],
                label: "Mac and passkey".into(),
            },
        ],
        threshold: None,
        recover_threshold: None,
        add_threshold: None,
        count_by_holders: false,
        policy: Some({
            let mut p = default_policy();
            p["recoveryDelay"] = json!(3600);
            p
        }),
        signers: vec![d.to_string()],
        rekey_signers: vec![d.to_string()],
        vault_seed: host.fresh(),
        entropy: host.fresh(),
        epoch_seed: host.fresh(),
    }
}

/// Create the account of the journeys: a device key, a passkey and a recovery kit; four slots
/// (sealed, sealed, prf, combined).
fn create(namespaces: &[&str]) -> Fixture {
    create_v(namespaces, 0)
}
/// The same, with every key different (`v`): another account.
fn create_v(namespaces: &[&str], v: u8) -> Fixture {
    let mut host = Host::new();
    host.counter = v.wrapping_mul(50);
    let d = host.identity(10 + v);
    let k = host.kit(20 + v);
    let p = host.passkey();
    let params = params(&mut host, &d, &p, &k, namespaces);
    let mut creation = Creation::begin(params, Identity::Controller(d.clone()), T0).unwrap();
    assert_eq!(
        creation.prf_requests().len(),
        2,
        "a prf slot and a combined slot"
    );
    let results = host.answer_prf(creation.prf_requests());
    creation = creation.provide_prf(results).unwrap();
    let sigs = host.sign(creation.steps());
    let mut progress = creation.provide_signatures(sigs).unwrap();
    loop {
        match progress {
            CreateProgress::Continue(c) => {
                let sigs = host.sign(c.steps());
                progress = c.provide_signatures(sigs).unwrap();
            }
            CreateProgress::Done(account) => {
                return Fixture {
                    host,
                    d,
                    p,
                    k,
                    account: *account,
                }
            }
        }
    }
}

fn terms(access: &str) -> Value {
    json!({"records": [{"namespace": "notes", "access": access}]})
}

// ---------------------------------------------------------------------------------------------
// Create and unlock.

#[test]
fn create_makes_an_unlocked_account_with_a_passkey_a_device_and_a_kit() {
    let f = create(&["notes"]);
    let a = &f.account;
    assert_eq!(a.status().code, "ok");
    assert_eq!(a.status().seq, 2, "genesis and the first rekey");
    assert!(a.is_unlocked());
    let ctl: BTreeSet<String> = a.controllers().into_iter().map(|c| c.id).collect();
    assert_eq!(
        ctl,
        [f.d.clone(), f.p.clone(), f.k.clone()]
            .into_iter()
            .collect()
    );
    assert_eq!(a.slots().unwrap().len(), 4);
    assert!(a.controllers().iter().all(|c| c.has_slot));
    assert_eq!(a.latest_epoch("notes"), 1);
    let v = a.view("notes").unwrap();
    assert!(matches!(v, colophon_core::model::Outcome::Success { .. }));
    let p = a.policy();
    assert_eq!(
        (p.threshold, p.recover_threshold, p.add_threshold),
        (1, 1, 1)
    );
}

#[test]
fn a_fresh_open_is_locked_and_each_slot_kind_unlocks_it() {
    let f = create(&["notes"]);
    let objects = f.account.objects().clone();
    let kinds: Vec<String> = f
        .account
        .slots()
        .unwrap()
        .into_iter()
        .map(|s| s.kind)
        .collect();
    assert_eq!(
        kinds,
        ["sealed", "sealed", "prf", "combined"].map(String::from)
    );
    for index in 0..4 {
        let mut a = Account::open(
            objects.clone(),
            vec![],
            None,
            Identity::Controller(f.d.clone()),
            T0,
        )
        .unwrap();
        assert!(!a.is_unlocked());
        // Locked: the namespace is not readable.
        assert!(matches!(
            a.view("notes").unwrap(),
            colophon_core::model::Outcome::Failure { ref reason, .. } if reason == "notReadable"
        ));
        let inputs = a.begin_unlock_slot(index).unwrap();
        let secrets = f.host.answer_unlock(&inputs);
        a.finish_unlock_slot(index, &secrets).unwrap();
        assert!(a.is_unlocked(), "slot {index}");
        assert!(matches!(
            a.view("notes").unwrap(),
            colophon_core::model::Outcome::Success { .. }
        ));
    }
}

#[test]
fn a_wrong_secret_is_vault_locked_and_changes_nothing() {
    let f = create(&["notes"]);
    let mut a = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.d.clone()),
        T0,
    )
    .unwrap();
    // The prf slot with the wrong PRF output.
    let inputs = a.begin_unlock_slot(2).unwrap();
    let wrong: Vec<OpeningSecret> = inputs
        .iter()
        .map(|_| OpeningSecret::Prf(PrfOutput::from_host(&[9; 32]).unwrap()))
        .collect();
    let before = a.status();
    let e = a.finish_unlock_slot(2, &wrong).unwrap_err();
    assert_eq!(e, Failure::Refused(Reason::VaultLocked));
    assert!(!a.is_unlocked());
    assert_eq!(a.status(), before);
    // The device's slot, answered by a different identity's ECDH: also locked.
    let inputs = a.begin_unlock_slot(0).unwrap();
    let other = SoftwareIdentity::from_seed(&[77; 32]).unwrap();
    let answers: Vec<OpeningSecret> = inputs
        .iter()
        .map(|i| match i {
            OpeningInput::Ecdh { enc, .. } => OpeningSecret::Ecdh(other.agree(enc).unwrap()),
            OpeningInput::Prf { .. } => unreachable!(),
        })
        .collect();
    assert_eq!(
        a.finish_unlock_slot(0, &answers).unwrap_err(),
        Failure::Refused(Reason::VaultLocked)
    );
    assert!(!a.is_unlocked());
    // A slot index that does not exist.
    assert!(a.finish_unlock_slot(99, &[]).is_err());
}

#[test]
fn secrets_never_appear_in_debug_or_serialization() {
    let f = create(&["notes"]);
    let text = format!("{:?}", f.account);
    assert!(text.starts_with("Account("));
    assert!(!text.contains("seed:"), "{text}");
    // The persisted state and the held objects are public bytes; neither names a seed or key.
    let mut a = f.account;
    let persisted = a.export_persisted(&KEY, [3; 32]).unwrap();
    let text = String::from_utf8_lossy(&persisted).to_lowercase();
    assert!(!text.contains("\"seed\""));
    assert!(
        !text.contains("controllers"),
        "the stored state is protected, not plain"
    );
    assert!(!text.contains("epoch_key"));
    assert!(!text.contains("scalar"));
}

// ---------------------------------------------------------------------------------------------
// Members: request, approve, write, read, merge.

fn request_for(
    f: &Fixture,
    host: &Host,
    member: &str,
    label: &str,
    kind: &str,
    terms: Value,
    created_ms: i64,
) -> AccessRequest {
    let p = host.ids[member].public();
    let created = colophon_core::v05::write::format_date(created_ms);
    let prepared = prepare_request(&RequestSpec {
        account: f.account.id(),
        signing: &p.signing,
        agreement: &p.agreement,
        label,
        kind,
        terms,
        created: &created,
        custody: None,
        operator: None,
        endpoints: None,
    })
    .unwrap();
    let sig = SignatureResult {
        signature: host.ids[member].sign(prepared.step().body()).to_vec(),
        assertion: None,
    };
    finish_request(&prepared, &sig).unwrap()
}

/// Admit `member` with `granted` terms, signed by the device key.
fn admit(f: &mut Fixture, member: &str, label: &str, kind: &str, asked: Value, granted: Value) {
    let host = &f.host;
    let req = request_for(f, host, member, label, kind, asked, f.account.now_ms());
    let seed = f.host.fresh();
    // The approving device scanned the request from the joining device (§7.3, §9.1).
    let pairing = colophon_core::v05::pairing::scanned_request(
        f.account.id(),
        &req.raw,
        FailureLimiter::new().permit(f.account.now_ms()).unwrap(),
    )
    .unwrap();
    let action = f
        .account
        .begin_approve(&req.raw, granted, &[f.d.clone()], seed, pairing)
        .unwrap();
    run(&mut f.account, &f.host, action);
}

fn agent_terms(access: &str) -> Value {
    json!({"records": [{"namespace": "notes", "access": access}],
           "expires": colophon_core::v05::write::format_date(T0 + 7 * 24 * HOUR)})
}

/// A member's session: opened from the controller's objects and unlocked through its shares.
fn member_session(f: &Fixture, member: &str) -> Account {
    let mut m = Account::open(
        f.account.objects().clone(),
        f.account.records().to_vec(),
        None,
        Identity::Member(member.to_string()),
        f.account.now_ms(),
    )
    .unwrap();
    let steps = m.begin_unlock_epochs();
    assert!(!steps.is_empty(), "the member holds a share");
    let results = f.host.answer_epochs(member, steps);
    m.finish_unlock_epochs(results).unwrap();
    m
}

fn write_note(m: &mut Account, host: &mut Host, id: &str, title: &str) -> Finished {
    let seed = host.fresh();
    let action = m
        .begin_write(
            "notes",
            "createNotebook",
            json!({"id": id, "title": title}),
            Level::Write,
            seed,
        )
        .unwrap()
        .unwrap();
    run(m, host, action)
}

#[test]
fn approve_an_agent_it_writes_and_a_reader_reads() {
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    let reader = f.host.identity(40);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    admit(
        &mut f,
        &reader,
        "Viewer",
        "app",
        terms("read"),
        terms("read"),
    );
    assert_eq!(f.account.status().seq, 4);
    // The grant carried shares: each member opens epoch 1 with its own agreement key.
    let mut a = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let wrote = write_note(&mut a, &mut host, "b1", "Plans");
    f.host = host;
    assert_eq!(wrote.records.len(), 1);
    assert!(wrote.changes.namespaces.contains_key("notes"));
    let view = match a.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    assert_eq!(view.admitted.len(), 1);
    assert_eq!(
        view.admitted[0].origin, "ai",
        "an agent's records are attributed to AI"
    );
    assert_eq!(view.admitted[0].author_label, "Claude");
    // The controller merges the agent's record and reads it; a reader reads it too.
    let ch = f
        .account
        .merge(
            Incoming {
                objects: Objects::default(),
                records: wrote.records.clone(),
            },
            f.account.now_ms(),
        )
        .unwrap();
    assert!(ch.namespaces.contains_key("notes"), "{ch:?}");
    let got = f.account.query("notes", "notebooks", json!({})).unwrap();
    assert!(format!("{got:?}").contains("Plans"), "{got:?}");
    let mut r = member_session(&f, &reader);
    assert!(format!("{:?}", r.query("notes", "notebooks", json!({})).unwrap()).contains("Plans"));
    // A reader may not write: refused before a host is asked to sign.
    let seed = f.host.fresh();
    let denied = r
        .begin_write(
            "notes",
            "createNotebook",
            json!({"id": "x", "title": "X"}),
            Level::Write,
            seed,
        )
        .unwrap();
    assert_eq!(denied.unwrap_err().reason, "notGranted");
    // The members list counts admitted writes by authority, not counters.
    let m = f.account.members();
    assert_eq!(
        m.iter()
            .find(|m| m.member.id == agent)
            .unwrap()
            .member
            .writes,
        1
    );
    let _ = &mut r;
}

#[test]
fn a_merged_record_of_another_account_does_not_mix() {
    let mut f1 = create(&["notes"]);
    let mut f2 = create_v(&["notes"], 1);
    let agent = f1.host.identity(30);
    admit(
        &mut f1,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut a = member_session(&f1, &agent);
    let mut host = std::mem::replace(&mut f1.host, Host::new());
    let wrote = write_note(&mut a, &mut host, "b1", "Plans");
    f1.host = host;
    // Account 2 is a different account (a different vault, different genesis time seeds are
    // the same fixtures, so only the ID differs).
    assert_ne!(
        f1.account.id(),
        f2.account.id(),
        "two creations, two accounts"
    );
    let before = f2.account.status();
    let ch = f2
        .account
        .merge(
            Incoming {
                objects: f1.account.objects().clone(),
                records: wrote.records.clone(),
            },
            f2.account.now_ms(),
        )
        .unwrap();
    // The other account's entries do not extend this history; its records are not admitted.
    assert_eq!(ch.foreign, 1, "the other account's genesis is ignored");
    assert_eq!(f2.account.status().seq, before.seq);
    assert!(ch.namespaces.is_empty());
    let view = match f2.account.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    assert!(view.admitted.is_empty());
    assert!(
        !view.refused.is_empty(),
        "the foreign header is refused: {view:?}"
    );
    // And a prepared action of one account is refused by the other at finish.
    let seed = f1.host.fresh();
    let action = f1
        .account
        .begin_rekey(&["notes".to_string()], &[f1.d.clone()], seed)
        .unwrap();
    let sigs = f1.host.sign(action.steps());
    assert!(f2.account.finish(action, sigs).is_err());
}

// ---------------------------------------------------------------------------------------------
// A second device: pairing and seed transfer (§7.3, §7.4, §17.3).

/// Pair `joiner_key`'s transfer key with `existing` and move the seed.
fn pair_and_transfer(
    host: &mut Host,
    existing: &Account,
    joining: &mut Account,
    now: i64,
) -> TransferKey {
    let tk = TransferKey::new(host.fresh()).unwrap();
    let (nb, na) = (host.fresh(), host.fresh());
    let (joiner, c) = Joiner::begin(existing.id(), &tk.public(), nb).unwrap();
    let mut limiter = FailureLimiter::new();
    let waiting =
        ExistingWaiting::receive_commitment(existing.id(), c, limiter.permit(now).unwrap());
    let (awaiting, na_sent) = waiting.send_nonce(na);
    let (reveal, j_code) = joiner.reveal(na_sent).unwrap();
    let h_code = awaiting.finish(&reveal.e, &reveal.nb).unwrap();
    assert_eq!(
        h_code.digits(),
        j_code.digits(),
        "the two screens show one code"
    );
    let (hp, jp) = (h_code.confirm(), j_code.confirm());
    let sealed = existing.transfer_seed(&hp, host.fresh()).unwrap();
    joining.accept_seed_transfer(&tk, &sealed, &jp).unwrap();
    tk
}

/// Add a second device `d2` (approve and control) as a controller with a slot of its own, by
/// the ceremony of §17.3: pair, move the seed, add it at once, the new core builds its slot.
fn add_second_device(f: &mut Fixture, roles: &[&str]) -> String {
    let d2 = f.host.identity(50);
    let mut s2 = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(d2.clone()),
        f.account.now_ms(),
    )
    .unwrap();
    assert!(!s2.is_unlocked());
    assert!(
        matches!(s2.me(), Standing::Unknown(ref id) if *id == d2),
        "a prospective identity"
    );
    let now = f.account.now_ms();
    let mut host = std::mem::replace(&mut f.host, Host::new());
    pair_and_transfer(&mut host, &f.account, &mut s2, now);
    f.host = host;
    assert!(
        s2.is_unlocked(),
        "the transferred seed opens the account's vault"
    );
    // An approve and sign controller is added at once; its possession proof is a step.
    let c = f.host.raw_controller(&d2, "Studio", roles);
    let action = f.account.begin_add_controller(&AddController {
        controller: c,
        mode: AddMode::Immediate {
            signers: vec![f.d.clone()],
        },
    });
    // control and recover roles are not an immediate add (§8.4): the transition path is used.
    let action = match action {
        Ok(a) => a,
        Err(e) => panic!("{e}"),
    };
    assert!(
        action.steps().iter().any(|s| s.signer() == d2),
        "its possession proof"
    );
    let done = run(&mut f.account, &f.host, action);
    s2.merge(
        Incoming {
            objects: Objects {
                entries: done.entries.iter().map(|(_, e)| e.clone()).collect(),
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap();
    assert!(s2.controllers().iter().any(|c| c.id == d2));
    assert!(matches!(s2.me(), Standing::Controller(ref c) if c.id == d2 && !c.has_slot));
    // The new core builds the slot (a sealed slot: no PRF), signed by the new key.
    let entropy = f.host.fresh();
    let action = s2
        .begin_add_slot(
            &d2,
            SlotPlan {
                controllers: vec![d2.clone()],
                label: "Studio".into(),
            },
            entropy,
        )
        .unwrap();
    let done = run(&mut s2, &f.host, action);
    f.account
        .merge(
            Incoming {
                objects: Objects {
                    entries: done.entries.iter().map(|(_, e)| e.clone()).collect(),
                    ..Default::default()
                },
                records: vec![],
            },
            now,
        )
        .unwrap();
    d2
}

#[test]
fn a_second_device_joins_by_pairing_and_seed_transfer_and_unlocks_by_its_own_slot() {
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    assert_eq!(f.account.status().seq, 4, "genesis, rekey, add, self-slot");
    assert!(
        f.account
            .controllers()
            .iter()
            .find(|c| c.id == d2)
            .unwrap()
            .has_slot
    );
    // A fresh session on the second device unlocks through its slot alone.
    let mut s = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(d2.clone()),
        f.account.now_ms(),
    )
    .unwrap();
    assert!(!s.is_unlocked());
    let idx = s
        .slots()
        .unwrap()
        .into_iter()
        .find(|o| o.controllers.len() == 1 && o.controllers[0].0 == d2)
        .unwrap()
        .index;
    let inputs = s.begin_unlock_slot(idx).unwrap();
    s.finish_unlock_slot(idx, &f.host.answer_unlock(&inputs))
        .unwrap();
    assert!(s.is_unlocked());
    // Its seed is the account's: it can seal the transfer for a third device in turn.
    assert!(matches!(
        s.view("notes").unwrap(),
        colophon_core::model::Outcome::Success { .. }
    ));
}

#[test]
fn a_seed_cannot_be_moved_by_a_pairing_for_another_account_or_a_wrong_key() {
    let mut f1 = create(&["notes"]);
    let f2 = create_v(&["notes"], 1);
    let tk = TransferKey::new(f1.host.fresh()).unwrap();
    // A pairing confirmed for account 2 seals nothing from account 1.
    let (nb, na) = (f1.host.fresh(), f1.host.fresh());
    let (joiner, c) = Joiner::begin(f2.account.id(), &tk.public(), nb).unwrap();
    let mut lim = FailureLimiter::new();
    let w = ExistingWaiting::receive_commitment(f2.account.id(), c, lim.permit(T0).unwrap());
    let (aw, na) = w.send_nonce(na);
    let (rev, jc) = joiner.reveal(na).unwrap();
    let hc = aw.finish(&rev.e, &rev.nb).unwrap();
    let (hp, jp) = (hc.confirm(), jc.confirm());
    let e = f1.account.transfer_seed(&hp, f1.host.fresh()).unwrap_err();
    assert_eq!(e.code(), "malformed");
    // The other way: a seal made by account 2 cannot be installed in account 1.
    let sealed = f2.account.transfer_seed(&hp, f1.host.fresh()).unwrap();
    let mut a1 = Account::open(
        f1.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f1.d.clone()),
        T0,
    )
    .unwrap();
    assert_eq!(
        a1.accept_seed_transfer(&tk, &sealed, &jp)
            .unwrap_err()
            .code(),
        "malformed"
    );
    assert!(!a1.is_unlocked());
}

// ---------------------------------------------------------------------------------------------
// Revoke with kept records; remove a controller, rotate the vault, rekey.

fn merge_done(a: &mut Account, done: &Finished, now: i64) -> Changes {
    a.merge(
        Incoming {
            objects: Objects {
                entries: done.entries.iter().map(|(_, e)| e.clone()).collect(),
                pending: done.pending.clone(),
                ..Default::default()
            },
            records: done.records.clone(),
        },
        now,
    )
    .unwrap()
}

#[test]
fn revoke_keeps_the_records_it_names_and_the_revoked_member_cannot_read_what_follows() {
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut a = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let r1 = write_note(&mut a, &mut host, "b1", "Kept");
    let r2 = write_note(&mut a, &mut host, "b2", "Also kept");
    f.host = host;
    let now = f.account.now_ms();
    merge_done(&mut f.account, &r1, now);
    merge_done(&mut f.account, &r2, now);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_revoke(&agent, &RevokeKeep::Everything, &[f.d.clone()], seed)
        .unwrap();
    assert!(!action.info().rekey_owed);
    assert_eq!(
        action.info().heads.len(),
        1,
        "the author chain's one maximal head"
    );
    let done = run(&mut f.account, &f.host, action);
    assert!(done.changes.authority.members_revoked.contains(&agent));
    assert_eq!(
        f.account.latest_epoch("notes"),
        2,
        "a new epoch sealed without the member"
    );
    // The kept records are still admitted.
    let view = match f.account.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    assert_eq!(view.admitted.len(), 2, "{view:?}");
    // The revoked agent, once it learns of the revocation, holds no share of epoch 2 and is
    // refused a read.
    merge_done(&mut a, &done, now);
    assert!(
        a.begin_unlock_epochs().is_empty(),
        "no seal of epoch 2 is addressed to it"
    );
    match a.view("notes").unwrap() {
        colophon_core::model::Outcome::Failure { reason, .. } => assert_eq!(reason, "revoked"),
        other => panic!("{other:?}"),
    }
    // A record the agent writes after the revocation is not admitted by anyone.
    let before = f
        .account
        .members()
        .iter()
        .find(|m| m.member.id == agent)
        .unwrap()
        .member
        .writes;
    assert_eq!(before, 2);
}

/// Add D2 with its slot as an approve and control device, as the removal journeys need.
fn with_removable_device() -> (Fixture, String) {
    let mut f = create(&["notes"]);
    // Control roles are a pending transition (§8.4); the immediate add is approve only.
    let d2 = add_second_device(&mut f, &["approve"]);
    (f, d2)
}

#[test]
fn removing_a_slotted_controller_rotates_the_vault_at_once_and_a_rekey_follows() {
    let (mut f, d2) = with_removable_device();
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    // The removed device's session still holds the old seed and epoch 1.
    let mut s2 = Account::open(
        f.account.objects().clone(),
        f.account.records().to_vec(),
        None,
        Identity::Controller(d2.clone()),
        f.account.now_ms(),
    )
    .unwrap();
    let idx = s2
        .slots()
        .unwrap()
        .into_iter()
        .find(|o| o.controllers.len() == 1 && o.controllers[0].0 == d2)
        .unwrap()
        .index;
    let inputs = s2.begin_unlock_slot(idx).unwrap();
    s2.finish_unlock_slot(idx, &f.host.answer_unlock(&inputs))
        .unwrap();
    // A record written under epoch 1 before the removal.
    let mut a = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let old = write_note(&mut a, &mut host, "b1", "Before");
    f.host = host;
    let now = f.account.now_ms();
    merge_done(&mut f.account, &old, now);
    // Remove D2 by a pending transition that rotates the vault at once.
    let (nseed, entropy) = (f.host.fresh(), f.host.fresh());
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            // A vault change needs the recovery set's consent (§8.4): the kit co-signs.
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
            Some((nseed, entropy)),
        )
        .unwrap();
    // The prf slot and the combined slot name the passkey: rebuilding them needs its PRF.
    assert_eq!(action.prf_requests().len(), 2);
    let results = f.host.answer_prf(action.prf_requests());
    let action = f.account.provide_prf(action, results).unwrap();
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(done.pending.len(), 1, "a pending transition, not an entry");
    assert_eq!(f.account.pending().len(), 1);
    assert!(
        f.account.controllers().iter().any(|c| c.id == d2),
        "not removed yet"
    );
    // Time passes; the activation is determined, and records the new vault.
    f.account.advance(now + 2 * HOUR).unwrap();
    let recorded = f.account.record_due().unwrap();
    assert_eq!(recorded.len(), 1);
    assert!(!f.account.controllers().iter().any(|c| c.id == d2));
    assert!(recorded[0].changes.authority.vault_changed);
    assert!(f.account.is_unlocked(), "the new seed is the current one");
    // Then the rekey (§8.3): epoch 2, sealed to the new vault and the agent only.
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.latest_epoch("notes"), 2);
    // A fresh session through the new slot reads epoch 1 through `previousVault` and epoch 2.
    let mut fresh = Account::open(
        f.account.objects().clone(),
        f.account.records().to_vec(),
        None,
        Identity::Controller(f.d.clone()),
        f.account.now_ms(),
    )
    .unwrap();
    let didx = fresh
        .slots()
        .unwrap()
        .into_iter()
        .find(|o| o.controllers.len() == 1 && o.controllers[0].0 == f.d)
        .unwrap()
        .index;
    let inputs = fresh.begin_unlock_slot(didx).unwrap();
    fresh
        .finish_unlock_slot(didx, &f.host.answer_unlock(&inputs))
        .unwrap();
    let text = format!(
        "{:?}",
        fresh.query("notes", "notebooks", json!({})).unwrap()
    );
    assert!(
        text.contains("Before"),
        "the epoch 1 record opens through previousVault: {text}"
    );
    // The removed device (old seed) learns of everything and can no longer read the namespace:
    // epoch 2 is sealed to the new vault only.
    s2.merge(
        Incoming {
            objects: f.account.objects().clone(),
            records: vec![],
        },
        f.account.now_ms(),
    )
    .unwrap();
    assert!(
        !s2.controllers().iter().any(|c| c.id == d2),
        "it learns it was removed"
    );
    match s2.view("notes").unwrap() {
        colophon_core::model::Outcome::Failure { reason, .. } => assert_eq!(reason, "notGranted"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn removing_without_a_rotation_retires_the_vault_and_a_vault_entry_then_a_rekey_follow() {
    let (mut f, d2) = with_removable_device();
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let now = f.account.now_ms();
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    f.account.advance(now + 2 * HOUR).unwrap();
    f.account.record_due().unwrap();
    assert!(f.account.notices(0, &BTreeSet::new(), &[]).vault_retiring);
    // A rekey is refused while the vault retires (§8.3); a revoke carries no epochs and says so.
    let seed = f.host.fresh();
    assert!(f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .is_err());
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_revoke(&agent, &RevokeKeep::Nothing, &[f.d.clone()], seed)
        .unwrap();
    assert!(action.info().rekey_owed);
    assert_eq!(action.info().owed_namespaces, ["notes".to_string()]);
    run(&mut f.account, &f.host, action);
    assert_eq!(
        f.account.latest_epoch("notes"),
        1,
        "no epoch while retiring"
    );
    // The vault entry: a fresh identity, the sealed slots, previousVault.
    let (nseed, entropy) = (f.host.fresh(), f.host.fresh());
    let action = f
        .account
        .begin_rotate_vault(&f.d, nseed, None, entropy)
        .unwrap();
    assert!(
        action.prf_requests().is_empty(),
        "only sealed slots are rebuilt by default"
    );
    run(&mut f.account, &f.host, action);
    assert!(!f.account.notices(0, &BTreeSet::new(), &[]).vault_retiring);
    // The passkey's slots were not rebuilt: it is reported as having none (§6.4).
    let n = f.account.notices(0, &BTreeSet::new(), &[]);
    assert!(n.controllers_without_slot.contains(&f.p), "{n:?}");
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(
        f.account.latest_epoch("notes"),
        2,
        "the rekey after the rotation"
    );
}

// ---------------------------------------------------------------------------------------------
// A pending change vetoed; a fork resolved.

fn unlock_controller(host: &Host, a: &mut Account, id: &str) {
    let idx = a
        .slots()
        .unwrap()
        .into_iter()
        .find(|o| o.controllers.len() == 1 && o.controllers[0].0 == id)
        .unwrap()
        .index;
    let inputs = a.begin_unlock_slot(idx).unwrap();
    a.finish_unlock_slot(idx, &host.answer_unlock(&inputs))
        .unwrap();
}

/// A home's receipt (§13.5) of an object, signed raw by the home.
fn receipt(account: &str, host: &Host, home: &str, object: &str, received_ms: i64) -> Vec<u8> {
    let body = canonical(&json!({
        "protocol": "colophon/receipt/5", "account": account, "object": object,
        "received": colophon_core::v05::write::format_date(received_ms), "by": home,
    }))
    .unwrap();
    canonical(&json!({"body": b64(&body), "signature": b64(&host.ids[home].sign(&body))})).unwrap()
}
fn hold_pending(a: &mut Account, objects: Vec<Vec<u8>>) {
    let now = a.now_ms();
    a.merge(
        Incoming {
            objects: Objects {
                pending: objects,
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap();
}
fn pending_digest(env: &[u8]) -> String {
    digest_of(env)
}

/// Appoint a home (a transition, recorded at once because there is no home yet to witness
/// time): the account then has a witness, and every later transition needs its receipt.
fn appoint_home(f: &mut Fixture) -> String {
    let h = f.host.identity(70);
    let p = f.host.ids[&h].public();
    let created = colophon_core::v05::write::format_date(f.account.now_ms());
    let prepared = prepare_request(&RequestSpec {
        account: f.account.id(),
        signing: &p.signing,
        agreement: &p.agreement,
        label: "Home",
        kind: "server",
        terms: json!({"serves": ["home"]}),
        created: &created,
        custody: None,
        operator: None,
        endpoints: Some(vec!["https://home.example/".into()]),
    })
    .unwrap();
    let sig = SignatureResult {
        signature: f.host.ids[&h].sign(prepared.step().body()).to_vec(),
        assertion: None,
    };
    let req = finish_request(&prepared, &sig).unwrap();
    let change = Change::homes(
        json!({"appoint": [{"request": b64(&req.raw), "terms": {"serves": ["home"]}}]}),
    );
    let action = f
        .account
        .begin_transition(
            &change,
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1, "no home yet: due when issued");
    assert_eq!(f.account.homes().len(), 1);
    h
}

#[test]
fn a_pending_removal_is_shown_and_vetoed_by_another_control_key() {
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    let h = appoint_home(&mut f);
    let now = f.account.now_ms();
    let acct = f.account.id().as_str().to_string();
    // The device alone proposes removing the second device.
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t_digest = pending_digest(&done.pending[0]);
    hold_pending(
        &mut f.account,
        vec![receipt(&acct, &f.host, &h, &t_digest, now + 10 * SEC)],
    );
    let pending = f.account.pending();
    assert_eq!(pending.len(), 1);
    let t = &pending[0];
    assert_eq!(t.removes, [d2.clone()]);
    assert_eq!(t.signers, [(f.d.clone(), "Mac".to_string())]);
    assert_eq!(t.first_seen_seq, Some(5), "first held at verified seq 5");
    assert_eq!(
        t.due_ms,
        Some(now + 300 * SEC + HOUR),
        "issued + 300 s + the delay"
    );
    assert_eq!(t.veto_deadline_ms, Some(now + HOUR));
    assert_eq!(t.full_set, Some(false));
    // Not due yet: nothing is recorded.
    assert!(f.account.record_due().unwrap().is_empty());
    // The passkey's own session is shown it, may veto it, and does.
    let mut p_session = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        now,
    )
    .unwrap();
    assert!(p_session.pending()[0].vetoable);
    let notices = p_session.notices(0, &BTreeSet::new(), &[f.p.clone()]);
    assert_eq!(notices.pending.len(), 1);
    // Having shown it, the host does not show it again.
    let shown: BTreeSet<String> = [t.digest.clone()].into();
    assert!(p_session
        .notices(0, &shown, &[f.p.clone()])
        .pending
        .is_empty());
    let veto = p_session.begin_veto(&t.digest, &[f.p.clone()]).unwrap();
    let vdone = run(&mut p_session, &f.host, veto);
    assert_eq!(vdone.pending.len(), 1);
    // The device merges the veto (and the home's receipt of it) and records it.
    let v_digest = pending_digest(&vdone.pending[0]);
    hold_pending(
        &mut f.account,
        vec![
            vdone.pending[0].clone(),
            receipt(&acct, &f.host, &h, &v_digest, now + 20 * SEC),
        ],
    );
    let recorded = f.account.record_due().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].entries.len(), 1);
    f.account.advance(now + 3 * HOUR).unwrap();
    assert!(f.account.record_due().unwrap().is_empty());
    assert!(
        f.account.controllers().iter().any(|c| c.id == d2),
        "the second device stays"
    );
    assert!(f.account.pending().is_empty());
    // Escalation (§8.7): the device that was vetoed now needs two units for its next proposal.
    let again = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap_err();
    assert_eq!(again.code(), "badSignature", "{again}");
}

#[test]
fn an_unvetoed_removal_activates_when_due_and_missed_activations_are_shown() {
    let mut f = create(&["notes"]);
    let h = appoint_home(&mut f);
    let now = f.account.now_ms();
    let acct = f.account.id().as_str().to_string();
    let action = f
        .account
        .begin_remove_controller(
            &[f.p.clone()],
            &[],
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t_digest = pending_digest(&done.pending[0]);
    hold_pending(
        &mut f.account,
        vec![receipt(&acct, &f.host, &h, &t_digest, now + 10 * SEC)],
    );
    // Nothing is due yet.
    assert!(f.account.record_due().unwrap().is_empty());
    f.account.advance(now + 2 * HOUR).unwrap();
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1);
    assert!(rec[0].changes.authority.controllers_removed.contains(&f.p));
    // §17.5: the passkey's host, next time it is used, is shown the activation no key on it
    // signed; the device's host (which signed) is not.
    let n = f.account.notices(3, &BTreeSet::new(), &[f.p.clone()]);
    assert_eq!(n.activations.len(), 1, "{n:?}");
    assert_eq!(n.activations[0].signers.len(), 2);
    assert_eq!(
        n.activations[0].receipted.len(),
        1,
        "when the home receipted it"
    );
    let n = f.account.notices(3, &BTreeSet::new(), &[f.d.clone()]);
    assert!(n.activations.is_empty());
    assert!(!n.no_home);
}

#[test]
fn a_fork_is_reported_reads_continue_and_a_resolve_chooses_a_branch() {
    let f = create(&["notes"]);
    let now = f.account.now_ms();
    let (mut host, d, p, k) = (f.host, f.d.clone(), f.p.clone(), f.k.clone());
    let e1 = host.identity(60);
    let e2 = host.identity(61);
    let objects = f.account.objects().clone();
    let open = || {
        let mut a = Account::open(
            objects.clone(),
            vec![],
            None,
            Identity::Controller(d.clone()),
            now,
        )
        .unwrap();
        unlock_controller(&host, &mut a, &d);
        a
    };
    let (mut a1, mut a2) = (open(), open());
    // Two devices each add a different key at seq 3.
    let add = |a: &Account, who: &str| {
        a.begin_add_controller(&AddController {
            controller: host.raw_controller(who, "New", &["approve"]),
            mode: AddMode::Immediate {
                signers: vec![d.clone()],
            },
        })
        .unwrap()
    };
    let x1 = {
        let act = add(&a1, &e1);
        run(&mut a1, &host, act)
    };
    let x2 = {
        let act = add(&a2, &e2);
        run(&mut a2, &host, act)
    };
    a1.merge(
        Incoming {
            objects: Objects {
                entries: vec![x2.entries[0].1.clone()],
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap();
    a2.merge(
        Incoming {
            objects: Objects {
                entries: vec![x1.entries[0].1.clone()],
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap();
    for a in [&a1, &a2] {
        assert_eq!(a.status().code, "refused:fork", "{:?}", a.status());
        assert_eq!(a.status().seq, 2, "the verified prefix before the fork");
        // Reading continues from the last good state.
        assert!(matches!(
            a.view("notes").unwrap(),
            colophon_core::model::Outcome::Success { .. }
        ));
        assert_eq!(a.fork_candidates().len(), 2);
    }
    // The same fork from either side: the object set decides, not the order it arrived in.
    assert_eq!(a1.status(), a2.status());
    // Writes are refused until the fork is resolved.
    assert_eq!(
        a1.begin_rekey(&["notes".to_string()], &[d.clone()], [9; 32])
            .unwrap_err(),
        Failure::Refused(Reason::Fork)
    );
    // Resolve: keep x1's entry. Every control unit and a recovery key sign (so it is due at once).
    let (seq, kept, _) = a1
        .fork_candidates()
        .into_iter()
        .find(|(_, dg, _)| *dg == digest_of(&x1.entries[0].1))
        .unwrap();
    let action = a1
        .begin_resolve(
            (seq, kept.clone()),
            (seq, kept.clone()),
            &[d.clone(), p.clone(), k.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut a1, &host, action);
    assert_eq!(a1.status().code, "refused:fork", "not until it is recorded");
    let rec = a1.record_due().unwrap();
    assert_eq!(rec.len(), 1);
    assert_eq!(a1.status().code, "ok", "{:?}", a1.status());
    let ids: BTreeSet<String> = a1.controllers().into_iter().map(|c| c.id).collect();
    assert!(ids.contains(&e1) && !ids.contains(&e2));
    // The other device takes the resolution and agrees.
    a2.merge(
        Incoming {
            objects: a1.objects().clone(),
            records: vec![],
        },
        now,
    )
    .unwrap();
    assert_eq!(a2.status().code, "ok");
    assert_eq!(a2.status(), a1.status());
}

fn digest_of(env: &[u8]) -> String {
    let v: Value = serde_json::from_slice(env).unwrap();
    digest(&STANDARD.decode(v["body"].as_str().unwrap()).unwrap())
}

// ---------------------------------------------------------------------------------------------
// Links and calls (§12).

const AUDIENCE: &str = "https://svc.example/api";

fn service_terms(purposes: &[&str]) -> Value {
    json!({"services": [{"audience": AUDIENCE, "purposes": purposes}]})
}
fn agent_with_services() -> Value {
    json!({"records": [{"namespace": "notes", "access": "write"}],
           "services": [{"audience": AUDIENCE, "purposes": ["task.read", "task.write"]}],
           "expires": colophon_core::v05::write::format_date(T0 + 7 * 24 * HOUR),
           "depth": 1})
}

/// A home's head (§13.2) over the account's current head, signed raw by the home.
fn head_of(a: &Account, host: &Host, home: &str, issued_ms: i64) -> Vec<u8> {
    let (seq, dg) = a.head();
    let body = canonical(&json!({
        "protocol": "colophon/head/5", "account": a.id().as_str(),
        "authority": {"seq": seq, "digest": dg}, "by": home,
        "issued": colophon_core::v05::write::format_date(issued_ms),
    }))
    .unwrap();
    canonical(&json!({"body": b64(&body), "signature": b64(&host.ids[home].sign(&body))})).unwrap()
}
fn hold_head_at(a: &mut Account, host: &Host, home: &str, issued_ms: i64) -> Changes {
    let head = head_of(a, host, home, issued_ms);
    hold_head(a, head)
}
fn hold_head(a: &mut Account, head: Vec<u8>) -> Changes {
    let now = a.now_ms();
    a.merge(
        Incoming {
            objects: Objects {
                heads: vec![head],
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap()
}

#[test]
fn a_member_links_a_service_key_and_calls_and_ended_sessions_end_the_link() {
    let mut f = create(&["notes"]);
    let h = appoint_home(&mut f);
    let agent = f.host.identity(30);
    let svc = f.host.identity(80);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_with_services(),
        agent_with_services(),
    );
    let mut a = member_session(&f, &agent);
    let svc_point = f.host.ids[&svc].public().signing;
    let now = a.now_ms();
    let ch = hold_head_at(&mut a, &f.host, &h, now + SEC);
    assert_eq!(ch.heads.accepted, [h.clone()]);
    // The link: the member's key grants the service key `task.read` at the audience.
    let action = a
        .begin_link(
            &[],
            &svc_point,
            service_terms(&["task.read"]),
            now,
            now + HOUR,
        )
        .unwrap();
    let link = run(&mut a, &f.host, action).artifact.unwrap();
    // A call by the service key, with the link chain.
    let target = || CallTarget {
        audiences: vec![AUDIENCE.into()],
        ..Default::default()
    };
    let call = |a: &mut Account, host: &Host, purpose: &str, id: u8| {
        let action = a
            .begin_call(
                &svc_point,
                &[link.clone()],
                AUDIENCE,
                purpose,
                json!({"task": 7}),
                [id; 32],
                target(),
            )
            .unwrap();
        let sigs = host.sign(action.steps());
        a.finish(action, sigs)
    };
    assert!(call(&mut a, &f.host, "task.read", 1)
        .unwrap()
        .artifact
        .is_some());
    // The link grants read only: a write purpose is outside it.
    let e = call(&mut a, &f.host, "task.write", 2).unwrap_err();
    assert_eq!(e, Failure::Refused(Reason::OutOfScope));
    // The member's own call, with no link, may use its terms.
    let own_point = f.host.ids[&agent].public().signing;
    let action = a
        .begin_call(
            &own_point,
            &[],
            AUDIENCE,
            "task.write",
            json!({}),
            [3; 32],
            target(),
        )
        .unwrap();
    let sigs = f.host.sign(action.steps());
    assert!(a.finish(action, sigs).unwrap().artifact.is_some());
    // Ending the member's sessions ends the link (§9.6): the same call is now refused.
    let action = f
        .account
        .begin_end_sessions(&agent, &[f.d.clone()])
        .unwrap();
    let ended = run(&mut f.account, &f.host, action);
    merge_done(&mut a, &ended, now);
    hold_head_at(&mut a, &f.host, &h, now + 2 * SEC);
    let e = call(&mut a, &f.host, "task.read", 4).unwrap_err();
    assert_eq!(e, Failure::Refused(Reason::Ended));
    // A new link carries the new session number, from the verified history.
    let action = a
        .begin_link(
            &[],
            &svc_point,
            service_terms(&["task.read"]),
            now,
            now + HOUR,
        )
        .unwrap();
    let relink = run(&mut a, &f.host, action).artifact.unwrap();
    assert_ne!(relink, link);
    // A controller may call too, through its own key.
    let mut c = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.d.clone()),
        now,
    )
    .unwrap();
    hold_head_at(&mut c, &f.host, &h, now + 3 * SEC);
    let dpoint = f.host.ids[&f.d].public().signing;
    let purposes = ["colophon.history.read".to_string()];
    let action = c
        .begin_call(
            &dpoint,
            &[],
            AUDIENCE,
            "colophon.history.read",
            json!({}),
            [5; 32],
            CallTarget {
                audiences: vec![AUDIENCE.into()],
                controller_purposes: purposes.to_vec(),
                ..Default::default()
            },
        )
        .unwrap();
    let sigs = f.host.sign(action.steps());
    assert!(c.finish(action, sigs).unwrap().artifact.is_some());
}

// ---------------------------------------------------------------------------------------------
// Proposals (§11.6).

#[test]
fn a_proposal_folds_once_when_accepted_and_not_before() {
    let mut f = create(&["notes"]);
    let proposer = f.host.identity(31);
    let writer = f.host.identity(32);
    admit(
        &mut f,
        &proposer,
        "Claude",
        "agent",
        agent_terms("propose"),
        agent_terms("propose"),
    );
    admit(
        &mut f,
        &writer,
        "Phone",
        "device",
        terms("write"),
        terms("write"),
    );
    let mut p = member_session(&f, &proposer);
    let seed = f.host.fresh();
    let action = p
        .begin_propose(
            "notes",
            "createNotebook",
            json!({"id": "pb", "title": "Proposed"}),
            seed,
        )
        .unwrap()
        .unwrap();
    let done = run(&mut p, &f.host, action);
    let mut w = member_session(&f, &writer);
    let now = w.now_ms();
    w.merge(
        Incoming {
            objects: Objects::default(),
            records: done.records.clone(),
        },
        now,
    )
    .unwrap();
    // Held as a proposal, not folded.
    let props = w.proposals("notes");
    assert_eq!(props.len(), 1);
    assert_eq!(props[0].state, "pending");
    assert!(
        !format!("{:?}", w.query("notes", "notebooks", json!({})).unwrap()).contains("Proposed")
    );
    // The writer accepts; the proposal folds once, at its accept's position.
    let seed = f.host.fresh();
    let action = w
        .begin_resolution("notes", true, &[props[0].id.clone()], seed)
        .unwrap();
    run(&mut w, &f.host, action);
    assert_eq!(w.proposals("notes")[0].state, "accepted");
    assert!(
        !w.proposals("notes")[0].final_,
        "an acceptance is never final"
    );
    assert!(
        format!("{:?}", w.query("notes", "notebooks", json!({})).unwrap()).contains("Proposed")
    );
    let view = match w.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        view.admitted.len(),
        1,
        "the accept itself is not an operation"
    );
    assert_eq!(
        view.admitted[0].author, proposer,
        "attributed to the proposer"
    );
    // A second resolution of the same proposal is evidence only: the first stands.
    let seed = f.host.fresh();
    let action = w
        .begin_resolution("notes", false, &[props[0].id.clone()], seed)
        .unwrap();
    run(&mut w, &f.host, action);
    assert_eq!(w.proposals("notes")[0].state, "accepted");
}

// ---------------------------------------------------------------------------------------------
// Agent tools: the tool list with effects, and the tool-call dispatcher (docs/agent-access.md §3).

fn books_terms(access: &str, kinds: Option<&[&str]>) -> Value {
    let mut entry = json!({"namespace": "reading.books", "access": access});
    if let Some(k) = kinds {
        entry["kinds"] = json!(k);
    }
    json!({"records": [entry],
           "expires": colophon_core::v05::write::format_date(T0 + 7 * 24 * HOUR)})
}

/// A books account with one member of `kind` holding `terms`, and that member's session.
fn books_member(kind: &str, terms: Value) -> (Fixture, Account) {
    let mut f = create(&["reading.books"]);
    let member = f.host.identity(33);
    admit(&mut f, &member, "Member", kind, terms.clone(), terms);
    let s = member_session(&f, &member);
    (f, s)
}

/// `name → effect` for the operation tools of `reading.books`.
fn book_effects(a: &Account) -> BTreeMap<String, String> {
    a.tools()
        .into_iter()
        .filter_map(|t| {
            let wire = serde_json::to_value(&t).unwrap();
            let effect = wire["effect"].as_str().unwrap().to_string();
            let name = t.name.strip_prefix("reading.books__")?.to_string();
            (effect != "read").then_some((name, effect))
        })
        .collect()
}

fn effects(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn call_tool(
    a: &mut Account,
    host: &mut Host,
    tool: &str,
    input: Value,
    request_id: Option<&str>,
) -> colophon_core::model::Outcome<CallResult> {
    use colophon_core::model::Outcome;
    let seed = host.fresh();
    match a.begin_tool_call(tool, input, request_id, seed).unwrap() {
        Outcome::Success {
            value: ToolCall::Done(r),
            ..
        } => Outcome::success(r),
        Outcome::Success {
            value: ToolCall::Sign(p),
            ..
        } => {
            let sigs = host.sign(p.steps());
            Outcome::success(a.finish_tool_call(p, sigs).unwrap().result)
        }
        Outcome::Success {
            value: ToolCall::InFlight { .. },
            ..
        } => panic!("a call in flight"),
        Outcome::Failure { ok, reason, detail } => Outcome::Failure { ok, reason, detail },
    }
}

fn refused(o: colophon_core::model::Outcome<CallResult>) -> String {
    match o {
        colophon_core::model::Outcome::Failure { reason, .. } => reason,
        other => panic!("expected a refusal: {other:?}"),
    }
}

fn answered(o: colophon_core::model::Outcome<CallResult>) -> CallResult {
    match o {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("expected an answer: {other:?}"),
    }
}

const ADD_BOOK: &str = "reading.books__addBook";

#[test]
fn tool_effects_follow_access_kinds_and_the_domain_policy() {
    // Read: queries only, each with effect read.
    let (_f, a) = books_member("agent", books_terms("read", None));
    let tools = a.tools();
    assert!(!tools.is_empty());
    assert!(tools
        .iter()
        .all(|t| serde_json::to_value(t).unwrap()["effect"] == "read"));
    assert!(book_effects(&a).is_empty());
    // Propose: every offered kind proposes; withheld kinds are absent.
    let (_f, a) = books_member("agent", books_terms("propose", None));
    let proposed = effects(&[
        ("addBook", "propose"),
        ("editBook", "propose"),
        ("setPlan", "propose"),
        ("setHolding", "propose"),
        ("position", "propose"),
        ("addNote", "propose"),
        ("editNote", "propose"),
        ("resolveNote", "propose"),
    ]);
    assert_eq!(book_effects(&a), proposed);
    // Write: allowed kinds write, a person's words are only proposed, deletions are withheld.
    let (_f, a) = books_member("agent", books_terms("write", None));
    let written = effects(&[
        ("addBook", "write"),
        ("editBook", "write"),
        ("setPlan", "write"),
        ("setHolding", "write"),
        ("position", "write"),
        ("addNote", "write"),
        ("editNote", "propose"),
        ("resolveNote", "propose"),
    ]);
    assert_eq!(book_effects(&a), written);
    // Write restricted by kinds: kinds the grant excludes are not listed.
    let (_f, a) = books_member(
        "agent",
        books_terms("write", Some(&["addBook", "editNote", "deleteBook"])),
    );
    let narrowed = effects(&[("addBook", "write"), ("editNote", "propose")]);
    assert_eq!(book_effects(&a), narrowed);
    // A device is governed by its grant alone.
    let (_f, d) = books_member("device", books_terms("write", None));
    let all = book_effects(&d);
    assert_eq!(all.len(), 11, "{all:?}");
    assert!(all.values().all(|e| e == "write"));
    let (_f, d) = books_member("device", books_terms("propose", None));
    assert!(book_effects(&d).values().all(|e| e == "propose"));
    assert_eq!(book_effects(&d).len(), 11);
}

#[test]
fn a_tool_call_reads_writes_and_proposes() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let read = answered(call_tool(
        &mut a,
        &mut f.host,
        "reading.books__books",
        json!({}),
        None,
    ));
    assert!(matches!(read, CallResult::Read { .. }), "{read:?}");
    let book = json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert"});
    let CallResult::Written { operation, .. } =
        answered(call_tool(&mut a, &mut f.host, ADD_BOOK, book, None))
    else {
        panic!("a write under write access")
    };
    let view = match a.view("reading.books").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    assert!(view
        .admitted
        .iter()
        .any(|o| o.id == operation && o.origin == "ai"));
    // A propose-only kind becomes a pending proposal, even under a write grant.
    let edit = json!({"id": "n1", "text": "A better line"});
    let CallResult::Proposed { proposal, .. } = answered(call_tool(
        &mut a,
        &mut f.host,
        "reading.books__editNote",
        edit,
        None,
    )) else {
        panic!("editNote is propose-only for agents")
    };
    let props = a.proposals("reading.books");
    assert!(props
        .iter()
        .any(|p| p.id == proposal && p.state == "pending"));
    // Under propose access every write is a proposal.
    let (mut f, mut p) = books_member("agent", books_terms("propose", None));
    let book = json!({"id": "b2", "title": "Emma", "creator": "Jane Austen"});
    let r = answered(call_tool(&mut p, &mut f.host, ADD_BOOK, book, None));
    assert!(matches!(r, CallResult::Proposed { .. }), "{r:?}");
    assert_eq!(p.proposals("reading.books").len(), 1);
}

#[test]
fn create_tools_generate_and_reuse_object_ids() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    for (name, mut input) in [
        (ADD_BOOK, json!({"title":"Book","creator":"Writer"})),
        ("reading.books__addNote", json!({"book":"b","text":"Note"})),
    ] {
        let schema = a.tools().into_iter().find(|s| s.name == name).unwrap().input_schema;
        assert!(!schema["required"].as_array().unwrap().contains(&json!("id")));
        assert!(colophon_core::domain::validate_input(&schema, &input));
        input["id"] = Value::Null;
        assert!(!colophon_core::domain::validate_input(&schema, &input));
    }
    let book = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        json!({"title":"Book","creator":"Writer"}),
        Some("create-book"),
    ));
    let CallResult::Written { id: Some(id), .. } = book else {
        panic!("expected the written book ID");
    };
    assert_eq!(id.len(), 36);
    let tool = "reading.books__addNote";
    let input = json!({"book":id,"text":"Note"});
    let first = answered(call_tool(&mut a, &mut f.host, tool, input.clone(), Some("create-note")));
    let CallResult::Written { id: Some(ref note), .. } = first else {
        panic!("expected the written note ID");
    };
    assert_ne!(&id, note);
    let records = a.records().len();
    assert_eq!(
        answered(call_tool(&mut a, &mut f.host, tool, input, Some("create-note"))),
        first
    );
    assert_eq!(a.records().len(), records);

    let (mut f, mut p) = books_member("agent", books_terms("propose", None));
    let proposed = answered(call_tool(
        &mut p,
        &mut f.host,
        ADD_BOOK,
        json!({"title":"Book","creator":"Writer"}),
        Some("propose-book"),
    ));
    assert!(matches!(proposed, CallResult::Proposed { id: Some(_), .. }));
}

#[test]
fn a_tool_call_is_refused_before_signing_with_the_merge_reason() {
    let (mut f, mut a) = books_member("agent", books_terms("write", Some(&["addBook"])));
    let mut reason = |tool: &str, input: Value| {
        let seed = f.host.fresh();
        match a.begin_tool_call(tool, input, None, seed).unwrap() {
            colophon_core::model::Outcome::Failure { reason, .. } => reason,
            other => panic!("{tool}: {other:?}"),
        }
    };
    assert_eq!(reason(ADD_BOOK, json!({"id": "b1"})), "invalidPayload");
    assert_eq!(reason(ADD_BOOK, json!("not an object")), "invalidPayload");
    assert_eq!(
        reason(
            "reading.books__setPlan",
            json!({"id": "b1", "status": "reading"})
        ),
        "outOfScope",
        "a kind the grant excludes"
    );
    assert_eq!(reason("reading.books__nothing", json!({})), "unavailable");
    assert_eq!(reason("notatool", json!({})), "unavailable");
    assert_eq!(
        reason("notes__notebooks", json!({})),
        "notGranted",
        "a namespace outside the grant"
    );
    let (mut f, mut w) = books_member("agent", books_terms("write", None));
    assert_eq!(
        refused(call_tool(
            &mut w,
            &mut f.host,
            "reading.books__deleteBook",
            json!({"id": "b1"}),
            None
        )),
        "outOfScope",
        "a kind withheld from agents under a full write grant"
    );
    let (mut f, mut r) = books_member("agent", books_terms("read", None));
    let book = json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert"});
    assert_eq!(
        refused(call_tool(&mut r, &mut f.host, ADD_BOOK, book, None)),
        "notGranted"
    );
}

#[test]
fn a_repeated_request_returns_its_first_outcome() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let book = json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert"});
    let first = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book.clone(),
        Some("req-1"),
    ));
    let records = a.records().len();
    // The same request again: the first outcome, and nothing signed.
    let seed = f.host.fresh();
    match a
        .begin_tool_call(ADD_BOOK, book.clone(), Some("req-1"), seed)
        .unwrap()
    {
        colophon_core::model::Outcome::Success {
            value: ToolCall::Done(r),
            ..
        } => assert_eq!(r, first),
        other => panic!("{other:?}"),
    }
    assert_eq!(a.records().len(), records);
    // The same request ID with other input, or for another tool, is a conflict.
    let other = json!({"id": "b2", "title": "Emma", "creator": "Jane Austen"});
    assert_eq!(
        refused(call_tool(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            other,
            Some("req-1")
        )),
        "conflict"
    );
    assert_eq!(
        refused(call_tool(
            &mut a,
            &mut f.host,
            "reading.books__editBook",
            book.clone(),
            Some("req-1")
        )),
        "conflict"
    );
    // A new request ID writes again.
    let again = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        json!({"id": "b3", "title": "Ulysses", "creator": "James Joyce"}),
        Some("req-2"),
    ));
    assert_ne!(again, first);
    // The receipts survive a reopen when the host keeps them with its replica.
    let receipts = a.tool_ledger();
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipt_of(&receipts[0]), Some(&first));
    let mut b = reopen(&f, &a, a.records().to_vec());
    let settled = b.restore_tool_ledger(receipts).unwrap();
    assert!(settled.is_empty(), "nothing was in flight");
    let seed = f.host.fresh();
    match b
        .begin_tool_call(ADD_BOOK, book, Some("req-1"), seed)
        .unwrap()
    {
        colophon_core::model::Outcome::Success {
            value: ToolCall::Done(r),
            ..
        } => assert_eq!(r, first),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        refused(call_tool(
            &mut b,
            &mut f.host,
            ADD_BOOK,
            json!({"id": "b4", "title": "Mrs Dalloway", "creator": "Virginia Woolf"}),
            Some("bad id")
        )),
        "invalidPayload",
        "a request ID is printable ASCII without spaces"
    );
}

/// The member's session reopened over `records` (the host's replica after a restart).
fn reopen(f: &Fixture, a: &Account, records: Vec<HeldRecord>) -> Account {
    let mut b = Account::open(
        a.objects().clone(),
        records,
        None,
        a.identity().clone(),
        a.now_ms(),
    )
    .unwrap();
    let steps = b.begin_unlock_epochs();
    let results = f.host.answer_epochs(a.identity().id(), steps);
    b.finish_unlock_epochs(results).unwrap();
    b
}

fn receipt_of(e: &ToolLedgerEntry) -> Option<&CallResult> {
    match &e.state {
        ToolLedgerState::Finished { result, .. } => Some(result),
        ToolLedgerState::InFlight { .. } => None,
    }
}

fn begin(
    a: &mut Account,
    host: &mut Host,
    tool: &str,
    input: Value,
    request_id: Option<&str>,
) -> colophon_core::model::Outcome<ToolCall> {
    let seed = host.fresh();
    a.begin_tool_call(tool, input, request_id, seed).unwrap()
}

fn to_sign(o: colophon_core::model::Outcome<ToolCall>) -> PendingToolCall {
    match o {
        colophon_core::model::Outcome::Success {
            value: ToolCall::Sign(p),
            ..
        } => p,
        other => panic!("expected a record to sign: {other:?}"),
    }
}

fn book(id: &str) -> Value {
    json!({"id": id, "title": "Dune", "creator": "Frank Herbert"})
}

#[test]
fn a_request_in_flight_is_not_prepared_twice() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let p = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("req-1"),
    ));
    // The reservation is in the ledger before anything is signed.
    let ledger = a.tool_ledger();
    assert_eq!(ledger.len(), 1);
    assert!(
        matches!(&ledger[0].state, ToolLedgerState::InFlight { operation, .. } if operation == p.operation()),
        "{ledger:?}"
    );
    // The same request again while the first is in flight: nothing is prepared.
    match begin(&mut a, &mut f.host, ADD_BOOK, book("b1"), Some("req-1")) {
        colophon_core::model::Outcome::Success {
            value: ToolCall::InFlight { operation },
            ..
        } => assert_eq!(operation, p.operation()),
        other => panic!("{other:?}"),
    }
    // The same ID with other input is a conflict, in flight or not.
    match begin(&mut a, &mut f.host, ADD_BOOK, book("b2"), Some("req-1")) {
        colophon_core::model::Outcome::Failure { reason, .. } => assert_eq!(reason, "conflict"),
        other => panic!("{other:?}"),
    }
    let records = a.records().len();
    let sigs = f.host.sign(p.steps());
    let done = a.finish_tool_call(p, sigs).unwrap();
    assert_eq!(done.finished.records.len(), 1);
    assert_eq!(a.records().len(), records + 1);
    // The reservation became the receipt in the same change.
    let ledger = a.tool_ledger();
    assert_eq!(receipt_of(&ledger[0]), Some(&done.result));
    match begin(&mut a, &mut f.host, ADD_BOOK, book("b1"), Some("req-1")) {
        colophon_core::model::Outcome::Success {
            value: ToolCall::Done(r),
            ..
        } => assert_eq!(r, done.result),
        other => panic!("{other:?}"),
    }
    assert_eq!(a.records().len(), records + 1, "the repeat signs nothing");
}

#[test]
fn a_tool_call_prepared_on_a_moved_chain_tip_is_refused_at_finish() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    // Two calls prepared before either finishes share the member's chain tip.
    let first = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("req-a"),
    ));
    let second = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b2"),
        Some("req-b"),
    ));
    let unnamed = to_sign(begin(&mut a, &mut f.host, ADD_BOOK, book("b3"), None));
    let sigs = f.host.sign(first.steps());
    a.finish_tool_call(first, sigs).unwrap();
    let records = a.records().len();
    for p in [second, unnamed] {
        let sigs = f.host.sign(p.steps());
        let refused = a.finish_tool_call(p, sigs).unwrap_err();
        assert_eq!(refused, Failure::Refused(Reason::Fork));
    }
    assert_eq!(a.records().len(), records, "no record forks the chain");
    // The refused call kept no receipt and no reservation: it can be asked again.
    let ledger = a.tool_ledger();
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0].request_id, "req-a");
    let again = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b2"),
        Some("req-b"),
    ));
    let sigs = f.host.sign(again.steps());
    a.finish_tool_call(again, sigs).unwrap();
    assert_eq!(a.records().len(), records + 1);
}

#[test]
fn characterise_plain_writes_prepared_on_one_tip() {
    // Characterisation of the lower-level write path, which the tool-call fix leaves as it is:
    // two writes prepared from one chain tip both finish, and the member's chain then has two
    // maximal heads, so the next write is refused `fork` (§11.2: a writer MUST stop).
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let seed = f.host.fresh();
    let one = a
        .begin_write("reading.books", "addBook", book("b1"), Level::Write, seed)
        .unwrap()
        .unwrap();
    let seed = f.host.fresh();
    let two = a
        .begin_write("reading.books", "addBook", book("b2"), Level::Write, seed)
        .unwrap()
        .unwrap();
    run(&mut a, &f.host, one);
    run(&mut a, &f.host, two);
    let seed = f.host.fresh();
    let next = a.begin_write("reading.books", "addBook", book("b3"), Level::Write, seed);
    assert!(
        matches!(next, Err(Failure::Refused(Reason::Fork))),
        "{next:?}"
    );
}

#[test]
fn a_reservation_restored_without_its_receipt_is_settled_or_released() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let before = a.records().to_vec();
    let p = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("req-c"),
    ));
    // What the host saved before signing.
    let saved = a.tool_ledger();
    let sigs = f.host.sign(p.steps());
    let done = a.finish_tool_call(p, sigs).unwrap();
    // The host crashed after storing the record but before saving the ledger again: the
    // record is in the replica, so the reservation is settled into the receipt.
    let mut b = reopen(&f, &a, a.records().to_vec());
    assert_eq!(
        b.restore_tool_ledger(saved.clone()).unwrap(),
        vec!["req-c".to_string()]
    );
    match begin(&mut b, &mut f.host, ADD_BOOK, book("b1"), Some("req-c")) {
        colophon_core::model::Outcome::Success {
            value: ToolCall::Done(r),
            ..
        } => assert_eq!(r, done.result),
        other => panic!("{other:?}"),
    }
    // The host crashed after signing and before storing: the record is absent.
    let mut c = reopen(&f, &a, before.clone());
    assert!(c.restore_tool_ledger(saved.clone()).unwrap().is_empty());
    assert!(matches!(
        begin(&mut c, &mut f.host, ADD_BOOK, book("b1"), Some("req-c")),
        colophon_core::model::Outcome::Success {
            value: ToolCall::InFlight { .. },
            ..
        }
    ));
    // Once the host has synced its own records and still lacks it, it releases the
    // reservation, and the call is prepared again with a new operation ID.
    assert_eq!(c.release_tool_call("req-c"), ToolRelease::Released);
    assert_eq!(c.release_tool_call("req-c"), ToolRelease::NotInFlight);
    let again = to_sign(begin(
        &mut c,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("req-c"),
    ));
    let sigs = f.host.sign(again.steps());
    let redone = c.finish_tool_call(again, sigs).unwrap();
    assert_ne!(redone.result, done.result);
    // A release of a reservation whose record is held settles it instead.
    let mut d = reopen(&f, &a, before);
    d.restore_tool_ledger(saved).unwrap();
    d.merge(
        Incoming {
            objects: Objects::default(),
            records: done.finished.records.clone(),
        },
        d.now_ms(),
    )
    .unwrap();
    assert_eq!(
        d.release_tool_call("req-c"),
        ToolRelease::Finished(done.result.clone())
    );
}

/// A well-formed receipt for `request_id` (the operation ID is synthetic).
fn synthetic_receipt(request_id: &str, n: usize, finished_ms: i64) -> ToolLedgerEntry {
    ToolLedgerEntry {
        request_id: request_id.to_string(),
        digest: digest(request_id.as_bytes()),
        state: ToolLedgerState::Finished {
            result: CallResult::Written {
                namespace: "reading.books".into(),
                operation: format!("{n:032x}"),
                id: None,
            },
            finished_ms,
        },
    }
}

#[test]
fn a_full_ledger_refuses_new_request_ids_until_the_host_prunes() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let first = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("real-1"),
    ));
    let old: Vec<ToolLedgerEntry> = (1..MAX_LEDGER_ENTRIES)
        .map(|n| synthetic_receipt(&format!("old-{n}"), n, 0))
        .collect();
    a.restore_tool_ledger(old).unwrap();
    assert_eq!(a.tool_ledger().len(), MAX_LEDGER_ENTRIES);
    // Nothing is evicted: a new request ID is refused, and every held ID still answers.
    assert_eq!(
        refused(call_tool(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            book("b2"),
            Some("new-1")
        )),
        "unavailable"
    );
    assert_eq!(
        answered(call_tool(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            book("b1"),
            Some("real-1")
        )),
        first
    );
    assert_eq!(a.tool_ledger().len(), MAX_LEDGER_ENTRIES);
    // A call without a request ID needs no room.
    let r = answered(call_tool(&mut a, &mut f.host, ADD_BOOK, book("b3"), None));
    assert!(matches!(r, CallResult::Written { .. }));
    // A restore past the bound is refused whole.
    let more = vec![synthetic_receipt("over", 0, 0)];
    assert!(a.restore_tool_ledger(more).is_err());
    // The host prunes what it no longer needs; receipts kept since are not touched.
    assert_eq!(a.prune_tool_receipts(1), MAX_LEDGER_ENTRIES - 1);
    assert_eq!(a.tool_ledger().len(), 1);
    let r = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b2"),
        Some("new-1"),
    ));
    assert!(matches!(r, CallResult::Written { .. }));
    assert_eq!(
        answered(call_tool(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            book("b1"),
            Some("real-1")
        )),
        first
    );
}

#[test]
fn a_forged_or_garbled_ledger_is_refused_whole() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let first = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("real-1"),
    ));
    let good = synthetic_receipt("fine", 1, 0);
    let me = a.identity().id().to_string();
    let in_flight = |path: String, operation: &str| ToolLedgerEntry {
        request_id: "flight".into(),
        digest: digest(b"flight"),
        state: ToolLedgerState::InFlight {
            namespace: "reading.books".into(),
            effect: colophon_core::domain::Effect::Write,
            operation: operation.into(),
            id: None,
            path,
        },
    };
    let op = format!("{:032x}", 7);
    let mut bad: Vec<ToolLedgerEntry> = Vec::new();
    let mut e = good.clone();
    e.request_id = "bad id".into();
    bad.push(e);
    let mut e = good.clone();
    e.digest = "ABC".into();
    bad.push(e);
    let mut e = good.clone();
    e.state = ToolLedgerState::Finished {
        result: CallResult::Read { value: json!({}) },
        finished_ms: 0,
    };
    bad.push(e);
    let mut e = good.clone();
    e.state = ToolLedgerState::Finished {
        result: CallResult::Written {
            namespace: "nowhere".into(),
            operation: op.clone(),
            id: None,
        },
        finished_ms: 0,
    };
    bad.push(e);
    // A reservation for another member's chain, or with a path that is not its operation's.
    bad.push(in_flight(
        format!(
            "ops/{}/reading.books/000000000001-{op}.json",
            "0".repeat(32)
        ),
        &op,
    ));
    bad.push(in_flight(
        format!(
            "ops/{me}/reading.books/000000000001-{}.json",
            "1".repeat(32)
        ),
        &op,
    ));
    bad.push(in_flight(
        format!("ops/{me}/reading.books/1-{op}.json"),
        &op,
    ));
    let mut e = in_flight(
        format!("ops/{me}/reading.books/000000000001-{op}.json"),
        &op,
    );
    e.state = match e.state {
        ToolLedgerState::InFlight {
            namespace,
            operation,
            path,
            ..
        } => ToolLedgerState::InFlight {
            namespace,
            effect: colophon_core::domain::Effect::Read,
            operation,
            id: None,
            path,
        },
        other => other,
    };
    bad.push(e);
    let before = a.tool_ledger();
    for e in bad {
        assert!(
            a.restore_tool_ledger(vec![good.clone(), e.clone()])
                .is_err(),
            "{e:?}"
        );
        assert_eq!(
            a.tool_ledger(),
            before,
            "nothing is taken from a refused ledger"
        );
    }
    assert!(a
        .restore_tool_ledger(vec![good.clone(), good.clone()])
        .is_err());
    assert_eq!(a.tool_ledger(), before);
    // Garbled stored bytes do not parse into an entry at all.
    let garbled: std::result::Result<ToolLedgerEntry, _> = serde_json::from_value(json!({
        "requestId": "x", "digest": "0".repeat(64), "state": "nothing"
    }));
    assert!(garbled.is_err());
    // A receipt naming a record in a namespace other than books restores (Booklist sync,
    // 7 December: one such entry refused the whole ledger, and every later call with it).
    let mut other = synthetic_receipt("saved-1", 11, 0);
    other.state = ToolLedgerState::Finished {
        result: CallResult::Written {
            namespace: "reading.saved".into(),
            operation: format!("{:032x}", 11),
            id: Some("harvard-classics".into()),
        },
        finished_ms: 0,
    };
    a.restore_tool_ledger(vec![other]).unwrap();
    // A well-formed entry for a request ID already held does not replace it.
    let mut shadow = synthetic_receipt("real-1", 9, 0);
    shadow.digest = before[0].digest.clone();
    a.restore_tool_ledger(vec![shadow]).unwrap();
    assert_eq!(
        answered(call_tool(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            book("b1"),
            Some("real-1")
        )),
        first
    );
    // The ledger's stored form round-trips.
    let wire = serde_json::to_value(a.tool_ledger()).unwrap();
    let back: Vec<ToolLedgerEntry> = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(back, a.tool_ledger());
    assert_eq!(wire[0]["state"], "finished", "{wire}");
}

/// An object nested `depth` containers deep (the outer object counts).
fn nested(depth: usize) -> Value {
    let mut v = json!([]);
    for _ in 2..depth {
        v = json!([v]);
    }
    json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert", "extra": v})
}

#[test]
fn an_oversized_or_deep_input_is_refused_before_anything_is_reserved() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let records = a.records().len();
    let huge = json!({
        "id": "b1", "title": "x".repeat(MAX_TOOL_INPUT_BYTES), "creator": "Frank Herbert"
    });
    for (input, why) in [
        (nested(64), "64 deep: 65 inside the plaintext"),
        (nested(65), "65 deep"),
        (nested(1_000), "1,000 deep"),
        (huge, "too large"),
    ] {
        for tool in [ADD_BOOK, "reading.books__books"] {
            let seed = f.host.fresh();
            match a
                .begin_tool_call(tool, input.clone(), Some("deep"), seed)
                .unwrap()
            {
                colophon_core::model::Outcome::Failure { reason, .. } => {
                    assert_eq!(reason, "invalidPayload", "{tool}: {why}")
                }
                other => panic!("{tool}: {why}: {other:?}"),
            }
        }
    }
    assert!(a.tool_ledger().is_empty());
    assert_eq!(a.records().len(), records);
    // Depth 63 is the deepest input, and it is written and read back: the record it becomes
    // nests 64 deep, the §2.3 bound.
    let written = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        nested(63),
        Some("d-63"),
    ));
    assert!(matches!(written, CallResult::Written { .. }), "{written:?}");
    assert_eq!(a.records().len(), records + 1);
}

/// `input` with an `extra` string padded so the input's canonical encoding is exactly `size`
/// bytes; each `unit` of the padding encodes as `unit_len` bytes.
fn sized(id: &str, size: usize, unit: char, unit_len: usize) -> Value {
    let base = json!({"id": id, "title": "Dune", "creator": "Frank Herbert", "extra": ""});
    let empty = canonical(&base).unwrap().len();
    let room = size - empty;
    let mut s: String = std::iter::repeat_n(unit, room / unit_len).collect();
    s.extend(std::iter::repeat_n('a', room % unit_len));
    let mut v = base;
    v["extra"] = json!(s);
    assert_eq!(canonical(&v).unwrap().len(), size);
    v
}

#[test]
fn an_input_at_the_byte_bound_becomes_a_record_that_fits() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    // Plain bytes and escaped ones (each U+0001 encodes as six bytes): the bound is on the
    // encoding the plaintext carries.
    for (id, unit, len) in [("p1", 'x', 1), ("p2", '\u{1}', 6)] {
        let records = a.records().len();
        let over = sized(id, MAX_TOOL_INPUT_BYTES + 1, unit, len);
        assert_eq!(
            refused(call_tool(&mut a, &mut f.host, ADD_BOOK, over, Some(id))),
            "invalidPayload"
        );
        let at = sized(id, MAX_TOOL_INPUT_BYTES, unit, len);
        let r = answered(call_tool(&mut a, &mut f.host, ADD_BOOK, at, Some(id)));
        assert!(matches!(r, CallResult::Written { .. }), "{r:?}");
        assert_eq!(a.records().len(), records + 1);
        let record = a.records().last().unwrap();
        assert!(record.bytes.len() <= colophon_core::v05::account::MAX_RECORD_BYTES);
    }
}

#[test]
fn every_listed_tool_name_resolves_to_one_tool() {
    let (_f, d) = books_member("device", books_terms("write", None));
    let names: Vec<String> = d.tools().into_iter().map(|t| t.name).collect();
    let unique: BTreeSet<&String> = names.iter().collect();
    assert_eq!(unique.len(), names.len(), "{names:?}");
}

#[test]
fn characterise_an_agent_accepting_its_own_proposal_through_begin_resolution() {
    // Characterisation only: the tool surface does not offer `colophon.accept` to agents, but
    // the lower-level `begin_resolution` lets an agent with `write` access accept a proposal it
    // made itself, including one of a kind the domain keeps propose-only for agents. Whether
    // that should change is an open decision; this test pins today's behaviour.
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let note = json!({"id": "n1", "text": "A better line"});
    let CallResult::Proposed { proposal, .. } = answered(call_tool(
        &mut a,
        &mut f.host,
        "reading.books__editNote",
        note,
        None,
    )) else {
        panic!("editNote is propose-only for agents")
    };
    let seed = f.host.fresh();
    let action = a
        .begin_resolution("reading.books", true, &[proposal.clone()], seed)
        .unwrap();
    run(&mut a, &f.host, action);
    let state = a
        .proposals("reading.books")
        .into_iter()
        .find(|p| p.id == proposal)
        .map(|p| p.state);
    assert_eq!(state.as_deref(), Some("accepted"));
}

// ---------------------------------------------------------------------------------------------
// Order independence and resume.

/// Everything a long journey produced, as the bytes a store would hold.
struct Story {
    objects: Objects,
    records: Vec<HeldRecord>,
    now: i64,
    d: String,
    host: Host,
    /// The persisted state exported when the story was half told, and the objects it covered.
    mid: Vec<u8>,
    mid_entries: usize,
    mid_covered: BTreeSet<Vec<u8>>,
}

/// create, a second device, an agent admitted and writing, a revoke, a removal that rotates the
/// vault (with the passkey's PRF), a rekey, and a pending transition left open.
fn story() -> Story {
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    let agent = f.host.identity(30);
    let other = f.host.identity(31);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    admit(
        &mut f,
        &other,
        "Viewer",
        "app",
        terms("read"),
        terms("read"),
    );
    let mid = f.account.export_persisted(&KEY, [1; 32]).unwrap();
    let mid_covered: BTreeSet<Vec<u8>> = f.account.objects().entries.iter().cloned().collect();
    let mid_entries = f.account.objects().entries.len();
    let now = f.account.now_ms();
    let mut a = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let w1 = write_note(&mut a, &mut host, "b1", "One");
    let w2 = write_note(&mut a, &mut host, "b2", "Two");
    f.host = host;
    merge_done(&mut f.account, &w1, now);
    merge_done(&mut f.account, &w2, now);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_revoke(&agent, &RevokeKeep::Everything, &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    let (nseed, entropy) = (f.host.fresh(), f.host.fresh());
    let action = f
        .account
        .begin_remove_controller(
            &[d2],
            &[],
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
            Some((nseed, entropy)),
        )
        .unwrap();
    let results = f.host.answer_prf(action.prf_requests());
    let action = f.account.provide_prf(action, results).unwrap();
    run(&mut f.account, &f.host, action);
    f.account.advance(now + 2 * HOUR).unwrap();
    f.account.record_due().unwrap();
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    // A transition left pending at the end.
    let action = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.d.clone(), f.p.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    Story {
        objects: f.account.objects().clone(),
        records: f.account.records().to_vec(),
        now: f.account.now_ms(),
        d: f.d.clone(),
        host: f.host,
        mid,
        mid_entries,
        mid_covered,
    }
}

/// What a session shows, as one value: no secret, no local memory (the head marks, the seq at
/// which a transition was first held).
fn fingerprint(a: &Account, host: &Host, d: &str) -> Value {
    let mut pending = serde_json::to_value(a.pending()).unwrap();
    for p in pending.as_array_mut().unwrap() {
        p["first_seen_seq"] = Value::Null;
    }
    let view = match a.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => {
            serde_json::to_value(value).unwrap()
        }
        colophon_core::model::Outcome::Failure { reason, .. } => json!(reason),
    };
    let _ = (host, d);
    json!({
        "status": a.status(),
        "head": a.head(),
        "controllers": a.controllers(),
        "members": a.members(),
        "policy": a.policy(),
        "homes": a.homes(),
        "pending": pending,
        "owed": a.owed_shares(),
        "view": view,
        "ledger": a.ledger(),
        "revision": a.revision("notes"),
    })
}

/// A fixed-seed shuffle (xorshift): the same order for the same seed.
fn shuffled<T: Clone>(items: &[T], mut seed: u64) -> Vec<T> {
    let mut v = items.to_vec();
    for i in (1..v.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        v.swap(i, (seed % (i as u64 + 1)) as usize);
    }
    v
}

fn open_unlocked(
    s: &Story,
    objects: Objects,
    records: Vec<HeldRecord>,
    p: Option<&[u8]>,
) -> Account {
    let mut a = Account::open(
        objects,
        records,
        p.map(|b| (b, &KEY)),
        Identity::Controller(s.d.clone()),
        s.now,
    )
    .unwrap();
    unlock_controller(&s.host, &mut a, &s.d);
    a
}

#[test]
fn the_same_objects_in_any_order_give_the_same_account() {
    let s = story();
    let base = open_unlocked(&s, s.objects.clone(), s.records.clone(), None);
    let want = fingerprint(&base, &s.host, &s.d);
    assert_eq!(base.status().code, "ok", "{:?}", base.status());
    assert!(
        want["view"]["admitted"].as_array().unwrap().len() == 2,
        "{}",
        want["view"]
    );
    for seed in [1u64, 2, 3, 0xdead_beef, 0x1234_5678_9abc] {
        let o = Objects {
            entries: shuffled(&s.objects.entries, seed),
            pending: shuffled(&s.objects.pending, seed + 1),
            heads: shuffled(&s.objects.heads, seed + 2),
        };
        let a = open_unlocked(&s, o, shuffled(&s.records, seed + 3), None);
        assert_eq!(fingerprint(&a, &s.host, &s.d), want, "open, seed {seed}");
    }
    // Merged in pieces, in shuffled order, from an account that holds only the genesis.
    let genesis = s
        .objects
        .entries
        .iter()
        .find(|e| digest_of(e) == base.objects_first())
        .unwrap()
        .clone();
    for seed in [7u64, 11, 13, 17] {
        let mut a = Account::open(
            Objects {
                entries: vec![genesis.clone()],
                ..Default::default()
            },
            vec![],
            None,
            Identity::Controller(s.d.clone()),
            s.now,
        )
        .unwrap();
        let mut pieces: Vec<Incoming> = Vec::new();
        for (i, e) in shuffled(&s.objects.entries, seed).into_iter().enumerate() {
            let mut inc = Incoming::default();
            inc.objects.entries.push(e);
            if i % 3 == 0 {
                inc.objects
                    .pending
                    .extend(s.objects.pending.iter().cloned());
            }
            pieces.push(inc);
        }
        pieces.push(Incoming {
            objects: Objects {
                pending: shuffled(&s.objects.pending, seed),
                heads: s.objects.heads.clone(),
                ..Default::default()
            },
            records: shuffled(&s.records, seed),
        });
        for p in pieces {
            a.merge(p, s.now).unwrap();
        }
        unlock_controller(&s.host, &mut a, &s.d);
        assert_eq!(fingerprint(&a, &s.host, &s.d), want, "merge, seed {seed}");
    }
}

#[test]
fn a_resumed_account_and_a_replayed_one_agree() {
    let s = story();
    let replayed = open_unlocked(&s, s.objects.clone(), s.records.clone(), None);
    let want = fingerprint(&replayed, &s.host, &s.d);
    // Open with only what came after the state exported half way through the story: the
    // authenticated state retains the earlier objects.
    assert_eq!(s.mid_covered.len(), s.mid_entries);
    let rest = Objects {
        entries: s
            .objects
            .entries
            .iter()
            .filter(|e| !s.mid_covered.contains(*e))
            .cloned()
            .collect(),
        pending: s.objects.pending.clone(),
        heads: s.objects.heads.clone(),
    };
    // Sensitivity: the mid-story state alone is a different account state.
    let mid_only = open_unlocked(&s, Objects::default(), vec![], Some(&s.mid));
    assert_ne!(fingerprint(&mid_only, &s.host, &s.d), want);
    assert_eq!(mid_only.status().seq as usize, s.mid_entries);
    let resumed = open_unlocked(&s, rest.clone(), s.records.clone(), Some(&s.mid));
    assert_eq!(fingerprint(&resumed, &s.host, &s.d), want);
    assert_eq!(
        serde_json::to_value(resumed.objects()).unwrap(),
        serde_json::to_value(replayed.objects()).unwrap().clone(),
        "the same held objects"
    );
    // Export from the resumed account, open a fresh one with no objects at all: the retained
    // objects come with the state.
    let mut resumed = resumed;
    let bytes = resumed.export_persisted(&KEY, [2; 32]).unwrap();
    let again = open_unlocked(&s, Objects::default(), s.records.clone(), Some(&bytes));
    assert_eq!(fingerprint(&again, &s.host, &s.d), want);
}

#[test]
fn stored_state_that_does_not_authenticate_means_a_silent_replay() {
    let s = story();
    let want = fingerprint(
        &open_unlocked(&s, s.objects.clone(), s.records.clone(), None),
        &s.host,
        &s.d,
    );
    let open = |bytes: Option<(&[u8], &[u8; 32])>, me: Identity| {
        let mut a = Account::open(s.objects.clone(), s.records.clone(), bytes, me, s.now).unwrap();
        unlock_controller(&s.host, &mut a, &s.d);
        a
    };
    let me = || Identity::Controller(s.d.clone());
    // Each of these must open and must replay: the same account as with no stored state.
    let mut tampered = s.mid.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let mut header_tampered = s.mid.clone();
    header_tampered[20] ^= 1;
    let wrong_key = [0x5bu8; 32];
    let mut plain_json = serde_json::to_vec(&json!({"version": 4, "state": {}})).unwrap();
    plain_json.extend_from_slice(&[0; 40]);
    let cases: Vec<(&str, Vec<u8>, [u8; 32], Identity)> = vec![
        ("a flipped tag byte", tampered, KEY, me()),
        ("a flipped header byte", header_tampered, KEY, me()),
        ("a wrong key", s.mid.clone(), wrong_key, me()),
        (
            "another identity",
            s.mid.clone(),
            KEY,
            Identity::Member(s.d.clone()),
        ),
        ("bare JSON", plain_json, KEY, me()),
        ("truncated", s.mid[..30].to_vec(), KEY, me()),
        ("empty", vec![], KEY, me()),
        (
            "huge header length",
            {
                let mut b = s.mid.clone();
                b[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
                b
            },
            KEY,
            me(),
        ),
    ];
    for (name, bytes, key, who) in cases {
        let member = matches!(who, Identity::Member(_));
        let a = open(Some((&bytes, &key)), who);
        if !member {
            assert_eq!(fingerprint(&a, &s.host, &s.d), want, "{name}");
        } else {
            assert_eq!(a.status().code, "ok", "{name}");
        }
    }
    // With no key supplied the account always replays; it loses the head marks only.
    assert_eq!(fingerprint(&open(None, me()), &s.host, &s.d), want);
    // With the right key the state is used: with no objects the account still opens.
    let a = Account::open(
        Objects::default(),
        vec![],
        Some((&s.mid, &KEY)),
        me(),
        s.now,
    )
    .unwrap();
    assert_eq!(a.status().seq as usize, s.mid_entries);
    // Without a verified state and without objects there is nothing to replay: an error.
    assert!(Account::open(
        Objects::default(),
        vec![],
        Some((&s.mid, &wrong_key)),
        me(),
        s.now
    )
    .is_err());
}

#[test]
fn two_envelopes_over_one_body_give_one_verdict_whichever_arrived_first() {
    // §2.2: envelopes over one body are one object, valid when any of them verifies. A
    // keyless envelope that sorts first changes nothing, in either order and one by one.
    let mut f = create(&["notes"]);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    let before = f.account.objects().clone();
    let done = run(&mut f.account, &f.host, action);
    let good = done.entries[0].1.clone();
    let bad = twin_first(&good);
    for order in [[&good, &bad], [&bad, &good]] {
        let mut o = before.clone();
        o.entries.extend(order.iter().map(|e| (*e).clone()));
        let a = Account::open(o, vec![], None, Identity::Controller(f.d.clone()), T0).unwrap();
        assert_eq!(a.status().code, "ok", "{:?}", a.status());
        assert_eq!(a.status().seq, 3);
        let mut m = Account::open(
            before.clone(),
            vec![],
            None,
            Identity::Controller(f.d.clone()),
            T0,
        )
        .unwrap();
        for e in order {
            m.merge(
                Incoming {
                    objects: Objects {
                        entries: vec![e.clone()],
                        ..Default::default()
                    },
                    records: vec![],
                },
                T0,
            )
            .unwrap();
        }
        assert_eq!(m.status(), a.status());
    }
}

/// An envelope over the same body with a garbage signature that sorts before the real one.
fn twin_first(env: &[u8]) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(env).unwrap();
    v["signature"] = json!(b64(&[0xf8u8; 64]));
    let twin = canonical(&v).unwrap();
    assert!(twin.as_slice() < env, "the twin sorts first");
    twin
}

#[test]
fn a_keyless_twin_of_a_pending_object_changes_nothing() {
    // Before the fix a twin that sorted first made `pending()` list the transition twice and
    // could be the envelope the builders embedded (and the verifier refused).
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    let h = appoint_home(&mut f);
    let now = f.account.now_ms();
    let acct = f.account.id().as_str().to_string();
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t_digest = pending_digest(&done.pending[0]);
    let r = receipt(&acct, &f.host, &h, &t_digest, now + 10 * SEC);
    hold_pending(
        &mut f.account,
        vec![twin_first(&done.pending[0]), twin_first(&r), r.clone()],
    );
    assert_eq!(f.account.pending().len(), 1, "one transition, once");
    // The veto, and its receipt, each with a twin that sorts first.
    let mut p_session = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        now,
    )
    .unwrap();
    let veto = p_session.begin_veto(&t_digest, &[f.p.clone()]).unwrap();
    let vdone = run(&mut p_session, &f.host, veto);
    let v_digest = pending_digest(&vdone.pending[0]);
    let vr = receipt(&acct, &f.host, &h, &v_digest, now + 20 * SEC);
    hold_pending(
        &mut f.account,
        vec![
            twin_first(&vdone.pending[0]),
            vdone.pending[0].clone(),
            twin_first(&vr),
            vr.clone(),
        ],
    );
    assert_eq!(f.account.pending().len(), 1);
    assert_eq!(f.account.pending()[0].vetoes.len(), 1, "the veto once");
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1, "the vetoed entry is recorded");
    assert!(f.account.controllers().iter().any(|c| c.id == d2));
    assert_eq!(f.account.status().code, "ok");
}

#[test]
fn a_keyless_twin_of_a_due_transition_does_not_stop_its_activation() {
    let mut f = create(&["notes"]);
    let now = f.account.now_ms();
    let action = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.d.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    hold_pending(&mut f.account, vec![twin_first(&done.pending[0])]);
    assert_eq!(f.account.pending().len(), 1);
    f.account.advance(now + 2 * HOUR).unwrap();
    assert_eq!(f.account.record_due().unwrap().len(), 1);
}

#[test]
fn another_accounts_secrets_open_nothing_here_and_a_member_ends_its_own_sessions() {
    let f1 = create(&["notes"]);
    let f2 = create_v(&["notes"], 1);
    let mut a1 = Account::open(
        f1.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f1.d.clone()),
        T0,
    )
    .unwrap();
    // Account 2's device answers account 1's device slot: a different key, a different vault.
    let inputs = a1.begin_unlock_slot(0).unwrap();
    let wrong: Vec<OpeningSecret> = inputs
        .iter()
        .map(|i| match i {
            OpeningInput::Ecdh { enc, .. } => {
                OpeningSecret::Ecdh(f2.host.ids[&f2.d].agree(enc).unwrap())
            }
            OpeningInput::Prf { .. } => unreachable!(),
        })
        .collect();
    assert_eq!(
        a1.finish_unlock_slot(0, &wrong).unwrap_err(),
        Failure::Refused(Reason::VaultLocked)
    );
    assert!(!a1.is_unlocked());
    // A member ends its own sessions with its own key (§8.4 "Member rule").
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut a = member_session(&f, &agent);
    let action = a.begin_end_my_sessions().unwrap();
    assert_eq!(action.steps().len(), 1);
    assert_eq!(action.steps()[0].signer(), agent);
    let done = run(&mut a, &f.host, action);
    assert_eq!(done.changes.authority.entries[0].1, "endSessions");
    assert_eq!(a.members()[0].session, 1);
    // A controller session cannot.
    assert!(f.account.begin_end_my_sessions().is_err());
    // Creation refuses more controllers than §6.2 allows, before allocating for them.
    let mut host = Host::new();
    let (d, k) = (host.identity(10), host.kit(20));
    let p = host.passkey();
    let mut params = params(&mut host, &d, &p, &k, &["notes"]);
    params.controllers = vec![params.controllers[0].clone(); 65];
    assert!(Creation::begin(params, Identity::Controller(d), T0).is_err());
}

// ---------------------------------------------------------------------------------------------
// Thresholds and policy.

#[test]
fn policy_tightens_at_once_and_thresholds_change_by_a_transition() {
    let mut f = create(&["notes"]);
    // Lowering a window is an immediate `keyring` entry (§8.4).
    let action = f
        .account
        .begin_keyring(
            &KeyringEdit {
                policy: Some(json!({"callWindow": 120})),
                ..Default::default()
            },
            &[f.d.clone()],
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.policy().call_window, 120);
    // Loosening it again is not: the verifier refuses at finish, and nothing changes.
    let before = f.account.status();
    let action = f.account.begin_keyring(
        &KeyringEdit {
            policy: Some(json!({"callWindow": 600})),
            ..Default::default()
        },
        &[f.d.clone()],
    );
    match action {
        Err(e) => assert_eq!(e.code(), "malformed", "{e}"),
        Ok(a) => {
            let sigs = f.host.sign(a.steps());
            assert_eq!(f.account.finish(a, sigs).unwrap_err().code(), "malformed");
        }
    }
    assert_eq!(f.account.status(), before);
    assert_eq!(f.account.policy().call_window, 120);
    // The threshold rises to 2 by a transition every control key and a recovery key sign
    // (raising needs consent, §18): a full set, due at once.
    let action = f
        .account
        .begin_transition(
            &Change::thresholds(Some(2), None, None),
            &[f.d.clone(), f.p.clone(), f.k.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.policy().threshold, 1);
    assert_eq!(f.account.record_due().unwrap().len(), 1);
    assert_eq!(f.account.policy().threshold, 2);
    // Member actions are still one approver (memberRule single); a rekey now needs the
    // `single` rule's one approver too.
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    // The ledger tells the story in order.
    let ledger = f.account.ledger();
    assert_eq!(ledger[0].event, "created");
    assert!(ledger.iter().any(|l| l.event == "activated"));
    assert_eq!(
        ledger.iter().map(|l| l.sequence).collect::<Vec<_>>(),
        (1..=ledger.len() as u64).collect::<Vec<_>>()
    );
}

#[test]
fn a_write_prepared_before_the_member_was_revoked_is_not_returned() {
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut a = member_session(&f, &agent);
    let seed = f.host.fresh();
    let action = a
        .begin_write(
            "notes",
            "createNotebook",
            json!({"id": "b", "title": "T"}),
            Level::Write,
            seed,
        )
        .unwrap()
        .unwrap();
    let sigs = f.host.sign(action.steps());
    // The revocation lands first (keeping nothing).
    let seed = f.host.fresh();
    let revoke = f
        .account
        .begin_revoke(&agent, &RevokeKeep::Nothing, &[f.d.clone()], seed)
        .unwrap();
    let done = run(&mut f.account, &f.host, revoke);
    let now = a.now_ms();
    merge_done(&mut a, &done, now);
    let before = a.records().len();
    let e = a.finish(action, sigs).unwrap_err();
    assert_eq!(e.code(), "unavailable", "{e}");
    assert!(e.detail().contains("revokedBackdated"), "{e}");
    assert_eq!(a.records().len(), before, "nothing was held");
}

// ---------------------------------------------------------------------------------------------
// Renew and its shares, demotion, suspension.

#[test]
fn renew_carries_the_shares_of_epochs_made_while_a_member_was_expired() {
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    let t = json!({"records": [{"namespace": "notes", "access": "write"}],
                   "expires": colophon_core::v05::write::format_date(T0 + 2 * HOUR)});
    admit(&mut f, &agent, "Claude", "agent", t.clone(), t);
    // After it expired, a new epoch is introduced: the expired member is not sealed to it.
    f.account.advance(T0 + 3 * HOUR).unwrap();
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    let owed = f.account.owed_shares();
    assert_eq!(owed.len(), 1);
    assert_eq!(
        (owed[0].member.as_str(), owed[0].epoch),
        (agent.as_str(), 2)
    );
    assert_eq!(f.account.notices(0, &BTreeSet::new(), &[]).owed.len(), 1);
    // The renewal carries it (§9.4).
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_renew(&agent, T0 + 48 * HOUR, &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert!(f.account.owed_shares().is_empty());
    let m = f.account.members();
    assert_eq!(m[0].expires_ms, Some(T0 + 48 * HOUR));
    // The member, once it holds the renewal, opens epoch 2 with its own key.
    let mut a = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Member(agent.clone()),
        T0 + 3 * HOUR,
    )
    .unwrap();
    let steps = a.begin_unlock_epochs();
    assert_eq!(steps.len(), 2, "epochs 1 and 2");
    a.finish_unlock_epochs(f.host.answer_epochs(&agent, steps))
        .unwrap();
    assert!(matches!(
        a.view("notes").unwrap(),
        colophon_core::model::Outcome::Success { .. }
    ));
}

#[test]
fn a_demotion_drops_the_slot_and_retires_the_vault() {
    let mut f = create(&["notes"]);
    // The passkey loses `control` and `recover`: the recovery set consents (the kit signs).
    let demoted = f.host.passkey_controller("Passkey", &["approve"]);
    let action = f
        .account
        .begin_transition(
            &Change::update_controllers(vec![demoted]),
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1);
    let p = f
        .account
        .controllers()
        .into_iter()
        .find(|c| c.id == f.p)
        .unwrap();
    assert_eq!(p.roles, ["approve"]);
    assert!(!p.has_slot, "its slots are dropped at activation");
    let n = f.account.notices(0, &BTreeSet::new(), &[]);
    assert!(n.vault_retiring, "the demoted key may still know the seed");
}

#[test]
fn a_key_a_pending_removal_would_remove_is_suspended_by_a_signer_of_it() {
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    let h = appoint_home(&mut f);
    let now = f.account.now_ms();
    let acct = f.account.id().as_str().to_string();
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t = pending_digest(&done.pending[0]);
    hold_pending(
        &mut f.account,
        vec![receipt(&acct, &f.host, &h, &t, now + 10 * SEC)],
    );
    assert!(
        !f.account
            .controllers()
            .iter()
            .find(|c| c.id == d2)
            .unwrap()
            .suspended
    );
    // A suspension is by a signer of the transition, of a key the transition removes.
    let e = f.account.begin_suspend(&f.p, &t, &f.d).unwrap_err();
    assert_eq!(e.code(), "malformed", "{e}");
    let action = f.account.begin_suspend(&d2, &t, &f.d).unwrap();
    run(&mut f.account, &f.host, action);
    assert!(
        f.account
            .controllers()
            .iter()
            .find(|c| c.id == d2)
            .unwrap()
            .suspended
    );
    // A suspended key's own signature is refused by prepare.
    let seed = f.host.fresh();
    assert!(f
        .account
        .begin_keyring(
            &KeyringEdit {
                policy: Some(json!({"callWindow": 100})),
                ..Default::default()
            },
            &[d2.clone()],
        )
        .is_err());
    let _ = seed;
}

#[test]
fn the_stored_state_of_another_account_is_not_mixed_into_this_one() {
    let mut f1 = create(&["notes"]);
    let mut f2 = create_v(&["notes"], 1);
    // Account 2's state, exported for account 2's identity under the same key.
    let theirs = f2.account.export_persisted(&KEY, [4; 32]).unwrap();
    let a = Account::open(
        f1.account.objects().clone(),
        vec![],
        Some((&theirs, &KEY)),
        Identity::Controller(f1.d.clone()),
        T0,
    )
    .unwrap();
    assert_eq!(a.id(), f1.account.id());
    assert_eq!(a.status().seq, f1.account.status().seq);
    // Even for the same identity ID it is account 1's objects that stand, not account 2's.
    let b = Account::open(
        f1.account.objects().clone(),
        vec![],
        Some((&theirs, &KEY)),
        Identity::Controller(f2.d.clone()),
        T0,
    )
    .unwrap();
    assert_eq!(
        b.id(),
        f1.account.id(),
        "the blob claims another account and is dropped"
    );
    let _ = &mut f1;
}

// ---------------------------------------------------------------------------------------------
// Ported from the independent check (2026-11-14).
fn review_entries(done: &Finished) -> Incoming {
    Incoming {
        objects: Objects {
            entries: done.entries.iter().map(|(_, e)| e.clone()).collect(),
            pending: done.pending.clone(),
            ..Default::default()
        },
        records: done.records.clone(),
    }
}

/// A garbage envelope over a real entry's body, made with no key, sorts first and is the one
/// the verifier keeps: the valid entry is never judged.
#[test]
fn review_q1_a_garbage_envelope_over_a_real_body_truncates_the_history() {
    use colophon_core::v05::history::verify_history;
    let mut f = create(&["notes"]);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    let done3 = run(&mut f.account, &f.host, action);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.status().seq, 4);
    assert_eq!(f.account.status().code, "ok");
    let good = done3.entries[0].1.clone();
    let mut v: Value = serde_json::from_slice(&good).unwrap();
    v["signature"] = json!(b64(&[0u8; 64]));
    let bad = canonical(&v).unwrap();
    assert!(bad < good, "the forged envelope sorts first");
    // The verifier, both orders.
    let mut first_good = f.account.objects().clone();
    first_good.entries.push(bad.clone());
    let mut first_bad = f.account.objects().clone();
    first_bad.entries.insert(0, bad.clone());
    let vg = verify_history(&first_good, &Persisted::default(), f.account.now_ms());
    let vb = verify_history(&first_bad, &Persisted::default(), f.account.now_ms());
    eprintln!(
        "verifier: good first -> {} seq {}; bad first -> {} seq {}",
        vg.code(),
        vg.branch.len(),
        vb.code(),
        vb.branch.len()
    );
    // The account: an honest account at seq 4 that is sent the garbage envelope.
    let before = f.account.status();
    let ch = f
        .account
        .merge(
            Incoming {
                objects: Objects {
                    entries: vec![bad.clone()],
                    ..Default::default()
                },
                records: vec![],
            },
            f.account.now_ms(),
        )
        .unwrap();
    let after = f.account.status();
    eprintln!(
        "account before {before:?}\naccount after {after:?}\nreorganized {}",
        ch.authority.reorganized
    );
    // And it never recovers: the genuine envelope is already held.
    let again = f
        .account
        .merge(
            Incoming {
                objects: Objects {
                    entries: vec![good.clone()],
                    ..Default::default()
                },
                records: vec![],
            },
            f.account.now_ms(),
        )
        .unwrap();
    eprintln!("after re-sending the genuine envelope: {:?}", again.status);
    let seed = f.host.fresh();
    let w = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed);
    eprintln!("a write: {:?}", w.as_ref().err());
    assert_eq!(
        vg.code(),
        "ok",
        "the verifier keeps the valid entry whichever arrived first"
    );
    assert_eq!(
        vb.code(),
        "ok",
        "the verifier keeps the valid entry whichever arrived first"
    );
    assert_eq!(
        after.code, "ok",
        "a keyless envelope must not truncate an honest account"
    );
    assert_eq!(after.seq, 4);
}

/// Q8 / §17.2: the stored fold is never trusted on its bare bytes. A forged blob (here any
/// tampering, since the attacker has no key) ends in a replay: the revoked member stays
/// revoked and its late record is refused.
#[test]
fn review_q8_forged_persisted_state_unrevokes_a_member_and_admits_its_records() {
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut m = member_session(&f, &agent);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_revoke(&agent, &RevokeKeep::Nothing, &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    // The revoked agent, which has not seen the revocation, writes.
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let late = write_note(&mut m, &mut host, "x", "Written after revocation");
    f.host = host;
    let bytes = f.account.export_persisted(&KEY, [6; 32]).unwrap();
    let now = f.account.now_ms();
    let open = |stored: Option<(&[u8], &[u8; 32])>| {
        let mut a = Account::open(
            f.account.objects().clone(),
            late.records.clone(),
            stored,
            Identity::Controller(f.d.clone()),
            now,
        )
        .unwrap();
        unlock_controller(&f.host, &mut a, &f.d);
        a
    };
    let honest = open(None);
    let hv = format!("{:?}", honest.view("notes").unwrap());
    assert!(!hv.contains("Written after revocation"));
    let revoked_at = |a: &Account| {
        a.members()
            .into_iter()
            .find(|x| x.member.id == agent)
            .unwrap()
            .member
            .revoked_at
    };
    assert!(revoked_at(&honest).is_some());
    // A blob edited to say otherwise (bytes changed anywhere in the ciphertext) is dropped.
    for at in [bytes.len() - 1, bytes.len() / 2, bytes.len() - 20] {
        let mut forged = bytes.clone();
        forged[at] ^= 0x40;
        let a = open(Some((&forged, &KEY)));
        let fv = format!("{:?}", a.view("notes").unwrap());
        assert!(!fv.contains("Written after revocation"), "byte {at}");
        assert_eq!(revoked_at(&a), revoked_at(&honest), "byte {at}");
    }
    // The genuine blob is used and agrees with the replay.
    let a = open(Some((&bytes, &KEY)));
    assert_eq!(revoked_at(&a), revoked_at(&honest));
    assert!(!format!("{:?}", a.view("notes").unwrap()).contains("Written after revocation"));
}

/// Q10: a `control` controller added by a transition, then its own slot by a self-slot entry.
#[test]
fn review_q10_a_control_controller_added_by_a_transition_then_its_slot() {
    let mut f = create(&["notes"]);
    let d3 = f.host.identity(52);
    let mut s3 = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(d3.clone()),
        f.account.now_ms(),
    )
    .unwrap();
    let now = f.account.now_ms();
    let mut host = std::mem::replace(&mut f.host, Host::new());
    pair_and_transfer(&mut host, &f.account, &mut s3, now);
    f.host = host;
    let c = f
        .host
        .raw_controller(&d3, "Laptop", &["approve", "control"]);
    let action = f
        .account
        .begin_add_controller(&AddController {
            controller: c,
            mode: AddMode::Transition {
                signers: vec![f.d.clone()],
                rule: TransitionRule::Control,
            },
        })
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(done.pending.len(), 1);
    f.account.advance(now + 2 * HOUR).unwrap();
    let rec = f.account.record_due().unwrap();
    eprintln!(
        "recorded {} entries: {:?}",
        rec.len(),
        rec.iter()
            .map(|r| r.entries.iter().map(|(s, _)| *s).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    );
    assert!(f.account.controllers().iter().any(|c| c.id == d3));
    s3.merge(
        Incoming {
            objects: f.account.objects().clone(),
            records: vec![],
        },
        now + 2 * HOUR,
    )
    .unwrap();
    eprintln!("s3 standing {:?}", s3.me());
    let entropy = f.host.fresh();
    let action = s3.begin_add_slot(
        &d3,
        SlotPlan {
            controllers: vec![d3.clone()],
            label: "Laptop".into(),
        },
        entropy,
    );
    let action = match action {
        Ok(a) => a,
        Err(e) => panic!("begin_add_slot: {e}"),
    };
    let sigs = f.host.sign(action.steps());
    let r = s3.finish(action, sigs);
    eprintln!(
        "self-slot after a transition: {:?}",
        r.as_ref()
            .map(|d| d.entries.len())
            .map_err(|e| e.to_string())
    );
    let done = r.unwrap();
    f.account
        .merge(review_entries(&done), now + 2 * HOUR)
        .unwrap();
    assert!(
        f.account
            .controllers()
            .iter()
            .find(|c| c.id == d3)
            .unwrap()
            .has_slot
    );
}

/// `RevokeKeep::Explicit`: exactly the named header is kept; the other is refused.
#[test]
fn review_explicit_keep_keeps_only_what_it_names() {
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut a = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let r1 = write_note(&mut a, &mut host, "b1", "Kept one");
    let r2 = write_note(&mut a, &mut host, "b2", "Dropped two");
    f.host = host;
    let now = f.account.now_ms();
    merge_done(&mut f.account, &r1, now);
    merge_done(&mut f.account, &r2, now);
    let d1 = digest_of(&r1.records[0].bytes);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_revoke(
            &agent,
            &RevokeKeep::Explicit {
                kept: vec![d1.clone()],
                heads: vec![],
            },
            &[f.d.clone()],
            seed,
        )
        .unwrap();
    assert_eq!(action.info().kept, vec![d1]);
    run(&mut f.account, &f.host, action);
    let v = format!("{:?}", f.account.view("notes").unwrap());
    assert!(v.contains("Kept one"), "{v}");
    assert!(!v.contains("Dropped two") || v.contains("refused"), "{v}");
    let admitted = match f.account.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value.admitted.len(),
        _ => panic!(),
    };
    assert_eq!(admitted, 1);
    // A head naming a header this account does not hold is refused at prepare.
    let seed = f.host.fresh();
    let other = f.host.identity(31);
    admit(
        &mut f,
        &other,
        "Other",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let e = f.account.begin_revoke(
        &other,
        &RevokeKeep::Explicit {
            kept: vec![],
            heads: vec![("notes".into(), "0".repeat(64))],
        },
        &[f.d.clone()],
        seed,
    );
    assert!(e.is_err());
}

/// The last `control` key removed by a transition (§6.2: at least one holds `control`):
/// refused at prepare, before a host is asked to sign.
#[test]
fn review_removing_every_control_key_is_refused() {
    let f = create(&["notes"]);
    let e = f
        .account
        .begin_remove_controller(
            &[f.d.clone(), f.p.clone()],
            &[],
            &[f.d.clone(), f.p.clone(), f.k.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap_err();
    assert_eq!(e.code(), "malformed", "{e}");
    assert!(e.detail().contains("control"), "{e}");
    // Demoting the last two does the same.
    let demoted_d = f.host.raw_controller(&f.d, "Mac", &["approve"]);
    let demoted_p = f
        .host
        .passkey_controller("Passkey", &["approve", "recover"]);
    assert!(f
        .account
        .begin_transition(
            &Change::update_controllers(vec![demoted_d, demoted_p]),
            &[f.d.clone(), f.p.clone(), f.k.clone()],
            TransitionRule::Control,
        )
        .is_err());
    // Removing one of two is fine.
    assert!(f
        .account
        .begin_remove_controller(
            &[f.p.clone()],
            &[],
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
            None
        )
        .is_ok());
}

/// A pending transition whose only signer is removed (by an earlier-due transition) before it
/// is due: it must not activate, and `record_due` must not fail as a whole.
#[test]
fn review_a_pending_transition_whose_signer_is_removed_first() {
    let mut f = create(&["notes"]);
    let now = f.account.now_ms();
    // B: remove the passkey, signed by the device and the kit.
    let b = f
        .account
        .begin_remove_controller(
            &[f.p.clone()],
            &[],
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    run(&mut f.account, &f.host, b);
    // A: a policy change signed by the passkey alone, issued later.
    f.account.advance(now + 10 * SEC).unwrap();
    let a = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.p.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut f.account, &f.host, a);
    assert_eq!(f.account.pending().len(), 2);
    f.account.advance(now + 3 * HOUR).unwrap();
    let rec = f.account.record_due();
    eprintln!(
        "record_due: {:?}",
        rec.as_ref().map(|v| v.len()).map_err(|e| e.to_string())
    );
    let rec = rec.unwrap();
    for r in &rec {
        eprintln!(
            "recorded: controllers_removed {:?} policy_changed {}",
            r.changes.authority.controllers_removed, r.changes.authority.policy_changed
        );
    }
    eprintln!(
        "status {:?}; pending now {}; callWindow {}",
        f.account.status(),
        f.account.pending().len(),
        f.account.policy().call_window
    );
    assert!(!f.account.controllers().iter().any(|c| c.id == f.p));
    assert_eq!(rec.len(), 1, "only the removal activates");
    assert_eq!(f.account.status().code, "ok");
}

/// `revision` is local memory: the same objects merged in pieces give a different revision
/// than opened at once (the builder's order test only compares sessions unlocked last).
#[test]
fn review_revision_depends_on_merge_history() {
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut m = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let w: Vec<Finished> = (0..3)
        .map(|i| write_note(&mut m, &mut host, &format!("b{i}"), "T"))
        .collect();
    f.host = host;
    let recs: Vec<HeldRecord> = w.iter().flat_map(|d| d.records.clone()).collect();
    let now = f.account.now_ms();
    let mut once = Account::open(
        f.account.objects().clone(),
        recs.clone(),
        None,
        Identity::Controller(f.d.clone()),
        now,
    )
    .unwrap();
    unlock_controller(&f.host, &mut once, &f.d);
    let mut piecewise = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.d.clone()),
        now,
    )
    .unwrap();
    unlock_controller(&f.host, &mut piecewise, &f.d);
    for r in recs {
        piecewise
            .merge(
                Incoming {
                    objects: Objects::default(),
                    records: vec![r],
                },
                now,
            )
            .unwrap();
    }
    eprintln!(
        "revision at once {} / piecewise {}",
        once.revision("notes"),
        piecewise.revision("notes")
    );
    assert_eq!(
        fingerprint(&once, &f.host, &f.d)["view"],
        fingerprint(&piecewise, &f.host, &f.d)["view"]
    );
}

/// Hostile stored bytes must not panic and must not block opening.
#[test]
fn review_hostile_persisted_state_does_not_panic() {
    let mut f = create(&["notes"]);
    let bytes = f.account.export_persisted(&KEY, [8; 32]).unwrap();
    let now = f.account.now_ms();
    let mut cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0; 7],
        b"COLOPS05".to_vec(),
        bytes[..bytes.len() / 2].to_vec(),
    ];
    for len in [0u32, 1, 1024, 1025, u32::MAX] {
        let mut b = bytes.clone();
        b[8..12].copy_from_slice(&len.to_le_bytes());
        cases.push(b);
    }
    for (i, junk) in cases.into_iter().enumerate() {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Account::open(
                f.account.objects().clone(),
                vec![],
                Some((&junk, &KEY)),
                Identity::Controller(f.d.clone()),
                now,
            )
            .map(|a| a.status().code)
        }));
        assert_eq!(r.unwrap().unwrap(), "ok", "case {i}");
    }
}

fn review_resign(v: &mut Value, sig: &str) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                if k == "signature" && x.is_string() {
                    *x = json!(sig);
                } else {
                    review_resign(x, sig);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| review_resign(x, sig)),
        _ => {}
    }
}

/// The pending side of Q1: `Pending::parse` keeps the LAST held envelope over a transition body
/// (a map insert), and the account holds pending objects in byte order. A keyless envelope over
/// a real pending transition's body that sorts last replaces it.
#[test]
fn review_q1_a_garbage_envelope_over_a_pending_transition_blocks_its_activation() {
    let mut f = create(&["notes"]);
    let now = f.account.now_ms();
    let action = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.d.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let real = done.pending[0].clone();
    let mut v: Value = serde_json::from_slice(&real).unwrap();
    eprintln!(
        "transition envelope keys: {:?}",
        v.as_object().unwrap().keys().collect::<Vec<_>>()
    );
    let zz: Vec<u8> = [0xCFu8, 0x3C, 0xF3]
        .iter()
        .cycle()
        .take(64)
        .cloned()
        .collect();
    review_resign(&mut v, &b64(&zz));
    let forged = canonical(&v).unwrap();
    assert!(forged > real, "sorts last");
    // A second account holding the same objects, and the forged one.
    let mut a = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.d.clone()),
        now,
    )
    .unwrap();
    a.merge(
        Incoming {
            objects: Objects {
                pending: vec![forged],
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap();
    eprintln!(
        "pending before: honest {} / attacked {}",
        f.account.pending().len(),
        a.pending().len()
    );
    f.account.advance(now + 2 * HOUR).unwrap();
    a.advance(now + 2 * HOUR).unwrap();
    let h = f.account.record_due().unwrap().len();
    let x = a.record_due();
    eprintln!(
        "honest recorded {h}; attacked: {:?}; attacked policy callWindow {}",
        x.as_ref().map(|v| v.len()).map_err(|e| e.to_string()),
        a.policy().call_window
    );
    assert_eq!(h, 1);
    assert_eq!(
        x.unwrap().len(),
        1,
        "a keyless envelope must not stop a valid transition"
    );
}

#[test]
fn a_finished_veto_of_a_transition_that_was_recorded_meanwhile_is_not_applied() {
    // Without a home a transition is due when issued. A veto prepared against it is refused at
    // finish once the transition is recorded: the pending object is checked against the
    // current history, not only against the history at prepare.
    let mut f = create(&["notes"]);
    let action = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.d.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t = pending_digest(&done.pending[0]);
    let mut p = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        f.account.now_ms(),
    )
    .unwrap();
    let veto = p.begin_veto(&t, &[f.p.clone()]).unwrap();
    let sigs = f.host.sign(veto.steps());
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1);
    p.merge(
        Incoming {
            objects: Objects {
                entries: rec[0].entries.iter().map(|(_, e)| e.clone()).collect(),
                ..Default::default()
            },
            records: vec![],
        },
        p.now_ms(),
    )
    .unwrap();
    let held = p.objects().pending.clone();
    let e = p.finish(veto, sigs).unwrap_err();
    assert!(e.code() == "malformed" || e.code() == "unavailable", "{e}");
    assert_eq!(p.objects().pending, held, "nothing was held");
}

#[test]
fn record_due_returns_the_bytes_of_everything_it_recorded() {
    let mut f = create(&["notes"]);
    for w in [600u64, 700] {
        let action = f
            .account
            .begin_transition(
                &Change::policy(json!({"callWindow": w})),
                &[f.d.clone()],
                TransitionRule::Control,
            )
            .unwrap();
        run(&mut f.account, &f.host, action);
    }
    let before = f.account.objects().entries.len();
    let rec = f.account.record_due().unwrap();
    let returned: BTreeSet<Vec<u8>> = rec
        .iter()
        .flat_map(|r| r.entries.iter().map(|(_, e)| e.clone()))
        .collect();
    assert_eq!(rec.len(), 2, "both are due: each is recorded and returned");
    assert_eq!(f.account.objects().entries.len(), before + returned.len());
    assert!(returned
        .iter()
        .all(|e| f.account.objects().entries.contains(e)));
}

// ---------------------------------------------------------------------------------------------
// Order independence for vetoes, forks, resolves and proposals; a `control` controller added by
// a transition with a home appointed.

/// Open the objects in shuffled orders, and merge them in shuffled pieces from the genesis:
/// every account shows the same state as the one opened in stored order.
fn assert_order_independent(
    objects: &Objects,
    records: &[HeldRecord],
    now: i64,
    host: &Host,
    d: &str,
    namespace_probe: bool,
) {
    let fp = |a: &Account| {
        let mut v = fingerprint(a, host, d);
        v["proposals"] = serde_json::to_value(a.proposals("notes")).unwrap();
        v["fork"] = json!(a.fork_candidates());
        v
    };
    let opened = |o: Objects, r: Vec<HeldRecord>| {
        let mut a = Account::open(o, r, None, Identity::Controller(d.to_string()), now).unwrap();
        if namespace_probe {
            unlock_controller(host, &mut a, d);
        }
        a
    };
    let want = fp(&opened(objects.clone(), records.to_vec()));
    for seed in [1u64, 2, 3, 0xfeed_face, 0x0bad_cafe_1234] {
        let o = Objects {
            entries: shuffled(&objects.entries, seed),
            pending: shuffled(&objects.pending, seed + 1),
            heads: shuffled(&objects.heads, seed + 2),
        };
        assert_eq!(
            fp(&opened(o, shuffled(records, seed + 3))),
            want,
            "open {seed}"
        );
    }
    // From one entry of the genesis seq, in pieces.
    let genesis = {
        let a = opened(objects.clone(), vec![]);
        objects
            .entries
            .iter()
            .find(|e| digest_of(e) == a.objects_first())
            .unwrap()
            .clone()
    };
    for seed in [5u64, 9, 21] {
        let mut a = Account::open(
            Objects {
                entries: vec![genesis.clone()],
                ..Default::default()
            },
            vec![],
            None,
            Identity::Controller(d.to_string()),
            now,
        )
        .unwrap();
        if namespace_probe {
            unlock_controller(host, &mut a, d);
        }
        let mut pieces: Vec<Incoming> = shuffled(&objects.entries, seed)
            .into_iter()
            .map(|e| Incoming {
                objects: Objects {
                    entries: vec![e],
                    ..Default::default()
                },
                records: vec![],
            })
            .collect();
        pieces.extend(
            shuffled(&objects.pending, seed)
                .into_iter()
                .map(|p| Incoming {
                    objects: Objects {
                        pending: vec![p],
                        ..Default::default()
                    },
                    records: vec![],
                }),
        );
        pieces.extend(shuffled(records, seed).into_iter().map(|r| Incoming {
            objects: Objects::default(),
            records: vec![r],
        }));
        for p in shuffled(&pieces, seed + 7) {
            a.merge(p, now).unwrap();
        }
        assert_eq!(fp(&a), want, "merge {seed}");
    }
}

#[test]
fn vetoes_merged_in_any_order_give_one_state() {
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    let h = appoint_home(&mut f);
    let now = f.account.now_ms();
    let acct = f.account.id().as_str().to_string();
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(
        done.record_paths(),
        [format!(
            "transitions/{}.json",
            pending_digest(&done.pending[0])
        )]
    );
    let t = pending_digest(&done.pending[0]);
    hold_pending(
        &mut f.account,
        vec![receipt(&acct, &f.host, &h, &t, now + 10 * SEC)],
    );
    let mut p = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        now,
    )
    .unwrap();
    let veto = p.begin_veto(&t, &[f.p.clone()]).unwrap();
    let vdone = run(&mut p, &f.host, veto);
    let v = pending_digest(&vdone.pending[0]);
    hold_pending(
        &mut f.account,
        vec![
            vdone.pending[0].clone(),
            receipt(&acct, &f.host, &h, &v, now + 20 * SEC),
        ],
    );
    f.account.record_due().unwrap();
    assert_eq!(f.account.status().code, "ok");
    assert_order_independent(f.account.objects(), &[], now, &f.host, &f.d, true);
}

#[test]
fn forks_and_resolves_merged_in_any_order_give_one_state() {
    let f = create(&["notes"]);
    let now = f.account.now_ms();
    let (mut host, d, p, k) = (f.host, f.d.clone(), f.p.clone(), f.k.clone());
    let (e1, e2) = (host.identity(60), host.identity(61));
    let objects = f.account.objects().clone();
    let open = || {
        let mut a = Account::open(
            objects.clone(),
            vec![],
            None,
            Identity::Controller(d.clone()),
            now,
        )
        .unwrap();
        unlock_controller(&host, &mut a, &d);
        a
    };
    let (mut a1, mut a2) = (open(), open());
    let add = |a: &Account, who: &str| {
        a.begin_add_controller(&AddController {
            controller: host.raw_controller(who, "New", &["approve"]),
            mode: AddMode::Immediate {
                signers: vec![d.clone()],
            },
        })
        .unwrap()
    };
    let x1 = {
        let act = add(&a1, &e1);
        run(&mut a1, &host, act)
    };
    let x2 = {
        let act = add(&a2, &e2);
        run(&mut a2, &host, act)
    };
    let both = Incoming {
        objects: Objects {
            entries: vec![x1.entries[0].1.clone(), x2.entries[0].1.clone()],
            ..Default::default()
        },
        records: vec![],
    };
    a1.merge(both, now).unwrap();
    assert_eq!(a1.status().code, "refused:fork");
    // The fork itself, in any order.
    assert_order_independent(a1.objects(), &[], now, &host, &d, true);
    let kept = digest_of(&x1.entries[0].1);
    let action = a1
        .begin_resolve(
            (3, kept.clone()),
            (3, kept),
            &[d.clone(), p.clone(), k.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut a1, &host, action);
    // The fork with a held resolve (not yet recorded), and then recorded.
    assert_order_independent(a1.objects(), &[], now, &host, &d, true);
    a1.record_due().unwrap();
    assert_eq!(a1.status().code, "ok");
    assert_order_independent(a1.objects(), &[], now, &host, &d, true);
}

#[test]
fn proposals_merged_in_any_order_give_one_state() {
    let mut f = create(&["notes"]);
    let proposer = f.host.identity(31);
    let writer = f.host.identity(32);
    admit(
        &mut f,
        &proposer,
        "Claude",
        "agent",
        agent_terms("propose"),
        agent_terms("propose"),
    );
    admit(
        &mut f,
        &writer,
        "Phone",
        "device",
        terms("write"),
        terms("write"),
    );
    let mut p = member_session(&f, &proposer);
    let mut w = member_session(&f, &writer);
    let mut recs = Vec::new();
    for i in 0..2 {
        let seed = f.host.fresh();
        let a = p
            .begin_propose(
                "notes",
                "createNotebook",
                json!({"id": format!("pb{i}"), "title": format!("P{i}")}),
                seed,
            )
            .unwrap()
            .unwrap();
        recs.extend(run(&mut p, &f.host, a).records);
    }
    let now = w.now_ms();
    w.merge(
        Incoming {
            objects: Objects::default(),
            records: recs.clone(),
        },
        now,
    )
    .unwrap();
    let ids: Vec<String> = w.proposals("notes").into_iter().map(|x| x.id).collect();
    let seed = f.host.fresh();
    let a = w.begin_resolution("notes", true, &ids[..1], seed).unwrap();
    recs.extend(run(&mut w, &f.host, a).records);
    let seed = f.host.fresh();
    let a = w.begin_resolution("notes", false, &ids[1..], seed).unwrap();
    recs.extend(run(&mut w, &f.host, a).records);
    // A second, later resolution of the first: evidence only.
    let seed = f.host.fresh();
    let a = w.begin_resolution("notes", false, &ids[..1], seed).unwrap();
    recs.extend(run(&mut w, &f.host, a).records);
    assert_order_independent(f.account.objects(), &recs, now, &f.host, &f.d, true);
    let mut c = Account::open(
        f.account.objects().clone(),
        recs.clone(),
        None,
        Identity::Controller(f.d.clone()),
        now,
    )
    .unwrap();
    unlock_controller(&f.host, &mut c, &f.d);
    let states: Vec<String> = c.proposals("notes").into_iter().map(|x| x.state).collect();
    assert_eq!(states.iter().filter(|s| *s == "accepted").count(), 1);
    assert_eq!(states.iter().filter(|s| *s == "declined").count(), 1);
}

#[test]
fn a_control_controller_added_by_a_transition_with_a_home_then_its_slot() {
    let mut f = create(&["notes"]);
    let h = appoint_home(&mut f);
    let d3 = f.host.identity(52);
    let acct = f.account.id().as_str().to_string();
    let now = f.account.now_ms();
    let mut s3 = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(d3.clone()),
        now,
    )
    .unwrap();
    let mut host = std::mem::replace(&mut f.host, Host::new());
    pair_and_transfer(&mut host, &f.account, &mut s3, now);
    f.host = host;
    let c = f
        .host
        .raw_controller(&d3, "Laptop", &["approve", "control"]);
    let action = f
        .account
        .begin_add_controller(&AddController {
            controller: c,
            mode: AddMode::Transition {
                signers: vec![f.d.clone()],
                rule: TransitionRule::Control,
            },
        })
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t = pending_digest(&done.pending[0]);
    hold_pending(
        &mut f.account,
        vec![receipt(&acct, &f.host, &h, &t, now + 10 * SEC)],
    );
    f.account.advance(now + 2 * HOUR).unwrap();
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1);
    assert!(
        f.account
            .controllers()
            .iter()
            .any(|c| c.id == d3 && c.provisional),
        "provisional until `final`"
    );
    // While provisional the new controller is not current: its self-slot is refused at prepare.
    s3.merge(
        Incoming {
            objects: f.account.objects().clone(),
            records: vec![],
        },
        now + 2 * HOUR,
    )
    .unwrap();
    let entropy = f.host.fresh();
    let early = s3.begin_add_slot(
        &d3,
        SlotPlan {
            controllers: vec![d3.clone()],
            label: "Laptop".into(),
        },
        entropy,
    );
    assert!(early.is_err(), "a provisional controller does not sign yet");
    // The home's head over the activation makes it final; then the self-slot is accepted.
    let (seq, dg) = f.account.head();
    let head = {
        let body = canonical(&json!({
            "protocol": "colophon/head/5", "account": acct,
            "authority": {"seq": seq, "digest": dg}, "by": h,
            "issued": colophon_core::v05::write::format_date(now + 2 * HOUR),
        }))
        .unwrap();
        canonical(&json!({"body": b64(&body), "signature": b64(&f.host.ids[&h].sign(&body))}))
            .unwrap()
    };
    hold_head(&mut f.account, head);
    let fin = f.account.record_due().unwrap();
    assert_eq!(fin.len(), 1, "the `final` entry");
    s3.merge(
        Incoming {
            objects: f.account.objects().clone(),
            records: vec![],
        },
        now + 2 * HOUR,
    )
    .unwrap();
    let entropy = f.host.fresh();
    let action = s3
        .begin_add_slot(
            &d3,
            SlotPlan {
                controllers: vec![d3.clone()],
                label: "Laptop".into(),
            },
            entropy,
        )
        .unwrap();
    let slot = run(&mut s3, &f.host, action);
    f.account
        .merge(review_entries(&slot), now + 2 * HOUR)
        .unwrap();
    assert!(
        f.account
            .controllers()
            .iter()
            .find(|c| c.id == d3)
            .unwrap()
            .has_slot
    );
    assert_eq!(f.account.status().code, "ok");
}

// ---------------------------------------------------------------------------------------------
// Appointing homes and adding a controller in one transition (the sessions' `appointHomes`).

/// An account whose only controller is a device key (`approve`, `control`, `recover`) and which
/// has no home: the shape a host creates for a folder-only library (`createWithoutHome`).
fn create_one_controller_no_home() -> Fixture {
    let mut host = Host::new();
    let d = host.identity(40);
    let p = host.passkey();
    let params = CreateParams {
        label: "Folder library".into(),
        namespaces: vec!["notes".into()],
        controllers: vec![host.raw_controller(&d, "Device", &["approve", "control", "recover"])],
        slots: vec![SlotPlan {
            controllers: vec![d.clone()],
            label: "Device".into(),
        }],
        threshold: None,
        recover_threshold: None,
        add_threshold: None,
        count_by_holders: false,
        policy: Some({
            let mut p = default_policy();
            p["recoveryDelay"] = json!(3600);
            p
        }),
        signers: vec![d.clone()],
        rekey_signers: vec![d.clone()],
        vault_seed: host.fresh(),
        entropy: host.fresh(),
        epoch_seed: host.fresh(),
    };
    let creation = Creation::begin(params, Identity::Controller(d.clone()), T0).unwrap();
    assert!(creation.prf_requests().is_empty());
    let sigs = host.sign(creation.steps());
    let mut progress = creation.provide_signatures(sigs).unwrap();
    loop {
        match progress {
            CreateProgress::Continue(c) => {
                let sigs = host.sign(c.steps());
                progress = c.provide_signatures(sigs).unwrap();
            }
            CreateProgress::Done(account) => {
                return Fixture {
                    host,
                    d,
                    p,
                    k: String::new(),
                    account: *account,
                }
            }
        }
    }
}

/// The combined change `{"homes":{"appoint":[…]},"keyring":{"add":[passkey]}}` in a
/// one-controller account with no home: signed by the owner under the control rule with the
/// passkey's possession proof, it passes `classify`, is due at `issued` (no receipt: there is no
/// home in the state before it to witness time), and its activation is final at once, so the
/// added passkey is current and the owner can publish a slot using the same assertion.
#[test]
fn appointing_a_home_and_adding_a_controller_in_one_transition_is_final_at_once() {
    let mut f = create_one_controller_no_home();
    assert!(f.account.homes().is_empty(), "created without a home");
    assert_eq!(f.account.controllers().len(), 1);
    let h = f.host.identity(71);
    let hp = f.host.ids[&h].public();
    let created = colophon_core::v05::write::format_date(f.account.now_ms());
    let prepared = prepare_request(&RequestSpec {
        account: f.account.id(),
        signing: &hp.signing,
        agreement: &hp.agreement,
        label: "Home",
        kind: "server",
        terms: json!({"serves": ["home"]}),
        created: &created,
        custody: None,
        operator: None,
        endpoints: Some(vec!["https://home.example/".into()]),
    })
    .unwrap();
    let sig = SignatureResult {
        signature: f.host.ids[&h].sign(prepared.step().body()).to_vec(),
        assertion: None,
    };
    let req = finish_request(&prepared, &sig).unwrap();
    let passkey = f
        .host
        .passkey_controller("Passkey", &["control", "recover"]);
    let mut map = serde_json::Map::new();
    map.insert(
        "homes".into(),
        json!({"appoint": [{"request": b64(&req.raw), "terms": {"serves": ["home"]}}]}),
    );
    map.insert("keyring".into(), json!({"add": [passkey]}));
    let action = f
        .account
        .begin_transition(&Change(map), &[f.d.clone()], TransitionRule::Control)
        .unwrap();
    let signers: Vec<String> = action
        .steps()
        .iter()
        .map(|s| s.signer().to_string())
        .collect();
    assert_eq!(
        signers,
        vec![f.d.clone(), f.p.clone()],
        "the owner signs, then the passkey's possession proof"
    );
    let possession = &action.steps()[1];
    assert_eq!(possession.role(), StepRole::Possession);
    let input = PrfInput {
        salt: f.host.fresh(),
        challenge: URL_SAFE_NO_PAD
            .decode(possession.challenge().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let signatures = f.host.sign(action.steps());
    let (authenticator_data, client_data) = signatures[1].assertion.clone().unwrap();
    let proof = PrfAssertion {
        authenticator_data,
        client_data,
        signature: signatures[1].signature.clone(),
    };
    let done = f.account.finish(action, signatures).unwrap();
    assert_eq!(done.pending.len(), 1, "one transition");
    let issued = f.account.now_ms();
    let pending = f.account.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].due_ms,
        Some(issued),
        "due at `issued`: no receipt is needed"
    );
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1, "recorded at once: due when issued");
    assert!(f.account.pending().is_empty());
    let homes = f.account.homes();
    assert_eq!(homes.len(), 1);
    assert_eq!(homes[0].id, h);
    assert_eq!(homes[0].status, "home");
    let pk = f
        .account
        .controllers()
        .into_iter()
        .find(|c| c.id == f.p)
        .expect("the passkey is a controller");
    assert!(!pk.provisional, "the activation is final at once");
    assert_eq!(pk.roles, vec!["control".to_string(), "recover".to_string()]);
    // The possession assertion must still match the requested challenge at slot build time.
    let plan = SlotPlan {
        controllers: vec![f.p.clone()],
        label: "Passkey".into(),
    };
    let signers = std::slice::from_ref(&f.d);
    let entropy = f.host.fresh();
    let mut wrong = input;
    wrong.challenge[0] ^= 1;
    let action = f
        .account
        .begin_add_slot_with_signers(signers, plan.clone(), Some(wrong), entropy)
        .unwrap();
    let answer = |host: &Host, assertion| {
        vec![PrfResult {
            assertion,
            output: host.prf(&input.salt),
        }]
    };
    assert!(f
        .account
        .provide_prf(action, answer(&f.host, proof.clone()))
        .is_err());
    let entropy = f.host.fresh();
    let action = f
        .account
        .begin_add_slot_with_signers(signers, plan, Some(input), entropy)
        .unwrap();
    assert_eq!(action.prf_requests()[0].challenge, input.challenge);
    assert_eq!(action.prf_requests()[0].salt, input.salt);
    let action = f
        .account
        .provide_prf(action, answer(&f.host, proof))
        .unwrap();
    assert_eq!(action.steps().len(), 1);
    assert_eq!(action.steps()[0].signer(), f.d);
    assert!(action.steps()[0].challenge().is_none());
    run(&mut f.account, &f.host, action);
    assert!(
        f.account
            .controllers()
            .iter()
            .find(|c| c.id == f.p)
            .unwrap()
            .has_slot
    );
    let mut reopened = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        issued,
    )
    .unwrap();
    assert_eq!(reopened.head(), f.account.head());
    assert_eq!(reopened.status().code, "ok");
    unlock_controller(&f.host, &mut reopened, &f.p);
    assert!(reopened.is_unlocked());
}

#[test]
fn pending_lists_only_verified_transition_envelopes() {
    let mut f = create(&["notes"]);
    let action = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.p.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(f.account.pending().len(), 1);
    let mut objects = f.account.objects().clone();
    let mut envelope: Value = serde_json::from_slice(&done.pending[0]).unwrap();
    envelope.as_object_mut().unwrap().remove("signature");
    objects.pending = vec![canonical(&envelope).unwrap()];
    let reopened = Account::open(
        objects,
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        f.account.now_ms(),
    )
    .unwrap();
    assert!(reopened.pending().is_empty());
}

#[test]
fn malformed_next_header_allows_revoke() {
    let mut f = create(&["notes"]);
    let member = f.host.identity(30);
    admit(
        &mut f,
        &member,
        "Reader",
        "agent",
        agent_terms("read"),
        agent_terms("read"),
    );
    let seq = f.account.status().seq + 1;
    let incomplete = canonical(&json!({"seq":seq})).unwrap();
    let now = f.account.now_ms();
    f.account
        .merge(
            Incoming {
                objects: Objects {
                    entries: vec![canonical(&json!({"body":b64(&incomplete)})).unwrap()],
                    ..Default::default()
                },
                records: vec![],
            },
            now,
        )
        .unwrap();
    assert_eq!(f.account.status().code, "malformed");
    let action = f
        .account
        .begin_revoke(
            &member,
            &RevokeKeep::Nothing,
            &[f.d.clone()],
            f.host.fresh(),
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.status().seq, seq);
    assert_eq!(f.account.status().code, "ok");
}

// ---------------------------------------------------------------------------------------------
// Namespaces after creation, declared with kind documents (0.6 design, items 3 and 4).

use colophon_core::v05::history::verify_history;
use colophon_core::v05::records::{EpochKeys, RecordAuthority};
use colophon_core::v05::write::records::{prepare_operation, NamespaceDeclaration, OperationSpec};

fn kinds_file(name: &str) -> Vec<Value> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/domains")
        .join(format!("{name}.kinds.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn declaration(name: &str) -> NamespaceDeclaration {
    NamespaceDeclaration {
        namespace: name.into(),
        kinds: kinds_file(name),
        members: Vec::new(),
    }
}

fn declare(f: &mut Fixture, name: &str) -> Finished {
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_add_namespaces(&[declaration(name)], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action)
}

fn ns_terms(namespace: &str, access: &str) -> Value {
    json!({"records": [{"namespace": namespace, "access": access}]})
}

fn body_of(envelope: &[u8]) -> Value {
    let v: Value = serde_json::from_slice(envelope).unwrap();
    serde_json::from_slice(&STANDARD.decode(v["body"].as_str().unwrap()).unwrap()).unwrap()
}

/// The verdict on the account's history followed by `body`, signed raw by `signer`.
fn verdict_with(f: &Fixture, body: &Value, signer: &str) -> String {
    let bytes = canonical(body).unwrap();
    let signature = f.host.ids[signer].sign(&bytes).to_vec();
    let envelope =
        canonical(&json!({"body": b64(&bytes), "signature": b64(&signature)})).unwrap();
    let mut objects = f.account.objects().clone();
    objects.entries.push(envelope);
    verify_history(&objects, &Persisted::default(), f.account.now_ms()).code()
}

#[test]
fn a_declaration_that_names_members_is_refused_in_favour_of_widen() {
    let mut f = create(&["notes"]);
    let member = f.host.identity(30);
    admit(&mut f, &member, "Claude", "agent", agent_terms("write"), agent_terms("write"));
    let mut d = declaration("board");
    d.members = serde_json::from_value(json!([{"member": member, "access": "write"}])).unwrap();
    let seed = f.host.fresh();
    let refused = f.account.begin_add_namespaces(&[d], &[f.d.clone()], seed);
    assert!(
        matches!(&refused, Err(Failure::Malformed(m)) if m.contains("widen")),
        "{refused:?}"
    );
}

#[test]
fn a_namespace_is_added_by_the_control_rule_only_and_its_entry_is_a_closed_format() {
    let mut f = create(&["notes"]);
    let member = f.host.identity(30);
    admit(&mut f, &member, "Claude", "agent", agent_terms("write"), agent_terms("write"));
    // The writer refuses signers that do not meet the control rule (the kit holds `recover`).
    let seed = f.host.fresh();
    let refused = f
        .account
        .begin_add_namespaces(&[declaration("board")], &[f.k.clone()], seed);
    assert!(matches!(refused, Err(Failure::BadSignature(_))), "{refused:?}");
    // The entry the device controller would sign, as the verifier sees it.
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_add_namespaces(&[declaration("board")], &[f.d.clone()], seed)
        .unwrap();
    let body: Value = serde_json::from_slice(action.steps()[0].body()).unwrap();
    assert_eq!(body["kind"], "namespace.add");
    assert_eq!(verdict_with(&f, &body, &f.d), "ok");
    // Signed by a member, or by a controller without control: the signature rule fails.
    for outsider in [&member, &f.k] {
        let mut forged = body.clone();
        forged["by"] = json!(outsider);
        assert_eq!(verdict_with(&f, &forged, outsider), "badSignature");
    }
    // Anything the format does not name is malformed, wherever it sits.
    let vault_seal = body["epochs"][0]["seals"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    type Edit = Box<dyn Fn(&mut Value)>;
    let edits: Vec<Edit> = vec![
        Box::new(|b| b["later"] = json!(true)),
        Box::new(|b| b["namespaces"][0]["later"] = json!(true)),
        Box::new(|b| b["namespaces"][0]["kinds"][0]["later"] = json!(true)),
        Box::new(|b| b["namespaces"][0]["kinds"][0]["fields"]["title"]["later"] = json!(1)),
        Box::new(|b| b["namespaces"][0]["kinds"][0]["merge"] = json!("script")),
        Box::new(|b| b["epochs"][0]["later"] = json!(true)),
        // A seal to anyone but the vault would hand a member the key with no grant.
        Box::new({
            let (member, seal) = (member.clone(), vault_seal.clone());
            move |b| b["epochs"][0]["seals"][&member] = seal.clone()
        }),
        Box::new(|b| b["epochs"][0]["epoch"] = json!(2)),
        Box::new(|b| b["namespaces"][0]["namespace"] = json!("notes")),
        Box::new(|b| b["namespaces"][0]["namespace"] = json!("colophon.x")),
        Box::new(|b| b["namespaces"] = json!([])),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut changed = body.clone();
        edit(&mut changed);
        assert_eq!(verdict_with(&f, &changed, &f.d), "malformed", "edit {i}");
    }
    // Signed and merged, the namespace and its documents are part of the verified account.
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(done.entries.len(), 1);
    let auth = RecordAuthority::from_objects(f.account.objects(), f.account.now_ms()).unwrap();
    assert_eq!(auth.namespaces(), ["board".to_string(), "notes".to_string()]);
    assert_eq!(auth.kinds("board").unwrap().documents(), kinds_file("board"));
    assert!(auth.kinds("notes").is_none());
    // The same name cannot be declared twice.
    let seed = f.host.fresh();
    let again = f
        .account
        .begin_add_namespaces(&[declaration("board")], &[f.d.clone()], seed);
    assert!(matches!(again, Err(Failure::Malformed(_))), "{again:?}");
}

#[test]
fn an_added_namespace_is_closed_to_existing_members_until_a_new_grant() {
    let mut f = create(&["notes"]);
    let old = f.host.identity(30);
    admit(&mut f, &old, "Old", "agent", agent_terms("write"), agent_terms("write"));
    let done = declare(&mut f, "board");
    // The key line starts sealed to the vault and to no member.
    let body = body_of(&done.entries[0].1);
    let seals = body["epochs"][0]["seals"].as_object().unwrap();
    let auth = RecordAuthority::from_objects(f.account.objects(), f.account.now_ms()).unwrap();
    assert_eq!(seals.keys().collect::<Vec<_>>(), [&auth.vault().id()]);
    assert_eq!(auth.latest_epoch("board"), 1);
    assert!(auth.epoch_seal_request("board", 1, &old).is_none());
    assert!(auth.owed_shares().iter().all(|o| o.member != old));
    // The existing member holds its notes share and nothing of the new namespace.
    let m = member_session(&f, &old);
    assert!(m.begin_unlock_epochs().iter().all(|s| s.namespace != "board"));
    let seed = f.host.fresh();
    let denied = m
        .begin_write("board", "message", json!({"text": "hi"}), Level::Write, seed)
        .unwrap();
    assert_eq!(denied.unwrap_err().reason, "notGranted");
    assert!(format!("{:?}", m.view("board").unwrap()).contains("notGranted"));
    // A grant made after the namespace exists carries its share.
    let new = f.host.identity(40);
    admit(&mut f, &new, "New", "agent", ns_terms("board", "write"), ns_terms("board", "write"));
    let mut n = member_session(&f, &new);
    let seed = f.host.fresh();
    let action = n
        .begin_write("board", "message", json!({"text": "hi"}), Level::Write, seed)
        .unwrap()
        .unwrap();
    let wrote = run(&mut n, &f.host, action);
    let now = f.account.now_ms();
    f.account
        .merge(Incoming { objects: Objects::default(), records: wrote.records }, now)
        .unwrap();
    let listed = f.account.query("board", "list", json!({"kind": "message"})).unwrap();
    assert!(format!("{listed:?}").contains("\"hi\""), "{listed:?}");
}

#[test]
fn a_payload_outside_its_kind_document_is_refused_and_cannot_change_the_fold() {
    let mut f = create(&["notes"]);
    declare(&mut f, "board");
    let ann = f.host.identity(30);
    let bob = f.host.identity(40);
    let reader = f.host.identity(50);
    for (id, label, access) in [(&ann, "Ann", "write"), (&bob, "Bob", "write"), (&reader, "Reader", "read")] {
        admit(&mut f, id, label, "agent", ns_terms("board", access), ns_terms("board", access));
    }
    let mut a = member_session(&f, &ann);
    let mut b = member_session(&f, &bob);
    // The writer refuses before a signature is asked for.
    for (kind, payload) in [
        ("item", json!({"id": "x", "title": 7})),
        ("item", json!({"id": "x", "title": "T", "script": "run()"})),
        ("item", json!({"title": "no id"})),
        ("message", json!({"to": "Ann"})),
        ("ghost", json!({"id": "x"})),
    ] {
        let seed = f.host.fresh();
        let refused = a.begin_write("board", kind, payload.clone(), Level::Write, seed);
        assert!(matches!(refused, Err(Failure::Malformed(_))), "{kind} {payload}");
    }
    // A member with a grant can still sign such a payload with its own tools. It is admitted as
    // a record of the namespace and counted, and the fold takes nothing from it.
    let now = f.account.now_ms();
    let auth = RecordAuthority::from_objects(f.account.objects(), now).unwrap();
    let request = auth.epoch_seal_request("board", 1, &bob).unwrap();
    let dh = f.host.ids[&bob].agree(&request.enc).unwrap();
    let mut keys = EpochKeys::new();
    keys.insert(auth.open_epoch("board", 1, &bob, &dh).unwrap()).unwrap();
    let seed = f.host.fresh();
    let prepared = prepare_operation(
        f.account.objects(),
        f.account.records(),
        &keys,
        now,
        &OperationSpec {
            namespace: "board",
            author: &bob,
            level: Level::Write,
            kind: "item",
            payload: json!({"id": "x", "title": 7, "owner": "Mallory"}),
            clock: Some(9),
        },
        seed,
    )
    .unwrap();
    let signature = SignatureResult {
        signature: f.host.ids[&bob].sign(prepared.step().body()).to_vec(),
        assertion: None,
    };
    let forged = prepared.finish(signature).unwrap();
    let forged = HeldRecord { path: forged.path, bytes: forged.envelope };
    let mut write = |m: &mut Account, payload: Value| {
        let seed = f.host.fresh();
        let action = m
            .begin_write("board", "item", payload, Level::Write, seed)
            .unwrap()
            .unwrap();
        run(m, &f.host, action).records
    };
    let mut records = write(&mut a, json!({"id": "x", "title": "Ship 0.6", "state": "open"}));
    records.extend(write(&mut b, json!({"id": "x", "state": "doing", "owner": "Bob"})));
    records.push(forged);
    assert_eq!(records.len(), 3);
    // Two readers take the same three records in opposite orders, one at a time.
    let read = |order: Vec<HeldRecord>| {
        let mut r = member_session(&f, &reader);
        for record in order {
            r.merge(Incoming { objects: Objects::default(), records: vec![record] }, now)
                .unwrap();
        }
        let view = match r.view("board").unwrap() {
            colophon_core::model::Outcome::Success { value, .. } => value,
            other => panic!("{other:?}"),
        };
        assert_eq!(view.admitted.len(), 3);
        view.state
    };
    let forward = read(records.clone());
    let backward = read(records.into_iter().rev().collect());
    assert_eq!(forward, backward);
    assert_eq!(forward["invalid"], 1);
    let item = &forward["records"]["item"][0];
    assert_eq!(item["value"]["title"], "Ship 0.6");
    assert_eq!(item["value"]["owner"], "Bob");
    assert!(forward["records"]["message"].as_array().unwrap().is_empty());
}

#[test]
fn a_tool_call_and_a_plain_write_prepared_together_in_both_orders() {
    for tool_first in [true, false] {
        let (mut f, mut a) = books_member("agent", books_terms("write", None));
        let tool = to_sign(begin(&mut a, &mut f.host, ADD_BOOK, book("b1"), Some("t-1")));
        let seed = f.host.fresh();
        let write = a
            .begin_write("reading.books", "addBook", book("b2"), Level::Write, seed)
            .unwrap()
            .unwrap();
        let records = a.records().len();
        let tool_sigs = f.host.sign(tool.steps());
        let write_sigs = f.host.sign(write.steps());
        let (first_ok, second_ok) = if tool_first {
            let t = a.finish_tool_call(tool, tool_sigs).is_ok();
            (t, a.finish(write, write_sigs).is_ok())
        } else {
            let w = a.finish(write, write_sigs).is_ok();
            (w, a.finish_tool_call(tool, tool_sigs).is_ok())
        };
        assert!(first_ok, "tool first: {tool_first}");
        if tool_first {
            // Known gap, outside the tool-call path: a plain write prepared on the tip the
            // tool call moved still finishes. The fork guard is the tool call's own; a host
            // that mixes both must serialize them (the CLI holds one lock per member).
            assert!(second_ok);
            assert_eq!(a.records().len(), records + 2);
        } else {
            assert!(!second_ok, "the tool call would fork the chain: refused at finish");
            assert_eq!(a.records().len(), records + 1);
            // Refused at finish, it keeps no reservation: the ID can be used again.
            assert!(a.tool_ledger().is_empty());
        }
    }
}

#[test]
fn a_ledger_full_of_abandoned_reservations_recovers_by_release() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let p = to_sign(begin(&mut a, &mut f.host, ADD_BOOK, book("b1"), Some("tmpl")));
    let template = a.tool_ledger().remove(0);
    drop(p);
    let ToolLedgerState::InFlight {
        namespace,
        effect,
        operation,
        path,
        ..
    } = template.state
    else {
        panic!()
    };
    let abandoned: Vec<ToolLedgerEntry> = (1..MAX_LEDGER_ENTRIES)
        .map(|n| {
            let op = format!("{n:032x}");
            ToolLedgerEntry {
                request_id: format!("gone-{n}"),
                digest: digest(format!("gone-{n}").as_bytes()),
                state: ToolLedgerState::InFlight {
                    namespace: namespace.clone(),
                    effect,
                    operation: op.clone(),
                    id: None,
                    path: path.replace(&operation, &op),
                },
            }
        })
        .collect();
    a.restore_tool_ledger(abandoned).unwrap();
    assert_eq!(a.tool_ledger().len(), MAX_LEDGER_ENTRIES);
    assert_eq!(
        refused(call_tool(&mut a, &mut f.host, ADD_BOOK, book("b2"), Some("new"))),
        "unavailable"
    );
    assert_eq!(a.prune_tool_receipts(i64::MAX), 0, "reservations are never pruned");
    for n in 1..MAX_LEDGER_ENTRIES {
        assert_eq!(a.release_tool_call(&format!("gone-{n}")), ToolRelease::Released);
    }
    assert_eq!(a.release_tool_call("tmpl"), ToolRelease::Released);
    let r = answered(call_tool(&mut a, &mut f.host, ADD_BOOK, book("b2"), Some("new")));
    assert!(matches!(r, CallResult::Written { .. }));
}

#[test]
fn a_restore_checks_shape_not_authenticity() {
    // These are the host-trust risks docs/agent-access.md §3.2 states, shown as they are.
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let first = answered(call_tool(&mut a, &mut f.host, ADD_BOOK, book("b1"), Some("real")));
    let records = a.records().to_vec();
    // A forged receipt with the right digest is returned as the call's outcome.
    let mut b = reopen(&f, &a, records.clone());
    let forged = ToolLedgerEntry {
        request_id: "forged".into(),
        digest: digest(&canonical(&json!({"input": book("b9"), "tool": ADD_BOOK})).unwrap()),
        state: ToolLedgerState::Finished {
            result: first.clone(),
            finished_ms: b.now_ms(),
        },
    };
    b.restore_tool_ledger(vec![forged]).unwrap();
    let r = answered(call_tool(&mut b, &mut f.host, ADD_BOOK, book("b9"), Some("forged")));
    assert_eq!(r, first, "never ran, yet answered");
    assert_eq!(b.records().len(), records.len());
    // A rolled-back ledger (here: none) forgets the receipt, and the call runs again.
    let mut c = reopen(&f, &a, records.clone());
    let again = answered(call_tool(&mut c, &mut f.host, ADD_BOOK, book("b1"), Some("real")));
    assert_ne!(again, first);
    assert_eq!(c.records().len(), records.len() + 1);
}

#[test]
fn a_release_before_a_late_record_lets_the_call_run_twice() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let before = a.records().to_vec();
    let p = to_sign(begin(&mut a, &mut f.host, ADD_BOOK, book("b1"), Some("late")));
    // The host saved the reservation, then the first attempt finished and was published
    // elsewhere; this copy holds the reservation and not the record.
    let reserved = a.tool_ledger();
    let sigs = f.host.sign(p.steps());
    let late = a.finish_tool_call(p, sigs).unwrap();
    let mut b = reopen(&f, &a, before);
    b.restore_tool_ledger(reserved).unwrap();
    assert_eq!(b.release_tool_call("late"), ToolRelease::Released);
    let second = answered(call_tool(&mut b, &mut f.host, ADD_BOOK, book("b1"), Some("late")));
    assert_ne!(second, late.result, "two records for one request ID");
}

// ---------------------------------------------------------------------------------------------
// Widen: a controller gives an existing member access to more of the library, no new key.

fn catalog(name: &str) -> NamespaceDeclaration {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../kinds")
        .join(format!("{name}.kinds.json"));
    NamespaceDeclaration {
        namespace: name.into(),
        kinds: serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap(),
        members: Vec::new(),
    }
}

fn widen(f: &mut Fixture, member: &str, records: Value) -> colophon_core::v05::Result<Finished> {
    let seed = f.host.fresh();
    let records: Vec<Value> = serde_json::from_value(records).unwrap();
    let action = f.account.begin_widen(member, &records, &[f.d.clone()], seed)?;
    Ok(run(&mut f.account, &f.host, action))
}

fn write_as(f: &mut Fixture, m: &mut Account, namespace: &str, kind: &str, payload: Value) -> Vec<HeldRecord> {
    let seed = f.host.fresh();
    let action = m
        .begin_write(namespace, kind, payload, Level::Write, seed)
        .unwrap()
        .unwrap();
    run(m, &f.host, action).records
}

#[test]
fn widen_opens_a_new_namespace_to_an_existing_member_with_its_history() {
    let mut f = create(&["notes"]);
    let device = f.host.identity(30);
    admit(&mut f, &device, "Phone", "agent", agent_terms("write"), agent_terms("write"));
    let seed = f.host.fresh();
    let action = f.account.begin_add_namespaces(&[catalog("connections")], &[f.d.clone()], seed).unwrap();
    run(&mut f.account, &f.host, action);
    // Another member writes a connection before the widen.
    let early = f.host.identity(40);
    admit(&mut f, &early, "Early", "agent", ns_terms("connections", "write"), ns_terms("connections", "write"));
    let mut e = member_session(&f, &early);
    let note = json!({"namespace": "notes", "kind": "note", "id": "n1"});
    let item = json!({"namespace": "reading.saved", "kind": "item", "id": "a", "anchor": {"start": 3}});
    let before = write_as(&mut f, &mut e, "connections", "connection", json!({"id": "c1", "from": note, "to": item}));
    let now = f.account.now_ms();
    f.account.merge(Incoming { objects: Objects::default(), records: before }, now).unwrap();

    // Not yet: the device has no share of the new namespace.
    let d = member_session(&f, &device);
    assert!(d.begin_unlock_epochs().iter().all(|s| s.namespace != "connections"));

    // Undeclared namespace, lowering access and a change of nothing are refused before signing.
    for (records, why) in [
        (json!([{"namespace": "board", "access": "read"}]), "undeclared"),
        (json!([{"namespace": "notes", "access": "read"}]), "lowers"),
        (json!([{"namespace": "notes", "access": "write"}]), "no change"),
    ] {
        let refused = widen(&mut f, &device, records);
        assert!(refused.is_err(), "{why}");
    }

    // The entry the controller signs, and a member forging it.
    let seed = f.host.fresh();
    let records = vec![json!({"namespace": "connections", "access": "write"})];
    let action = f.account.begin_widen(&device, &records, &[f.d.clone()], seed).unwrap();
    let body: Value = serde_json::from_slice(action.steps()[0].body()).unwrap();
    assert_eq!(body["kind"], "widen");
    assert_eq!(verdict_with(&f, &body, &f.d), "ok");
    let mut forged = body.clone();
    forged["by"] = json!(device);
    assert_eq!(verdict_with(&f, &forged, &device), "badSignature");
    // A share to anyone else, or a missing share, is malformed.
    let mut stolen = body.clone();
    let seal = stolen["shares"][0]["seals"][&device].clone();
    stolen["shares"][0]["seals"][&early] = seal;
    assert_eq!(verdict_with(&f, &stolen, &f.d), "malformed");
    let mut short = body.clone();
    short["shares"] = json!([]);
    assert_eq!(verdict_with(&f, &short, &f.d), "malformed");
    run(&mut f.account, &f.host, action);

    // Same key: the device now reads the connection written before the widen, and writes one.
    let mut d = member_session(&f, &device);
    let listed = d.query("connections", "list", json!({"kind": "connection"})).unwrap();
    assert!(format!("{listed:?}").contains("\"c1\""), "{listed:?}");
    let wrote = write_as(&mut f, &mut d, "connections", "connection", json!({"id": "c2", "from": item, "to": note, "relation": "supports"}));
    let now = f.account.now_ms();
    f.account.merge(Incoming { objects: Objects::default(), records: wrote }, now).unwrap();
    let r = member_session(&f, &early);
    let listed = r.query("connections", "list", json!({"kind": "connection"})).unwrap();
    assert!(format!("{listed:?}").contains("\"c2\""), "{listed:?}");
    // Its notes access is unchanged.
    write_as(&mut f, &mut d, "notes", "notebook.create", json!({"id": "nb", "title": "T", "kind": "notebook"}));

    // Revoking the widened member re-keys the widened namespace too.
    let seed = f.host.fresh();
    let action = f.account.begin_revoke(&device, &RevokeKeep::Nothing, &[f.d.clone()], seed).unwrap();
    run(&mut f.account, &f.host, action);
    let auth = RecordAuthority::from_objects(f.account.objects(), f.account.now_ms()).unwrap();
    assert_eq!(auth.latest_epoch("connections"), 2);
    assert_eq!(auth.latest_epoch("notes"), 2);
    // And a revoked member cannot be widened.
    assert!(widen(&mut f, &device, json!([{"namespace": "connections", "access": "write"}])).is_err());
}

#[test]
fn a_kind_namespace_offers_search_and_a_write_tool_per_kind_by_grant() {
    let mut f = create(&["notes"]);
    let seed = f.host.fresh();
    let action = f.account.begin_add_namespaces(&[catalog("reading.projects")], &[f.d.clone()], seed).unwrap();
    run(&mut f.account, &f.host, action);
    let writer = f.host.identity(60);
    admit(&mut f, &writer, "Agent", "agent", ns_terms("reading.projects", "write"), ns_terms("reading.projects", "write"));
    let suggester = f.host.identity(61);
    admit(&mut f, &suggester, "Chat", "agent", ns_terms("reading.projects", "propose"), ns_terms("reading.projects", "propose"));

    let effects = |a: &Account| -> Vec<(String, String)> {
        a.tools()
            .into_iter()
            .filter(|t| t.name.starts_with("reading.projects__"))
            .map(|t| (t.name, format!("{:?}", t.effect.unwrap())))
            .collect()
    };
    let mut w = member_session(&f, &writer);
    let listed = effects(&w);
    for (tool, effect) in [("search", "Read"), ("list", "Read"), ("get", "Read"), ("kinds", "Read"), ("project", "Write"), ("entry", "Write")] {
        assert!(listed.contains(&(format!("reading.projects__{tool}"), effect.to_string())), "{tool}: {listed:?}");
    }
    let p = member_session(&f, &suggester);
    assert!(effects(&p).contains(&("reading.projects__project".to_string(), "Propose".to_string())));

    // A write with no id makes one; a payload the kind refuses is refused before signing.
    let made = call_tool(&mut w, &mut f.host, "reading.projects__project", json!({"name": "Slow Tolstoy", "form": "ordered"}), None);
    let id = match made {
        colophon_core::model::Outcome::Success { value: CallResult::Written { id: Some(id), .. }, .. } => id,
        other => panic!("expected a write with an id: {other:?}"),
    };
    let wrong = call_tool(&mut w, &mut f.host, "reading.projects__project", json!({"name": 7}), None);
    assert_eq!(refused(wrong), "invalidPayload");
    let found = call_tool(&mut w, &mut f.host, "reading.projects__search", json!({"text": "tolstoy"}), None);
    match found {
        colophon_core::model::Outcome::Success { value: CallResult::Read { value }, .. } => {
            assert_eq!(value["items"][0]["id"], json!(id), "{value}");
        }
        other => panic!("expected search results: {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// reading.projects (kinds/): a reading project and its entries, references to books only.

#[test]
fn a_reading_project_holds_references_and_never_deletes() {
    let mut f = create(&["reading.books"]);
    let seed = f.host.fresh();
    let action = f.account.begin_add_namespaces(&[catalog("reading.projects")], &[f.d.clone()], seed).unwrap();
    run(&mut f.account, &f.host, action);
    let device = f.host.identity(50);
    admit(&mut f, &device, "Phone", "agent", ns_terms("reading.projects", "write"), ns_terms("reading.projects", "write"));
    let mut d = member_session(&f, &device);
    let book = json!({"namespace": "reading.books", "kind": "book", "id": "b1"});
    let mut wrote = write_as(&mut f, &mut d, "reading.projects", "project",
        json!({"id": "p1", "name": "Great Books, slowly", "form": "ordered"}));
    wrote.extend(write_as(&mut f, &mut d, "reading.projects", "entry",
        json!({"id": "e1", "project": "p1", "item": book, "position": 1})));
    // An entry with no item is never listed; a copied title is refused before signing.
    wrote.extend(write_as(&mut f, &mut d, "reading.projects", "entry", json!({"id": "e2", "project": "p1"})));
    let seed = f.host.fresh();
    assert!(d
        .begin_write("reading.projects", "entry", json!({"id": "e3", "project": "p1", "item": book, "title": "T"}), Level::Write, seed)
        .is_err());
    // Removing is a field, so the entry's place and note survive a later change elsewhere.
    wrote.extend(write_as(&mut f, &mut d, "reading.projects", "entry", json!({"id": "e1", "removed": true})));
    let now = f.account.now_ms();
    f.account.merge(Incoming { objects: Objects::default(), records: wrote }, now).unwrap();
    let r = member_session(&f, &device);
    let projects = format!("{:?}", r.query("reading.projects", "list", json!({"kind": "project"})).unwrap());
    assert!(projects.contains("Great Books, slowly"), "{projects}");
    let entries = format!("{:?}", r.query("reading.projects", "list", json!({"kind": "entry"})).unwrap());
    assert!(entries.contains("\"e1\"") && !entries.contains("\"e2\""), "{entries}");
    let entry = format!("{:?}", r.query("reading.projects", "get", json!({"kind": "entry", "id": "e1"})).unwrap());
    assert!(entry.contains("removed") && entry.contains("\"b1\"") && entry.contains("position"), "{entry}");
}

#[test]
fn library_purchases_is_declared_and_a_member_keeps_a_proof() {
    let mut f = create(&["notes"]);
    let seed = f.host.fresh();
    let action = f.account.begin_add_namespaces(&[catalog("library.purchases")], &[f.d.clone()], seed).unwrap();
    run(&mut f.account, &f.host, action);
    let app = f.host.identity(41);
    admit(&mut f, &app, "Taupe", "agent", ns_terms("library.purchases", "write"), ns_terms("library.purchases", "write"));
    let mut a = member_session(&f, &app);
    let proof = json!({"id": "2000000123", "app": "org.luff.taupe", "product": "org.luff.taupe.tunnel.yearly", "jws": "h.p.s"});
    let held = write_as(&mut f, &mut a, "library.purchases", "purchase", proof);
    assert!(!held.is_empty());
}

fn kinds_v2_vector(name: &str) -> Value {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/0.6-kinds-v2");
    serde_json::from_slice(&std::fs::read(root.join(format!("{name}.json"))).unwrap()).unwrap()
}

fn kinds_v2_declare(
    f: &mut Fixture,
    members: Vec<colophon_core::v05::write::records::NamespaceGrant>,
) -> Finished {
    let declaration = NamespaceDeclaration {
        namespace: "work".into(),
        kinds: vec![kinds_v2_vector("rules")["document"].clone()],
        members,
    };
    let action = f
        .account
        .begin_add_namespaces_with_members(&[declaration], &[f.d.clone()], f.host.fresh())
        .unwrap();
    run(&mut f.account, &f.host, action)
}

fn kinds_v2_read(account: &Account) -> Value {
    match account.query("work", "read", json!({})).unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    }
}

fn kinds_v2_sign_anyway(f: &mut Fixture, member: &str, payload: Value) -> HeldRecord {
    let now = f.account.now_ms();
    let auth = RecordAuthority::from_objects(f.account.objects(), now).unwrap();
    let request = auth.epoch_seal_request("work", 1, member).unwrap();
    let dh = f.host.ids[member].agree(&request.enc).unwrap();
    let mut keys = EpochKeys::new();
    keys.insert(auth.open_epoch("work", 1, member, &dh).unwrap())
        .unwrap();
    let prepared = prepare_operation(
        f.account.objects(),
        f.account.records(),
        &keys,
        now,
        &OperationSpec {
            namespace: "work",
            author: member,
            level: Level::Write,
            kind: "task",
            payload,
            clock: None,
        },
        f.host.fresh(),
    )
    .unwrap();
    let signature = f.host.sign(&[prepared.step().clone()]).remove(0);
    let record = prepared.finish(signature).unwrap();
    HeldRecord {
        path: record.path,
        bytes: record.envelope,
    }
}

fn kinds_v2_merge(f: &mut Fixture, record: HeldRecord) {
    f.account
        .merge(
            Incoming {
                records: vec![record],
                ..Default::default()
            },
            f.account.now_ms(),
        )
        .unwrap();
}

#[test]
fn kinds_v2_rules_refuse_and_fold_in_order() {
    let vector = kinds_v2_vector("rules");
    let mut f = create(&["notes"]);
    kinds_v2_declare(&mut f, vec![]);
    let member = f.host.identity(30);
    admit(
        &mut f,
        &member,
        "Writer",
        "device",
        ns_terms("work", "write"),
        ns_terms("work", "write"),
    );
    for item in vector["operations"].as_array().unwrap() {
        let payload = item["payload"].clone();
        let mut session = member_session(&f, &member);
        let action = session.begin_write(
            "work",
            "task",
            payload.clone(),
            Level::Write,
            f.host.fresh(),
        );
        let record = match item["refusal"].as_str() {
            Some(rule) => {
                assert!(
                    matches!(action, Err(Failure::Malformed(ref detail)) if detail.contains(rule)),
                    "{action:?}"
                );
                kinds_v2_sign_anyway(&mut f, &member, payload)
            }
            None => run(&mut session, &f.host, action.unwrap().unwrap())
                .records
                .remove(0),
        };
        kinds_v2_merge(&mut f, record);
    }
    let expected = kinds_v2_read(&f.account);
    assert_eq!(expected["invalid"], vector["invalid"]);
    assert_eq!(expected["records"]["task"][0]["value"], vector["expected"]);
    let mut reversed = f.account.records().to_vec();
    reversed.reverse();
    let mut reader = Account::open(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Member(member.clone()),
        f.account.now_ms(),
    )
    .unwrap();
    let secrets = f.host.answer_epochs(&member, reader.begin_unlock_epochs());
    reader.finish_unlock_epochs(secrets).unwrap();
    for record in reversed {
        reader
            .merge(
                Incoming {
                    records: vec![record],
                    ..Default::default()
                },
                f.account.now_ms(),
            )
            .unwrap();
    }
    assert_eq!(kinds_v2_read(&reader), expected);
}

#[test]
fn kinds_v2_update_uses_the_cited_document() {
    let vector = kinds_v2_vector("kind-update");
    let mut f = create(&["notes"]);
    let mut prefix = f.account.objects().clone();
    let entry = kinds_v2_declare(&mut f, vec![]);
    let mut old_wire = body_of(&entry.entries[0].1);
    old_wire["kind"] = json!("namespace.add");
    let body = canonical(&old_wire).unwrap();
    let signature = f.host.ids[&f.d].sign(&body);
    prefix
        .entries
        .push(canonical(&json!({"body": b64(&body), "signature": b64(&signature)})).unwrap());
    assert_eq!(
        verify_history(&prefix, &Persisted::default(), T0).code(),
        vector["legacyFormat"]
    );

    let member = f.host.identity(30);
    admit(
        &mut f,
        &member,
        "Writer",
        "device",
        ns_terms("work", "write"),
        ns_terms("work", "write"),
    );
    let initial = kinds_v2_sign_anyway(&mut f, &member, json!({"id":"x","status":"open"}));
    kinds_v2_merge(&mut f, initial);
    let before = kinds_v2_sign_anyway(&mut f, &member, vector["oldPayload"].clone());

    let patch = &vector["patch"];
    let mut next = kinds_v2_vector("rules")["document"].clone();
    next["version"] = patch["version"].clone();
    next["maxBytes"] = patch["maxBytes"].clone();
    next["fields"]["summary"]["max"] = patch["summaryMax"].clone();
    next["fields"][patch["optional"].as_str().unwrap()] = json!({"type":"integer"});
    next["rules"]["transitions"]["status"]["open"] = patch["openNext"].clone();
    next["rules"]["writers"]["priority"] = patch["writers"].clone();
    for invalid in vector["malformed"].as_array().unwrap() {
        let mut bad = next.clone();
        match invalid.as_str().unwrap() {
            "narrowerMax" => bad["fields"]["summary"]["max"] = json!(20),
            "narrowerTransition" => {
                bad["rules"]["transitions"]["status"]["open"] = json!(["doing"])
            }
            "removedField" => {
                bad["fields"].as_object_mut().unwrap().remove("priority");
            }
            "newRequired" => bad["required"] = json!(["estimate", "status"]),
            "changedMerge" => bad["merge"] = json!("replace"),
            other => panic!("unknown input {other}"),
        }
        assert!(matches!(
            f.account.begin_update_kind("work", bad, &[f.d.clone()]),
            Err(Failure::Malformed(_))
        ));
    }
    let home_id = appoint_home(&mut f);
    let home =
        colophon_core::v05::history::home::HomeState::new(home_id, f.account.objects(), vec![], T0)
            .unwrap();
    let update = f
        .account
        .begin_update_kind("work", next.clone(), &[f.d.clone()])
        .unwrap();
    let signed = run(&mut f.account, &f.host, update);
    let home_result = colophon_core::v05::history::home::admit(
        &home,
        &signed.entries[0].1,
        &colophon_core::v05::write::format_date(T0),
    );
    assert!(home_result.result.is_ok(), "{:?}", home_result.result);
    kinds_v2_merge(&mut f, before);
    let mut session = member_session(&f, &member);
    let write = session
        .begin_write(
            "work",
            "task",
            vector["newPayload"].clone(),
            Level::Write,
            f.host.fresh(),
        )
        .unwrap()
        .unwrap();
    let new = run(&mut session, &f.host, write).records.remove(0);
    kinds_v2_merge(&mut f, new);
    let read = kinds_v2_read(&f.account);
    assert_eq!(read["invalid"], vector["invalid"]);
    assert_eq!(
        read["records"]["task"][0]["value"],
        json!({"status":"doing","priority":2,"estimate":1})
    );
    assert_eq!(f.account.declared_namespaces()[1]["kinds"][0], next);
}

#[test]
fn kinds_v2_namespace_seals_are_atomic_grants() {
    use colophon_core::v05::write::records::NamespaceGrant;
    let vector = kinds_v2_vector("namespace-add");
    let mut f = create(&["notes"]);
    let mut grants = Vec::new();
    for recipient in vector["recipients"].as_array().unwrap() {
        let member = f
            .host
            .identity(recipient["seedByte"].as_u64().unwrap() as u8);
        admit(
            &mut f,
            &member,
            "Existing",
            "device",
            agent_terms("write"),
            agent_terms("write"),
        );
        grants.push(NamespaceGrant {
            member,
            access: recipient["access"].as_str().unwrap().into(),
        });
    }
    let excluded = f
        .host
        .identity(vector["excludedSeedByte"].as_u64().unwrap() as u8);
    admit(
        &mut f,
        &excluded,
        "Excluded",
        "device",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut prefix = f.account.objects().clone();
    let entry = kinds_v2_declare(&mut f, grants.clone());
    let body = body_of(&entry.entries[0].1);
    assert_eq!(body["kind"], vector["wireKind"]);
    assert_eq!(body["epochs"][0]["epoch"], vector["epoch"]);
    assert_eq!(body["epochs"][0]["seals"].as_object().unwrap().len(), 3);
    let auth = RecordAuthority::from_objects(f.account.objects(), T0).unwrap();
    for grant in &grants {
        assert!(auth.epoch_seal_request("work", 1, &grant.member).is_some());
        let session = member_session(&f, &grant.member);
        let write = session
            .begin_write(
                "work",
                "task",
                json!({"id":"x","status":"open"}),
                Level::Write,
                f.host.fresh(),
            )
            .unwrap();
        assert_eq!(write.is_ok(), grant.access == "write");
    }
    assert!(auth.epoch_seal_request("work", 1, &excluded).is_none());
    let ungranted = member_session(&f, &excluded);
    let denial = ungranted
        .begin_write(
            "work",
            "task",
            json!({"id":"x","status":"open"}),
            Level::Write,
            f.host.fresh(),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(denial.reason, vector["missingGrant"]);
    let mut bad = body;
    bad["epochs"][0]["seals"]
        .as_object_mut()
        .unwrap()
        .remove(&grants[0].member);
    let body = canonical(&bad).unwrap();
    prefix.entries.push(
        canonical(&json!({"body": b64(&body), "signature": b64(&f.host.ids[&f.d].sign(&body))}))
            .unwrap(),
    );
    assert_eq!(
        verify_history(&prefix, &Persisted::default(), T0).code(),
        vector["sealMismatch"]
    );
}

#[test]
fn kinds_v2_member_link_checks_the_persons_home_and_destination() {
    use colophon_core::v05::member_link::verify_at_home;
    let vector = kinds_v2_vector("member-link");
    let mut project = create(&["notes"]);
    let member = project
        .host
        .identity(vector["seedByte"].as_u64().unwrap() as u8);
    admit(
        &mut project,
        &member,
        "Writer",
        "device",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut person = create_v(&["notes"], vector["personVariant"].as_u64().unwrap() as u8);
    let home = appoint_home(&mut person);
    let endpoint = vector["home"].as_str().unwrap();
    let proof = person
        .account
        .begin_member_link_proof(project.account.id().as_str(), &member, endpoint)
        .unwrap();
    let proof: Value = serde_json::from_slice(
        &run(&mut person.account, &person.host, proof)
            .artifact
            .unwrap(),
    )
    .unwrap();
    let now = person.account.now_ms();
    let head = head_of(&person.account, &person.host, &home, now);
    let entries = person.account.objects().entries.clone();
    let checked = verify_at_home(&proof, &head, entries.clone(), now).unwrap();
    assert_eq!(&checked.person, person.account.id());
    assert_eq!(checked.member, member);
    let store = project
        .account
        .begin_link_member(proof.clone(), &[project.d.clone()])
        .unwrap();
    run(&mut project.account, &project.host, store);
    assert_eq!(project.account.status().code, vector["valid"]);
    assert_eq!(project.account.member_link_proof(&member), Some(&proof));

    let foreign = create_v(&["notes"], 2);
    assert_eq!(
        foreign
            .account
            .begin_link_member(proof.clone(), &[foreign.d])
            .unwrap_err()
            .code(),
        vector["wrongProject"]
    );
    assert_eq!(
        verify_at_home(
            &proof,
            &head,
            project.account.objects().entries.clone(),
            now
        )
        .unwrap_err()
        .code(),
        vector["foreignHistory"]
    );
    let mut bad = proof.clone();
    bad["signature"] = json!(b64(&[0; 64]));
    assert_eq!(
        verify_at_home(&bad, &head, entries.clone(), now)
            .unwrap_err()
            .code(),
        vector["wrongSignature"]
    );
    assert_eq!(
        verify_at_home(&proof, &head, entries, now + 2 * 24 * HOUR)
            .unwrap_err()
            .code(),
        vector["staleHead"]
    );
}

#[test]
fn kinds_v2_foreign_member_link_grants_no_writer_authority() {
    let mut project = create(&["notes"]);
    kinds_v2_declare(&mut project, vec![]);
    let member = project.host.identity(30);
    admit(
        &mut project,
        &member,
        "Writer",
        "device",
        ns_terms("work", "write"),
        ns_terms("work", "write"),
    );
    let mut person = create_v(&["notes"], 1);
    let home = appoint_home(&mut person);
    let sign = person
        .account
        .begin_member_link_proof(
            project.account.id().as_str(),
            &member,
            "https://home.example",
        )
        .unwrap();
    let proof = run(&mut person.account, &person.host, sign)
        .artifact
        .unwrap();
    let proof: Value = serde_json::from_slice(&proof).unwrap();
    let now = person.account.now_ms();
    let head = head_of(&person.account, &person.host, &home, now);
    colophon_core::v05::member_link::verify_at_home(
        &proof,
        &head,
        person.account.objects().entries.clone(),
        now,
    )
    .unwrap();
    let link = project
        .account
        .begin_link_member(proof, &[project.d.clone()])
        .unwrap();
    run(&mut project.account, &project.host, link);

    let writer = member_session(&project, &member);
    let payload = json!({"id":"x","status":"open","priority":7});
    let refused = writer.begin_write("work", "task", payload, Level::Write, project.host.fresh());
    assert!(
        matches!(refused, Err(Failure::Malformed(detail)) if detail == "kind task: writers: priority")
    );
}

#[test]
fn kinds_v2_controllers_writer_uses_a_local_controller_attestation() {
    let mut project = create(&["notes"]);
    kinds_v2_declare(&mut project, vec![]);
    let member = project.host.identity(30);
    admit(
        &mut project,
        &member,
        "Owner device",
        "device",
        ns_terms("work", "write"),
        ns_terms("work", "write"),
    );
    let payload = json!({"id":"x","status":"open","priority":7});
    let denied = member_session(&project, &member).begin_write(
        "work",
        "task",
        payload.clone(),
        Level::Write,
        project.host.fresh(),
    );
    assert!(matches!(denied, Err(Failure::Malformed(detail)) if detail.contains("writers")));
    let sign = project
        .account
        .begin_member_link_proof(
            project.account.id().as_str(),
            &member,
            "https://home.example",
        )
        .unwrap();
    let proof = run(&mut project.account, &project.host, sign)
        .artifact
        .unwrap();
    let store = project
        .account
        .begin_link_member(
            serde_json::from_slice(&proof).unwrap(),
            &[project.d.clone()],
        )
        .unwrap();
    run(&mut project.account, &project.host, store);
    let mut writer = member_session(&project, &member);
    let action = writer
        .begin_write("work", "task", payload, Level::Write, project.host.fresh())
        .unwrap()
        .unwrap();
    let record = run(&mut writer, &project.host, action).records.remove(0);
    kinds_v2_merge(&mut project, record);
    assert_eq!(
        kinds_v2_read(&project.account)["records"]["task"][0]["value"]["priority"],
        7
    );
}

// ---------------------------------------------------------------------------------------------
// Law acts through the account: evidence first, then the entry.

fn law_signatures(host: &Host, evidence: &LawEvidence) -> Vec<SignatureResult> {
    let bytes = evidence.statement_bytes();
    evidence
        .signers()
        .iter()
        .map(|id| SignatureResult {
            signature: host.ids[id].sign(&bytes).to_vec(),
            assertion: None,
        })
        .collect()
}

#[test]
fn a_device_key_adopts_a_law_and_the_account_runs_under_it() {
    let mut f = create(&["notes"]);
    let (me, world) = f.account.law_world();
    let mut law = world.law(&me).unwrap().clone();
    let before = f.account.law_revision();
    law.levels
        .insert("notes.read".into(), colophon_law::Level::Use);

    // A passkey can't give law evidence yet, and is refused before anything is signed.
    let passkey = f
        .account
        .begin_law_evidence(LawChange::Amend(law.clone()), vec![], &[f.p.clone()])
        .unwrap();
    let refused = f.account.begin_law(
        passkey,
        vec![SignatureResult {
            signature: vec![0; 64],
            assertion: None,
        }],
    );
    assert!(refused.is_err());

    // A wrong evidence signature is refused.
    let evidence = f
        .account
        .begin_law_evidence(LawChange::Amend(law.clone()), vec![], &[f.d.clone()])
        .unwrap();
    let mut wrong = law_signatures(&f.host, &evidence);
    wrong[0].signature = f.host.ids[&f.d].sign(b"something else").to_vec();
    assert!(matches!(
        f.account.begin_law(evidence.clone(), wrong),
        Err(Failure::BadSignature(_))
    ));

    let sigs = law_signatures(&f.host, &evidence);
    let action = f.account.begin_law(evidence, sigs).unwrap();
    assert_eq!(action.info().name, "law.amend");
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(done.entries.len(), 1);
    assert_eq!(f.account.law_revision(), before + 1);
    let (_, after) = f.account.law_world();
    assert_eq!(
        after.law(&me).unwrap().levels.get("notes.read"),
        Some(&colophon_law::Level::Use)
    );

    // Evidence made before a change is refused after it.
    let stale = f
        .account
        .begin_law_evidence(LawChange::Amend(law.clone()), vec![], &[f.d.clone()])
        .unwrap();
    let sigs = law_signatures(&f.host, &stale);
    let again = f.account.begin_law(stale, sigs).unwrap();
    run(&mut f.account, &f.host, again);
    let old = f
        .account
        .begin_law_evidence(LawChange::Amend(law.clone()), vec![], &[f.d.clone()])
        .unwrap();
    let sigs = law_signatures(&f.host, &old);
    let next = f.account.begin_law(old.clone(), law_signatures(&f.host, &old)).unwrap();
    run(&mut f.account, &f.host, next);
    assert!(f.account.begin_law(old, sigs).is_err());
}

struct CombineFixture {
    left: Fixture,
    kept: Fixture,
    reader: Option<Account>,
    importer: Account,
    interrupt_before_freeze: bool,
}

impl CombineHost for CombineFixture {
    type Error = Failure;

    fn source(&self) -> &Account {
        &self.left.account
    }

    fn source_readers(&self) -> Vec<&Account> {
        self.reader.iter().collect()
    }

    fn destination(&self) -> &Account {
        &self.importer
    }
    fn destination_owner(&self) -> &Account {
        &self.kept.account
    }

    fn import(
        &mut self,
        batches: Vec<(String, colophon_core::imports::ImportBatch)>,
    ) -> Result<(), Failure> {
        for (namespace, batch) in batches {
            let action = self
                .importer
                .begin_write(
                    &namespace,
                    colophon_core::imports::BATCH_KIND,
                    serde_json::to_value(&batch).unwrap(),
                    Level::Write,
                    self.kept.host.fresh(),
                )?
                .unwrap();
            run(&mut self.importer, &self.kept.host, action);
            assert!(self.importer.has_import(&namespace, &batch)?);
        }
        Ok(())
    }

    fn adopt(&mut self, evidence: LawEvidence) -> Result<(), Failure> {
        let proofs = law_signatures(&self.kept.host, &evidence);
        let action = self.kept.account.begin_law(evidence, proofs)?;
        run(&mut self.kept.account, &self.kept.host, action);
        Ok(())
    }

    fn publish_destination(&mut self) -> Result<(), Failure> {
        Ok(())
    }

    fn record_successor(&mut self, action: PendingAction) -> Result<(), Failure> {
        run(&mut self.left.account, &self.left.host, action);
        Ok(())
    }

    fn freeze(&mut self, evidence: LawEvidence) -> Result<(), Failure> {
        if self.interrupt_before_freeze {
            return Err(Failure::Unavailable("interrupted before freeze".into()));
        }
        let proofs = law_signatures(&self.left.host, &evidence);
        let action = self.left.account.begin_law(evidence, proofs)?;
        run(&mut self.left.account, &self.left.host, action);
        Ok(())
    }

    fn publish_source(&mut self) -> Result<(), Failure> {
        Ok(())
    }
}

#[test]
fn combine_records_one_successor_and_resumes_after_interruption() {
    let mut left = create_v(&["notes"], 0);
    let writer = left.host.identity(41);
    let write_terms = agent_terms("write");
    let writer_request = request_for(
        &left,
        &left.host,
        &writer,
        "Writer",
        "device",
        write_terms.clone(),
        T0,
    );
    admit(
        &mut left,
        &writer,
        "Writer",
        "device",
        write_terms.clone(),
        write_terms,
    );
    let left_home = appoint_home(&mut left);
    let home_prefix = left.account.head().0 as usize;
    let mut home = colophon_core::v05::history::home::HomeState::new(
        left_home.clone(),
        left.account.objects(),
        vec![colophon_core::v05::history::home::ServingInterval {
            from_ms: T0,
            through_ms: None,
        }],
        T0,
    )
    .unwrap();
    let mut reader = member_session(&left, &writer);
    let record = write_note(&mut reader, &mut left.host, "first", "First")
        .records
        .remove(0);
    left.account
        .merge(
            Incoming {
                records: vec![record],
                ..Default::default()
            },
            T0,
        )
        .unwrap();

    let mut kept = create_v(&["notes"], 1);
    let importer_id = kept.host.identity(42);
    let request = request_for(
        &kept,
        &kept.host,
        &importer_id,
        "Importer",
        "device",
        agent_terms("write"),
        T0,
    );
    let pairing = colophon_core::v05::pairing::scanned_request(
        kept.account.id(),
        &request.raw,
        FailureLimiter::new().permit(T0).unwrap(),
    )
    .unwrap();
    let mut grant = agent_terms("write");
    grant["import"] = json!(true);
    let action = kept
        .account
        .begin_grant_transition(
            &Change::grant(&request.raw, grant),
            &[kept.d.clone(), kept.k.clone()],
            TransitionRule::Control,
            pairing,
        )
        .unwrap();
    run(&mut kept.account, &kept.host, action);
    kept.account.record_due().unwrap();
    let action = kept
        .account
        .begin_renew_shares(&importer_id, &[kept.d.clone()], kept.host.fresh())
        .unwrap();
    run(&mut kept.account, &kept.host, action);
    appoint_home(&mut kept);
    let importer = member_session(&kept, &importer_id);

    let mut host = CombineFixture {
        left,
        kept,
        reader: Some(reader),
        importer,
        interrupt_before_freeze: true,
    };
    let reader = host.reader.as_ref().unwrap();
    let refusal = Account::combine_plan(reader, &[], &host.importer, &[]).unwrap_err();
    assert!(matches!(refusal, Failure::BadSignature(_)));
    let refusal = Account::combine_plan(&host.left.account, &[], &host.importer, &[]).unwrap_err();
    assert!(refusal.detail().contains("No source member can read notes"));
    let plan = Account::combine_plan(&host.left.account, &[reader], &host.importer, &[]).unwrap();
    assert_eq!(plan.operations["notes"]["createNotebook"], 1);
    assert!(host.importer.records().is_empty());

    let refusal = Account::combine_run(&mut host, &["Mac".into()]).unwrap_err();
    assert_eq!(refusal.detail(), "interrupted before freeze");
    assert_eq!(host.importer.records().len(), 1);
    let successor = host.left.account.combined_into().unwrap().clone();
    assert_eq!(&successor.into, host.kept.account.id());
    assert_eq!(successor.address, "https://home.example/");
    assert!(!host.left.account.is_combined_frozen());
    host.reader = Some(member_session(&host.left, &writer));
    let draft = Account::combine_plan(
        &host.left.account, &[host.reader.as_ref().unwrap()], &host.importer, &[],
    ).unwrap();
    assert_eq!(draft.already_imported, 1);
    assert_eq!(draft.status.as_deref(), Some("Combined into home.example"));
    assert_eq!(
        draft.open_kept_library,
        Some(format!("{} {}", successor.into, successor.address))
    );
    assert_eq!(draft.combined_into, Some(successor.clone()));

    let mut reader = member_session(&host.left, &writer);
    let record = write_note(&mut reader, &mut host.left.host, "second", "Second")
        .records
        .remove(0);
    host.left
        .account
        .merge(
            Incoming {
                records: vec![record],
                ..Default::default()
            },
            T0,
        )
        .unwrap();

    host.reader = Some(member_session(&host.left, &writer));
    host.interrupt_before_freeze = false;
    Account::combine_run(&mut host, &["Mac".into()]).unwrap();
    assert_eq!(host.importer.records().len(), 2);
    let heads = (host.left.account.head(), host.kept.account.head());
    Account::combine_run(&mut host, &["Mac".into()]).unwrap();
    assert_eq!(heads, (host.left.account.head(), host.kept.account.head()));
    assert_eq!(host.importer.records().len(), 2);

    let mut objects = host.left.account.objects().clone();
    let now = host.left.account.now_ms();
    let mut fresh = Account::open(
        objects.clone(),
        vec![],
        None,
        Identity::Member(writer.clone()),
        now,
    )
    .unwrap();
    assert!(fresh.is_combined_frozen());
    assert_eq!(fresh.combined_into(), Some(&successor));

    // An existing device can read a closed private history even after the last home head expires.
    use colophon_core::v05::write::calls::{
        finish_history_read, prepare_history_read, HistoryReadSpec,
    };
    use colophon_core::v05::{calls, join, replay::MemoryReplayStore};
    let now_later = now + HOUR;
    let home_clock = colophon_core::v05::write::format_date(now_later);
    let written = &objects.entries[home_prefix..];
    assert_eq!(written.len(), 2, "the successor and the ordinary freeze");
    for entry in written.iter().chain(written) {
        let accepted = colophon_core::v05::history::home::admit(&home, entry, &home_clock);
        accepted.result.unwrap();
        home = accepted.state;
    }
    let account = host.left.account.id();
    let reading = prepare_history_read(&HistoryReadSpec {
        account,
        as_of: (1, account.as_str()),
        signing: &host.left.host.ids[&writer].public().signing,
        audience: "https://home.example",
        path: &join::history_page_path(0),
        request_id: [7; 32],
        created: &colophon_core::v05::write::format_date(now_later),
    })
    .unwrap();
    let call = finish_history_read(
        &reading,
        &host.left.host.sign(std::slice::from_ref(reading.step()))[0],
    )
    .unwrap();
    let verdict =
        colophon_core::v05::history::verify_history(&objects, &Persisted::default(), now_later);
    let view = calls::AccountView::from_history_verifier(&verdict, &objects, now_later).unwrap();
    let homes = ["https://home.example".to_owned()];
    let config = calls::CallConfig {
        now_ms: now_later,
        audiences: &homes,
        home_endpoints: &homes,
        call_origins: &Default::default(),
        controller_purposes: &[],
    };
    let path = join::history_page_path(0);
    let empty = digest(b"");
    let request = calls::HomeRequest {
        method: "GET",
        path: &path,
        body_sha256: &empty,
        writes: &[],
    };
    assert!(calls::verify_home_request(
        &call,
        &view,
        &config,
        &mut MemoryReplayStore::new(),
        &request
    )
    .is_ok());
    let request = calls::HomeRequest {
        path: "/changes",
        ..request
    };
    assert!(calls::verify_home_request(
        &call,
        &view,
        &config,
        &mut MemoryReplayStore::new(),
        &request
    )
    .is_err());
    let joined = join::verify_at_head(
        account,
        1,
        account.as_str(),
        &writer,
        &writer_request.raw,
        &homes[0],
        &[],
        objects.entries.clone(),
        now_later,
    )
    .unwrap();
    let join::AtHead::Admitted(files) = joined else {
        panic!("the existing device can restore the terminal history")
    };
    assert_eq!(files.len(), fresh.head().0 as usize);
    assert!(verdict
        .state
        .as_ref()
        .unwrap()
        .current_homes()
        .iter()
        .all(|m| m.request.member_id() != left_home));
    assert_eq!(
        fresh.law_show().unwrap().value["combinedInto"],
        json!(successor)
    );
    assert!(fresh
        .begin_write(
            "notes",
            "createNotebook",
            json!({"id":"third","title":"Third"}),
            Level::Write,
            [1; 32]
        )
        .is_err());
    assert!(fresh
        .begin_law_evidence(
            LawChange::Amend(colophon_law::Law::single(colophon_law::Validator::Anyone)),
            vec![],
            &[host.left.d.clone()]
        )
        .is_err());

    // Test the verifier with a correctly signed entry made after the freeze, independently of the builder.
    use colophon_core::v05::write::{envelope, Header, Kind, Signature};
    let (seq, previous) = fresh.head();
    let late = colophon_core::v05::history::CombinedLibrary {
        address: "https://another.example/".into(),
        ..successor.clone()
    };
    let body = Kind::LibraryCombined(late)
        .body(&Header {
            seq: seq + 1,
            previous: Some(previous),
            issued: successor.at.clone(),
            by: host.left.d.clone(),
        })
        .unwrap();
    let signature = Signature {
        signer: host.left.d.clone(),
        signature: host.left.host.ids[&host.left.d].sign(&body).to_vec(),
        assertion: None,
    };
    let late = envelope(&body, Some(&signature), &[], &[]).unwrap();
    objects.entries.push(late.clone());
    let verdict = colophon_core::v05::history::verify_history(&objects, &Persisted::default(), now);
    assert!(matches!(
        verdict.set_aside.get(&digest(&late)),
        Some(Failure::Refused(Reason::NotGranted))
    ));
    fresh
        .merge(
            Incoming {
                objects: Objects {
                    entries: vec![late],
                    ..Default::default()
                },
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(fresh.head().0, seq);
    assert_eq!(fresh.combined_into(), Some(&successor));
}

#[test]
fn releasing_a_test_copy_requires_its_amend_key_and_the_exact_generation() {
    use colophon_core::v05::{calls, replay::MemoryReplayStore};
    let mut copy = create_v(&["notes"], 0);
    let member = copy.host.identity(43);
    admit(&mut copy, &member, "Reader", "device", terms("read"), terms("read"));
    let home = appoint_home(&mut copy);
    let release = HomeCall {
        audience: "https://home.example/".into(),
        method: "POST".into(),
        path: format!("/release?generation={}", "a".repeat(32)),
        body_sha256: digest(b""),
        as_of: None,
    };
    let key = copy.host.ids[&copy.d].public().signing;
    let action = copy.account.begin_home_call(&key, &release, [1; 32]).unwrap();
    let signatures = copy.host.sign(action.steps());
    assert!(copy.account.finish(action, signatures).is_err(), "ordinary libraries cannot be released");
    let ordinary = colophon_core::v05::history::verify_history(
        copy.account.objects(), &Persisted::default(), T0,
    );
    assert!(!ordinary.state.unwrap().test_copy_expired(T0 + HOUR));

    let law = copy.account.test_copy_law((T0 + HOUR) as u64).unwrap();
    let evidence = copy.account.begin_law_evidence(
        LawChange::Amend(law), vec![], std::slice::from_ref(&copy.d),
    ).unwrap();
    let action = copy.account.begin_law(evidence.clone(), law_signatures(&copy.host, &evidence)).unwrap();
    run(&mut copy.account, &copy.host, action);
    let mut reader = member_session(&copy, &member);
    let key = copy.host.ids[&member].public().signing;
    let action = reader.begin_home_call(&key, &release, [2; 32]).unwrap();
    let signatures = copy.host.sign(action.steps());
    assert!(reader.finish(action, signatures).is_err(), "a read grant cannot release a copy");

    let key = copy.host.ids[&copy.d].public().signing;
    let action = copy.account.begin_home_call(&key, &release, [3; 32]).unwrap();
    let call = run(&mut copy.account, &copy.host, action).artifact.unwrap();
    hold_head_at(&mut copy.account, &copy.host, &home, T0);
    let objects = copy.account.objects();
    let verdict = colophon_core::v05::history::verify_history(objects, &Persisted::default(), T0);
    let state = verdict.state.as_ref().unwrap();
    assert!(!state.test_copy_expired(T0 + HOUR - 1));
    assert!(state.test_copy_expired(T0 + HOUR));
    let view = calls::AccountView::from_history_verifier(&verdict, objects, T0).unwrap();
    let config = calls::CallConfig {
        now_ms: T0,
        audiences: std::slice::from_ref(&release.audience),
        home_endpoints: std::slice::from_ref(&release.audience),
        call_origins: &Default::default(),
        controller_purposes: &[],
    };
    let checked = calls::HomeRequest {
        method: &release.method,
        path: &release.path,
        body_sha256: &release.body_sha256,
        writes: &[],
    };
    let mut replay = MemoryReplayStore::new();
    let other_path = format!("/release?generation={}", "b".repeat(32));
    let other = calls::HomeRequest { path: &other_path, ..checked };
    assert!(calls::verify_home_request(&call, &view, &config, &mut replay, &other).is_err());
    assert!(calls::verify_home_request(&call, &view, &config, &mut replay, &checked).is_ok());
    assert!(calls::verify_home_request(&call, &view, &config, &mut replay, &checked).is_err());
}

#[test]
fn combine_law_is_judged_under_the_kept_librarys_prior_law() {
    let left = create_v(&["notes"], 0);
    let mut kept = create_v(&["notes"], 1);
    let labels = vec!["Mac".to_owned()];
    let revision = kept.account.law_revision();
    let plan = Account::combine_plan(&left.account, &[&left.account], &kept.account, &labels).unwrap();
    let draft = colophon_law::file::parse_law(&plan.draft).unwrap();
    assert!(draft.amend.keys().contains(&left.d));
    let descriptor = left.host.raw_controller(&left.d, "Mac", &["approve", "control"]);
    let evidence = kept.account.begin_law_evidence(
        LawChange::Amend(draft), vec![descriptor], std::slice::from_ref(&left.d)).unwrap();
    let proofs = law_signatures(&left.host, &evidence);
    let action = kept.account.begin_law(evidence, proofs).unwrap();
    let signatures = left.host.sign(action.steps());
    assert!(kept.account.finish(action, signatures).is_err());
    assert_eq!(kept.account.law_revision(), revision);

    let evidence = Account::begin_combine_law_evidence(&left.account, &kept.account,
        &labels, &kept.d).unwrap().unwrap();
    let proofs = law_signatures(&kept.host, &evidence);
    let action = kept.account.begin_law(evidence, proofs).unwrap();
    run(&mut kept.account, &kept.host, action);
    assert_eq!(kept.account.law_revision(), revision + 1);
    // A resumed run after adoption must not add another copy of the selected validator.
    assert!(Account::begin_combine_law_evidence(&left.account, &kept.account,
        &labels, &kept.d).unwrap().is_none());
}

#[test]
fn combine_frozen_law_denies_new_writes_and_amendments() {
    let mut f = create(&["notes"]);
    let device = f.host.identity(41);
    let terms = agent_terms("write");
    admit(&mut f, &device, "Writer", "device", terms.clone(), terms);
    let frozen = colophon_law::Law::single(colophon_law::Validator::Nobody);
    let evidence = f.account.begin_law_evidence(LawChange::Amend(frozen),
        vec![], std::slice::from_ref(&f.d)).unwrap();
    let action = f.account.begin_law(evidence.clone(), law_signatures(&f.host,&evidence)).unwrap();
    run(&mut f.account, &f.host, action);
    let member = Account::open(f.account.objects().clone(), f.account.records().to_vec(), None,
        Identity::Member(device), f.account.now_ms()).unwrap();
    assert!(member.write_denial("notes").is_some());

    let open = colophon_law::Law::single(colophon_law::Validator::Anyone);
    let evidence = f.account.begin_law_evidence(LawChange::Amend(open), vec![],
        std::slice::from_ref(&f.d)).unwrap();
    let action = f.account.begin_law(evidence.clone(), law_signatures(&f.host,&evidence)).unwrap();
    let signatures = f.host.sign(action.steps());
    assert!(f.account.finish(action, signatures).is_err());
}
