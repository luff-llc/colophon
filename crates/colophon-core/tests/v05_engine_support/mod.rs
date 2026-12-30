//! The host side of the 0.5 journeys: software and synthetic-WebAuthn keys, an account creation
//! fixture, an in-memory record source, a simulated home.
#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::cloned_ref_to_slice_refs,
    clippy::too_many_arguments
)]
#[path = "../data_modules/mod.rs"]
pub(crate) mod data_modules;

use base64::{engine::general_purpose::STANDARD, Engine};
use colophon_core::keys::testing::SyntheticAuthenticator;
use colophon_core::v05::account::*;
use colophon_core::v05::encoding::{canonical, digest};
use colophon_core::v05::history::{Objects, Persisted};

/// The host's device-held key for stored verifier state.
pub const KEY: [u8; 32] = [0x5a; 32];
use colophon_core::v05::ids::key_id;
use colophon_core::v05::pairing::{ExistingWaiting, FailureLimiter, Joiner, TransferKey};
use colophon_core::v05::records::{HeldRecord, Level};
use colophon_core::v05::slots::{
    answer_with_identity, OpeningInput, OpeningSecret, PrfAssertion, PrfRequest, PrfResult,
    SlotPlan,
};
use colophon_core::v05::vault::{kit_identity, PrfOutput, SoftwareIdentity};
use colophon_core::v05::write::authority::TransitionRule;
use colophon_core::v05::write::calls::RequestSpec;
use colophon_core::v05::write::{SignatureResult, SigningStep};
use colophon_core::v05::{Failure, Reason};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const T0: i64 = 1_794_384_000_000; // 2026-11-11T08:00:00Z
pub const SEC: i64 = 1_000;
pub const HOUR: i64 = 3_600 * SEC;
pub const RP: &str = "id.example.com";
pub const ORIGIN: &str = "https://id.example.com";

pub fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

// ---------------------------------------------------------------------------------------------
// The host.

pub struct Host {
    pub ids: BTreeMap<String, SoftwareIdentity>,
    pub passkey: Option<(SyntheticAuthenticator, String)>,
    pub counter: u32,
}
impl Host {
    pub fn new() -> Self {
        Self {
            ids: BTreeMap::new(),
            passkey: None,
            counter: 0,
        }
    }
    /// A software identity from a fixed byte: its ID.
    pub fn identity(&mut self, n: u8) -> String {
        let i = SoftwareIdentity::from_seed(&[n; 32]).unwrap();
        let id = i.id();
        self.ids.insert(id.clone(), i);
        id
    }
    pub fn kit(&mut self, n: u8) -> String {
        let i = kit_identity(&[n; 32]).unwrap();
        let id = i.id();
        self.ids.insert(id.clone(), i);
        id
    }
    pub fn passkey(&mut self) -> String {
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
    pub fn raw_controller(&self, id: &str, label: &str, roles: &[&str]) -> Value {
        let p = self.ids[id].public();
        json!({"key": {"form": "raw", "signing": b64(&p.signing), "agreement": b64(&p.agreement)},
               "label": label, "roles": roles})
    }
    pub fn passkey_controller(&self, label: &str, roles: &[&str]) -> Value {
        let sk = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let point = sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        json!({"key": {"form": "webauthn", "signing": b64(&point), "rp": RP, "credential": "AQ=="},
               "label": label, "roles": roles, "verification": true})
    }
    pub fn fresh(&mut self) -> [u8; 32] {
        self.counter += 1;
        let mut seed = [self.counter as u8; 32];
        seed[..4].copy_from_slice(&self.counter.to_le_bytes());
        seed
    }
    /// Each signer's signature over the statement of a change of law.
    pub fn vote(&self, evidence: &LawEvidence) -> Vec<SignatureResult> {
        let bytes = evidence.statement_bytes();
        evidence
            .signers()
            .iter()
            .map(|id| match (self.ids.get(id), &self.passkey) {
                (Some(key), _) => SignatureResult {
                    signature: key.sign(&bytes).to_vec(),
                    assertion: None,
                },
                (None, Some((auth, passkey))) if passkey == id => {
                    let a = auth.assertion(&bytes, RP, ORIGIN, 0x05, false).unwrap();
                    SignatureResult {
                        signature: a.signature,
                        assertion: Some((a.assertion.authenticator_data, a.assertion.client_data)),
                    }
                }
                _ => panic!("no key {id}"),
            })
            .collect()
    }
    pub fn sign(&self, steps: &[SigningStep]) -> Vec<SignatureResult> {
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
    pub fn prf(&self, salt: &[u8]) -> PrfOutput {
        let mut h = Sha256::new();
        h.update(b"test-prf");
        h.update(salt);
        PrfOutput::from_host(&h.finalize()).unwrap()
    }
    pub fn answer_prf(&self, reqs: &[PrfRequest]) -> Vec<PrfResult> {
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
    pub fn answer_unlock(&self, inputs: &[OpeningInput]) -> Vec<OpeningSecret> {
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
    pub fn answer_epochs(&self, member: &str, steps: Vec<EpochAgreement>) -> Vec<EpochSecret> {
        steps
            .into_iter()
            .map(|s| EpochSecret {
                shared: self.ids[member].agree(&s.peer).unwrap(),
                step: s,
            })
            .collect()
    }
}

thread_local! {
    static OLD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// From here on, this test's libraries are founded and written as they were before 1.0: a member
/// comes in by a grant and a home by a transition. The reader still opens such histories.
pub fn before_v1() {
    OLD.with(|old| old.set(true));
}

pub fn old() -> bool {
    OLD.with(std::cell::Cell::get)
}

/// Start a library, as before 1.0 when the test asks for that.
pub fn found(
    params: CreateParams,
    me: Identity,
    now_ms: i64,
    modules: colophon_core::domain::ModuleRegistry,
) -> colophon_core::v05::Result<Creation> {
    if old() {
        Creation::begin_before_v1(params, me, now_ms, modules)
    } else {
        Creation::begin_with_modules(params, me, now_ms, modules)
    }
}

/// What a host signs: an action, or a change of law that needs its statement signed first.
pub trait Signed {
    fn action(self, a: &Account, host: &Host) -> PendingAction;
}
impl Signed for PendingAction {
    fn action(self, _: &Account, _: &Host) -> PendingAction {
        self
    }
}
impl Signed for LawEvidence {
    fn action(self, a: &Account, host: &Host) -> PendingAction {
        let votes = host.vote(&self);
        a.begin_law(self, votes).unwrap()
    }
}

pub fn run(a: &mut Account, host: &Host, action: impl Signed) -> Finished {
    let action = action.action(a, host);
    let sigs = host.sign(action.steps());
    a.finish(action, sigs).unwrap()
}

/// Do one named act of the law, signed by the device key.
pub fn act(f: &mut Fixture, name: &str, args: Value) -> Finished {
    let seed = f.host.fresh();
    let evidence = f
        .account
        .begin_act(name, &args, vec![], std::slice::from_ref(&f.d), Some(seed))
        .unwrap();
    run(&mut f.account, &f.host, evidence)
}

/// The acts that let homes in, and what was checked of each: the home at `address` answered with
/// `request`.
pub fn home_acts(
    account: &Account,
    homes: &[(&str, &[u8])],
) -> (Vec<(String, Value)>, Vec<Admission>) {
    homes
        .iter()
        .map(|(address, request)| {
            let args = json!({"request": b64(request), "terms": {"serves": ["home"]}});
            let home = HomeRequestFetched::from_home(account.id(), address, request).unwrap();
            (("home.add".to_owned(), args), Admission::Home(home))
        })
        .unzip()
}

/// Let homes in by one change of law, signed by the device key.
pub fn let_homes_in(f: &mut Fixture, homes: &[(&str, &[u8])]) -> Finished {
    let (acts, admissions) = home_acts(&f.account, homes);
    let seed = f.host.fresh();
    let evidence = f
        .account
        .begin_acts_admitting(&acts, admissions, vec![], std::slice::from_ref(&f.d), Some(seed))
        .unwrap();
    run(&mut f.account, &f.host, evidence)
}

pub struct Fixture {
    pub host: Host,
    pub d: String,
    pub p: String,
    pub k: String,
    pub account: Account,
}

pub fn params(host: &mut Host, d: &str, p: &str, k: &str, namespaces: &[&str]) -> CreateParams {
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
pub fn create(namespaces: &[&str]) -> Fixture {
    create_v(namespaces, 0)
}
/// The same, with every key different (`v`): another account.
pub fn create_v(namespaces: &[&str], v: u8) -> Fixture {
    create_with_owner_label(namespaces, v, "Mac")
}

pub fn create_with_owner_label(namespaces: &[&str], v: u8, owner_label: &str) -> Fixture {
    let mut host = Host::new();
    host.counter = u32::from(v) * 50;
    let d = host.identity(10 + v);
    let k = host.kit(20 + v);
    let p = host.passkey();
    let mut params = params(&mut host, &d, &p, &k, namespaces);
    params.controllers[0]["label"] = json!(owner_label);
    let mut creation = found(
        params,
        Identity::Controller(d.clone()),
        T0,
        data_modules::registry(),
    )
    .unwrap();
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

pub fn terms(access: &str) -> Value {
    json!({"records": [{"namespace": "notes", "access": access}]})
}

// ---------------------------------------------------------------------------------------------
// Create and unlock.
pub fn request_for(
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
pub fn admit(f: &mut Fixture, member: &str, label: &str, kind: &str, asked: Value, granted: Value) {
    let host = &f.host;
    let req = request_for(f, host, member, label, kind, asked, f.account.now_ms());
    let seed = f.host.fresh();
    let pairing = paired(f, &req);
    if old() {
        let action = f
            .account
            .begin_grant(&req.raw, granted, &[f.d.clone()], seed, pairing)
            .unwrap();
        run(&mut f.account, &f.host, action);
        return;
    }
    let action = f
        .account
        .begin_approve(&req.raw, granted, &[f.d.clone()], seed, pairing)
        .unwrap();
    run(&mut f.account, &f.host, action);
}

/// A confirmed pairing for `req`: the approving device scanned the request from the joining
/// device's screen (§7.3, §9.1).
pub fn paired(f: &Fixture, req: &AccessRequest) -> colophon_core::v05::pairing::ConfirmedPairing {
    paired_on(&f.account, req)
}
/// The same, on `a`'s account at `a`'s time.
pub fn paired_on(
    a: &Account,
    req: &AccessRequest,
) -> colophon_core::v05::pairing::ConfirmedPairing {
    colophon_core::v05::pairing::scanned_request(
        a.id(),
        &req.raw,
        FailureLimiter::new().permit(a.now_ms()).unwrap(),
    )
    .unwrap()
}

pub fn agent_terms(access: &str) -> Value {
    json!({"records": [{"namespace": "notes", "access": access}],
           "expires": colophon_core::v05::write::format_date(T0 + 7 * 24 * HOUR)})
}

/// A member's session: opened from the controller's objects and unlocked through its shares.
pub fn member_session(f: &Fixture, member: &str) -> Account {
    let mut m = Account::open_with_modules(
        f.account.objects().clone(),
        f.account.records().to_vec(),
        None,
        Identity::Member(member.to_string()),
        f.account.now_ms(),
        &data_modules::registry(),
    )
    .unwrap();
    let steps = m.begin_unlock_epochs();
    assert!(!steps.is_empty(), "the member holds a share");
    let results = f.host.answer_epochs(member, steps);
    m.finish_unlock_epochs(results).unwrap();
    m
}

pub fn unlock_controller(host: &Host, a: &mut Account, id: &str) {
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
pub fn merge_done(a: &mut Account, done: &Finished, now: i64) -> Changes {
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

// ---------------------------------------------------------------------------------------------
// An in-memory record source.

use colophon_core::v05::engine::RecordSource;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Inner {
    /// Files that are there and can't be read now.
    unreadable: BTreeSet<String>,
    files: BTreeMap<String, Vec<u8>>,
    versions: BTreeMap<String, u64>,
    versioned: bool,
    reads: u64,
}
/// Host storage the engine reads from: clonable, so a test keeps a handle while the engine
/// owns another.
#[derive(Clone, Default)]
pub struct MemSource {
    inner: Arc<Mutex<Inner>>,
}
impl MemSource {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn versioned() -> Self {
        let s = Self::default();
        s.inner.lock().unwrap().versioned = true;
        s
    }
    pub fn put(&self, path: &str, bytes: Vec<u8>) {
        let mut i = self.inner.lock().unwrap();
        *i.versions.entry(path.to_string()).or_default() += 1;
        let old = i.files.insert(path.to_string(), bytes);
        // An entry is written once, as on any device's storage.
        assert!(old.is_none_or(|old| !path.starts_with("authority/") || old == i.files[path]), "{path}");
    }
    pub fn get(&self, path: &str) -> Option<Vec<u8>> {
        self.inner.lock().unwrap().files.get(path).cloned()
    }
    pub fn remove(&self, path: &str) {
        self.inner.lock().unwrap().files.remove(path);
    }
    /// Whether the file at `path` can be read.
    pub fn readable(&self, path: &str, readable: bool) {
        let unreadable = &mut self.inner.lock().unwrap().unreadable;
        if readable { unreadable.remove(path); } else { unreadable.insert(path.to_string()); }
    }
    pub fn listing(&self) -> Vec<String> {
        self.inner.lock().unwrap().files.keys().cloned().collect()
    }
    pub fn reads(&self) -> u64 {
        self.inner.lock().unwrap().reads
    }
    /// Store what a finished action produced.
    pub fn publish(&self, f: &Finished) {
        for (p, b) in stores_of(f) {
            self.put(&p, b);
        }
    }
    pub fn publish_stores(&self, stores: &[(String, Vec<u8>)]) {
        for (p, b) in stores {
            self.put(p, b.clone());
        }
    }
    /// Store every object an account holds.
    pub fn store_account(&self, a: &Account) {
        for e in &a.objects().entries {
            self.put(&format!("authority/{:08}.json", entry_seq(e)), e.clone());
        }
        for p in &a.objects().pending {
            self.put(&pending_path(p), p.clone());
        }
        for r in a.records() {
            self.put(&r.path, r.bytes.clone());
        }
    }
}
impl RecordSource for MemSource {
    fn read_unlisted(&self, path: &str) -> colophon_core::Result<Option<Vec<u8>>> {
        let there = self.get(path).is_some();
        there.then(|| self.read(path)).transpose()
    }
    fn read(&self, path: &str) -> colophon_core::Result<Vec<u8>> {
        let mut i = self.inner.lock().unwrap();
        i.reads += 1;
        if i.unreadable.contains(path) {
            return Err(colophon_core::Error(format!("not now: {path}")));
        }
        i.files
            .get(path)
            .cloned()
            .ok_or_else(|| colophon_core::Error(format!("missing {path}")))
    }
    fn read_blob(&self, path: &str) -> colophon_core::Result<colophon_core::blobs::BlobRead> {
        let i = self.inner.lock().unwrap();
        Ok(i.files.get(path).cloned().map_or(
            colophon_core::blobs::BlobRead::Missing,
            colophon_core::blobs::BlobRead::Available,
        ))
    }
    fn content_version(&self, path: &str) -> colophon_core::Result<Option<String>> {
        let i = self.inner.lock().unwrap();
        Ok(i.versioned
            .then(|| i.versions.get(path).map(|v| v.to_string()))
            .flatten())
    }
}

pub fn stores_of(f: &Finished) -> Vec<(String, Vec<u8>)> {
    let paths = f.record_paths();
    let mut bytes: Vec<Vec<u8>> = f.entries.iter().map(|(_, b)| b.clone()).collect();
    bytes.extend(f.pending.iter().cloned());
    bytes.extend(f.records.iter().map(|r| r.bytes.clone()));
    assert_eq!(paths.len(), bytes.len());
    paths.into_iter().zip(bytes).collect()
}
pub fn entry_seq(bytes: &[u8]) -> u64 {
    let v: Value = serde_json::from_slice(bytes).unwrap();
    let body = STANDARD.decode(v["body"].as_str().unwrap()).unwrap();
    let b: Value = serde_json::from_slice(&body).unwrap();
    b["seq"].as_u64().unwrap()
}
pub fn pending_path(bytes: &[u8]) -> String {
    let v: Value = serde_json::from_slice(bytes).unwrap();
    let body = STANDARD.decode(v["body"].as_str().unwrap()).unwrap();
    let b: Value = serde_json::from_slice(&body).unwrap();
    let dir = match b["protocol"].as_str().unwrap() {
        "colophon/veto/5" => "vetoes",
        "colophon/receipt/5" => {
            return format!(
                "receipts/{}/{}.receipt.json",
                b["object"].as_str().unwrap(),
                b["by"].as_str().unwrap()
            )
        }
        _ => "transitions",
    };
    format!("{dir}/{}.json", digest(&body))
}

pub fn terms_for(namespaces: &[(&str, &str)]) -> Value {
    json!({"records": namespaces.iter().map(|(n, a)| json!({"namespace": n, "access": a})).collect::<Vec<_>>()})
}

/// A fixed-seed shuffle (xorshift).
pub fn shuffled<T: Clone>(items: &[T], mut seed: u64) -> Vec<T> {
    let mut v = items.to_vec();
    for i in (1..v.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        v.swap(i, (seed % (i as u64 + 1)) as usize);
    }
    v
}

// ---------------------------------------------------------------------------------------------
// A simulated home: the relay's wire (0.3 §8, 0.5 §14) over `history::home` admission.

use colophon_core::v05::engine::exchange::{Fault, Method, Request, Response, Step};
use colophon_core::v05::readers;
use colophon_core::v05::engine::Engine as AccountEngine;
use colophon_core::v05::history::home::{
    admit as home_admit, admit_pending_batch, HomeState, ServingInterval,
};
use colophon_core::v05::write::calls::prepare_receipt;
use colophon_core::v05::write::format_date;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub trait Wire {
    fn call(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response;
}

#[derive(Clone)]
pub struct SimHome {
    pub id: String,
    pub base: String,
    pub state: HomeState,
    pub entries: BTreeMap<u64, Vec<u8>>,
    pub files: BTreeMap<String, Vec<u8>>,
    /// The change log, in the order the home accepted each path (a replacement appears again).
    pub log: Vec<String>,
    pub requests: Vec<String>,
    pub account: String,
    /// Serve `POST /records/batch` (0.6 W1). Off, the home answers it 405, as a 0.5.2 home does.
    pub batch: bool,
    /// The batch answer budget in bytes (4 MiB at a real home): past it the answer is truncated.
    pub batch_budget: usize,
    /// Answer 401 to every request a real home guards (§13.4, §14) that carries no
    /// `Authorization: Colophon` call. The call itself is not judged here.
    pub require_calls: bool,
    /// Says that it reads what this version writes, as a home of this version does.
    pub up_to_date: bool,
    /// Serve the 0.6 stream: `POST /stream/ticket` and [`SimHome::stream_connect`]. Off, the
    /// ticket route answers 404, as a 0.5 home does.
    pub stream: bool,
    /// Tickets minted and not yet presented: ticket to the time it was minted.
    pub tickets: BTreeMap<String, i64>,
    pub minted: u64,
}
fn resp(status: u16, body: Value) -> Response {
    Response {
        status,
        headers: vec![],
        body: serde_json::to_vec(&body).unwrap(),
    }
}
fn bytes_resp(status: u16, body: Vec<u8>) -> Response {
    Response {
        status,
        headers: vec![],
        body,
    }
}
fn q_get(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}
impl SimHome {
    /// A home that holds the history `f.account` holds now.
    pub fn new(f: &Fixture, home: &str, base: &str, now_ms: i64) -> Self {
        Self::holding(&f.account, f.account.objects(), home, base, now_ms)
    }
    /// A newly appointed home given the history `account` holds now, without the heads of the
    /// homes before it.
    pub fn of_account(account: &Account, home: &str, base: &str, now_ms: i64) -> Self {
        let objects = Objects {
            heads: Vec::new(),
            ..account.objects().clone()
        };
        Self::holding(account, &objects, home, base, now_ms)
    }
    fn holding(account: &Account, objects: &Objects, home: &str, base: &str, now_ms: i64) -> Self {
        let state = HomeState::new(
            home.to_string(),
            objects,
            vec![ServingInterval {
                from_ms: 0,
                through_ms: None,
            }],
            now_ms,
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        let mut entries = BTreeMap::new();
        for e in &objects.entries {
            entries.insert(entry_seq(e), e.clone());
        }
        let mut files = BTreeMap::new();
        let mut log = Vec::new();
        for (s, e) in &entries {
            let p = format!("authority/{s:08}.json");
            files.insert(p.clone(), e.clone());
            log.push(p);
        }
        Self {
            id: home.to_string(),
            base: base.trim_end_matches('/').to_string(),
            state,
            entries,
            files,
            log,
            requests: Vec::new(),
            account: account.id().as_str().to_string(),
            batch: true,
            batch_budget: 4 * 1024 * 1024,
            require_calls: false,
            up_to_date: false,
            stream: true,
            tickets: BTreeMap::new(),
            minted: 0,
        }
    }
    pub fn head_seq(&self) -> u64 {
        self.entries.keys().max().copied().unwrap_or(0)
    }
    pub fn head_env(&self, host: &Host, now_ms: i64) -> Option<Vec<u8>> {
        let seq = self.head_seq();
        if seq == 0 {
            return None;
        }
        let e = &self.entries[&seq];
        let v: Value = serde_json::from_slice(e).unwrap();
        let body = STANDARD.decode(v["body"].as_str().unwrap()).unwrap();
        let body = canonical(&json!({
            "protocol": "colophon/head/5", "account": self.account,
            "authority": {"seq": seq, "digest": digest(&body)}, "by": self.id,
            "issued": format_date(now_ms),
        }))
        .unwrap();
        Some(
            canonical(
                &json!({"body": b64(&body), "signature": b64(&host.ids[&self.id].sign(&body))}),
            )
            .unwrap(),
        )
    }
    fn sign_receipts(
        &mut self,
        host: &Host,
        reqs: Vec<colophon_core::v05::history::home::ReceiptToSign>,
        now_ms: i64,
    ) -> Vec<Value> {
        let now = format_date(now_ms);
        let mut out = Vec::new();
        for r in reqs {
            let prepared = prepare_receipt(&r).unwrap();
            let sig = SignatureResult {
                signature: host.ids[&self.id].sign(prepared.step().body()).to_vec(),
                assertion: None,
            };
            if let Ok((env, next)) =
                colophon_core::v05::write::calls::finish_receipt(&self.state, &prepared, &sig, &now)
            {
                self.state = next;
                out.push(serde_json::from_slice(&env).unwrap());
            }
        }
        out
    }
    pub fn store(&mut self, path: &str, bytes: Vec<u8>) {
        self.files.insert(path.to_string(), bytes);
        self.log.push(path.to_string());
    }
    /// The batch read, as `relay.js` serves it: 1–256 unique paths, items in order, a 4 MiB
    /// (`batch_budget`) answer truncated before the item that does not fit.
    fn serve_batch(&self, body: &[u8]) -> Response {
        let Ok(v) = serde_json::from_slice::<Value>(body) else {
            return resp(400, json!({}));
        };
        let Some(paths) = v["paths"].as_array() else {
            return resp(400, json!({}));
        };
        let paths: Vec<String> = paths
            .iter()
            .filter_map(|p| p.as_str().map(str::to_string))
            .collect();
        let unique: BTreeSet<&String> = paths.iter().collect();
        if paths.is_empty()
            || paths.len() > 256
            || unique.len() != paths.len()
            || body.len() > 65_536
        {
            return resp(400, json!({}));
        }
        let mut items = Vec::new();
        let mut used = b"{\"records\":[],\"truncated\":false}".len();
        let mut truncated = false;
        for p in &paths {
            let item = match self.files.get(p) {
                Some(b) => {
                    let full = json!({"path": p, "status": 200,
                        "etag": format!("\"{}\"", hex(&Sha256::digest(b))), "bytes": b64(b)});
                    if serde_json::to_vec(&full).unwrap().len() + 1 + 48 > self.batch_budget {
                        json!({"path": p, "status": 413,
                            "etag": format!("\"{}\"", hex(&Sha256::digest(b))), "size": b.len()})
                    } else {
                        full
                    }
                }
                None => json!({"path": p, "status": 404}),
            };
            let size = serde_json::to_vec(&item).unwrap().len() + 1;
            if used + size > self.batch_budget {
                truncated = true;
                break;
            }
            used += size;
            items.push(item);
        }
        resp(200, json!({"records": items, "truncated": truncated}))
    }
    /// The change-log entry at `index` as `/changes` and the stream list it.
    pub fn change_entry(&self, index: usize) -> Value {
        let p = &self.log[index];
        json!({"path": p, "size": self.files[p].len(), "sha256": hex(&Sha256::digest(&self.files[p]))})
    }
    /// Open the stream with the URL a client built (`ws(s)://…/stream?ticket=…[&after=…]`): the
    /// ticket is consumed whether or not the connection then succeeds. On success, the
    /// connection and the frames the home sends first (`hello`, then the replay).
    pub fn stream_connect(
        &mut self,
        url: &str,
        now_ms: i64,
    ) -> Result<(SimConn, Vec<String>), Response> {
        self.requests.push("Get /stream".into());
        let query = url.split_once('?').map(|(_, q)| q).unwrap_or("");
        let Some(ticket) = q_get(query, "ticket") else {
            return Err(resp(401, json!({"result": "refused:ticket"})));
        };
        let minted = self.tickets.remove(&ticket);
        if minted.is_none_or(|t| now_ms > t + 30_000) {
            return Err(resp(403, json!({"result": "refused:ticket"})));
        }
        let mut conn = SimConn {
            n: 0,
            sent: self.log.len(),
            head: self.head_seq(),
        };
        let cursor = self.log.len().to_string();
        let mut frames = vec![conn.frame(json!({
            "type": "hello", "protocol": "colophon/home-stream/6", "account": self.account,
            "home": self.id, "instance": "sim", "cursor": cursor,
            "head": null, "notice": 0, "principal": "member:x", "expiresAt": null,
            "namespaces": [], "limits": {"frameBytes": 16384, "messageBytes": 20480,
                "subscriptions": 64, "framesPerSecond": 50, "bytesPerSecond": 262144,
                "retainMs": 60000, "pingMs": 20000, "idleMs": 60000, "resumeEntries": 1024},
        }))];
        if let Some(after) = q_get(query, "after") {
            match after.parse::<usize>() {
                Ok(a) if a <= self.log.len() && self.log.len() - a <= 1024 => {
                    for i in a..self.log.len() {
                        frames.push(conn.frame(json!({"type": "change",
                            "cursor": (i + 1).to_string(), "entry": self.change_entry(i)})));
                    }
                }
                Ok(a) if a <= self.log.len() => frames.push(
                    conn.frame(json!({"type": "resync", "reason": "tooFar", "after": after})),
                ),
                _ => frames
                    .push(conn.frame(json!({"type": "resync", "reason": "gone", "after": after}))),
            }
        }
        Ok((conn, frames))
    }
    /// The live frames for `conn` since it last pumped: a `change` per new log entry and a
    /// `head` when the history grew.
    pub fn stream_pump(&self, conn: &mut SimConn) -> Vec<String> {
        let mut out = Vec::new();
        for i in conn.sent..self.log.len() {
            out.push(
                conn.frame(json!({"type": "change", "cursor": (i + 1).to_string(),
                "entry": self.change_entry(i)})),
            );
        }
        conn.sent = self.log.len();
        if self.head_seq() > conn.head {
            conn.head = self.head_seq();
            out.push(
                conn.frame(json!({"type": "head", "home": self.id, "seq": conn.head,
                "digest": "0".repeat(64)})),
            );
        }
        out
    }
}

/// One open stream connection of a [`SimHome`]: its frame numbering and what it has been sent.
#[derive(Clone, Debug)]
pub struct SimConn {
    pub n: u64,
    pub sent: usize,
    pub head: u64,
}
impl SimConn {
    /// Number and encode a frame.
    pub fn frame(&mut self, mut v: Value) -> String {
        self.n += 1;
        v["n"] = json!(self.n);
        serde_json::to_string(&v).unwrap()
    }
}
impl Wire for SimHome {
    fn call(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response {
        let mut answer = self.answer(host, req, now_ms);
        if self.up_to_date {
            answer.headers.push((readers::HEADER.into(), readers::READS.to_string()));
        }
        answer
    }
}
impl SimHome {
    pub fn answer(&mut self, host: &Host, req: &Request, now_ms: i64) -> Response {
        let rest = req
            .url
            .strip_prefix(&self.base)
            .expect("another home's URL");
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        self.requests.push(format!("{:?} {}", req.method, path));
        let now = format_date(now_ms);
        let has_call = req
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v.starts_with("Colophon "));
        let open = path == "/head"
            || (req.method == Method::Post && (path == "/authority" || path == "/pending"))
            || (req.method == Method::Put && path.starts_with("/records/heads/"));
        let calls_needed = (self.require_calls && !open)
            || (path == "/records/batch" && self.batch)
            || (path == "/stream/ticket" && self.stream);
        if calls_needed && !has_call {
            return Response {
                status: 401,
                headers: vec![("WWW-Authenticate".into(), "Colophon".into())],
                body: b"{}".to_vec(),
            };
        }
        match (req.method, path) {
            (Method::Post, "/records/batch") if !self.batch => resp(405, json!({})),
            (Method::Post, "/records/batch") => self.serve_batch(&req.body),
            (Method::Post, "/stream/ticket") if !self.stream => resp(404, json!({})),
            (Method::Post, "/stream/ticket") => {
                if !req.body.is_empty() {
                    return resp(400, json!({}));
                }
                self.minted += 1;
                let ticket = format!("{:0>43}", self.minted);
                self.tickets.insert(ticket.clone(), now_ms);
                resp(
                    200,
                    json!({"ticket": ticket, "expires": now_ms + 30_000, "path": "/stream"}),
                )
            }
            (Method::Get, "/head") => match self.head_env(host, now_ms) {
                Some(h) => bytes_resp(200, h),
                None => resp(404, json!({})),
            },
            (Method::Get, "/authority") => {
                let after: u64 = q_get(query, "after")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let limit: usize = q_get(query, "limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(64);
                let all: Vec<&Vec<u8>> = self.entries.range(after + 1..).map(|(_, e)| e).collect();
                let page: Vec<&Vec<u8>> = all.iter().take(limit.min(64)).copied().collect();
                let held = self.state.persisted().unwrap().objects().map(|o| o.pending.clone());
                let held = held.unwrap_or_default();
                let receipts = colophon_core::v05::history::home::authority_receipts(page.iter().copied(), &held);
                let json = |list: &[&Vec<u8>]| -> Vec<Value> {
                    list.iter().map(|bytes| serde_json::from_slice(bytes).unwrap()).collect()
                };
                resp(
                    200,
                    json!({"entries": json(&page), "receipts": json(&receipts), "more": all.len() > limit.min(64)}),
                )
            }
            (Method::Post, "/authority") => {
                let v: Value = serde_json::from_slice(&req.body).unwrap();
                let mut receipts = Vec::new();
                for e in v["entries"].as_array().unwrap() {
                    let b = canonical(e).unwrap();
                    let a = home_admit(&self.state, &b, &now);
                    self.state = a.state.clone();
                    match a.result {
                        Ok(()) => {
                            let seq = entry_seq(&b);
                            self.entries.entry(seq).or_insert_with(|| b.clone());
                            let p = format!("authority/{seq:08}.json");
                            if !self.files.contains_key(&p) {
                                self.store(&p, b);
                            }
                            receipts.extend(self.sign_receipts(host, a.receipts, now_ms));
                        }
                        Err(colophon_core::v05::history::home::Refusal::Conflict) => {
                            let h = self
                                .head_env(host, now_ms)
                                .map(|h| serde_json::from_slice::<Value>(&h).unwrap())
                                .unwrap_or(json!({}));
                            return resp(409, h);
                        }
                        Err(colophon_core::v05::history::home::Refusal::PrimaryRequired(eps)) => {
                            return resp(421, json!({"endpoints": eps}));
                        }
                        Err(r) => return resp(422, json!({"result": r.code()})),
                    }
                }
                let head = self
                    .head_env(host, now_ms)
                    .map(|h| serde_json::from_slice::<Value>(&h).unwrap());
                resp(200, json!({"head": head, "receipts": receipts}))
            }
            (Method::Get, "/pending") => {
                let after: u64 = q_get(query, "after")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let limit: usize = q_get(query, "limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(64);
                let page = self
                    .state
                    .pending_page(after, limit.min(64), now_ms)
                    .unwrap();
                resp(
                    200,
                    json!({
                        "objects": page.objects.iter().map(|o| json!({"seq": o.seq, "digest": o.digest, "kind": o.kind, "envelope": serde_json::from_slice::<Value>(&o.envelope).unwrap()})).collect::<Vec<_>>(),
                        "more": page.more,
                    }),
                )
            }
            (Method::Post, "/pending") => {
                let v: Value = serde_json::from_slice(&req.body).unwrap();
                let objs: Vec<Vec<u8>> = v["objects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|o| canonical(o).unwrap())
                    .collect();
                let (next, results, receipts) =
                    admit_pending_batch(&self.state, &objs, &now).unwrap();
                self.state = next;
                let refused: Vec<Value> = results
                    .iter()
                    .filter_map(|r| r.as_ref().err().map(|e| json!(e.code())))
                    .collect();
                if !refused.is_empty() {
                    return resp(422, json!(refused));
                }
                let rs = self.sign_receipts(host, receipts, now_ms);
                resp(200, json!({"receipts": rs}))
            }
            (Method::Get, "/changes") => {
                let after: usize = q_get(query, "after")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let limit: usize = q_get(query, "limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(500)
                    .min(500);
                if after > self.log.len() {
                    return resp(410, json!({}));
                }
                let slice = &self.log[after..];
                let page: Vec<&String> = slice.iter().take(limit).collect();
                let entries: Vec<Value> = page.iter().map(|p| json!({"path": p, "size": self.files[*p].len(), "sha256": hex(&Sha256::digest(&self.files[*p]))})).collect();
                resp(
                    200,
                    json!({"entries": entries, "cursor": (after + page.len()).to_string(), "more": slice.len() > limit}),
                )
            }
            (Method::Get, p) if p.starts_with("/records/") => {
                let rec = &p["/records/".len()..];
                let known = |b: &Vec<u8>| {
                    let tag = format!("\"{}\"", hex(&Sha256::digest(b)));
                    req.headers
                        .iter()
                        .any(|(k, v)| k == "If-None-Match" && *v == tag)
                };
                match self.files.get(rec) {
                    Some(b) if known(b) => bytes_resp(304, Vec::new()),
                    Some(b) => bytes_resp(200, b.clone()),
                    None => resp(404, json!({})),
                }
            }
            (Method::Put, p) if p.starts_with("/records/") => {
                let rec = p["/records/".len()..].to_string();
                let h = |k: &str| {
                    req.headers
                        .iter()
                        .find(|(n, _)| n.eq_ignore_ascii_case(k))
                        .map(|(_, v)| v.clone())
                };
                if let Some(name) = rec.strip_prefix("blobs/") {
                    if hex(&Sha256::digest(&req.body)) != name {
                        return resp(400, json!({}));
                    }
                }
                let live = rec.starts_with("state/");
                match (
                    self.files.get(&rec).cloned(),
                    h("If-None-Match"),
                    h("If-Match"),
                ) {
                    (None, Some(_), None) => {
                        self.store(&rec, req.body.clone());
                        resp(201, json!({}))
                    }
                    (Some(old), Some(_), None) if !live => {
                        if old == req.body {
                            resp(200, json!({}))
                        } else {
                            resp(412, json!({}))
                        }
                    }
                    (Some(old), None, Some(m)) if live => {
                        if format!("\"{}\"", hex(&Sha256::digest(&old))) == m {
                            self.store(&rec, req.body.clone());
                            resp(200, json!({}))
                        } else {
                            resp(412, json!({}))
                        }
                    }
                    (Some(old), Some(_), None) if live => {
                        if old == req.body {
                            resp(200, json!({}))
                        } else {
                            resp(412, json!({}))
                        }
                    }
                    _ => resp(428, json!({})),
                }
            }
            _ => resp(404, json!({})),
        }
    }
}

/// Run one full pass of `e` with `home` over `wire`; the engine's stores go to `src`.
pub fn sync_pass<S: RecordSource>(
    e: &mut AccountEngine<S>,
    src: &MemSource,
    home: &str,
    wire: &mut dyn Wire,
    host: &Host,
    now_ms: i64,
) -> Vec<Fault> {
    let mut faults = Vec::new();
    // The host lists its store before a pass (it wrote chunks and evidence the engine did not
    // read), then the pass exchanges.
    e.advance(now_ms).unwrap();
    e.refresh(src.listing()).unwrap();
    for _ in 0..1_000_000 {
        match e.exchange_next(home).unwrap() {
            Step::Done => return faults,
            Step::Waiting => panic!("the loop answers every request"),
            Step::NeedCall(n) => e
                .exchange_provide_call(home, n.ticket, format!("call-{}", n.ticket).as_bytes())
                .unwrap(),
            Step::Request(r) => {
                let a = wire.call(host, &r, now_ms);
                let report = e.exchange_answer(home, r.ticket, a).unwrap();
                for (p, b) in report.store {
                    src.put(&p, b);
                }
                faults.extend(report.faults);
            }
        }
    }
    panic!("a pass did not end");
}

// ---------------------------------------------------------------------------------------------
// Journeys: homes, engines for members and controllers, writes through an engine.

use colophon_core::v05::engine::EngineOptions as AccountEngineOptions;

pub const DEVICE_KEY: [u8; 32] = [0x77; 32];

/// Appoint a home (a transition recorded at once: there is no home yet to witness time).
pub fn appoint_home(f: &mut Fixture) -> String {
    appoint_home_with(f, 70)
}
/// The same with the key of this seed.
pub fn appoint_home_with(f: &mut Fixture, seed: u8) -> String {
    let h = f.host.identity(seed);
    let p = f.host.ids[&h].public();
    let created = format_date(f.account.now_ms());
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
    if old() {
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
        assert_eq!(f.account.record_due().unwrap().len(), 1);
        return h;
    }
    let_homes_in(f, &[("https://home.example/", &req.raw)]);
    assert_eq!(f.account.homes().len(), 1);
    h
}

/// The `homes` change that appoints a new home: the host makes its key (`n`) and signs its
/// request, served at `endpoint`. Returns the home's member ID and the change.
pub fn home_appointment(
    host: &mut Host,
    account: &Account,
    n: u8,
    endpoint: &str,
) -> (String, Change) {
    let (h, request) = home_request(host, account, n, endpoint);
    let change = Change::homes(
        json!({"appoint": [{"request": request, "terms": {"serves": ["home"]}}]}),
    );
    (h, change)
}

/// A new home's member ID and its signed request.
pub fn home_request(host: &mut Host, account: &Account, n: u8, endpoint: &str) -> (String, String) {
    let h = host.identity(n);
    let p = host.ids[&h].public();
    let created = format_date(account.now_ms());
    let prepared = prepare_request(&RequestSpec {
        account: account.id(),
        signing: &p.signing,
        agreement: &p.agreement,
        label: "New home",
        kind: "server",
        terms: json!({"serves": ["home"]}),
        created: &created,
        custody: None,
        operator: None,
        endpoints: Some(vec![endpoint.into()]),
    })
    .unwrap();
    let sig = SignatureResult {
        signature: host.ids[&h].sign(prepared.step().body()).to_vec(),
        assertion: None,
    };
    let req = finish_request(&prepared, &sig).unwrap();
    (h, b64(&req.raw))
}

/// A member's engine over `src`: opened, unlocked by its shares, records loaded.
pub fn member_engine(
    f: &Fixture,
    host: &Host,
    src: &MemSource,
    member: &str,
    now_ms: i64,
) -> AccountEngine<MemSource> {
    let mut e = AccountEngine::open(
        src.clone(),
        src.listing(),
        Identity::Member(member.to_string()),
        AccountEngineOptions::new(f.account.id().as_str(), DEVICE_KEY)
            .with_modules(data_modules::registry()),
        None,
        now_ms,
    )
    .unwrap();
    let steps = e.begin_unlock_epochs();
    let results = host.answer_epochs(member, steps);
    e.finish_unlock_epochs(results).unwrap();
    e
}

/// A controller's engine over `src`, unlocked through its own device slot.
pub fn controller_engine(
    f: &Fixture,
    host: &Host,
    src: &MemSource,
    id: &str,
    now_ms: i64,
) -> AccountEngine<MemSource> {
    let mut e = AccountEngine::open(
        src.clone(),
        src.listing(),
        Identity::Controller(id.to_string()),
        AccountEngineOptions::new(f.account.id().as_str(), DEVICE_KEY)
            .with_modules(data_modules::registry()),
        None,
        now_ms,
    )
    .unwrap();
    let idx = e
        .slots()
        .unwrap()
        .into_iter()
        .find(|o| o.controllers.len() == 1 && o.controllers[0].0 == id)
        .unwrap()
        .index;
    let inputs = e.begin_unlock_slot(idx).unwrap();
    e.finish_unlock_slot(idx, &host.answer_unlock(&inputs))
        .unwrap();
    e
}

/// Write one operation through an engine and store what it returns in `src`.
pub fn engine_write(
    e: &mut AccountEngine<MemSource>,
    host: &mut Host,
    src: &MemSource,
    ns: &str,
    kind: &str,
    payload: Value,
) -> colophon_core::v05::engine::Written {
    let seed = host.fresh();
    let action = e
        .begin_write(ns, kind, payload, Level::Write, seed)
        .unwrap()
        .unwrap();
    let sigs = host.sign(action.steps());
    let w = e.finish_write(action, sigs).unwrap();
    src.publish_stores(&w.stores);
    w
}
/// Finish any prepared action through an engine (revoke, rekey, transition...).
pub fn engine_finish(
    e: &mut AccountEngine<MemSource>,
    host: &Host,
    src: &MemSource,
    action: impl Signed,
) -> colophon_core::v05::engine::Written {
    let mut action = action.action(e.account(), host);
    // Whom a change leaves behind has tests of its own (`v05_engine_readers`).
    action.leave_behind();
    let sigs = host.sign(action.steps());
    let w = e.finish_write(action, sigs).unwrap();
    src.publish_stores(&w.stores);
    w
}
/// A live position sample through an engine.
pub fn engine_live(
    e: &mut AccountEngine<MemSource>,
    host: &mut Host,
    src: &MemSource,
    payload: Value,
) -> colophon_core::v05::engine::live::LiveWritten {
    let seed = host.fresh();
    let pending = e
        .begin_live_write("listening.podcasts", "position", payload, seed)
        .unwrap()
        .unwrap();
    let step = pending.step();
    let sig = SignatureResult {
        signature: host.ids[step.signer()].sign(step.body()).to_vec(),
        assertion: None,
    };
    let w = e.finish_live_write(pending, sig).unwrap();
    src.publish_stores(&w.stores);
    w
}
/// Upload a blob through an engine: the ciphertext chunks go to `src`, the manifest is
/// published with `colophon.blobPublish`.
pub fn engine_blob(
    e: &mut AccountEngine<MemSource>,
    host: &mut Host,
    src: &MemSource,
    ns: &str,
    media: &str,
    bytes: &[u8],
    reference: &str,
    required: bool,
) -> colophon_core::blobs::BlobDescriptor {
    let seed = host.fresh();
    let mut writer = match e.begin_blob(ns, media.to_string(), seed).unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        colophon_core::model::Outcome::Failure { reason, .. } => panic!("{reason}"),
    };
    for chunk in bytes.chunks(colophon_core::blobs::CHUNK_BYTES) {
        let (path, ct) = writer.push(chunk).unwrap();
        src.put(&path, ct);
    }
    let manifest = writer.finish().unwrap();
    let descriptor = manifest.descriptor.clone();
    let mut payload = json!({"manifest": manifest, "reference": reference});
    if required {
        payload["required"] = json!(true);
    }
    engine_write(e, host, src, ns, "colophon.blobPublish", payload);
    descriptor
}

/// An account with a home, and the home simulated.
pub struct Setup {
    pub f: Fixture,
    pub home: String,
    pub sim: SimHome,
    pub authority: MemSource,
}
pub fn setup(ns: &str, members: &[(&str, u8, &str)]) -> (Setup, Vec<String>) {
    let mut f = create(&[ns]);
    let home = appoint_home(&mut f);
    let mut ids = Vec::new();
    for (label, seed, access) in members {
        let id = f.host.identity(*seed);
        admit(
            &mut f,
            &id,
            label,
            "device",
            terms_for(&[(ns, access)]),
            terms_for(&[(ns, access)]),
        );
        ids.push(id);
    }
    let authority = MemSource::new();
    authority.store_account(&f.account);
    let sim = SimHome::new(&f, &home, "https://home.example", f.account.now_ms());
    (
        Setup {
            f,
            home,
            sim,
            authority,
        },
        ids,
    )
}
pub fn device_source(s: &Setup) -> MemSource {
    let src = MemSource::new();
    for p in s.authority.listing() {
        src.put(&p, s.authority.get(&p).unwrap());
    }
    src
}
