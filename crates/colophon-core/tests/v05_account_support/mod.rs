//! Shared host and account fixture for the account and books integration tests.
use base64::{engine::general_purpose::STANDARD, Engine};
use colophon_core::domain::ModuleRegistry;
use colophon_core::keys::testing::SyntheticAuthenticator;
use colophon_core::v05::account::*;
use colophon_core::v05::encoding::canonical;
use colophon_core::v05::ids::key_id;
use colophon_core::v05::pairing::FailureLimiter;
use colophon_core::v05::slots::{
    answer_with_identity, OpeningInput, OpeningSecret, PrfAssertion, PrfRequest, PrfResult,
    SlotPlan,
};
use colophon_core::v05::vault::{kit_identity, PrfOutput, SoftwareIdentity};
use colophon_core::v05::write::calls::RequestSpec;
use colophon_core::v05::write::{SignatureResult, SigningStep};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(super) const T0: i64 = 1_794_384_000_000; // 2026-11-11T08:00:00Z
pub(super) const SEC: i64 = 1_000;
pub(super) const HOUR: i64 = 3_600 * SEC;
const RP: &str = "id.example.test";
const ORIGIN: &str = "https://id.example.test";

pub(super) fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

// ---------------------------------------------------------------------------------------------
// The host.

pub(super) struct Host {
    pub(super) ids: BTreeMap<String, SoftwareIdentity>,
    passkey: Option<(SyntheticAuthenticator, String)>,
    counter: u8,
}
impl Host {
    pub(super) fn new() -> Self {
        Self {
            ids: BTreeMap::new(),
            passkey: None,
            counter: 0,
        }
    }
    /// A software identity from a fixed byte: its ID.
    pub(super) fn identity(&mut self, n: u8) -> String {
        let i = SoftwareIdentity::from_seed(&[n; 32]).unwrap();
        let id = i.id();
        self.ids.insert(id.clone(), i);
        id
    }
    pub(super) fn kit(&mut self, n: u8) -> String {
        let i = kit_identity(&[n; 32]).unwrap();
        let id = i.id();
        self.ids.insert(id.clone(), i);
        id
    }
    pub(super) fn passkey(&mut self) -> String {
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
    pub(super) fn raw_controller(&self, id: &str, label: &str, roles: &[&str]) -> Value {
        let p = self.ids[id].public();
        json!({"key": {"form": "raw", "signing": b64(&p.signing), "agreement": b64(&p.agreement)},
               "label": label, "roles": roles})
    }
    pub(super) fn passkey_controller(&self, label: &str, roles: &[&str]) -> Value {
        let sk = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let point = sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        json!({"key": {"form": "webauthn", "signing": b64(&point), "rp": RP, "credential": "AQ=="},
               "label": label, "roles": roles, "verification": true})
    }
    pub(super) fn fresh(&mut self) -> [u8; 32] {
        self.counter += 1;
        [self.counter; 32]
    }
    /// Each signer's signature over the statement of a change of law.
    pub(super) fn vote(&self, evidence: &LawEvidence) -> Vec<SignatureResult> {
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
    pub(super) fn sign(&self, steps: &[SigningStep]) -> Vec<SignatureResult> {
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
    pub(super) fn prf(&self, salt: &[u8]) -> PrfOutput {
        let mut h = Sha256::new();
        h.update(b"test-prf");
        h.update(salt);
        PrfOutput::from_host(&h.finalize()).unwrap()
    }
    pub(super) fn answer_prf(&self, reqs: &[PrfRequest]) -> Vec<PrfResult> {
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
    pub(super) fn answer_unlock(&self, inputs: &[OpeningInput]) -> Vec<OpeningSecret> {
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
    pub(super) fn answer_epochs(
        &self,
        member: &str,
        steps: Vec<EpochAgreement>,
    ) -> Vec<EpochSecret> {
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
pub(super) fn before_v1() {
    OLD.with(|old| old.set(true));
}

/// From here on, as in 1.0 again: for what is brought out of a library from before it.
pub(super) fn since_v1() {
    OLD.with(|old| old.set(false));
}

pub(super) fn old() -> bool {
    OLD.with(std::cell::Cell::get)
}

/// What a host signs: an action, or a change of law that needs its statement signed first.
pub(super) trait Signed {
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

pub(super) fn run(a: &mut Account, host: &Host, action: impl Signed) -> Finished {
    let action = action.action(a, host);
    let sigs = host.sign(action.steps());
    let done = a.finish(action, sigs).unwrap();
    if done.unrecorded {
        recorded(a, host, &done.entries);
    }
    done
}

/// The library's home records these entries at once, and the account takes them in with its receipts.
fn recorded(a: &mut Account, host: &Host, entries: &[(u64, Vec<u8>)]) {
    let (home, now) = (a.homes()[0].id.clone(), a.now_ms());
    let receipt = |entry: &[u8]| {
        let entry: Value = serde_json::from_slice(entry).unwrap();
        let object = STANDARD.decode(entry["body"].as_str().unwrap()).unwrap();
        let body = canonical(&json!({
            "protocol": "colophon/receipt/5", "account": a.id().as_str(), "by": home,
            "object": format!("{:x}", Sha256::digest(&object)),
            "received": colophon_core::v05::write::format_date(now),
        })).unwrap();
        canonical(&json!({"body": b64(&body), "signature": b64(&host.ids[&home].sign(&body))})).unwrap()
    };
    let objects = colophon_core::v05::history::Objects {
        pending: entries.iter().map(|(_, entry)| receipt(entry)).collect(),
        entries: entries.iter().map(|(_, entry)| entry.clone()).collect(),
        ..Default::default()
    };
    let before = a.head().0;
    a.merge(Incoming { objects, records: vec![] }, now).unwrap();
    assert_eq!(a.head().0, before + entries.len() as u64, "{:?}", a.status());
}

/// The acts that let homes in, and what was checked of each: the home at `address` answered with
/// `request`.
pub(super) fn home_acts(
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
pub(super) fn let_homes_in(f: &mut Fixture, homes: &[(&str, &[u8])]) -> Finished {
    let (acts, admissions) = home_acts(&f.account, homes);
    let seed = f.host.fresh();
    let evidence = f
        .account
        .begin_acts_admitting(&acts, admissions, vec![], std::slice::from_ref(&f.d), Some(seed))
        .unwrap();
    run(&mut f.account, &f.host, evidence)
}

pub(super) struct Fixture {
    pub(super) host: Host,
    pub(super) d: String,
    pub(super) p: String,
    pub(super) k: String,
    pub(super) account: Account,
}

pub(super) fn params(
    host: &mut Host,
    d: &str,
    p: &str,
    k: &str,
    namespaces: &[&str],
) -> CreateParams {
    CreateParams {
        label: "Test account".into(),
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

/// The same, with every key different (`v`): another account.
pub(super) fn create_with_modules(namespaces: &[&str], v: u8, modules: ModuleRegistry) -> Fixture {
    let mut host = Host::new();
    host.counter = v.wrapping_mul(50);
    let d = host.identity(10 + v);
    let k = host.kit(20 + v);
    let p = host.passkey();
    let params = params(&mut host, &d, &p, &k, namespaces);
    let begin = if old() {
        Creation::begin_before_v1
    } else {
        Creation::begin_with_modules
    };
    let mut creation = begin(params, Identity::Controller(d.clone()), T0, modules).unwrap();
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

pub(super) fn request_for(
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

/// This device scanned `request` from the screen of the device that made it (§7.3, §9.1).
pub(super) fn scanned(f: &Fixture, request: &[u8]) -> colophon_core::v05::pairing::ConfirmedPairing {
    let permit = FailureLimiter::new().permit(f.account.now_ms()).unwrap();
    colophon_core::v05::pairing::scanned_request(f.account.id(), request, permit).unwrap()
}

/// Admit `member` with `granted` terms, signed by the device key.
pub(super) fn admit(
    f: &mut Fixture,
    member: &str,
    label: &str,
    kind: &str,
    asked: Value,
    granted: Value,
) {
    let host = &f.host;
    let req = request_for(f, host, member, label, kind, asked, f.account.now_ms());
    let seed = f.host.fresh();
    let pairing = scanned(f, &req.raw);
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

/// A member's session: opened from the controller's objects and unlocked through its shares.
pub(super) fn member_session(f: &Fixture, member: &str) -> Account {
    let mut m = Account::open_with_modules(
        f.account.objects().clone(),
        f.account.records().to_vec(),
        None,
        Identity::Member(member.to_string()),
        f.account.now_ms(),
        f.account.modules(),
    )
    .unwrap();
    let steps = m.begin_unlock_epochs();
    assert!(!steps.is_empty(), "the member holds a share");
    let results = f.host.answer_epochs(member, steps);
    m.finish_unlock_epochs(results).unwrap();
    m
}

pub(super) fn call_tool(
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

pub(super) fn refused(o: colophon_core::model::Outcome<CallResult>) -> String {
    match o {
        colophon_core::model::Outcome::Failure { reason, .. } => reason,
        other => panic!("expected a refusal: {other:?}"),
    }
}
