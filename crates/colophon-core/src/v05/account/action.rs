//! Actions: every one is `begin_*` (returns a [`PendingAction`]: the PRF assertions the host
//! must make first, then the exact bytes to sign) and [`Account::finish`] (takes the
//! signatures and applies the verified result).
//!
//! Each `begin_*` is a thin composition of a write-side function (`v05::write`) with the
//! account's own verified state: no function here takes a `State`, a keyring, a member's terms
//! or a session number from the caller. `finish` verifies the exact bytes it returns (the write
//! side runs the verifier over them), then re-verifies them over the account's *current*
//! objects before anything changes, so an action prepared against a history that has since
//! moved is refused by the verifier and leaves the account as it was.
use super::{Account, Changes, Incoming};

mod law;
pub use law::{
    new_key_statement, proven_key, read_offered_key, LawChange, LawEvidence, UnprovenKey,
};
use crate::crypto::Entropy;
use crate::v05::calls::CallConfig;
use crate::v05::descriptor::{Controller, MemberRule, Role};
use crate::v05::encoding::bounds;
use crate::v05::history::envelope::AuthEnvelope;
use crate::v05::history::keyring::Keyring;
use crate::v05::history::{Objects, Stop};
use crate::v05::ids::AccountId;
use crate::v05::members::Request;
use crate::v05::pairing::ConfirmedPairing;
use crate::v05::records::{EpochKeys, HeldRecord, Level};
use crate::v05::slots::{
    plan_rotation, PrfInput, PrfRequest, PrfResult, Slot, SlotBuild, SlotPlan, SlotTarget,
};
use crate::v05::vault::VaultSeed;
use crate::v05::write::authority::{
    choose_receipts, prepare_end_sessions_by_member, prepare_resolve, prepare_signed,
    prepare_suspend, prepare_transition, prepare_veto, PendingBatch, TransitionParams,
    TransitionRule, VerifiedObjects, VetoParams,
};
use crate::v05::write::calls::{
    finish_call, finish_home_batch_call, finish_home_call, finish_link, prepare_call, prepare_link, CallSignerSpec, CallSpec, LinkSpec,
    PreparedCall, PreparedLink,
};
use crate::v05::write::records::{
    prepare_add_namespaces, prepare_grant, prepare_rekey, prepare_renew, prepare_resolution,
    prepare_revoke, Keep, NamespaceDeclaration, OperationSpec, PreparedOperation,
};
use crate::v05::write::{format_date, KeptHead, Kind, SignatureResult, SigningStep};
use crate::v05::{malformed, require, Failure, Reason, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

/// Facts about a prepared action a host may need to show or follow up on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionInfo {
    /// A `revoke` while the vault is retiring carries no epochs (§8.3): a `rekey` of
    /// [`ActionInfo::owed_namespaces`] is owed once the new vault is in place.
    pub rekey_owed: bool,
    /// The namespaces a `rekey` is owed for.
    pub owed_namespaces: Vec<String>,
    /// A `revoke`'s walk meets a header this host does not hold (§9.5).
    pub walk_incomplete: bool,
    /// A `revoke`'s `kept` digests.
    pub kept: Vec<String>,
    /// A `revoke`'s `heads`: `(namespace, digest)`.
    pub heads: Vec<(String, String)>,
    /// What the action is, for display.
    pub name: String,
}

/// Which of a revoked member's records the revocation keeps (§9.5).
#[derive(Clone, Debug)]
pub enum RevokeKeep {
    /// Every header this host holds (every fork head, at most 16 per namespace).
    Everything,
    /// Nothing.
    Nothing,
    /// Exactly these `kept` digests and `(namespace, digest)` heads.
    Explicit {
        /// Digests kept by name.
        kept: Vec<String>,
        /// Walk starting points.
        heads: Vec<(String, String)>,
    },
}

/// A `change` object of a pending transition (§8.7): a JSON object of components. The
/// constructors build the common ones; the verifier judges the result at finish.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Change(pub Map<String, Value>);
impl Change {
    /// Thresholds: any of `threshold`, `recoverThreshold`, `addThreshold`.
    pub fn thresholds(threshold: Option<u64>, recover: Option<u64>, add: Option<u64>) -> Self {
        let mut k = Map::new();
        if let Some(v) = threshold {
            k.insert("threshold".into(), json!(v));
        }
        if let Some(v) = recover {
            k.insert("recoverThreshold".into(), json!(v));
        }
        if let Some(v) = add {
            k.insert("addThreshold".into(), json!(v));
        }
        Self(Map::from_iter([("keyring".to_string(), Value::Object(k))]))
    }
    /// `policy` fields to set (a `null` `primaryHome` clears it).
    pub fn policy(fields: Value) -> Self {
        Self(Map::from_iter([("policy".to_string(), fields)]))
    }
    /// Add controllers (their protocol JSON).
    pub fn add_controllers(controllers: Vec<Value>) -> Self {
        Self(Map::from_iter([(
            "keyring".to_string(),
            json!({"add": controllers}),
        )]))
    }
    /// Replace controllers by their changed protocol JSON, for example one with fewer roles
    /// (a demotion, §8.3: a slot naming a demoted controller is dropped at activation).
    pub fn update_controllers(controllers: Vec<Value>) -> Self {
        Self(Map::from_iter([(
            "keyring".to_string(),
            json!({"update": controllers}),
        )]))
    }
    /// Remove controllers, optionally keeping some a removed key planted (§8.3).
    pub fn remove_controllers(ids: Vec<String>, keep: Vec<String>) -> Self {
        let mut k = Map::new();
        k.insert("remove".into(), json!(ids));
        if !keep.is_empty() {
            k.insert("keep".into(), json!(keep));
        }
        Self(Map::from_iter([("keyring".to_string(), Value::Object(k))]))
    }
    /// Appoint or revoke homes (`appoint` takes grant-like objects; `revoke` member IDs).
    pub fn homes(fields: Value) -> Self {
        Self(Map::from_iter([("homes".to_string(), fields)]))
    }
    /// Grant a member by a transition (§8.7, §9.2): the embedded request and the granted
    /// terms. An import grant (§9.3: `terms.import`) and a home's are transitions. A transition's
    /// `grant` carries no shares: once it is final, [`Account::begin_renew_shares`] seals the
    /// epochs the member is owed.
    pub fn grant(request: &[u8], terms: Value) -> Self {
        Self(Map::from_iter([(
            "grant".to_string(),
            json!({"request": crate::v05::encoding::encode_base64(request), "terms": terms}),
        )]))
    }
    /// Add another component set to this one (components of the same name merge their
    /// members, the right-hand side winning).
    pub fn and(mut self, other: Change) -> Self {
        for (k, v) in other.0 {
            match (self.0.get_mut(&k), v) {
                (Some(Value::Object(a)), Value::Object(b)) => a.extend(b),
                (_, v) => {
                    self.0.insert(k, v);
                }
            }
        }
        self
    }
}

/// Which rule a set of signers is chosen for (see [`Account::suggest_signers`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerChoice {
    /// A member action (`grant`, `renew`, `revoke`, `endSessions`): one `approve` controller
    /// under `memberRule: single`; `threshold` `control` units under `control`.
    Member,
    /// A `rekey`.
    Rekey,
    /// A transition under the control rule.
    Control,
    /// A transition under the recovery rule.
    Recovery,
    /// An immediate additive `keyring` entry: `addThreshold` `control` units.
    KeyringAdd,
    /// A veto or `suspend`: any one `control` or `recover` controller.
    Veto,
}

/// How a controller is added (§8.4, §17.3).
#[derive(Clone, Debug)]
pub enum AddMode {
    /// At once by an immediate `keyring` entry: `approve` and `sign` roles only.
    Immediate {
        /// The signers.
        signers: Vec<String>,
    },
    /// As a pending transition under `rule`, for `control` and `recover` roles.
    Transition {
        /// The signers.
        signers: Vec<String>,
        /// The rule they are counted under.
        rule: TransitionRule,
    },
}

/// A controller to add, as its protocol JSON, and how.
#[derive(Clone, Debug)]
pub struct AddController {
    /// The controller object (§6.1). The new key signs a possession proof (a step).
    pub controller: Value,
    /// How it is added.
    pub mode: AddMode,
}

impl Finished {
    /// Where each produced object is stored (the 0.4 `record_paths`): `authority/<seq, 8
    /// digits>.json` for an entry, `transitions/<digest>.json` or `vetoes/<digest>.json` for a
    /// pending object, the header's own path for a record.
    pub fn record_paths(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .entries
            .iter()
            .map(|(seq, _)| format!("authority/{seq:08}.json"))
            .collect();
        for b in &self.pending {
            if let Ok(receipt) = super::intake::receipt(b) {
                out.push(crate::v05::engine::paths::receipt_path(
                    &receipt.object,
                    &receipt.by,
                ));
            } else if let Ok(e) = AuthEnvelope::parse(
                b,
                bounds::TRANSITION_ENVELOPE,
                bounds::TRANSITION_ENVELOPE,
                true,
            ) {
                let dir = match e.value.get("protocol").and_then(Value::as_str) {
                    Some("colophon/veto/5") => "vetoes",
                    _ => "transitions",
                };
                out.push(format!("{dir}/{}.json", e.digest));
            }
        }
        out.extend(self.records.iter().map(|r| r.path.clone()));
        out
    }
}

/// A prepared action. Its fields are private: a host reads what to do through the accessors
/// and can change nothing between `begin_*` and [`Account::finish`].
pub struct PendingAction {
    /// Exact live heads this write will retain under ops/ (0.3 §5.1).
    pub(crate) retained: Vec<(String, Vec<u8>)>,
    account: AccountId,
    info: ActionInfo,
    stage: Stage,
}
enum Stage {
    /// PRF assertions are needed before the bodies can be built.
    Prf(Box<PrfStage>),
    /// Bodies are built; the signatures are due.
    Sign(Box<SignStage>),
}
struct PrfStage {
    builds: Vec<SlotBuild>,
    requests: Vec<PrfRequest>,
    plan: Plan,
}
/// What to do with the built slots.
enum Plan {
    /// A `keyring` entry that appends slots to the current vault.
    AddSlot {
        entry_signers: Vec<String>,
    },
    /// A vault entry from a new seed.
    VaultEntry {
        new_seed: VaultSeed,
        signer: String,
        seal: [u8; 32],
    },
    /// A transition that removes controllers and rotates at once.
    RemoveRotate {
        new_seed: VaultSeed,
        seal: [u8; 32],
        signers: Vec<String>,
        rule: TransitionRule,
        remove: Vec<String>,
        keep: Vec<String>,
    },
}
struct SignStage {
    work: Work,
    steps: Vec<SigningStep>,
    /// Keys made by the action (a `rekey`, a `revoke`'s epochs), held after it is accepted.
    keys: EpochKeys,
    /// A seed made by the action (a rotation), held after it is accepted.
    seed: Option<VaultSeed>,
}
enum Work {
    Batch(PendingBatch, Vec<HeldRecord>),
    Operation(Box<PreparedOperation>),
    Link(Box<PreparedLink>),
    MemberLink(Box<crate::v05::member_link::PreparedMemberLink>),
    Call(Box<PreparedCall>, Box<CallTarget>),
    /// A call at a home; the record paths when it is `POST /records/batch`.
    HomeCall(Box<PreparedCall>, Box<HomeCall>, Vec<String>),
}

/// One request at a home that needs its own call (§14): what the engine's
/// [`CallNeed`](crate::v05::engine::exchange::CallNeed) names. The call's audience is `audience`,
/// its purpose follows the method ([`crate::v05::calls::home_call_purpose`]) and its `args` are
/// [`crate::v05::calls::home_call_args`] for exactly this request; what a `PUT` writes is read
/// from its path ([`crate::v05::calls::home_record_writes`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeCall {
    /// The home's base URL: the call's audience and the verifier's own endpoint.
    pub audience: String,
    /// The HTTP method, upper case.
    pub method: String,
    /// The path and query relative to the base, exactly as it will be sent.
    pub path: String,
    /// The lowercase hex SHA-256 of the request body (of the empty string when none).
    pub body_sha256: String,
    /// The highest seq the home is known to hold of this account's verified history, when it
    /// is below the account's own head: the call's `asOf` is that entry (an entry the signer has
    /// seen, §12.2, and one the home holds, so a device with entries not yet pushed can still
    /// call). `None`: the account's head.
    pub as_of: Option<u64>,
}
impl HomeCall {
    /// What the request writes: the records path after `/records/` of a `PUT`, read by the
    /// home's own rule; nothing for anything else.
    pub fn writes(&self) -> Vec<crate::v05::calls::HomeWrite> {
        if self.method != "PUT" {
            return Vec::new();
        }
        let path = self.path.split('?').next().unwrap_or_default();
        path.strip_prefix("/records/")
            .and_then(crate::v05::calls::home_record_writes)
            .unwrap_or_default()
    }
}

/// The record paths of a batch body `{"paths":[…]}`: 1–256 unique strings (the home judges
/// each path by its store layout as well).
fn batch_body_paths(body: &[u8]) -> Result<Vec<String>> {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let parsed: Value = serde_json::from_slice(body).map_err(|_| malformed("batch body"))?;
    let list = parsed
        .get("paths")
        .and_then(Value::as_array)
        .filter(|l| (1..=256).contains(&l.len()))
        .ok_or_else(|| malformed("batch body: 1–256 paths"))?;
    let mut seen = BTreeSet::new();
    list.iter()
        .map(|p| match p.as_str() {
            Some(p) if seen.insert(p) => Ok(p.to_string()),
            _ => Err(malformed("batch body: unique string paths")),
        })
        .collect()
}

/// What a call's verifier is configured with (§12.3): the target service's own audiences,
/// origins and purposes. The account cannot know them.
#[derive(Clone, Debug, Default)]
pub struct CallTarget {
    /// The verifier's own audiences; defaults to the call's audience.
    pub audiences: Vec<String>,
    /// Call-ceremony origins per `rp`.
    pub call_origins: std::collections::BTreeMap<String, Vec<String>>,
    /// Purposes allowed for controller calls.
    pub controller_purposes: Vec<String>,
    /// The verifier's own home endpoints, when it is a home.
    pub home_endpoints: Vec<String>,
}

impl std::fmt::Debug for PendingAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PendingAction({}, {})",
            self.info.name,
            match &self.stage {
                Stage::Prf(p) => format!("{} PRF requests", p.requests.len()),
                Stage::Sign(s) => format!("{} steps", s.steps.len()),
            }
        )
    }
}

impl PendingAction {
    /// What the action is.
    pub fn info(&self) -> &ActionInfo {
        &self.info
    }
    /// The PRF assertions to make first (§7.2), in order. Empty once none are needed.
    pub fn prf_requests(&self) -> &[PrfRequest] {
        match &self.stage {
            Stage::Prf(p) => &p.requests,
            Stage::Sign(_) => &[],
        }
    }
    /// The exact bodies to sign, in the order the signatures come back. Empty while PRF
    /// assertions are still needed, and for a recording entry (a body only).
    pub fn steps(&self) -> &[SigningStep] {
        match &self.stage {
            Stage::Prf(_) => &[],
            Stage::Sign(s) => &s.steps,
        }
    }
    /// The account this action is for.
    pub fn account(&self) -> &AccountId {
        &self.account
    }
}

/// What a finished action produced: the bytes to store and publish, and what changed.
#[derive(Clone, Debug)]
pub struct Finished {
    /// Authority entries with their seq.
    pub entries: Vec<(u64, Vec<u8>)>,
    /// Transitions and vetoes held outside the history.
    pub pending: Vec<Vec<u8>>,
    /// Record headers.
    pub records: Vec<HeldRecord>,
    /// A link or call envelope, which is not stored in the account.
    pub artifact: Option<Vec<u8>>,
    /// What the action changed in the account.
    pub changes: Changes,
    /// The action's facts.
    pub info: ActionInfo,
}

fn unavailable(why: &str) -> Failure {
    Failure::Unavailable(why.into())
}

impl Account {
    // -----------------------------------------------------------------------------------------
    // Shared helpers.

    /// §1 "A stop": an action prepared before the stop is refused at its next step with the result
    /// its begin would give now: `unavailable` for a link or call, `newerFormat` for the rest.
    fn refuse_stale(&self, action: &PendingAction) -> Result<()> {
        let call = matches!(
            &action.stage,
            Stage::Sign(s) if matches!(s.work, Work::Link(_) | Work::Call(..) | Work::HomeCall(..))
        );
        if call {
            self.refuse_call_if_stopped()
        } else {
            self.refuse_if_stopped()?;
            if self.is_combined_frozen() {
                return Err(Failure::Refused(Reason::NotGranted));
            }
            Ok(())
        }
    }

    pub(super) fn writable_objects(&self) -> std::borrow::Cow<'_, Objects> {
        self.d.verdict.writable_objects(&self.d.effective)
    }

    /// Writes need a clean history and no rollback (§13.3).
    pub(super) fn require_writable(&self) -> Result<()> {
        self.refuse_if_stopped()?;
        self.d.auth.require_clean()?;
        if self.is_combined_frozen() {
            return Err(Failure::Refused(Reason::NotGranted));
        }
        if self.d.verdict.rollback {
            return Err(Failure::Refused(Reason::Rollback));
        }
        Ok(())
    }

    fn me_member(&self) -> Result<String> {
        match &self.me {
            super::Identity::Member(id) => Ok(id.clone()),
            super::Identity::Controller(_) => Err(malformed("this session is a controller")),
        }
    }

    fn current_seed(&self) -> Result<&VaultSeed> {
        let k = self.d.auth.state().keyring();
        self.seeds
            .current(&crate::v05::vault::VaultPublic::from_pair(&k.vault))
            .ok_or_else(crate::v05::vault::locked)
    }

    fn pending_for(&self, name: &str, work: Work, steps: Vec<SigningStep>) -> PendingAction {
        PendingAction {
            retained: Vec::new(),
            account: self.d.auth.account().clone(),
            info: ActionInfo {
                name: name.into(),
                ..ActionInfo::default()
            },
            stage: Stage::Sign(Box::new(SignStage {
                work,
                steps,
                keys: EpochKeys::new(),
                seed: None,
            })),
        }
    }

    pub(super) fn batch_action(&self, name: &str, batch: PendingBatch) -> PendingAction {
        self.batch_with_records(name, batch, Vec::new())
    }

    fn batch_with_records(
        &self,
        name: &str,
        batch: PendingBatch,
        records: Vec<HeldRecord>,
    ) -> PendingAction {
        let steps = batch.steps().to_vec();
        self.pending_for(name, Work::Batch(batch, records), steps)
    }

    /// The signers a rule needs, chosen from `available` controller IDs (the keys the host
    /// can sign with), or an error naming that none suffice.
    pub fn suggest_signers(&self, available: &[String], need: SignerChoice) -> Result<Vec<String>> {
        let k = self.d.auth.state().keyring();
        let st = self.d.auth.state();
        if st.adopted() {
            let act = match need {
                SignerChoice::Member => "grant",
                SignerChoice::Rekey => "rekey",
                SignerChoice::Control | SignerChoice::Recovery => "transition",
                SignerChoice::KeyringAdd => "keyring",
                SignerChoice::Veto => "veto",
            };
            let mut keys: Vec<_> = available
                .iter()
                .filter(|id| {
                    st.signer_directory().contains_key(*id)
                        && st.controller_provisional(id).is_none()
                        && !st.suspended(id, self.now_ms)
                })
                .cloned()
                .collect();
            keys.sort();
            keys.dedup();
            if keys.is_empty() || !st.permits_at(&keys, act, self.now_ms) {
                return Err(Failure::BadSignature(
                    "no available signers meet the law".into(),
                ));
            }
            // Validators are monotone. Drop redundant votes without enumerating subsets.
            for i in (0..keys.len()).rev() {
                if keys.len() == 1 {
                    break;
                }
                let key = keys.remove(i);
                if !st.permits_at(&keys, act, self.now_ms) {
                    keys.insert(i, key);
                }
            }
            return Ok(keys);
        }
        let usable: Vec<&Controller> = available
            .iter()
            .filter_map(|id| k.controllers.get(id))
            .filter(|c| {
                st.controller_provisional(&c.id()).is_none()
                    && !st
                        .active_suspensions(self.now_ms)
                        .iter()
                        .any(|s| s.key == c.id())
            })
            .collect();
        let pick = |role: &Role, count: u64, any_of: &[Role]| -> Option<Vec<String>> {
            let mut units = BTreeSet::new();
            let mut ids = Vec::new();
            for c in &usable {
                if (c.has(role) || any_of.iter().any(|r| c.has(r))) && units.insert(k.unit_of(c)) {
                    ids.push(c.id());
                }
                if ids.len() as u64 >= count {
                    return Some(ids);
                }
            }
            None
        };
        let found = match need {
            SignerChoice::Member | SignerChoice::Rekey => {
                if k.policy.member_rule() == MemberRule::Control {
                    pick(&Role::Control, k.threshold, &[])
                } else {
                    pick(&Role::Approve, 1, &[]).or_else(|| {
                        (need == SignerChoice::Rekey)
                            .then(|| pick(&Role::Control, 1, &[Role::Recover]))
                            .flatten()
                    })
                }
            }
            SignerChoice::Control => pick(&Role::Control, k.threshold, &[]),
            SignerChoice::Recovery => pick(&Role::Recover, k.recover_threshold.max(1), &[]),
            SignerChoice::KeyringAdd => pick(&Role::Control, k.add_threshold, &[]),
            SignerChoice::Veto => pick(&Role::Control, 1, &[Role::Recover]),
        };
        found.ok_or_else(|| {
            Failure::BadSignature("no set of the available keys meets the rule".into())
        })
    }

    // -----------------------------------------------------------------------------------------
    // Members.

    /// Admit a member (§9.2): a `grant` with `shares` sealing every historical epoch of every
    /// granted namespace to its agreement key. `request` is the member's signed request.
    ///
    /// It spends `pairing` (§9.1, §17.1): a pairing confirmed on this device for this account
    /// whose `E` is exactly the request's `member.signing`, within its lifetime; anything else is
    /// `refused:outOfScope` (another account, another key, the joining side's pairing, the pairing QR) or
    /// `refused:expired`, and nothing is prepared. The pairing is consumed whatever the answer:
    /// a refused or abandoned approval needs a new pairing.
    pub fn begin_approve(
        &self,
        request: &[u8],
        terms: Value,
        signers: &[String],
        seed: [u8; 32],
        pairing: ConfirmedPairing,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        self.spend_pairing(request, pairing)?;
        let batch = prepare_grant(
            &self.writable_objects(),
            self.now_ms,
            signers,
            self.now_ms,
            request,
            terms,
            &self.d.keys,
            seed,
        )?;
        Ok(self.batch_action("approve", batch))
    }

    /// Spend a confirmed pairing on the request `request` (§9.1): the request must parse and
    /// verify, and the pairing must be this device's, for this account and exactly the request's
    /// `member.signing`, within its lifetime.
    fn spend_pairing(&self, request: &[u8], pairing: ConfirmedPairing) -> Result<()> {
        let req = Request::parse(request, true)?;
        pairing.spend_for_grant(self.d.auth.account(), &req.signing, self.now_ms)
    }

    /// Extend a member's expiry (§9.4), sealing the epochs no earlier object sealed to it.
    pub fn begin_renew(
        &self,
        member: &str,
        expires_ms: i64,
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        crate::v05::write::check_issued(expires_ms)?;
        let batch = prepare_renew(
            &self.writable_objects(),
            self.now_ms,
            signers,
            self.now_ms,
            member,
            &format_date(expires_ms),
            &self.d.keys,
            seed,
        )?;
        Ok(self.batch_action("renew", batch))
    }

    /// The shares-only form of `renew` (§9.4, revision 14: `expires` is optional): seal the
    /// epochs a member is owed (an import grant is a transition and carries none; a member that
    /// was provisional or expired when an epoch was made lacks it) and leave its expiry exactly
    /// as it is.
    pub fn begin_renew_shares(
        &self,
        member: &str,
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let batch = crate::v05::write::records::prepare_renew_shares(
            &self.writable_objects(),
            self.now_ms,
            signers,
            self.now_ms,
            member,
            &self.d.keys,
            seed,
        )?;
        Ok(self.batch_action("renew", batch))
    }

    /// Seal every epoch a member may read to it once more, for one that was given a wrong key
    /// ([`Account::bad_shares`]). Its access and its end stay as they are.
    pub fn begin_share_again(
        &self,
        member: &str,
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let auth = &self.d.auth;
        let m = auth.member(member).ok_or_else(|| malformed("the member does not exist"))?;
        let epochs: Vec<(String, u64)> = m
            .terms
            .records()
            .unwrap_or_default()
            .iter()
            .filter(|e| {
                let state = auth.state();
                state.law_allows_records_at(member, &e.namespace, crate::v05::terms::Access::Read, self.now_ms)
            })
            .flat_map(|e| {
                (1..=auth.latest_epoch(&e.namespace)).map(|no| (e.namespace.clone(), no))
            })
            .collect();
        require(!epochs.is_empty(), "the member reads nothing here")?;
        let batch = crate::v05::write::records::prepare_share_again(
            &self.writable_objects(),
            self.now_ms,
            signers,
            self.now_ms,
            member,
            &epochs,
            &self.d.keys,
            seed,
        )?;
        Ok(self.batch_action("renew", batch))
    }

    /// Widen a current member's record access with the control rule.
    pub fn begin_widen(
        &self,
        member: &str,
        records: &[Value],
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let batch = crate::v05::write::records::prepare_widen(
            &self.writable_objects(), self.now_ms, signers, member, records, &self.d.keys, seed,
        )?;
        Ok(self.batch_action("widen", batch))
    }

    /// End a member (§9.5): `kept` and `heads` from the headers this account holds, and, unless
    /// the vault is retiring, a new epoch sealed without the member. While the vault is
    /// retiring the entry carries no epochs and the action's [`ActionInfo`] says a `rekey` is
    /// owed.
    pub fn begin_revoke(
        &self,
        member: &str,
        keep: &RevokeKeep,
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let keep = match keep {
            RevokeKeep::Everything => Keep::Everything,
            RevokeKeep::Nothing => Keep::Nothing,
            RevokeKeep::Explicit { kept, heads } => Keep::Explicit {
                kept: kept.clone(),
                heads: heads
                    .iter()
                    .map(|(n, d)| KeptHead {
                        namespace: n.clone(),
                        digest: d.clone(),
                    })
                    .collect(),
            },
        };
        let prepared = prepare_revoke(
            &self.writable_objects(),
            &self.records,
            self.now_ms,
            signers,
            self.now_ms,
            member,
            &keep,
            seed,
        )?;
        let info = ActionInfo {
            rekey_owed: prepared.rekey_owed(),
            owed_namespaces: prepared.owed_namespaces().to_vec(),
            walk_incomplete: prepared.walk_incomplete(),
            kept: prepared.kept().to_vec(),
            heads: prepared
                .heads()
                .iter()
                .map(|h| (h.namespace.clone(), h.digest.clone()))
                .collect(),
            name: "revoke".into(),
        };
        let (batch, keys) = prepared.into_parts();
        let mut a = self.batch_action("revoke", batch);
        a.info = info;
        if let Stage::Sign(s) = &mut a.stage {
            s.keys = keys;
        }
        Ok(a)
    }

    /// End every link under a member (§9.6), signed by the approvers.
    pub fn begin_end_sessions(&self, member: &str, signers: &[String]) -> Result<PendingAction> {
        self.require_writable()?;
        let batch = prepare_signed(
            &self.writable_objects(),
            self.now_ms,
            Kind::EndSessions {
                member: member.to_string(),
            },
            self.now_ms,
            signers,
        )?;
        Ok(self.batch_action("endSessions", batch))
    }

    /// End this member's own sessions (§8.4 "Member rule"): signed by the member's key.
    pub fn begin_end_my_sessions(&self) -> Result<PendingAction> {
        self.require_writable()?;
        let me = self.me_member()?;
        let batch = prepare_end_sessions_by_member(
            &self.writable_objects(),
            self.now_ms,
            &me,
            self.now_ms,
        )?;
        Ok(self.batch_action("endSessions", batch))
    }

    /// Introduce new epochs (§8.2, §11.1) in `namespaces`, sealed to the vault and the members
    /// with access. Refused while the vault is retiring (§8.3).
    pub fn begin_rekey(
        &self,
        namespaces: &[String],
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let (batch, keys) = prepare_rekey(
            &self.writable_objects(),
            self.now_ms,
            signers,
            self.now_ms,
            namespaces,
            seed,
        )?;
        let mut a = self.batch_action("rekey", batch);
        if let Stage::Sign(s) = &mut a.stage {
            s.keys = keys;
        }
        Ok(a)
    }

    /// Declare namespaces after the genesis (`namespace.add`): each with its kind documents and
    /// its epoch 1, sealed to the vault. Open one to an existing member afterwards with widen.
    pub fn begin_add_namespaces(
        &self,
        declarations: &[NamespaceDeclaration],
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        // Working choice (6 December 2026): one way to open a new namespace to an existing
        // member, `widen` after the declaration. Readers still accept `namespace.add.v2`
        // entries with members, so a library that holds one keeps working.
        if declarations.iter().any(|d| !d.members.is_empty()) {
            return Err(crate::v05::malformed(
                "namespace.add: declare the namespace, then open it to a member with widen",
            ));
        }
        self.begin_add_namespaces_with_members(declarations, signers, seed)
    }

    /// `namespace.add.v2` with member grants on the declaration, which apps no longer write.
    /// Kept for reader vectors and tests of entries already in libraries.
    #[doc(hidden)]
    pub fn begin_add_namespaces_with_members(
        &self,
        declarations: &[NamespaceDeclaration],
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let (batch, keys) = prepare_add_namespaces(
            &self.writable_objects(),
            self.now_ms,
            signers,
            self.now_ms,
            declarations,
            seed,
        )?;
        let mut a = self.batch_action("namespace.add", batch);
        if let Stage::Sign(s) = &mut a.stage {
            s.keys = keys;
        }
        Ok(a)
    }

    /// Replace a kind document under the account's control rule.
    pub fn begin_update_kind(
        &self,
        namespace: &str,
        document: Value,
        signers: &[String],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let batch = prepare_signed(
            &self.writable_objects(),
            self.now_ms,
            Kind::UpdateKind {
                namespace: namespace.into(),
                document,
            },
            self.now_ms,
            signers,
        )?;
        Ok(self.batch_action("kind.update", batch))
    }

    /// Sign a member-link attestation using this account's own controller identity.
    pub fn begin_member_link_proof(
        &self,
        project: &str,
        member: &str,
        home: &str,
    ) -> Result<PendingAction> {
        self.refuse_call_if_stopped()?;
        let super::Identity::Controller(id) = &self.me else {
            return Err(Failure::Refused(Reason::OutOfScope));
        };
        let proof = crate::v05::member_link::PreparedMemberLink::new(
            self.d.auth.state(),
            id,
            project,
            member,
            home,
            self.now_ms,
        )?;
        let steps = vec![proof.step().clone()];
        Ok(self.pending_for(
            "member.link.proof",
            Work::MemberLink(Box::new(proof)),
            steps,
        ))
    }

    /// Store a person's attestation under the project control rule.
    pub fn begin_link_member(&self, proof: Value, signers: &[String]) -> Result<PendingAction> {
        self.require_writable()?;
        let batch = prepare_signed(
            &self.writable_objects(),
            self.now_ms,
            Kind::LinkMember { proof },
            self.now_ms,
            signers,
        )?;
        Ok(self.batch_action("member.link", batch))
    }

    /// An attestation claimed in project history, for verification against the person's history.
    pub fn member_link_proof(&self, member: &str) -> Option<&Value> {
        self.d.auth.state().member_link(member)
    }

    // -----------------------------------------------------------------------------------------
    // The keyring.

    fn raw_keyring_edit(
        &self,
        edit: impl FnOnce(&mut Map<String, Value>) -> Result<()>,
    ) -> Result<Value> {
        let mut v = self.d.auth.state().keyring().raw.clone();
        let m = v
            .as_object_mut()
            .ok_or_else(|| malformed("the keyring is not an object"))?;
        edit(m)?;
        // Controllers stay sorted by ID (§6.2).
        if let Some(list) = m.get_mut("controllers").and_then(Value::as_array_mut) {
            let mut keyed = Vec::new();
            for c in list.drain(..) {
                let id = Controller::parse(c.clone(), "controller")?.id();
                keyed.push((id, c));
            }
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            list.extend(keyed.into_iter().map(|(_, c)| c));
        }
        Ok(v)
    }

    /// An immediate `keyring` entry (§8.4): add a controller (`approve` or `sign` only), append
    /// slots, tighten policy. `edit` names the changes; the verifier judges that they only add
    /// or tighten.
    pub fn begin_keyring(&self, edit: &KeyringEdit, signers: &[String]) -> Result<PendingAction> {
        self.require_writable()?;
        let new = self.raw_keyring_edit(|m| {
            if !edit.add_controllers.is_empty() {
                let list = m
                    .get_mut("controllers")
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| malformed("controllers"))?;
                list.extend(edit.add_controllers.iter().cloned());
            }
            if !edit.add_slots.is_empty() {
                let list = m
                    .get_mut("slots")
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| malformed("slots"))?;
                list.extend(edit.add_slots.iter().cloned());
            }
            if let Some(Value::Object(p)) = &edit.policy {
                let policy = m
                    .get_mut("policy")
                    .and_then(Value::as_object_mut)
                    .ok_or_else(|| malformed("policy"))?;
                for (k, v) in p {
                    policy.insert(k.clone(), v.clone());
                }
            }
            Ok(())
        })?;
        let batch = prepare_signed(
            &self.writable_objects(),
            self.now_ms,
            Kind::Keyring { keyring: new },
            self.now_ms,
            signers,
        )?;
        Ok(self.batch_action("keyring", batch))
    }

    /// Add a controller (§8.4, §17.3): at once as `approve` or `sign` by an immediate entry, or
    /// as a pending transition (an `approve`-only add may also be proposed as `control`
    /// later). The new key signs a possession proof; its slot is a self-slot entry it signs
    /// after it is in the keyring ([`Account::begin_add_slot`]), on a device that holds the
    /// seed ([`Account::transfer_seed`], [`Account::accept_seed_transfer`]).
    pub fn begin_add_controller(&self, add: &AddController) -> Result<PendingAction> {
        self.refuse_if_stopped()?;
        match &add.mode {
            AddMode::Immediate { signers } => self.begin_keyring(
                &KeyringEdit {
                    add_controllers: vec![add.controller.clone()],
                    ..KeyringEdit::default()
                },
                signers,
            ),
            AddMode::Transition { signers, rule } => self.begin_transition(
                &Change::add_controllers(vec![add.controller.clone()]),
                signers,
                *rule,
            ),
        }
    }

    /// Build a slot of the current vault for a controller `signer` (a current, non-`sign`
    /// controller) and append it by a self-slot `keyring` entry (§8.4). The account must hold
    /// the current seed. PRF routes need assertions first ([`PendingAction::prf_requests`]).
    pub fn begin_add_slot(
        &self,
        signer: &str,
        plan: SlotPlan,
        entropy: [u8; 32],
    ) -> Result<PendingAction> {
        self.begin_add_slot_with_signers(&[signer.to_string()], plan, None, entropy)
    }

    /// Build a slot for the current vault. The entry signers must meet the keyring add rule
    /// or be the sole slot holder (§8.4). For a single PRF route, the host may supply the
    /// salt and challenge from the controller's transition possession ceremony after
    /// activation (§7.2).
    pub fn begin_add_slot_with_signers(
        &self,
        entry_signers: &[String],
        plan: SlotPlan,
        possession: Option<PrfInput>,
        entropy: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let seed = self.current_seed()?;
        let target = SlotTarget::verified(self.d.auth.state(), seed)?;
        let build = match possession {
            Some(input) => SlotBuild::begin_with(&plan, &target, &[input], entropy)?,
            None => SlotBuild::begin(&plan, &target, entropy)?,
        };
        self.start_prf(
            "slot",
            vec![build],
            Plan::AddSlot {
                entry_signers: entry_signers.to_vec(),
            },
        )
    }

    /// A rotation of the retiring vault by a `vault` entry (§8.3). The host supplies the new
    /// seed's entropy. The new vault's slots are `plans`, or by default every `sealed` slot of
    /// the current keyring (the one naming `signer` among them). A `rekey` of every namespace
    /// follows ([`Account::begin_rekey`]).
    pub fn begin_rotate_vault(
        &self,
        signer: &str,
        new_seed: [u8; 32],
        plans: Option<Vec<SlotPlan>>,
        entropy: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        require(
            self.d.auth.state().vault_retiring(),
            "the vault is not retiring (§8.3)",
        )?;
        let old = self.current_seed()?;
        let new = VaultSeed::from_host_random(new_seed);
        let plans = match plans {
            Some(p) => p,
            None => self
                .d
                .auth
                .state()
                .keyring()
                .slots
                .iter()
                .filter_map(|v| Slot::from_value(v).ok())
                .filter(|s| matches!(s, Slot::Sealed { .. }))
                .map(|s| SlotPlan {
                    controllers: s.controllers().to_vec(),
                    label: s.label().to_string(),
                })
                .collect(),
        };
        let target = SlotTarget::rotation(self.d.auth.state(), &new, old)?;
        let mut e = Entropy::new(entropy);
        let mut builds = Vec::new();
        for p in &plans {
            builds.push(SlotBuild::begin(
                p,
                &target,
                e.take::<32>().map_err(|e| malformed(e.to_string()))?,
            )?);
        }
        let seal = e.take::<32>().map_err(|e| malformed(e.to_string()))?;
        self.start_prf(
            "vault",
            builds,
            Plan::VaultEntry {
                new_seed: new,
                signer: signer.to_string(),
                seal,
            },
        )
    }

    /// Remove controllers by a pending transition (§8.3, §8.7). Where a removed controller was
    /// named by a slot and `rotate` carries a new seed's entropy, the transition rotates the
    /// vault at once: slots are rebuilt for the controllers that remain
    /// ([`plan_rotation`](crate::v05::slots::plan_rotation)) and `previousVault` carries the
    /// old seed. Without `rotate` the vault retires at activation and a `vault` entry follows
    /// ([`Account::begin_rotate_vault`]).
    pub fn begin_remove_controller(
        &self,
        remove: &[String],
        keep: &[String],
        signers: &[String],
        rule: TransitionRule,
        rotate: Option<([u8; 32], [u8; 32])>,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        self.control_remains(&Change::remove_controllers(remove.to_vec(), keep.to_vec()))?;
        let Some((new_seed, entropy)) = rotate else {
            return self.begin_transition(
                &Change::remove_controllers(remove.to_vec(), keep.to_vec()),
                signers,
                rule,
            );
        };
        let st = self.d.auth.state();
        let before = st.keyring();
        // The keyring the activation yields, as far as slots go (§8.3).
        let after = Keyring::parse(
            {
                let mut raw = before.raw.clone();
                let m = raw.as_object_mut().ok_or_else(|| malformed("keyring"))?;
                if let Some(list) = m.get_mut("controllers").and_then(Value::as_array_mut) {
                    list.retain(|c| {
                        Controller::parse(c.clone(), "c")
                            .map(|c| !remove.contains(&c.id()))
                            .unwrap_or(true)
                    });
                }
                if let Some(list) = m.get_mut("slots").and_then(Value::as_array_mut) {
                    list.retain(|s| {
                        Slot::from_value(s)
                            .map(|s| !s.controllers().iter().any(|c| remove.contains(c)))
                            .unwrap_or(true)
                    });
                }
                raw
            },
            0,
        )?;
        let plan = plan_rotation(before, &after, &[])?;
        if plan.lost.is_empty() {
            // No slotted controller is removed: nothing to rotate.
            return self.begin_transition(
                &Change::remove_controllers(remove.to_vec(), keep.to_vec()),
                signers,
                rule,
            );
        }
        let old = self.current_seed()?;
        let new = VaultSeed::from_host_random(new_seed);
        let target = SlotTarget::rotation(st, &new, old)?;
        let mut e = Entropy::new(entropy);
        let mut builds = Vec::new();
        for p in &plan.rebuild {
            builds.push(SlotBuild::begin(
                p,
                &target,
                e.take::<32>().map_err(|e| malformed(e.to_string()))?,
            )?);
        }
        let seal = e.take::<32>().map_err(|e| malformed(e.to_string()))?;
        self.start_prf(
            "removeController",
            builds,
            Plan::RemoveRotate {
                new_seed: new,
                seal,
                signers: signers.to_vec(),
                rule,
                remove: remove.to_vec(),
                keep: keep.to_vec(),
            },
        )
    }

    fn start_prf(&self, name: &str, builds: Vec<SlotBuild>, plan: Plan) -> Result<PendingAction> {
        let requests: Vec<PrfRequest> = builds
            .iter()
            .flat_map(|b| b.prf_requests().iter().cloned())
            .collect();
        let stage = PrfStage {
            builds,
            requests,
            plan,
        };
        let action = PendingAction {
            retained: Vec::new(),
            account: self.d.auth.account().clone(),
            info: ActionInfo {
                name: name.into(),
                ..ActionInfo::default()
            },
            stage: Stage::Prf(Box::new(stage)),
        };
        if action.prf_requests().is_empty() {
            return self.provide_prf(action, Vec::new());
        }
        Ok(action)
    }

    /// Give the PRF assertions and outputs (one per [`PendingAction::prf_requests`], in order)
    /// and get the action with its bodies built, ready to sign. The slots are built, opened
    /// again with the same outputs and checked against the vault before any body is made.
    pub fn provide_prf(
        &self,
        action: PendingAction,
        mut results: Vec<PrfResult>,
    ) -> Result<PendingAction> {
        require(
            &action.account == self.d.auth.account(),
            "the action is for another account",
        )?;
        self.refuse_stale(&action)?;
        let Stage::Prf(stage) = action.stage else {
            return Err(malformed("this action needs no PRF assertions"));
        };
        let PrfStage {
            builds,
            requests,
            plan,
        } = *stage;
        require(
            results.len() == requests.len(),
            "one assertion and output per PRF request",
        )?;
        let mut slots = Vec::new();
        for b in builds {
            let n = b.prf_requests().len();
            let mine: Vec<PrfResult> = results.drain(..n).collect();
            let slot = match &plan {
                Plan::AddSlot { .. } => b.finish(self.current_seed()?, &mine)?,
                Plan::VaultEntry { new_seed, .. } | Plan::RemoveRotate { new_seed, .. } => {
                    b.finish(new_seed, &mine)?
                }
            };
            slots.push(slot);
        }
        let mut out = match plan {
            Plan::AddSlot { entry_signers } => {
                let new = self.raw_keyring_edit(|m| {
                    let list = m
                        .get_mut("slots")
                        .and_then(Value::as_array_mut)
                        .ok_or_else(|| malformed("slots"))?;
                    for s in &slots {
                        list.push(s.to_value()?);
                    }
                    Ok(())
                })?;
                let batch = prepare_signed(
                    &self.writable_objects(),
                    self.now_ms,
                    Kind::Keyring { keyring: new },
                    self.now_ms,
                    &entry_signers,
                )?;
                self.batch_action("slot", batch)
            }
            Plan::VaultEntry {
                new_seed,
                signer,
                seal,
            } => {
                let old = self.current_seed()?;
                let previous = old.seal_previous(&new_seed, &mut Entropy::new(seal))?;
                let batch = prepare_signed(
                    &self.writable_objects(),
                    self.now_ms,
                    Kind::Vault {
                        vault: new_seed.public()?.to_value(),
                        slots: slots
                            .iter()
                            .map(Slot::to_value)
                            .collect::<std::result::Result<_, _>>()?,
                        previous_vault: previous.to_value(),
                    },
                    self.now_ms,
                    &[signer],
                )?;
                let mut a = self.batch_action("vault", batch);
                if let Stage::Sign(s) = &mut a.stage {
                    s.seed = Some(new_seed);
                }
                a
            }
            Plan::RemoveRotate {
                new_seed,
                seal,
                signers,
                rule,
                remove,
                keep,
            } => {
                let old = self.current_seed()?;
                let previous = old.seal_previous(&new_seed, &mut Entropy::new(seal))?;
                let mut change = Change::remove_controllers(remove, keep).0;
                change.insert(
                    "vault".into(),
                    json!({
                        "vault": new_seed.public()?.to_value(),
                        "slots": slots
                            .iter()
                            .map(Slot::to_value)
                            .collect::<std::result::Result<Vec<_>, _>>()?,
                        "previousVault": previous.to_value(),
                    }),
                );
                let batch = prepare_transition(
                    &self.writable_objects(),
                    self.now_ms,
                    &TransitionParams {
                        anchor: None,
                        issued_ms: self.now_ms,
                        signers,
                        rule,
                        change: Value::Object(change),
                    },
                )?;
                let mut a = self.batch_action("removeController", batch);
                if let Stage::Sign(s) = &mut a.stage {
                    s.seed = Some(new_seed);
                }
                a
            }
        };
        out.info.name = action.info.name;
        Ok(out)
    }

    // -----------------------------------------------------------------------------------------
    // Pending transitions (§8.7).

    /// Propose a pending transition (§8.7) anchored on the head: thresholds, policy, homes,
    /// controllers, a vault change. A possession proof is a step for every controller it adds.
    /// A change with a `grant` component is refused here (`refused:outOfScope`): it spends a
    /// confirmed pairing, through [`Account::begin_grant_transition`] (§9.1).
    pub fn begin_transition(
        &self,
        change: &Change,
        signers: &[String],
        rule: TransitionRule,
    ) -> Result<PendingAction> {
        if change.0.contains_key("grant") {
            return Err(Failure::Refused(Reason::OutOfScope));
        }
        self.transition_inner(change, signers, rule)
    }

    /// Propose a pending transition whose change carries a `grant` component (an import grant,
    /// §9.3), spending `pairing` on the granted request exactly as [`Account::begin_approve`]
    /// does (§9.1, §17.1). A change without a `grant` with a request is `malformed` here and no
    /// signature is asked for.
    pub fn begin_grant_transition(
        &self,
        change: &Change,
        signers: &[String],
        rule: TransitionRule,
        pairing: ConfirmedPairing,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let request = change
            .0
            .get("grant")
            .and_then(|g| g.get("request"))
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("the change has no grant with a request"))?;
        // The envelope is bounded by its body (16 KiB) and a signature, in base64.
        let request = crate::v05::encoding::decode_base64(request, 2 * bounds::REQUEST_BODY)?;
        self.spend_pairing(&request, pairing)?;
        self.transition_inner(change, signers, rule)
    }

    fn transition_inner(
        &self,
        change: &Change,
        signers: &[String],
        rule: TransitionRule,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        self.control_remains(change)?;
        self.check_grant_component(change)?;
        self.check_members_against_change_keys(change)?;
        let batch = prepare_transition(
            &self.writable_objects(),
            self.now_ms,
            &TransitionParams {
                anchor: None,
                issued_ms: self.now_ms,
                signers: signers.to_vec(),
                rule,
                change: Value::Object(change.0.clone()),
            },
        )?;
        Ok(self.batch_action("transition", batch))
    }

    /// A `grant` component and each `homes.appoint` item follow every rule of an immediate
    /// grant (§9.2, §9.3), by the same function the verifier applies at activation: refused at
    /// prepare, not found void later.
    fn check_grant_component(&self, change: &Change) -> Result<()> {
        crate::v05::history::check_transition_members(self.d.auth.state(), &change.0, self.now_ms)
    }

    /// L2 (§17.1): each member the change adds (its `grant`, each `homes.appoint`) is judged
    /// against the state the change's other components produce, not only the old state. A
    /// member key that is a key of a controller the same change adds or updates, or of the vault
    /// it puts in place, is void at activation (§3.3), so it is refused here, before any
    /// signature is asked for. Key IDs are compared as well as points (§3.3).
    fn check_members_against_change_keys(&self, change: &Change) -> Result<()> {
        let mut keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut add = |p: &[u8]| {
            keys.insert(p.to_vec());
            keys.insert(crate::v05::ids::key_id(p).into_bytes());
        };
        if let Some(k) = change.0.get("keyring") {
            for field in ["add", "update"] {
                for v in k.get(field).and_then(Value::as_array).into_iter().flatten() {
                    let c = Controller::parse(v.clone(), field)?;
                    add(c.key().signing());
                    if let Some(a) = c.key().agreement() {
                        add(a);
                    }
                }
            }
        }
        if let Some(v) = change.0.get("vault").and_then(|v| v.get("vault")) {
            for field in ["signing", "agreement"] {
                if let Some(s) = v.get(field).and_then(Value::as_str) {
                    add(&crate::v05::encoding::decode_base64(s, 65)?);
                }
            }
        }
        if keys.is_empty() {
            return Ok(());
        }
        let appointed = change
            .0
            .get("homes")
            .and_then(|h| h.get("appoint"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten();
        for item in appointed.chain(change.0.get("grant")) {
            let Some(text) = item.get("request").and_then(Value::as_str) else {
                continue;
            };
            let raw = crate::v05::encoding::decode_base64(text, 2 * bounds::REQUEST_BODY)?;
            let req = Request::parse(&raw, true)?;
            for p in [&req.signing, &req.agreement] {
                require(
                    !keys.contains(p.as_slice())
                        && !keys.contains(crate::v05::ids::key_id(p).as_bytes()),
                    "a member the change adds uses a key the same change puts in the keyring (§3.3)",
                )?;
            }
        }
        Ok(())
    }

    /// §6.2: some controller holds `control`. Refused at prepare when a change removes or
    /// demotes every one that does (and adds none).
    fn control_remains(&self, change: &Change) -> Result<()> {
        let Some(k) = change.0.get("keyring") else {
            return Ok(());
        };
        let mut now: std::collections::BTreeMap<String, bool> = self
            .d
            .auth
            .state()
            .keyring()
            .controllers
            .iter()
            .map(|(id, c)| (id.clone(), c.has(&Role::Control)))
            .collect();
        for id in k
            .get("remove")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(id) = id.as_str() {
                now.remove(id);
            }
        }
        for field in ["update", "add"] {
            for v in k.get(field).and_then(Value::as_array).into_iter().flatten() {
                if let Ok(c) = Controller::parse(v.clone(), field) {
                    now.insert(c.id(), c.has(&Role::Control));
                }
            }
        }
        require(
            now.values().any(|c| *c),
            "the change leaves no controller holding control (§6.2)",
        )
    }

    fn pending_bytes(&self, digest: &str) -> Result<Vec<u8>> {
        self.d
            .effective
            .pending
            .iter()
            .find(|b| {
                AuthEnvelope::parse(
                    b,
                    bounds::TRANSITION_ENVELOPE,
                    bounds::TRANSITION_ENVELOPE,
                    true,
                )
                .is_ok_and(|e| e.digest == digest)
            })
            .cloned()
            .ok_or_else(|| unavailable("no held transition with that digest"))
    }

    /// Veto a held transition (§8.7), signed by `control` or `recover` controllers.
    pub fn begin_veto(&self, transition: &str, signers: &[String]) -> Result<PendingAction> {
        self.require_writable()?;
        let bytes = self.pending_bytes(transition)?;
        let env = AuthEnvelope::parse(
            &bytes,
            bounds::TRANSITION_ENVELOPE,
            bounds::TRANSITION_ENVELOPE,
            true,
        )?;
        let issued = env
            .value
            .get("issued")
            .and_then(Value::as_str)
            .and_then(crate::v05::encoding::parse_date)
            .ok_or_else(|| malformed("issued"))?;
        let receipts = choose_receipts(
            self.d.auth.state(),
            &self.d.effective.pending,
            &env.digest,
            issued,
            None,
        )?;
        let batch = prepare_veto(
            &self.writable_objects(),
            self.now_ms,
            &VetoParams {
                transition: bytes,
                transition_receipts: receipts,
                issued_ms: self.now_ms,
                signers: signers.to_vec(),
            },
        )?;
        Ok(self.batch_action("veto", batch))
    }

    /// Suspend `key` while the held transition that removes it is pending (§8.7).
    pub fn begin_suspend(
        &self,
        key: &str,
        transition: &str,
        signer: &str,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        // §8.7: T removes or demotes K. Refused here when it certainly does not.
        let bytes = self.pending_bytes(transition)?;
        let env = AuthEnvelope::parse(
            &bytes,
            bounds::TRANSITION_ENVELOPE,
            bounds::TRANSITION_ENVELOPE,
            true,
        )?;
        let kc = env.value.get("change").and_then(|c| c.get("keyring"));
        let named = |field: &str| -> bool {
            kc.and_then(|k| k.get(field))
                .and_then(Value::as_array)
                .is_some_and(|l| {
                    l.iter().any(|x| {
                        x.as_str() == Some(key)
                            || Controller::parse(x.clone(), field).is_ok_and(|c| c.id() == key)
                    })
                })
        };
        require(
            named("remove") || named("update"),
            "the transition does not remove or demote that key",
        )?;
        let batch = prepare_suspend(
            &self.writable_objects(),
            self.now_ms,
            key,
            transition,
            self.now_ms,
            signer,
        )?;
        Ok(self.batch_action("suspend", batch))
    }

    /// The candidates held at the seq where the history forks: `(seq, body digest, previous)`.
    pub fn fork_candidates(&self) -> Vec<(u64, String, String)> {
        let Some(Stop::Fork { seq }) = &self.d.verdict.stop else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for b in &self.d.effective.entries {
            if let Ok(e) = AuthEnvelope::parse(
                b,
                bounds::AUTHORITY_BODY,
                bounds::AUTHORITY_BODY.saturating_mul(2),
                false,
            ) {
                if e.value.get("seq").and_then(Value::as_u64) == Some(*seq) {
                    out.push((
                        *seq,
                        e.digest,
                        e.value
                            .get("previous")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    ));
                }
            }
        }
        out.sort();
        out
    }

    /// Resolve a fork (§8.6, §8.7): a transition on the branch ending at `anchor` that keeps
    /// the entry `kept` at the forked seq. Works while the history is stopped at the fork.
    pub fn begin_resolve(
        &self,
        anchor: (u64, String),
        kept: (u64, String),
        signers: &[String],
        rule: TransitionRule,
    ) -> Result<PendingAction> {
        self.refuse_if_stopped()?;
        if self.d.verdict.rollback {
            return Err(Failure::Refused(Reason::Rollback));
        }
        let batch = prepare_resolve(
            &self.writable_objects(),
            self.now_ms,
            anchor,
            kept,
            self.now_ms,
            signers.to_vec(),
            rule,
        )?;
        Ok(self.batch_action("resolve", batch))
    }

    /// Record everything now determined (§8.6, §8.7): the `activate` of each due transition,
    /// the `vetoed` of each vetoed one, the `final` of each activation witnessed by heads.
    /// These bodies are unsigned and have exactly one possible value, so two homes holding the
    /// same objects build the same bytes.
    ///
    /// They are recorded in due-time order, then by transition digest (§8.6 rule 1's order),
    /// never in the order they are listed: a transition signed by a key that an earlier-due
    /// removal takes out is not recorded ahead of that removal. The call is **all or nothing**:
    /// it returns every recording it made, with its bytes, and has applied them all; or it
    /// returns the error and has applied none.
    pub fn record_due(&mut self) -> Result<Vec<Finished>> {
        // Most calls find nothing due: answer those without copying the held state.
        let Some(first) = self.next_recording() else {
            return Ok(Vec::new());
        };
        // `next_recording` reads only, so this is still the state before any recording. It holds
        // every field a recording's `finish` changes (through `commit`, which also settles the
        // live set); recordings carry no seed or epoch key.
        let snapshot = (
            self.objects.clone(),
            self.records.clone(),
            self.persisted.clone(),
            self.now_ms,
            self.first_seen.clone(),
            self.live.clone(),
            self.waiting.clone(),
        );
        let mut out = Vec::new();
        // Bounded by the number of held pending objects and activations.
        let bound = self.objects.pending.len() + self.d.auth.state().activations().len() + 8;
        let mut failure = None;
        let mut ready = Some(first);
        for _ in 0..bound {
            let Some(batch) = ready.take().or_else(|| self.next_recording()) else {
                break;
            };
            let action = self.batch_action("record", batch);
            #[cfg(not(test))]
            let finished = self.finish(action, Vec::new());
            #[cfg(test)]
            let finished = record_due_tests::finish_or_fault(self, out.len(), action);
            match finished {
                Ok(f) => out.push(f),
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        match failure {
            None => Ok(out),
            Some(e) => {
                // Put back what was applied: the same inputs rebuild the same account.
                if !out.is_empty() {
                    let (o, r, p, n, seen, live, waiting) = snapshot;
                    // The candidate is built over the earlier live set, so it goes back first.
                    let settled = std::mem::replace(&mut self.live, live);
                    match self.candidate(&o, &r, &p, n) {
                        Ok(d) => {
                            self.d = d;
                            self.objects = o;
                            self.records = r;
                            self.persisted = p;
                            self.now_ms = n;
                            self.first_seen = seen;
                            self.waiting = waiting;
                        }
                        Err(_) => self.live = settled,
                    }
                }
                Err(e)
            }
        }
    }

    /// The next recording to make, in due-time order then digest, or `None`.
    fn next_recording(&self) -> Option<PendingBatch> {
        let forked = matches!(self.d.verdict.stop, Some(Stop::Fork { .. }));
        if !forked && self.require_writable().is_err() {
            return None;
        }
        if self.d.verdict.rollback {
            return None;
        }
        let st = self.d.auth.state();
        // Every held transition, with its due time when the held receipts decide it. At a fork
        // only a `resolve` can be recorded, and its timing is judged on its own branch by
        // `prepare_activate`.
        let mut order: Vec<(i64, String)> = if forked {
            let mut v: Vec<(i64, String)> = Vec::new();
            for b in &self.d.effective.pending {
                if let Ok(e) = AuthEnvelope::parse(
                    b,
                    bounds::TRANSITION_ENVELOPE,
                    bounds::TRANSITION_ENVELOPE,
                    true,
                ) {
                    if e.value.get("protocol").and_then(Value::as_str)
                        == Some("colophon/transition/5")
                    {
                        v.push((0, e.digest));
                    }
                }
            }
            v
        } else {
            super::read::verified_pending_transitions(
                &self.d.effective,
                st,
                &self.d.verified_pending,
            )
            .into_iter()
            .map(|t| (t.due_ms.unwrap_or(i64::MAX), t.digest))
            .collect()
        };
        order.sort();
        order.dedup();
        // The vetoes held for each transition, lowest digest first.
        let mut vetoes: Vec<(String, String)> = Vec::new();
        for b in &self.d.effective.pending {
            if let Ok(e) = AuthEnvelope::parse(b, bounds::VETO_BODY, bounds::VETO_ENVELOPE, true) {
                if e.value.get("protocol").and_then(Value::as_str) == Some("colophon/veto/5") {
                    if let Some(t) = e.value.get("transition").and_then(Value::as_str) {
                        vetoes.push((t.to_string(), e.digest));
                    }
                }
            }
        }
        vetoes.sort();
        vetoes.dedup();
        // The held objects verified once, for every candidate below: the same answers as
        // `prepare_vetoed`, `prepare_activate` and `prepare_final` (which verify them again
        // each), at one verification instead of one per held transition and activation.
        let once = std::cell::OnceCell::new();
        let objects = self.writable_objects();
        let verified = || once.get_or_init(|| VerifiedObjects::new(&objects, self.now_ms));
        for (_, digest) in &order {
            if !forked {
                for (td, vd) in vetoes.iter().filter(|(td, _)| td == digest) {
                    if let Ok(b) = verified().prepare_vetoed(td, vd) {
                        return Some(b);
                    }
                }
            }
            if let Ok(b) = verified().prepare_activate(digest) {
                return Some(b);
            }
        }
        if !forked {
            for a in st.activations() {
                if !a.final_ {
                    if let Ok(b) = verified().prepare_final(a.seq) {
                        return Some(b);
                    }
                }
            }
        }
        None
    }

    // -----------------------------------------------------------------------------------------
    // Records.

    /// Write a `/5` operation (§11.2): the header with its AAD, the nonce from `seed`, the
    /// ciphertext, and the exact bytes this member's key signs. The member's role fence, the
    /// domain module's schema for the kind and the epoch key are checked before a host is
    /// asked to sign.
    pub fn begin_write(
        &self,
        namespace: &str,
        kind: &str,
        payload: Value,
        level: Level,
        seed: [u8; 32],
    ) -> Result<std::result::Result<PendingAction, crate::model::Denial>> {
        self.begin_write_claimed(namespace, kind, payload, level, None, seed)
    }

    /// [`Account::begin_write`] with an optional claimed date: when `claimed_ms` is given, the
    /// operation's signed `created` (§11.2) is that date instead of the account's clock, so an
    /// app importing old data keeps each item's original date. Only `created` changes: the
    /// clock, the cited authority, the budget and every check run at the real time. A claimed
    /// date later than the account's clock is refused, and so is a write by a member whose
    /// grant has expired by the real time.
    pub fn begin_write_claimed(
        &self,
        namespace: &str,
        kind: &str,
        payload: Value,
        level: Level,
        claimed_ms: Option<i64>,
        seed: [u8; 32],
    ) -> Result<std::result::Result<PendingAction, crate::model::Denial>> {
        require(
            kind != super::take_back::KIND,
            "use the reviewed take-back operation",
        )?;
        self.prepare_record(namespace, kind, payload, level, claimed_ms, seed)
    }

    pub(crate) fn begin_take_back(
        &self,
        namespace: &str,
        source: &str,
        seed: [u8; 32],
    ) -> Result<std::result::Result<PendingAction, crate::model::Denial>> {
        let payload = self.take_back_payload(namespace, source)?;
        self.prepare_record(namespace, super::take_back::KIND, payload, Level::Write, None, seed)
    }

    fn prepare_record(
        &self,
        namespace: &str,
        kind: &str,
        mut payload: Value,
        level: Level,
        claimed_ms: Option<i64>,
        seed: [u8; 32],
    ) -> Result<std::result::Result<PendingAction, crate::model::Denial>> {
        self.require_writable()?;
        let me = self.me_member()?;
        if let Some(d) = self.authorize_level(namespace, level) {
            return Ok(Err(d));
        }
        require(payload.is_object(), "operation payload must be an object")?;
        let member = self
            .d
            .auth
            .member(&me)
            .ok_or(Failure::Refused(Reason::NotGranted))?;
        if !kind.starts_with("colophon.") {
            require(
                self.modules().role_allows(
                    namespace,
                    kind,
                    super::derived::model_kind(&member.request.kind),
                ),
                "an authenticated app or device is required for this kind",
            )?;
        }
        let declared = self.d.auth.kinds(namespace).is_some();
        if let Some(module) = self.modules().module(namespace).filter(|_| !declared) {
            if let Some(spec) = module.operation_spec(kind) {
                require(
                    module.validate_input(&spec.input_schema, &payload),
                    "the payload does not match the operation schema",
                )?;
            }
        }
        let latest = self.d.auth.latest_epoch(namespace);
        if latest == 0
            || self
                .d
                .keys
                .get(self.d.auth.account(), namespace, latest)
                .is_none()
        {
            return Ok(Err(crate::model::Denial {
                reason: "unavailable".into(),
                detail: self
                    .wrong_share(namespace)
                    .unwrap_or("Unlock the namespace epoch before writing")
                    .into(),
            }));
        }
        if declared {
            if namespace == crate::v05::names::NAMESPACE && kind == crate::v05::names::RECORD {
                crate::v05::names::normalize_payload(&mut payload)?;
            }
            if !kind.starts_with("colophon.") {
                self.d.check_kind_write(namespace, kind, &payload, &me)?;
            }
        } else if let Some(crate::domain::ProjectionState::Module(state)) = self
            .d
            .folded
            .get(namespace)
            .map(|f| &f.fold.state.projection)
        {
            state
                .check_write(kind, &payload)
                .map_err(|error| malformed(error.0))?;
        }
        if kind == "colophon.accept" {
            let targets = crate::v05::records::resolution_targets(
                &json!({"kind": kind, "payload": payload}),
            )
            .ok_or_else(|| malformed("invalid proposal targets"))?;
            self.d.check_acceptance(namespace, &targets)?;
        }
        // Constant work: the clock, the chain tip, the budget and the nonces come from the
        // judgement the account already holds, not from a pass over the held records.
        let w = &self.d.windex;
        let tips = w
            .tips
            .get(&(me.clone(), namespace.to_string()))
            .map_or(&[][..], Vec::as_slice);
        let used = |ns: &str, e: u64, n: &[u8]| w.nonces.contains(&(ns.to_string(), e, n.to_vec()));
        let prepared = crate::v05::write::records::prepare_operation_fast_claimed(
            &self.d.auth,
            &self.d.keys,
            self.now_ms,
            claimed_ms,
            &OperationSpec {
                namespace,
                author: &me,
                level,
                kind,
                payload,
                clock: None,
            },
            seed,
            &crate::v05::write::records::WriteBasis {
                highest: w.highest.get(namespace).copied().unwrap_or(0),
                tips,
                reserved: w.reserved.get(&me).copied().unwrap_or(0),
                nonce_used: &used,
            },
        )?;
        let steps = vec![prepared.step().clone()];
        Ok(Ok(self.pending_for(
            "write",
            Work::Operation(Box::new(prepared)),
            steps,
        )))
    }

    /// Propose a record (§11.6): admitted like a write, folded only if accepted.
    pub fn begin_propose(
        &self,
        namespace: &str,
        kind: &str,
        payload: Value,
        seed: [u8; 32],
    ) -> Result<std::result::Result<PendingAction, crate::model::Denial>> {
        self.begin_write(namespace, kind, payload, Level::Propose, seed)
    }

    /// Accept or decline proposals (§11.6): a `colophon.accept` or `colophon.decline` write.
    pub fn begin_resolution(
        &self,
        namespace: &str,
        accept: bool,
        proposals: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let me = self.me_member()?;
        let prepared = prepare_resolution(
            &self.writable_objects(),
            &self.records,
            &self.d.keys,
            self.now_ms,
            &me,
            namespace,
            accept,
            proposals,
            None,
            seed,
        )?;
        if accept {
            self.d.check_acceptance(namespace, proposals)?;
        }
        let steps = vec![prepared.step().clone()];
        Ok(self.pending_for("resolution", Work::Operation(Box::new(prepared)), steps))
    }

    // -----------------------------------------------------------------------------------------
    // Links and calls (§12).

    /// A link (§12.1) from this member, or from the last link of its chain `prior`, to
    /// `to_signing`. The member, the parent key, the session number and the policy come from
    /// the verified history; the caller names the narrower terms and the window.
    pub fn begin_link(
        &self,
        prior: &[Vec<u8>],
        to_signing: &[u8],
        terms: Value,
        not_before_ms: i64,
        expires_ms: i64,
    ) -> Result<PendingAction> {
        self.refuse_call_if_stopped()?;
        let me = self.me_member()?;
        crate::v05::write::check_issued(not_before_ms)?;
        crate::v05::write::check_issued(expires_ms)?;
        let view = self.call_view()?;
        let m = self
            .d
            .auth
            .member(&me)
            .ok_or(Failure::Refused(Reason::Revoked))?;
        let session = prior.is_empty().then_some(m.end_sessions.len() as u64);
        let (nb, ex, cr) = (
            format_date(not_before_ms),
            format_date(expires_ms),
            format_date(self.now_ms),
        );
        let prepared = prepare_link(
            &view,
            &LinkSpec {
                account: self.d.auth.account(),
                member: &me,
                prior,
                to_signing,
                terms,
                session,
                not_before: &nb,
                expires: &ex,
                created: &cr,
            },
        )?;
        let steps = vec![prepared.step().clone()];
        Ok(self.pending_for("link", Work::Link(Box::new(prepared)), steps))
    }

    /// Check a signed call as the service `audience` would, over the history this account
    /// holds: possession, audience, window, the signer's and every link's standing now, and that
    /// it is for `purpose` (another purpose is `refused:outOfScope`). `replay` is the service's
    /// own store: a call it has seen is refused. A key of the library may call by its law.
    pub fn check_call(
        &self,
        envelope: &[u8],
        audience: &str,
        purpose: &str,
        replay: &mut dyn crate::v05::replay::ReplayStore,
    ) -> Result<crate::v05::calls::VerifiedCall> {
        use crate::v05::calls::{verify_call_parsed, CallConfig, ParsedCall};
        self.refuse_call_if_stopped()?;
        let parsed = ParsedCall::parse(envelope)?;
        if parsed.call().audience != audience {
            return Err(Failure::Refused(Reason::Audience));
        }
        if parsed.call().purpose != purpose {
            return Err(Failure::Refused(Reason::OutOfScope));
        }
        let (audiences, purposes) = ([audience.to_owned()], [purpose.to_owned()]);
        let config = CallConfig {
            now_ms: self.now_ms,
            audiences: &audiences,
            call_origins: &Default::default(),
            controller_purposes: &purposes,
            home_endpoints: &[],
        };
        verify_call_parsed(parsed, &self.call_view()?, &config, replay)
    }

    /// A call (§12.2) signed by this session's key (a member's, a link's key if `links` are
    /// given with `key`, or a controller's). `asOf` is the head of the verified history.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_call(
        &self,
        key: &[u8],
        links: &[Vec<u8>],
        audience: &str,
        purpose: &str,
        args: Value,
        request_id: [u8; 32],
        target: CallTarget,
    ) -> Result<PendingAction> {
        // A stopped reader builds no call (§1 "A stop", §12.3 step 4): refused before a
        // signature is asked for.
        self.refuse_call_if_stopped()?;
        let view = self.call_view()?;
        let st = self.d.auth.state();
        let seq = st.history().len() as u64;
        let digest = st
            .history()
            .last()
            .cloned()
            .ok_or_else(|| unavailable("no history"))?;
        let (signer, webauthn) = match &self.me {
            super::Identity::Member(id) => (CallSignerSpec::Member(id.clone()), false),
            super::Identity::Controller(id) => {
                let c = st
                    .signer_directory()
                    .get(id)
                    .ok_or(Failure::Refused(Reason::Revoked))?;
                (
                    CallSignerSpec::Controller(id.clone()),
                    c.key().webauthn().is_some(),
                )
            }
        };
        let created = format_date(self.now_ms);
        let prepared = prepare_call(&CallSpec {
            account: self.d.auth.account(),
            as_of: (seq, &digest),
            signer,
            key,
            links,
            audience,
            purpose,
            args,
            request_id,
            created: &created,
            webauthn,
        })?;
        let _ = view;
        let steps = vec![prepared.step().clone()];
        let mut target = target;
        if target.audiences.is_empty() {
            target.audiences = vec![audience.to_string()];
        }
        Ok(self.pending_for(
            "call",
            Work::Call(Box::new(prepared), Box::new(target)),
            steps,
        ))
    }

    /// A call for one request at a home (§12.2, §14), signed by this session's own key (a
    /// member's, or a controller's): audience the home's base, purpose by the method and path, `args`
    /// bound to exactly this request. `finish` judges it with the home's own rule over what this
    /// account holds ([`crate::v05::calls::check_home_call_as_signer`]) and returns the envelope
    /// as `artifact`. `asOf` is the head of the verified history.
    pub fn begin_home_call(
        &self,
        key: &[u8],
        call: &HomeCall,
        request_id: [u8; 32],
    ) -> Result<PendingAction> {
        // A batch is judged path by path, which needs its body: `begin_home_batch_call`.
        require(
            !(call.method == "POST" && call.path == "/records/batch"),
            "a batch read is begun with begin_home_batch_call",
        )?;
        self.home_call(key, &[], call, Vec::new(), request_id)
    }

    /// A call for `POST {audience}/records/batch` with exactly `body` (§14; the proposed 0.6
    /// batch read), signed by this session's key, or a link's key when `links` are given with
    /// `key`. `finish` judges it as the home will ([`crate::v05::calls::check_home_batch_as_signer`]):
    /// the conditions of the member's terms and of every link must hold for each requested path
    /// as a single `GET` of it would carry them, so a batch the home would refuse for one path
    /// out of scope is refused here before it is sent. `as_of` is as for [`HomeCall`].
    pub fn begin_home_batch_call(
        &self,
        key: &[u8],
        links: &[Vec<u8>],
        audience: &str,
        body: &[u8],
        as_of: Option<u64>,
        request_id: [u8; 32],
    ) -> Result<PendingAction> {
        let paths = batch_body_paths(body)?;
        let call = HomeCall {
            audience: audience.to_string(),
            method: "POST".into(),
            path: "/records/batch".into(),
            body_sha256: crate::v05::encoding::digest(body),
            as_of,
        };
        self.home_call(key, links, &call, paths, request_id)
    }

    fn home_call(
        &self,
        key: &[u8],
        links: &[Vec<u8>],
        call: &HomeCall,
        paths: Vec<String>,
        request_id: [u8; 32],
    ) -> Result<PendingAction> {
        self.refuse_call_if_stopped()?;
        require(
            call.method.bytes().all(|b| b.is_ascii_uppercase()) && !call.method.is_empty(),
            "the method is an upper-case HTTP method",
        )?;
        require(
            call.path.starts_with('/') && call.path.len() <= 4_096,
            "the path starts with / and is at most 4,096 bytes",
        )?;
        require(
            crate::v05::encoding::is_lower_hex(&call.body_sha256, 64),
            "the body digest is 64 lowercase hex",
        )?;
        let st = self.d.auth.state();
        let held = st.history().len() as u64;
        let seq = call.as_of.filter(|s| (1..held).contains(s)).unwrap_or(held);
        let digest = usize::try_from(seq)
            .ok()
            .and_then(|s| s.checked_sub(1))
            .and_then(|i| st.history().get(i))
            .cloned()
            .ok_or_else(|| unavailable("no history"))?;
        let (signer, webauthn) = match &self.me {
            super::Identity::Member(id) => (CallSignerSpec::Member(id.clone()), false),
            super::Identity::Controller(id) => {
                let c = st
                    .signer_directory()
                    .get(id)
                    .ok_or(Failure::Refused(Reason::Revoked))?;
                (
                    CallSignerSpec::Controller(id.clone()),
                    c.key().webauthn().is_some(),
                )
            }
        };
        let created = format_date(self.now_ms);
        let prepared = prepare_call(&CallSpec {
            account: self.d.auth.account(),
            as_of: (seq, &digest),
            signer,
            key,
            links,
            audience: &call.audience,
            purpose: crate::v05::calls::home_purposes(&call.method, &call.path)[0],
            args: crate::v05::calls::home_call_args(&call.method, &call.path, &call.body_sha256),
            request_id,
            created: &created,
            webauthn,
        })?;
        let steps = vec![prepared.step().clone()];
        Ok(self.pending_for(
            "call",
            Work::HomeCall(Box::new(prepared), Box::new(call.clone()), paths),
            steps,
        ))
    }

    // -----------------------------------------------------------------------------------------
    // Finish.

    /// Finish an action with the host's signatures, one per step in order: assemble, verify,
    /// and apply. Nothing changes unless the verifier accepts the result over the account's
    /// current objects. If another finish or merge advanced this author's chain since
    /// preparation, a record is refused with `fork`. Prepare and sign it again on the new tip.
    pub fn finish(
        &mut self,
        action: PendingAction,
        signatures: Vec<SignatureResult>,
    ) -> Result<Finished> {
        require(
            &action.account == self.d.auth.account(),
            "the action is for another account",
        )?;
        // An action prepared before the account stopped is refused here with the result its begin
        // would now give, and dropped (§1 "A stop"): nothing is signed into an envelope, returned or
        // stored after the stop. Every finish of a prepared action passes here (`record_due` too:
        // it records nothing once stopped; the entry that makes a raise final is recorded while the
        // account is not yet stopped).
        self.refuse_stale(&action)?;
        let info = action.info;
        let Stage::Sign(stage) = action.stage else {
            return Err(malformed("the PRF assertions have not been provided"));
        };
        let SignStage {
            work, keys, seed, ..
        } = *stage;
        let mut finished = Finished {
            entries: Vec::new(),
            pending: Vec::new(),
            records: Vec::new(),
            artifact: None,
            changes: Changes::default(),
            info,
        };
        let mut extra = Incoming::default();
        match work {
            Work::Batch(batch, records) => {
                let r = batch.finish(signatures)?;
                // Verify the signed change and any live heads it makes durable together.
                extra.records = records.clone();
                finished.records = records;
                extra.objects.entries = r.entries.iter().map(|(_, e)| e.clone()).collect();
                extra.objects.pending = r.pending.clone();
                finished.entries = r.entries;
                finished.pending = r.pending;
            }
            Work::Operation(op) => {
                // §11.2: never publish a second successor of the same author-chain tip.
                let tips = self
                    .d
                    .windex
                    .tips
                    .get(&op.chain())
                    .map_or(&[][..], Vec::as_slice);
                if tips != op.previous.as_slice() {
                    return Err(Failure::Refused(Reason::Fork));
                }
                require(signatures.len() == 1, "one signature per step")?;
                let done = op.finish(
                    signatures
                        .into_iter()
                        .next()
                        .ok_or_else(|| malformed("signature"))?,
                )?;
                let rec = HeldRecord {
                    path: done.path,
                    bytes: done.envelope,
                };
                extra.records.push(rec.clone());
                finished.records.push(rec);
            }
            Work::MemberLink(proof) => {
                finished.artifact =
                    Some(proof.finish(signatures, self.d.auth.state(), self.now_ms)?);
                return Ok(finished);
            }
            Work::Link(l) => {
                require(signatures.len() == 1, "one signature per step")?;
                let view = self.call_view()?;
                let sig = signatures
                    .into_iter()
                    .next()
                    .ok_or_else(|| malformed("signature"))?;
                finished.artifact = Some(finish_link(&l, &sig, &view, self.now_ms)?);
                return Ok(finished);
            }
            Work::Call(c, target) => {
                require(signatures.len() == 1, "one signature per step")?;
                let view = self.call_view()?;
                let sig = signatures
                    .into_iter()
                    .next()
                    .ok_or_else(|| malformed("signature"))?;
                let cfg = CallConfig {
                    now_ms: self.now_ms,
                    audiences: &target.audiences,
                    call_origins: &target.call_origins,
                    controller_purposes: &target.controller_purposes,
                    home_endpoints: &target.home_endpoints,
                };
                finished.artifact = Some(finish_call(&c, &sig, &view, &cfg)?);
                return Ok(finished);
            }
            Work::HomeCall(c, call, paths) => {
                require(signatures.len() == 1, "one signature per step")?;
                let view = self.call_view()?;
                let sig = signatures
                    .into_iter()
                    .next()
                    .ok_or_else(|| malformed("signature"))?;
                let audiences = [call.audience.clone()];
                let origins = std::collections::BTreeMap::new();
                let cfg = CallConfig {
                    now_ms: self.now_ms,
                    audiences: &audiences,
                    call_origins: &origins,
                    controller_purposes: &[],
                    home_endpoints: &audiences,
                };
                let writes = call.writes();
                let req = crate::v05::calls::HomeRequest {
                    method: &call.method,
                    path: &call.path,
                    body_sha256: &call.body_sha256,
                    writes: &writes,
                };
                finished.artifact = Some(if paths.is_empty() {
                    finish_home_call(&c, &sig, &view, &cfg, &req)?
                } else {
                    finish_home_batch_call(&c, &sig, &view, &cfg, &req, &paths)?
                });
                return Ok(finished);
            }
        }
        self.apply_extra(extra, finished, keys, seed)
    }

    /// Re-verify over the current objects: the candidate must hold and accept the new object.
    /// Every check runs before anything changes, whether or not the history was clean; only
    /// then does the account change (and a seed made by the action is held only with it).
    fn apply_extra(
        &mut self,
        extra: Incoming,
        mut finished: Finished,
        keys: EpochKeys,
        seed: Option<VaultSeed>,
    ) -> Result<Finished> {
        // A finished record alone (no entry, no seed, no new key): the derivation is extended by
        // it, and the account's history must admit it or nothing changes.
        let records_only = seed.is_none()
            && keys.is_empty()
            && finished.entries.is_empty()
            && finished.pending.is_empty()
            && extra.objects.entries.is_empty()
            && extra.objects.pending.is_empty()
            && extra.objects.heads.is_empty()
            && !extra.records.is_empty()
            && !finished.records.is_empty();
        if records_only {
            // A copy goes in: `extra` still names what to take back out when the history refuses it.
            if let Some(before) = self.extend_records(&mut extra.records.clone(), self.now_ms) {
                let refusal = finished.records.iter().find_map(|r| {
                    match self.judged_exact(&r.path, &r.bytes) {
                        Some(j)
                            if j.outcome == crate::v05::records::Outcome::Admitted
                                && j.plaintext.is_some() =>
                        {
                            None
                        }
                        Some(j) => Some(j.outcome.failure().unwrap_or_else(|| {
                            malformed("the account's history does not admit the finished record")
                        })),
                        None => Some(malformed("the finished record was not judged")),
                    }
                });
                let Some(why) = refusal else {
                    finished.changes = self.changes_since(&before);
                    return Ok(finished);
                };
                // Not admitted: take the records back out and rebuild what was there, so that
                // the account is as it was.
                let gone: BTreeSet<(&str, &[u8])> = extra
                    .records
                    .iter()
                    .map(|r| (r.path.as_str(), r.bytes.as_slice()))
                    .collect();
                self.records
                    .retain(|r| !gone.contains(&(r.path.as_str(), r.bytes.as_slice())));
                self.rebuild_in_place()?;
                return Err(why);
            }
        }
        let mut objects = self.objects.clone();
        let mut records = self.records.clone();
        super::union(&mut objects, &extra.objects);
        super::union_records(&mut records, &extra.records);
        let before_seeds = self.seeds.len();
        let account = self.d.auth.account().clone();
        if let Some(s) = seed {
            self.seeds.install(s, &account)?;
        }
        let built = self.apply_checked(&objects, &records, &keys, &finished, &account);
        let mut d = match built {
            Ok(d) => d,
            Err(e) => {
                // Nothing was committed: forget a seed that was only staged for the check.
                self.seeds.truncate(before_seeds);
                return Err(e);
            }
        };
        let persisted = self.persisted.clone();
        let now = self.now_ms;
        if !self.waiting.is_empty()
            && (!extra.objects.entries.is_empty() || !extra.objects.pending.is_empty())
        {
            let mut waiting = self.waiting.clone();
            let mut promoted = Incoming::default();
            let screen = super::intake::Screen {
                held: &objects,
                state: Some(d.auth.state()),
                persisted: &persisted,
                now,
                scope: &self.scope,
                take_records: d.verdict.stopped.is_none(),
                recheck: true,
            };
            let result = screen
                .apply(&mut promoted, &mut waiting)
                .and_then(|intake| {
                    if promoted.records.is_empty() && promoted.objects.pending.is_empty() {
                        return Ok((intake, None));
                    }
                    super::check_bounds(&objects, &records, &promoted.objects, &promoted.records)?;
                    super::union(&mut objects, &promoted.objects);
                    super::union_records(&mut records, &promoted.records);
                    self.apply_checked(&objects, &records, &keys, &finished, &account)
                        .map(|candidate| (intake, Some(candidate)))
                });
            match result {
                Ok((intake, candidate)) => {
                    if let Some(candidate) = candidate {
                        d = candidate;
                    }
                    finished.pending.extend(promoted.objects.pending);
                    finished.records.extend(promoted.records);
                    self.commit_intake(waiting, &intake);
                }
                Err(e) => {
                    self.seeds.truncate(before_seeds);
                    return Err(e);
                }
            }
        }
        finished.changes = self.commit(d, objects, records, persisted, now);
        Ok(finished)
    }

    /// The candidate state for `apply_extra`, after every refusal check.
    fn apply_checked(
        &mut self,
        objects: &crate::v05::history::Objects,
        records: &[HeldRecord],
        keys: &EpochKeys,
        finished: &Finished,
        account: &AccountId,
    ) -> Result<super::derived::Derived> {
        let mut d =
            self.candidate_with(objects, records, &self.persisted, self.now_ms, Some(keys))?;
        // A seed this action made may open earlier vaults through `previousVault`, and so
        // more keys: close the chain over the candidate's own history and build again.
        if self.seeds.len() > 0 {
            let (publics, boxes) = super::unlock::vault_chain(&objects.entries, &d.verdict.branch);
            let before = self.seeds.len();
            self.seeds.close_chain(account, &publics, &boxes);
            if self.seeds.len() > before {
                d = self.candidate_with(
                    objects,
                    records,
                    &self.persisted,
                    self.now_ms,
                    Some(keys),
                )?;
            }
        }
        // The history may stand where it stood (held, a fork being resolved, a refusal not
        // yet cleared) but must not stand somewhere worse.
        match &d.verdict.stop {
            None | Some(Stop::Held { .. }) => {}
            same if *same == self.d.verdict.stop || d.verdict.unverified_suffix => {}
            // Recording the entry that makes a layout raise final (§1 "A stop", §13.6: before
            // the raise is final a 0.5 reader records it as any activation): the account is
            // then stopped, a verified state, and builds nothing more.
            Some(Stop::Failed { seq, .. })
                if self.d.verdict.stopped.is_none()
                    && d.verdict.stopped == Some(*seq)
                    && d.auth.state().stopped_at() == Some(*seq) => {}
            Some(Stop::Fork { .. }) => return Err(Failure::Refused(Reason::Fork)),
            Some(Stop::Failed { failure, .. }) => return Err(failure.clone()),
        }
        for (seq, bytes) in &finished.entries {
            let digest = super::derived::entry_digest(bytes)
                .ok_or_else(|| malformed("the finished entry does not parse"))?;
            let at = usize::try_from(*seq)
                .ok()
                .and_then(|s| s.checked_sub(1))
                .ok_or_else(|| malformed("seq"))?;
            require(
                d.verdict.branch.get(at) == Some(&digest),
                "the account's history moved on since this action was prepared",
            )?;
        }
        // A finished transition or veto must verify against the current history.
        if d.verdict.stop.is_none() || d.verdict.unverified_suffix {
            for b in &finished.pending {
                require(
                    d.verified_pending.contains(b),
                    "the current history does not accept the finished transition or veto",
                )?;
            }
        }
        // A record is returned only if the account's current history admits it.
        for r in &finished.records {
            // The finished bytes themselves, not whatever else is held at the path (a junk twin
            // beside it must not fail an honest finish).
            let j = records
                .binary_search_by(|h| {
                    (h.path.as_str(), h.bytes.as_slice())
                        .cmp(&(r.path.as_str(), r.bytes.as_slice()))
                })
                .ok()
                .and_then(|i| d.judgement.records.get(i))
                .ok_or_else(|| malformed("the finished record was not judged"))?;
            if j.outcome != crate::v05::records::Outcome::Admitted || j.plaintext.is_none() {
                return Err(j.outcome.failure().unwrap_or_else(|| {
                    malformed("the account's history does not admit the finished record")
                }));
            }
        }
        Ok(d)
    }
}

/// An immediate `keyring` entry (§8.4): what to add or tighten.
#[derive(Clone, Debug, Default)]
pub struct KeyringEdit {
    /// Controllers to add (`approve` and `sign` only), by their protocol JSON.
    pub add_controllers: Vec<Value>,
    /// Slots to append (already built, naming only controllers of the new keyring).
    pub add_slots: Vec<Value>,
    /// Policy fields to set (lowering windows, tightening `history` or `memberRule`).
    pub policy: Option<Value>,
}

#[cfg(test)]
#[path = "record_due_tests.rs"]
mod record_due_tests;
