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

mod home_request;
pub use home_request::HomeRequestFetched;
mod law;
use law::Admitted;
pub(super) use law::{Asked, Built};
pub use law::{
    admitted_request, check_added_roles, Admission, LawStatement,
    new_key_statement, proven_key, read_offered_key, LawChange, LawEvidence, UnprovenKey, WritingKept,
};
#[cfg(feature = "v5-writers")]
mod v5;
use crate::crypto::Entropy;
use crate::v05::suggest;
use crate::v05::calls::CallConfig;
use crate::v05::descriptor::{Controller, MemberRule, Role};
use crate::v05::encoding::bounds;
use crate::v05::history::envelope::AuthEnvelope;
use crate::v05::history::{Claim, Objects, Stop};
use colophon_law::rules::Answer;
use crate::v05::ids::AccountId;
use crate::v05::members::Request;
use crate::v05::pairing::ConfirmedPairing;
use crate::v05::readers::{self, Asks};
use crate::v05::records::{EpochKeys, HeldRecord, Level};
use crate::v05::slots::{PrfInput, PrfRequest, PrfResult, Slot, SlotBuild, SlotPlan, SlotTarget};
use crate::v05::vault::VaultSeed;
use crate::v05::write::authority::{
    choose_receipts, prepare_end_sessions_by_member, prepare_resolve, prepare_signed, prepare_veto,
    PendingBatch, TransitionRule, VerifiedObjects, VetoParams,
};
use crate::v05::write::calls::{
    finish_call, finish_home_batch_call, finish_home_call, finish_link, prepare_call, prepare_link,
    CallSignerSpec, CallSpec, LinkSpec, PreparedCall, PreparedLink,
};
use crate::v05::write::records::{
    prepare_add_namespaces, prepare_rekey, prepare_resolution, NamespaceDeclaration, OperationSpec,
    PreparedOperation,
};
use crate::v05::write::{format_date, Kind, SignatureResult, SigningStep};
use crate::v05::{malformed, require, Failure, Reason, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
#[cfg(feature = "v5-writers")]
pub use v5::{AddController, AddMode, Change, KeyringEdit, RevokeKeep};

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
    /// Of a change written again ([`Account::unsent_changes`]): its old ID and the new one.
    pub again: Option<Box<(String, String)>>,
}

fn member_add(request: &[u8], terms: Value) -> Value {
    json!({"request": crate::v05::encoding::encode_base64(request), "terms": terms})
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
    /// The entry it was prepared on.
    on: Option<String>,
    info: ActionInfo,
    /// A person chose to leave behind whoever can't read this change (`super::super::readers`).
    pub(crate) leaves_behind: bool,
    /// Where the change of an earlier key stands that this one writes again.
    pub(crate) picked: Option<String>,
    /// The members and homes this ends, and whether a change of law is one that only takes
    /// ([`State::only_takes`](crate::v05::history::State)).
    pub(crate) ends: BTreeSet<String>,
    pub(crate) takes: bool,
    /// Nobody asked for this just now: what is due after someone's access ended ([`Account::begin_upkeep`]).
    pub(crate) unasked: bool,
    /// The section in which this accepts the first suggestion of several records.
    pub(crate) first_group_in: Option<String>,
    /// What showing the record this writes asks of every app on the library ([`crate::v05::readers`]); 0 for almost
    /// every one. Above 0 it is finished only once the engine has found that they all read it (`read_by_all`), else with why not.
    pub(crate) asks_readers: u32,
    pub(crate) read_by_all: std::result::Result<(), readers::Unread>,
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
    AddSlot { entry_signers: Vec<String> },
    /// A vault entry from a new seed.
    VaultEntry {
        new_seed: VaultSeed,
        entry_signers: Vec<String>,
        seal: [u8; 32],
    },
    /// A transition that removes controllers and rotates at once.
    #[cfg(feature = "v5-writers")]
    RemoveRotate(v5::RemoveRotate),
}
struct SignStage {
    work: Work,
    steps: Vec<SigningStep>,
    /// Keys made by the action (a `rekey`, a `revoke`'s epochs), held after it is accepted.
    keys: EpochKeys,
    /// A seed made by the action (a rotation), held after it is accepted.
    seed: Option<VaultSeed>,
    /// The held change this enacts, as long as that loses nothing that came in since.
    keeps: Option<Keeps>,
}
enum Work {
    Batch(PendingBatch, Vec<HeldRecord>),
    /// A batch with its signatures checked, not taken in yet ([`Account::sign_ahead`]).
    Signed(crate::v05::write::Records, Vec<HeldRecord>),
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
    /// The path and query relative to the base, exactly as it will be sent; empty for the base
    /// itself (`GET {base}`).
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

/// What a change that takes access away says is kept, asked again when it is finished: more
/// may have come in while someone signed.
#[derive(Clone)]
pub(super) enum Keeps {
    /// What the waiting change says, now put in force.
    Proposal(String),
    /// The rows the change itself carries.
    Listed { removed: Vec<Value>, retained: Vec<Value>, laws: usize, after: Option<Box<crate::v05::history::State>> },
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
    /// Finish only where the change still keeps everything held here.
    pub(super) fn only_if(&mut self, keeps: Keeps) {
        if let Stage::Sign(stage) = &mut self.stage {
            stage.keeps = Some(keeps);
        }
    }

    /// The entries [`Account::sign_ahead`] checked, by sequence number.
    pub(crate) fn signed_entries(&self) -> &[(u64, Vec<u8>)] {
        match &self.stage {
            Stage::Sign(stage) => match &stage.work {
                Work::Signed(r, _) => &r.entries,
                _ => &[],
            },
            Stage::Prf(_) => &[],
        }
    }

    /// Note which change this writes again.
    pub(super) fn writes_again(&mut self, old: &str, path: String) -> Result<()> {
        let new = self.record_id().ok_or_else(|| Failure::Unavailable("the write has no ID".into()))?;
        self.info.again = Some(Box::new((old.to_owned(), new)));
        self.picked = Some(path);
        Ok(())
    }

    /// The ID of the record a write makes.
    fn record_id(&self) -> Option<String> {
        let Stage::Sign(stage) = &self.stage else { return None };
        let Work::Operation(write) = &stage.work else { return None };
        let name = write.path().rsplit('/').next()?;
        Some(name.strip_suffix(".json")?.split_once('-')?.1.to_owned())
    }

    pub(crate) fn makes_an_entry(&self) -> bool {
        matches!(&self.stage, Stage::Sign(stage) if matches!(stage.work, Work::Batch(..) | Work::Signed(..)))
    }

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
    /// Whether the entry to sign has no more than `room` bytes.
    fn fits(&self, room: u64) -> bool {
        self.steps().iter().all(|step| step.body().len() as u64 <= room)
    }
    /// The account this action is for.
    pub fn account(&self) -> &AccountId {
        &self.account
    }
    /// What the history entries this action writes ask of their readers (`readers::needs`): 0
    /// for a record or a call, and while PRF assertions are still needed.
    pub fn needs(&self) -> u32 {
        let asked = self.entries_to_sign().map(|b| crate::v05::readers::needs(&b));
        asked.max().unwrap_or(0)
    }
    /// What this action asks of whoever reads the library, for [`readers`](crate::v05::readers).
    pub(crate) fn asks(&self) -> Asks {
        let mut asks = Asks { need: self.needs(), ends: self.ends.clone(), unasked: self.unasked, ..Asks::default() };
        asks.takes = asks.need > 0
            && self.entries_to_sign().all(|b| match b["kind"].as_str().unwrap_or_default() {
                "revoke" | "endSessions" | "rekey" | "suspend" => true,
                "law" => self.takes || b["operation"] == "end" || b["operation"] == "leave",
                _ => false,
            });
        asks.ends.extend(self.entries_to_sign().filter(|b| b["kind"] == "revoke").filter_map(|b| b["member"].as_str().map(str::to_owned)));
        asks
    }
    fn entries_to_sign(&self) -> impl Iterator<Item = Value> + '_ {
        self.steps()
            .iter()
            .filter_map(|s| serde_json::from_slice::<Value>(s.body()).ok())
            .filter(|b| {
                b["protocol"] == crate::v05::history::law::PROTOCOL
                    || b["protocol"] == crate::v05::history::BEFORE_V1
            })
    }
    /// Finish this action even though some members can't read what it writes, or, where it only
    /// takes access away, a home can't. Only for a person who was shown them (`Engine::left_behind`).
    pub fn leave_behind(&mut self) {
        self.leaves_behind = true;
    }
}

/// What a finished action produced: the bytes to store and publish, and what changed.
#[derive(Clone, Debug)]
pub struct Finished {
    /// The entries count only once the home that orders the library's entries has recorded them:
    /// the account has not taken them in, and does when they come back with the home's receipts.
    pub unrecorded: bool,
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
            let record = matches!(&action.stage, Stage::Sign(s) if matches!(s.work, Work::Operation(_)));
            if self.is_combined_frozen() || record && self.is_closing() {
                return Err(Failure::Refused(Reason::NotGranted));
            }
            self.refuse_if_replaced(action.on.as_ref())
        }
    }

    /// `fork` when another device's change took the place of the entry something was prepared on (§8.6).
    pub(crate) fn refuse_if_replaced(&self, on: Option<&String>) -> Result<()> {
        if on.is_some_and(|on| !self.d.verdict.branch.contains(on)) {
            return Err(Failure::Refused(Reason::Fork));
        }
        Ok(())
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

    pub(super) fn me_member(&self) -> Result<String> {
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
            leaves_behind: false,
            picked: None,
            ends: BTreeSet::new(),
            takes: false,
            unasked: false,
            first_group_in: None,
            asks_readers: 0,
            read_by_all: Err(readers::Unread::TooOld),
            account: self.d.auth.account().clone(),
            on: self.d.verdict.branch.last().cloned(),
            info: ActionInfo {
                name: name.into(),
                ..ActionInfo::default()
            },
            stage: Stage::Sign(Box::new(SignStage {
                work,
                steps,
                keys: EpochKeys::new(),
                seed: None,
                keeps: None,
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
                SignerChoice::Member if st.is_v1() => "member.add",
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
            if keys.is_empty() || !st.decides_at(&keys, act, self.now_ms)? {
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
                if st.answer_at(&keys, act, self.now_ms) != Answer::Yes {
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
    ) -> Result<LawEvidence> {
        self.require_writable()?;
        let admitted = Admitted::By(vec![Admission::Paired(pairing)]);
        self.admit_evidence("member.add", &member_add(request, terms), signers, Some(seed), admitted)
    }

    /// The statement [`Account::begin_approve`]'s signers sign, before the pairing is spent and
    /// anything is sealed: the same bytes, so a host can collect the signatures first.
    pub fn approve_statement(
        &self,
        request: &[u8],
        terms: Value,
        signers: &[String],
    ) -> Result<LawStatement> {
        self.admit_statement("member.add", &member_add(request, terms), signers)
    }

    /// Spend a confirmed pairing on the request `request` (§9.1): the request must parse and
    /// verify, and the pairing must be this device's, for this account and exactly the request's
    /// `member.signing`, within its lifetime.
    fn spend_pairing(&self, request: &[u8], pairing: ConfirmedPairing) -> Result<()> {
        let req = Request::parse(request, true)?;
        req.check_names()?;
        pairing.spend_for_grant(self.d.auth.account(), &req.signing, self.now_ms)
    }

    /// The time an entry made now is given: never before the last entry's, which another device
    /// may have dated a little ahead of this clock.
    pub fn issue_ms(&self) -> i64 {
        self.now_ms.max(self.d.auth.state().last_issued_ms())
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
        self.renew_shares(member, signers, seed, crate::v05::write::records::SHARES_IN_AN_ENTRY)
    }

    /// [`Account::begin_renew_shares`] with at most `most` shares.
    fn renew_shares(
        &self,
        member: &str,
        signers: &[String],
        seed: [u8; 32],
        most: usize,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let batch = crate::v05::write::records::prepare_some_shares(
            &self.writable_objects(),
            self.now_ms,
            signers,
            self.issue_ms(),
            member,
            &self.d.keys,
            seed,
            most,
        )?;
        Ok(self.batch_action("renew", batch))
    }

    /// Every epoch a member may read, to seal to it once more where it was given a wrong key
    /// ([`Account::bad_shares`]): in parts, each an entry of its own that
    /// [`Account::begin_share_again`] makes. Its access and its end stay as they are.
    pub fn shares_again(&self, member: &str) -> Result<Vec<Vec<(String, u64)>>> {
        let auth = &self.d.auth;
        let m = auth.member(member).ok_or_else(|| malformed("the member does not exist"))?;
        let epochs: Vec<(String, u64)> = m
            .terms
            .records()
            .unwrap_or_default()
            .iter()
            .filter(|e| {
                let state = auth.state();
                state.law_allows_records_at(member, &e.namespace, crate::v05::terms::Access::Read, self.issue_ms())
            })
            .flat_map(|e| {
                (1..=auth.latest_epoch(&e.namespace)).map(|no| (e.namespace.clone(), no))
            })
            .collect();
        require(!epochs.is_empty(), "the member reads nothing here")?;
        Ok(epochs.chunks(crate::v05::write::records::SHARES_IN_AN_ENTRY).map(<[_]>::to_vec).collect())
    }

    /// Seal these epochs to a member once more: one part of [`Account::shares_again`].
    pub fn begin_share_again(
        &self,
        member: &str,
        epochs: &[(String, u64)],
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let batch = crate::v05::write::records::prepare_share_again(
            &self.writable_objects(),
            self.now_ms,
            signers,
            self.issue_ms(),
            member,
            epochs,
            &self.d.keys,
            seed,
        )?;
        Ok(self.batch_action("renew", batch))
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
            self.issue_ms(),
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
            self.issue_ms(),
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
            self.issue_ms(),
            namespaces,
            seed,
        )?;
        let mut a = self.batch_action("rekey", batch);
        if let Stage::Sign(s) = &mut a.stage {
            s.keys = keys;
        }
        Ok(a)
    }

    /// These namespaces in parts, each few enough for one [`Account::begin_rekey`]: an entry
    /// holds a seal for every reader of every namespace in it.
    pub fn rekey_parts(&self, namespaces: &[String]) -> Vec<Vec<String>> {
        let at = self.issue_ms();
        let mut parts: Vec<Vec<String>> = Vec::new();
        let mut room = 0;
        for ns in namespaces {
            let seals = self.d.auth.recipients(ns, at, None).len();
            match parts.last_mut().filter(|_| seals <= room) {
                Some(part) => part.push(ns.clone()),
                None => {
                    parts.push(vec![ns.clone()]);
                    room = crate::v05::write::records::SHARES_IN_AN_ENTRY;
                }
            }
            room = room.saturating_sub(seals);
        }
        parts
    }

    /// The next thing a library's own key should do unasked, one action at a time until there is
    /// none: a new epoch where someone who may no longer read still holds the latest
    /// ([`Account::namespaces_to_rekey`]), then the epochs a member is owed. A host calls it
    /// after each sync as an owner. `None` too when these signers may not, or for now cannot: a
    /// day holds only so many entries. Shares leave half of it free and new epochs a quarter, so
    /// that a member can still be ended.
    pub fn begin_upkeep(
        &self,
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<Option<PendingAction>> {
        let mut due = self.due(signers, seed)?;
        // New keys after a removal wait for nobody's say, and for no home's.
        if let Some(action) = &mut due {
            action.unasked = true;
        }
        Ok(due)
    }

    fn due(&self, signers: &[String], seed: [u8; 32]) -> Result<Option<PendingAction>> {
        let st = self.d.auth.state();
        if self.require_writable().is_err() || self.d.auth.vault_retiring() {
            return Ok(None);
        }
        let Some(by) = signers.first() else {
            return Ok(None);
        };
        let at = self.issue_ms();
        let may = |act: &str| st.permits_at(signers, act, at);
        if may("rekey") {
            let (epochs, waits) = self.upkeep_rekey(by, at, signers, seed);
            if epochs.is_some() || waits {
                return Ok(epochs);
            }
        }
        if !st.renew_act(false, signers, at).is_ok_and(may) {
            return Ok(None);
        }
        // In a 1.0 library only a key that may read hands on what it reads: a passkey added to the library doesn't.
        let reads = |id: &String| st.permits_by_keys(std::slice::from_ref(id), "read", at);
        if st.is_v1() && !signers.iter().any(reads) {
            return Ok(None);
        }
        let room = st.room_today(by, at, true, 4);
        // Beside the shares an entry holds its header and the member's ID.
        let most = usize::try_from(room.saturating_sub(1_024)).unwrap_or(usize::MAX)
            / crate::v05::write::records::SHARE_BYTES;
        let most = most.min(crate::v05::write::records::SHARES_IN_AN_ENTRY);
        if most == 0 {
            return Ok(None);
        }
        // Only a device that opened every epoch a member lacks can pass them on.
        let owed: BTreeSet<_> = self
            .owed_shares()
            .into_iter()
            .filter(|owed| !owed.provisional)
            .map(|owed| owed.member)
            .collect();
        Ok(owed.iter().find_map(|member| {
            let action = self.renew_shares(member, signers, seed, most).ok()?;
            action.fits(room).then_some(action)
        }))
    }

    /// The new epochs to make now, and whether some wait for a day with more room. They
    /// leave a quarter of the signer's day, so that a member can still be ended; only a
    /// namespace that alone needs more than that may use it. One too large for any day or
    /// entry holds up nothing else.
    fn upkeep_rekey(
        &self,
        by: &str,
        at: i64,
        signers: &[String],
        seed: [u8; 32],
    ) -> (Option<PendingAction>, bool) {
        let st = self.d.auth.state();
        let stale = self.namespaces_to_rekey();
        let [room, last] = [6, 8].map(|eighths| st.room_today(by, at, false, eighths));
        let day = st.signer_day().bytes();
        let mut waits = false;
        for part in self.rekey_parts(&stale) {
            if part.len() > 1 {
                if let Some(action) = self.begin_rekey(&part, signers, seed).ok().filter(|a| a.fits(room)) {
                    return (Some(action), false);
                }
            }
            for ns in part {
                let Ok(action) = self.begin_rekey(&[ns], signers, seed) else {
                    continue;
                };
                if action.fits(room) || (!action.fits(day * 6 / 8) && action.fits(last)) {
                    return (Some(action), false);
                }
                waits |= action.fits(day);
            }
        }
        (None, waits)
    }

    /// Whether [`Self::begin_upkeep`] leaves something these signers cannot be told they may do:
    /// a new epoch, or the epochs a member is owed, which turns on an installed rule this version
    /// cannot run. Another key, or a newer version, does it.
    pub fn upkeep_waits_on_rule(&self, signers: &[String]) -> bool {
        let st = self.d.auth.state();
        let unknown = |act| st.answer_at(signers, act, self.issue_ms()) == Answer::Unknown;
        let owed = || self.owed_shares().iter().any(|owed| !owed.provisional);
        self.require_writable().is_ok()
            && !self.d.auth.vault_retiring()
            && ((!self.namespaces_to_rekey().is_empty() && unknown("rekey"))
                || (owed()
                    && ["renew", "rekey"].iter().any(|act| unknown(act))
                    && !["renew", "rekey"].iter().any(|act| st.permits_at(signers, act, self.issue_ms()))))
    }

    /// Declare namespaces after the genesis (`namespace.add`): each with its kind documents and
    /// its epoch 1, sealed to the vault. Open one to an existing member afterwards with `member.access`.
    pub fn begin_add_namespaces(
        &self,
        declarations: &[NamespaceDeclaration],
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        // Working choice (6 December 2026): one way to open a new namespace to an existing
        // member, `member.access` after the declaration. Readers still accept `namespace.add.v2`
        // entries with members, so a library that holds one keeps working.
        if declarations.iter().any(|d| !d.members.is_empty()) {
            return Err(crate::v05::malformed(
                "namespace.add: declare the namespace, then open it to a member with member.access",
            ));
        }
        self.add_namespaces(declarations, signers, seed)
    }

    fn add_namespaces(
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
            self.issue_ms(),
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
            self.issue_ms(),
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

    /// An attestation claimed in project history, for verification against the person's history.
    pub fn member_link_proof(&self, member: &str) -> Option<&Value> {
        self.d.auth.state().member_link(member)
    }

    /// Whether `member` counts as the owner's own, so that it may write what the kinds of `namespace`
    /// keep for the owner: `notAsked`, where they keep nothing for the owner, as in libraries whose
    /// kinds are from before 1.0. Else whether the library key `key` can say so (`member.link`): `marked`; `needed`, where
    /// it was never said or the key that said it no longer changes this library; `elsewhere`, where
    /// the member is linked to another person's library, which is kept, whichever key asks; or
    /// `notOwner`, where a link this key signs would not count.
    pub fn owners_mark(&self, member: &str, key: &str, namespace: &str) -> &'static str {
        // The same question the history asks of the key that signed a link.
        let control = Claim::Controller { roles: &[Role::Control], suspended_ok: false };
        if self.keeps_for_nobody(namespace) {
            "notAsked"
        } else if self.is_controller_member(member) {
            "marked"
        } else if self.linked_elsewhere(member) {
            "elsewhere"
        } else if self.d.auth.state().current_principal(key, control, self.now_ms).is_err() {
            "notOwner"
        } else {
            "needed"
        }
    }

    /// The library has `namespace`, and none of its kinds leave a field to the owner's devices.
    fn keeps_for_nobody(&self, namespace: &str) -> bool {
        let all = self.declared_namespaces();
        let declared = all.as_array().and_then(|all| all.iter().find(|d| d["namespace"] == namespace));
        declared.and_then(|d| d["kinds"].as_array()).is_some_and(|kinds| {
            !kinds.iter().filter_map(|k| k["rules"]["writers"].as_object()).flat_map(Map::values).any(|who| {
                who.as_array().is_some_and(|who| who.iter().any(|w| w == "controllers"))
            })
        })
    }

    fn linked_elsewhere(&self, member: &str) -> bool {
        self.member_link_proof(member).is_some_and(|proof| {
            crate::v05::member_link::MemberLink::parse(proof).map_or(true, |link| link.person != *self.id())
        })
    }

    /// What only some may write is refused by the field's name. A device linked to another person's
    /// library is refused there for a reason nobody would guess, so it is said with the way out.
    fn or_linked_elsewhere(&self, refused: Failure, member: &str) -> Failure {
        match refused {
            Failure::Rule(why) if why.contains("writers: ") && self.linked_elsewhere(member) => {
                Failure::Rule(format!(
                    "{why}. This device is linked to a person's own library, so it doesn't count as this \
                     library's owner's. The owner can link it to this library instead"
                ))
            }
            other => other,
        }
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
        self.begin_rotate_vault_with_signers(&[signer.to_string()], new_seed, plans, entropy)
    }

    /// The same, signed by all whom the law asks of the act `vault` (in a 1.0 library).
    pub fn begin_rotate_vault_with_signers(
        &self,
        entry_signers: &[String],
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
                entry_signers: entry_signers.to_vec(),
                seal,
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
            leaves_behind: false,
            picked: None,
            ends: BTreeSet::new(),
            takes: false,
            unasked: false,
            first_group_in: None,
            asks_readers: 0,
            read_by_all: Err(readers::Unread::TooOld),
            account: self.d.auth.account().clone(),
            on: self.d.verdict.branch.last().cloned(),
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
                Plan::VaultEntry { new_seed, .. } => b.finish(new_seed, &mine)?,
                #[cfg(feature = "v5-writers")]
                Plan::RemoveRotate(remove) => b.finish(&remove.new_seed, &mine)?,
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
                    self.issue_ms(),
                    &entry_signers,
                )?;
                self.batch_action("slot", batch)
            }
            Plan::VaultEntry {
                new_seed,
                entry_signers,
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
                    self.issue_ms(),
                    &entry_signers,
                )?;
                let mut a = self.batch_action("vault", batch);
                if let Stage::Sign(s) = &mut a.stage {
                    s.seed = Some(new_seed);
                }
                a
            }
            #[cfg(feature = "v5-writers")]
            Plan::RemoveRotate(remove) => self.finish_remove_rotate(remove, slots)?,
        };
        out.info.name = action.info.name;
        Ok(out)
    }

    // -----------------------------------------------------------------------------------------
    // Pending transitions (§8.7).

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
    /// the entry `kept` at the forked seq. Works while the history is stopped at the fork. For
    /// libraries from before 1.0: a 1.0 library has [`LawChange::Settle`], whose signers sign a
    /// statement first ([`Account::begin_law_evidence`]).
    pub fn begin_resolve(
        &self,
        anchor: (u64, String),
        kept: (u64, String),
        signers: &[String],
        rule: TransitionRule,
    ) -> Result<PendingAction> {
        self.refuse_if_stopped()?;
        require(
            !self.d.auth.state().is_v1(),
            "a 1.0 library settles a fork by a change of law: settle",
        )?;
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
    /// date later than the account's clock is refused, in a 1.0 library one before the library's
    /// last change too, for a record is not older than the entry it cites, and so is a write by a member whose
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
        self.prepare_record(
            namespace,
            super::take_back::KIND,
            payload,
            Level::Write,
            None,
            seed,
        )
    }

    pub(super) fn prepare_record(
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
        if level == Level::Write && !declared && self.d.facts_only_suggested(namespace, kind, &payload, &me) {
            return Ok(Err(crate::model::Denial::new("proposeOnly", readers::ONLY_SUGGESTED)));
        }
        self.check_module_form(namespace, kind, &payload)?;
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
            // Versions from before 1.0 refuse such a write and go on showing the old value.
            let clears = |p: &Value| p.as_object().is_some_and(|p| p.values().any(Value::is_null));
            let brought = payload["children"].as_array().filter(|_| kind == crate::imports::BATCH_KIND);
            require(
                self.d.auth.state().is_v1()
                    || !(clears(&payload) || brought.is_some_and(|all| all.iter().any(|c| clears(&c["payload"])))),
                "a field can be taken away only in a 1.0 library: older apps would still show it",
            )?;
            if kind == suggest::KIND && namespace == crate::v05::names::NAMESPACE {
                for child in payload["children"].as_array_mut().into_iter().flatten() {
                    crate::v05::names::normalize_payload(&mut child["payload"])?;
                }
            }
            if !kind.starts_with("colophon.") {
                self.d
                    .check_kind_write(namespace, kind, &payload, &me, level)
                    .map_err(|e| self.or_linked_elsewhere(e, &me))?;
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
        if kind == suggest::KIND {
            require(
                self.d.auth.state().is_v1(),
                "cannotGroup: suggestions of several records need a 1.0 library, because older apps would not show them",
            )?;
            require(level == Level::Propose, "only a suggestion holds several records")?;
            for child in suggest::read(&payload, declared)? {
                self.check_module_child(namespace, &child, &member.request.kind, declared)?;
            }
            self.d.check_suggestion(namespace, &payload, &me)?;
        }
        let mut first_group = false;
        let mut asks_readers = self.d.asks_of_readers(namespace, kind, &payload);
        if level == Level::Propose && asks_readers > 0 {
            // A suggestion shows nowhere as fact, and the yes to it is what waits. But an app from before the rule asks nobody
            // when it takes the yes, and an agent can't tell whether one is there. So the first such record is never a suggestion.
            if !self.d.holds_what_asks(namespace, asks_readers) {
                return Ok(Err(crate::model::Denial::new("firstIsYours", readers::NOT_SUGGESTED_FIRST)));
            }
            asks_readers = 0;
        }
        if kind == "colophon.accept" {
            let targets =
                crate::v05::records::resolution_targets(&json!({"kind": kind, "payload": payload}))
                    .ok_or_else(|| malformed("invalid proposal targets"))?;
            if self.d.accepts_only_suggested(namespace, &targets, &me) {
                return Ok(Err(crate::model::Denial::new("proposeOnly", readers::ONLY_SUGGESTED)));
            }
            self.d.check_acceptance(namespace, &targets, &me)?;
            first_group = self.d.first_group(namespace, &targets);
            asks_readers = self.d.acceptance_asks(namespace, &targets);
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
        let mut action = self.pending_for("write", Work::Operation(Box::new(prepared)), steps);
        action.first_group_in = first_group.then(|| namespace.to_owned());
        action.asks_readers = asks_readers;
        Ok(Ok(action))
    }

    /// The form a module asks of an operation of its own.
    pub(super) fn check_module_form(&self, namespace: &str, kind: &str, payload: &Value) -> Result<()> {
        let declared = self.d.auth.kinds(namespace).is_some();
        let module = self.modules().module(namespace).filter(|_| !declared);
        let Some((module, spec)) = module.and_then(|m| Some((m, m.operation_spec(kind)?))) else { return Ok(()) };
        require(module.validate_input(&spec.input_schema, payload), "the payload does not match the operation schema")
    }

    /// What a module asks of an operation of its own before it is signed, asked of a suggestion's child.
    fn check_module_child(
        &self,
        namespace: &str,
        child: &suggest::Child<'_>,
        member: &crate::v05::members::MemberKind,
        declared: bool,
    ) -> Result<()> {
        require(
            self.modules().role_allows(namespace, child.kind, super::derived::model_kind(member)),
            "an authenticated app or device is required for this kind",
        )?;
        let Some(module) = self.modules().module(namespace).filter(|_| !declared) else { return Ok(()) };
        let spec = module.operation_spec(child.kind).ok_or_else(|| malformed("the section has no such kind"))?;
        require(
            module.validate_input(&spec.input_schema, child.payload),
            "the payload does not match the operation schema",
        )
    }

    /// Suggest several records that stand or fall together: the payload of [`suggest::KIND`].
    pub fn begin_suggest(
        &self,
        namespace: &str,
        payload: Value,
        seed: [u8; 32],
    ) -> Result<std::result::Result<PendingAction, crate::model::Denial>> {
        self.begin_write(namespace, suggest::KIND, payload, Level::Propose, seed)
    }

    /// What a yes to a waiting suggestion of several records would do now: a row for each child, in order, with `id`,
    /// `kind`, `payload`, its record as it is just before (`before`, for an undo; a module gives none) and `skipped`.
    /// Where a child can't be, its row is the last and says why in `refused`: `outdated` names what changed.
    pub fn review_suggestion(&self, namespace: &str, id: &str) -> Result<Vec<Value>> {
        self.d.review_suggestion(namespace, id, self.identity().id())
    }

    /// Whether a version of `member` that doesn't show accepted suggestions of several records would show `namespace`
    /// wrongly. `noted`: a home knows its version, so what the member did before says nothing more.
    pub(crate) fn may_miss_groups(&self, namespace: &str, member: &str, noted: bool) -> bool {
        self.d.reads_section(namespace, member) && (noted || !self.d.makes_groups(member))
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
        if self.is_closing() {
            return Err(Failure::Refused(Reason::NotGranted));
        }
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
        )
        .map_err(|e| self.or_linked_elsewhere(e, &me))?;
        if accept {
            // Asked here, where the modules are known; the fold passes over such a yes.
            if self.d.accepts_only_suggested(namespace, proposals, &me) {
                return Err(Failure::Rule(format!("proposeOnly: {}", readers::ONLY_SUGGESTED)));
            }
            self.d.check_acceptance(namespace, proposals, self.identity().id())?;
        }
        let steps = vec![prepared.step().clone()];
        let mut action = self.pending_for("resolution", Work::Operation(Box::new(prepared)), steps);
        action.first_group_in = (accept && self.d.first_group(namespace, proposals)).then(|| namespace.to_owned());
        action.asks_readers = if accept { self.d.acceptance_asks(namespace, proposals) } else { 0 };
        Ok(action)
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
    /// `call_origins` names, per relying party, where the service takes a passkey's or security
    /// key's calls from; from anywhere else they are `refused:origin`.
    pub fn check_call(
        &self,
        envelope: &[u8],
        audience: &str,
        purpose: &str,
        call_origins: &std::collections::BTreeMap<String, Vec<String>>,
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
            call_origins,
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

    /// Whether this session's key is here to recover the library and may not read its records.
    pub(crate) fn only_recovers(&self) -> bool {
        matches!(&self.me, super::Identity::Controller(id) if self.d.auth.state().only_recovers(id, self.now_ms))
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
            (call.path.is_empty() || call.path.starts_with('/')) && call.path.len() <= 4_096,
            "the path is empty (the base itself) or starts with /, and is at most 4,096 bytes",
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
        let purposes = crate::v05::calls::home_purposes(&call.method, &call.path);
        let purpose = match purposes {
            [_, history] if self.only_recovers() => history,
            _ => purposes[0],
        };
        let created = format_date(self.now_ms);
        let prepared = prepare_call(&CallSpec {
            account: self.d.auth.account(),
            as_of: (seq, &digest),
            signer,
            key,
            links,
            audience: &call.audience,
            purpose,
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

    fn check_keeps(&self, keeps: Option<&Keeps>) -> Result<()> {
        match keeps {
            Some(Keeps::Proposal(id)) => self.keeps_all(id),
            Some(Keeps::Listed { removed, retained, laws, after }) => {
                self.keeps(removed, retained, *laws, after.as_deref()).map(drop)
            }
            None => Ok(()),
        }
    }

    /// Whether entries signed here count only once a home has recorded them. Without a home that
    /// can, they never would, so that is refused.
    fn awaits_recording(&self, entries: &[(u64, Vec<u8>)]) -> Result<bool> {
        let st = self.d.auth.state();
        if !crate::v05::history::awaits_recording(st, entries, self.now_ms) {
            return Ok(false);
        }
        if self.recording_home().is_none() {
            return Err(unavailable(
                "this change is allowed for a time only, or by a rule, so it counts once the library's home has recorded it, and the library has no home that can: add a home first",
            ));
        }
        Ok(true)
    }

    /// Check the signatures of an authority entry and hold it as it will be sent, without taking it
    /// in: a home can have it first. [`Account::finish`], with no signatures, then takes it in.
    pub fn sign_ahead(
        &self,
        action: PendingAction,
        signatures: Vec<SignatureResult>,
    ) -> Result<PendingAction> {
        require(
            &action.account == self.d.auth.account(),
            "the action is for another account",
        )?;
        self.refuse_stale(&action)?;
        let PendingAction { retained, account, info, leaves_behind, picked, ends, takes, unasked, first_group_in, asks_readers, read_by_all, stage, on } = action;
        let Stage::Sign(mut stage) = stage else {
            return Err(malformed("the PRF assertions have not been provided"));
        };
        let Work::Batch(batch, records) = stage.work else {
            return Err(malformed("only an authority entry can be signed ahead"));
        };
        self.check_keeps(stage.keeps.as_ref())?;
        stage.work = Work::Signed(batch.finish(signatures)?, records);
        stage.steps.clear();
        Ok(PendingAction { retained, account, info, leaves_behind, picked, ends, takes, unasked, first_group_in, asks_readers, read_by_all, stage: Stage::Sign(stage), on })
    }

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
        if let (1.., Err(why)) = (action.asks_readers, action.read_by_all) {
            return Err(unavailable(why.why()));
        }
        let info = action.info;
        let Stage::Sign(stage) = action.stage else {
            return Err(malformed("the PRF assertions have not been provided"));
        };
        let SignStage {
            work, keys, seed, keeps, ..
        } = *stage;
        let mut finished = Finished {
            unrecorded: false,
            entries: Vec::new(),
            pending: Vec::new(),
            records: Vec::new(),
            artifact: None,
            changes: Changes::default(),
            info,
        };
        let mut extra = Incoming::default();
        self.check_keeps(keeps.as_ref())?;
        match work {
            work @ (Work::Batch(..) | Work::Signed(..)) => {
                let (r, records) = match work {
                    Work::Batch(batch, records) => (batch.finish(signatures)?, records),
                    Work::Signed(r, records) => (r, records),
                    _ => return Err(malformed("not an authority entry")),
                };
                // Verify the signed change and any live heads it makes durable together.
                extra.records = records.clone();
                finished.records = records;
                extra.objects.entries = r.entries.iter().map(|(_, e)| e.clone()).collect();
                extra.objects.pending = r.pending.clone();
                finished.entries = r.entries;
                finished.pending = r.pending;
                if self.awaits_recording(&finished.entries)? {
                    finished.unrecorded = true;
                    return Ok(finished);
                }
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
        self.may_lose.clear();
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
        // Before 1.0 a record's clock is measured from those that count, so a change that keeps nothing of a
        // member can leave what others wrote after it too far ahead, for good. A courtesy to whoever makes the
        // change, not a rule: a reader takes such a change, and a person who saw the records can go ahead.
        self.would_lose.clear();
        if !finished.entries.is_empty() && !d.auth.state().is_v1() {
            use crate::v05::records::Outcome;
            let was: BTreeSet<_> = self.d.judgement.records.iter()
                .filter(|j| j.outcome == Outcome::Admitted).map(|j| (&j.path, &j.digest)).collect();
            let lost: Vec<String> = d.judgement.records.iter()
                .filter(|j| j.outcome == Outcome::Refused(Reason::ClockJump.as_str()) && was.contains(&(&j.path, &j.digest)))
                .map(|j| j.path.clone())
                .collect();
            if lost.iter().any(|path| !self.may_lose.contains(path)) {
                let first: Vec<&str> = lost.iter().take(5).map(String::as_str).collect();
                let more = if lost.len() > first.len() { ", …" } else { "" };
                let why = format!(
                    "{} later records of others would lose their effect with this change ({}{more}): keep what this member \
                     wrote, move the library to 1.0 first, or say that they may",
                    lost.len(), first.join(", "),
                );
                self.would_lose = lost;
                return Err(unavailable(&why));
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

#[cfg(test)]
#[path = "record_due_tests.rs"]
mod record_due_tests;
