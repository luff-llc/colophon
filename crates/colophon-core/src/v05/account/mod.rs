//! The 0.5 account: the counterpart of the 0.4 `Library`. One in-memory object an app session
//! holds. It opens an account from its objects, unlocks it, performs every action as *prepare,
//! then finish*, merges incoming objects, and answers views and queries.
//!
//! It is sans-IO: no storage, no network, no clock, no RNG. Seeds, nonces and the time are
//! arguments. The storage engine, record sources, on-disk checkpoints, blobs and home exchange
//! are [`crate::v05::engine`] (E6), built on this account.
//!
//! **Incremental judgement (E6).** A merge of records that sort after everything held resumes
//! the walk of [`judge_records`](crate::v05::records::judge_records) from its last state; a merge
//! of earlier ones walks again without repeating a signature check or a decryption
//! ([`records::JudgeCache`](crate::v05::records::JudgeCache)); a namespace fold is extended, not
//! redone, when the operations it folded are the first of those it folds now. Each answer is
//! the one a full judgement gives (`tests/v05_account_engine.rs`). Authority changes, new keys
//! and a changed standing of any member rebuild from the memo, as before.
//!
//! # What the core guarantees, exactly, and what the host is trusted with
//!
//! The core never returns seed bytes or a raw ECDH output through its API. An opened seed can
//! be sealed only to controllers of its own account's verified keyring (it records the account
//! it was opened under, and a state of another account is refused), to a new vault the host
//! itself creates at rotation, or to a device the person confirmed by pairing. The host is
//! trusted with the seed during rotation and transfer: it supplies the new seed's entropy and
//! so can read what is sealed to it, and it performs the QR scan, so a payload it builds is a
//! pairing it confirmed. The core does not, and cannot, stop a host that performs the ECDH and
//! PRF work from computing a seed it was never meant to hold; it bounds what the *core's own
//! functions* will seal.
//!
//! In this module that means: the account holds the vault seeds and the epoch keys as the
//! opaque types of [`vault`](crate::v05::vault) and [`records`](crate::v05::records) (private
//! fields, no accessor, no `Serialize`, redacted `Debug`, erased on drop). Nothing in this
//! module returns either, and [`Account`]'s `Debug` prints counts only. A seed is installed
//! only when it is new or was opened under this account. A new epoch is sealed only to the
//! recipients the verified state names (§7.1). **Holding an `Account` is as trusted as holding
//! the keys it has opened:** a grant's `shares` are sealed before the controller signs, so a
//! host that drives the account can have them sealed to a member it is preparing to admit and
//! that member can read the raw key. The host is likewise trusted with the seeds it supplies
//! for new epochs, new vaults and slots (it can recompute what they make), and with the ECDH
//! results and PRF outputs it passes in. Hosts MUST pass a fresh seed per action.
//!
//! **Erasure is best effort.** The crate forbids `unsafe` and has no zeroizing dependency. The
//! seeds, ECDH and PRF outputs and epoch keys this module holds are the opaque types of
//! `v05::vault` and `v05::records`, which overwrite their bytes on drop with ordinary writes
//! that `std::hint::black_box` only discourages the optimizer from removing. The entropy seeds
//! a host passes to `begin_*` are plain arrays: a prepared action keeps the ones it still
//! needs until it is finished or dropped, and does not overwrite them.
//!
//! No accessor reaches the seed, the epoch keys or what a prepared action will sign:
//!
//! ```compile_fail
//! fn read(a: &colophon_core::v05::account::Account) {
//!     let _ = &a.seeds; // private: there is no accessor of any visibility for the seed
//! }
//! ```
//!
//! ```compile_fail
//! fn read(a: &colophon_core::v05::account::Account) {
//!     let _ = &a.d.keys; // private: the epoch keys never leave the account
//! }
//! ```
//!
//! ```compile_fail
//! fn read(a: &mut colophon_core::v05::account::PendingAction) {
//!     a.steps()[0].body_mut(); // a step's body cannot be changed between prepare and finish
//! }
//! ```
//!
//! # Prepare, then finish
//!
//! Every action is `Account::begin_*`, which returns a [`PendingAction`], and
//! [`Account::finish`], which takes the host's signatures. A [`PendingAction`] has private
//! fields and read-only accessors: what the host signs ([`PendingAction::steps`]), the PRF
//! assertions it must make first ([`PendingAction::prf_requests`]), and nothing it can change
//! between the two calls. `finish` hands the signatures to the write side, which assembles the
//! exact bytes and verifies them under the history verifier **before** returning them. The
//! account then re-verifies the result over its *current* objects (they may have changed
//! since `begin`), and only when that verdict accepts the new object does the account change.
//! A failure at any step leaves the account exactly as it was.
//!
//! # State is a function of the object set
//!
//! The account holds admitted objects (up to fixed bounds) and derives its state from
//! them, so the verdict, the namespace folds and everything read through [`Account::view`] do
//! not depend on the order objects arrive in, nor on which valid objects a verifier holds
//! beyond the set. A merge that makes the history refuse is reported, and the account keeps
//! reading the verified prefix; writes are refused until the history is clean again.
//! **Stored state is a cache authenticated by a device-held key; without it the account
//! replays** (see [`Account::open`] and `stored.rs`): the exported bytes are protected as 0.4
//! protects its checkpoints, and are never trusted on their bare bytes. What does
//! depend on arrival order is local memory only (the head high-water marks of §13.3, and the
//! seq at which a pending transition was first held, §17.5), never a verdict.
//!
//! # The 0.4 calls and their 0.5 answers
//!
//! | 0.4 (`Library`, `NativeLibrary`, `NativeEngine`) | 0.5 |
//! | --- | --- |
//! | `begin_create`, `begin_create_with`, `advance_create` | [`Creation::begin`], [`Creation::provide_prf`], [`Creation::provide_signatures`]: genesis, the first `rekey` and the first slots, in as many rounds as the ceremonies need |
//! | `open`, `open_with_checkpoints` | [`Account::open`] (objects, records, optional stored state and its key, identity, clock) |
//! | `id`, `identity`, `me` | [`Account::id`], [`Account::identity`], [`Account::me`] |
//! | `records`, `authority` | [`Account::objects`], [`Account::records`] (held public objects), [`Account::controllers`], [`Account::policy`] |
//! | `set_read_scope` | [`Account::set_read_scope`] |
//! | `merge`, `merge_with_changes`, `changes`, `finish_with_changes` | [`Account::merge`] returns [`Changes`]; [`Account::finish`] returns it too |
//! | `revision`, `applied_operations` | [`Account::revision`] |
//! | `checkpoint`, `restore_checkpoint`, `set_checkpoint_policy` | [`engine::Engine::save`](crate::v05::engine::Engine::save) for the on-disk namespace checkpoint (E6). The verifier's persisted state (§17.2), authenticated under a device-held key as 0.4 protects its checkpoints: [`Account::export_persisted`] and the stored bytes and key given to [`Account::open`] |
//! | `query`, `view` | [`Account::query`], [`Account::view`] |
//! | `finish`, `finish_authority` | [`Account::finish`] (one call; WebAuthn assertions travel in [`SignatureResult`]) |
//! | `begin_unlock_slot`, `finish_unlock_slot`, `begin_unlock_slots` | [`Account::slots`], [`Account::begin_unlock_slot`], [`Account::finish_unlock_slot`] |
//! | `begin_unlock`, `finish_unlock`, `finish_unlock_many` | the vault: [`Account::finish_unlock_slot`] opens every epoch the seed reaches; a member: [`Account::begin_unlock_epochs`], [`Account::finish_unlock_epochs`] |
//! | `build_sealed_slot`, `begin_prf_slot`, `finish_prf_slot`, `begin_combined_slot`, `finish_combined_slot`, `finish_prf_part`, `finish_prf_slot_for` | [`Account::begin_add_slot`] (self-slot, §8.4) and the slots built inside [`Creation`], [`Account::begin_add_controller`], [`Account::begin_rotate_vault`] and removals, all through [`PendingAction::prf_requests`] and [`Account::provide_prf`] |
//! | `begin_request`, `finish_request` | [`prepare_request`], [`finish_request`] (no account needed: the member's side) |
//! | `begin_approve` | [`Account::begin_approve`] (a `grant` with shares) |
//! | `begin_revoke` | [`Account::begin_revoke`] (with `kept` and `heads`; reports the `rekey` owed while the vault retires) |
//! | `begin_rekey` | [`Account::begin_rekey`] |
//! | `begin_keyring`, `begin_thresholds` | [`Account::begin_keyring`] (immediate additive entries), [`Account::begin_transition`] with [`Change`] (thresholds, policy, homes, vault) |
//! | `begin_add_controller`, `begin_recovery_add`, `begin_add_passkey` | [`Account::begin_add_controller`] (immediate `approve`/`sign`, or a transition for `control`/`recover`), with [`Account::transfer_seed`] and [`Account::accept_seed_transfer`] for §7.4 |
//! | `begin_remove_controller` | [`Account::begin_remove_controller`] (`plan_rotation`, the `vault` component) and [`Account::begin_rotate_vault`] (the `vault` entry) |
//! | `select_controller`, `eligible_signers`, `prepare_authority` | gone in 0.5: the caller names the signers (controller IDs) and the write side checks the rule of §8.4 and refuses a set that does not meet it. [`Account::suggest_signers`] picks a set that meets a rule from the keys a host can sign with |
//! | `begin_import_grant`, `begin_import`, `import_*`, `reconcile_import_prefix` | `import` is a `terms` field in 0.5 (§9.3, §10.1): [`Account::begin_approve`] carries it; import batches: [`engine::Engine::begin_import`](crate::v05::engine::Engine::begin_import) |
//! | `begin_write`, `written_operation*`, `live_generation` | [`Account::begin_write`] (a `/5` operation); live stamps and live generations are the engine's: [`engine::Engine::begin_live_write`](crate::v05::engine::Engine::begin_live_write), judged by [`live`](crate::v05::live) |
//! | `begin_layout` | gone in 0.5: a `/5` account is at layout 2 from genesis (§11.8) |
//! | `members`, `me` | [`Account::members`], [`Account::me`], [`Account::controllers`] |
//! | `tools`, `begin_call` | [`Account::tools`]; calls: [`Account::begin_link`], [`Account::begin_call`] (§12) |
//! | (new) tool calls | [`Account::begin_tool_call`], [`Account::finish_tool_call`]; the member-local request ledger: [`Account::tool_ledger`], [`Account::restore_tool_ledger`], [`Account::settle_tool_calls`], [`Account::release_tool_call`], [`Account::prune_tool_receipts`] |
//! | `ledger` | [`Account::ledger`] |
//! | `begin_blob`, `open_blob_chunk`, `read_blob_chunk`, `NativeBlobWriter` | [`engine::Engine::begin_blob`](crate::v05::engine::Engine::begin_blob), [`read_blob`](crate::v05::engine::Engine::read_blob) (E6) |
//! | `NativeEngine::*`, `RecordSource`, `verify_batch`, `records_at`, `update_versions` | [`engine::Engine`](crate::v05::engine::Engine) (E6) |
//! | `NativeCheckpoint*` | [`engine::Engine::save`](crate::v05::engine::Engine::save) seals under the host's device-held key; there is no member-signed ticket (see `engine::seal`) |
//! | `vault_public`, `webauthn_prf_input`, `parse_registration` | already in `v05::vault`, `v05::slots` and `keys` |
//! | `KeyProvider::sign_with`, `sign_controller_with`, `HostAction::sign_with` | gone in 0.5: the core never calls into a key provider (§3.4, §17.1). The host reads [`PendingAction::steps`] (each step's exact body, signer and WebAuthn challenge) and passes the signatures to [`Account::finish`] |
//! | `PendingBatch::record_paths`, `HostAction::record_paths` | [`Finished::record_paths`] (the paths of what a finish produced: `authority/<seq>.json`, `transitions/<digest>.json`, `vetoes/<digest>.json`, `ops/…`); before finish, [`SigningStep::path`] |
//! | (new) pending transitions | [`Account::pending`], [`Account::begin_transition`], [`Account::begin_veto`], [`Account::begin_suspend`], [`Account::record_due`] (the determined `activate`, `vetoed` and `final`), [`Account::begin_resolve`] and [`Account::fork_candidates`] |
//! | (new) notices (§17.5) | [`Account::pending`], [`Account::notices`] |
//! | (new) shares owed | [`Account::owed_shares`], [`Account::begin_renew`] |
//! | (new) proposals (§11.6) | [`Account::proposals`], [`Account::begin_propose`], [`Account::begin_resolution`] |
mod action;
mod combine;
pub(crate) mod take_back;
pub use combine::{CloseAsideHost, CloseAsideKeys, CloseAsideReason};
#[path = "../../imports.rs"]
pub mod imports;
pub use imports::{BringIn, CombineHost, CombinePlan, CopyPlan, ImportIssue, ImportReport};
mod upgrade;
pub use upgrade::{LeftBehind, MergeCheck, NamespaceBefore, NamespaceCheck, UpgradeCheck};
mod law_view;
mod lost;
pub(crate) use lost::HeldRecords;
pub use lost::{CameSecond, LostChange};
pub(crate) use unsent::refusal;
pub use unsent::{NewerWrite, Unsent, UnsentChange, UnsentChanges, UnsentRefusal, UnsentStep};
pub use law_view::LawView;
mod modules;
mod create;
mod derived;
mod files;
#[doc(hidden)]
pub use derived::set_fold_snapshot_interval;
pub(crate) use derived::{carries, model_kind, wipe_value};
mod read;
mod stored;
mod suggest_list;
pub(crate) use tool_call::operation_of;
pub use suggest_list::{list_id, ListGroup, SuggestList, MAX_CALLS, MAX_GROUPS};
mod tool_call;
mod uncounted;
mod unlock;
mod unsent;

pub(crate) mod intake;
pub use intake::WaitingLimits;

pub use action::{
    admitted_request, check_added_roles, new_key_statement, proven_key, read_offered_key, ActionInfo,
    Admission, CallTarget, Finished, HomeCall, HomeRequestFetched, LawChange, LawEvidence,
    LawStatement, PendingAction, SignerChoice, UnprovenKey, WritingKept,
};
#[cfg(feature = "v5-writers")]
pub use action::{AddController, AddMode, Change, KeyringEdit, RevokeKeep};
pub use create::{
    check_expiring_home, default_policy, CreateParams, CreateProgress, Creation, LibraryExpiry,
};
pub(crate) use read::decides;
pub use read::{Standing, UPKEEP_TURN_MS};
pub use read::{
    ControllerInfo, HeldBack, HomeInfo, LedgerLine, MemberInfo, Notices, OwedInfo, PendingTransition, Policy,
    ProposalInfo, RemovalFollowUp, SeenActivation, WaitingLaw,
};
pub use tool_call::{
    CallResult, PendingToolCall, ToolCall, ToolFinished, ToolLedgerEntry, ToolLedgerState,
    ToolRelease, MAX_LEDGER_ENTRIES, MAX_TOOL_INPUT_BYTES, MAX_TOOL_INPUT_DEPTH,
};
pub use unlock::{EpochAgreement, EpochSecret, SlotOption};

use crate::v05::calls::AccountView;
use crate::v05::history::{Objects, Persisted, Stop, Verdict};
use crate::v05::ids::{is_key_id, AccountId};
use crate::v05::records::HeldRecord;
use crate::v05::write::{SignatureResult, SigningStep};
use crate::v05::{require, Result};
use derived::{Derived, Inputs};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use unlock::SeedRing;

/// Most authority entries, pending objects, heads and records an account holds. Bounds are
/// checked before anything is allocated for an incoming set.
pub const MAX_OBJECTS: usize = 262_144;
/// Most bytes of all held objects together.
pub const MAX_TOTAL_BYTES: usize = 1 << 30;
/// Largest single held record envelope.
pub const MAX_RECORD_BYTES: usize = 16_777_216 + 4_096;
/// Largest single authority entry or pending object envelope.
pub const MAX_OBJECT_BYTES: usize = 2_097_152 + 4_096;

pub use crate::v05::history::Objects as AccountObjects;

/// Who this session is: public values only. A controller reads through the vault; a member
/// reads through the shares of its terms. An ID the account does not (yet) know is a
/// prospective identity, as 0.4 allowed ([`Account::me`] says so).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Identity {
    /// A controller's ID (the key ID of its signing point).
    Controller(String),
    /// A member's ID.
    Member(String),
}
impl Identity {
    /// The 32-hex key ID.
    pub fn id(&self) -> &str {
        match self {
            Self::Controller(i) | Self::Member(i) => i,
        }
    }
}

/// Objects an account is given: authority entries, pending transitions, vetoes and receipts,
/// heads and held records.
#[derive(Clone, Debug, Default)]
pub struct Incoming {
    /// Authority-side objects.
    pub objects: Objects,
    /// Operation headers.
    pub records: Vec<HeldRecord>,
}

/// Where the verifier stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The highest verified authority seq.
    pub seq: u64,
    /// The §1 result of the verification: `ok`, `held`, `refused:fork`, or a failure's code.
    pub code: String,
    /// The seq the code refers to, when the verification stopped.
    pub stop_seq: Option<u64>,
    /// A stop's diagnostic.
    pub detail: Option<String>,
    /// The persisted high-water mark is not on the verified branch (§13.3).
    pub rollback: bool,
    /// Set when this reader is **stopped** for the account (§1 "A stop"): a verified state, not
    /// an error. The account was moved to a format this reader does not know; it keeps
    /// reading what it holds, as of the stop, and builds nothing (see [`Account::stopped`]).
    #[serde(default)]
    pub stopped: Option<Stopped>,
}

/// Where a reader stopped (§1 "A stop", §20). Derived only from the verified
/// history: never from a home's answer or a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stopped {
    /// The seq of the authority entry the stop names: the activation that raised the layout
    /// (final on the verified branch), or the entry this reader judged `newerFormat`.
    pub seq: u64,
    /// The layout the raise names (above 2), or `None` when the stop is an entry of a newer
    /// format rather than a layout raise.
    pub layout: Option<u64>,
}

impl Status {
    /// True when nothing stops writing.
    pub fn is_clean(&self) -> bool {
        self.code == "ok" && !self.rollback
    }
    fn of(v: &Verdict, objects: &Objects) -> Self {
        let (stop_seq, detail) = match &v.stop {
            None => (None, None),
            Some(Stop::Failed { seq, failure }) => (Some(*seq), Some(failure.detail().to_string())),
            Some(Stop::Held { seq, why }) => (Some(*seq), Some(why.clone())),
            Some(Stop::Fork { seq }) => (Some(*seq), None),
        };
        Self {
            seq: v.branch.len() as u64,
            code: v.code(),
            stop_seq,
            detail,
            rollback: v.rollback,
            stopped: stopped_of(v, objects),
        }
    }
}

/// The stop of a verdict, with the layout its raising activation names when the stopping entry
/// is on the verified branch (a final raise). An entry judged `newerFormat` is not on the branch
/// (the branch ends before it), and names no layout this reader can read.
fn stopped_of(v: &Verdict, objects: &Objects) -> Option<Stopped> {
    let seq = v.stopped?;
    let layout = usize::try_from(seq)
        .ok()
        .and_then(|s| s.checked_sub(1))
        .and_then(|i| v.branch.get(i))
        .and_then(|digest| raised_layout(objects, digest));
    Some(Stopped { seq, layout })
}

/// The layout an `activate` entry with body digest `digest` raises to: its embedded
/// transition's `change.layout`, when above 2. Read from the held bytes the verifier already
/// accepted on the branch; anything else is `None`.
fn raised_layout(objects: &Objects, digest: &str) -> Option<u64> {
    use crate::v05::encoding::bounds;
    use crate::v05::history::envelope::AuthEnvelope;
    let entry = objects.entries.iter().find_map(|b| {
        AuthEnvelope::parse(
            b,
            bounds::AUTHORITY_BODY,
            bounds::AUTHORITY_BODY.saturating_mul(2),
            false,
        )
        .ok()
        .filter(|e| e.digest == digest)
    })?;
    if entry.value.get("kind").and_then(serde_json::Value::as_str) != Some("activate") {
        return None;
    }
    let embedded = entry
        .value
        .get("transition")
        .and_then(serde_json::Value::as_str)?;
    let bytes = crate::v05::encoding::decode_base64(embedded, bounds::TRANSITION_ENVELOPE).ok()?;
    let t = AuthEnvelope::parse(
        &bytes,
        bounds::TRANSITION_ENVELOPE,
        bounds::TRANSITION_ENVELOPE,
        false,
    )
    .ok()?;
    t.value
        .get("change")
        .and_then(|c| c.get("layout"))
        .and_then(serde_json::Value::as_u64)
        .filter(|l| *l > 2)
}

/// The work of the latest derivation, and the sum since the account opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    /// The latest judgement of the held records.
    pub last: crate::v05::records::JudgeStats,
    /// All judgements since the account was opened.
    pub total: crate::v05::records::JudgeStats,
    /// Operations applied to namespace folds by the latest build (the rest were reused).
    pub fold_applied: u64,
}

/// A [`FoldSnapshot`] as a save writes it, the order borrowed. The state's text is written after it, not inside it.
#[derive(Serialize)]
pub(crate) struct FoldOut<'a> {
    pub namespace: &'a str,
    pub print: String,
    #[serde(skip)]
    pub state: String,
    pub order: &'a [String],
    pub clock: u64,
    pub applied: u64,
}

/// A saved fold read back, without the history it is checked against ([`Account::import_folds`]).
pub(crate) struct FoldBack {
    snap: FoldSnapshot,
    saved: std::sync::Arc<[u8]>,
    /// As a module's fold.
    state: crate::Result<crate::domain::State>,
    hashes: Vec<[u8; 32]>,
}
impl FoldBack {
    pub(crate) fn new(snap: FoldSnapshot, saved: std::sync::Arc<[u8]>, modules: &crate::domain::ModuleRegistry) -> Self {
        let (hashes, state) = crate::v05::engine::both(
            || crate::engine::prefix_hashes(&snap.order),
            || crate::domain::State::restore(&snap.namespace, None, modules, text(&saved)),
        );
        Self { snap, saved, state, hashes }
    }
}
fn text(saved: &[u8]) -> &str {
    std::str::from_utf8(saved).unwrap_or_default()
}

/// One namespace's fold, as a sealed checkpoint carries it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FoldSnapshot {
    /// The namespace.
    pub namespace: String,
    /// The hash of the verified standing it was made under, hex.
    pub print: String,
    /// The digests folded, in fold order.
    pub order: Vec<String>,
    /// The highest clock folded.
    pub clock: u64,
    /// Operations applied.
    pub applied: u64,
    /// The admitted operations. Not stored: they are the views of the operations folded, which the judgement
    /// gives again at open.
    #[serde(skip)]
    pub admitted: Vec<crate::model::OperationView>,
}

/// What a merge, an unlock or a finished action changed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changes {
    /// Authority entries and what they changed.
    pub authority: AuthorityChanges,
    /// Namespace name to its new local revision, for each namespace whose fold changed.
    pub namespaces: BTreeMap<String, u64>,
    /// Pending transitions.
    pub pending: PendingChanges,
    /// Heads accepted or refused (§13.3).
    pub heads: HeadChanges,
    /// Objects ignored because they belong to another account: a genesis that is not this
    /// account's (an account is identified by its genesis, §5.1).
    pub foreign: usize,
    /// The verifier's standing after the change.
    pub status: Option<Status>,
}
impl Changes {
    /// True when nothing changed.
    pub fn is_empty(&self) -> bool {
        self.authority == AuthorityChanges::default()
            && self.namespaces.is_empty()
            && self.pending.added.is_empty()
            && self.pending.gone.is_empty()
            && self.heads == HeadChanges::default()
            && self.foreign == 0
    }
}
/// What changed in the authority history.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityChanges {
    /// Verified seq before and after.
    pub seq: (u64, u64),
    /// New verified entries: `(seq, kind)`.
    pub entries: Vec<(u64, String)>,
    /// Members admitted.
    pub members_added: Vec<String>,
    /// Members revoked.
    pub members_revoked: Vec<String>,
    /// Controllers added.
    pub controllers_added: Vec<String>,
    /// Controllers removed.
    pub controllers_removed: Vec<String>,
    /// The vault changed.
    pub vault_changed: bool,
    /// The policy changed.
    pub policy_changed: bool,
    /// The history was displaced: an entry that was verified is no longer on the branch.
    pub reorganized: bool,
}
/// What changed in the pending transitions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChanges {
    /// Transitions newly held: body digests.
    pub added: Vec<String>,
    /// Transitions no longer pending (recorded, or not held).
    pub gone: Vec<String>,
    /// Every transition pending now: body digests.
    pub now: Vec<String>,
}
/// What changed in the heads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadChanges {
    /// Homes whose head was accepted.
    pub accepted: Vec<String>,
    /// Heads refused: `(home or empty, result code)`.
    pub refused: Vec<(String, String)>,
}

/// What an account holds in memory, in bytes (computed, not measured).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeldBytes {
    /// The record envelopes and their paths.
    pub records: usize,
    /// The opened plaintexts the judgement keeps (as JSON).
    pub plaintext: usize,
    /// The operation views the namespace folds keep (as JSON).
    pub folds: usize,
}

/// The 0.5 account. See the module documentation.
pub struct Account {
    me: Identity,
    now_ms: i64,
    objects: Objects,
    records: Vec<HeldRecord>,
    waiting: intake::Waiting,
    foreign_records: BTreeSet<String>,
    /// Live-state candidates (0.3 §5.1) at `state/` paths.
    live: Vec<HeldRecord>,
    /// Namespace folds taken back from a sealed checkpoint.
    fold_seed: BTreeMap<String, (String, derived::Folded)>,
    persisted: Persisted,
    seeds: SeedRing,
    scope: Option<BTreeSet<String>>,
    d: Derived,
    /// Local memory for display only (§17.5): the verified seq at which each pending
    /// transition was first held. Never an input to a verdict.
    first_seen: BTreeMap<String, u64>,
    /// The member-local request ledger of tool calls, by request ID: reservations of calls in
    /// flight and receipts of finished ones (`tool_call.rs`). Never an input to a verdict.
    tool_ledger: BTreeMap<String, ToolLedgerEntry>,
    /// The seals to this member that do not hold their epoch's key, by epoch: not tried again.
    bad_shares: BTreeSet<(String, u64, Vec<u8>)>,
    lost: lost::LostCache,
    /// The changes that came second the person has answered ([`Account::answer_came_second`]).
    answered: BTreeSet<String>,
    /// Keys of changes that came second, to open what this member wrote with them (`lost.rs`), each with the share it came in.
    lost_keys: Vec<(unlock::EpochAgreement, crate::v05::records::EpochKeys)>,
    /// Whether the host can have several keys sign a new vault ([`Account::makes_vaults_together`]).
    vaults_together: bool,
    /// The records that the change refused last would leave without effect ([`Account::would_lose`]).
    would_lose: Vec<String>,
    /// Those the person said may lose it ([`Account::lets_lose`]).
    may_lose: BTreeSet<String>,
    /// The records whose clocks don't count here ([`Account::uncounted_now`]).
    uncounted: Arc<BTreeSet<String>>,
}

impl Account {
    /// Says that this host can have several keys sign a new vault ([`Account::begin_rotate_vault_with_signers`]).
    /// Unless it does, a key that opens the vault is removed only while another stays that can make a new one alone:
    /// the library would be left with a vault that this host can't replace.
    pub fn makes_vaults_together(&mut self) {
        self.vaults_together = true;
    }

    /// The paths of records others wrote that the change refused last would leave without effect. Only a library
    /// from before 1.0 has any: there a record counts by those before it that have an effect.
    pub fn would_lose(&self) -> &[String] {
        &self.would_lose
    }

    /// Lets the next change leave these records ([`Account::would_lose`]) without effect: a person saw them and wants
    /// the change all the same, as to put out a member whose key somebody else has. It holds until one is made.
    pub fn lets_lose(&mut self, records: impl IntoIterator<Item = String>) {
        self.may_lose = records.into_iter().collect();
    }

    /// The home that records an entry made now, which some entries need to count.
    pub(crate) fn recording_home(&self) -> Option<String> {
        self.d.auth.state().recording_home(self.now_ms)
    }
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Account({}, seq {}, {} seeds, ..)",
            self.d.auth.account().as_str(),
            self.d.verdict.branch.len(),
            self.seeds.len()
        )
    }
}

fn check_identity(me: &Identity) -> Result<()> {
    require(is_key_id(me.id()), "an identity is a 32-hex key ID")
}

/// Bounds on an incoming set, before any copy is made.
fn check_bounds(
    held: &Objects,
    records: &[HeldRecord],
    more: &Objects,
    incoming_records: &[HeldRecord],
) -> Result<()> {
    let count = |o: &Objects| o.entries.len() + o.pending.len() + o.heads.len();
    let incoming = count(more) + incoming_records.len();
    require(
        incoming <= MAX_OBJECTS
            && count(held)
                .saturating_add(records.len())
                .saturating_add(incoming)
                <= MAX_OBJECTS * 2,
        "too many objects",
    )?;
    let mut total = 0usize;
    for (list, cap) in [
        (&more.entries, MAX_OBJECT_BYTES),
        (&more.pending, MAX_OBJECT_BYTES),
        (&more.heads, MAX_OBJECT_BYTES),
    ] {
        for b in list {
            require(b.len() <= cap, "an object exceeds its bound")?;
            total = total.saturating_add(b.len());
        }
    }
    for r in incoming_records {
        require(
            r.bytes.len() <= MAX_RECORD_BYTES,
            "a record exceeds its bound",
        )?;
        require(r.path.len() <= 512, "a record path exceeds its bound")?;
        total = total.saturating_add(r.bytes.len());
    }
    let held_total: usize = [&held.entries, &held.pending, &held.heads]
        .iter()
        .flat_map(|l| l.iter())
        .map(Vec::len)
        .sum::<usize>()
        + records.iter().map(|r| r.bytes.len()).sum::<usize>();
    require(
        held_total.saturating_add(total) <= MAX_TOTAL_BYTES,
        "the held objects exceed their total bound",
    )
}

/// Hold `from` with `into`, as a set, in one canonical order (by bytes). The verifier takes the
/// first of several envelopes over one body (§8.6: equality is body bytes), so the order the
/// objects are held in decides which it takes; a canonical order makes that a function of the
/// set and not of the order they arrived in.
fn union(into: &mut Objects, from: &Objects) -> bool {
    let mut grew = false;
    for (dst, src) in [
        (&mut into.entries, &from.entries),
        (&mut into.pending, &from.pending),
        (&mut into.heads, &from.heads),
    ] {
        let mut seen: BTreeSet<Vec<u8>> = dst.iter().cloned().collect();
        for b in src {
            if seen.insert(b.clone()) {
                dst.push(b.clone());
                grew = true;
            }
        }
        dst.sort();
    }
    let before = into.libraries.clone();
    into.libraries.extend(&from.libraries);
    grew || into.libraries != before
}
/// Held heads above which the account prunes them ([`prune_heads`]): half of what a view takes
/// ([`crate::v05::calls::MAX_VIEW_HEADS`]), so pruning, and the replay it costs, is rare.
pub const PRUNE_HEADS_AT: usize = 32;

/// Drop held heads that other held heads of the same home and claim make redundant (§13.3,
/// 0.5.7), once more than [`PRUNE_HEADS_AT`] are held.
///
/// A head claims that home `by` held entry `seq` with body digest `digest`, at `issued`. Heads
/// are grouped by that claim. In a group, a head is **settled** when it is canonical, its
/// protocol is `colophon/head/5`, it verifies under the signing key of the member `by` (a home of
/// the account now or before, as `state` records it) and it is not ahead of the clock by more
/// than 60 s. Of the settled heads of a group the account keeps the earliest `issued` (a home's
/// expiry and equivocation are judged by when it signed), the latest `issued` (freshness, §12.3
/// step 4) and the lowest body digest (the witness a `final` takes, §8.7); every other settled
/// head of the group is dropped. Heads that are not settled (ahead of the clock, not verifiable
/// with the held history, or not heads) are all kept, and no claim is ever dropped, so every
/// head that covers an entry, witnesses an activation or is fork evidence (§8.6) is still held.
///
/// Before 0.5.7 every head envelope ever received was held, and each pass brings a new one over
/// an unchanged history, so a device that synced for days held more than a view takes and could
/// make no call. Head marks, which detect rollback, live in the persisted state and never in
/// these objects. Returns whether any head was dropped.
/// What a head claims: its home, the seq and the body digest it names.
type HeadClaim = (String, u64, String);
/// A settled head as [`prune_heads`] ranks it: `issued`, body digest, index among the held heads.
type RankedHead<'a> = (i64, &'a str, usize);

fn prune_heads(objects: &mut Objects, state: &crate::v05::history::State, now_ms: i64) -> bool {
    use crate::v05::encoding::{bounds, digest, parse_date};
    use crate::v05::signature::RawEnvelope;
    if objects.heads.len() <= PRUNE_HEADS_AT {
        return false;
    }
    // Settled: canonical, and accepted by the call verifier's own head check (shape, account,
    // unknown fields, a current unexpired home's signature, the clock) with the held history
    // reaching it and agreeing with it. Fork evidence and heads ahead of the history are not
    // settled, so they are all kept.
    let homes = state.current_home_keys(now_ms);
    let ctx = crate::v05::heads::HeadContext {
        account: state.account(),
        history: state.history(),
        homes: &homes,
        now_ms,
    };
    let settled: Vec<Option<(HeadClaim, i64, String)>> = objects
        .heads
        .iter()
        .map(|b| {
            let raw = RawEnvelope::parse(b, bounds::HEAD_BODY, true).ok()?;
            let h = crate::v05::heads::verify_head(b, ctx).ok()?;
            let claim = (h.by().to_string(), h.seq(), h.digest().to_string());
            let issued = parse_date(raw.value.get("issued")?.as_str()?)?;
            Some((claim, issued, digest(&raw.body)))
        })
        .collect();
    // Per claim, the indexes to keep: earliest, latest (ties by lowest body digest) and the
    // lowest body digest.
    let mut ends: BTreeMap<&HeadClaim, [RankedHead<'_>; 3]> = BTreeMap::new();
    for (i, h) in settled.iter().enumerate() {
        let Some((claim, issued, body)) = h else {
            continue;
        };
        let here = (*issued, body.as_str(), i);
        let e = ends.entry(claim).or_insert([here; 3]);
        if (here.0, here.1) < (e[0].0, e[0].1) {
            e[0] = here;
        }
        if (here.0, std::cmp::Reverse(here.1)) > (e[1].0, std::cmp::Reverse(e[1].1)) {
            e[1] = here;
        }
        if here.1 < e[2].1 {
            e[2] = here;
        }
    }
    let keep: BTreeSet<usize> = ends.values().flat_map(|e| e.iter().map(|x| x.2)).collect();
    let kept: Vec<Vec<u8>> = objects
        .heads
        .iter()
        .enumerate()
        .filter(|(i, b)| {
            b.len() <= crate::v05::calls::MAX_HEAD_ENVELOPE
                && (settled[*i].is_none() || keep.contains(i))
        })
        .map(|(_, b)| b.clone())
        .collect();
    if kept.len() == objects.heads.len() {
        return false;
    }
    objects.heads = kept;
    true
}

/// Of several held byte strings at one path, drop those that are no record at all (they do not
/// parse, or their signature, account or path is wrong) when another held string at that path is
/// one. A keyless party's garbage twin of a real record then changes nothing, whichever arrived
/// first; with nothing better at the path it stays, as evidence. Returns `None` when nothing is
/// dropped. A function of the held set and the verdicts, so of the set alone.
fn without_junk(records: &[HeldRecord], d: &Derived) -> Option<Vec<HeldRecord>> {
    use crate::v05::records::Outcome as Verdict;
    let junk = |i: usize| matches!(d.judgement.records[i].outcome, Verdict::Invalid(_));
    if d.judgement.records.len() != records.len() || !(0..records.len()).any(junk) {
        return None;
    }
    let mut good: BTreeSet<&str> = BTreeSet::new();
    for (i, r) in records.iter().enumerate() {
        if !junk(i) {
            good.insert(r.path.as_str());
        }
    }
    let keep: Vec<HeldRecord> = records
        .iter()
        .enumerate()
        .filter(|(i, r)| !junk(*i) || !good.contains(r.path.as_str()))
        .map(|(_, r)| r.clone())
        .collect();
    (keep.len() != records.len()).then_some(keep)
}
fn union_records(into: &mut Vec<HeldRecord>, from: &[HeldRecord]) {
    // `into` is sorted by (path, bytes): a new record is found by binary search, so a merge
    // costs the new records, not the held ones.
    let mut added: Vec<&HeldRecord> = Vec::new();
    let mut fresh: BTreeSet<(&str, &[u8])> = BTreeSet::new();
    for r in from {
        let key = (r.path.as_str(), r.bytes.as_slice());
        let present = into
            .binary_search_by(|h| (h.path.as_str(), h.bytes.as_slice()).cmp(&key))
            .is_ok();
        if !present && fresh.insert(key) {
            added.push(r);
        }
    }
    if added.is_empty() {
        return;
    }
    into.extend(added.into_iter().cloned());
    into.sort_by(|a, b| (&a.path, &a.bytes).cmp(&(&b.path, &b.bytes)));
}

/// Whether the record or live path `path` is in a read scope (a path that names no namespace
/// always is).
fn path_in_scope(scope: &Option<BTreeSet<String>>, path: &str) -> bool {
    let Some(set) = scope else {
        return true;
    };
    let mut parts = path.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some("ops" | "state"), Some(_), Some(ns)) => set.contains(ns),
        _ => true,
    }
}

impl Account {
    /// Open an account from its objects and records as `me` at the clock `now_ms`, and
    /// optionally the verifier's stored state (§17.2): the bytes [`Account::export_persisted`]
    /// made and the same 32-byte device-held key. This opens with an empty module registry.
    ///
    /// **Stored state is a cache authenticated by a device-held key; without it the account
    /// replays.** With no key, a wrong key, a failed tag, an unknown format, a blob for another
    /// account or identity, or any shape failure, the account silently replays the history from
    /// the objects it is given (it is never an error that stops it opening), and the per-home
    /// head marks are lost. Only a blob whose tag verified supplies its retained objects, its
    /// folded state and its head marks. An account with no verified genesis does not open.
    pub fn open(
        objects: Objects,
        records: Vec<HeldRecord>,
        stored: Option<(&[u8], &[u8; 32])>,
        me: Identity,
        now_ms: i64,
    ) -> Result<Self> {
        Self::open_with_waiting_limits(
            objects,
            records,
            stored,
            me,
            now_ms,
            WaitingLimits::default(),
        )
    }

    /// Open an account with the data modules selected by the host.
    pub fn open_with_modules(
        objects: Objects,
        records: Vec<HeldRecord>,
        stored: Option<(&[u8], &[u8; 32])>,
        me: Identity,
        now_ms: i64,
        modules: &crate::domain::ModuleRegistry,
    ) -> Result<Self> {
        Self::open_configured(
            objects,
            records,
            stored,
            me,
            now_ms,
            WaitingLimits::default(),
            modules,
        )
    }

    /// The registry selected when this session was opened.
    pub fn modules(&self) -> &crate::domain::ModuleRegistry {
        self.d.auth.modules()
    }

    /// Open with device-local bounds on objects waiting for their verification dependencies.
    pub fn open_with_waiting_limits(
        objects: Objects,
        records: Vec<HeldRecord>,
        stored: Option<(&[u8], &[u8; 32])>,
        me: Identity,
        now_ms: i64,
        limits: WaitingLimits,
    ) -> Result<Self> {
        Self::open_configured(
            objects,
            records,
            stored,
            me,
            now_ms,
            limits,
            &crate::domain::ModuleRegistry::default(),
        )
    }

    pub(crate) fn open_configured(
        objects: Objects,
        records: Vec<HeldRecord>,
        stored: Option<(&[u8], &[u8; 32])>,
        me: Identity,
        now_ms: i64,
        limits: WaitingLimits,
        modules: &crate::domain::ModuleRegistry,
    ) -> Result<Self> {
        check_identity(&me)?;
        crate::v05::write::check_issued(now_ms)?;
        require(records.len() <= MAX_OBJECTS, "too many objects")?;
        let given = Incoming { objects, records };
        if let Some((bytes, _)) = stored {
            require(
                bytes.len() <= MAX_TOTAL_BYTES,
                "the stored state exceeds its bound",
            )?;
        }
        let verified = stored.and_then(|(b, k)| stored::unprotect(b, k, &me));
        if let Some((kept, account)) = verified {
            let persisted = match kept {
                stored::Stored::Readable(p) => *p,
                stored::Stored::Unreadable(old) => Persisted::rebuild(&given.objects, &old, now_ms),
            };
            let tried = Self::open_with(given.clone(), persisted, &me, now_ms, limits, modules)
                .ok()
                .filter(|a| a.d.auth.account().as_str() == account);
            if let Some(a) = tried {
                return Ok(a);
            }
        }
        Self::open_with(given, Persisted::default(), &me, now_ms, limits, modules)
    }

    fn open_with(
        mut given: Incoming,
        mut persisted: Persisted,
        me: &Identity,
        now_ms: i64,
        limits: WaitingLimits,
        modules: &crate::domain::ModuleRegistry,
    ) -> Result<Self> {
        if let Some(saved) = persisted.objects() {
            union(&mut given.objects, saved);
        }
        let mut waiting = intake::Waiting::new(limits);
        let pending_count = given.objects.pending.len();
        // A checkpoint can carry earlier receipts. Its authority can only be used once
        // those bytes have passed intake too.
        let replay = persisted.without_checkpoint();
        let screen = intake::Screen {
            held: &Objects::default(),
            state: None,
            persisted: &replay,
            now: now_ms,
            scope: &None,
            take_records: true,
            recheck: false,
        };
        let intake = screen.apply(&mut given, &mut waiting)?;
        if given.objects.pending.len() != pending_count {
            persisted = replay;
        }
        check_bounds(&Objects::default(), &[], &given.objects, &given.records)?;
        let mut all = Objects::default();
        union(&mut all, &given.objects);
        let mut held = Vec::new();
        union_records(&mut held, &given.records);
        let seeds = SeedRing::default();
        let scope = None;
        let d = Derived::build(
            &Inputs {
                objects: &all,
                records: &held,
                live: &[],
                persisted: &persisted,
                now_ms,
                seeds: &seeds,
                me,
                scope: &scope,
                fold_seed: &BTreeMap::new(),
                uncounted: &Arc::default(),
            },
            None,
            None,
            modules,
        )?;
        let mut d = d;
        // A device that held every head it ever received heals here (0.5.7): the heads it keeps
        // are pruned over the verified state, and the account is derived again over them.
        let mut persisted = persisted;
        // Pruned at the earlier of this clock and the one the saved state was made at: a head is
        // dropped only when one kept for its claim is usable at both, so a clock set back between
        // two runs never leaves a claim with only heads that are ahead of it.
        let prune_clock = persisted
            .checkpoint_clock()
            .map_or(now_ms, |t| t.min(now_ms));
        if prune_heads(&mut all, d.auth.state(), prune_clock) {
            // Derived again from the exact retained objects, never from a checkpoint folded with
            // the heads just dropped; the marks, the high-water mark and the floors are kept.
            persisted = persisted.without_checkpoint();
            d = Derived::build(
                &Inputs {
                    objects: &all,
                    records: &held,
                    live: &[],
                    persisted: &persisted,
                    now_ms,
                    seeds: &seeds,
                    me,
                    scope: &scope,
                    fold_seed: &BTreeMap::new(),
                    uncounted: &Arc::default(),
                },
                None,
                None,
                modules,
            )?;
        }
        if let Some(keep) = without_junk(&held, &d) {
            held = keep;
            d = Derived::build(
                &Inputs {
                    objects: &all,
                    records: &held,
                    live: &[],
                    persisted: &persisted,
                    now_ms,
                    seeds: &seeds,
                    me,
                    scope: &scope,
                    fold_seed: &BTreeMap::new(),
                    uncounted: &Arc::default(),
                },
                None,
                None,
                modules,
            )?;
        }
        let mut a = Self {
            me: me.clone(),
            now_ms,
            objects: all,
            records: held,
            waiting,
            foreign_records: intake.foreign_paths,
            live: Vec::new(),
            fold_seed: BTreeMap::new(),
            persisted,
            seeds,
            scope,
            d,
            first_seen: BTreeMap::new(),
            tool_ledger: BTreeMap::new(),
            bad_shares: BTreeSet::new(),
            lost: lost::LostCache::default(),
            lost_keys: Vec::new(),
            vaults_together: false,
            would_lose: Vec::new(),
            may_lose: BTreeSet::new(),
            uncounted: Arc::default(),
            answered: BTreeSet::new(),
        };
        a.note_pending();
        Ok(a)
    }

    /// Hold `new` records by extending the derivation in place, when that gives exactly what a
    /// rebuild over the grown set would (see [`Derived::extend`]): the clock is the one the
    /// derivation was made at, no record already held at a path is junk the new ones would
    /// replace, and every new record parses and binds to the account. Work is proportional to
    /// the new records (and a search for each), not to the records held. Returns the
    /// namespace revisions before, or `None` with nothing changed when it cannot.
    pub(super) fn extend_records(
        &mut self,
        new: &mut [HeldRecord],
        now: i64,
    ) -> Option<BTreeMap<String, u64>> {
        if now != self.now_ms {
            return None;
        }
        let mut fresh: Vec<usize> = Vec::new();
        let mut seen: BTreeSet<(&str, &[u8])> = BTreeSet::new();
        for (i, r) in new.iter().enumerate() {
            let key = (r.path.as_str(), r.bytes.as_slice());
            let held = self
                .records
                .binary_search_by(|h| (h.path.as_str(), h.bytes.as_slice()).cmp(&key))
                .is_ok();
            if !held && seen.insert(key) {
                fresh.push(i);
            }
        }
        drop(seen);
        let before: BTreeMap<String, u64> = self
            .d
            .folded
            .keys()
            .map(|k| (k.clone(), self.d.revision_of_ns(k)))
            .collect();
        if fresh.is_empty() {
            return Some(before);
        }
        fresh.sort_by(|a, b| {
            let (a, b) = (&new[*a], &new[*b]);
            (&a.path, &a.bytes).cmp(&(&b.path, &b.bytes))
        });
        let placed: Vec<(usize, &HeldRecord)> = fresh
            .iter()
            .map(|i| &new[*i])
            .enumerate()
            .map(|(i, r)| {
                let at = self.records.partition_point(|h| {
                    (h.path.as_str(), h.bytes.as_slice()) < (r.path.as_str(), r.bytes.as_slice())
                });
                (at + i, r)
            })
            .collect();
        // A held byte string at one of these paths that is no record at all would be dropped
        // by the rebuild once a record is held beside it: leave that to the rebuild.
        for (_, r) in &placed {
            let from = self
                .records
                .partition_point(|h| h.path.as_str() < r.path.as_str());
            for (i, h) in self.records.iter().enumerate().skip(from) {
                if h.path != r.path {
                    break;
                }
                let junk =
                    self.d.judgement.records.get(i).is_none_or(|j| {
                        matches!(j.outcome, crate::v05::records::Outcome::Invalid(_))
                    });
                if junk {
                    return None;
                }
            }
        }
        let total = self.records.len() + placed.len();
        let ok = self.d.extend(
            &Inputs {
                objects: &self.objects,
                records: &self.records,
                live: &self.live,
                persisted: &self.persisted,
                now_ms: now,
                seeds: &self.seeds,
                me: &self.me,
                scope: &self.scope,
                fold_seed: &self.fold_seed,
                uncounted: &self.uncounted,
            },
            &placed,
            total,
        );
        if !ok {
            return None;
        }
        // The records move in: on a first load they are the whole library, and a copy would hold it twice.
        let at_new: Vec<usize> = placed.iter().map(|(at, _)| *at).collect();
        drop(placed);
        let mut placed = at_new
            .into_iter()
            .zip(fresh.into_iter().map(|i| HeldRecord {
                path: std::mem::take(&mut new[i].path),
                bytes: std::mem::take(&mut new[i].bytes),
            }));
        if placed.len() <= 16 {
            for (pos, r) in placed {
                self.records.insert(pos, r);
            }
        } else {
            let old = std::mem::take(&mut self.records);
            let mut merged: Vec<HeldRecord> = Vec::with_capacity(total);
            let mut old_it = old.into_iter();
            let mut at = 0usize;
            for (pos, r) in placed.by_ref() {
                while at < pos {
                    if let Some(o) = old_it.next() {
                        merged.push(o);
                    }
                    at += 1;
                }
                merged.push(r);
                at += 1;
            }
            merged.extend(old_it);
            self.records = merged;
        }
        let touched = std::mem::take(&mut self.d.touched_live);
        self.settle_live(Some(&touched));
        Some(before)
    }

    /// The judgement of exactly these bytes at `path`, when they are held.
    pub(super) fn judged_exact(
        &self,
        path: &str,
        bytes: &[u8],
    ) -> Option<&crate::v05::records::Judged> {
        let i = self
            .records
            .binary_search_by(|r| (r.path.as_str(), r.bytes.as_slice()).cmp(&(path, bytes)))
            .ok()?;
        self.d.judgement.records.get(i).map(|r| &**r)
    }

    /// What changed when `before` (namespace revisions) became what the derivation holds, the
    /// objects and the verified history being as they were.
    pub(super) fn changes_since(&self, before: &BTreeMap<String, u64>) -> Changes {
        let mut c = self.diff(&self.d, &self.objects);
        for name in self.d.folded.keys() {
            let rev = self.d.revision_of_ns(name);
            if before.get(name) != Some(&rev) {
                c.namespaces.insert(name.clone(), rev);
            }
        }
        c.status = Some(self.status());
        c
    }

    /// Rebuild a candidate from candidate inputs without touching `self`.
    fn candidate(
        &self,
        objects: &Objects,
        records: &[HeldRecord],
        persisted: &Persisted,
        now_ms: i64,
    ) -> Result<Derived> {
        self.candidate_with(objects, records, persisted, now_ms, None)
    }
    fn candidate_with(
        &self,
        objects: &Objects,
        records: &[HeldRecord],
        persisted: &Persisted,
        now_ms: i64,
        extra: Option<&crate::v05::records::EpochKeys>,
    ) -> Result<Derived> {
        Derived::build(
            &Inputs {
                objects,
                records,
                live: &self.live,
                persisted,
                now_ms,
                seeds: &self.seeds,
                me: &self.me,
                scope: &self.scope,
                fold_seed: &self.fold_seed,
                uncounted: &self.uncounted,
            },
            Some(&self.d),
            extra,
            self.modules(),
        )
    }

    fn note_pending(&mut self) {
        let seq = self.d.verdict.branch.len() as u64;
        let now: BTreeSet<String> = self.pending_digests();
        self.first_seen.retain(|d, _| now.contains(d));
        for d in now {
            self.first_seen.entry(d).or_insert(seq);
        }
    }

    /// Commit a candidate derived state built over (`objects`, `records`, `persisted`, `now_ms`),
    /// returning what changed. Nothing in `self` changes if this is not called.
    fn commit(
        &mut self,
        d: Derived,
        objects: Objects,
        records: Vec<HeldRecord>,
        mut persisted: Persisted,
        now_ms: i64,
    ) -> Changes {
        let mut changes = self.diff(&d, &objects);
        // What the home was supposed to have had was supposed of the entries there. It holds up to the first that gave way.
        if persisted.supposed() > 0 {
            let stays = self.d.verdict.branch.iter().zip(&d.verdict.branch).take_while(|(was, is)| was == is).count() as u64;
            persisted.suppose(persisted.supposed().min(stays));
        }
        self.d = d;
        self.objects = objects;
        self.records = records;
        self.persisted = persisted;
        self.now_ms = now_ms;
        // A garbage twin of a real record is dropped whichever way the account was rebuilt (a
        // merge and an open do it, a clock or a key that rebuilds must too).
        if let Some(keep) = without_junk(&self.records, &self.d) {
            if let Ok(d2) = self.candidate(&self.objects, &keep, &self.persisted, self.now_ms) {
                self.d = d2;
                self.records = keep;
            }
        }
        self.settle_live(None);
        self.note_pending();
        let now = self.pending_digests();
        changes.pending.gone.retain(|g| !now.contains(g));
        changes.status = Some(self.status());
        changes
    }

    /// Rebuild over the current inputs (a seed or key was added): the derived keys and folds.
    pub(super) fn rebuild_in_place(&mut self) -> Result<Changes> {
        let d = self.candidate(&self.objects, &self.records, &self.persisted, self.now_ms)?;
        let (o, r, p, n) = (
            self.objects.clone(),
            self.records.clone(),
            self.persisted.clone(),
            self.now_ms,
        );
        Ok(self.commit(d, o, r, p, n))
    }

    /// Hold epoch keys opened through `v05::records`' own paths (a member's shares): they join
    /// the derived state and the folds are rebuilt.
    pub(super) fn install_keys(&mut self, keys: crate::v05::records::EpochKeys) -> Result<Changes> {
        let d = self.candidate_with(
            &self.objects,
            &self.records,
            &self.persisted,
            self.now_ms,
            Some(&keys),
        )?;
        let (o, r, p, n) = (
            self.objects.clone(),
            self.records.clone(),
            self.persisted.clone(),
            self.now_ms,
        );
        Ok(self.commit(d, o, r, p, n))
    }

    fn pending_digests(&self) -> BTreeSet<String> {
        read::pending_transitions(&self.d.effective, self.d.auth.state())
            .into_iter()
            .map(|t| t.digest)
            .collect()
    }

    fn diff(&self, new: &Derived, new_objects: &Objects) -> Changes {
        let mut c = self.diff_core(
            new.auth.state(),
            &new.verdict.branch,
            &new.effective,
            new_objects,
        );
        for name in new.folded.keys() {
            let before = self
                .d
                .folded
                .contains_key(name)
                .then(|| self.d.revision_of_ns(name));
            let rev = new.revision_of_ns(name);
            if before != Some(rev) {
                c.namespaces.insert(name.clone(), rev);
            }
        }
        c
    }

    /// What changed in the verified history, its members and its pending objects between the
    /// derivation held and a new one (the record layer is the caller's).
    fn diff_core(
        &self,
        ns: &crate::v05::history::State,
        nb: &[String],
        new_effective: &Objects,
        new_objects: &Objects,
    ) -> Changes {
        let old = &self.d;
        let os = old.auth.state();
        let mut c = Changes::default();
        let ob = &old.verdict.branch;
        c.authority.seq = (ob.len() as u64, nb.len() as u64);
        let common = ob.iter().zip(nb).take_while(|(a, b)| a == b).count();
        c.authority.reorganized = common < ob.len();
        let kinds = read::entry_kinds(new_objects, nb);
        for (i, d) in nb.iter().enumerate().skip(common) {
            c.authority.entries.push((
                i as u64 + 1,
                kinds.get(d).cloned().unwrap_or_else(|| "unknown".into()),
            ));
        }
        let ids = |s: &crate::v05::history::State, revoked: bool| -> BTreeSet<String> {
            s.members()
                .iter()
                .filter(|m| {
                    (m.revoked_seq.is_some() || !s.member_granted(&m.request.member_id(), false))
                        == revoked
                })
                .map(|m| m.request.member_id())
                .collect()
        };
        c.authority.members_added = ids(ns, false)
            .difference(&ids(os, false))
            .cloned()
            .collect();
        c.authority.members_revoked = ids(ns, true).difference(&ids(os, true)).cloned().collect();
        let ctl = |s: &crate::v05::history::State| -> BTreeSet<String> {
            s.signer_directory()
                .keys()
                .filter(|id| s.controller_in_law(id))
                .cloned()
                .collect()
        };
        c.authority.controllers_added = ctl(ns).difference(&ctl(os)).cloned().collect();
        c.authority.controllers_removed = ctl(os).difference(&ctl(ns)).cloned().collect();
        c.authority.vault_changed = os.keyring().vault != ns.keyring().vault;
        c.authority.policy_changed = os.keyring().policy != ns.keyring().policy;
        let was: BTreeSet<String> = self.pending_digests();
        let now: BTreeSet<String> = read::pending_transitions(new_effective, ns)
            .into_iter()
            .map(|t| t.digest)
            .collect();
        c.pending.added = now.difference(&was).cloned().collect();
        c.pending.gone = was.difference(&now).cloned().collect();
        c.pending.now = now.iter().cloned().collect();
        c
    }

    // -----------------------------------------------------------------------------------------
    // Reading the account's standing.

    /// The account ID.
    pub fn id(&self) -> &AccountId {
        self.d.auth.account()
    }
    /// This session's identity.
    pub fn identity(&self) -> &Identity {
        &self.me
    }
    /// The clock the account was last advanced to, in ms.
    pub fn now_ms(&self) -> i64 {
        self.now_ms
    }
    /// The body digest of the genesis (seq 1): the account's identity is derived from it.
    pub fn objects_first(&self) -> String {
        self.d.verdict.branch.first().cloned().unwrap_or_default()
    }
    /// The head of the verified history: its seq and body digest. A home's head names it
    /// (§13.2); a call's `asOf` is at most it (§12.2).
    pub fn head(&self) -> (u64, String) {
        let h = &self.d.verdict.branch;
        (h.len() as u64, h.last().cloned().unwrap_or_default())
    }
    /// Where the verifier stands.
    pub fn status(&self) -> Status {
        let mut s = Status::of(&self.d.verdict, &self.d.effective);
        if s.stopped.is_none() {
            s.stopped = self.floor();
        }
        if s.stopped.is_some() {
            s.detail = Some(self.stopped_write_message());
        }
        s
    }
    /// `Some` when this reader is **stopped** for the account (§1 "A stop"): a final layout
    /// raise on the verified branch, or an entry it judged `newerFormat`. A stable state, not an
    /// error, and one that survives a reopen from the objects or from saved state (it is a
    /// function of the held objects). What the account holds stays readable, as of the stop:
    /// records, blobs, the member list. Nothing new is built: an authority entry, a transition,
    /// a veto, a record, a seed transfer or a move step is refused `newerFormat` (§1: the host
    /// asks to be updated), and a link, a call or an exchange pass is refused `unavailable`
    /// (§12.3 step 4), each before any signature is asked for. A raise that is provisional or
    /// vetoed stops nothing.
    pub fn stopped(&self) -> Option<Stopped> {
        stopped_of(&self.d.verdict, &self.d.effective).or_else(|| self.floor())
    }
    /// The stop this device once verified and persisted (the sealed saved state), when the held
    /// evidence no longer shows it: a floor that evidence going missing never undoes.
    fn floor(&self) -> Option<Stopped> {
        self.persisted
            .stop_floor()
            .map(|(seq, layout)| Stopped { seq, layout })
    }
    /// The seq of the stop, from the verdict or the persisted floor (cheap: no entry is parsed).
    pub(crate) fn stop_seq(&self) -> Option<u64> {
        self.d
            .verdict
            .stopped
            .or_else(|| self.persisted.stop_floor().map(|(s, _)| s))
    }
    /// Whether a home serves, as the next entry, one that keys of this library signed and this version refused.
    pub(crate) fn serves_unreadable(&self, entries: &[Vec<u8>]) -> bool {
        crate::v05::history::serves_unreadable(&self.d.verdict, entries)
    }
    /// §1 "A stop": a stopped reader's host builds no entry, transition, veto, record or move
    /// step and asks to be updated: `newerFormat`.
    pub(crate) fn refuse_if_stopped(&self) -> Result<()> {
        if self.stop_seq().is_some() {
            return Err(crate::v05::Failure::NewerFormat(
                self.stopped_write_message(),
            ));
        }
        Ok(())
    }

    fn stopped_write_message(&self) -> String {
        let release = self
            .d
            .verdict
            .required_version
            .as_deref()
            .map_or_else(|| "a newer Colophon".into(), |v| format!("Colophon {v}"));
        format!("Update to {release} to keep writing to this library. What this device holds stays readable.")
    }
    /// §1 "A stop", §12.3 step 4: a stopped reader builds no link or call and runs no exchange
    /// pass, whatever S would be: `unavailable`.
    pub(crate) fn refuse_call_if_stopped(&self) -> Result<()> {
        match self.stop_seq() {
            Some(seq) => Err(crate::v05::Failure::Unavailable(format!(
                "stopped for the account at seq {seq}: newer format, update to continue"
            ))),
            None => Ok(()),
        }
    }
    /// The body digests of the verified branch, in seq order (seq 1 first).
    pub fn branch_digests(&self) -> &[String] {
        &self.d.verdict.branch
    }
    /// The held authority-side objects: public bytes an engine stores.
    pub fn objects(&self) -> &Objects {
        &self.objects
    }
    /// What this account holds in memory, computed: the record envelopes, the opened plaintexts
    /// the judgement keeps, and the operation views the namespace folds keep.
    pub fn held_bytes(&self) -> HeldBytes {
        let (plaintext, folds) = derived::held_bytes(&self.d);
        HeldBytes {
            records: self
                .records
                .iter()
                .map(|r| r.path.len() + r.bytes.len())
                .sum(),
            plaintext,
            folds,
        }
    }
    /// Rebuild the derivation from nothing over the inputs held and require it to equal the one
    /// maintained incrementally: the judgement of every record, the proposals, the write index,
    /// the live judgement and every namespace fold. A diagnostic for hosts and tests; it costs
    /// as much as a cold open.
    pub fn verify_derivation(&self) -> Result<()> {
        let fresh = Derived::build(
            &Inputs {
                objects: &self.objects,
                records: &self.records,
                live: &self.live,
                persisted: &self.persisted,
                now_ms: self.now_ms,
                seeds: &self.seeds,
                me: &self.me,
                scope: &self.scope,
                fold_seed: &BTreeMap::new(),
                uncounted: &self.uncounted,
            },
            None,
            Some(&self.d.keys),
            self.modules(),
        )?;
        let (mine, theirs) = (
            derived::fingerprint(&self.d)?,
            derived::fingerprint(&fresh)?,
        );
        if mine != theirs {
            let part = mine
                .iter()
                .zip(&theirs)
                .find(|(a, b)| a != b)
                .map_or_else(|| "its parts".to_string(), |(a, _)| a.0.clone());
            return Err(crate::v05::malformed(format!(
                "the maintained derivation differs from a rebuild over the same inputs: {part}"
            )));
        }
        let mut spent: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for j in &self.d.judgement.records {
            if j.outcome == crate::v05::records::Outcome::Admitted {
                if let (Some(a), Some(i)) = (&j.author, &j.id) {
                    spent.entry(a).or_default().insert(i);
                }
            }
        }
        for m in self.d.auth.state().members() {
            let id = m.request.member_id();
            require(
                self.d.durable.writes_of(&id)
                    == spent.get(id.as_str()).map_or(0, |s| s.len() as u64),
                "the write counts differ from the judged records",
            )?;
        }
        for ns in self.d.auth.namespaces() {
            require(
                self.durable_clock(ns) == self.scan_highest_admitted_clock(ns),
                "the durable clock index differs from the judged records",
            )?;
        }
        // What readers see with live heads is what one plain fold of the merged order gives.
        for ns in self.d.folded.keys() {
            let Some(o) = self.d.overlaid(ns) else {
                continue;
            };
            let Some((_, state, admitted)) = derived::reference_merged(&self.d, ns)? else {
                continue;
            };
            let mut all: Vec<_> = self.d.folded[ns].admitted
                [..o.split.min(self.d.folded[ns].admitted.len())]
                .to_vec();
            all.extend(o.admitted.iter().cloned());
            let overlay_state = o
                .fold
                .state
                .checkpoint()
                .map_err(|e| crate::v05::malformed(e.0))?;
            require(
                state == overlay_state && admitted == serde_json::to_string(&all).unwrap_or_default(),
                "the live overlay differs from a fold of the merged order",
            )?;
        }
        Ok(())
    }
    /// The held record headers: public bytes an engine stores.
    pub fn records(&self) -> &[HeldRecord] {
        &self.records
    }
    /// A change token for a namespace's fold: a function of the admitted operations folded and
    /// their order, so two accounts holding the same objects have the same token however the
    /// objects arrived. It is not a counter. 0 when nothing is folded here.
    pub fn revision(&self, namespace: &str) -> u64 {
        self.d.revision_of_ns(namespace)
    }
    /// The work the latest derivation did, so a host and a test can see that a merge of new
    /// records judged and folded only what is new (E6's incremental judgement).
    pub fn work(&self) -> Work {
        let (last, total) = {
            let c = self
                .d
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (c.last_run(), c.totals())
        };
        Work {
            last,
            total,
            fold_applied: self.d.fold_applied,
        }
    }
    /// Move the verifier's resume point to the current verified state, in memory (the sealed
    /// export is [`Account::export_persisted`]). Later merges then verify only the entries
    /// after it instead of the whole history (§13.3, §17.2). Crate-private: the engine calls it
    /// after it has loaded, and it changes no verdict (the account tests show a resumed
    /// verifier and a replaying one agree).
    pub(crate) fn checkpoint_verifier(&mut self) {
        self.persisted = Persisted::checkpoint_exact(&self.objects, &self.persisted, self.now_ms);
    }
    /// What this device may remember of the crypto of the held records `keep` takes, for the engine's sealed
    /// state (crate-private: a caller could not tell it from verified state). A save seals the memo of what arrived
    /// since.
    pub(crate) fn export_judge_memo_where(
        &self,
        keep: impl Fn(&HeldRecord) -> bool,
    ) -> Vec<crate::v05::records::RecordMemo> {
        self.d
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .export_memo(self.records.iter().filter(|r| keep(r)))
    }
    /// The namespaces folded, each with the number of operations folded.
    pub(crate) fn fold_lengths(&self) -> BTreeMap<String, usize> {
        self.d
            .folded
            .iter()
            .map(|(ns, f)| (ns.clone(), f.fold.order.len()))
            .collect()
    }
    /// The rolling hash of the first `n` operations a namespace folds, when it folds that many.
    pub(crate) fn fold_prefix(&self, namespace: &str, n: usize) -> Option<[u8; 32]> {
        self.d.folded.get(namespace)?.fold.hashes.get(n).copied()
    }
    /// The print of the verified standing the folds were made under, hex.
    /// Lets go of the folds a saved state restored, once the records are loaded: the derived folds have taken over
    /// from them (a whole second copy of each namespace's state otherwise).
    pub(crate) fn drop_fold_seed(&mut self) {
        self.fold_seed.clear();
    }
    /// The fold a saved state restored for `namespace`, when it was made under the standing held now.
    pub(crate) fn saved_fold(&self, namespace: &str) -> Option<&crate::engine::Namespace> {
        let print = crate::v05::engine::hex(&self.d.print);
        self.fold_seed
            .get(namespace)
            .filter(|(p, _)| *p == print)
            .map(|(_, f)| &f.fold)
    }
    pub(crate) fn fold_print(&self) -> String {
        crate::v05::engine::hex(&self.d.print)
    }
    /// Take a memo back from a checkpoint whose seal verified.
    pub(crate) fn import_judge_memo(&mut self, memo: Vec<crate::v05::records::RecordMemo>) {
        let account = self.d.auth.account().clone();
        self.d
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .import_memo(memo, &account);
    }
    /// The live candidates held (sorted by path and bytes): what is left after each is judged
    /// and what can no longer matter is dropped. A merge of exactly these into an account with
    /// the same history and records holds exactly these and judges them the same.
    pub fn live_held(&self) -> &[HeldRecord] {
        &self.live
    }
    /// The current live heads (0.3 §5.1): verified, current, folded.
    pub fn live_heads(&self) -> &[crate::v05::live::LiveHead] {
        &self.d.live.heads
    }
    /// Which records by others that a home lacks `me` hands in, for its own in `ns` are measured from them.
    pub(crate) fn built_on(&self, ns: &str, me: &str, home: &crate::v05::live::AtHome) -> BTreeSet<crate::v05::live::ClockKey> {
        self.d.durable.built_on(ns, me, home)
    }
    /// The verdict on each live-state candidate held: `(path, verdict)`.
    pub fn live_verdicts(&self) -> &[(String, crate::v05::live::LiveVerdict)] {
        &self.d.live.verdicts
    }
    /// Hold live-state candidates (`state/<author>/<namespace>/<slot>.json` envelopes) and
    /// judge them with the history (0.3 §5.1). They are held as a set, so the heads are a
    /// function of what is held. What is held is pruned as a function of the set (see the
    /// code): never more than [`crate::v05::live::MAX_CANDIDATES_PER_PATH`] byte strings per
    /// path and 16,384 in all; a merge past either bound is refused whole. Nothing changes on
    /// failure.
    pub fn merge_live(&mut self, candidates: Vec<HeldRecord>, now_ms: i64) -> Result<Changes> {
        self.merge_live_inner(candidates, now_ms, false)
    }
    /// [`Account::merge_live`] for what the device already held (the engine's first read of its
    /// store): taken even when stopped.
    pub(crate) fn merge_live_held(
        &mut self,
        candidates: Vec<HeldRecord>,
        now_ms: i64,
    ) -> Result<Changes> {
        self.merge_live_inner(candidates, now_ms, true)
    }
    fn merge_live_inner(
        &mut self,
        candidates: Vec<HeldRecord>,
        now_ms: i64,
        held: bool,
    ) -> Result<Changes> {
        crate::v05::write::check_issued(now_ms)?;
        // A stopped reader admits no live candidate (§1 "A stop"): what arrives now is ignored, not held.
        if !held && self.stop_seq().is_some() {
            return Ok(Changes::default());
        }
        let candidates: Vec<HeldRecord> = candidates
            .into_iter()
            .filter(|c| path_in_scope(&self.scope, &c.path))
            .collect();
        require(
            candidates.len() <= 16_384
                && candidates
                    .iter()
                    .all(|c| c.bytes.len() <= MAX_RECORD_BYTES && c.path.len() <= 512),
            "a live candidate exceeds its bound",
        )?;
        // The clock where the derivation was made: the slots the candidates are at are judged
        // again and no other thing is (a slot's verdict reads only its own candidates, the
        // verified history, the keys and the durable index).
        if now_ms.max(self.now_ms) == self.now_ms {
            return self.merge_live_slots(candidates);
        }
        self.merge_live_whole(candidates, now_ms)
    }

    /// [`Account::merge_live`] judging only the slots the candidates are at. The same set is
    /// held, and the same verdicts and heads result, as [`Account::merge_live_whole`] gives
    /// (`tests/v05_incremental.rs` compares them after every step): the merge, the pruning
    /// of what can no longer matter and the bounds are decided per path, and a failed merge
    /// changes nothing.
    fn merge_live_slots(&mut self, candidates: Vec<HeldRecord>) -> Result<Changes> {
        use crate::v05::live::{judge_group, prune_group};
        let mut by_path: BTreeMap<String, Vec<HeldRecord>> = BTreeMap::new();
        for c in candidates {
            by_path.entry(c.path.clone()).or_default().push(c);
        }
        // The union per path, and what it adds.
        struct Group {
            path: String,
            from: usize,
            to: usize,
            union: Vec<HeldRecord>,
        }
        let mut groups: Vec<Group> = Vec::new();
        let mut added = 0usize;
        for (path, new) in by_path {
            let from = self
                .live
                .partition_point(|h| h.path.as_str() < path.as_str());
            let to = from
                + self.live[from..]
                    .iter()
                    .take_while(|h| h.path == path)
                    .count();
            let mut union: Vec<HeldRecord> = self.live[from..to].to_vec();
            union_records(&mut union, &new);
            if union.len() == to - from {
                continue;
            }
            added += union.len() - (to - from);
            groups.push(Group {
                path,
                from,
                to,
                union,
            });
        }
        require(
            self.live.len().saturating_add(added) <= 32_768,
            "too many live candidates",
        )?;
        // The namespaces the candidates are in: only their change tokens can move.
        let touched: BTreeSet<String> = groups
            .iter()
            .flat_map(|g| g.union.iter())
            .filter_map(|c| crate::v05::records::OperationHeader::parse(&c.bytes).ok())
            .map(|(h, _)| h.namespace)
            .filter(|n| self.d.folded.contains_key(n))
            .collect();
        let before: BTreeMap<String, u64> = touched
            .iter()
            .map(|k| (k.clone(), self.d.revision_of_ns(k)))
            .collect();
        // Judge each path, keep what can still matter, judge what is kept.
        let mut done: Vec<(Group, Vec<HeldRecord>, crate::v05::live::GroupJudgement)> = Vec::new();
        {
            let mut cache = self
                .d
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for g in groups {
                let j = judge_group(
                    &self.d.auth,
                    &self.d.keys,
                    &self.d.durable,
                    &g.union,
                    None,
                    Some(&mut cache),
                );
                let keep = prune_group(&g.union, &j);
                let (keep, j) = if keep.len() != g.union.len() {
                    let j = judge_group(
                        &self.d.auth,
                        &self.d.keys,
                        &self.d.durable,
                        &keep,
                        None,
                        Some(&mut cache),
                    );
                    (keep, j)
                } else {
                    (g.union.clone(), j)
                };
                done.push((g, keep, j));
            }
        }
        let mut total = self.live.len();
        for (g, keep, _) in &done {
            require(
                keep.len() <= crate::v05::live::MAX_CANDIDATES_PER_PATH,
                "too many live candidates",
            )?;
            total = total - (g.to - g.from) + keep.len();
        }
        require(total <= 16_384, "too many live candidates")?;
        // Nothing can fail from here: splice the groups in, last position first so the
        // positions of the earlier ones hold.
        done.sort_by(|a, b| (b.0.from, &b.0.path).cmp(&(a.0.from, &a.0.path)));
        for (g, keep, j) in done {
            self.splice_live_group(&g.path, g.from, g.to, keep, j);
        }
        let mut c = self.diff(&self.d, &self.objects);
        // `diff` of a derivation with itself names no namespace: the touched ones are compared.
        for name in &touched {
            let rev = self.d.revision_of_ns(name);
            if before.get(name) != Some(&rev) {
                c.namespaces.insert(name.clone(), rev);
            }
        }
        c.status = Some(self.status());
        Ok(c)
    }

    /// Put the candidates `keep` (judged as `j`) in place of the ones held at `from..to`, which
    /// are at `path`: the held set, the verdicts, the head and the live index.
    fn splice_live_group(
        &mut self,
        path: &str,
        from: usize,
        to: usize,
        keep: Vec<HeldRecord>,
        j: crate::v05::live::GroupJudgement,
    ) {
        let jumped = j
            .verdicts
            .iter()
            .any(|v| matches!(v, crate::v05::live::LiveVerdict::Refused("clockJump")));
        self.d.live.verdicts.splice(
            from..to,
            keep.iter()
                .zip(j.verdicts)
                .map(|(c, v)| (c.path.clone(), v)),
        );
        self.d.set_head_of(path, j.head);
        self.d
            .live_idx
            .set_group(path, j.metas.into_iter().flatten().collect(), jumped);
        self.live.splice(from..to, keep);
    }

    /// Keep what can still matter in the live paths `only` (every path when `None`): a path
    /// whose verdicts now allow a candidate to go (a superseded one past the two highest, a
    /// candidate that is no live record) loses it, and the rest is judged again. Run after
    /// anything that can change a verdict, so the held set is the one a merge of the held
    /// candidates leaves, whichever way they arrived.
    pub(super) fn settle_live(&mut self, only: Option<&BTreeSet<String>>) {
        use crate::v05::live::{judge_group, prune_group, GroupJudgement};
        if self.live.is_empty() || self.d.live.verdicts.len() != self.live.len() {
            return;
        }
        let mut work: Vec<(usize, usize, String, Vec<HeldRecord>)> = Vec::new();
        let mut i = 0;
        while i < self.live.len() {
            let path = self.live[i].path.clone();
            let to = i + self.live[i..].iter().take_while(|h| h.path == path).count();
            if only.is_none_or(|o| o.contains(&path)) {
                let g = GroupJudgement {
                    verdicts: self.d.live.verdicts[i..to]
                        .iter()
                        .map(|(_, v)| v.clone())
                        .collect(),
                    head: None,
                    metas: Vec::new(),
                };
                let keep = prune_group(&self.live[i..to], &g);
                if keep.len() != to - i {
                    work.push((i, to, path, keep));
                }
            }
            i = to;
        }
        let cache_handle = self.d.cache.clone();
        let mut judged = Vec::new();
        {
            let mut cache = cache_handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (from, to, path, keep) in work {
                let j = judge_group(
                    &self.d.auth,
                    &self.d.keys,
                    &self.d.durable,
                    &keep,
                    None,
                    Some(&mut cache),
                );
                judged.push((from, to, path, keep, j));
            }
        }
        for (from, to, path, keep, j) in judged.into_iter().rev() {
            self.splice_live_group(&path, from, to, keep, j);
        }
    }

    /// [`Account::merge_live`] judging every held live candidate and rebuilding the derivation.
    fn merge_live_whole(&mut self, candidates: Vec<HeldRecord>, now_ms: i64) -> Result<Changes> {
        let mut live = self.live.clone();
        union_records(&mut live, &candidates);
        require(live.len() <= 32_768, "too many live candidates")?;
        let now = now_ms.max(self.now_ms);
        let build = |this: &Self, live: &[HeldRecord]| {
            Derived::build(
                &Inputs {
                    objects: &this.objects,
                    records: &this.records,
                    live,
                    persisted: &this.persisted,
                    now_ms: now,
                    seeds: &this.seeds,
                    me: &this.me,
                    scope: &this.scope,
                    fold_seed: &this.fold_seed,
                    uncounted: &this.uncounted,
                },
                Some(&this.d),
                None,
                this.modules(),
            )
        };
        let mut d = build(self, &live)?;
        // Keep what can still matter, as a function of the set: a candidate that is no live
        // record at all is dropped, and of the valid ones a slot keeps its two highest
        // generations (the head, and the one that takes over if the head stops being valid).
        let mut keep: Vec<HeldRecord> = Vec::new();
        let mut superseded: BTreeMap<String, Vec<(u64, usize)>> = BTreeMap::new();
        for (i, (c, (_, v))) in live.iter().zip(&d.live.verdicts).enumerate() {
            match v {
                crate::v05::live::LiveVerdict::Invalid(_) => {}
                crate::v05::live::LiveVerdict::Superseded => {
                    let g = crate::v05::records::OperationHeader::parse(&c.bytes)
                        .map_or(0, |(h, _)| h.clock);
                    superseded.entry(c.path.clone()).or_default().push((g, i));
                }
                _ => keep.push(c.clone()),
            }
        }
        for list in superseded.values_mut() {
            list.sort_by(|a, b| b.cmp(a));
            for (_, i) in list.iter().take(2) {
                keep.push(live[*i].clone());
            }
        }
        keep.sort_by(|a, b| (&a.path, &a.bytes).cmp(&(&b.path, &b.bytes)));
        let mut per: BTreeMap<&str, usize> = BTreeMap::new();
        for c in &keep {
            *per.entry(c.path.as_str()).or_default() += 1;
        }
        require(
            keep.len() <= 16_384
                && per
                    .values()
                    .all(|n| *n <= crate::v05::live::MAX_CANDIDATES_PER_PATH),
            "too many live candidates",
        )?;
        if keep.len() != live.len() {
            live = keep;
            d = build(self, &live)?;
        }
        let (o, r, p) = (
            self.objects.clone(),
            self.records.clone(),
            self.persisted.clone(),
        );
        let c = self.commit(d, o, r, p, now);
        self.live = live;
        Ok(c)
    }
    /// The position of the judgement that stands for `path`: several held byte strings can sit at
    /// one path (a garbage twin beside the real record), and the first that is a record at all
    /// stands for it (the first of all when none is). The held records are sorted by path, so
    /// this is a search and not a pass.
    fn judged_index(&self, path: &str) -> Option<usize> {
        let from = self.records.partition_point(|r| r.path.as_str() < path);
        let mut first = None;
        for (i, r) in self.records.iter().enumerate().skip(from) {
            if r.path != path {
                break;
            }
            let bad = matches!(
                self.d.judgement.records.get(i)?.outcome,
                crate::v05::records::Outcome::Invalid(_)
            );
            if !bad {
                return Some(i);
            }
            first.get_or_insert(i);
        }
        first
    }
    /// The verdict on the held record at `path`, as the §11.5 spelling (`admitted`,
    /// `refused:…`, `held:…`), or `None` when no held record is at that path.
    pub fn record_verdict(&self, path: &str) -> Option<String> {
        let i = self.judged_index(path)?;
        self.d.judgement.records.get(i).map(|j| j.outcome.code())
    }
    /// Whether `bytes` at `path` would be a record of this account (see
    /// [`crate::v05::records`]): not garbage, not another account's, not a bad signature. One
    /// signature check, nothing is held.
    pub fn would_hold(&self, path: &str, bytes: &[u8]) -> bool {
        crate::v05::records::is_record_candidate(
            &self.d.auth,
            &HeldRecord {
                path: path.to_string(),
                bytes: bytes.to_vec(),
            },
        )
    }
    pub(crate) fn knows_record_author(&self, path: &str) -> bool {
        path.split('/')
            .nth(1)
            .is_some_and(|author| self.d.auth.member(author).is_some())
    }
    /// Park a remote record whose shape, account and path were checked by `would_hold`
    /// and whose author is still absent from verified history. Returns whether intake skipped.
    pub(crate) fn wait_for_author(&mut self, record: HeldRecord) -> bool {
        if self.stop_seq().is_some() || !path_in_scope(&self.scope, &record.path) {
            return false;
        }
        self.waiting.push_record(record)
    }
    /// The verdict on exactly these bytes at `path`, when the account holds them: `None` when it
    /// does not hold this byte string there.
    pub fn verdict_of(&self, path: &str, bytes: &[u8]) -> Option<String> {
        let i = self
            .records
            .binary_search_by(|r| (r.path.as_str(), r.bytes.as_slice()).cmp(&(path, bytes)))
            .ok()?;
        self.d.judgement.records.get(i).map(|j| j.outcome.code())
    }
    /// The highest clock of an admitted, authenticated operation in `namespace` (0 if none): a
    /// writer's next clock is one past it (§11.4).
    pub fn highest_admitted_clock(&self, namespace: &str) -> u64 {
        self.d.durable.highest(namespace)
    }
    /// The same by a pass over the judged records: what `verify_derivation` compares the index
    /// with.
    fn scan_highest_admitted_clock(&self, namespace: &str) -> u64 {
        self.d
            .judgement
            .records
            .iter()
            .filter(|j| {
                j.outcome == crate::v05::records::Outcome::Admitted
                    && j.plaintext.is_some()
                    && j.namespace.as_deref() == Some(namespace)
            })
            .map(|j| j.clock)
            .max()
            .unwrap_or(0)
    }
    /// Whether a record is held at `path` (a search: the records are sorted by path).
    pub fn holds_path(&self, path: &str) -> bool {
        let at = self.records.partition_point(|r| r.path.as_str() < path);
        self.records.get(at).is_some_and(|r| r.path == path)
    }
    /// The highest generation among the live candidates held for `author`'s `slot` in
    /// `namespace` that are live records at all (0 if none): a new sample goes above it, so a
    /// writer never reuses a generation an equivocation spoiled.
    pub fn live_generation_floor(&self, author: &str, namespace: &str, slot: &str) -> u64 {
        let path = crate::v05::live::live_path(author, namespace, slot);
        self.d.live_idx.floor(&path)
    }
    /// Whether a live candidate held names this epoch and nonce (a nonce is never used twice
    /// under a key).
    pub(crate) fn live_nonce_used(&self, epoch: u64, nonce: &[u8]) -> bool {
        self.d.live_idx.has_nonce(epoch, nonce)
    }
    /// Whether a header held (a record or a live candidate) uses this namespace, epoch and
    /// nonce.
    pub(crate) fn durable_nonce_used(&self, namespace: &str, epoch: u64, nonce: &[u8]) -> bool {
        self.d
            .windex
            .nonces
            .contains(&(namespace.to_string(), epoch, nonce.to_vec()))
    }
    /// The current live head at `path`, when there is one.
    pub fn live_head_at(&self, path: &str) -> Option<&crate::v05::live::LiveHead> {
        self.d.live.heads.iter().find(|h| h.path == path)
    }
    /// The highest admitted durable clock of `namespace`, from the index the live judgement
    /// reads (it equals [`Account::highest_admitted_clock`]; `verify_derivation` checks that).
    pub(crate) fn durable_clock(&self, namespace: &str) -> u64 {
        self.d.durable.highest(namespace)
    }
    /// What the live judgement would say of `candidate` held with the live candidates now held,
    /// without holding it. `unsigned` skips the signature check (the write side's own header
    /// before the host signed it).
    pub(crate) fn preview_live(
        &self,
        candidate: HeldRecord,
        unsigned: bool,
    ) -> Result<crate::v05::live::LiveVerdict> {
        // The slot's own candidates with this one: no other slot's verdict reads them.
        let from = self
            .live
            .partition_point(|h| h.path.as_str() < candidate.path.as_str());
        let to = from
            + self.live[from..]
                .iter()
                .take_while(|h| h.path == candidate.path)
                .count();
        let mut group: Vec<HeldRecord> = self.live[from..to].to_vec();
        union_records(&mut group, std::slice::from_ref(&candidate));
        let at = group
            .iter()
            .position(|c| c.path == candidate.path && c.bytes == candidate.bytes)
            .ok_or_else(|| crate::v05::malformed("candidate not held"))?;
        let mut cache = self
            .d
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let j = crate::v05::live::judge_group(
            &self.d.auth,
            &self.d.keys,
            &self.d.durable,
            &group,
            unsigned.then_some(at),
            Some(&mut cache),
        );
        Ok(j.verdicts
            .get(at)
            .cloned()
            .unwrap_or(crate::v05::live::LiveVerdict::Invalid("not judged".into())))
    }
    /// The namespace folds, for the engine's sealed checkpoint: what a resumed open reuses
    /// instead of folding every operation again. Crate-private (it holds plaintext state).
    pub(crate) fn export_fold<'a>(&'a self, namespace: &'a str) -> Option<FoldOut<'a>> {
        let f = self.d.folded.get(namespace)?;
        Some(FoldOut {
            namespace,
            print: crate::v05::encoding::hex(&self.d.print),
            state: f.fold.state.checkpoint().ok()?,
            order: &f.fold.order,
            clock: f.fold.clock,
            applied: f.fold.applied,
        })
    }
    /// Take namespace folds back from a checkpoint whose seal verified. They are used only
    /// when the verified standing they were made under (the print) and the operations folded
    /// are exactly those the judgement now yields, as a prefix.
    /// Takes back the folds of a saved state. `saved` is the state's text as the part held it: kept as the fold's
    /// snapshot at its length, so a late record rewinds there and resuming serializes nothing.
    /// Returns the namespaces whose state is not taken, as one its module has outgrown: they fold from their records.
    pub(crate) fn import_folds(&mut self, folds: Vec<FoldBack>) -> Vec<String> {
        let mut refused = Vec::new();
        for FoldBack { snap: s, saved, state, hashes } in folds {
            // Read back as a module's, before the history was known; a namespace whose kinds the history declares
            // folds by those instead.
            let state = match self.d.auth.kinds(&s.namespace) {
                None => state,
                kinds => crate::domain::State::restore(&s.namespace, kinds, self.modules(), text(&saved)),
            };
            let Ok(state) = state else {
                refused.push(s.namespace);
                continue;
            };
            let at = crate::engine::Snapshot {
                position: s.order.len(),
                digest: hashes.last().copied().unwrap_or([0; 32]),
                state: saved,
            };
            let fold = crate::engine::Namespace {
                state,
                order: s.order,
                hashes,
                clock: s.clock,
                checkpoints: vec![at],
                applied: s.applied,
            };
            self.fold_seed.insert(
                s.namespace,
                (
                    s.print,
                    derived::Folded {
                        revision: 0,
                        fold,
                        admitted: s.admitted,
                        keys: Vec::new(),
                    },
                ),
            );
        }
        refused
    }
    /// The record-layer view of the verified history, for the engine (crate-private: it holds
    /// no secret, but the engine must not take verified state from a caller, so it reads this).
    pub(crate) fn record_authority(&self) -> &crate::v05::records::RecordAuthority {
        &self.d.auth
    }

    /// A home can omit losing branches after a verified resolve (§8.6).
    /// Preview only a disputed page, using the same authority as intake.
    pub(crate) fn first_unresolved(
        &self,
        page: &Objects,
        mut missing: impl Iterator<Item = u64>,
    ) -> Result<Option<u64>> {
        check_bounds(&self.objects, &[], page, &[])?;
        let mut combined = self.objects.clone();
        union(&mut combined, page);
        let verdict = crate::v05::history::verify_history(&combined, &self.persisted, self.now_ms);
        let state = intake::verified_state(&verdict)?;
        Ok(missing.find(|seq| !state.resolved_forks().iter().any(|(at, _)| at == seq)))
    }

    /// Refusal handling compares law standing against the prefix the home acknowledged.
    pub(crate) fn authority_prefix(&self, seq: u64) -> Option<crate::v05::history::State> {
        let anchor = crate::v05::encoding::nth(self.branch_digests(), seq)?;
        crate::v05::history::home::verify_branch(
            &self.objects,
            &self.persisted,
            anchor,
            self.now_ms,
        )
        .ok()
        .filter(|state| state.history().last() == Some(anchor))
    }
    /// The epoch keys this account holds, for the engine's blob and live-state work.
    /// Crate-private: nothing outside the crate can read a key through it.
    pub(crate) fn epoch_keys(&self) -> &crate::v05::records::EpochKeys {
        &self.d.keys
    }
    /// The 0.6 session view of the verified history at `at_ms` (§S1, §S2): every member current
    /// at `at_ms` with its session number and `records` entries
    /// ([`SessionAccount::from_history_state`](crate::v06::session::keys::SessionAccount::from_history_state)).
    /// An account whose genesis did not verify has an empty view: nobody is entitled.
    pub fn session_account(&self, at_ms: i64) -> crate::v06::session::keys::SessionAccount {
        match &self.d.verdict.state {
            Some(state) => crate::v06::session::keys::SessionAccount::from_history_state(
                self.id(),
                state,
                at_ms,
            ),
            None => crate::v06::session::keys::SessionAccount::new(self.id().as_str()),
        }
    }
    /// The epoch keys this session holds for `namespace`, as an opaque capability for a 0.6
    /// session endpoint ([`SessionEpochs`](crate::v06::session::codec::SessionEpochs)): a
    /// wiped-on-drop copy from which nothing outside the crate can read a key. Take a new one
    /// after an unlock or a rekey.
    pub fn session_epochs(&self, namespace: &str) -> crate::v06::session::codec::SessionEpochs {
        let account = self.id();
        let mut out = crate::v06::session::codec::SessionEpochs::new(namespace);
        for k in self
            .d
            .keys
            .of_namespace(namespace)
            .filter(|k| k.account() == account)
        {
            out.insert(k.epoch(), k.expose());
        }
        out
    }
    /// Restrict which namespaces this session folds and unlocks (as 0.4's read scope).
    pub fn set_read_scope(&mut self, namespaces: Vec<String>) -> Result<Changes> {
        for n in &namespaces {
            require(
                crate::v05::terms::valid_namespace(n),
                "invalid namespace in the read scope",
            )?;
        }
        // What a reader holds is what it reads: records of a namespace out of the scope are
        // dropped (a header it holds can decide the standing of another namespace's records,
        // through a revoked member's kept walk, so a replica that once read a namespace and one
        // that never did must not differ). Widening the scope reads them again.
        let set: BTreeSet<String> = namespaces.into_iter().collect();
        let new_scope = Some(set.clone());
        let in_scope = |path: &str| path_in_scope(&new_scope, path);
        let kept: Vec<HeldRecord> = self
            .records
            .iter()
            .filter(|r| in_scope(&r.path))
            .cloned()
            .collect();
        let kept_live: Vec<HeldRecord> = self
            .live
            .iter()
            .filter(|r| in_scope(&r.path))
            .cloned()
            .collect();
        let old = self.scope.replace(set);
        let old_records = std::mem::replace(&mut self.records, kept);
        let old_live = std::mem::replace(&mut self.live, kept_live);
        match self.rebuild_in_place() {
            Ok(c) => Ok(c),
            Err(e) => {
                self.scope = old;
                self.records = old_records;
                self.live = old_live;
                Err(e)
            }
        }
    }

    /// Advance the clock. A clock that does not move forward changes nothing. Time decides
    /// what is held, due, expired and suspended, so the account is rebuilt.
    pub fn advance(&mut self, now_ms: i64) -> Result<Changes> {
        self.advance_intake(now_ms).map(|(changes, _)| changes)
    }

    pub(crate) fn advance_intake(&mut self, now_ms: i64) -> Result<(Changes, intake::Intake)> {
        crate::v05::write::check_issued(now_ms)?;
        if now_ms <= self.now_ms {
            return Ok((Changes::default(), intake::Intake::default()));
        }
        // A clock change that leaves the verified history unchanged cannot make waiting
        // objects verifiable. Keep the record layer intact in that common case.
        if let Some(c) = self.retime(now_ms)? {
            return Ok((c, intake::Intake::default()));
        }
        if !self.waiting.is_empty() {
            return self.merge_intake(Incoming::default(), now_ms, false);
        }
        let d = self.candidate(&self.objects, &self.records, &self.persisted, now_ms)?;
        let changes = self.commit(
            d,
            self.objects.clone(),
            self.records.clone(),
            self.persisted.clone(),
            now_ms,
        );
        Ok((changes, intake::Intake::default()))
    }

    /// [`Account::advance`] without rebuilding the record layer, when the history at `now_ms`
    /// leaves what the records were judged against as it was; `None` when it does not.
    fn retime(&mut self, now_ms: i64) -> Result<Option<Changes>> {
        let Some(next) = Derived::retimed(
            &Inputs {
                objects: &self.objects,
                records: &self.records,
                live: &self.live,
                persisted: &self.persisted,
                now_ms,
                seeds: &self.seeds,
                me: &self.me,
                scope: &self.scope,
                fold_seed: &self.fold_seed,
                uncounted: &self.uncounted,
            },
            &self.d,
        ) else {
            return Ok(None);
        };
        let mut changes = self.diff_core(
            next.auth.state(),
            &next.verdict.branch,
            &next.effective,
            &self.objects,
        );
        self.d.verdict = next.verdict;
        self.d.auth = next.auth;
        self.d.effective = next.effective;
        self.d.verified_pending = next.verified_pending;
        self.now_ms = now_ms;
        self.note_pending();
        let now = self.pending_digests();
        changes.pending.gone.retain(|g| !now.contains(g));
        changes.status = Some(self.status());
        Ok(Some(changes))
    }

    /// The verified view calls are evaluated over (§12.3), at the account's clock.
    pub(super) fn call_view(&self) -> Result<AccountView> {
        AccountView::from_history_verifier(&self.d.verdict, &self.d.effective, self.now_ms)
    }

    /// Merge incoming objects at the clock `now_ms` (never backwards). Objects are held as a
    /// set; the verdict is a function of that set. Nothing changes if the merge cannot be
    /// applied (an over-bound set, or a set with no verified genesis).
    ///
    /// Heads are also checked against the held history and this account's high-water marks
    /// (§13.3); a refused head is reported in [`Changes::heads`].
    pub fn merge(&mut self, incoming: Incoming, now_ms: i64) -> Result<Changes> {
        self.merge_intake(incoming, now_ms, false)
            .map(|(changes, _)| changes)
    }

    pub(crate) fn set_waiting_limits(&mut self, limits: WaitingLimits) {
        self.waiting.set_limits(limits);
    }

    pub(crate) fn has_waiting(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// Merge with the intake result needed to index and store promoted objects.
    /// The engine's first read can take records it already held even when stopped.
    pub(crate) fn merge_intake(
        &mut self,
        incoming: Incoming,
        now_ms: i64,
        held: bool,
    ) -> Result<(Changes, intake::Intake)> {
        crate::v05::write::check_issued(now_ms)?;
        let now = now_ms.max(self.now_ms);
        require(incoming.records.len() <= MAX_OBJECTS, "too many objects")?;
        // Another account's genesis is not part of this account's object set.
        let mut incoming = incoming;
        // What is out of the read scope is not held.
        incoming
            .records
            .retain(|r| path_in_scope(&self.scope, &r.path));
        // A stopped reader admits no record that arrives after the stop (§1 "A stop"): the fold as it
        // stood when the stop was verified is what stays readable. Later arrivals are ignored (not
        // held, not deleted from any store). Authority objects are still taken: they can only show
        // the stop again, since the verifier applies nothing after it.
        let was_stopped = !held && self.stop_seq().is_some();
        if was_stopped {
            incoming.records.clear();
        }
        let ours = self.d.verdict.branch.first().cloned();
        let before = incoming.objects.entries.len();
        incoming.objects.entries.retain(|b| {
            let Ok(e) = crate::v05::history::envelope::AuthEnvelope::parse(
                b,
                crate::v05::encoding::bounds::AUTHORITY_BODY,
                crate::v05::encoding::bounds::AUTHORITY_BODY.saturating_mul(2),
                false,
            ) else {
                return true;
            };
            let genesis = e.value.get("seq").and_then(serde_json::Value::as_u64) == Some(1);
            !genesis || Some(&e.digest) == ours.as_ref()
        });
        let foreign = before - incoming.objects.entries.len();
        let mut waiting = self.waiting.clone();
        let screen = intake::Screen {
            held: &self.objects,
            state: (now == self.now_ms).then(|| self.d.auth.state()),
            persisted: &self.persisted,
            now,
            scope: &self.scope,
            take_records: !was_stopped,
            recheck: now != self.now_ms,
        };
        let mut intake = screen.apply(&mut incoming, &mut waiting)?;
        check_bounds(
            &self.objects,
            &self.records,
            &incoming.objects,
            &incoming.records,
        )?;
        let only_records = incoming.objects.entries.is_empty()
            && incoming.objects.pending.is_empty()
            && incoming.objects.heads.is_empty();
        if only_records {
            // New records after nothing else: the derivation is extended, not rebuilt, and no
            // held record or object is copied.
            if let Some(before) = self.extend_records(&mut incoming.records, now) {
                let mut c = self.changes_since(&before);
                c.foreign = foreign;
                self.commit_intake(waiting, &intake);
                return Ok((c, intake));
            }
        }
        let mut objects = self.objects.clone();
        let mut records = self.records.clone();
        union(&mut objects, &incoming.objects);
        union_records(&mut records, &incoming.records);
        // Redundant heads are dropped over the state held before this merge (0.5.7): a head
        // verifiable only with what this merge brings is not settled, so it is kept, and pruned by
        // a later merge.
        // When heads were dropped, the verdict is computed from the retained objects alone, never
        // from a checkpoint folded with the dropped heads, and that state is what is committed.
        let base = if prune_heads(&mut objects, self.d.auth.state(), now) {
            self.persisted.without_checkpoint()
        } else {
            self.persisted.clone()
        };
        let mut d = self.candidate(&objects, &records, &base, now)?;
        // The authority in this merge stops the reader: the records that came with it arrived after
        // the stop was learnt, so they are not admitted either.
        if !held && !was_stopped && d.verdict.stopped.is_some() && !incoming.records.is_empty() {
            records = self.records.clone();
            intake.records.clear();
            d = self.candidate(&objects, &records, &base, now)?;
        }
        if let Some(keep) = without_junk(&records, &d) {
            records = keep;
            d = self.candidate(&objects, &records, &base, now)?;
        }
        let mut persisted = base;
        let mut heads = HeadChanges::default();
        {
            let state = d.auth.state();
            let homes: Vec<(String, Vec<u8>)> = state
                .current_homes()
                .iter()
                .map(|m| (m.request.member_id(), m.request.signing.clone()))
                .collect();
            for h in &incoming.objects.heads {
                let ctx = crate::v05::heads::HeadContext {
                    account: d.auth.account(),
                    history: state.history(),
                    homes: &homes,
                    now_ms: now,
                };
                match persisted.accept_head(h, ctx) {
                    Ok(head) => heads.accepted.push(head.by().to_string()),
                    Err(e) => heads
                        .refused
                        .push((crate::v05::heads::head_by(h).unwrap_or_default(), e.code())),
                }
            }
        }
        heads.accepted.sort();
        heads.accepted.dedup();
        heads.refused.sort();
        heads.refused.dedup();
        let mut c = self.commit(d, objects, records, persisted, now);
        c.heads = heads;
        c.foreign = foreign;
        self.commit_intake(waiting, &intake);
        Ok((c, intake))
    }

    fn commit_intake(&mut self, waiting: intake::Waiting, result: &intake::Intake) {
        self.waiting = waiting;
        let remaining = self
            .waiting
            .object_limit()
            .saturating_sub(self.foreign_records.len());
        self.foreign_records
            .extend(result.foreign_paths.iter().take(remaining).cloned());
    }

    // -----------------------------------------------------------------------------------------
    // Persisted verifier state (§17.2).

    /// The verifier's persisted state (§17.2), protected under the host's 32-byte device-held
    /// `key` and bound to this account and identity, for the host to store atomically.
    /// `nonce_seed` is fresh host entropy for this export. The bytes carry the retained objects
    /// and the head marks; they are a cache, and [`Account::open`] replays without the key.
    /// The account resumes from the checkpoint it made from now on.
    pub fn export_persisted(&mut self, key: &[u8; 32], nonce_seed: [u8; 32]) -> Result<Vec<u8>> {
        let mut p = Persisted::checkpoint_exact(&self.objects, &self.persisted, self.now_ms);
        // A verified stop is persisted as a floor (§1 "A stop"): a relaunch whose store no longer
        // holds the raise stays stopped.
        if let Some(s) = self.stopped() {
            p = p.with_stop_floor(s.seq, s.layout);
        }
        let bytes = stored::protect(
            &p,
            self.d.auth.account().as_str(),
            &self.me,
            key,
            nonce_seed,
        )?;
        self.persisted = p;
        Ok(bytes)
    }
}

/// What the host must sign for the step at `index`, and with which key (a convenience over
/// [`PendingAction::steps`] for hosts that show a list).
pub fn describe_step(step: &SigningStep) -> (String, String, bool) {
    (
        step.path().to_string(),
        step.signer().to_string(),
        step.challenge().is_some(),
    )
}

/// Prepare a membership request (§9.1) for a member who may not hold the account (its side is
/// public values only). See [`crate::v05::write::calls::prepare_request`].
pub fn prepare_request(
    spec: &crate::v05::write::calls::RequestSpec<'_>,
) -> Result<crate::v05::write::calls::PreparedRequest> {
    crate::v05::write::calls::prepare_request(spec)
}

/// A verified request, as an approver sees it before it grants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequest {
    /// The envelope bytes, to hand to [`Account::begin_approve`].
    pub raw: Vec<u8>,
    /// The member ID the grant would create.
    pub member: String,
    /// The label.
    pub label: String,
    /// `device`, `app`, `agent` or `server`.
    pub kind: String,
    /// The terms asked for, as JSON.
    pub terms: serde_json::Value,
}

/// Finish a request: assemble the envelope and parse it as an approver would.
pub fn finish_request(
    prepared: &crate::v05::write::calls::PreparedRequest,
    signature: &SignatureResult,
) -> Result<AccessRequest> {
    let raw = crate::v05::write::calls::finish_request(prepared, signature)?;
    request_info(&raw)
}

/// Parse a request envelope: shape, terms and signature under `member.signing`.
pub fn request_info(raw: &[u8]) -> Result<AccessRequest> {
    let req = crate::v05::members::Request::parse(raw, false)?;
    req.unknown.check()?;
    let body = crate::v05::encoding::strict_parse(&req.body)?;
    Ok(AccessRequest {
        raw: raw.to_vec(),
        member: req.member_id(),
        label: crate::v05::names::shown(&req.label),
        kind: body
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        terms: body.get("terms").cloned().unwrap_or_default(),
    })
}
