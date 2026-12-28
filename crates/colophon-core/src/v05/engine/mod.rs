//! The 0.5 account engine: the counterpart of the 0.4 storage engine
//! (`storage::Engine<S: RecordSource>`). It is what an app's session runs. It reads objects from
//! a host-supplied record source, hands them to the [`Account`] (which verifies them), keeps
//! checkpoints so a restart is cheap, answers views and queries, writes, and exchanges with a
//! home. Sans-IO: the source, the clock, the entropy and the network are the host's.
//!
//! # What the engine is, and is not
//!
//! The engine **holds an [`Account`] and nothing else that is verified**. Every verdict, every
//! folded namespace, every key and every member comes from the account; no function here takes
//! a state, a keyring, terms or a session number from a caller. The engine adds: the path
//! grammar ([`paths`]), reading from the source in bounded, ordered batches, a sealed
//! checkpoint ([`checkpoint`], [`seal`]), the live-state, blob, import and exchange mechanics,
//! and the integrity audit.
//!
//! **Memory.** The account holds the record envelopes it was given and its folds, so the
//! engine reads a record once, in batches of [`EngineOptions::batch`], and does not read a
//! path it holds again; it does not keep every record *out of memory*. An index-only account
//! (envelopes dropped once judged, re-read by path when needed) is not built. What a
//! checkpoint saves on a restart is the cryptography: signature checks and payload
//! decryptions of records whose exact bytes and author key it remembers.
//!
//! **Incremental judgement.** A merge of records that sort after everything held resumes the
//! account's walk from its last state, and a merge of earlier records walks again without
//! repeating any signature check or decryption (`v05::records::JudgeCache`). The result equals
//! a full judgement; `tests/v05_account_engine.rs` shows it over shuffled arrival orders.
pub use crate::engine::{RecordSource, Suspended};
use crate::model::{Denial, LedgerEntry, OperationView, Outcome};
use crate::v05::account::{Account, Changes, Identity, Incoming, ListGroup, Status, SuggestList};
use crate::v05::history::Objects;
use crate::v05::readers;
use crate::v05::records::{HeldRecord, OperationHeader};
use crate::v05::suggest::{self, ChatApp};
use crate::v05::write::SignatureResult;
use crate::v05::{malformed, require, Failure, Reason, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

pub mod batch;
pub mod blobs;
pub mod checkpoint;
pub mod exchange;
pub mod live;
pub mod offer;
pub mod paths;
pub mod seal;
pub mod snapshot;
pub mod stream;

use paths::Kind;

/// Largest authority-side object (an entry, a transition, a receipt, a head) read from a source.
pub const MAX_OBJECT: usize = crate::v05::account::MAX_OBJECT_BYTES;
/// Largest record read from a source.
pub const MAX_RECORD: usize = crate::v05::account::MAX_RECORD_BYTES;
/// Most paths a listing may name.
pub const MAX_LISTING: usize = crate::v05::account::MAX_OBJECTS * 2;

/// Device-local configuration, never protocol metadata.
#[derive(Clone)]
pub struct EngineOptions {
    /// The account this engine is for: its 64-hex ID, taken from enrollment or creation. A
    /// source whose genesis is another's is refused.
    pub account: String,
    /// The host's device-held 32-byte key for sealed state. It never leaves the engine:
    /// `Debug` redacts it and no accessor returns it. Boxed, so that moving the options or the
    /// engine leaves no copy of it behind.
    checkpoint_key: Box<[u8; 32]>,
    /// Namespaces this replica reads. Empty means every namespace.
    pub namespaces: Vec<String>,
    /// Records read and merged per batch (1..=65,536): one judgement per batch.
    pub batch: usize,
    /// Intake bounds for objects waiting for authority or a pending target.
    pub waiting: crate::v05::account::WaitingLimits,
    /// Data modules for this session.
    pub modules: crate::domain::ModuleRegistry,
}
impl EngineOptions {
    /// Options for `account` with the device-held `checkpoint_key` and an empty module registry.
    pub fn new(account: &str, mut checkpoint_key: [u8; 32]) -> Self {
        let options = Self::holding(account, &checkpoint_key);
        checkpoint_key.zeroize();
        options
    }

    /// The same for a key the caller holds in a buffer of its own, which it wipes: no other copy is made on the way.
    pub fn holding(account: &str, checkpoint_key: &[u8; 32]) -> Self {
        let mut held = Box::new([0; 32]);
        held.copy_from_slice(checkpoint_key);
        Self {
            account: account.to_string(),
            checkpoint_key: held,
            namespaces: Vec::new(),
            batch: 16_384,
            waiting: Default::default(),
            modules: crate::domain::ModuleRegistry::default(),
        }
    }

    /// Select the local data modules for an existing account.
    pub fn with_modules(mut self, modules: crate::domain::ModuleRegistry) -> Self {
        self.modules = modules;
        self
    }
}
/// A copy of the device key held on the stack for the length of one call, wiped when it goes
/// out of scope (on every return, errors included).
struct KeyCopy([u8; 32]);
impl Drop for KeyCopy {
    fn drop(&mut self) {
        crate::v05::hpke_wiped::wipe(&mut self.0);
    }
}

impl EngineOptions {
    /// Erase the device key held here.
    fn wipe_key(&mut self) {
        self.checkpoint_key.zeroize();
    }
}
impl Drop for EngineOptions {
    fn drop(&mut self) {
        self.wipe_key();
    }
}
impl std::fmt::Debug for EngineOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "EngineOptions({}, {} namespaces, batch {}, ..)",
            self.account,
            self.namespaces.len(),
            self.batch
        )
    }
}

/// Why this open used or ignored the checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenMode {
    /// No checkpoint was given: everything is verified.
    Cold,
    /// The sealed checkpoint verified and its memo is in use.
    Resumed,
    /// A checkpoint was given and ignored, or a resume disagreed with what it derived;
    /// everything was verified. The reason.
    Invalidated(String),
}

/// Observable engine work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineStats {
    /// Objects read from the source.
    pub records_read: u64,
    /// Local reads that failed, exceeded a bound or changed during exchange, since open.
    pub skipped_reads: u64,
    /// Signatures verified by the account's judgement (cumulative).
    pub signatures_verified: u64,
    /// Payloads decrypted by the account's judgement (cumulative).
    pub payloads_decrypted: u64,
    /// Candidates the latest walk judged.
    pub walked_last: u64,
    /// Operations applied to a namespace fold by the latest build.
    pub folds_applied_last: u64,
    /// Listed paths that were not a path of the store, and were ignored.
    pub ignored_paths: u64,
    /// Immutable paths read and held.
    pub held_paths: usize,
    /// Listed paths not yet read.
    pub unread_paths: usize,
    /// Saved parts the open refused (failed their seal or did not parse): what they covered opens cold.
    pub refused_parts: u64,
}

/// A fault of the record source the host must show: a source gave other bytes at an immutable
/// path whose bytes a checkpoint had verified. A source never changes those bytes
/// (0.3 §7.1: changing bytes at a previously verified immutable path is equivocation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFault {
    /// The immutable path.
    pub path: String,
    /// What happened, in a sentence the host can show.
    pub what: String,
}

/// Bounded history result in protocol order. Reset offsets when the revision changes.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryPage {
    /// Authenticated admitted operations with their payloads.
    pub items: Vec<OperationView>,
    /// Offset for the next page, or none at the end.
    pub next_offset: Option<usize>,
}
/// Progress of the background integrity audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationProgress {
    /// Paths checked in this call (never more than the limit).
    pub checked: usize,
    /// Paths left in this pass; after zero the next call starts a new pass.
    pub remaining: usize,
}

/// Failure to finish a batch of integrity checks.
#[derive(Debug)]
pub enum VerifyBatchError {
    /// Storage refused to attempt a read. The batch can be retried.
    Suspended,
    /// The engine could not perform the audit or found a record no longer verifiable.
    Failed(Failure),
}
impl From<Failure> for VerifyBatchError {
    fn from(error: Failure) -> Self {
        Self::Failed(error)
    }
}
impl std::fmt::Display for VerifyBatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Suspended => f.write_str("storage suspended the audit read"),
            Self::Failed(error) => std::fmt::Display::fmt(error, f),
        }
    }
}
impl std::error::Error for VerifyBatchError {}

/// What the host stores after a write: exact bytes at paths, in order. The account's `finish`
/// ran the verifier over exactly these bytes before the engine returned them.
#[derive(Clone, Debug)]
pub struct Written {
    /// `(path, bytes)` to store, in this order.
    pub stores: Vec<(String, Vec<u8>)>,
    /// What the write changed.
    pub changes: Changes,
    /// The envelope of a link or a call (§12), which is not stored: for the host to use.
    pub artifact: Option<Vec<u8>>,
}

/// The sealed state a host stores between sessions: the account's verifier state, the engine's
/// checkpoint and one sealed part per namespace (its record memo and its fold). All are caches
/// sealed under the device-held key; a part that fails its seal makes that namespace open cold
/// and the open says so.
#[derive(Clone, Debug)]
pub struct Saved {
    /// The account's persisted verifier state (§17.2).
    pub verifier: Vec<u8>,
    /// The engine's checkpoint.
    pub checkpoint: Vec<u8>,
    /// The sealed parts: on a save, only the ones it made; on an open, every part the host holds.
    pub parts: BTreeMap<String, Vec<u8>>,
    /// On a save, the parts from before that this saved state still names: the host keeps those files as they are.
    /// It writes `parts`, then the checkpoint, and only then deletes the files named in neither. Empty on an open.
    pub kept: BTreeSet<String>,
}
impl Saved {
    /// What a host that keeps parts holds after storing `self` over `previous`: the parts `self` keeps, from
    /// `previous`, and the ones it made.
    pub fn over(mut self, previous: &Saved) -> Saved {
        for name in std::mem::take(&mut self.kept) {
            if let Some(bytes) = previous.parts.get(&name) {
                self.parts.entry(name).or_insert_with(|| bytes.clone());
            }
        }
        self
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Have {
    pub sha: [u8; 32],
    pub version: Option<String>,
}

/// What the engine has read and what the host has listed.
#[derive(Default)]
pub(crate) struct Index {
    /// Immutable paths read and held.
    pub have: BTreeMap<String, Have>,
    /// Live paths read: the latest bytes seen for each.
    pub live_have: BTreeMap<String, Have>,
    /// Paths listed and not yet read.
    pub unread: BTreeSet<String>,
    /// Every path the host listed.
    pub listing: BTreeSet<String>,
}

pub(crate) fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
pub(crate) fn hex(b: &[u8]) -> String {
    crate::v05::encoding::hex(b)
}
/// Whether a verdict code (§1 failure codes against §11.5 admission spellings) says the
/// header never became a record: it did not parse, or its signature, account or path is wrong.
pub(crate) fn is_not_a_record(code: &str) -> bool {
    !(code == "admitted"
        || code.starts_with("refused:")
        || code.starts_with("held:")
        || code == "newerFormat")
}
fn unavailable(path: &str, why: impl std::fmt::Display) -> Failure {
    Failure::Unavailable(format!("{path}: {why}"))
}

/// Add `c` to `into`: the engine returns one summary for the batches of one call.
pub(crate) fn absorb(into: &mut Changes, c: Changes) {
    if into.status.is_none() {
        into.authority.seq = c.authority.seq;
    } else {
        into.authority.seq.1 = c.authority.seq.1;
    }
    into.authority.entries.extend(c.authority.entries);
    for (dst, src) in [
        (&mut into.authority.members_added, c.authority.members_added),
        (
            &mut into.authority.members_revoked,
            c.authority.members_revoked,
        ),
        (
            &mut into.authority.controllers_added,
            c.authority.controllers_added,
        ),
        (
            &mut into.authority.controllers_removed,
            c.authority.controllers_removed,
        ),
        (&mut into.pending.added, c.pending.added),
    ] {
        for x in src {
            if !dst.contains(&x) {
                dst.push(x);
            }
        }
    }
    into.authority.vault_changed |= c.authority.vault_changed;
    into.authority.policy_changed |= c.authority.policy_changed;
    into.authority.reorganized |= c.authority.reorganized;
    into.namespaces.extend(c.namespaces);
    into.pending.gone.extend(c.pending.gone);
    into.pending.now = c.pending.now;
    into.heads.accepted.extend(c.heads.accepted);
    into.heads.refused.extend(c.heads.refused);
    into.foreign += c.foreign;
    if c.status.is_some() {
        into.status = c.status;
    }
}

fn read_source<S: RecordSource>(
    source: &S,
    stats: &mut EngineStats,
    path: &str,
    cap: usize,
) -> Result<Vec<u8>> {
    stats.records_read += 1;
    source
        .read(path)
        .map_err(|e| unavailable(path, &e.0))
        .and_then(|bytes| {
            require(bytes.len() <= cap, "an object exceeds its bound")?;
            Ok(bytes)
        })
        .inspect_err(|_| stats.skipped_reads += 1)
}

/// [`read_source`] for several paths in one call to the host, one answer per path in order.
fn read_sources<S: RecordSource>(
    source: &S,
    stats: &mut EngineStats,
    paths: &[String],
    cap: usize,
) -> Vec<Result<Vec<u8>>> {
    if paths.is_empty() {
        return Vec::new();
    }
    let mut got = source.read_many(paths);
    // A host that answers fewer paths than asked failed to read the rest.
    got.resize_with(paths.len(), || {
        Err(crate::Error("the host did not answer this path".into()))
    });
    got.truncate(paths.len());
    paths
        .iter()
        .zip(got)
        .map(|(path, r)| {
            stats.records_read += 1;
            r.map_err(|e| unavailable(path, &e.0))
                .and_then(|bytes| {
                    require(bytes.len() <= cap, "an object exceeds its bound")?;
                    Ok(bytes)
                })
                .inspect_err(|_| stats.skipped_reads += 1)
        })
        .collect()
}

fn in_scope(options: &EngineOptions, ns: &str) -> bool {
    options.namespaces.is_empty() || options.namespaces.iter().any(|n| n == ns)
}

/// Validate and classify a listing; remember it and queue the records and live slots in scope
/// for reading. Returns every listed path's kind.
fn classify_listing(
    options: &EngineOptions,
    ix: &mut Index,
    ignored: &mut u64,
    listing: Vec<String>,
) -> Result<BTreeMap<String, Kind>> {
    require(listing.len() <= MAX_LISTING, "the listing is too long")?;
    // Collected, not inserted one by one: a sorted build of these maps is several times faster at 100,000 paths.
    let kinds: BTreeMap<String, Kind> = listing
        .into_iter()
        .filter_map(|p| {
            let kind = paths::classify(&p);
            if kind.is_none() {
                *ignored += 1;
            }
            kind.map(|k| (p, k))
        })
        .collect();
    let unread = kinds.iter().filter(|(p, k)| match k {
        Kind::Op { namespace, .. } => in_scope(options, namespace) && !ix.have.contains_key(*p),
        Kind::Live { namespace, .. } => {
            in_scope(options, namespace) && !ix.live_have.contains_key(*p)
        }
        _ => false,
    });
    let mut unread: BTreeSet<String> = unread.map(|(p, _)| p.clone()).collect();
    ix.unread.append(&mut unread);
    ix.listing = kinds.keys().cloned().collect();
    Ok(kinds)
}

fn is_authority_side(k: &Kind) -> bool {
    matches!(
        k,
        Kind::Authority(_) | Kind::Pending | Kind::Receipt | Kind::Head
    )
}

fn hold_object(
    ix: &mut Index,
    objects: &mut Objects,
    kind: &Kind,
    path: &str,
    bytes: Vec<u8>,
    version: Option<String>,
) {
    if matches!(kind, Kind::Pending | Kind::Receipt)
        && exchange::verified_pending_path(&bytes).as_deref() != Some(path)
    {
        return;
    }
    ix.have.insert(
        path.to_string(),
        Have {
            sha: sha(&bytes),
            version,
        },
    );
    match kind {
        Kind::Authority(_) => objects.entries.push(bytes),
        Kind::Pending | Kind::Receipt => objects.pending.push(bytes),
        Kind::Head => objects.heads.push(bytes),
        _ => {}
    }
}

/// The account engine over a record source `S`.
pub struct Engine<S: RecordSource> {
    pub(crate) source: S,
    pub(crate) account: Account,
    pub(crate) options: EngineOptions,
    me: Identity,
    mode: OpenMode,
    pub(crate) ix: Index,
    /// Paths a checkpoint covered that the listing no longer names.
    missing: BTreeSet<String>,
    /// The restored checkpoint's index, until the records it covers are read.
    restored: BTreeMap<String, checkpoint::IndexEntry>,
    /// True during [`Engine::load`], the first read of what the device already holds: a stopped
    /// account takes those records (what the saved state covered, or everything on a cold open with
    /// no saved state); later arrivals are ignored (§1 "A stop").
    loading: bool,
    restored_revisions: Option<BTreeMap<String, u64>>,
    /// Per live path `(generation, body digest)`: the highest seen.
    pub(crate) live_witness: BTreeMap<String, (u64, String)>,
    /// Live candidates refused for being below their witness: `(path, generation)`.
    pub(crate) stale_live: Vec<(String, u64)>,
    pub(crate) stats: EngineStats,
    /// Covered paths the open judged again because their bytes changed.
    rejudged: Vec<String>,
    /// Faults of the source the host must show (see [`SourceFault`]).
    source_faults: Vec<SourceFault>,
    /// Paths whose bytes a home should be asked for again: a source changed their bytes. A
    /// pass pulls such a path from any home that lists it, even when the home's digest is the
    /// one we last held.
    pub(crate) repull: BTreeSet<String>,
    ready: bool,
    locked: bool,
    /// Source versions the host gave for this refresh in one batch.
    version_hint: BTreeMap<String, Option<String>>,
    failure: Option<Failure>,
    verify_cursor: usize,
    pub(crate) exchange: exchange::State,
    /// The sealed memo chunks of the saved state, by namespace, and the records each covers: a save seals only what
    /// arrived since (see [`snapshot`]).
    chunks: BTreeMap<String, Vec<SavedChunk>>,
    /// The sealed fold of each namespace in the saved state, with where it stands.
    fold_parts: BTreeMap<String, SavedFold>,
    /// Record memo chunks whose seals opened, decoded at `load` (the first rows need only the folds).
    memo_pending: Vec<PendingChunk>,
    /// Namespaces whose saved fold stands for exactly what the listing holds (see `checkpoint::Cover`).
    early: BTreeSet<String>,
    /// The keys are open and the load waits ([`Engine::unlock_epochs_before_load`]): the first call that needs the
    /// records runs it ([`Engine::ensure_loaded`]).
    load_deferred: bool,
    /// What a load run on demand changed, for the host to take ([`Engine::take_load_changes`]).
    load_changes: Option<Changes>,
}

/// One sealed memo chunk the saved state holds.
#[derive(Clone)]
struct SavedChunk {
    name: String,
    /// The seal's tag of the bytes the host keeps (the engine does not hold them).
    tag: [u8; 16],
    covers: BTreeMap<String, [u8; 32]>,
}
/// One sealed fold the saved state holds: the print it was made under, how many operations it folded and the
/// rolling hash of those (the fold's own prefix hash), so a save knows whether it is still a prefix of the fold.
#[derive(Clone)]
struct SavedFold {
    name: String,
    /// The seal's tag of the bytes the host keeps.
    tag: [u8; 16],
    print: String,
    len: usize,
    prefix: [u8; 32],
}
/// The saved folds a fast open may answer from, apart from the engine: a host keeps it outside the engine's lock so
/// the first screen never waits on a load or an exchange, and drops it once the engine has loaded. It answers the
/// same as [`Engine::query_saved`] for the namespaces it holds, at the moment it was made.
pub struct SavedReader {
    folds: BTreeMap<String, crate::engine::Namespace>,
}
impl SavedReader {
    /// A domain query over the saved fold of `namespace`, or `None` when this reader does not hold it.
    pub fn query(
        &self,
        namespace: &str,
        name: &str,
        args: &Value,
    ) -> Option<Result<Outcome<Value>>> {
        let fold = self.folds.get(namespace)?;
        if !args.is_object() {
            return Some(Err(malformed("query arguments must be an object")));
        }
        Some(match fold.query(name, args) {
            Ok(v) => Ok(Outcome::success(v)),
            Err(e) => Err(malformed(e.to_string())),
        })
    }
    /// The namespaces it answers for.
    pub fn namespaces(&self) -> Vec<String> {
        self.folds.keys().cloned().collect()
    }
}

/// A record memo chunk the checkpoint names, still sealed: `load` opens its seal and decodes it. The first rows need
/// none of it, and at 40,000 episodes it is most of the saved state.
struct PendingChunk {
    namespace: String,
    name: String,
    tag: [u8; 16],
    sealed: Vec<u8>,
}
/// A fold part: the fold and the prefix hash of the operations it folded.
#[derive(Deserialize)]
struct FoldPart {
    fold: crate::v05::account::FoldSnapshot,
    prefix: String,
}
/// A [`FoldPart`] as a save writes it.
#[derive(Serialize)]
struct FoldPartOut<'a> {
    fold: crate::v05::account::FoldOut<'a>,
    prefix: String,
}
impl FoldPartOut<'_> {
    fn text(&self) -> Result<Vec<u8>> {
        let mut text = serde_json::to_vec(self).map_err(|e| malformed(e.to_string()))?;
        text.reserve_exact(1 + self.fold.state.len());
        text.push(b'\n');
        text.extend_from_slice(self.fold.state.as_bytes());
        Ok(text)
    }
}
impl FoldPart {
    /// The part, and its state's own bytes: those are where a late record rewinds to, copied as they are and never
    /// serialized again. The part's own JSON is the first line, the state is the rest ([`FoldPartOut::text`]).
    fn parse(plain: &[u8]) -> Option<(Self, std::sync::Arc<[u8]>)> {
        let end = plain.iter().position(|b| *b == b'\n')?;
        Some((serde_json::from_slice(&plain[..end]).ok()?, plain[end + 1..].into()))
    }
}
/// What a saved state held, read back before anything checks it against the folder or the history.
struct ReadBack {
    mode: OpenMode,
    body: Option<checkpoint::Body>,
    /// What this device saw of each live slot, from a header of another format: that is no fold, so a file that went
    /// back is still noticed.
    witnessed: BTreeMap<String, (u64, String)>,
    folds: Vec<crate::v05::account::FoldBack>,
    fold_parts: BTreeMap<String, SavedFold>,
    memo_pending: Vec<PendingChunk>,
    bad_parts: Vec<String>,
}
impl Default for ReadBack {
    fn default() -> Self {
        Self {
            mode: OpenMode::Cold,
            body: None,
            witnessed: BTreeMap::new(),
            folds: Vec::new(),
            fold_parts: BTreeMap::new(),
            memo_pending: Vec::new(),
            bad_parts: Vec::new(),
        }
    }
}
impl ReadBack {
    fn new(
        checkpoint: &[u8],
        mut parts: BTreeMap<String, Vec<u8>>,
        options: &EngineOptions,
        me: &Identity,
        scope: &[String],
        key: &[u8; 32],
    ) -> Self {
        let mut out = Self::default();
        let b = match seal::open(checkpoint, &options.account, me, scope, key)
            .and_then(|plain| serde_json::from_slice::<checkpoint::Body>(&plain).ok())
        {
            Some(b) if b.format == checkpoint::FORMAT => b,
            Some(b) => {
                out.mode = OpenMode::Invalidated("the checkpoint is of an unknown format".into());
                out.witnessed = b.live_witness;
                return out;
            }
            None => {
                out.mode = OpenMode::Invalidated(
                    "the checkpoint failed its seal or names another account or identity".into(),
                );
                return out;
            }
        };
        out.mode = OpenMode::Resumed;
        // Only the parts the header names, each exactly as it was sealed: a file missing, changed or left
        // over from another saved state opens what it covered cold, once (the next save writes it again).
        for name in b.parts.keys().filter(|n| !parts.contains_key(*n)) {
            out.bad_parts.push(name.clone());
        }
        for (name, bytes) in std::mem::take(&mut parts) {
            let Some(want) = b.parts.get(&name) else { continue };
            if !out.part(&name, bytes, want, options, me, scope, key) {
                out.bad_parts.push(name);
            }
        }
        out.body = Some(b);
        out
    }

    /// Reads one named part back. False when it can't be used.
    #[allow(clippy::too_many_arguments)]
    fn part(
        &mut self,
        name: &str,
        bytes: Vec<u8>,
        want: &str,
        options: &EngineOptions,
        me: &Identity,
        scope: &[String],
        key: &[u8; 32],
    ) -> bool {
        // The tag names this sealing exactly (the seal's open below checks it is genuine): no hash
        // over the part's bytes.
        let tag = seal::tag(&bytes);
        if hex(&tag) != want {
            return false;
        }
        let Some((ns, chunk)) = snapshot::parse_part(name) else { return false };
        if chunk {
            // The memo is keyed by the exact bytes and the author's key, never by a provider's token: the same bytes
            // judge the same however a medium stores them (a record moved into a pack keeps its memo).
            // Records are not needed for the first rows: `load` opens the seal and decodes the chunk.
            self.memo_pending.push(PendingChunk {
                namespace: ns.to_string(),
                name: name.to_string(),
                tag,
                sealed: bytes,
            });
            return true;
        }
        let Some(plain) = seal::open(&bytes, &options.account, me, &part_scope(scope, name), key) else {
            return false;
        };
        let Some((part, state)) = FoldPart::parse(&plain).filter(|(p, _)| p.fold.namespace == ns) else {
            return false;
        };
        if let Some(prefix) = unhex32(&part.prefix) {
            self.fold_parts.insert(
                ns.to_string(),
                SavedFold {
                    name: name.to_string(),
                    tag,
                    print: part.fold.print.clone(),
                    len: part.fold.order.len(),
                    prefix,
                },
            );
        }
        self.folds.push(crate::v05::account::FoldBack::new(part.fold, state, &options.modules));
        true
    }
}

/// Runs `a` on a thread of its own while this one runs `b`, and gives both answers. One after the other where there
/// are no threads.
#[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
pub(crate) fn both<A: Send, B>(a: impl FnOnce() -> A + Send, b: impl FnOnce() -> B) -> (A, B) {
    std::thread::scope(|scope| {
        let a = scope.spawn(a);
        let b = b();
        (a.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)), b)
    })
}
#[cfg(not(all(feature = "parallel", not(target_arch = "wasm32"))))]
pub(crate) fn both<A, B>(a: impl FnOnce() -> A, b: impl FnOnce() -> B) -> (A, B) {
    (a(), b())
}

/// The scope a saved part is sealed for: the engine's, and the part's own name.
fn part_scope(scope: &[String], name: &str) -> Vec<String> {
    let mut ps = scope.to_vec();
    ps.push(format!("part:{name}"));
    ps
}

impl<S: RecordSource> std::fmt::Debug for Engine<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Engine({:?}, {} paths held, ready {})",
            self.account,
            self.ix.have.len(),
            self.ready
        )
    }
}

impl<S: RecordSource> Engine<S> {
    /// Open an engine over a coherent host `listing` of the source's paths.
    ///
    /// It reads the authority-side objects first (entries, transitions, vetoes, receipts,
    /// heads), opens the account over them, and checks the account is
    /// `options.account`. It reads **no record** yet: records are read after the host has
    /// unlocked ([`Engine::finish_unlock_slot`], [`Engine::finish_unlock_epochs`], or
    /// [`Engine::load`]), so a session never judges its history once before unlock and again
    /// after (0.3 §7.1).
    ///
    /// `saved` is what [`Engine::save`] returned. A sealed state that fails its tag, is of an
    /// unknown format, or names another account or identity is ignored and the engine opens
    /// cold: a checkpoint is a cache and never state taken on bare bytes.
    pub fn open(
        source: S,
        listing: Vec<String>,
        me: Identity,
        options: EngineOptions,
        saved: Option<&Saved>,
        now_ms: i64,
    ) -> Result<Self> {
        Self::open_owned(source, listing, me, options, saved.cloned(), now_ms)
    }

    /// [`Engine::open`] for a host that hands its saved state over: nothing of it is copied.
    pub fn open_owned(
        source: S,
        listing: Vec<String>,
        me: Identity,
        options: EngineOptions,
        mut saved: Option<Saved>,
        now_ms: i64,
    ) -> Result<Self> {
        require(
            crate::v05::encoding::is_lower_hex(&options.account, 64),
            "the account ID is 64 lowercase hex",
        )?;
        require((1..=65_536).contains(&options.batch), "batch is 1 to 65536")?;
        for n in &options.namespaces {
            require(
                crate::v05::terms::valid_namespace(n),
                "invalid namespace in the read scope",
            )?;
        }
        let mut ix = Index::default();
        let mut stats = EngineStats::default();
        let key = KeyCopy(*options.checkpoint_key);
        let mut scope = options.namespaces.clone();
        scope.sort();
        scope.dedup();
        let (verifier, sealed) = match saved.take() {
            Some(s) => (Some(s.verifier), Some((s.checkpoint, s.parts))),
            None => (None, None),
        };
        // Reading the saved state back needs neither the folder nor the history, and is most of an open's work.
        let (read_back, opened) = both(
            || sealed.map(|(checkpoint, parts)| ReadBack::new(&checkpoint, parts, &options, &me, &scope, &key.0)),
            || -> Result<_> {
                let kinds = classify_listing(&options, &mut ix, &mut stats.ignored_paths, listing)?;
                let mut objects = Objects::default();
                let authority: Vec<_> = kinds.iter().filter(|(_, k)| is_authority_side(k)).collect();
                let wanted: Vec<String> = authority.iter().map(|(p, _)| (*p).clone()).collect();
                let read = read_sources(&source, &mut stats, &wanted, MAX_OBJECT);
                for ((p, k), bytes) in authority.into_iter().zip(read) {
                    let Ok(bytes) = bytes else {
                        // Unreadable now; `refresh` tries again.
                        continue;
                    };
                    let version = if is_replaceable(p) { source.content_version(p).unwrap_or(None) } else { None };
                    hold_object(&mut ix, &mut objects, k, p, bytes, version);
                }
                let heads = objects.heads.clone();
                let mut account = Account::open_configured(
                    objects,
                    Vec::new(),
                    verifier.as_ref().map(|v| (v.as_slice(), &key.0)),
                    me.clone(),
                    now_ms,
                    options.waiting,
                    &options.modules,
                )?;
                // What another engine on these files took back, or heard that the home has after all.
                for had in account.had_after_all(&heads) {
                    account.note_late(&had, false)?;
                }
                for late in account.proven_late(&heads, true) {
                    account.note_late(&late, true)?;
                }
                account.begin_recorded(&heads);
                let held_receipts: BTreeSet<_> = account
                    .objects()
                    .pending
                    .iter()
                    .filter_map(|bytes| {
                        let path = exchange::checked_receipt_path(bytes)?;
                        Some((path, sha(bytes)))
                    })
                    .collect();
                ix.have.retain(|path, have| {
                    !matches!(kinds.get(path), Some(Kind::Receipt))
                        || held_receipts.contains(&(path.clone(), have.sha))
                });
                require(
                    account.id().as_str() == options.account,
                    "the source holds another account",
                )?;
                if !options.namespaces.is_empty() {
                    account.set_read_scope(options.namespaces.clone())?;
                }
                let listed = verifier.is_some().then(|| op_digests(kinds.iter()));
                Ok((account, listed.unwrap_or_default()))
            },
        );
        let (mut account, listed) = opened?;
        let ReadBack { mut mode, body, witnessed, folds, mut fold_parts, mut memo_pending, mut bad_parts } =
            read_back.unwrap_or_default();
        let mut restored = BTreeMap::new();
        let mut restored_revisions = None;
        let mut live_witness = witnessed;
        let mut saved_exchange = BTreeMap::new();
        let mut picked = BTreeSet::new();
        let mut intake_dependencies_changed = None;
        let chunks: BTreeMap<String, Vec<SavedChunk>> = BTreeMap::new();
        let mut early: BTreeSet<String> = BTreeSet::new();
        if let Some(b) = body {
            intake_dependencies_changed = b
                .intake_pending_count
                .map(|count| account.head() != b.head || account.objects().pending.len() > count);
            restored = b.index.into_iter().map(|i| (i.path.clone(), i)).collect();
            // Saved under a history that lost to another device's entry: what it opened and folded may be of keys that
            // are no longer the library's, so none of what was read back of it is used.
            let at = usize::try_from(b.head.0).ok().and_then(|seq| seq.checked_sub(1));
            let stands = at.and_then(|at| account.branch_digests().get(at)) == Some(&b.head.1);
            if stands {
                account.leave_uncounted(b.uncounted)?;
                // Its part is not the one to keep: the next save seals what is folded now in its place.
                for refused in account.import_folds(folds) {
                    fold_parts.remove(&refused);
                }
            } else {
                mode = OpenMode::Invalidated("another device's change stands, so records open cold".into());
                fold_parts.clear();
                memo_pending.clear();
                bad_parts.clear();
            }
            // A saved fold answers before the load only when the listing holds exactly the operations it stood for
            // and the part is as long as the fold was: otherwise the folder holds what it never folded.
            for (ns, cover) in &b.covered {
                if listed.get(ns).cloned().unwrap_or_else(no_ops_digest) == cover.ops
                    && fold_parts.get(ns).is_some_and(|f| f.len == cover.fold_len)
                {
                    early.insert(ns.clone());
                }
            }
            restored_revisions = Some(b.revisions);
            live_witness = b.live_witness;
            saved_exchange = b.exchange;
            picked = b.picked;
        }
        stats.refused_parts = bad_parts.len() as u64;
        if !bad_parts.is_empty() {
            mode = OpenMode::Invalidated(format!(
                "saved part(s) failed their seal and open cold: {}",
                bad_parts.join(", ")
            ));
        }
        // What the checkpoint covered and the listing no longer names is unavailable, not
        // gone (0.3 §7.1).
        let missing: BTreeSet<String> = restored
            .keys()
            .filter(|p| !ix.listing.contains(*p))
            .cloned()
            .collect();
        let mut e = Self {
            source,
            account,
            options,
            me,
            mode,
            ix,
            missing,
            restored,
            restored_revisions,
            loading: false,
            live_witness,
            stale_live: Vec::new(),
            stats,
            rejudged: Vec::new(),
            source_faults: Vec::new(),
            repull: BTreeSet::new(),
            ready: false,
            locked: false,
            version_hint: BTreeMap::new(),
            failure: None,
            verify_cursor: 0,
            exchange: exchange::State::default(),
            chunks,
            fold_parts,
            memo_pending,
            early,
            load_deferred: false,
            load_changes: None,
        };
        let verified = e.account.head().0;
        e.exchange.import(saved_exchange, verified);
        e.exchange.picked = picked;
        if let Some(changed) = intake_dependencies_changed {
            e.resume_intake(changed);
        }
        e.refresh_stats();
        Ok(e)
    }

    /// Open an engine over the stores a creation returned, keeping the created account's
    /// unlocked state (its seed and epoch keys), so the session that created the account is
    /// unlocked at once and a passkey owner is asked once at first run. The host has stored
    /// [`Account`]'s objects and records first and lists them: the engine opens over that listing
    /// as [`Engine::open`] does (cold), checks that what it read is exactly what the creation
    /// made (the same identity, account, verified head and object set; else `malformed` and
    /// nothing is kept), then takes the created account in place of the one it opened and loads
    /// the records. A creation is not a sealed state, so there is nothing to resume.
    pub fn open_created(
        source: S,
        listing: Vec<String>,
        created: Account,
        mut options: EngineOptions,
        now_ms: i64,
    ) -> Result<Self> {
        options.modules = created.modules().clone();
        let me = created.identity().clone();
        let mut e = Self::open(source, listing, me, options, None, now_ms)?;
        let same_set = |a: &Objects, b: &Objects| {
            let sorted = |v: &[Vec<u8>]| {
                let mut v = v.to_vec();
                v.sort();
                v.dedup();
                v
            };
            sorted(&a.entries) == sorted(&b.entries) && sorted(&a.pending) == sorted(&b.pending)
        };
        require(
            created.id() == e.account.id()
                && created.head() == e.account.head()
                && same_set(created.objects(), e.account.objects()),
            "the source does not hold exactly what the creation made",
        )?;
        let mut created = created;
        created.set_waiting_limits(e.options.waiting);
        created.advance(now_ms)?;
        if !e.options.namespaces.is_empty() {
            created.set_read_scope(e.options.namespaces.clone())?;
        }
        e.account = created;
        e.load()?;
        Ok(e)
    }

    fn scope(&self) -> Vec<String> {
        let mut s = self.options.namespaces.clone();
        s.sort();
        s.dedup();
        s
    }

    fn refresh_stats(&mut self) {
        let w = self.account.work();
        self.stats.signatures_verified = w.total.signatures;
        self.stats.payloads_decrypted = w.total.opened;
        self.stats.walked_last = w.last.walked;
        self.stats.folds_applied_last = w.fold_applied;
        self.stats.held_paths = self.ix.have.len();
        self.stats.unread_paths = self.ix.unread.len();
    }

    /// False once the engine refused for good (an inconsistent source or home): it answers nothing more.
    pub fn is_usable(&self) -> bool {
        self.failure.is_none()
    }
    pub(crate) fn check_usable(&self) -> Result<()> {
        match &self.failure {
            Some(f) => Err(f.clone()),
            None => Ok(()),
        }
    }
    pub(crate) fn check_ready(&self) -> Result<()> {
        self.check_usable()?;
        require(
            self.ready,
            "the engine has not loaded its records: unlock, then call load",
        )
    }
    pub(crate) fn poison(&mut self, f: Failure) -> Failure {
        self.failure = Some(f.clone());
        f
    }

    // -----------------------------------------------------------------------------------------
    // Reading from the source.

    /// Read every listed record and live slot in scope, in batches, and merge them. The
    /// `finish_unlock_*` methods call it; a host with nothing to unlock calls it directly.
    /// Idempotent.
    pub fn load(&mut self) -> Result<Changes> {
        self.check_usable()?;
        require(!self.locked, "the engine is locked: open a new one")?;
        self.absorb_memo();
        let paths: Vec<String> = self.ix.unread.iter().cloned().collect();
        let mut c = {
            self.loading = true;
            let c = self.ingest(paths);
            self.loading = false;
            c?
        };
        self.ready = true;
        self.settle_uncounted(&mut c)?;
        self.account.drop_fold_seed();
        if let Some(was) = self.restored_revisions.take() {
            // A resume must agree with a cold open: when the records read are exactly the
            // ones the checkpoint covered, the revisions it recorded are the ones derived now.
            let ops =
                |m: &mut dyn Iterator<Item = (&String, [u8; 32])>| -> BTreeMap<String, [u8; 32]> {
                    m.filter(|(p, _)| matches!(paths::classify(p), Some(Kind::Op { .. })))
                        .map(|(p, h)| (p.clone(), h))
                        .collect()
                };
            let then = ops(&mut self.restored.iter().map(|(p, e)| (p, sha_of(e))));
            let now = ops(&mut self.ix.have.iter().map(|(p, h)| (p, h.sha)));
            if then == now {
                for (ns, rev) in was {
                    if self.account.is_namespace_open(&ns) && self.account.revision(&ns) != rev {
                        self.mode = OpenMode::Invalidated(format!(
                            "namespace {ns} derived revision {} but the checkpoint recorded {rev}",
                            self.account.revision(&ns)
                        ));
                    }
                }
            }
        }
        // A checkpoint covers a path only for the exact bytes it saw. Where the bytes now at a
        // covered path are other bytes, the memo did not apply (it is keyed by the exact
        // bytes), the path was judged again, and the open says so instead of claiming a clean
        // resume (0.3 §7.1). A home's head is written anew whenever the home has more, and judged by its signature.
        let mut changed: Vec<String> = self
            .restored
            .iter()
            .filter(|(p, e)| !p.starts_with("heads/") && self.ix.have.get(*p).is_some_and(|h| h.sha != sha_of(e)))
            .map(|(p, _)| p.clone())
            .collect();
        changed.sort();
        if !changed.is_empty() {
            self.mode = OpenMode::Invalidated(format!(
                "{} covered path(s) hold other bytes than the checkpoint saw and were judged again: {}",
                changed.len(),
                changed.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
            ));
            // Show it, and fetch the verified bytes again from a home: a source must never
            // change them.
            self.source_faults = changed
                .iter()
                .map(|p| SourceFault {
                    path: p.clone(),
                    what: "a source changed the bytes of a path it had given and a checkpoint had verified"
                        .into(),
                })
                .collect();
            self.repull.extend(changed.iter().cloned());
            self.rejudged = changed;
        }
        self.restored.clear();
        self.account.checkpoint_verifier();
        Ok(c)
    }

    /// Take what is new from the source after the host's coherent `listing`: read the paths
    /// not read yet, merge them through the account and return what changed. A path read before
    /// whose provider version changed is read again; different bytes at an immutable path are
    /// equivocation and the engine fails closed (sticky: open a fresh engine after the host
    /// has looked).
    pub fn refresh(&mut self, listing: Vec<String>) -> Result<Changes> {
        self.check_usable()?;
        let kinds = classify_listing(
            &self.options,
            &mut self.ix,
            &mut self.stats.ignored_paths,
            listing,
        )?;
        let mut todo: Vec<String> = Vec::new();
        for (p, k) in &kinds {
            let now = || self.version_of(p);
            match k {
                Kind::Live { namespace, .. } if in_scope(&self.options, namespace) => {
                    let was = self.ix.live_have.get(p);
                    if self.ix.unread.contains(p)
                        || was.is_none_or(|h| h.version != now() || h.version.is_none())
                    {
                        todo.push(p.clone());
                    }
                }
                Kind::Live { .. } | Kind::Blob(_) | Kind::History | Kind::Request => {}
                // An immutable path is read once: its bytes never change (other bytes there are equivocation, which
                // the rolling audit finds), so a provider's token says nothing about it and is not asked for. A record
                // moved between files by its medium (packed) is not read again.
                Kind::Op { namespace, .. } => {
                    if in_scope(&self.options, namespace) && self.ix.unread.contains(p) {
                        todo.push(p.clone());
                    }
                }
                Kind::Head => {
                    let new = !self.ix.have.contains_key(p);
                    let changed = self.ix.have.get(p).is_some_and(|h| {
                        let n = now();
                        n.is_some() && n != h.version
                    });
                    // With no version to go by, its bytes say it: another engine on these files writes it too.
                    let other = || {
                        now().is_none()
                            && self.source.read(p).is_ok_and(|bytes| self.ix.have.get(p).is_none_or(|h| h.sha != sha(&bytes)))
                    };
                    if new || changed || self.ix.unread.contains(p) || other() {
                        todo.push(p.clone());
                    }
                }
                _ => {
                    if !self.ix.have.contains_key(p) || self.ix.unread.contains(p) {
                        todo.push(p.clone());
                    }
                }
            }
        }
        self.missing = self
            .ix
            .have
            .keys()
            .filter(|p| !self.ix.listing.contains(*p))
            .cloned()
            .collect();
        let mut changes = self.ingest(todo)?;
        self.settle_uncounted(&mut changes)?;
        Ok(changes)
    }

    /// The paths whose provider versions a [`Engine::refresh_batched`] wants: every path held or
    /// listed that a refresh compares. The host asks its provider for all of them in one call.
    pub fn version_paths(&self, listing: &[String]) -> Vec<String> {
        // Only replaceable paths (live slots and head marks) are compared by version.
        self.ix
            .have
            .keys()
            .chain(self.ix.live_have.keys())
            .chain(listing.iter())
            .filter(|p| crate::v05::engine::is_replaceable(p))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// [`Engine::refresh`] with the provider versions of the paths the host asked for in one
    /// batch ([`Engine::version_paths`]), not one source call per record. A path missing from
    /// `versions` is asked of the source as before.
    pub fn refresh_batched(
        &mut self,
        listing: Vec<String>,
        versions: BTreeMap<String, Option<String>>,
    ) -> Result<Changes> {
        self.version_hint = versions;
        let r = self.refresh(listing);
        self.version_hint = BTreeMap::new();
        r
    }

    fn version_of(&self, path: &str) -> Option<String> {
        // An immutable path's version is never compared: the source is not asked (one host call per record).
        if !is_replaceable(path) {
            return None;
        }
        match self.version_hint.get(path) {
            Some(v) => v.clone(),
            None => self.source.content_version(path).unwrap_or(None),
        }
    }

    /// Read exactly `paths` (the host says they changed) and merge them. The paths join the
    /// listing.
    pub fn apply_paths(&mut self, paths: Vec<String>) -> Result<Changes> {
        self.check_usable()?;
        require(paths.len() <= MAX_LISTING, "too many paths")?;
        for p in &paths {
            if paths::classify(p).is_some() {
                self.ix.listing.insert(p.clone());
            }
        }
        self.ingest(paths)
    }

    /// The common path of `load`, `refresh` and `apply_paths`.
    fn ingest(&mut self, wanted: Vec<String>) -> Result<Changes> {
        let mut objects = Objects::default();
        let mut reads = BTreeMap::new();
        let mut records: Vec<((u64, String, String), String)> = Vec::new();
        let mut live: Vec<String> = Vec::new();
        let mut seen = BTreeSet::new();
        for p in wanted {
            if !seen.insert(p.clone()) {
                continue;
            }
            let Some(kind) = paths::classify(&p) else {
                self.stats.ignored_paths += 1;
                continue;
            };
            match kind {
                Kind::Authority(_) | Kind::Pending | Kind::Receipt | Kind::Head => {
                    let Ok(bytes) = read_source(&self.source, &mut self.stats, &p, MAX_OBJECT)
                    else {
                        continue;
                    };
                    let version = self.version_of(&p);
                    if matches!(kind, Kind::Receipt) {
                        if exchange::checked_receipt_path(&bytes).as_deref() == Some(&p) {
                            reads.insert(
                                p.clone(),
                                Have {
                                    sha: sha(&bytes),
                                    version,
                                },
                            );
                            objects.pending.push(bytes);
                        }
                    } else {
                        hold_object(&mut self.ix, &mut objects, &kind, &p, bytes, version);
                    }
                    self.ix.unread.remove(&p);
                }
                Kind::Op {
                    namespace,
                    author,
                    clock,
                    id,
                } => {
                    if in_scope(&self.options, &namespace) {
                        records.push(((clock, author, id), p));
                    }
                }
                Kind::Live { namespace, .. } => {
                    if in_scope(&self.options, &namespace) {
                        live.push(p);
                    }
                }
                Kind::History | Kind::Blob(_) | Kind::Request => {
                    self.ix.unread.remove(&p);
                }
            }
        }
        records.sort();
        let now = self.account.now_ms();
        let mut total = Changes::default();
        let mut heads = objects.heads.clone();
        let mut first = Some(objects);
        // A resumed open merges what its saved state covers at once: in batches, each batch would fold its namespace
        // again from nothing until the saved fold is a prefix of what is held (a whole fold per batch).
        let batch = if self.loading && !self.restored.is_empty() {
            records.len().max(1)
        } else {
            self.options.batch.max(1)
        };
        let mut chunks = records.chunks(batch);
        loop {
            let mut incoming = Incoming {
                objects: first.take().unwrap_or_default(),
                records: Vec::new(),
            };
            let chunk = chunks.next();
            if let Some(chunk) = chunk {
                let wanted: Vec<String> = chunk.iter().map(|(_, p)| p.clone()).collect();
                let read = read_sources(&self.source, &mut self.stats, &wanted, MAX_RECORD);
                for ((_, p), bytes) in chunk.iter().zip(read) {
                    let Ok(bytes) = bytes else {
                        continue;
                    };
                    let version = self.version_of(p);
                    let digest = sha(&bytes);
                    if self.ix.have.get(p).is_some_and(|h| h.sha != digest) {
                        // Different bytes where a record was verified are equivocation
                        // (0.3 §7.1). Bytes that were never a record (garbage planted in
                        // front of the real one) verified nothing, and are replaced.
                        let was_record = self
                            .account
                            .record_verdict(p)
                            .is_some_and(|c| !is_not_a_record(&c));
                        if was_record {
                            return Err(self.poison(Failure::Refused(Reason::Fork)));
                        }
                    }
                    reads.insert(
                        p.clone(),
                        Have {
                            sha: digest,
                            version,
                        },
                    );
                    self.ix.unread.remove(p);
                    incoming.records.push(HeldRecord {
                        path: p.clone(),
                        bytes,
                    });
                }
            }
            let empty = incoming.objects.entries.is_empty()
                && incoming.objects.pending.is_empty()
                && incoming.objects.heads.is_empty()
                && incoming.records.is_empty();
            if !empty {
                let (c, intake) = self.merge_read(incoming, now)?;
                for (path, have) in std::mem::take(&mut reads) {
                    let held = if matches!(paths::classify(&path), Some(Kind::Receipt)) {
                        self.account
                            .objects()
                            .pending
                            .iter()
                            .any(|bytes| sha(bytes) == have.sha)
                    } else {
                        self.account.holds_path(&path)
                    };
                    if held {
                        self.ix.have.insert(path, have);
                    }
                }
                self.note_local_intake(intake, &c);
                absorb(&mut total, c);
            }
            self.heed_heads(&std::mem::take(&mut heads), &mut total)?;
            if chunk.is_none() {
                break;
            }
        }
        if !live.is_empty() {
            let c = self.ingest_live(live)?;
            absorb(&mut total, c);
        }
        self.refresh_stats();
        Ok(total)
    }

    /// Merge what was read from the source. A stopped account ignores records that arrive after the
    /// stop (§1 "A stop"); during [`Engine::load`] it takes what the device already held: the
    /// records its saved state covered (exact bytes), or, with no saved state, what is on disk.
    fn merge_read(
        &mut self,
        mut incoming: Incoming,
        now: i64,
    ) -> Result<(Changes, crate::v05::account::intake::Intake)> {
        if self.loading && self.account.stop_seq().is_some() {
            if !self.restored.is_empty() {
                let restored = &self.restored;
                incoming.records.retain(|r| {
                    restored
                        .get(&r.path)
                        .is_some_and(|e| sha_of(e) == sha(&r.bytes))
                });
            }
            return self.account.merge_intake(incoming, now, true);
        }
        self.account.merge_intake(incoming, now, false)
    }
    /// [`Engine::merge_read`] for live candidates.
    pub(crate) fn merge_live_read(
        &mut self,
        mut cands: Vec<HeldRecord>,
        now: i64,
    ) -> Result<Changes> {
        if self.loading && self.account.stop_seq().is_some() {
            if !self.restored.is_empty() {
                let restored = &self.restored;
                cands.retain(|r| {
                    restored
                        .get(&r.path)
                        .is_some_and(|e| sha_of(e) == sha(&r.bytes))
                });
            }
            return self.account.merge_live_held(cands, now);
        }
        self.account.merge_live(cands, now)
    }

    /// Advance the account's clock (the host passes the time).
    pub fn advance(&mut self, now_ms: i64) -> Result<Changes> {
        self.check_usable()?;
        // 0 is no time: with it a host asks only whether the engine can still be used.
        // A step back of up to a second is an ordinary correction, and makes a wait no longer than that.
        if (1..self.account.now_ms().saturating_sub(1_000)).contains(&now_ms) {
            self.forget_busy();
        }
        let (changes, intake) = self.account.advance_intake(now_ms)?;
        self.note_local_intake(intake, &changes);
        Ok(changes)
    }

    // -----------------------------------------------------------------------------------------
    // Unlock: forwarded to the account, then the records are read once.

    /// See [`Account::slots`].
    pub fn slots(&self) -> Result<Vec<crate::v05::account::SlotOption>> {
        self.account.slots()
    }
    /// See [`Account::begin_unlock_slot`].
    pub fn begin_unlock_slot(&self, index: usize) -> Result<Vec<crate::v05::slots::OpeningInput>> {
        self.account.begin_unlock_slot(index)
    }
    /// Open a slot, then read the records once (the account opens every epoch the seed
    /// reaches first, so the history is judged once, with its keys).
    pub fn finish_unlock_slot(
        &mut self,
        index: usize,
        secrets: &[crate::v05::slots::OpeningSecret],
    ) -> Result<Changes> {
        self.check_usable()?;
        require(!self.locked, "the engine is locked: open a new one")?;
        let mut c = self.account.finish_unlock_slot(index, secrets)?;
        let l = self.load()?;
        absorb(&mut c, l);
        Ok(c)
    }
    /// See [`Account::begin_unlock_epochs`].
    pub fn begin_unlock_epochs(&self) -> Vec<crate::v05::account::EpochAgreement> {
        self.account.begin_unlock_epochs()
    }
    /// Opens and decodes the saved record memo chunks `open` set aside, and takes them in. One that fails its seal opens
    /// what it covered cold, and the mode says so.
    fn absorb_memo(&mut self) {
        let mut bad = Vec::new();
        let mut scope = self.options.namespaces.clone();
        scope.sort();
        scope.dedup();
        for chunk in std::mem::take(&mut self.memo_pending) {
            let ps = part_scope(&scope, &chunk.name);
            let opened = seal::open(
                &chunk.sealed,
                &self.options.account,
                &self.me,
                &ps,
                &self.options.checkpoint_key,
            );
            drop(chunk.sealed);
            let Some(mut memo) = opened.and_then(|plain| snapshot::decode_memo(&plain)) else {
                bad.push(chunk.name);
                continue;
            };
            let mut covers = BTreeMap::new();
            for m in &memo {
                if let Some(d) = unhex32(&m.sha256) {
                    covers.insert(m.path.clone(), d);
                    if !self.ix.listing.contains(&m.path) {
                        self.missing.insert(m.path.clone());
                    }
                    self.restored.insert(
                        m.path.clone(),
                        checkpoint::IndexEntry {
                            path: m.path.clone(),
                            version: None,
                            sha256: m.sha256.clone(),
                        },
                    );
                }
            }
            memo.retain(|m| self.ix.listing.contains(&m.path));
            self.account.import_judge_memo(memo);
            self.chunks
                .entry(chunk.namespace)
                .or_default()
                .push(SavedChunk {
                    name: chunk.name,
                    tag: chunk.tag,
                    covers,
                });
        }
        // Tiers run from the largest chunk to the smallest (part names carry no order).
        for list in self.chunks.values_mut() {
            list.sort_by_key(|entry| std::cmp::Reverse(entry.covers.len()));
        }
        if !bad.is_empty() {
            self.stats.refused_parts += bad.len() as u64;
            self.mode = OpenMode::Invalidated(format!(
                "saved part(s) failed their seal and open cold: {}",
                bad.join(", ")
            ));
        }
    }

    /// A member opens its shares and the records are not read yet: [`Engine::query_saved`] answers from the saved
    /// folds at once, and the host calls [`Engine::load`] next (off the path to the first rows).
    pub fn unlock_epochs_before_load(
        &mut self,
        results: Vec<crate::v05::account::EpochSecret>,
    ) -> Result<Changes> {
        self.check_usable()?;
        require(!self.locked, "the engine is locked: open a new one")?;
        let c = self.account.finish_unlock_epochs(results)?;
        self.load_deferred = !self.ready;
        Ok(c)
    }

    /// Runs the load [`Engine::unlock_epochs_before_load`] deferred, once, keeping what it changed for
    /// [`Engine::take_load_changes`]. Nothing to do otherwise.
    pub fn ensure_loaded(&mut self) -> Result<()> {
        if !self.load_deferred || self.ready {
            return Ok(());
        }
        self.load_deferred = false;
        let c = self.load()?;
        match &mut self.load_changes {
            Some(into) => absorb(into, c),
            None => self.load_changes = Some(c),
        }
        Ok(())
    }
    /// The saved folds that answer before the load (the readable namespaces whose fold stands for exactly what the
    /// listing holds), as a reader apart from the engine; `None` once loaded or when none does.
    pub fn saved_reader(&self) -> Option<SavedReader> {
        if !self.is_load_deferred() {
            return None;
        }
        let folds: BTreeMap<String, crate::engine::Namespace> = self
            .early
            .iter()
            .filter_map(|ns| Some((ns.clone(), self.account.readable_saved_fold(ns)?.clone())))
            .collect();
        (!folds.is_empty()).then_some(SavedReader { folds })
    }
    /// Whether the load waits ([`Engine::unlock_epochs_before_load`] and nothing has needed the records yet).
    pub fn is_load_deferred(&self) -> bool {
        self.load_deferred && !self.ready
    }
    /// What a load run on demand changed, once.
    pub fn take_load_changes(&mut self) -> Option<Changes> {
        self.load_changes.take()
    }
    /// A member opens its shares, then the records are read once.
    pub fn finish_unlock_epochs(
        &mut self,
        results: Vec<crate::v05::account::EpochSecret>,
    ) -> Result<Changes> {
        self.check_usable()?;
        require(!self.locked, "the engine is locked: open a new one")?;
        let mut c = self.account.finish_unlock_epochs(results)?;
        let l = self.load()?;
        absorb(&mut c, l);
        Ok(c)
    }

    // -----------------------------------------------------------------------------------------
    // Reads.

    /// The account, read-only. It holds the verified state; nothing reached through this
    /// reference gives the engine a state.
    pub fn account(&self) -> &Account {
        &self.account
    }
    /// [`Account::notices`], with only the held records no home is known to have, and with what waits for older changes.
    pub fn notices(&self, shown_seq: u64, shown_transitions: &BTreeSet<String>, local_keys: &[String]) -> crate::v05::account::Notices {
        let mut out = self.account.notices(shown_seq, shown_transitions, local_keys);
        if let Some(second) = &mut out.came_second {
            let here = |p: &&str| match paths::classify(p) {
                Some(paths::Kind::Op { namespace, .. }) => in_scope(&self.options, &namespace) && !self.exchange.at_a_home(p),
                _ => false,
            };
            second.held = self.account.held_paths().into_iter().filter(here).count() as u64;
        }
        out.held_back = self.held_back();
        out
    }

    /// See [`Account::answer_came_second`].
    pub fn answer_came_second(&mut self, changes: impl IntoIterator<Item = String>) {
        self.account.answer_came_second(changes);
    }

    /// The changes held here that came to the home that decides too late for it to take, by ID.
    pub fn late_changes(&self) -> Vec<String> {
        self.account.late_entries()
    }
    /// The account ID.
    pub fn id(&self) -> &crate::v05::ids::AccountId {
        self.account.id()
    }
    /// How this open used the checkpoint.
    pub fn open_mode(&self) -> &OpenMode {
        &self.mode
    }
    /// The record source.
    pub fn source(&self) -> &S {
        &self.source
    }
    /// A final sync uses a fresh replica. Do not sign a snapshot that may omit a local edit.
    pub fn check_final_sync_reads(&self) -> Result<()> {
        if self.stats.skipped_reads != 0
            || !self.ix.unread.is_empty()
            || !self.missing.is_empty()
            || !self.source_faults.is_empty()
        {
            return Err(Failure::Unavailable(
                "a final sync needs a complete local read. Reopen the library and try again".into(),
            ));
        }
        Ok(())
    }
    /// Engine work counters.
    pub fn stats(&self) -> EngineStats {
        let mut s = self.stats.clone();
        let w = self.account.work();
        s.signatures_verified = w.total.signatures;
        s.payloads_decrypted = w.total.opened;
        s.walked_last = w.last.walked;
        s.folds_applied_last = w.fold_applied;
        s.held_paths = self.ix.have.len();
        s.unread_paths = self.ix.unread.len();
        s
    }
    /// Where the verifier stands.
    pub fn status(&self) -> Status {
        self.account.status()
    }
    /// Where this reader stopped, if it is stopped for the account (§1 "A stop"; see
    /// [`crate::v05::account::Account::stopped`]).
    pub fn stopped(&self) -> Option<crate::v05::account::Stopped> {
        self.account.stopped()
    }
    /// Members whose `writes` budget spans namespaces this replica does not read (0.3 §4,
    /// `budgetScopeUnavailable`): a budget is counted across all of a member's namespaces, so
    /// a partial replica cannot tell how much of it is spent. This replica refuses local
    /// writes under such a grant; the host should show these members' contributions as
    /// unevaluated. (The fold here still counts what it reads: the engine does not yet refuse
    /// the contributions themselves, which the report lists as not done.)
    pub fn budget_scope_unavailable(&self) -> Vec<String> {
        if self.options.namespaces.is_empty() {
            return Vec::new();
        }
        self.account
            .record_authority()
            .state()
            .members()
            .iter()
            .filter(|m| {
                m.revoked_seq.is_none()
                    && m.terms.writes().is_some()
                    && m.terms
                        .records()
                        .is_some_and(|r| r.iter().any(|e| !in_scope(&self.options, &e.namespace)))
            })
            .map(|m| m.request.member_id())
            .collect()
    }
    fn partial_budget_denial(&self) -> Option<Denial> {
        let crate::v05::account::Standing::Member(me) = self.account.me() else {
            return None;
        };
        self.budget_scope_unavailable()
            .contains(&me.member.id)
            .then(|| Denial {
                reason: "budgetScopeUnavailable".into(),
                detail: "this replica reads only part of the grant a write budget spans".into(),
            })
    }
    /// Paths a checkpoint covered that the latest listing does not name: unavailable, never
    /// permission to rebuild an empty namespace.
    pub fn missing_covered(&self) -> Vec<String> {
        self.missing.iter().cloned().collect()
    }
    /// Faults of the record source the host must show: a source changed bytes it must never
    /// change. Each path is also fetched again from a home that lists it.
    pub fn source_faults(&self) -> &[SourceFault] {
        &self.source_faults
    }
    /// Covered paths whose bytes changed since the checkpoint, which the resumed open judged
    /// again.
    pub fn rejudged(&self) -> &[String] {
        &self.rejudged
    }
    /// Why `namespace` is not readable, or `None` when it is.
    pub fn access(&self, namespace: &str) -> Result<Option<Denial>> {
        self.check_usable()?;
        Ok(self.account.access(namespace))
    }
    /// The namespace's local revision token.
    pub fn revision(&self, namespace: &str) -> u64 {
        self.account.revision(namespace)
    }
    /// Every declared namespace's revision.
    pub fn revisions(&self) -> BTreeMap<String, u64> {
        // Before a deferred load, the revisions the saved state recorded (the folds `query_saved` answers from).
        if self.is_load_deferred() {
            if let Some(saved) = &self.restored_revisions {
                return saved.clone();
            }
        }
        self.account
            .record_authority()
            .namespaces()
            .iter()
            .map(|n| (n.clone(), self.account.revision(n)))
            .collect()
    }
    /// What this session is in the verified history.
    pub fn me(&self) -> crate::v05::account::Standing {
        self.account.me()
    }
    /// The members.
    pub fn members(&self) -> Vec<crate::v05::account::MemberInfo> {
        self.account.members()
    }
    /// The plain-language ledger.
    pub fn ledger(&self) -> Vec<LedgerEntry> {
        self.account.ledger()
    }
    /// The folded namespace with its held and refused evidence.
    pub fn view(&self, namespace: &str) -> Result<Outcome<crate::model::NamespaceView>> {
        self.check_ready()?;
        self.account.view(namespace)
    }
    /// A domain query answered from the saved state alone, before the records are loaded: what this device saw
    /// when it last saved (the fold sealed with its device key), so the first rows show while the load runs. Only a
    /// namespace whose fold part opened answers; anything else is `notReady` until `load`. Writes always wait.
    pub fn query_saved(&self, namespace: &str, name: &str, args: Value) -> Result<Outcome<Value>> {
        self.check_usable()?;
        if self.ready {
            return self.account.query(namespace, name, args);
        }
        if !self.early.contains(namespace) {
            return Err(Failure::Unavailable(
                "the folder holds operations the saved fold did not fold: call load".into(),
            ));
        }
        self.account
            .query_saved(namespace, name, args)?
            .ok_or_else(|| {
                Failure::Unavailable(
                    "no saved fold for this namespace under the standing held now: call load"
                        .into(),
                )
            })
    }
    /// A domain query.
    pub fn query(&self, namespace: &str, name: &str, args: Value) -> Result<Outcome<Value>> {
        self.check_ready()?;
        self.account.query(namespace, name, args)
    }
    /// One bounded page of admitted operations in fold order.
    pub fn history(
        &self,
        namespace: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Outcome<HistoryPage>> {
        self.check_ready()?;
        require((1..=200).contains(&limit), "history limit must be 1..200")?;
        match self.account.view(namespace)? {
            Outcome::Failure { reason, detail, .. } => {
                Ok(Outcome::failure(Denial { reason, detail }))
            }
            Outcome::Success { value, .. } => {
                let end = offset.saturating_add(limit).min(value.admitted.len());
                let start = offset.min(end);
                Ok(Outcome::success(HistoryPage {
                    items: value.admitted[start..end].to_vec(),
                    next_offset: (end < value.admitted.len()).then_some(end),
                }))
            }
        }
    }
    /// One admitted operation by the path it is stored at (`ops/…`, or its live slot), for
    /// write receipts and publication reconciliation.
    pub fn operation_at(&self, namespace: &str, path: &str) -> Result<Outcome<OperationView>> {
        self.check_ready()?;
        let gone = |why: &str| {
            Ok(Outcome::failure(Denial {
                reason: "unavailable".into(),
                detail: why.into(),
            }))
        };
        let (author, id) = match paths::classify(path) {
            Some(Kind::Op {
                author,
                namespace: ns,
                id,
                ..
            }) if ns == namespace => (author, id),
            Some(Kind::Live {
                author,
                namespace: ns,
                slot,
            }) if ns == namespace => {
                let head = self
                    .account
                    .live_heads()
                    .iter()
                    .find(|h| h.author == author && h.namespace == ns && h.slot == slot);
                match head {
                    Some(h) => (h.author.clone(), h.id.clone()),
                    None => return gone("no verified live head at this path"),
                }
            }
            _ => return Err(malformed("not an operation path of this namespace")),
        };
        match self.account.view(namespace)? {
            Outcome::Failure { reason, detail, .. } => {
                Ok(Outcome::failure(Denial { reason, detail }))
            }
            Outcome::Success { value, .. } => {
                match value
                    .admitted
                    .into_iter()
                    .find(|o| o.author == author && o.id == id)
                {
                    Some(o) => Ok(Outcome::success(o)),
                    None => gone("the operation is not admitted here"),
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Writes.

    /// Begin a `/5` write through the account: the host signs the action's steps and calls
    /// [`Engine::finish_write`].
    pub fn begin_write(
        &self,
        namespace: &str,
        kind: &str,
        payload: Value,
        level: crate::v05::records::Level,
        seed: [u8; 32],
    ) -> Result<std::result::Result<crate::v05::account::PendingAction, Denial>> {
        self.begin_write_claimed(namespace, kind, payload, level, None, seed)
    }

    /// [`Engine::begin_write`] with an optional claimed date for the operation's `created`
    /// ([`crate::v05::account::Account::begin_write_claimed`]): an import keeps each item's
    /// original date. Later than the engine's clock is refused, and in a 1.0 library a date before
    /// its last change; everything else is unchanged.
    pub fn begin_write_claimed(
        &self,
        namespace: &str,
        kind: &str,
        payload: Value,
        level: crate::v05::records::Level,
        claimed_ms: Option<i64>,
        seed: [u8; 32],
    ) -> Result<std::result::Result<crate::v05::account::PendingAction, Denial>> {
        self.check_ready()?;
        self.account.refuse_if_stopped()?;
        if let Some(d) = self.partial_budget_denial() {
            return Ok(Err(d));
        }
        // An immutable action that depends on a live head retains the exact signed head
        // under `ops/` before it relies on it (0.3 §5.1; also the 1,024-bound anchor).
        let retain = self.heads_to_retain(namespace, &payload)?;
        let mut r = self
            .account
            .begin_write_claimed(namespace, kind, payload, level, claimed_ms, seed)?;
        if let Ok(action) = &mut r {
            if let Some(d) = self.unread_by_some(action) {
                return Ok(Err(d));
            }
            action.retained = retain;
        }
        Ok(r)
    }

    /// Refuse a record that some app on the library may not know the kind of ([`Engine::every_app_reads`]). Asked before
    /// anything is signed, and again when it is finished: a member may have joined, or a list have changed, meanwhile.
    fn unread_by_some(&self, action: &crate::v05::account::PendingAction) -> Option<Denial> {
        let (reason, detail) = self.why_unread(action)?.why().split_once(": ")?;
        Some(Denial::new(reason, detail))
    }

    fn why_unread(&self, action: &crate::v05::account::PendingAction) -> Option<readers::Unread> {
        (action.asks_readers > 0).then(|| self.why_not_every_app_reads(action.asks_readers))?
    }

    /// Accept or decline suggestions ([`Account::begin_resolution`]). A yes to one that holds a record some app on the
    /// library may not know is refused here (`unavailable`, with the code first: [`Engine::why_not_every_app_reads`]), before it is signed.
    pub fn begin_resolution(
        &self,
        namespace: &str,
        accept: bool,
        proposals: &[String],
        seed: [u8; 32],
    ) -> Result<crate::v05::account::PendingAction> {
        let action = self.account.begin_resolution(namespace, accept, proposals, seed)?;
        match self.why_unread(&action) {
            Some(why) => Err(Failure::Unavailable(why.why().into())),
            None => Ok(action),
        }
    }

    /// Live heads the target write must retain, as storage paths and exact verified bytes.
    fn heads_to_retain(&self, namespace: &str, payload: &Value) -> Result<Vec<(String, Vec<u8>)>> {
        let Some(slot) = self
            .account
            .modules()
            .module(namespace)
            .and_then(|module| module.retained_live_slot(payload))
        else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for h in self.account.live_heads() {
            if h.namespace != namespace || h.slot != slot {
                continue;
            }
            let ops =
                crate::v05::records::operation_path(&h.author, &h.namespace, h.generation, &h.id);
            if self.ix.have.contains_key(&ops) || self.account.holds_path(&ops) {
                continue;
            }
            let fetched = self
                .source
                .read(&h.path)
                .map_err(|e| Failure::Unavailable(format!("{}: {}", h.path, e.0)))?;
            require(
                sha(&fetched) == sha(&h.bytes),
                "the live head's stored bytes are not the verified ones: fail the write",
            )?;
            out.push((ops, fetched));
        }
        Ok(out)
    }

    /// Finish a prepared action. The account verifies the exact bytes it returns before it
    /// changes; the engine then records them as held (they are not read again) and returns them
    /// with their paths for the host to store.
    ///
    /// An entry that counts only once the library's home has recorded it changes nothing yet: the
    /// next exchange with that home sends it, and reports it like any other the home had
    /// ([`Engine::awaits_recording`]).
    pub fn finish_write(
        &mut self,
        mut action: crate::v05::account::PendingAction,
        signatures: Vec<SignatureResult>,
    ) -> Result<Written> {
        self.check_ready()?;
        // Another entry would stand at the same place.
        if action.makes_an_entry() && self.awaits_recording().is_some() {
            return Err(Failure::Unavailable(
                "an earlier change still waits for the library's home to record it: sync first".into(),
            ));
        }
        if let Some(home) = self.homes_behind(&action).first() {
            return Err(Failure::Unavailable(format!(
                "homeNeedsUpdate: {} can't read this change until it is updated",
                home.label
            )));
        }
        if !action.leaves_behind {
            let left = self.left_behind(&action);
            let now = self.account.now_ms();
            if !left.is_empty() && readers::any_in_use(&left, self.listed_readers().as_ref(), now) {
                return Err(Failure::Unavailable(format!(
                    "leavesBehind: {} who read this library couldn't read this change",
                    left.len()
                )));
            }
        }
        let mut retained = std::mem::take(&mut action.retained);
        action.read_by_all = self.why_unread(&action).map_or(Ok(()), Err);
        let picked = action.picked.take();
        let mut f = self.account.finish(action, signatures)?;
        self.note_picked(picked);
        if f.unrecorded {
            // The live heads it keeps are held already, and become durable whatever the home says.
            retained.extend(f.records.drain(..).map(|r| (r.path, r.bytes)));
            self.exchange.wait_for_recording(std::mem::take(&mut f.entries));
        }
        self.written_with_retained(f, retained)
    }

    /// Where an entry is stored: at its seq, or beside the entry that lost to it there. The same body in another
    /// envelope is at its seq already.
    fn entry_path(&self, seq: u64, digest: &str, bytes: &[u8]) -> String {
        let path = format!("authority/{seq:08}.json");
        let taken = self.ix.have.get(&path).is_some_and(|have| have.sha != sha(bytes))
            && self.account.lost_entry_at(seq);
        if taken { paths::beside_path(seq, digest) } else { path }
    }

    /// The stores of a finished action, held as read (they are not read again), and the
    /// result in the shape a write returns.
    fn written_of(&mut self, f: crate::v05::account::Finished) -> Written {
        self.note_local_intake(Default::default(), &f.changes);
        let mut paths = f.record_paths();
        for ((seq, bytes), path) in f.entries.iter().zip(&mut paths) {
            if let Ok(entry) = crate::v05::history::parse_entry(bytes) {
                *path = self.entry_path(*seq, &entry.env.digest, bytes);
            }
        }
        let mut bytes: Vec<Vec<u8>> = Vec::new();
        bytes.extend(f.entries.iter().map(|(_, b)| b.clone()));
        bytes.extend(f.pending.iter().cloned());
        bytes.extend(f.records.iter().map(|r| r.bytes.clone()));
        let stores: Vec<(String, Vec<u8>)> = if paths.len() == bytes.len() {
            paths.into_iter().zip(bytes).collect()
        } else {
            Vec::new()
        };
        for (p, b) in &stores {
            self.ix.have.insert(
                p.clone(),
                Have {
                    sha: sha(b),
                    version: None,
                },
            );
            self.ix.listing.insert(p.clone());
            self.ix.unread.remove(p);
        }
        self.refresh_stats();
        Written {
            stores,
            changes: f.changes,
            artifact: f.artifact,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Tool calls (docs/agent-access.md §3.2) through the engine, so a host's stores stay in step.

    /// Begin a tool call through the account ([`Account::begin_tool_call`]). An operation is
    /// held to what [`Engine::begin_write`] requires (a loaded, not stopped engine whose replica
    /// covers the grant's budget scope) before anything is reserved, and retains live heads the
    /// same way.
    pub fn begin_tool_call(
        &mut self,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        seed: [u8; 32],
    ) -> Result<Outcome<crate::v05::account::ToolCall>> {
        self.dispatch_tool(tool, input, request_id, None, seed)
    }

    /// Dispatch for an authenticated chat pairing. An operation can only become a
    /// suggestion, even when the member itself has write access.
    pub fn begin_tool_proposal(
        &mut self,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        pairing: &str,
        seed: [u8; 32],
    ) -> Result<Outcome<crate::v05::account::ToolCall>> {
        self.begin_chat_proposal(tool, input, request_id, &ChatApp { pairing, name: None }, seed)
    }

    /// [`Engine::begin_tool_proposal`] for a chat app whose name the suggestion says (`from`), where the library is 1.0.
    pub fn begin_chat_proposal(
        &mut self,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        from: &ChatApp<'_>,
        seed: [u8; 32],
    ) -> Result<Outcome<crate::v05::account::ToolCall>> {
        self.dispatch_tool(tool, input, request_id, Some(from), seed)
    }

    /// Reads a list of suggestions ([`Account::plan_list`]), or says why it is none. Nothing is signed.
    pub fn plan_list(&self, from: &ChatApp<'_>, asked: &Value, offered: &[crate::domain::Spec]) -> Result<std::result::Result<SuggestList, Value>> {
        self.check_ready()?;
        self.account.refuse_if_stopped()?;
        if let Some(d) = self.partial_budget_denial() {
            return Ok(Err(json!({"ok": false, "reason": d.reason, "detail": d.detail})));
        }
        self.account.plan_list(from, asked, offered)
    }

    /// Prepares one group of a planned list. Sign it, finish it with [`Engine::finish_write`] and store it before the
    /// next. Its suggestion has the ID given here.
    pub fn begin_group(&self, group: &ListGroup, seed: [u8; 32]) -> Result<std::result::Result<(String, crate::v05::account::PendingAction), Denial>> {
        let mut action = match self.begin_write(&group.namespace, suggest::KIND, group.payload.clone(), crate::v05::records::Level::Propose, seed)? {
            Ok(action) => action,
            Err(denied) => return Ok(Err(denied)),
        };
        for child in suggest::children(&group.payload) {
            for head in self.heads_to_retain(&group.namespace, child.payload)? {
                if !action.retained.contains(&head) {
                    action.retained.push(head);
                }
            }
        }
        let [step] = action.steps() else { return Err(malformed("a suggestion is one record")) };
        let id = crate::v05::account::operation_of(step.path()).ok_or_else(|| malformed("a suggestion is one record"))?;
        Ok(Ok((id.to_owned(), action)))
    }

    fn dispatch_tool(
        &mut self,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        from: Option<&ChatApp<'_>>,
        seed: [u8; 32],
    ) -> Result<Outcome<crate::v05::account::ToolCall>> {
        use crate::v05::account::ToolCall;
        self.check_ready()?;
        let namespace = tool
            .split_once("__")
            .map(|(ns, k)| (ns.to_string(), k.to_string()));
        let operation = namespace.as_ref().is_some_and(|(ns, k)| {
            self.account
                .modules()
                .module(ns)
                .is_some_and(|m| m.operation_spec(k).is_some())
        });
        if operation {
            self.account.refuse_if_stopped()?;
            if let Some(d) = self.partial_budget_denial() {
                return Ok(Outcome::failure(d));
            }
        }
        let payload = input.clone();
        let mut r = self
            .account
            .dispatch_tool(tool, input, request_id, from, seed)?;
        if let Outcome::Success {
            value: ToolCall::Sign(p),
            ..
        } = &mut r
        {
            if let Some(d) = self.unread_by_some(&p.action) {
                if let Some(id) = p.request_id().map(str::to_owned) {
                    self.account.release_tool_call(&id);
                }
                return Ok(Outcome::failure(d));
            }
            let retain = match &namespace {
                Some((ns, _)) => self.heads_to_retain(ns, &payload),
                None => Ok(Vec::new()),
            };
            p.action.retained = match retain {
                Ok(r) => r,
                Err(e) => {
                    // Nothing was signed: the reservation goes with the call.
                    if let Some(id) = p.request_id() {
                        let id = id.to_string();
                        self.account.release_tool_call(&id);
                    }
                    return Err(e);
                }
            };
        }
        Ok(r)
    }

    /// Finish a tool call ([`Account::finish_tool_call`]): the stores to keep, as a write
    /// returns them, and the answer.
    pub fn finish_tool_call(
        &mut self,
        mut pending: crate::v05::account::PendingToolCall,
        signatures: Vec<SignatureResult>,
    ) -> Result<(Written, crate::v05::account::CallResult)> {
        self.check_ready()?;
        let retained = std::mem::take(&mut pending.action.retained);
        // Refused by the account, which then lets the request go.
        pending.action.read_by_all = self.why_unread(&pending.action).map_or(Ok(()), Err);
        let done = self.account.finish_tool_call(pending, signatures)?;
        let written = self.written_with_retained(done.finished, retained)?;
        Ok((written, done.result))
    }

    /// Take back the request ledger a host kept ([`Account::restore_tool_ledger`]); the request
    /// IDs settled from the replica.
    pub fn restore_tool_ledger(
        &mut self,
        entries: Vec<crate::v05::account::ToolLedgerEntry>,
    ) -> Result<Vec<String>> {
        self.account.restore_tool_ledger(entries)
    }

    /// Settle reservations whose records are now held ([`Account::settle_tool_calls`]).
    pub fn settle_tool_calls(&mut self) -> Vec<String> {
        self.account.settle_tool_calls()
    }

    /// Release a reservation whose record is absent ([`Account::release_tool_call`]).
    pub fn release_tool_call(&mut self, request_id: &str) -> crate::v05::account::ToolRelease {
        self.account.release_tool_call(request_id)
    }

    /// Forget receipts kept before `before_ms` ([`Account::prune_tool_receipts`]).
    pub fn prune_tool_receipts(&mut self, before_ms: i64) -> usize {
        self.account.prune_tool_receipts(before_ms)
    }

    /// Forget only finished receipts selected by the host.
    pub fn prune_tool_receipts_where(&mut self, remove: impl Fn(&str, i64) -> bool) -> usize {
        self.account.prune_tool_receipts_where(remove)
    }

    /// Store this action's retained live heads before the write that relies on them.
    fn written_with_retained(
        &mut self,
        f: crate::v05::account::Finished,
        retained: Vec<(String, Vec<u8>)>,
    ) -> Result<Written> {
        if retained.is_empty() {
            return Ok(self.written_of(f));
        }
        let now = self.account.now_ms();
        self.account.merge(
            Incoming {
                objects: Objects::default(),
                records: retained
                    .iter()
                    .map(|(p, b)| HeldRecord {
                        path: p.clone(),
                        bytes: b.clone(),
                    })
                    .collect(),
            },
            now,
        )?;
        for (p, b) in &retained {
            self.ix.have.insert(
                p.clone(),
                Have {
                    sha: sha(b),
                    version: None,
                },
            );
            self.ix.listing.insert(p.clone());
            self.ix.unread.remove(p);
        }
        let mut written = self.written_of(f);
        written.stores = retained.into_iter().chain(written.stores).collect();
        Ok(written)
    }

    // -----------------------------------------------------------------------------------------
    // Forwards to the account the engine owns: a session needs no second object over the same
    // stores. Each applies its result to the engine's own state (what it stores is held as read,
    // the counters move), so nothing is fed back through `apply_paths`.

    /// Record every transition that is due (§8.7, §17.5), in the account's order: all or none.
    /// Each recording is returned as a write: its bytes and paths for the host to store.
    pub fn record_due(&mut self) -> Result<Vec<Written>> {
        self.check_ready()?;
        let done = self.account.record_due()?;
        Ok(done.into_iter().map(|f| self.written_of(f)).collect())
    }

    /// Restrict the namespaces this engine reads (as [`Account::set_read_scope`]); the records
    /// of a namespace newly in scope are read from the source now. An empty list reads every
    /// namespace.
    pub fn set_read_scope(&mut self, namespaces: Vec<String>) -> Result<Changes> {
        self.check_usable()?;
        let all = self.account.record_authority().namespaces().to_vec();
        let wanted = if namespaces.is_empty() {
            all
        } else {
            namespaces.clone()
        };
        let mut c = self.account.set_read_scope(wanted)?;
        self.options.namespaces = namespaces;
        // The account dropped what is out of scope: those paths are unread again.
        let options = &self.options;
        self.ix.have.retain(|p, _| {
            !matches!(paths::classify(p), Some(Kind::Op { namespace, .. }) if !in_scope(options, &namespace))
        });
        self.ix.live_have.retain(|p, _| {
            !matches!(paths::classify(p), Some(Kind::Live { namespace, .. }) if !in_scope(options, &namespace))
        });
        let listing: Vec<String> = self.ix.listing.iter().cloned().collect();
        classify_listing(
            &self.options,
            &mut self.ix,
            &mut self.stats.ignored_paths,
            listing,
        )?;
        if self.ready {
            let todo: Vec<String> = self.ix.unread.iter().cloned().collect();
            let more = self.ingest(todo)?;
            absorb(&mut c, more);
        }
        self.refresh_stats();
        Ok(c)
    }

    /// See [`Account::transfer_seed`].
    pub fn transfer_seed(
        &self,
        pairing: &crate::v05::pairing::ConfirmedPairing,
        entropy_seed: [u8; 32],
    ) -> Result<crate::v05::vault::SealedBox> {
        self.check_usable()?;
        self.account.transfer_seed(pairing, entropy_seed)
    }

    /// See [`Account::accept_seed_transfer`]. The seed is held by the engine's account only.
    pub fn accept_seed_transfer(
        &mut self,
        key: &crate::v05::pairing::TransferKey,
        sealed: &crate::v05::vault::SealedBox,
        pairing: &crate::v05::pairing::ConfirmedPairing,
    ) -> Result<Changes> {
        self.check_usable()?;
        require(!self.locked, "the engine is locked: open a new one")?;
        let mut c = self.account.accept_seed_transfer(key, sealed, pairing)?;
        if self.ready {
            let more = self.load()?;
            absorb(&mut c, more);
        }
        self.refresh_stats();
        Ok(c)
    }

    /// The current live heads (0.3 §5.1): verified, current, folded.
    pub fn live_heads(&self) -> &[crate::v05::live::LiveHead] {
        self.account.live_heads()
    }

    /// The verdict on the record the host stored at `path`: `admitted`, `held:<why>` or
    /// `refused:<reason>` (§11.5), or `None` when the engine holds no record there.
    pub fn record_verdict(&self, path: &str) -> Option<String> {
        self.account.record_verdict(path)
    }

    /// Forget the vault seed, every epoch key and the device key (all erased as they are
    /// dropped), overwrite with zeros the opened plaintext the account keeps (its judgement,
    /// its operation views and the memo of opened payloads), and rebuild what needs no key.
    ///
    /// **What cannot be guaranteed:** copies the allocator or the stack may still hold (a buffer
    /// that grew leaves its old block; a value moved by the compiler leaves its old place), the
    /// folded domain state of each namespace (a typed value, freed but not overwritten), and
    /// secrets the host keeps. After `lock` the engine refuses to unlock, load or save again. The engine stays open for the verified history,
    /// its members and pending objects; every namespace is unreadable, and it can no longer
    /// [`Engine::save`], until the host opens a new engine with its device key.
    pub fn lock(&mut self) -> Result<Changes> {
        self.check_usable()?;
        let c = self.account.forget_keys()?;
        self.options.wipe_key();
        self.locked = true;
        self.refresh_stats();
        Ok(c)
    }
    /// Whether [`Engine::lock`] was called.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    // -----------------------------------------------------------------------------------------
    // Imports (§9.3, §10.1).

    /// Retract exact earlier import publications with an ordinary signed write on the kept library.
    pub fn begin_take_back(
        &self,
        namespace: &str,
        source_library: &str,
        seed: [u8; 32],
    ) -> Result<std::result::Result<crate::v05::account::PendingAction, Denial>> {
        self.check_ready()?;
        self.account.refuse_if_stopped()?;
        if let Some(d) = self.partial_budget_denial() {
            return Ok(Err(d));
        }
        self.account
            .begin_take_back(namespace, source_library, seed)
    }

    /// Begin an import batch under a grant whose terms carry `import`. The batch is an
    /// ordinary `colophon.importBatch` record: every admission rule applies (0.3 §7.2).
    pub fn begin_import(
        &self,
        namespace: &str,
        batch: &crate::imports::ImportBatch,
        seed: [u8; 32],
    ) -> Result<std::result::Result<crate::v05::account::PendingAction, Denial>> {
        self.check_ready()?;
        self.account.refuse_if_stopped()?;
        let crate::v05::account::Standing::Member(me) = self.account.me() else {
            return Err(Failure::Refused(Reason::NotGranted));
        };
        let may = self
            .account
            .record_authority()
            .member(&me.member.id)
            .is_some_and(|m| m.terms.import() && m.revoked_seq.is_none());
        if !may {
            return Err(Failure::Refused(Reason::NotGranted));
        }
        let payload = serde_json::to_value(batch).map_err(|e| malformed(e.to_string()))?;
        require(
            crate::v05::encoding::canonical(&payload)?.len() <= 1 << 20,
            "an import batch is at most 1 MiB",
        )?;
        for child in &batch.children {
            if crate::imports::is_display_name(namespace, &child.kind) {
                require(
                    self.account.can_import_display_names(),
                    "display names need a controller-linked importer",
                )?;
            }
            if child.kind == "colophon.blobPublish" {
                let manifest = crate::v05::encoding::from_signed(&child.payload["manifest"])
                    .map_err(|error| malformed(format!("invalid import blob: {error}")))?;
                self.check_import_blob(namespace, &manifest)?;
            }
        }
        let begun = self.account.begin_write(
            namespace,
            crate::imports::BATCH_KIND,
            payload,
            crate::v05::records::Level::Write,
            seed,
        )?;
        Ok(begun.and_then(|action| self.unread_by_some(&action).map_or(Ok(action), Err)))
    }

    // -----------------------------------------------------------------------------------------
    // Saving and the integrity audit.

    /// The sealed state to store atomically: the account's verifier state and the engine's
    /// checkpoint, both caches under the device-held key. `nonce_seed` is fresh host entropy.
    pub fn save(&mut self, nonce_seed: [u8; 32]) -> Result<Saved> {
        self.save_with(nonce_seed, false, false)
    }

    fn save_with(&mut self, nonce_seed: [u8; 32], compact: bool, folds: bool) -> Result<Saved> {
        self.check_ready()?;
        require(
            !self.locked,
            "the engine is locked: its device key was forgotten",
        )?;
        // Never persist over a replacement that waits for an epoch key this member can open
        // (0.3 §5.1).
        if self
            .account
            .live_verdicts()
            .iter()
            .any(|(_, v)| *v == crate::v05::live::LiveVerdict::Quarantined("unavailable"))
            && !self.account.begin_unlock_epochs().is_empty()
        {
            return Err(Failure::Unavailable(
                "a live replacement waits for an epoch key this member can unlock: unlock first"
                    .into(),
            ));
        }
        let key = KeyCopy(*self.options.checkpoint_key);
        let verifier = self.account.export_persisted(&key.0, nonce_seed)?;
        // The header's index names the authority side only; the records are named by the memo chunks.
        let mut index: Vec<checkpoint::IndexEntry> = self
            .ix
            .have
            .iter()
            .filter(|(p, _)| !matches!(paths::classify(p), Some(Kind::Op { .. })))
            .map(|(p, h)| checkpoint::IndexEntry {
                path: p.clone(),
                version: h.version.clone(),
                sha256: hex(&h.sha),
            })
            .collect();
        index.sort_by(|a, b| a.path.cmp(&b.path));
        let mut body = checkpoint::Body {
            format: checkpoint::FORMAT,
            head: self.account.head(),
            index,
            revisions: self.revisions(),
            live_witness: self.live_witness.clone(),
            exchange: self.exchange.export(),
            intake_pending_count: (self.exchange.has_skipped_intake()
                || self.account.has_waiting())
            .then(|| self.account.objects().pending.len()),
            covered: {
                // Every folded namespace, one with no operations too (its fold answers "nothing" before the load).
                let lengths = self.account.fold_lengths();
                let held: BTreeMap<&String, Kind> = self
                    .ix
                    .have
                    .keys()
                    .chain(self.ix.unread.iter())
                    .filter_map(|p| Some((p, paths::classify(p)?)))
                    .collect();
                let mut ops = op_digests(held.iter().map(|(p, k)| (*p, k)));
                lengths
                    .iter()
                    .map(|(ns, len)| (ns.clone(), *len))
                    .chain(
                        ops.keys()
                            .filter(|ns| !lengths.contains_key(*ns))
                            .map(|ns| (ns.clone(), 0))
                            .collect::<Vec<_>>(),
                    )
                    .map(|(ns, fold_len)| {
                        let ops = ops.remove(&ns).unwrap_or_else(no_ops_digest);
                        (ns, checkpoint::Cover { ops, fold_len })
                    })
                    .collect()
            },
            uncounted: self.account.uncounted().clone(),
            picked: self.exchange.picked.clone(),
            parts: BTreeMap::new(),
        };
        let mut h = Sha256::new();
        h.update(nonce_seed);
        h.update(b"colophon/engine-checkpoint-nonce");
        let seed2: [u8; 32] = h.finalize().into();
        let scope = self.scope();
        // The parts sealed by this save; the ones before it stay where the host keeps them (named in `kept`).
        let mut new_parts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let binding = seal::binding(&self.options.account, &self.me, &scope)?;
        let part_id = |plain: &[u8]| snapshot::chunk_id(&key.0, &binding, plain);
        let seal_part = |name: &str, plain: &[u8]| -> Result<Vec<u8>> {
            let mut hh = Sha256::new();
            hh.update(seed2);
            hh.update(name.as_bytes());
            let mut ps = scope.clone();
            ps.push(format!("part:{name}"));
            seal::seal(
                plain,
                &self.options.account,
                &self.me,
                &ps,
                &key.0,
                hh.finalize().into(),
            )
        };

        // Memo: one new chunk per namespace for the records held that no chunk covers. Chunks stay in tiers (each at
        // least four times the size of the next, at most `MAX_CHUNKS`): a new chunk merges only with the small ones
        // before it, so a save writes about what changed, not the whole history. All of a namespace's records go in
        // one chunk at a compaction.
        let mut held_by_ns: BTreeMap<String, usize> = BTreeMap::new();
        let mut fresh: BTreeMap<String, BTreeMap<String, [u8; 32]>> = BTreeMap::new();
        for (p, have) in &self.ix.have {
            let Some(Kind::Op { namespace, .. }) = paths::classify(p) else {
                continue;
            };
            *held_by_ns.entry(namespace.clone()).or_default() += 1;
            let covered = self
                .chunks
                .get(&namespace)
                .is_some_and(|cs| cs.iter().any(|c| c.covers.get(p) == Some(&have.sha)));
            if !covered {
                fresh
                    .entry(namespace)
                    .or_default()
                    .insert(p.clone(), have.sha);
            }
        }
        // A namespace no longer held has no chunks.
        self.chunks.retain(|ns, _| held_by_ns.contains_key(ns));
        for (ns, held) in &held_by_ns {
            let new = fresh.get(ns).map_or(0, BTreeMap::len);
            let covered: usize = self
                .chunks
                .get(ns)
                .map_or(0, |cs| cs.iter().map(|c| c.covers.len()).sum());
            // Rewrite the namespace's memo whole at a compaction or when the chunks cover more than is held (records
            // were let go).
            let whole = compact || covered + new > *held;
            if !whole && new == 0 {
                continue;
            }
            let mut want: BTreeMap<String, [u8; 32]> = if whole {
                self.ix
                    .have
                    .iter()
                    .filter(|(p, _)| matches!(paths::classify(p), Some(Kind::Op { namespace, .. }) if namespace == *ns))
                    .map(|(p, h)| (p.clone(), h.sha))
                    .collect()
            } else {
                fresh.remove(ns).unwrap_or_default()
            };
            if !whole {
                // Merge the tail chunks that are not at least four times the new one's size.
                let list = self.chunks.entry(ns.clone()).or_default();
                while let Some(last) = list.last() {
                    let small = last.covers.len() < want.len().saturating_mul(4);
                    if !small && list.len() < snapshot::MAX_CHUNKS {
                        break;
                    }
                    if let Some(merged) = list.pop() {
                        want.extend(merged.covers);
                    }
                }
            }
            let memo = self
                .account
                .export_judge_memo_where(|r| want.contains_key(&r.path));
            let plain = snapshot::encode_memo(&memo);
            let name = snapshot::memo_part(ns, &part_id(&plain));
            let sealed = seal_part(&name, &plain)?;
            let chunk = SavedChunk {
                name: name.clone(),
                tag: seal::tag(&sealed),
                covers: want,
            };
            new_parts.insert(name, sealed);
            let list = self.chunks.entry(ns.clone()).or_default();
            if whole {
                list.clear();
            }
            list.push(chunk);
        }

        // Folds: sealed again only when there is none, it was made under another standing, it is no longer a prefix
        // of the fold, or the fold has grown past it by more than a bounded tail (or at a compaction).
        let print = self.account.fold_print();
        let lengths = self.account.fold_lengths();
        self.fold_parts.retain(|ns, _| lengths.contains_key(ns));
        for (ns, len) in &lengths {
            let stale = match self.fold_parts.get(ns) {
                None => true,
                Some(f) => {
                    f.print != print
                        || self.account.fold_prefix(ns, f.len) != Some(f.prefix)
                        || len.saturating_sub(f.len) > (f.len / 8).max(256)
                }
            };
            let behind = self.fold_parts.get(ns).is_none_or(|f| f.len != *len);
            if !(stale || ((compact || folds) && behind)) {
                continue;
            }
            let Some(fold) = self.account.export_fold(ns) else { continue };
            let Some(prefix) = self.account.fold_prefix(ns, *len) else { continue };
            let part = FoldPartOut { fold, prefix: hex(&prefix) };
            let plain = part.text()?;
            let name = snapshot::fold_part(ns, &part_id(&plain));
            let sealed = seal_part(&name, &plain)?;
            let tag = seal::tag(&sealed);
            new_parts.insert(name.clone(), sealed);
            self.fold_parts.insert(
                ns.clone(),
                SavedFold {
                    name,
                    tag,
                    print: print.clone(),
                    len: *len,
                    prefix,
                },
            );
        }

        // The header names every part of this saved state with its seal's tag: a part the host kept from before is
        // used only if it is exactly the sealing named (never an older one put in its place).
        body.parts = self
            .chunks
            .values()
            .flatten()
            .map(|c| (c.name.clone(), hex(&c.tag)))
            .chain(
                self.fold_parts
                    .values()
                    .map(|f| (f.name.clone(), hex(&f.tag))),
            )
            .collect();
        let kept = body
            .parts
            .keys()
            .filter(|n| !new_parts.contains_key(*n))
            .cloned()
            .collect();
        let plain = serde_json::to_vec(&body).map_err(|e| malformed(e.to_string()))?;
        let checkpoint = seal::seal(
            &plain,
            &self.options.account,
            &self.me,
            &scope,
            &key.0,
            seed2,
        )?;
        Ok(Saved {
            verifier,
            checkpoint,
            parts: new_parts,
            kept,
        })
    }

    /// [`Engine::save`], folding the memo chunks into one per namespace and sealing every fold at where it stands:
    /// what a background job runs when [`Engine::wants_compaction`] says so. A save after it seals only the tail.
    pub fn compact(&mut self, nonce_seed: [u8; 32]) -> Result<Saved> {
        self.save_with(nonce_seed, true, false)
    }
    /// [`Engine::save`], sealing every fold that is behind where it stands, so the next open answers its first rows
    /// from the saved folds ([`Engine::query_saved`]). The host runs it when the app leaves the foreground or locks:
    /// it costs one fold part per namespace that changed, not the history.
    pub fn save_for_next_open(&mut self, nonce_seed: [u8; 32]) -> Result<Saved> {
        self.save_with(nonce_seed, false, true)
    }

    /// Whether the saved state has grown a tail worth folding: a namespace with more than one memo chunk, or a fold
    /// more than a few hundred operations behind.
    pub fn wants_compaction(&self) -> bool {
        let lengths = self.account.fold_lengths();
        // Tiers are normal; a compaction pays only near the chunk bound or with a long fold tail to replay at open.
        self.chunks
            .values()
            .any(|cs| cs.len() + 1 >= snapshot::MAX_CHUNKS)
            || lengths.iter().any(|(ns, len)| {
                // No part yet is not a tail: the next save writes it.
                self.fold_parts
                    .get(ns)
                    .is_some_and(|f| len.saturating_sub(f.len) > 1024)
            })
    }

    /// Recheck up to `limit` held paths from where the last call stopped: the source still
    /// returns the exact bytes (digest) and, for a record, its signature still verifies under
    /// its author's key as the verified state has it. A change or a missing path is a sticky
    /// integrity error (0.3 §7.1): queries and writes fail until the host opens a fresh engine.
    /// A suspended read leaves the engine and the batch cursor intact.
    pub fn verify_batch(
        &mut self,
        limit: usize,
    ) -> std::result::Result<VerificationProgress, VerifyBatchError> {
        self.check_ready()?;
        let total = self.ix.have.len();
        if self.verify_cursor >= total {
            self.verify_cursor = 0;
        }
        let start = self.verify_cursor;
        let end = start.saturating_add(limit).min(total);
        let batch: Vec<String> = self
            .ix
            .have
            .keys()
            .skip(start)
            .take(end - start)
            .cloned()
            .collect();
        let read = self.source.read_for_audit(&batch).map_err(|Suspended| VerifyBatchError::Suspended)?;
        let mut read = read.into_iter();
        for p in &batch {
            let want = self.ix.have[p].sha;
            let bytes = match read.next() {
                Some(Ok(b)) => b,
                Some(Err(e)) => {
                    return Err(self
                        .poison(Failure::Unavailable(format!(
                            "integrity: {p} is no longer readable: {}",
                            e.0
                        )))
                        .into())
                }
                None => {
                    return Err(self
                        .poison(Failure::Unavailable(format!("integrity: {p} was not answered by the host")))
                        .into())
                }
            };
            self.stats.records_read += 1;
            if sha(&bytes) != want {
                return Err(self.poison(Failure::Refused(Reason::Fork)).into());
            }
            if matches!(paths::classify(p), Some(Kind::Op { .. })) {
                self.audit_signature(p, &bytes)?;
            }
        }
        self.verify_cursor = end;
        Ok(VerificationProgress {
            checked: end - start,
            remaining: total - end,
        })
    }

    fn audit_signature(&mut self, path: &str, bytes: &[u8]) -> Result<()> {
        let Ok((header, _)) = OperationHeader::parse(bytes) else {
            // Bytes that are no header where a record was covered: an integrity error, not a
            // pass.
            if self.rejudged.iter().any(|p| p == path) {
                return Err(self.poison(Failure::Refused(Reason::Fork)));
            }
            return Ok(());
        };
        let Some(member) = self.account.record_authority().member(&header.author) else {
            return Ok(());
        };
        let signing = member.request.signing.clone();
        let checked = crate::v05::signature::RawEnvelope::parse(
            bytes,
            crate::v05::encoding::bounds::OPERATION_HEADER_BODY,
            false,
        )
        .and_then(|e| OperationHeader::verify(&e, &signing));
        if checked.is_err() {
            return Err(self.poison(Failure::BadSignature(format!(
                "integrity: {path} no longer verifies"
            ))));
        }
        Ok(())
    }
}

/// Whether a path's bytes can be replaced (live slots and head marks): the only paths whose provider version matters.
pub fn is_replaceable(path: &str) -> bool {
    path.starts_with("state/") || path.starts_with("heads/")
}
/// Per namespace, SHA-256 (hex) over its operation paths in order, each followed by a newline.
fn op_digests<'a>(
    sorted: impl Iterator<Item = (&'a String, &'a Kind)>,
) -> BTreeMap<String, String> {
    let mut by_ns: BTreeMap<&str, Sha256> = BTreeMap::new();
    for (p, k) in sorted {
        if let Kind::Op { namespace, .. } = k {
            let h = by_ns.entry(namespace).or_default();
            h.update(p.as_bytes());
            h.update(b"\n");
        }
    }
    by_ns
        .into_iter()
        .map(|(ns, h)| (ns.to_string(), hex(&h.finalize())))
        .collect()
}
/// [`op_digests`] of a namespace the listing holds no operation of.
fn no_ops_digest() -> String {
    hex(&Sha256::digest(b""))
}
fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !crate::v05::encoding::is_lower_hex(s, 64) {
        return None;
    }
    let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    let mut out = [0u8; 32];
    for (i, p) in s.as_bytes().chunks_exact(2).enumerate() {
        out[i] = digit(p[0]) * 16 + digit(p[1]);
    }
    Some(out)
}
fn sha_of(e: &checkpoint::IndexEntry) -> [u8; 32] {
    let mut out = [0u8; 32];
    if e.sha256.len() == 64 {
        for (i, c) in e.sha256.as_bytes().chunks(2).enumerate() {
            out[i] = std::str::from_utf8(c)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .unwrap_or(0);
        }
    }
    out
}
