//! The authority history verifier (§8), following §8.7's state table.
//!
//! Sans-IO: [`verify_history`] takes the object set (entries, pending transitions, vetoes and
//! receipts, heads), the versioned folded state and retained objects of §17.2, and the
//! verifier's clock. The high-water mark detects rollback and never selects a branch. The verdict is a function of
//! those inputs only: it doesn't depend on the order of the objects (a property test checks
//! that), and nothing in this module reads a clock or storage.
//!
pub mod envelope;
pub mod home;
pub mod keyring;
pub mod late;
pub mod law;
mod state;
pub mod work;

#[cfg(test)]
pub(crate) mod stage1_tests;

pub use state::{
    check_pending_transition, check_pending_veto, Activation, Claim, CombinedLibrary, HomeStatus,
    MemberRecord, NotCurrent, Principal, State, Suspension,
};
pub(crate) use state::{awaits_recording, check_pending_veto_with, check_transition, descendants, TCheck};

use crate::v05::{Failure, Unknown};
use envelope::AuthEnvelope;
use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// How a transition is timed at a state (§8.7 "Times"), for the builders of recording entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionTiming {
    /// The transition's body digest.
    pub digest: String,
    /// The transition's `by`.
    pub by: String,
    /// The signer units.
    pub units: Vec<String>,
    /// Its due time, in ms.
    pub due_ms: i64,
    /// Its veto deadline, in ms.
    pub deadline_ms: i64,
    /// A full set: not vetoable, due at its latest receipt.
    pub full_set: bool,
    /// Removal-only (§8.7).
    pub removal_only: bool,
}

/// Judge `transition` with its chosen `receipts` at state `s` (§8.7 "Validity of T at an
/// entry E") and report its timing. The same judgement `activate`, `vetoed` and `suspend`
/// make; any failure is that entry's failure.
pub fn transition_timing(
    s: &State,
    transition: &[u8],
    receipts: &[Vec<u8>],
) -> Result<TransitionTiming, Failure> {
    let t = state::check_transition(s, transition, receipts, true, true)?;
    Ok(TransitionTiming {
        digest: t.digest,
        by: t.by,
        units: t.units.into_iter().collect(),
        due_ms: t.due_ms,
        deadline_ms: t.deadline_ms,
        full_set: t.full_set,
        removal_only: t.removal_only,
    })
}

/// The homes whose receipts an entry recording the held `transition` in `s` need not carry: the
/// homes a full set revokes, as its witnesses leave them out (§8.7 validity 2); none otherwise.
pub(crate) fn transition_receipt_exempt(s: &State, transition: &[u8]) -> Vec<String> {
    state::transition_receipt_exempt(s, transition)
}

/// Check a held transition the way a home does before it receipts it: the transition's own
/// checks, its unknown content, that it is not already recorded, and that its delta would
/// apply at the head (a transition that would be void at activation is refused here).
pub fn check_admissible_transition(s: &State, transition: &[u8]) -> Result<(), Failure> {
    state::admission_transition(s, transition).map(|_| ())
}

/// Judge a receipt of `object` (issued at `object_issued_ms`) as the verifier does (§13.5): shape,
/// a current home's key, the object, the window. Returns the home and `received`. The write side
/// uses this one function, so a builder never treats a receipt differently from the verifier.
pub fn check_receipt(
    s: &State,
    bytes: &[u8],
    object: &str,
    object_issued_ms: i64,
) -> Result<(String, i64), Failure> {
    state::check_receipt(s, bytes, object, object_issued_ms)
}

/// The members a transition's `change` would add, judged as at activation in `s` with
/// `issued_ms` (§9.3 "A grant inside a transition"): the same function the verifier applies, so
/// the write side refuses at prepare what a verifier would find void.
#[cfg(feature = "v5-writers")]
pub(crate) fn check_transition_members(
    s: &State,
    change: &serde_json::Map<String, serde_json::Value>,
    issued_ms: i64,
) -> Result<(), Failure> {
    state::transition_members(s, change, s.seq() + 1, issued_ms, false).map(|_| ())
}

impl State {
    /// The `issued` of the last verified entry, in ms.
    pub fn last_issued_ms(&self) -> i64 {
        self.last_issued()
    }
}

/// What the verifier holds.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Objects {
    /// Authority entry envelopes, any order, possibly conflicting.
    pub entries: Vec<Vec<u8>>,
    /// Transitions, vetoes and receipts held outside the history.
    pub pending: Vec<Vec<u8>>,
    /// Head envelopes.
    pub heads: Vec<Vec<u8>>,
    /// The laws of other libraries this verifier checked itself and judges these entries by, so
    /// whoever writes over these objects judges as whoever reads them. Never taken from a peer.
    #[serde(skip)]
    pub libraries: law::VerifiedLibraries,
}

/// Locally trusted verifier state (§17.2). Persist atomically; never accept a checkpoint
/// supplied by a peer. The retained objects allow earlier conflicts to be reconsidered.
#[derive(Clone, Debug, Default)]
pub struct Persisted {
    libraries: law::LibrarySnapshot,
    /// The highest accepted `(seq, digest)`.
    pub high_water: Option<(u64, String)>,
    checkpoint: Option<SharedCheckpoint>,
    /// Per home member ID, the highest `(seq, digest)` of a head accepted from it (§13.3).
    head_marks: BTreeMap<String, (u64, String)>,
    /// The stop this verifier once verified for the account (§1 "A stop"): `(seq, layout)`. A floor,
    /// as the head marks are: local memory that evidence going missing never undoes.
    stop_floor: Option<(u64, Option<u64>)>,
    /// This process folded the checkpoint's state from the genesis of its own objects, under these
    /// rules (directly, or by resuming a checkpoint that was). Never stored: a checkpoint read from
    /// bytes may have been written by another verifier, so it is not known until it is rebuilt.
    folded_here: bool,
    /// Entries of this device that reached the home too late for it to take (§13.1 Clock), by body
    /// digest. They are held and neither they nor what follows them stands.
    late: BTreeSet<String>,
    /// The place in the history up to which the library's home may have had it, as far as this device can tell: what
    /// was already here when this state began, and what the home that decides served. A home that lacks any of it
    /// went back, so nothing up to here is ever late. `None` until the engine that opened the files says.
    recorded: Option<u64>,
    /// The place up to which the home is only supposed to have had it, because of who made what is there: 0 for none.
    /// It counts against what a home says, and not against what whoever made a change says of it beside the files.
    supposed: u64,
}

/// Current format of a local history checkpoint.
/// 9: the state holds namespaces declared after creation and their kind documents, and an
/// older build stopped at `namespace.add`, so its checkpoints (and the stop they hold) are
/// rebuilt.
/// 10: record grants retain their history across `widen`, and pre-widen stops are rebuilt.
/// 11: one format for both 0.6 lines: stops at the authority entries for v2 kinds, namespace
/// grants and member links are replayed too (a build of the other line also wrote 10).
/// 12: the state holds the account's constitution (its law, derived from the keyring until a
/// law is adopted). A 0.6 checkpoint has none, so it is folded again from its objects.
/// 13: module projections use namespace-tagged local engine checkpoints.
/// 14: the constitution holds the laws of the accounts the library owns (its apps and
/// machines). An earlier build would drop them, so its checkpoints are folded again.
/// 15: replay law changes to retire vault slots belonging to removed controllers.
/// 16: a member keeps the approver's grant it was let in under.
/// 18: 1.0 libraries, and a law that asks new keys for a proof.
/// 19: homes, importers and links come in by a change of law, and a derived law names the acts
/// that let members in and its recovery keys.
/// 20: writing kept from a member that stays names chains by their heads.
/// 21: grants end without a change of law.
/// 22: a member keeps every share it was given, and an epoch names its key.
/// 23: who was ended without a change of law, until the next one.
/// 24: writing whose time limit ran out before a change of law keeps what was written in time.
/// 25: the documents of the rules a law names, and records held by one.
/// 26: kinds with a `basis` or a `maker`, which an earlier build refused.
/// 27: a 1.0 library settles a fork by a law entry, and what a member signs for itself alone gives
/// way to an entry judged by the law.
/// 28: what an owner's device wrote is closed when it stops being one, and writing that ran out by the
/// next change of law.
/// 29: an entry names the recording of the entry before it, and a device's own ends of sessions count.
/// 30: a change of law may keep what a permission that stays had written.
/// 32: what an entry keeps that is no change of law is asked about under the law before it.
/// 33: a `vault` or `keyring` entry with a field nobody has is set aside, and several may make a vault.
/// 34: a key that may only let members in ends those it let in.
const CHECKPOINT_VERSION: u32 = 34;

fn saved_libraries(checkpoint: &serde_json::Value) -> law::LibrarySnapshot {
    serde_json::from_value(checkpoint["libraries"].clone()).unwrap_or_default()
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Checkpoint {
    #[serde(default)]
    libraries: law::LibrarySnapshot,
    version: u32,
    now_ms: i64,
    state: Option<State>,
    objects: Objects,
    conflicts: bool,
    /// A law entry was set aside. Revisit it on replay so its verdict is preserved.
    #[serde(default)]
    law_set_aside: bool,
    /// Earliest time a candidate held at a decided seq comes due (format 2).
    held_until: Option<i64>,
    high_water: Option<(u64, String)>,
    /// Per home, the highest accepted head (format 4).
    head_marks: BTreeMap<String, (u64, String)>,
    /// The seq at which the verdict stopped the reader (format 7, [`Verdict::stopped`]).
    stopped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    required_version: Option<String>,
    /// The stop this verifier once verified, kept as a floor (additive: absent means none).
    #[serde(default)]
    stop_floor: Option<(u64, Option<u64>)>,
    /// [`Persisted::late`] (additive: absent means none).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    late: BTreeSet<String>,
    /// [`Persisted::recorded`] (additive: absent means none, as in a home's own state).
    #[serde(default, skip_serializing_if = "nothing_recorded")]
    recorded: Option<u64>,
    /// [`Persisted::supposed`] (additive: absent means none).
    #[serde(default, skip_serializing_if = "nothing_supposed")]
    supposed: u64,
}

fn nothing_supposed(seq: &u64) -> bool {
    *seq == 0
}

/// A mark at the start says no more than none: a state that was saved is never taken for a new one.
fn nothing_recorded(seq: &Option<u64>) -> bool {
    seq.unwrap_or(0) == 0
}

/// Verifier snapshots are immutable in normal use. Clones retain the verified state and objects.
#[derive(Clone, Debug)]
struct SharedCheckpoint(Arc<Checkpoint>);

impl std::ops::Deref for SharedCheckpoint {
    type Target = Checkpoint;

    fn deref(&self) -> &Checkpoint {
        &self.0
    }
}

#[cfg(test)]
impl std::ops::DerefMut for SharedCheckpoint {
    fn deref_mut(&mut self) -> &mut Checkpoint {
        Arc::make_mut(&mut self.0)
    }
}

impl Persisted {
    /// Begin a fold with a snapshot of the other libraries verified by this home.
    pub fn from_libraries(libraries: &law::VerifiedLibraries) -> Self {
        Self {
            libraries: libraries.0.clone(),
            ..Self::default()
        }
    }

    /// A rollback marker without a folded state.
    pub fn high_water(seq: u64, digest: String) -> Self {
        Self {
            libraries: Default::default(),
            high_water: Some((seq, digest)),
            checkpoint: None,
            head_marks: BTreeMap::new(),
            stop_floor: None,
            folded_here: false,
            late: BTreeSet::new(),
            recorded: None,
            supposed: 0,
        }
    }

    /// Whether the entry with this body digest came to the home too late.
    pub(crate) fn is_late(&self, digest: &str) -> bool {
        self.late.contains(digest)
    }

    /// The entries that came to the home too late, by body digest.
    pub(crate) fn late_entries(&self) -> impl Iterator<Item = &String> {
        self.late.iter()
    }

    pub(crate) fn has_late(&self) -> bool {
        !self.late.is_empty()
    }

    /// Up to where the library's home may have had the history, as far as this device can tell.
    pub(crate) fn recorded(&self) -> Option<u64> {
        self.recorded
    }

    /// The home may have the history up to `seq`. It never goes back.
    pub(crate) fn note_recorded(&mut self, seq: u64) {
        self.recorded = self.recorded.max(Some(seq));
    }

    /// Up to where the home is only supposed to have had the history.
    pub(crate) fn supposed(&self) -> u64 {
        self.supposed
    }

    pub(crate) fn suppose(&mut self, seq: u64) {
        self.supposed = seq;
    }

    /// The late entries among these, which come in the order of their seqs, and all that goes on
    /// from one: none of them stands.
    fn late_and_after<'a>(&self, entries: impl Iterator<Item = &'a Entry>) -> BTreeSet<String> {
        let mut late = BTreeSet::new();
        if self.late.is_empty() {
            return late;
        }
        for e in entries {
            if self.late.contains(&e.env.digest) || e.previous.as_ref().is_some_and(|p| late.contains(p)) {
                late.insert(e.env.digest.clone());
            }
        }
        late
    }

    /// Whether the entry `digest` of `objects` came to the home too late, or goes on from one that did.
    pub(crate) fn came_late(&self, objects: &Objects, digest: &str) -> bool {
        !self.late.is_empty() && self.late_in(objects).contains(digest)
    }

    /// The entries of `objects` that came too late, and what goes on from them.
    fn late_in(&self, objects: &Objects) -> BTreeSet<String> {
        let mut held: Vec<Entry> = objects.entries.iter().filter_map(|b| parse_entry(b).ok()).collect();
        held.sort_by_key(|e| e.seq);
        self.late_and_after(held.iter())
    }

    /// `objects` without the entries that came too late and what goes on from them, for whoever
    /// judges them without this state.
    pub(crate) fn without_late<'a>(&self, objects: &'a Objects) -> Cow<'a, Objects> {
        if self.late.is_empty() {
            return Cow::Borrowed(objects);
        }
        let late = self.late_in(objects);
        let mut kept = objects.clone();
        kept.entries.retain(|b| !parse_entry(b).is_ok_and(|e| late.contains(&e.env.digest)));
        Cow::Owned(kept)
    }

    /// This state with the entry `digest` held as one that came to the home too late, or no longer
    /// so. The history is folded again from its objects.
    pub(crate) fn with_late(&self, digest: &str, late: bool) -> Self {
        let mut p = self.without_checkpoint();
        if late {
            p.late.insert(digest.to_owned());
        } else {
            p.late.remove(digest);
        }
        p
    }

    /// The seq at which the checkpointed verdict stopped the reader (§1 "A stop",
    /// [`Verdict::stopped`]), so a host that reads its checkpoint before replaying can refuse
    /// to build and answer nothing new.
    pub fn stopped(&self) -> Option<u64> {
        self.checkpoint.as_ref().and_then(|cp| cp.stopped)
    }

    pub(crate) fn required_version(&self) -> Option<String> {
        self.checkpoint
            .as_ref()?
            .required_version
            .clone()
            .filter(|version| newer_release(version))
    }

    /// The stop this verifier once verified for the account, `(seq, layout)` (§1 "A stop"): a floor
    /// that holds even when the evidence of the raise is no longer held. Never cleared.
    pub fn stop_floor(&self) -> Option<(u64, Option<u64>)> {
        self.stop_floor
    }
    /// Record a verified stop as the floor. Monotone: the first stop recorded stays.
    pub fn with_stop_floor(mut self, seq: u64, layout: Option<u64>) -> Self {
        if self.stop_floor.is_none() {
            self.stop_floor = Some((seq, layout));
        }
        self
    }

    /// This verifier's high-water mark for `home`: the highest head `(seq, digest)` it accepted.
    pub fn head_mark(&self, home: &str) -> Option<(u64, &str)> {
        self.head_marks.get(home).map(|(s, d)| (*s, d.as_str()))
    }

    /// Set the mark for `home` (the verifier's own storage; never taken from a peer).
    pub fn with_head_mark(mut self, home: &str, seq: u64, digest: &str) -> Self {
        self.head_marks.insert(home.into(), (seq, digest.into()));
        self
    }

    /// Verify a head (§13.3) against the held history and this verifier's mark for its home,
    /// without recording it: a head behind the mark is `refused:rollback`.
    pub fn check_head(
        &self,
        envelope: &[u8],
        ctx: crate::v05::heads::HeadContext<'_>,
    ) -> crate::v05::Result<crate::v05::heads::Head> {
        let by = crate::v05::heads::head_by(envelope);
        let mark = by.as_deref().and_then(|b| self.head_mark(b));
        crate::v05::heads::verify_head_with_mark(envelope, ctx, mark)
    }

    /// [`Persisted::check_head`], then raise the mark for the head's home when it is higher.
    /// Persist the result with the checkpoint.
    pub fn accept_head(
        &mut self,
        envelope: &[u8],
        ctx: crate::v05::heads::HeadContext<'_>,
    ) -> crate::v05::Result<crate::v05::heads::Head> {
        let head = self.check_head(envelope, ctx)?;
        let higher = self
            .head_marks
            .get(head.by())
            .is_none_or(|(seq, _)| head.seq() > *seq);
        if higher {
            self.head_marks.insert(
                head.by().to_string(),
                (head.seq(), head.digest().to_string()),
            );
        }
        Ok(head)
    }

    /// Save a verdict and the exact objects used to obtain it. Verification is repeated here
    /// so callers cannot accidentally pair a folded state with a different object set.
    pub fn checkpoint(objects: &Objects, previous: &Self, now_ms: i64) -> Self {
        let all = merged_objects(objects, previous);
        work::verification();
        let (verdict, resumed) = match resume_unchanged(objects, previous, now_ms) {
            Some(v) => (v, true),
            None => replay_resumed(objects, previous, now_ms),
        };
        Self::from_verdict(all, previous, now_ms, verdict, resumed)
    }

    /// Pair a verifier result with the exact objects and clock it used.
    fn from_verdict(
        mut all: Objects,
        previous: &Self,
        now_ms: i64,
        verdict: Verdict,
        resumed: bool,
    ) -> Self {
        let high_water = previous
            .high_water
            .clone()
            .filter(|(seq, _)| verdict.rollback && *seq >= verdict.branch.len() as u64)
            .or_else(|| {
                verdict
                    .branch
                    .last()
                    .map(|d| (verdict.branch.len() as u64, d.clone()))
            });
        all.libraries.0.extend(&previous.libraries);
        let libraries = all.libraries.0.clone();
        Self {
            libraries: libraries.clone(),
            high_water: high_water.clone(),
            head_marks: previous.head_marks.clone(),
            stop_floor: previous.stop_floor,
            folded_here: !resumed || previous.folded_here,
            late: previous.late.clone(),
            recorded: previous.recorded,
            supposed: previous.supposed,
            checkpoint: Some(SharedCheckpoint(Arc::new(Checkpoint {
                libraries,
                version: CHECKPOINT_VERSION,
                now_ms,
                state: verdict.state,
                objects: all,
                conflicts: !verdict.conflicts.is_empty()
                    || matches!(verdict.stop, Some(Stop::Fork { .. })),
                law_set_aside: !verdict.set_aside.is_empty(),
                held_until: verdict.held_until,
                high_water,
                head_marks: previous.head_marks.clone(),
                stopped: verdict.stopped,
                required_version: verdict.required_version,
                stop_floor: previous.stop_floor,
                late: previous.late.clone(),
                recorded: previous.recorded,
                supposed: previous.supposed,
            }))),
        }
    }

    /// [`Persisted::checkpoint`] whose retained heads are exactly `objects.heads` (0.5.7). When
    /// `previous` retained a head `objects` no longer holds (the account pruned it), the verdict
    /// is computed again from `objects` alone, never from a folded state that saw the dropped
    /// head, so the saved verdict is the one a replay of the retained objects gives. Otherwise it
    /// is [`Persisted::checkpoint`]. The head marks, the high-water mark and
    /// the stop floor are kept either way.
    pub fn checkpoint_exact(objects: &Objects, previous: &Self, now_ms: i64) -> Self {
        let dropped = previous
            .objects()
            .is_some_and(|o| o.heads.iter().any(|h| !objects.heads.contains(h)));
        if dropped {
            Self::checkpoint(objects, &previous.without_checkpoint(), now_ms)
        } else {
            Self::checkpoint(objects, previous, now_ms)
        }
    }

    /// The verifier clock the folded checkpoint was made at, when there is one (0.5.7).
    pub fn checkpoint_clock(&self) -> Option<i64> {
        self.checkpoint.as_ref().map(|cp| cp.now_ms)
    }

    /// This state without its folded checkpoint (0.5.7): the head marks, the high-water mark and
    /// the stop floor are kept, and a stop the checkpoint recorded becomes the stop floor,
    /// so nothing a replay cannot recompute is lost. A verifier given it replays the history.
    pub fn without_checkpoint(&self) -> Self {
        let mut p = Self {
            libraries: self.libraries.clone(),
            high_water: self.high_water.clone(),
            head_marks: self.head_marks.clone(),
            stop_floor: self.stop_floor,
            // No fold is carried, so there is none this process could vouch for.
            folded_here: false,
            checkpoint: None,
            late: self.late.clone(),
            recorded: self.recorded,
            supposed: self.supposed,
        };
        if let Some(seq) = self.stopped() {
            p = p.with_stop_floor(seq, None);
        }
        p
    }

    /// Serialize a locally trusted checkpoint, including its format version.
    pub fn to_bytes(&self) -> crate::v05::Result<Vec<u8>> {
        let cp = self
            .checkpoint
            .as_ref()
            .ok_or_else(|| crate::v05::malformed("no folded checkpoint"))?;
        let cp = &**cp;
        let cp = if cp.high_water == self.high_water
            && cp.head_marks == self.head_marks
            && cp.stop_floor == self.stop_floor
            && cp.recorded.unwrap_or(0) == self.recorded.unwrap_or(0)
            && cp.supposed == self.supposed
        {
            Cow::Borrowed(cp)
        } else {
            let mut cp = cp.clone();
            cp.high_water = self.high_water.clone();
            cp.head_marks = self.head_marks.clone();
            cp.stop_floor = self.stop_floor;
            cp.recorded = self.recorded;
            cp.supposed = self.supposed;
            Cow::Owned(cp)
        };
        serde_json::to_vec(cp.as_ref()).map_err(|e| crate::v05::malformed(e.to_string()))
    }

    /// Restore bytes from the caller's trusted storage, never from the network.
    pub fn from_bytes(bytes: &[u8]) -> crate::v05::Result<Self> {
        let mut cp: Checkpoint =
            serde_json::from_slice(bytes).map_err(|e| crate::v05::malformed(e.to_string()))?;
        crate::v05::require(
            cp.version == CHECKPOINT_VERSION,
            "unknown checkpoint version",
        )?;
        if let Some(state) = &cp.state {
            state.check_checkpoint_shape()?;
        }
        check_head_marks(&cp.head_marks)?;
        cp.objects.libraries.0 = cp.libraries.clone();
        Ok(Self {
            libraries: cp.libraries.clone(),
            high_water: cp.high_water.clone(),
            head_marks: cp.head_marks.clone(),
            stop_floor: cp.stop_floor,
            folded_here: false,
            late: cp.late.clone(),
            recorded: Some(cp.recorded.unwrap_or(0)),
            supposed: cp.supposed,
            checkpoint: Some(SharedCheckpoint(Arc::new(cp))),
        })
    }

    /// Rebuild a checkpoint from retained objects. Recover local head marks and the stop floor
    /// only from a checkpoint of the current format; the laws of other libraries, which the
    /// objects do not hold, from any. Never call this with bytes from a peer.
    pub fn rebuild(objects: &Objects, bytes: &[u8], now_ms: i64) -> Self {
        let saved: serde_json::Value = serde_json::from_slice(bytes).unwrap_or_default();
        if saved["version"].as_u64() != Some(u64::from(CHECKPOINT_VERSION)) {
            // The entry that stopped the reader is on no verified branch, so the store may not
            // have it. The checkpoint does, and reading it again stops this version or doesn't.
            let previous = Self { libraries: saved_libraries(&saved), ..Self::default() };
            let kept = serde_json::from_value(saved["objects"].clone()).unwrap_or_default();
            let all = with_objects(objects.clone(), &kept);
            return Self::checkpoint(&all, &previous, now_ms);
        }
        let marks = saved
            .get("head_marks")
            .cloned()
            .and_then(|m| serde_json::from_value::<BTreeMap<String, (u64, String)>>(m).ok())
            .filter(|m| check_head_marks(m).is_ok())
            .unwrap_or_default();
        let floor = saved
            .get("stop_floor")
            .cloned()
            .and_then(|f| serde_json::from_value::<Option<(u64, Option<u64>)>>(f).ok())
            .flatten();
        let previous = Self {
            libraries: saved_libraries(&saved),
            head_marks: marks,
            stop_floor: floor,
            late: serde_json::from_value(saved["late"].clone()).unwrap_or_default(),
            recorded: Some(saved["recorded"].as_u64().unwrap_or(0)),
            supposed: saved["supposed"].as_u64().unwrap_or(0),
            ..Self::default()
        };
        Self::checkpoint(objects, &previous, now_ms)
    }

    /// A stored checkpoint of another format, folded again from the objects it holds itself and
    /// at its own verifier clock: for a home, which keeps its objects nowhere else. As with
    /// [`Persisted::rebuild`], head marks and a stop floor of another format are not carried
    /// over. A checkpoint of the current format is never rebuilt here: its refusal stands.
    pub(crate) fn refold_other_format(bytes: &[u8]) -> crate::v05::Result<Self> {
        let unknown = || crate::v05::malformed("unknown checkpoint version");
        let saved: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| unknown())?;
        let version = saved["version"].as_u64().ok_or_else(unknown)?;
        crate::v05::require(
            version != u64::from(CHECKPOINT_VERSION),
            "unreadable checkpoint",
        )?;
        let objects: Objects =
            serde_json::from_value(saved["objects"].clone()).map_err(|_| unknown())?;
        let now_ms = saved["now_ms"].as_i64().ok_or_else(unknown)?;
        // The laws of other libraries its entries were judged by are held nowhere else either.
        let initial = Self { libraries: saved_libraries(&saved), ..Self::default() };
        let verdict = verify_history(&objects, &initial, now_ms);
        // Check the accepted branch before rebuilding discards the old checkpoint.
        if !saved["state"].is_null() {
            let accepted: Vec<String> =
                serde_json::from_value(saved["state"]["digests"].clone()).map_err(|_| unknown())?;
            verdict.check_home_replay(&accepted)?;
        }
        Ok(Self::from_verdict(
            merged_objects(&objects, &initial),
            &initial,
            now_ms,
            verdict,
            false,
        ))
    }

    /// Objects retained for rollback, conflict reconsideration and call-view construction.
    pub fn objects(&self) -> Option<&Objects> {
        self.checkpoint.as_ref().map(|cp| &cp.objects)
    }

    /// The home can append without rejudging the prefix only when the prefix was
    /// folded here and there are no receipts or competing heads to reconsider.
    fn can_append_home_entry(&self, now_ms: i64) -> bool {
        resume_point(&Objects::default(), self, now_ms).is_some()
            && self
                .objects()
                .is_some_and(|o| o.heads.is_empty() && o.pending.is_empty())
    }

    /// Run the normal candidate fold over just the new entry. The caller has
    /// established that this entry extends a complete, locally folded prefix.
    fn judge_home_append(&self, entry: &Entry, now_ms: i64) -> Option<Verdict> {
        // A `settle` is judged by the law before the entry it keeps too, which takes the whole history.
        if entry.settles().is_some() {
            return None;
        }
        work::verification();
        let mut verdict = resume_unchanged(&Objects::default(), self, now_ms)?;
        // Built on another recording than this state is, it finds another state.
        let st = verdict.state.take().filter(|st| entry.recorded.as_deref() == st.recording())?;
        let prepared = st.prepared.clone();
        let by_seq = BTreeMap::from([(entry.seq, vec![Ok(entry.clone())])]);
        let folder = Folder {
            libraries: &self.libraries,
            prepared,
            by_seq: &by_seq,
            fork_entries: OnceCell::new(),
            parse_failures: &BTreeMap::new(),
            pending: &state::Pending::default(),
            heads: &state::HeadSet::default(),
            now_ms,
            before: RefCell::default(),
        };
        let next = folder.run(Some(st), &mut verdict, true);
        finish_verdict(&mut verdict, next, self);
        if verdict.stopped.is_none() {
            verdict.required_version = None;
        }
        Some(verdict)
    }

    /// The state after `entry` right after `s`, by the time in `recording` and no receipt of it. A
    /// `settle` is judged by the law before the entry it keeps too.
    fn preview(
        &self,
        s: &State,
        entry: &Entry,
        recording: Option<i64>,
        now_ms: i64,
    ) -> Result<State, state::Outcome> {
        let recording = recording.map(|at| (entry.env.digest.clone(), at));
        let heads = state::HeadSet::default();
        let pending = state::Pending { recording: recording.clone(), ..Default::default() };
        // Before the history is read for it, it has to hold where it stands.
        let next = state::apply(s, entry, &pending, &heads, now_ms)?;
        let Some(held) = self.objects().filter(|_| entry.settles().is_some()) else { return Ok(next) };
        let mut by_seq: BTreeMap<u64, Vec<Result<Entry, Failure>>> = BTreeMap::new();
        for e in held.entries.iter().filter_map(|bytes| parse_entry(bytes).ok()) {
            by_seq.entry(e.seq).or_default().push(Ok(e));
        }
        let mut pending = state::Pending::parse(&held.pending);
        pending.carried(by_seq.values().flatten().flatten());
        pending.receipts.remove(&entry.env.digest);
        pending.recording = recording;
        let folder = Folder {
            libraries: &self.libraries,
            prepared: s.prepared.clone(),
            by_seq: &by_seq,
            fork_entries: OnceCell::new(),
            parse_failures: &BTreeMap::new(),
            pending: &pending,
            heads: &heads,
            now_ms,
            before: RefCell::default(),
        };
        folder.step(s, entry)
    }

    /// Whether the history would end at `entry`, with no fork left, if it were recorded now.
    fn would_end_at(&self, objects: &Objects, entry: &Entry, now_ms: i64) -> bool {
        let (verdict, _) = replay_recording(objects, self, now_ms, Some(entry));
        verdict.stop.is_none() && verdict.branch.last() == Some(&entry.env.digest)
    }

    /// Whether `entry`, right after `s`, is valid or not by the time its ordering home records it.
    fn turns_on_recording(&self, s: &State, entry: &Entry, now_ms: i64) -> bool {
        let awaits = || matches!(self.preview(s, entry, None, now_ms), Err(state::Outcome::Held(_)));
        state::turns_on_recording(s, entry, now_ms).unwrap_or(false) || (entry.settles().is_some() && awaits())
    }
}

/// Head marks are local storage, so this is corruption detection: member IDs, seqs and digests of
/// the right shape, and a bounded count (§8.7 allows 8 homes; marks of revoked homes may linger).
fn check_head_marks(marks: &BTreeMap<String, (u64, String)>) -> crate::v05::Result<()> {
    let hex = |s: &str, n: usize| {
        s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    crate::v05::require(
        marks.len() <= 64
            && marks.iter().all(|(home, (seq, digest))| {
                hex(home, 32)
                    && (1..=crate::v05::encoding::bounds::MAX_INTEGER).contains(seq)
                    && hex(digest, 64)
            }),
        "invalid head marks",
    )
}

fn merged_objects(objects: &Objects, persisted: &Persisted) -> Objects {
    let mut kept = persisted.objects().cloned().unwrap_or_default();
    kept.libraries.0.extend(&persisted.libraries);
    with_objects(kept, objects)
}

fn with_objects(mut all: Objects, objects: &Objects) -> Objects {
    for (dst, src) in [
        (&mut all.entries, &objects.entries),
        (&mut all.pending, &objects.pending),
        (&mut all.heads, &objects.heads),
    ] {
        let mut seen: std::collections::BTreeSet<Vec<u8>> = dst.iter().cloned().collect();
        for bytes in src {
            if seen.insert(bytes.clone()) {
                dst.push(bytes.clone());
            }
        }
    }
    all.libraries.0.extend(&objects.libraries.0);
    all
}

/// Why verification stopped before the end of the branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The entry at `seq` failed with `failure`.
    Failed {
        /// Seq of the failing entry.
        seq: u64,
        /// The §8.5 result.
        failure: Failure,
    },
    /// The entry at `seq` is held.
    Held {
        /// Seq of the held entry.
        seq: u64,
        /// Why.
        why: String,
    },
    /// An unresolved fork at `seq` (§8.6 rule 3).
    Fork {
        /// Seq of the conflict.
        seq: u64,
    },
}

/// The verdict over an object set.
#[derive(Clone, Debug)]
pub struct Verdict {
    /// The verified branch: body digests from seq 1.
    pub branch: Vec<String>,
    /// The folded state at the last verified entry (absent when the genesis failed).
    pub state: Option<State>,
    /// Why verification stopped, if it did before the branch ended.
    pub stop: Option<Stop>,
    /// Refused law, successor and post-freeze envelopes by SHA-256 of the received bytes.
    pub set_aside: BTreeMap<String, Failure>,
    /// The persisted high-water mark is not on this branch, or beyond it (§13.3).
    pub rollback: bool,
    /// Only unauthenticated candidates failed at the next sequence.
    pub(crate) unverified_suffix: bool,
    /// Conflicts decided by §8.6, as `(seq, standing digest, losing digests)`.
    pub conflicts: Vec<(u64, String, Vec<String>)>,
    /// The earliest clock time at which a candidate that was held at an already decided seq
    /// is judged again (§8.1, §17.2). A resumed verifier replays once the clock reaches it.
    pub held_until: Option<i64>,
    /// `Some(seq)` when the reader is **stopped** for the account (§1 "A stop"): its verdict on
    /// the authority entry at `seq` is `newerFormat` (its verified history ends before it), or the
    /// activation at `seq` raised the layout above 2 and is final on the verified branch (the
    /// branch runs through the entry that made it final; nothing after is applied). A raise that
    /// is still provisional stops nothing. A stopped reader trusts nothing new: every call it
    /// verifies is `unavailable`
    /// whatever seq the call names (§12.3 step 4), it accepts no head (§13.3), admits no record
    /// or live candidate it had not admitted before the stop (each is held, §11.5), answers no
    /// question of currency, membership or access, and its host builds nothing. What it showed
    /// before may stay on screen, marked as from a stopped account. A home follows §13.6.
    /// Derived from [`Verdict::stop`]; [`Persisted`] carries it in the checkpoint.
    pub stopped: Option<u64>,
    /// The release that introduced the authenticated entry's declared format, when known.
    pub(crate) required_version: Option<String>,
}
impl Verdict {
    /// Only the verifier's conflict resolution can replace an accepted entry.
    /// A held or stopped suffix already has its own explicit outcome.
    fn check_home_replay(&self, accepted: &[String]) -> crate::v05::Result<()> {
        let Some((index, lost)) = accepted
            .iter()
            .enumerate()
            .find(|(i, body)| self.branch.get(*i) != Some(*body))
        else {
            return Ok(());
        };
        if self.branch.len() == index && self.stop.is_some() {
            return Ok(());
        }
        if !self
            .conflicts
            .iter()
            .any(|(seq, _, displaced)| *seq == index as u64 + 1 && displaced.contains(lost))
        {
            return Err(Failure::Unavailable(
                "the home could not replay a previously accepted entry".into(),
            ));
        }
        Ok(())
    }

    /// Input for a local action builder. The complete set stays held for reporting and replay.
    pub(crate) fn writable_objects<'a>(
        &self,
        objects: &'a Objects,
    ) -> std::borrow::Cow<'a, Objects> {
        if !self.unverified_suffix {
            return std::borrow::Cow::Borrowed(objects);
        }
        let mut prefix = objects.clone();
        let seq = self.branch.len() as u64 + 1;
        prefix.entries.retain(|bytes| {
            if state::raw_seq(bytes) != Some(seq) {
                return true;
            }
            // Candidates on another branch may still be needed to judge an earlier conflict.
            parse_entry(bytes).is_ok_and(|entry| entry.previous.as_ref() != self.branch.last())
        });
        std::borrow::Cow::Owned(prefix)
    }

    /// True when the reader is stopped for the account ([`Verdict::stopped`], §1 "A stop").
    pub fn is_stopped(&self) -> bool {
        self.stopped.is_some()
    }
    /// The §1 result code of the verification: `ok`, `held`, `refused:fork` or a failure's.
    pub fn code(&self) -> String {
        match &self.stop {
            None => "ok".into(),
            Some(Stop::Failed { failure, .. }) => failure.code(),
            Some(Stop::Held { .. }) => "held".into(),
            Some(Stop::Fork { .. }) => "refused:fork".into(),
        }
    }
    /// The seq the code refers to: the stopping entry, or the last verified seq.
    pub fn seq(&self) -> u64 {
        match &self.stop {
            Some(Stop::Failed { seq, .. })
            | Some(Stop::Held { seq, .. })
            | Some(Stop::Fork { seq }) => *seq,
            None => self.branch.len() as u64,
        }
    }
}

/// A parsed entry with its header.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub env: AuthEnvelope,
    pub seq: u64,
    pub previous: Option<String>,
    /// The recording by which the entry before it is allowed, as [`law::written_receipt`] writes it.
    pub recorded: Option<String>,
    pub issued: i64,
    pub by: String,
    pub kind: String,
    pub size: usize,
    /// The exact envelope bytes: several envelopes over one body are one object (§2.2), and
    /// the verifier judges them in byte order.
    pub raw: Vec<u8>,
}

impl Entry {
    /// The receipt it carries for the entry before it.
    fn carried(&self) -> Option<Vec<u8>> {
        crate::v05::encoding::decode_base64(self.recorded.as_deref()?, crate::v05::encoding::bounds::RECEIPT_ENVELOPE).ok()
    }
    fn is_enactment(&self) -> bool {
        self.is_law() && self.env.value["operation"] == "enact"
    }
    fn needs_law_recording(&self) -> bool {
        self.is_law()
            && matches!(
                self.env.value["operation"].as_str(),
                Some("propose" | "proposeRecovery" | "act")
            )
    }

    /// What a `settle` keeps at a forked place: the place, and the digest of the entry there.
    fn settles(&self) -> Option<(u64, &str)> {
        let kept = &self.env.value["kept"];
        let settle = self.is_law() && self.env.value["operation"] == "settle";
        settle.then(|| Some((kept["seq"].as_u64()?, kept["digest"].as_str()?))).flatten()
    }

    fn is_law_act(&self) -> bool {
        self.is_law() && self.env.value["operation"] == "act"
    }

    pub(crate) fn is_law(&self) -> bool {
        self.protocol() == law::PROTOCOL && self.kind == "law"
    }

    /// Whether the entry carries the 1.0 marker.
    pub(crate) fn is_v1(&self) -> bool {
        self.protocol() == law::PROTOCOL
    }

    /// The marker the entry carries, one [`entry_from_envelope`] knows.
    pub(crate) fn protocol(&self) -> &str {
        self.env.value["protocol"].as_str().unwrap_or_default()
    }
}

/// Release names for formats whose first reader is known. A kind suffix is not a release number.
pub(crate) fn entry_format_version(kind: &str) -> Option<&'static str> {
    match kind {
        "namespace.add.v2" | "kind.update" | "member.link" => Some("0.6.0"),
        _ => None,
    }
}

/// A displayable release is a canonical numeric triplet strictly ahead of this build.
/// A release of the same triplet is newer than a prerelease of that triplet.
pub(crate) fn newer_release(version: &str) -> bool {
    fn triplet(version: &str) -> Option<[u32; 3]> {
        let mut parts = version.split('.');
        let mut numbers = [0; 3];
        for number in &mut numbers {
            let part = parts.next()?;
            if part.is_empty()
                || (part.len() > 1 && part.starts_with('0'))
                || !part.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            *number = part.parse().ok()?;
        }
        parts.next().is_none().then_some(numbers)
    }
    let running = env!("CARGO_PKG_VERSION")
        .split('+')
        .next()
        .unwrap_or_default();
    let (base, prerelease) = running
        .split_once('-')
        .map_or((running, false), |(base, _)| (base, true));
    triplet(version)
        .zip(triplet(base))
        .is_some_and(|(required, current)| {
            required > current || (required == current && prerelease)
        })
}

/// The marker of a library founded before 1.0, on every entry but its law entries.
pub(crate) const BEFORE_V1: &str = "colophon/authority/5";

pub(crate) fn parse_entry(bytes: &[u8]) -> Result<Entry, Failure> {
    use crate::v05::encoding::bounds::AUTHORITY_BODY;
    let env = AuthEnvelope::parse(
        bytes,
        AUTHORITY_BODY,
        AUTHORITY_BODY.saturating_mul(2),
        false,
    )?;
    entry_from_envelope(env, bytes)
}

/// Whether this is the marker of a library format later than this reader's.
pub(crate) fn later_marker(marker: &str) -> bool {
    let number = marker.strip_prefix("colophon/authority/").filter(|n| {
        n.len() < 10 && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit())
    });
    number.and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| n > 6)
}

fn entry_from_envelope(env: AuthEnvelope, bytes: &[u8]) -> Result<Entry, Failure> {
    // Nothing else of a library that starts in a later format is this reader's to judge, its
    // signature included: this is what the entry says of itself, and no proof that it is so.
    if env.value["seq"] == 1 && env.value["protocol"].as_str().is_some_and(later_marker) {
        return Err(Failure::NewerFormat("the first entry says it is in a later format, which this version cannot check".into()));
    }
    let (protocol, entry) = entry_of_any_version(env, bytes)?;
    // Whether the marker is this library's is judged in the state, which has read its genesis.
    if protocol != law::PROTOCOL && (entry.kind == "law" || protocol != BEFORE_V1) {
        return Err(crate::v05::malformed(
            "unknown authority entry version or kind",
        ));
    }
    Ok(entry)
}

/// The entry with its marker, whether or not this version knows the marker.
fn entry_of_any_version(env: AuthEnvelope, bytes: &[u8]) -> Result<(String, Entry), Failure> {
    let (h, _) = crate::v05::members::AuthorityHeader::split(env.value.clone())?;
    let entry = Entry {
        raw: bytes.to_vec(),
        size: env.body.len(),
        env,
        seq: h.seq,
        previous: h.previous,
        recorded: h.recorded,
        issued: h.issued.1,
        by: h.by,
        kind: h.kind,
    };
    Ok((h.protocol, entry))
}

/// Whether one of `entries`, which a home serves as part of the history, follows the verified history and is
/// signed by keys of this library, yet `verdict` could not read it. The home took it, so a later version may read it.
/// An entry nobody signed, a signature that does not verify, or one by a key that may not make it says nothing of
/// the sort.
pub(crate) fn serves_unreadable(verdict: &Verdict, entries: &[Vec<u8>]) -> bool {
    use crate::v05::encoding::bounds::AUTHORITY_BODY;
    let Some(state) = verdict.state.as_ref().filter(|s| !s.combined_frozen()) else {
        return false;
    };
    entries.iter().any(|bytes| {
        AuthEnvelope::parse(bytes, AUTHORITY_BODY, AUTHORITY_BODY.saturating_mul(2), false)
            .and_then(|env| entry_of_any_version(env, bytes))
            .is_ok_and(|(_, e)| {
                e.seq == verdict.branch.len() as u64 + 1
                    && e.previous.as_ref() == verdict.branch.last()
                    && (parse_entry(bytes).is_err()
                        || matches!(
                            verdict.set_aside.get(&crate::v05::encoding::digest(bytes)),
                            Some(Failure::Malformed(_) | Failure::NewerFormat(_))
                        ))
                    && state::signed_by_known_keys(state, &e)
            })
    })
}

/// Verify an account's history from its object set, the persisted state and the clock.
pub fn verify_history(objects: &Objects, persisted: &Persisted, now_ms: i64) -> Verdict {
    work::verification();
    if let Some(verdict) = resume_unchanged(objects, persisted, now_ms) {
        return verdict;
    }
    replay_resumed(objects, persisted, now_ms).0
}

/// [`verify_history`] without its shortcut for an unchanged checkpoint
/// ([`resumes_unchanged`]), for tests that compare the two. Never needed otherwise.
#[doc(hidden)]
pub fn verify_history_in_full(objects: &Objects, persisted: &Persisted, now_ms: i64) -> Verdict {
    replay_resumed(objects, persisted, now_ms).0
}

/// Whether [`verify_history`] answers from the checkpoint alone, for tests. Never needed
/// otherwise.
#[doc(hidden)]
pub fn resumes_unchanged(objects: &Objects, persisted: &Persisted, now_ms: i64) -> bool {
    resume_point(objects, persisted, now_ms).is_some()
}

/// The checkpointed state [`replay_resumed`] would resume from and fold nothing onto, when that is
/// certain without reading a held object: this process folded the checkpoint itself
/// (`Persisted::folded_here`), nothing comes in with the call (no entry, pending
/// object or head), the checkpoint has no conflict, held candidate, stop or set-aside law entry,
/// the clock has not gone back, and the checkpoint holds exactly one entry per verified seq.
///
/// Every state a checkpoint holds was verified from the objects it holds (they are merged into
/// it before the verdict is taken, and none is ever dropped), so each verified seq has at least
/// one held entry, the one whose digest the history names. That holds for checkpoints this process
/// folded; one read from bytes may come from another verifier, or be inconsistent, and is never
/// taken here until it is rebuilt. With as many entries as seqs, every
/// held entry is that entry: none sits beyond the history and none fails to parse.
fn resume_point<'a>(objects: &Objects, persisted: &'a Persisted, now_ms: i64) -> Option<&'a State> {
    let cp = persisted.checkpoint.as_ref()?;
    let saved = cp.state.as_ref()?;
    let quiet = persisted.folded_here
        && objects.entries.is_empty()
        && objects.pending.is_empty()
        && objects.heads.is_empty()
        && persisted.libraries.covers(&objects.libraries.0)
        && !cp.conflicts
        && !cp.law_set_aside
        && cp.held_until.is_none()
        && cp.stopped.is_none()
        && persisted.stop_floor.is_none()
        && now_ms >= cp.now_ms
        && cp.objects.entries.len() == saved.history().len();
    quiet.then_some(saved)
}

/// [`verify_history`] from an unchanged checkpoint ([`resume_point`]): the verdict [`replay_resumed`]
/// gives there, without parsing the held objects.
fn resume_unchanged(objects: &Objects, persisted: &Persisted, now_ms: i64) -> Option<Verdict> {
    let saved = resume_point(objects, persisted, now_ms)?;
    let mut verdict = Verdict {
        branch: saved.history().to_vec(),
        state: None,
        stop: None,
        rollback: false,
        set_aside: BTreeMap::new(),
        unverified_suffix: false,
        conflicts: Vec::new(),
        held_until: None,
        stopped: None,
        required_version: persisted.required_version(),
    };
    finish_verdict(&mut verdict, Some(saved.clone()), persisted);
    Some(verdict)
}

/// What [`replay_resumed`] does after its fold, the rollback mark against
/// the persisted high water, a final layout raise as the stop, and the state.
fn finish_verdict(verdict: &mut Verdict, st: Option<State>, persisted: &Persisted) {
    if let Some((hw_seq, hw_digest)) = &persisted.high_water {
        let on_branch = usize::try_from(hw_seq.saturating_sub(1))
            .ok()
            .and_then(|i| verdict.branch.get(i));
        verdict.rollback = on_branch != Some(hw_digest);
    }
    // A final layout raise on the verified branch stops the reader at the raising activation,
    // whatever entry follows it (§1 "A stop", §20). The branch and the state run through the
    // entry that made the raise final; the stop names the raise.
    if let Some(r) = st.as_ref().and_then(State::stopped_at) {
        verdict.required_version = None;
        verdict.unverified_suffix = false;
        verdict.stop = Some(Stop::Failed {
            seq: r,
            failure: Failure::NewerFormat(format!(
                "the account raised its layout above 2 at seq {r}, and that is final"
            )),
        });
    }
    verdict.state = st;
    verdict.stopped = stopped_at(&verdict.stop);
}

/// Whether `digest` is a held entry that lost a conflict the verdict settled, or follows one.
fn lost_conflict(
    by_seq: &BTreeMap<u64, Vec<Result<Entry, Failure>>>,
    conflicts: &[(u64, String, Vec<String>)],
    digest: &str,
) -> bool {
    let held = |digest: &str| by_seq.values().flatten().flatten().find(|e| e.env.digest == digest);
    let mut at = held(digest);
    while let Some(entry) = at {
        if conflicts.iter().any(|(seq, _, losers)| *seq == entry.seq && losers.contains(&entry.env.digest)) {
            return true;
        }
        at = entry.previous.as_deref().and_then(held);
    }
    false
}

/// The verifier: every held object parsed and the history folded, resuming from the checkpoint
/// where that is safe. Also says whether it resumed the checkpoint's state.
fn replay_resumed(objects: &Objects, persisted: &Persisted, now_ms: i64) -> (Verdict, bool) {
    replay_recording(objects, persisted, now_ms, None)
}

/// [`replay_resumed`] as it would be with this entry recorded now, for a home about to sign that.
fn replay_recording(objects: &Objects, persisted: &Persisted, now_ms: i64, entry: Option<&Entry>) -> (Verdict, bool) {
    let incoming = objects;
    let all_objects = merged_objects(objects, persisted);
    let objects = &all_objects;
    let checkpoint = persisted
        .checkpoint
        .as_ref()
        .and_then(|cp| cp.state.as_ref().map(|saved| (cp, saved)));
    let mut retained_folded = true;
    let mut retained_law = false;
    // Parse every entry; group candidates by (seq, previous). Unparseable entries are kept as
    // failures at their seq when nothing valid stands there.
    let mut by_seq: BTreeMap<u64, Vec<Result<Entry, Failure>>> = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut parse_failures: BTreeMap<u64, (String, Failure)> = BTreeMap::new();
    let mut set_aside = BTreeMap::new();
    let mut unread = Vec::new();
    for (index, bytes) in objects.entries.iter().enumerate() {
        let parsed = parse_entry(bytes);
        // Merging appends new objects after the retained ones. A saved history
        // may have fewer retained envelopes, but each must name a folded body.
        if let Some((cp, saved)) = checkpoint {
            if index < cp.objects.entries.len() {
                retained_law |= parsed.as_ref().is_ok_and(Entry::is_law);
                retained_folded &= parsed.as_ref().is_ok_and(|entry| {
                    usize::try_from(entry.seq - 1)
                        .ok()
                        .and_then(|i| saved.history().get(i))
                        == Some(&entry.env.digest)
                });
            }
        }
        match parsed {
            Ok(e) => {
                // One body under several envelopes is one object (§2.2); every envelope is
                // kept and judged, in byte order, so that a keyless envelope over a real
                // body can never stand in for it.
                if seen.insert(bytes.clone()) {
                    by_seq.entry(e.seq).or_default().push(Ok(e));
                }
            }
            Err(f) => {
                // Position from the raw body when the header doesn't parse. Several failures at
                // one seq: the one with the lowest envelope digest, so input order never matters.
                let body = state::raw_body(bytes);
                let seq = body.as_ref().and_then(|v| v["seq"].as_u64()).unwrap_or(0);
                let d = crate::v05::encoding::digest(bytes);
                if body.is_some_and(|v| v["protocol"] == law::PROTOCOL || v["kind"] == "law") {
                    set_aside.insert(d, f);
                    continue;
                }
                unread.push((d.clone(), f.clone()));
                match parse_failures.get(&seq) {
                    Some((old, _)) if old <= &d => {}
                    _ => {
                        parse_failures.insert(seq, (d, f));
                    }
                }
            }
        }
    }
    let late = persisted.late_and_after(by_seq.values().flatten().flatten());
    if !late.is_empty() {
        by_seq.values_mut().for_each(|list| list.retain(|e| e.as_ref().map_or(true, |e| !late.contains(&e.env.digest))));
        by_seq.retain(|_, list| !list.is_empty());
    }
    // Sort candidates at each seq by body digest so iteration never depends on input order.
    for list in by_seq.values_mut() {
        list.sort_by(|a, b| match (a, b) {
            (Ok(x), Ok(y)) => (&x.env.digest, &x.raw).cmp(&(&y.env.digest, &y.raw)),
            _ => std::cmp::Ordering::Equal,
        });
    }
    let mut pending = state::Pending::parse(&objects.pending);
    pending.recording = entry.map(|e| (e.env.digest.clone(), now_ms));
    pending.carried(by_seq.values().flatten().flatten());
    let heads = state::HeadSet::parse(&objects.heads);
    let mut verdict = Verdict {
        branch: Vec::new(),
        state: None,
        stop: None,
        rollback: false,
        set_aside,
        unverified_suffix: false,
        conflicts: Vec::new(),
        held_until: None,
        stopped: None,
        required_version: None,
    };
    let mut st: Option<State> = None;
    let mut resumed = false;
    // Fast path: append to the verified folded state. An earlier candidate, new head,
    // prior conflict, or backwards clock requires replay of the retained objects. In
    // particular a high-water marker never freezes a provisional branch.
    if let Some((cp, saved)) = checkpoint {
        let retained: std::collections::BTreeSet<&Vec<u8>> = cp.objects.entries.iter().collect();
        // Recreate a proposal's ordering home from its place in the fold on reopen.
        // Newly supplied receipts can also change the earliest authenticated recording.
        let law_evidence = retained_law || saved.adopted() || saved.recording().is_some();
        // An entry that names another recording than the state was built on finds another state, and
        // the recordings that arriving entries carry count for what is already folded.
        let next = |e: &Entry| e.previous.as_ref() == saved.history().last();
        let mut arriving: Vec<Entry> = Vec::new();
        for bytes in incoming.entries.iter().filter(|b| !retained.contains(b)) {
            arriving.extend(parse_entry(bytes).ok());
        }
        let digests: std::collections::BTreeSet<&str> = arriving.iter().map(|e| e.env.digest.as_str()).collect();
        let goes_on = |e: &Entry| match (&e.recorded, &e.previous) {
            (Some(named), _) if next(e) => saved.recording() == Some(named),
            (Some(_), Some(previous)) => digests.contains(previous.as_str()),
            _ => true,
        };
        let held = by_seq.get(&(saved.history().len() as u64 + 1)).into_iter().flatten().flatten();
        let safe = retained_folded
            && persisted.libraries.covers(&incoming.libraries.0)
            && (!law_evidence || (persisted.folded_here && incoming.pending.is_empty()))
            && !cp.conflicts
            && !cp.law_set_aside
            && cp.held_until.is_none_or(|t| now_ms < t)
            && now_ms >= cp.now_ms
            && incoming.heads.iter().all(|h| cp.objects.heads.contains(h))
            && incoming.entries.iter().all(|b| retained.contains(b) || parse_entry(b).is_ok())
            && arriving.iter().all(|e| e.seq > saved.history().len() as u64 && goes_on(e))
            && !held.filter(|e| next(e)).any(|e| e.recorded.as_ref().is_some_and(|r| saved.also_recorded_by(r)));
        if safe {
            verdict.branch = saved.history().to_vec();
            verdict.required_version = persisted.required_version();
            st = Some(saved.clone());
            resumed = true;
        }
    }
    // Only a locally folded prefix retains prepared public points. Each signature is
    // verified on its own bytes, and a restored checkpoint starts with an empty cache.
    let prepared = st
        .as_ref()
        .filter(|_| persisted.folded_here)
        .map(|s| s.prepared.clone())
        .unwrap_or_default();
    if let Some(s) = &mut st {
        s.prepared = prepared.clone();
    }
    let folder = Folder {
        libraries: &objects.libraries.0,
        prepared,
        by_seq: &by_seq,
        fork_entries: OnceCell::new(),
        parse_failures: &parse_failures,
        pending: &pending,
        heads: &heads,
        now_ms,
        before: RefCell::default(),
    };
    let st = folder.run(st, &mut verdict, true);
    if st.as_ref().is_some_and(State::is_v1) {
        verdict.set_aside.extend(unread);
    }
    finish_verdict(&mut verdict, st, persisted);
    // The highest entry seen before is still held and lost a conflict (§8.6): nothing was taken back.
    if verdict.rollback {
        let highest = persisted.high_water.as_ref();
        verdict.rollback = !highest
            .is_some_and(|(_, digest)| late.contains(digest) || lost_conflict(&by_seq, &verdict.conflicts, digest));
    }
    if verdict.stopped.is_none() {
        verdict.required_version = None;
    }
    (verdict, resumed)
}

/// §1 "A stop": the seq of the authority entry whose verdict is `newerFormat`.
fn stopped_at(stop: &Option<Stop>) -> Option<u64> {
    match stop {
        Some(Stop::Failed {
            seq,
            failure: Failure::NewerFormat(_),
        }) => Some(*seq),
        _ => None,
    }
}

/// What a fold over the held entries needs: the candidates by seq, the held objects and the clock.
struct Folder<'a> {
    libraries: &'a law::LibrarySnapshot,
    prepared: crate::v05::signature::PreparedKeys,
    by_seq: &'a BTreeMap<u64, Vec<Result<Entry, Failure>>>,
    fork_entries: OnceCell<Vec<&'a Entry>>,
    parse_failures: &'a BTreeMap<u64, (String, Failure)>,
    pending: &'a state::Pending,
    heads: &'a state::HeadSet,
    now_ms: i64,
    /// States a `settle` was judged in, by the digest of the entry each stands before.
    before: RefCell<BTreeMap<String, State>>,
}

impl Folder<'_> {
    /// The state after `e` in `s`. A `settle` is signed at the amend level twice over: as the law
    /// is where it stands, which [`state::apply`] judges, and as it was before the entry it keeps.
    fn step(&self, s: &State, e: &Entry) -> Result<State, state::Outcome> {
        let mut next = state::apply(s, e, self.pending, self.heads, self.now_ms)?;
        let Some((seq, _)) = e.settles() else { return Ok(next) };
        let s = &*self.found_by(s, e)?;
        let before = self
            .before(s, seq)
            .ok_or_else(|| state::Outcome::Held("the history before the fork is not held".into()))?;
        let (_, there) = state::judged(s, e, self.pending, self.now_ms, |asked| {
            let answer = before.speaks_at(&e.env.signer_ids(), law::LAW_AMEND, asked);
            Ok(law::permitted(answer, "the signers could not change the law before the fork")?)
        })?;
        let (Some(here), Some(there)) = (&next.recordings, &there) else {
            let recordings = next.recordings.take().or(there);
            next.recorded_as(recordings, s, e);
            return Ok(next);
        };
        // One recording allows it under both, and it does what it did at that one's time.
        let both = |here: &[String], there: &[String]| -> Vec<String> {
            here.iter().filter(|r| there.contains(r)).cloned().collect()
        };
        let mut recordings = state::Recordings { by: both(&here.by, &there.by), ahead: Vec::new() };
        let any = |r: &state::Recordings| [r.by.clone(), r.ahead.clone()].concat();
        recordings.ahead = both(&any(here), &any(there)).into_iter().filter(|r| !recordings.by.contains(r)).collect();
        let Some(first) = recordings.by.first() else {
            let previewed = self.pending.recording.as_ref().is_some_and(|(digest, _)| *digest == e.env.digest);
            return match (previewed, recordings.ahead.is_empty()) {
                (true, _) => Ok(next),
                (false, true) => Err(crate::v05::malformed("no one recording allows it under both laws").into()),
                (false, false) => Err(state::Outcome::Held("the entry's recording is in the future".into())),
            };
        };
        let mut next = if next.recording() == Some(first) {
            next
        } else {
            next.by_recording(first, self.heads, self.now_ms)?
        };
        next.recordings = Some(recordings);
        Ok(next)
    }

    /// The state that `e` finds after `s`.
    fn found_by<'s>(&self, s: &'s State, e: &Entry) -> Result<Cow<'s, State>, state::Outcome> {
        s.built_on(e, self.heads, self.now_ms)
    }

    /// The state that the entry at `seq` of `s`'s own history found.
    fn before(&self, s: &State, seq: u64) -> Option<State> {
        let line = s.history().get(..usize::try_from(seq).ok()?)?;
        let (stands, line) = line.split_last()?;
        if let Some(st) = self.before.borrow().get(stands) {
            return Some(st.clone());
        }
        // All of these were judged already, a `settle` among them too.
        let mut st: Option<State> = None;
        for (at, digest) in (1..).zip(line) {
            let mut envelopes = self.held(at, digest);
            st = Some(match &st {
                None => envelopes.find_map(|e| self.first(e).ok())?,
                Some(s) => envelopes.find_map(|e| self.step(s, e).ok())?,
            });
        }
        let st = st?;
        let st = self.found_by(&st, self.held(seq, stands).next()?).ok()?.into_owned();
        self.before.borrow_mut().insert(stands.clone(), st.clone());
        Some(st)
    }

    fn first(&self, e: &Entry) -> Result<State, state::Outcome> {
        state::genesis(e, self.now_ms, &self.prepared).map(|mut s| {
            s.libraries = self.libraries.clone();
            s
        })
    }

    /// The envelopes held over one body, in byte order.
    fn held<'b>(&'b self, seq: u64, digest: &'b str) -> impl Iterator<Item = &'b Entry> {
        let there = self.by_seq.get(&seq).into_iter().flatten().filter_map(|r| r.as_ref().ok());
        there.filter(move |e| e.env.digest == digest)
    }

    /// Every entry held that is valid right after `s`, with the state after it.
    fn following(&self, s: &State) -> Vec<(&Entry, State)> {
        let mut out: Vec<(&Entry, State)> = Vec::new();
        for e in self.by_seq.get(&(s.seq() + 1)).into_iter().flatten().filter_map(|r| r.as_ref().ok()) {
            let known = out.last().is_some_and(|(last, _)| last.env.digest == e.env.digest);
            if !known && e.previous.as_ref() == s.history().last() {
                out.extend(self.step(s, e).ok().map(|next| (e, next)));
            }
        }
        out
    }

    /// Whether anything the law's keys signed follows `s` on any line. Nobody signs an enactment.
    fn followed(&self, s: &State) -> bool {
        let mut open = vec![s.clone()];
        while let Some(s) = open.pop() {
            for (e, next) in self.following(&s) {
                if !e.is_enactment() && !self.for_itself(&s, e) {
                    return true;
                }
                open.push(next);
            }
        }
        false
    }

    fn for_itself(&self, s: &State, e: &Entry) -> bool {
        self.found_by(s, e).is_ok_and(|s| state::for_itself(&s, e))
    }

    /// The last state of every line that goes on from `s`.
    fn ends(&self, s: &State) -> Vec<State> {
        let (mut open, mut ends) = (vec![s.clone()], Vec::new());
        while let Some(s) = open.pop() {
            let next = self.following(&s);
            if next.is_empty() {
                ends.push(s);
            }
            open.extend(next.into_iter().map(|(_, s)| s));
        }
        ends
    }

    /// The state `e` stands in, if it is valid at the end of the line that leads to it from `s`.
    fn leads_to(&self, s: &State, e: &Entry) -> Option<State> {
        let mut line = vec![e];
        while let Some(previous) = line.last().filter(|e| e.seq > s.seq() + 1).and_then(|e| e.previous.as_ref()) {
            let e = self.held(line[line.len() - 1].seq - 1, previous).next()?;
            line.push(e);
        }
        let (mut before, mut st) = (None, s.clone());
        for e in line.into_iter().rev() {
            let next = self.held(e.seq, &e.env.digest).find_map(|e| self.step(&st, e).ok())?;
            before = Some(self.found_by(&st, e).ok()?.into_owned());
            st = next;
        }
        before
    }

    /// The side of a fork that a `settle` on it keeps, in a 1.0 library. Its signers may change the
    /// law before the fork and where it stands ([`Folder::step`]), and also at the end of every
    /// line held on the other sides: a key that any side has taken out does not choose between
    /// them. Where two sides are kept this way, or none, the fork stays.
    fn settled(&self, s: &State, valid: &[(&Entry, State)], ctx: &state::Ctx) -> Option<usize> {
        let seq = s.seq() + 1;
        let settles: Vec<&Entry> = self
            .by_seq
            .range(seq + 1..)
            .flat_map(|(_, list)| list.iter().filter_map(|r| r.as_ref().ok()))
            .filter(|e| e.settles().is_some_and(|(at, _)| at == seq))
            .collect();
        // Past so many sides nobody settles it: a history costs no more to read than it is long.
        if settles.is_empty() || valid.len() > MAX_FORK_SIDES {
            return None;
        }
        for ((e, _), from) in valid.iter().zip(ctx.from) {
            self.before.borrow_mut().insert(e.env.digest.clone(), State::clone(from));
        }
        let ends: Vec<OnceCell<Vec<State>>> = valid.iter().map(|_| OnceCell::new()).collect();
        let kept = |i: usize| {
            let (entry, after) = &valid[i];
            // What gives way to another entry is not kept, and what gives way to this one has no say.
            let others: Vec<_> = (0..valid.len())
                .filter(|&j| j != i)
                .map(|j| (j, state::pair(s, valid, i, j, ctx)))
                .filter(|(_, stands)| *stands != Some(i))
                .collect();
            others.iter().all(|(_, stands)| stands.is_none())
                && settles.iter().any(|e| {
                    let kept = e.settles().is_some_and(|(_, digest)| digest == entry.env.digest);
                    kept && self.leads_to(after, e).is_some_and(|stands| {
                        others.iter().all(|&(j, _)| {
                            ends[j].get_or_init(|| self.ends(&valid[j].1)).iter().all(|end| {
                                state::judged(&stands, e, self.pending, self.now_ms, |asked| {
                                    let answer = end.speaks_at(&e.env.signer_ids(), law::LAW_AMEND, asked);
                                    Ok(law::permitted(answer, "a side does not let them choose")?)
                                })
                                .is_ok()
                            })
                        })
                    })
                })
        };
        let mut sides = (0..valid.len()).filter(|&i| kept(i));
        sides.next().filter(|_| sides.next().is_none())
    }

    /// Extend `verdict.branch` (the verified prefix, whose folded state is `st`) as far as the
    /// held entries allow. With `lookahead`, an unresolved fork is first offered to the
    /// `resolve` activations on its branches (§8.6 rule 3).
    fn run(&self, mut st: Option<State>, verdict: &mut Verdict, lookahead: bool) -> Option<State> {
        let now_ms = self.now_ms;
        let mut seq = verdict.branch.len() as u64 + 1;
        loop {
            let prev = verdict.branch.last().cloned();
            let candidates: Vec<&Entry> = self
                .by_seq
                .get(&seq)
                .map(|l| {
                    l.iter()
                        .filter_map(|r| r.as_ref().ok())
                        .filter(|e| e.previous == prev)
                        .collect()
                })
                .unwrap_or_default();
            let frozen = st.as_ref().is_some_and(State::combined_frozen);
            if candidates.is_empty() {
                // A 1.0 library sets aside what nobody can read, like any refused entry.
                if frozen || st.as_ref().is_some_and(State::is_v1) {
                    break;
                }
                if let Some((_, f)) = self.parse_failures.get(&seq) {
                    verdict.required_version = None;
                    verdict.unverified_suffix = st.is_some();
                    verdict.stop = Some(Stop::Failed {
                        seq,
                        failure: f.clone(),
                    });
                }
                break;
            }
            // Judge every candidate against the state before it. The envelopes over one body
            // are one candidate: it is valid when any of them is (the first in byte order that
            // verifies), and an envelope that does not verify is ignored. Only when none
            // verifies is the result that of the first.
            let mut valid: Vec<(&Entry, State)> = Vec::new();
            let mut first_failure: Option<(Stop, &Entry)> = None;
            let mut unverified = None;
            let mut held_at: Option<i64> = None;
            let mut groups: Vec<Vec<&Entry>> = Vec::new();
            for e in &candidates {
                match groups.last_mut() {
                    Some(g) if g[0].env.digest == e.env.digest => g.push(e),
                    _ => groups.push(vec![e]),
                }
            }
            for group in &groups {
                let mut chosen_ok: Option<(&Entry, State)> = None;
                let mut false_starts = Vec::new();
                let mut first_result: Option<(&Entry, state::Outcome)> = None;
                for e in group {
                    let r = match &mut st {
                        None => self.first(e),
                        Some(s) if groups.len() == 1 && group.len() == 1 && e.settles().is_none() => {
                            state::apply_in_place(s, e, self.pending, self.heads, now_ms)
                                .map(|()| st.take().expect("a candidate applied to existing state"))
                        }
                        Some(s) => self.step(s, e),
                    };
                    // Anyone can write an enactment, for nobody signs it: one that this clock or the
                    // recordings held here do not allow yet stops nothing. It is judged again later.
                    let r = match r {
                        Err(state::Outcome::Held(why))
                            if e.is_enactment() && st.as_ref().is_some_and(State::is_v1) =>
                        {
                            if e.issued > now_ms {
                                let sooner = verdict.held_until.map_or(e.issued, |h| h.min(e.issued));
                                verdict.held_until = Some(sooner);
                            }
                            Err(state::Outcome::Fail(crate::v05::malformed(why)))
                        }
                        r => r,
                    };
                    let from = match (&r, &st) {
                        (Err(_), Some(s)) => Some(self.found_by(s, e).unwrap_or(Cow::Borrowed(s))),
                        _ => None,
                    };
                    match r {
                        Ok(next) => {
                            // Another envelope over the same genesis is set aside as one over any
                            // other entry is.
                            if st.is_none() && next.is_v1() {
                                verdict.set_aside.append(&mut false_starts.drain(..).collect());
                            }
                            chosen_ok = Some((*e, next));
                            break;
                        }
                        Err(state::Outcome::Fail(f))
                            if frozen
                                // A law entry its signers may make, in a newer format, stops
                                // this reader: past it the law here would not be the law. Nobody
                                // signs an enactment: what it turns on was read with its proposal.
                                || (e.is_law() && (e.is_enactment() || !matches!(f, Failure::NewerFormat(_))))
                                || e.kind == CombinedLibrary::KIND
                                || from.as_ref().is_some_and(|s| {
                                    s.is_v1()
                                        && !e.is_law()
                                        && !(matches!(f, Failure::NewerFormat(_)) && state::needs_a_newer_reader(s, e))
                                })
                                || from.as_ref().is_some_and(|s| {
                                    s.protocol() != e.protocol() || state::retired_in_v1(s, e)
                                }) =>
                        {
                            verdict
                                .set_aside
                                .insert(crate::v05::encoding::digest(&e.raw), f);
                        }
                        Err(state::Outcome::Fail(f))
                            if !matches!(f, Failure::NewerFormat(_))
                                && st
                                    .as_ref()
                                    .is_some_and(|s| !state::authenticated_body(s, e)) =>
                        {
                            unverified.get_or_insert(Stop::Failed { seq, failure: f });
                        }
                        Err(o) => {
                            if let (None, state::Outcome::Fail(f)) = (&st, &o) {
                                false_starts.push((crate::v05::encoding::digest(&e.raw), f.clone()));
                            }
                            if first_result.is_none()
                                || matches!(&o, state::Outcome::Fail(Failure::NewerFormat(_)))
                            {
                                first_result = Some((*e, o));
                            }
                        }
                    }
                }
                if let Some(v) = chosen_ok {
                    valid.push(v);
                    continue;
                }
                match first_result {
                    Some((e, state::Outcome::Fail(f))) => {
                        if first_failure.is_none() || matches!(&f, Failure::NewerFormat(_)) {
                            first_failure = Some((Stop::Failed { seq, failure: f }, e));
                        }
                    }
                    Some((e, state::Outcome::Held(why))) => {
                        let t = state::release_time(st.as_ref(), e);
                        held_at = Some(held_at.map_or(t, |h| h.min(t)));
                        if first_failure.is_none()
                            || matches!(&first_failure, Some((Stop::Failed { failure, .. }, _)) if !matches!(failure, Failure::NewerFormat(_)))
                        {
                            first_failure = Some((Stop::Held { seq, why }, e));
                        }
                    }
                    None => {}
                }
            }
            if !valid.is_empty() {
                if let Some(t) = held_at {
                    verdict.held_until = Some(verdict.held_until.map_or(t, |h| h.min(t)));
                }
            }
            // Past what a later version may do here, the law would not be the one this reader knows.
            // Another entry at the place takes that away only where the homes went on from it.
            if let (Some(s), Some((Stop::Failed { failure: Failure::NewerFormat(_), .. }, _))) = (&st, &first_failure) {
                if s.is_v1() {
                    let all = self.fork_entries.get_or_init(|| by_seq_all(self.by_seq));
                    valid.retain(|(e, _)| {
                        let from = self.found_by(s, e);
                        from.is_ok_and(|s| state::covering(&s, e, self.heads, all, self.pending).1)
                    });
                }
            }
            let chosen = match valid.len() {
                0 => {
                    verdict.unverified_suffix = first_failure.is_none() && unverified.is_some();
                    verdict.required_version = first_failure.as_ref().and_then(|(stop, entry)| {
                        stopped_at(&Some(stop.clone()))
                            .and_then(|_| entry_format_version(&entry.kind))
                            .filter(|version| newer_release(version))
                            .map(str::to_owned)
                    });
                    verdict.stop = first_failure.map(|(s, _)| s).or(unverified);
                    break;
                }
                1 => valid.pop(),
                _ => match &st {
                    Some(s) => {
                        let loose: Vec<bool> = valid
                            .iter()
                            .map(|(e, next)| {
                                s.is_v1()
                                    && (self.for_itself(s, e) || e.is_enactment())
                                    && !self.followed(next)
                            })
                            .collect();
                        // Each was found valid from the state it finds.
                        let from: Vec<Cow<State>> =
                            valid.iter().map(|(e, _)| self.found_by(s, e).unwrap_or(Cow::Borrowed(s))).collect();
                        let ctx = state::Ctx {
                            from: &from,
                            heads: self.heads,
                            all: self.fork_entries.get_or_init(|| by_seq_all(self.by_seq)),
                            pending: self.pending,
                            now_ms,
                            loose: &loose,
                        };
                        let standing = state::resolve_conflict(s, &valid, &ctx).or_else(|| {
                            if s.is_v1() {
                                self.settled(s, &valid, &ctx)
                            } else if lookahead {
                                self.resolved_by_activation(&valid, verdict, seq)
                            } else {
                                None
                            }
                        });
                        match standing {
                            Some(i) => {
                                let losers = valid
                                    .iter()
                                    .enumerate()
                                    .filter(|(j, _)| *j != i)
                                    .map(|(_, (e, _))| e.env.digest.clone())
                                    .collect();
                                verdict.conflicts.push((
                                    seq,
                                    valid[i].0.env.digest.clone(),
                                    losers,
                                ));
                                // Fold the selected branch below, including any stop and its
                                // version. The look-ahead verdict only chooses the branch.
                                Some(valid.swap_remove(i))
                            }
                            None => {
                                verdict.stop = Some(Stop::Fork { seq });
                                break;
                            }
                        }
                    }
                    None => {
                        verdict.stop = Some(Stop::Fork { seq });
                        break;
                    }
                },
            };
            let Some((e, next)) = chosen else { break };
            verdict.branch.push(e.env.digest.clone());
            st = Some(next);
            seq += 1;
        }
        st
    }

    /// §8.6 rule 3: a fork stays unresolved "until a `resolve` transition activates on one
    /// branch". Fold each valid candidate's own branch forward (no nested look-ahead, so a later
    /// unresolved conflict ends that branch) and find the candidate that **keeps itself**: its
    /// branch holds an activation of a `resolve` whose `kept` is the candidate's entry at this
    /// seq. A candidate is eligible when it keeps itself and no other candidate's branch holds
    /// an activation after the fork that homes witnessed (a `final` entry with heads): a
    /// `resolve` never discards such a branch. One eligible candidate stands, whatever the
    /// number of candidates. Two or none leave the fork.
    fn resolved_by_activation(
        &self,
        valid: &[(&Entry, State)],
        verdict: &Verdict,
        seq: u64,
    ) -> Option<usize> {
        let mut keeps = Vec::new();
        let mut protected = Vec::new();
        for (e, next) in valid.iter() {
            let mut sub = Verdict {
                branch: verdict.branch.clone(),
                state: None,
                stop: None,
                rollback: false,
                set_aside: BTreeMap::new(),
                unverified_suffix: false,
                conflicts: Vec::new(),
                held_until: None,
                stopped: None,
                required_version: None,
            };
            sub.branch.push(e.env.digest.clone());
            let end = self.run(Some(next.clone()), &mut sub, false);
            keeps.push(end.as_ref().is_some_and(|n| {
                n.resolved_forks()
                    .iter()
                    .any(|(q, d)| *q == seq && *d == e.env.digest)
            }));
            protected.push(
                end.as_ref()
                    .is_some_and(|n| n.activations().iter().any(|a| a.seq > seq && a.witnessed)),
            );
        }
        let eligible: Vec<usize> = (0..valid.len())
            .filter(|&i| keeps[i] && (0..valid.len()).all(|j| j == i || !protected[j]))
            .collect();
        match eligible.as_slice() {
            [i] => Some(*i),
            _ => None,
        }
    }
}

fn by_seq_all(by_seq: &BTreeMap<u64, Vec<Result<Entry, Failure>>>) -> Vec<&Entry> {
    by_seq.values().flatten().filter_map(|r| r.as_ref().ok()).collect()
}

/// The most entries at one place among which a `settle` chooses, in a 1.0 library.
pub const MAX_FORK_SIDES: usize = 64;

/// The most namespaces a 0.5 genesis declares (§8.2). The verifier, account creation and
/// genesis preparation share it, so the writer never creates an account its verifier refuses.
pub const MAX_NAMESPACES: usize = 64;

/// The diagnostic of a genesis that declares more than [`MAX_NAMESPACES`] namespaces.
pub const TOO_MANY_NAMESPACES: &str = "too many namespaces: a genesis declares at most 64 (§8.2)";

/// `malformed` with [`TOO_MANY_NAMESPACES`] when `count` exceeds [`MAX_NAMESPACES`].
pub fn check_namespace_count(count: usize) -> Result<(), Failure> {
    crate::v05::require(count <= MAX_NAMESPACES, TOO_MANY_NAMESPACES)
}

/// Unknown content found in an authority entry's kind fields by the pre-scan (§8.5 step 4).
pub(crate) fn prescan(kind: &str, body: &serde_json::Value) -> Unknown {
    crate::v05::prescan::authority_fields(kind, body).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::v05::encoding::{canonical, parse_date};

    /// The entries of a candidate vector's `rules/<name>/records/authority/`.
    fn vector(name: &str) -> Objects {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/0.5/rules")
            .join(name)
            .join("records/authority");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        Objects {
            entries: files.iter().map(|p| std::fs::read(p).unwrap()).collect(),
            ..Objects::default()
        }
    }
    /// The state a 1.0 law case ends in.
    fn law_case(name: &str) -> state::State {
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/1.0/law")
            .join(format!("{name}.json"));
        let case: serde_json::Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        let entries = case["entries"].as_array().unwrap();
        let objects = Objects {
            entries: entries.iter().map(|e| canonical(e).unwrap()).collect(),
            ..Objects::default()
        };
        let now = parse_date(case["now"].as_str().unwrap()).unwrap();
        verify_history(&objects, &Persisted::default(), now).state.unwrap()
    }

    #[test]
    fn a_library_whose_changes_wait_names_no_successor() {
        let combined = |state: &state::State| {
            let body = serde_json::json!({
                "protocol": law::PROTOCOL, "seq": state.seq() + 1,
                "previous": state.history().last(), "issued": "2026-11-20T00:00:00Z",
                "by": state.law_in_force().amend.keys()[0], "kind": "library.combined",
                "into": "a".repeat(64), "address": "https://home.example/one", "at": "2026-11-20T00:00:00Z",
            });
            let body = crate::v05::encoding::encode_base64(&canonical(&body).unwrap());
            let entry = parse_entry(&canonical(&serde_json::json!({"body": body})).unwrap()).unwrap();
            let refused = state::other_immediate(state, &entry, &[], false).err();
            refused.map(|why| format!("{why:?}"))
        };
        let refused = combined(&law_case("delay-cancelled")).unwrap();
        assert!(refused.contains("changes wait"), "{refused}");
        assert_eq!(combined(&law_case("rule-most")), None);
    }

    #[test]
    fn settling_a_fork_never_takes_cannot_tell_for_no() {
        // Changing this law takes the owner and a rule no reader of 1.0 runs.
        let state = law_case("rule-unknown-amend");
        let change = serde_json::json!({"resolve": {}});
        let settles = |key: &str| {
            state.check_law_transition(&[key.to_owned()], change.as_object().unwrap(), NOW)
        };
        let owner = state.law_in_force().amend.keys()[0].clone();
        assert_eq!(settles(&owner).unwrap_err().code(), "newerFormat");
        assert_eq!(settles("nobody").unwrap_err().code(), "badSignature");
    }
    const NOW: i64 = 1_795_132_800_000; // 2026-11-20T00:00:00Z

    #[test]
    fn an_in_place_grant_commits_only_after_freshness_and_law_checks() {
        let objects = vector("f2-end-sessions-current-unknown-field");
        let genesis = parse_entry(&objects.entries[0]).unwrap();
        let grant = parse_entry(&objects.entries[1]).unwrap();
        assert_eq!(grant.kind, "grant");
        let pending = state::Pending::default();
        let heads = state::HeadSet::default();
        let mut before = state::genesis(&genesis, NOW, &Default::default()).unwrap();
        let bytes = serde_json::to_vec(&before).unwrap();
        let early = grant.issued - 60_001;
        let result = state::apply_in_place(&mut before, &grant, &pending, &heads, early);
        assert!(
            matches!(result, Err(state::Outcome::Held(reason)) if reason == "issued more than 60 s ahead")
        );
        assert_eq!(serde_json::to_vec(&before).unwrap(), bytes);

        let mut guarded = serde_json::to_value(&before).unwrap();
        guarded["constitution"]["directory"] =
            serde_json::to_value(&before.keyring.controllers).unwrap();
        guarded["constitution"]["law"]["amendDelay"] = serde_json::json!(1);
        let mut guarded: State = serde_json::from_value(guarded).unwrap();
        let guarded_bytes = serde_json::to_vec(&guarded).unwrap();
        let result = state::apply_in_place(&mut guarded, &grant, &pending, &heads, NOW);
        assert!(
            matches!(result, Err(state::Outcome::Fail(Failure::Malformed(reason))) if reason == "install the member grant through propose and enact first")
        );
        assert_eq!(serde_json::to_vec(&guarded).unwrap(), guarded_bytes);

        let copied = state::apply(&before, &grant, &pending, &heads, NOW).unwrap();
        state::apply_in_place(&mut before, &grant, &pending, &heads, NOW).unwrap();
        assert_eq!(
            serde_json::to_vec(&before).unwrap(),
            serde_json::to_vec(&copied).unwrap()
        );
    }

    #[test]
    fn a_locally_folded_checkpoint_keeps_public_tables_until_reopen() {
        let mut objects = vector("f2-unknown-kind-single-approve");
        objects.entries.truncate(2);
        let saved = Persisted::checkpoint(&objects, &Persisted::default(), NOW);
        let bytes = saved.to_bytes().unwrap();
        assert!(resumes_unchanged(&Objects::default(), &saved, NOW));
        let warm = verify_history(&Objects::default(), &saved, NOW)
            .state
            .unwrap();
        assert!(warm.prepared.len() > 0);
        let restored = Persisted::from_bytes(&bytes).unwrap();
        assert!(!restored.folded_here);
        let cold = verify_history(&Objects::default(), &restored, NOW)
            .state
            .unwrap();
        assert_eq!(cold.prepared.len(), 0);
        assert_eq!(restored.to_bytes().unwrap(), bytes);
        assert_eq!(
            serde_json::to_vec(&warm).unwrap(),
            serde_json::to_vec(&cold).unwrap()
        );
    }

    /// The highest entry seen follows an entry that came too late down, and up again with what is made in its place.
    #[test]
    fn the_highest_entry_seen_goes_with_an_entry_that_came_too_late() {
        let objects = vector("t-remove-after-delay");
        let last = objects.entries.iter().map(|e| parse_entry(e).unwrap()).max_by_key(|e| e.seq).unwrap();
        let (now, digest) = (last.issued, last.env.digest.clone());
        let seen = Persisted::checkpoint(&objects, &Persisted::default(), now);
        assert_eq!(seen.high_water, Some((last.seq, digest.clone())));
        let late = Persisted::checkpoint(&objects, &seen.with_late(&digest, true), now);
        assert_eq!(late.late, BTreeSet::from([digest.clone()]));
        assert_eq!(late.high_water, Some((last.seq - 1, last.previous.unwrap())));
        assert!(!verify_history(&objects, &late, now).rollback);
        let again = Persisted::checkpoint(&objects, &late.with_late(&digest, false), now);
        assert!(again.late.is_empty());
        assert_eq!(again.high_water, Some((last.seq, digest)));
    }

    #[test]
    fn the_home_caches_new_law_keys_only_after_accepting_them() {
        use crate::v05::{vault::SoftwareIdentity, write};
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        use serde_json::{json, Value};

        let mut objects = vector("t-remove-after-delay");
        objects.entries.truncate(2);
        let appointment = parse_entry(&objects.entries[1]).unwrap();
        let now = appointment.issued;
        let date = write::format_date(now);
        let state = verify_history(&objects, &Persisted::default(), now)
            .state
            .unwrap();
        let home =
            home::HomeState::new(state.primary_home().unwrap(), &objects, vec![], now).unwrap();
        let retained = home.persisted().unwrap();
        assert!(retained.can_append_home_entry(now));
        let prefix = resume_point(&Objects::default(), &retained, now).unwrap();
        let before = prefix.prepared.points();

        let owner = appointment.by;
        let fixture_keys: Value = serde_json::from_slice(include_bytes!(
            "../../../tests/v5_candidate/key-material.json"
        ))
        .unwrap();
        let fixture_key = fixture_keys["software"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["id"] == owner)
            .unwrap();
        let scalar = STANDARD
            .decode(fixture_key["signingScalar"].as_str().unwrap())
            .unwrap();
        let owner_key = SigningKey::from_slice(&scalar).unwrap();
        let owner_point = owner_key.verifying_key().to_encoded_point(false);
        assert!(before.contains(owner_point.as_bytes()));

        let replacement = prefix.law_in_force();
        let statement = law::statement(prefix, replacement);
        let statement_bytes = colophon_law::evidence::statement_bytes(&statement);
        let owner_proof: Signature = owner_key.sign(&statement_bytes);
        let admit = |key: &SoftwareIdentity, valid_envelope: bool, valid_proof: bool| {
            let id = key.id();
            let public = key.public();
            let descriptor = json!({
                "key": {
                    "form": "raw",
                    "signing": STANDARD.encode(&public.signing),
                    "agreement": STANDARD.encode(&public.agreement),
                },
                "label": "New controller",
                "roles": ["control"],
            });
            let proof = if valid_proof {
                &statement_bytes
            } else {
                b"other statement".as_slice()
            };
            let proofs = BTreeMap::from([
                (owner.clone(), STANDARD.encode(owner_proof.to_bytes())),
                (id.clone(), STANDARD.encode(key.sign(proof))),
            ]);
            let body = law::signed_body(
                prefix,
                law::Change::Amend(replacement),
                &statement,
                &[descriptor],
                &proofs,
                &owner,
                now,
            )
            .unwrap();
            let owner_signature: Signature = owner_key.sign(&body);
            let primary = write::Signature {
                signer: owner.clone(),
                signature: owner_signature.to_bytes().to_vec(),
                assertion: None,
            };
            let signed = if valid_envelope {
                &body
            } else {
                b"other body".as_slice()
            };
            let cosigner = write::Signature {
                signer: id,
                signature: key.sign(signed).to_vec(),
                assertion: None,
            };
            let entry = write::envelope(&body, Some(&primary), &[cosigner], &[]).unwrap();
            home::admit(&home, &entry, &date)
        };

        for (seed, valid_envelope, refusal) in [
            (71, false, "signature check failed: Verify"),
            (72, true, "invalid law statement signature"),
        ] {
            let key = SoftwareIdentity::from_seed(&[seed; 32]).unwrap();
            let admission = admit(&key, valid_envelope, false);
            assert_eq!(
                admission.result,
                Err(home::Refusal::Verification(Failure::BadSignature(
                    refusal.into()
                )))
            );
            let refused = admission
                .state
                .verified_history(now)
                .unwrap()
                .1
                .state
                .unwrap();
            let after = refused.prepared.points();
            assert_eq!(after, before);
            assert!(!after.contains(&key.public().signing));
            assert_eq!(prefix.prepared.points(), before);
        }

        let honest = SoftwareIdentity::from_seed(&[73; 32]).unwrap();
        let admission = admit(&honest, true, true);
        admission.result.unwrap();
        let accepted = admission
            .state
            .verified_history(now)
            .unwrap()
            .1
            .state
            .unwrap();
        let mut expected = before;
        assert!(expected.insert(honest.public().signing));
        assert_eq!(accepted.prepared.points(), expected);

        // A separately valid replacement is not evidence that the original
        // lost a verified conflict. Exercise both a different branch and a lost tail.
        let alternate = admit(&SoftwareIdentity::from_seed(&[74; 32]).unwrap(), true, true);
        alternate.result.unwrap();
        let alternate = alternate.state.persisted().unwrap();
        let other = alternate.objects().unwrap().entries.last().unwrap().clone();
        let mut stored = serde_json::to_value(&admission.state).unwrap();
        let mut saved = admission.state.persisted().unwrap();
        let cp = saved.checkpoint.as_mut().unwrap();
        let entry = cp.objects.entries.last().unwrap();
        let body = parse_entry(entry).unwrap().env.body;
        let unsigned = write::envelope(&body, None, &[], &[]).unwrap();
        let mut malformed: Value = serde_json::from_slice(&unsigned).unwrap();
        malformed["signature"] = json!(false);
        for rejected in [
            unsigned,
            serde_json::to_vec(&malformed).unwrap(),
            b"{}".to_vec(),
            other,
        ] {
            *cp.objects.entries.last_mut().unwrap() = rejected;
            for version in [CHECKPOINT_VERSION, CHECKPOINT_VERSION - 1] {
                cp.version = version;
                stored["checkpoint"] = json!(STANDARD.encode(serde_json::to_vec(&**cp).unwrap()));
                let replay = home::HomeState::from_bytes(&serde_json::to_vec(&stored).unwrap())
                    .and_then(|home| home.verified_history(now));
                assert!(matches!(replay, Err(Failure::Unavailable(_))));
            }
        }
    }

    #[test]
    fn checkpoint_resumes_with_a_missing_retained_legacy_entry() {
        let objects = vector("f2-unknown-kind-single-approve");
        let mut saved = Persisted::checkpoint(&objects, &Persisted::default(), NOW);
        let checkpoint = saved.checkpoint.as_mut().unwrap();
        let history = checkpoint.state.as_ref().unwrap().history().to_vec();
        checkpoint.objects.entries.clear();
        let saved = Persisted::from_bytes(&saved.to_bytes().unwrap()).unwrap();
        let (verdict, resumed) = replay_resumed(&Objects::default(), &saved, NOW);
        assert!(resumed);
        assert_eq!(verdict.branch, history);
        assert!(verdict.stop.is_none());
    }

    #[test]
    fn checkpoint_replays_to_report_a_law_entry_set_aside() {
        use crate::v05::encoding::digest;
        let mut objects = vector("f2-unknown-kind-single-approve");
        let initial = verify_history(&objects, &Persisted::default(), NOW)
            .state
            .unwrap();
        objects.entries.retain(|raw| {
            parse_entry(raw).is_ok_and(|entry| initial.history().contains(&entry.env.digest))
        });
        let law = initial.law_in_force();
        let unsigned = law::signed_body(
            &initial,
            law::Change::Amend(law),
            &law::statement(&initial, law),
            &[],
            &BTreeMap::<String, String>::new(),
            initial.keyring().controllers.keys().next().unwrap(),
            initial.last_issued_ms(),
        )
        .unwrap();
        let envelope = crate::v05::write::envelope(&unsigned, None, &[], &[]).unwrap();
        objects.entries.push(envelope.clone());
        let saved = Persisted::checkpoint(&objects, &Persisted::default(), NOW);
        let saved = Persisted::from_bytes(&saved.to_bytes().unwrap()).unwrap();
        let (verdict, resumed) = replay_resumed(&Objects::default(), &saved, NOW);
        assert!(!resumed);
        assert!(verdict.set_aside.contains_key(&digest(&envelope)));
        // This envelope was never accepted. The home can still use its saved branch.
        verdict.check_home_replay(initial.history()).unwrap();
        assert!(verdict.state.is_some());
        assert!(verdict.stop.is_none());
    }

    /// A 0.6 checkpoint (format 11, no constitution in its state) is not read as current: a
    /// home folds it again from its objects, and a device rebuilds it, instead of refusing it.
    #[test]
    fn a_checkpoint_without_a_constitution_is_folded_again() {
        let objects = vector("f2-unknown-kind-single-approve");
        let saved = Persisted::checkpoint(&objects, &Persisted::default(), NOW);
        let mut old: serde_json::Value =
            serde_json::from_slice(&saved.to_bytes().unwrap()).unwrap();
        old["version"] = serde_json::json!(11);
        let state = old["state"].as_object_mut().unwrap();
        assert!(state.remove("constitution").is_some());
        let bytes = serde_json::to_vec(&old).unwrap();
        assert!(Persisted::from_bytes(&bytes).is_err());
        let folded = Persisted::refold_other_format(&bytes).unwrap();
        let again = Persisted::from_bytes(&folded.to_bytes().unwrap()).unwrap();
        assert_eq!(again.to_bytes().unwrap(), saved.to_bytes().unwrap());
    }

    /// The laws of other libraries it was judged by are kept: nothing else holds them.
    #[test]
    fn a_checkpoint_folded_again_keeps_the_laws_of_other_libraries() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/1.0/law/other-library.json");
        let case: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let entries = |list: &serde_json::Value| Objects {
            entries: list.as_array().unwrap().iter().map(|e| serde_json::to_vec(e).unwrap()).collect(),
            ..Objects::default()
        };
        let now = crate::v05::encoding::parse_date(case["now"].as_str().unwrap()).unwrap();
        let mut others = law::VerifiedLibraries::default();
        for theirs in case["libraries"].as_object().unwrap().values() {
            others.include(&entries(theirs), &Persisted::default(), now).unwrap();
        }
        let objects = entries(&case["entries"]);
        let saved = Persisted::checkpoint(&objects, &Persisted::from_libraries(&others), now);
        let alone = verify_history(&objects, &Persisted::default(), now);
        let read = verify_history(&Objects::default(), &saved, now);
        assert_ne!(alone.branch, read.branch);
        // A writer starts from the objects alone, and judges as that reader does.
        let writer = crate::v05::records::RecordAuthority::from_objects(saved.objects().unwrap(), now).unwrap();
        let state = read.state.as_ref().unwrap();
        assert_eq!(writer.state().law_revision(), state.law_revision());
        assert_eq!(writer.state().law_in_force(), state.law_in_force());
        let mut old: serde_json::Value = serde_json::from_slice(&saved.to_bytes().unwrap()).unwrap();
        old["version"] = serde_json::json!(CHECKPOINT_VERSION - 1);
        let folded = Persisted::refold_other_format(&serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(folded.to_bytes().unwrap(), saved.to_bytes().unwrap());
        // A device, which keeps its objects apart from the checkpoint.
        let rebuilt = Persisted::rebuild(&objects, &serde_json::to_vec(&old).unwrap(), now);
        assert_eq!(rebuilt.to_bytes().unwrap(), saved.to_bytes().unwrap());
    }

    /// §1 "A stop": a `newerFormat` authority entry stops the reader at its seq, and the
    /// checkpoint carries it across a save and a load.
    #[test]
    fn a_newer_format_entry_stops_the_reader_and_the_checkpoint_keeps_it() {
        let objects = vector("f3-layout-3");
        let v = verify_history(&objects, &Persisted::default(), NOW);
        assert_eq!(v.code(), "newerFormat");
        assert_eq!(v.stopped, Some(2));
        assert!(v.is_stopped());
        let cp = Persisted::checkpoint(&objects, &Persisted::default(), NOW);
        assert_eq!(cp.stopped(), Some(2));
        let back = Persisted::from_bytes(&cp.to_bytes().unwrap()).unwrap();
        assert_eq!(back.stopped(), Some(2));
        // So does one of another format, where the store never had the entry it stopped at.
        let mut old: serde_json::Value = serde_json::from_slice(&cp.to_bytes().unwrap()).unwrap();
        old["version"] = serde_json::json!(CHECKPOINT_VERSION - 1);
        let mut stored = objects.clone();
        stored.entries.retain(|raw| parse_entry(raw).is_ok_and(|entry| entry.seq < 2));
        assert_eq!(verify_history(&stored, &Persisted::default(), NOW).stopped, None);
        let rebuilt = Persisted::rebuild(&stored, &serde_json::to_vec(&old).unwrap(), NOW);
        assert_eq!(rebuilt.stopped(), Some(2));
        // Resuming from the checkpoint stops again at the same entry.
        let again = verify_history(&Objects::default(), &back, NOW);
        assert_eq!(again.stopped, Some(2));
    }

    /// Other failures do not stop the reader: `malformed` and `badSignature` are not a stop.
    #[test]
    fn other_failures_are_not_a_stop() {
        for name in ["f3-layout-2", "f3-layout-3-no-consent"] {
            let v = verify_history(&vector(name), &Persisted::default(), NOW);
            assert_ne!(v.code(), "ok", "{name}");
            assert_eq!(v.stopped, None, "{name}");
        }
        let ok = verify_history(
            &vector("f2-unknown-kind-single-approve"),
            &Persisted::default(),
            NOW,
        );
        assert_eq!(ok.stopped, None);
    }

    /// Every object of a vector: its entries, every `branch-*` entry, and its held objects
    /// (`objects/head*.json` as heads, the rest as pending), as the conformance runner loads them.
    fn case(name: &str) -> Objects {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/0.5/rules")
            .join(name);
        let files = |d: std::path::PathBuf| -> Vec<Vec<u8>> {
            let mut p: Vec<_> = std::fs::read_dir(d)
                .map(|r| r.map(|e| e.unwrap().path()).collect())
                .unwrap_or_default();
            p.sort();
            p.iter().map(|p| std::fs::read(p).unwrap()).collect()
        };
        let mut o = Objects {
            entries: files(dir.join("records/authority")),
            ..Objects::default()
        };
        let mut subs: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        subs.sort();
        for p in subs {
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            if n.starts_with("branch-") {
                o.entries.extend(files(p.join("authority")));
            }
        }
        let mut held: Vec<_> = std::fs::read_dir(dir.join("objects"))
            .map(|r| r.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default();
        held.sort();
        for p in held {
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            if n.starts_with("head") {
                o.heads.push(std::fs::read(&p).unwrap());
            } else {
                o.pending.push(std::fs::read(&p).unwrap());
            }
        }
        o
    }

    fn summary(v: &Verdict) -> (String, u64, Option<u64>, Vec<String>) {
        (v.code(), v.seq(), v.stopped, v.branch.clone())
    }

    /// The order guard over every F2 and F3 vector: the verdict, the seq, the stop and the
    /// branch are the same for the entries reversed, sorted by bytes and shuffled (a fixed
    /// permutation per vector), with the heads and pending objects reordered too.
    #[test]
    fn f2_and_f3_verdicts_do_not_depend_on_object_order() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/0.5/rules");
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("f2-") || n.starts_with("f3-"))
            .collect();
        names.sort();
        assert!(names.len() >= 25, "{names:?}");
        for name in names {
            let base = case(&name);
            let want = summary(&verify_history(&base, &Persisted::default(), NOW));
            let mut orders: Vec<Objects> = Vec::new();
            let mut rev = base.clone();
            rev.entries.reverse();
            rev.heads.reverse();
            rev.pending.reverse();
            orders.push(rev);
            let mut sorted = base.clone();
            sorted.entries.sort();
            sorted.heads.sort();
            sorted.pending.sort();
            orders.push(sorted);
            let mut shuffled = base.clone();
            let n = shuffled.entries.len();
            for i in 0..n {
                // A fixed permutation: swap i with (7i + 3) mod n.
                shuffled.entries.swap(i, (7 * i + 3) % n);
            }
            orders.push(shuffled);
            for (k, objs) in orders.iter().enumerate() {
                let got = summary(&verify_history(objs, &Persisted::default(), NOW));
                assert_eq!(got, want, "{name}, order {k}");
            }
        }
    }

    /// A checkpoint taken while a layout raise is provisional, then the veto arrives late (the
    /// `vetoed` entry and an entry after it): the resumed verdict equals a full replay's, and
    /// nothing stops.
    #[test]
    fn a_late_veto_after_a_provisional_raise_checkpoint_matches_replay() {
        let all = case("f3-raise-vetoed");
        let provisional = case("f3-raise-provisional");
        let cp = Persisted::checkpoint(&provisional, &Persisted::default(), NOW);
        assert_eq!(cp.stopped(), None);
        let resumed = Persisted::from_bytes(&cp.to_bytes().unwrap()).unwrap();
        let late = verify_history(&all, &resumed, NOW);
        let accepted = resumed
            .checkpoint
            .as_ref()
            .unwrap()
            .state
            .as_ref()
            .unwrap()
            .history();
        assert!(!late.branch.starts_with(accepted));
        late.check_home_replay(accepted).unwrap();
        let full = verify_history(&all, &Persisted::default(), NOW);
        assert_eq!(summary(&late), summary(&full));
        assert_eq!(full.code(), "ok");
        assert_eq!(full.stopped, None);
        assert_eq!(full.branch.len(), 4);
    }
}
