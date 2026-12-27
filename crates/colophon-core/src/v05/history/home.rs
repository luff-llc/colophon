//! Sans-IO home admission and pending exchange (§§13–14).
//!
//! The host atomically persists the returned state even for a refusal (first-seen facts and
//! permanent late decisions matter). Receipt bodies are signing requests; `finish_receipt`
//! verifies the host's signature before publishing it. No private keys or IO live here.
use super::envelope::{embedded_bytes, AuthEnvelope};
use super::state::{self, HeadSet, Pending};
use super::{parse_entry, verify_history, Objects, Persisted, State, Stop, Verdict};
use crate::v05::descriptor::Role;
use crate::v05::encoding::{bounds, canonical, date, Obj};
use crate::v05::signature::RawEnvelope;
use crate::v05::{bad_signature, malformed, require, Failure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(super) const WINDOW: i64 = 300_000;
const AUTHORITY_FACT: &str = "authority:";
const MAX_AUTHORITY_FACTS: usize = 64;
/// The persisted format of [`HomeState`]: 2 stores bytes as base64 and keeps the checkpoint's
/// pending objects and heads replaced, not merged.
/// What is folded from them has a version of its own, and is folded again when that one is another.
const STATE_VERSION: u32 = 2;
const WEEK: i64 = 7 * 86_400_000;

/// A named local admission refusal. Verification failures retain their §1 code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A parse, authentication or authority failure.
    Verification(Failure),
    /// A verified candidate at the head whose format this home cannot read, left with its uploader.
    UnreadableEntry {
        /// The kind of the refused authority entry.
        kind: String,
        /// The first release that reads its declared format, when known.
        version: Option<&'static str>,
        /// What it turns on, where that is an installed rule and not its format.
        why: Option<&'static str>,
    },
    /// `refused:early`.
    Early,
    /// `refused:late` (including a persisted permanent late-activation decision).
    Late,
    /// `refused:proposerFull`.
    ProposerFull,
    /// `refused:pendingFull`.
    PendingFull,
    /// `refused:vetoFull`.
    VetoFull,
    /// §14 409: an overlapping different body or a sequence gap.
    Conflict,
    /// §14 421: no primary head covers this immediate entry.
    PrimaryRequired(Vec<String>),
}
impl Refusal {
    /// Stable result spelling; transport adapters map the last two to 409 and 421.
    pub fn code(&self) -> String {
        match self {
            Self::Verification(f) => f.code(),
            Self::UnreadableEntry { .. } => "newerFormat".into(),
            Self::Early => "refused:early".into(),
            Self::Late => "refused:late".into(),
            Self::ProposerFull => "refused:proposerFull".into(),
            Self::PendingFull => "refused:pendingFull".into(),
            Self::VetoFull => "refused:vetoFull".into(),
            Self::Conflict => "conflict".into(),
            Self::PrimaryRequired(_) => "primaryRequired".into(),
        }
    }
}
impl From<Failure> for Refusal {
    fn from(f: Failure) -> Self {
        Self::Verification(f)
    }
}

fn unreadable_entry(entry: &super::Entry, failure: Option<&Failure>) -> Refusal {
    let rule = super::law::RULE_NOT_RUN;
    Refusal::UnreadableEntry {
        kind: entry.kind.clone(),
        version: super::entry_format_version(&entry.kind).filter(|v| super::newer_release(v)),
        why: matches!(failure, Some(Failure::NewerFormat(why)) if why == rule).then_some(rule),
    }
}

fn set_aside_refusal(entry: &super::Entry, failure: &Failure) -> Refusal {
    match failure {
        Failure::NewerFormat(_) => unreadable_entry(entry, Some(failure)),
        failure => failure.clone().into(),
    }
}

type AdmitResult<T> = std::result::Result<T, Refusal>;

/// A closed interval in milliseconds during which the home served this account.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServingInterval {
    /// First serving instant.
    pub from_ms: i64,
    /// Last serving instant; `None` means still serving.
    pub through_ms: Option<i64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Fact {
    first_seen_ms: i64,
    serving: Vec<ServingInterval>,
    refuse_activation: bool,
}
/// Bytes in the persisted home state as base64 text, not a JSON array of numbers (a byte as
/// "123," costs four characters; base64 costs 1.33).
mod b64_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

/// One immutable pending listing item. Cursors belong to this home, never to the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingObject {
    /// Monotonic, never reused.
    pub seq: u64,
    /// Body digest.
    pub digest: String,
    /// `transition`, `veto`, or `receipt`.
    pub kind: String,
    /// Exact first stored envelope bytes.
    #[serde(with = "b64_bytes")]
    pub envelope: Vec<u8>,
    target: String,
    /// For a transition, its proposer's unit (§13.1 step 1); for a veto, its signers' units.
    units: BTreeSet<String>,
    expires_ms: Option<i64>,
}
/// A complete pending page at the instant the caller supplied its state.
#[derive(Clone, Debug)]
pub struct PendingPage {
    /// Up to the requested limit.
    pub objects: Vec<PendingObject>,
    /// Further visible objects follow this page.
    pub more: bool,
}
/// A pending transition or veto, with every stored receipt for that object.
#[derive(Clone, Debug)]
pub struct PendingDetail {
    /// First stored envelope.
    pub envelope: Vec<u8>,
    /// Signed receipt envelopes.
    pub receipts: Vec<Vec<u8>>,
}
/// An unsigned receipt body to give the host's raw signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptToSign {
    /// Receipted body's digest.
    pub object: String,
    /// Exact canonical body, including the original receipt time.
    #[serde(with = "b64_bytes")]
    pub body: Vec<u8>,
}
/// One displaced local signing awaiting the peer's covering head. Outside the
/// verifier checkpoint, it is neither a candidate nor evidence for a signature.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeferredSigning {
    seq: u64,
    digest: String,
    #[serde(with = "b64_bytes")]
    entry: Vec<u8>,
}

/// Atomic, versioned, locally trusted home state; never accept this from peers.
#[derive(Clone, Debug, Deserialize)]
pub struct HomeState {
    version: u32,
    home: String,
    /// The verifier checkpoint. Its pending objects are exactly `pending` and its heads are
    /// pruned to what the guard and the verifier need ([`refresh_checkpoint`]), so it is never
    /// stale and does not grow with every head. The original bytes are kept on restore and
    /// cleared when a new checkpoint is installed.
    #[serde(rename = "checkpoint", with = "b64_bytes")]
    checkpoint_bytes: Vec<u8>,
    pending: Vec<PendingObject>,
    next_cursor: u64,
    facts: BTreeMap<String, Fact>,
    drafts: BTreeMap<String, ReceiptToSign>,
    serving: Vec<ServingInterval>,
    unmatched_receipts: Vec<ObservedReceipt>,
    /// Heads this home has had drafted for signing: `(seq, digest, issued ms)`, oldest first.
    #[serde(default)]
    signed_heads: Vec<(u64, String, i64)>,
    /// Durable evidence slots: seq -> covering home -> candidate digest. Heads may be pruned
    /// without freeing these slots. The standing entry is retained in addition to these slots.
    #[serde(default)]
    candidate_slots: BTreeMap<u64, BTreeMap<String, String>>,
    deferred_signing: Option<DeferredSigning>,
    /// The current decoded checkpoint. Its in-process fold provenance is never stored.
    #[serde(skip)]
    parsed: Option<Arc<Persisted>>,
}

impl Serialize for HomeState {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeStruct};

        struct CheckpointBytes<'a>(&'a [u8]);
        impl Serialize for CheckpointBytes<'_> {
            fn serialize<S: serde::Serializer>(
                &self,
                s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                b64_bytes::serialize(self.0, s)
            }
        }

        let encoded;
        let checkpoint = match &self.parsed {
            Some(p) if self.checkpoint_bytes.is_empty() => {
                encoded = p.to_bytes().map_err(S::Error::custom)?;
                encoded.as_slice()
            }
            _ => self.checkpoint_bytes.as_slice(),
        };

        let mut state = serializer.serialize_struct("HomeState", 12)?;
        state.serialize_field("version", &self.version)?;
        state.serialize_field("home", &self.home)?;
        state.serialize_field("checkpoint", &CheckpointBytes(checkpoint))?;
        state.serialize_field("pending", &self.pending)?;
        state.serialize_field("next_cursor", &self.next_cursor)?;
        state.serialize_field("facts", &self.facts)?;
        state.serialize_field("drafts", &self.drafts)?;
        state.serialize_field("serving", &self.serving)?;
        state.serialize_field("unmatched_receipts", &self.unmatched_receipts)?;
        state.serialize_field("signed_heads", &self.signed_heads)?;
        state.serialize_field("candidate_slots", &self.candidate_slots)?;
        state.serialize_field("deferred_signing", &self.deferred_signing)?;
        state.end()
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ObservedReceipt {
    #[serde(with = "b64_bytes")]
    envelope: Vec<u8>,
    first_seen_ms: i64,
    serving: Vec<ServingInterval>,
    /// The home that signed it: each signing home has its own share of the buffer.
    #[serde(default)]
    by: String,
    /// Its `received`, from which it expires ([`unmatched_expiry`]).
    #[serde(default)]
    received_ms: i64,
}
/// Until when a transition (and its vetoes and receipts) is listed: 7 days after its due time
/// (§14). A full set is due at its latest chosen receipt, at most 300 s after its `issued`.
fn listed_until(t: &state::TCheck, issued_ms: i64) -> i64 {
    if t.full_set {
        issued_ms.saturating_add(WINDOW).saturating_add(WEEK)
    } else {
        t.due_ms.saturating_add(WEEK)
    }
}
/// Receipts of objects the home does not hold yet, kept per signing home (§13.1: forwarded
/// receipts may arrive before their object). 8 homes at most share 4,096.
const UNMATCHED_PER_HOME: usize = 512;
/// When a receipt of an object the home never received stops being kept: the object's `issued` is
/// at most its `received`, so its due time is at most `received` + 300 s + the recovery delay,
/// and 7 days after that nothing can be recorded of it (§8.7: an `activate` or `vetoed` is
/// `issued` at most 7 days after its due time or latest receipt) and a home may drop it (§14).
fn unmatched_expiry(received_ms: i64, st: &State) -> i64 {
    received_ms
        .saturating_add(WINDOW)
        .saturating_add((st.keyring.policy.recovery_delay() as i64).saturating_mul(1000))
        .saturating_add(WEEK)
}
/// Public metadata for a newly witnessed authority object.
#[derive(Clone, Debug, Serialize)]
pub struct Notice {
    /// Digest of the object's canonical body.
    pub object: String,
    /// Transition, veto, suspend or proposal (a change of law that waits out the law's delay).
    pub kind: &'static str,
    /// The object's signed issue time.
    pub issued: String,
    /// The corresponding transition or veto deadline, or when a proposal takes effect.
    pub deadline: String,
}

impl Notice {
    fn new(env: &AuthEnvelope, kind: &'static str, issued: i64, deadline: i64) -> Self {
        Self::of(env.digest.clone(), kind, issued, deadline)
    }
    fn of(object: String, kind: &'static str, issued: i64, deadline: i64) -> Self {
        use crate::v05::write::format_date;
        Self {
            object,
            kind,
            issued: format_date(issued),
            deadline: format_date(deadline),
        }
    }
}

/// Admission is pure: commit `state` and sign `receipts` in the host, even when `result` refuses.
#[derive(Clone, Debug)]
pub struct Admission {
    /// Proposed next persisted state.
    pub state: HomeState,
    /// Accepted or one refusal.
    pub result: AdmitResult<()>,
    /// Stable signing requests (retries reuse the original body). While the receipt of an entry is
    /// not signed, the home takes in no other entry, so sign it before the next call. The same
    /// holds for a `settle` that ends a fork: the fork stands until its receipt is signed.
    pub receipts: Vec<ReceiptToSign>,
    /// Newly admitted objects that warrant a notice.
    pub notices: Vec<Notice>,
}
/// A `proposal` notice for each change of law that waits in `after` and did not in `before`: the
/// home's states around one whole request. A change the same request also enacts or cancels, or
/// whose delay already ended, waits no longer, so none is made for it.
pub fn proposal_notices(before: &HomeState, after: &HomeState, now_ms: i64) -> Vec<Notice> {
    let waiting = after.waiting_law(now_ms);
    if waiting.iter().all(|(_, _, due)| *due <= now_ms) {
        return Vec::new();
    }
    let known: BTreeSet<String> =
        before.waiting_law(now_ms).into_iter().map(|(id, _, _)| id).collect();
    waiting
        .into_iter()
        .filter(|(id, _, due)| *due > now_ms && !known.contains(id))
        .map(|(id, issued, due)| Notice::of(id, "proposal", issued, due))
        .collect()
}

/// Existing receipt envelopes whose objects occur in this authority page.
pub fn authority_receipts<'a>(
    entries: impl IntoIterator<Item = &'a Vec<u8>>,
    pending: &'a [Vec<u8>],
) -> Vec<&'a Vec<u8>> {
    let targets: BTreeSet<_> = entries
        .into_iter()
        .filter_map(|entry| super::law::recording_target(entry).map(|(id, _)| id))
        .collect();
    if targets.is_empty() {
        return Vec::new();
    }
    pending
        .iter()
        .filter(|bytes| receipt_object(bytes).is_some_and(|object| targets.contains(&object)))
        .collect()
}

fn receipt_object(bytes: &[u8]) -> Option<String> {
    let env =
        RawEnvelope::parse_bounded(bytes, bounds::RECEIPT_BODY, bounds::RECEIPT_ENVELOPE, true)
            .ok()?;
    (env.value["protocol"] == "colophon/receipt/5")
        .then(|| env.value["object"].as_str().map(str::to_owned))
        .flatten()
}

impl HomeState {
    /// Start from verified account objects, with the home's historical serving intervals.
    pub fn new(
        home: String,
        objects: &Objects,
        serving: Vec<ServingInterval>,
        now_ms: i64,
    ) -> Result<Self> {
        Self::new_with_libraries(home, objects, serving, now_ms, &Default::default())
    }

    /// Start a home with a snapshot of its other verified libraries.
    pub fn new_with_libraries(
        home: String,
        objects: &Objects,
        serving: Vec<ServingInterval>,
        now_ms: i64,
        libraries: &super::law::VerifiedLibraries,
    ) -> Result<Self> {
        let initial = Persisted::from_libraries(libraries);
        check_intervals(&serving)?;
        let v = verify_history(objects, &initial, now_ms);
        require(
            v.stop.is_none() && v.state.is_some(),
            "home needs a complete verified history",
        )?;
        let st = v.state.as_ref().ok_or_else(|| malformed("no account"))?;
        require(
            st.current_homes().iter().any(|m| {
                m.request.member_id() == home && m.expires_ms.is_none_or(|end| now_ms <= end)
            }),
            "not a current unexpired home",
        )?;
        for head in &objects.heads {
            validate_head(st, head, now_ms)?;
        }
        let mut state = Self {
            version: STATE_VERSION,
            home,
            checkpoint_bytes: Vec::new(),
            pending: Vec::new(),
            next_cursor: 1,
            facts: BTreeMap::new(),
            drafts: BTreeMap::new(),
            serving,
            unmatched_receipts: Vec::new(),
            signed_heads: Vec::new(),
            candidate_slots: BTreeMap::new(),
            deferred_signing: None,
            parsed: Some(Arc::new(Persisted::from_verdict(
                super::merged_objects(objects, &initial),
                &initial,
                now_ms,
                v,
                false,
            ))),
        };
        for receipt in authority_receipts(&objects.entries, &objects.pending) {
            if let Some(target) = receipt_object(receipt) {
                let persisted = state.persisted()?;
                let Some(entry) = law_receipt_entry(&persisted, &target) else {
                    continue;
                };
                if entry.previous.is_none() {
                    continue;
                }
                let before = state_found_by(&persisted, &entry, now_ms)?;
                if before
                    .law_recording_home()
                    .is_some_and(|home| before.law_receipt_time(&entry, &home, receipt).is_ok())
                {
                    state.store_law_receipt(&target, receipt)?;
                }
            }
        }
        refresh_checkpoint(&mut state, None, now_ms)?;
        Ok(state)
    }
    /// Update serving history supplied by the host, without rewriting past per-object facts.
    pub fn with_serving(&self, serving: Vec<ServingInterval>) -> Result<Self> {
        check_intervals(&serving)?;
        let mut next = self.clone();
        next.serving = serving;
        Ok(next)
    }
    /// Test support only: add `n` placeholder receipt objects naming `target`, listed until
    /// `expires_ms`, as a long-lived home accumulates them. Never call it outside a test.
    #[doc(hidden)]
    pub fn pad_for_tests(&mut self, target: &str, n: usize, expires_ms: i64) {
        for i in 0..n {
            let seq = self.next_cursor;
            self.next_cursor += 1;
            self.pending.push(PendingObject {
                seq,
                digest: crate::v05::encoding::digest(format!("pad {target} {i}").as_bytes()),
                kind: "receipt".into(),
                envelope: Vec::new(),
                target: target.to_string(),
                units: BTreeSet::new(),
                expires_ms: Some(expires_ms),
            });
        }
    }
    /// How many objects (transitions, vetoes, receipts) the home stores.
    pub fn stored_objects(&self) -> usize {
        self.pending.len()
    }
    /// The home's serving intervals (§13.1: a home persists its own serving intervals).
    pub fn serving(&self) -> &[ServingInterval] {
        &self.serving
    }
    /// The home's member ID.
    pub fn home_id(&self) -> &str {
        &self.home
    }
    /// The verifier state this home holds: its verified history, exactly the pending objects it
    /// stores and the heads it keeps (`Persisted::objects`), for a host that serves them, builds
    /// recording entries from them or verifies calls over them. Never stale: every admission that
    /// changes the pending objects or the heads replaces the checkpoint's copy of them.
    /// Read-only: nothing here admits anything.
    pub fn persisted(&self) -> Result<Persisted> {
        match &self.parsed {
            Some(p) => Ok(p.as_ref().clone()),
            None => Persisted::from_bytes(&self.checkpoint_bytes),
        }
    }
    fn set_checkpoint(&mut self, checkpoint: Persisted) {
        self.checkpoint_bytes = Vec::new();
        self.parsed = Some(Arc::new(checkpoint));
    }
    fn checkpoint_changed(&self, previous: &Self) -> bool {
        match (&self.parsed, &previous.parsed) {
            (Some(next), Some(old)) => !Arc::ptr_eq(next, old),
            (None, None) => self.checkpoint_bytes != previous.checkpoint_bytes,
            _ => true,
        }
    }
    /// A permanent format stop, derived from the stored history and stop floor on open (§13.6).
    pub fn is_stopped(&self, now_ms: i64) -> Result<bool> {
        Ok(self.verified_history(now_ms)?.1.is_stopped())
    }
    /// Replay the held history. Once stopped, a clock reset cannot make the verified stop
    /// disappear: replay at least through the stored entries' timestamps, without admitting
    /// anything new. Receipt windows still use the actual home clock.
    /// Return the parsed checkpoint too, so a caller serving it does not decode it twice.
    pub fn verified_history(&self, now_ms: i64) -> Result<(Persisted, Verdict)> {
        let p = self.persisted()?;
        let mut v = verify_history(&Objects::default(), &p, verification_clock(&p, now_ms));
        // Like the device reader, a home keeps a verified stop even without its evidence.
        // In particular, an unknown entry is refused rather than retained in the object store.
        if let Some((seq, _)) = p.stop_floor() {
            v.stopped = Some(seq);
            v.stop = Some(Stop::Failed {
                seq,
                failure: Failure::NewerFormat("the home is stopped; update it".into()),
            });
        } else if let Some(cp) = &p.checkpoint {
            if let Some(saved) = &cp.state {
                v.check_home_replay(saved.history())?;
            }
        }
        Ok((p, v))
    }
    /// Persist atomically alongside the caller's committed history.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|e| malformed(e.to_string()))
    }
    /// Restore trusted local state, including admission decisions and cursor allocation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut state: Self =
            serde_json::from_slice(bytes).map_err(|e| malformed(e.to_string()))?;
        require(
            state.version == STATE_VERSION,
            "unknown home checkpoint version",
        )?;
        // A checkpoint of another format is folded again from the objects it holds, as a
        // device rebuilds its own: the home's admissions, cursors and receipts are kept, and a
        // stop an older build recorded for a format this build reads is gone.
        let parsed = match Persisted::from_bytes(&state.checkpoint_bytes) {
            Ok(p) => p,
            Err(refused) => {
                let p = match Persisted::refold_other_format(&state.checkpoint_bytes) {
                    Ok(p) => p,
                    Err(error @ Failure::Unavailable(_)) => return Err(error),
                    Err(_) => return Err(refused),
                };
                state.checkpoint_bytes = p.to_bytes()?;
                p
            }
        };
        state.parsed = Some(Arc::new(parsed));
        check_intervals(&state.serving)?;
        require(
            state.next_cursor > 0
                && state.pending.windows(2).all(|p| p[0].seq < p[1].seq)
                && state
                    .pending
                    .last()
                    .is_none_or(|p| p.seq < state.next_cursor),
            "invalid pending cursors",
        )?;
        Ok(state)
    }
    /// The guard of §13.3 for signing a head, run by the host **before** it prepares or signs one
    /// (`write::calls::prepare_head` knows nothing of a home's history, so the check lives here,
    /// where the history is). The home must not sign a head for an entry it has not verified on
    /// its own branch, must give its heads strictly increasing `issued`, and must not sign a
    /// head for a second digest at a seq unless its own verdict shows the first displaced under
    /// §8.6 rule 1: following both entries back to where their branches first differ, the
    /// divergence is decided by rule 1 (a recording entry against another entry) in favour of
    /// this head's side. Returns the state to persist, which records the head as drafted (a
    /// draft counts as signed, so a retry of the same head is allowed and a different one is not).
    pub fn guard_head(
        &self,
        seq: u64,
        digest: &str,
        issued: &str,
        now: &str,
    ) -> Result<(HomeState, HeadGuard)> {
        let now_ms = date(now, "home clock")?;
        let issued_ms = date(issued, "issued")?;
        // A peer's head may arrive after the body it covers lost its place.
        // Re-offer that body through ordinary admission. Only a verified loser
        // with a real evidence slot may rejoin the checkpoint. The proof below
        // still has to account for every prior signing, including drafts.
        let mut next = self.clone();
        if let Some(saved) = self.deferred_signing.as_ref().filter(|s| s.seq == seq) {
            let retry = admit(self, &saved.entry, now);
            if matches!(retry.result, Err(Refusal::Conflict))
                && retry
                    .state
                    .candidate_slots
                    .get(&seq)
                    .is_some_and(|slots| slots.values().any(|d| d == &saved.digest))
            {
                next = retry.state;
                next.deferred_signing = None;
            }
        }
        let (persisted, st) = next.context(now_ms)?;
        require(
            st.on_branch_digest(seq, digest),
            "a head for an entry this home has not verified on its branch",
        )?;
        let token = || HeadGuard {
            home: self.home.clone(),
            seq,
            digest: digest.to_string(),
            issued: issued.to_string(),
        };
        if next
            .signed_heads
            .iter()
            .any(|(s, d, i)| *s == seq && d == digest && *i == issued_ms)
        {
            return Ok((next, token()));
        }
        require(
            next.signed_heads.iter().all(|(_, _, i)| issued_ms > *i),
            "heads must have strictly increasing issued",
        )?;
        let prior: Vec<String> = next
            .signed_heads
            .iter()
            .filter(|(s, d, _)| *s == seq && d != digest)
            .map(|(_, d, _)| d.clone())
            .collect();
        if !prior.is_empty() {
            let verdict = verify_history(&Objects::default(), &persisted, now_ms);
            let entries: BTreeMap<String, super::Entry> = persisted
                .objects()
                .map(|o| {
                    o.entries
                        .iter()
                        .filter_map(|b| parse_entry(b).ok())
                        .map(|e| (e.env.digest.clone(), e))
                        .collect()
                })
                .unwrap_or_default();
            for first in prior {
                require(
                    displaced_by_rule_1(&entries, &verdict.conflicts, &first, digest),
                    "a second head at this seq, and the first is not displaced under §8.6 rule 1",
                )?;
            }
        }
        next.signed_heads.push((seq, digest.to_string(), issued_ms));
        // Prune what the guard no longer needs: nothing at or before the highest final
        // activation can be displaced (§8.6 rule 1), so only the latest `issued` (for the
        // strictly increasing rule) and the digests at seqs not yet settled stay.
        let settled = st
            .activations()
            .iter()
            .filter(|a| a.final_)
            .map(|a| a.seq)
            .max()
            .unwrap_or(0);
        let latest = next.signed_heads.iter().map(|(_, _, i)| *i).max();
        // At one `(seq, digest)` only the newest signing matters to the guard (a second digest
        // at a seq is judged against the digest, and `issued` against the latest), so heads
        // re-signed over an unchanged history do not accumulate.
        let mut newest: BTreeMap<(u64, String), i64> = BTreeMap::new();
        for (q, d, i) in &next.signed_heads {
            let at = newest.entry((*q, d.clone())).or_insert(*i);
            *at = (*at).max(*i);
        }
        next.deferred_signing = next.deferred_signing.filter(|s| s.seq > settled);
        next.signed_heads.retain(|(q, d, i)| {
            Some(*i) == latest || (*q > settled && newest.get(&(*q, d.clone())) == Some(i))
        });
        Ok((next, token()))
    }
    fn context(&self, now_ms: i64) -> Result<(Persisted, State)> {
        let (p, v) = self.verified_history(now_ms)?;
        if let Some(stop) = v.stop {
            return Err(stop_failure(stop));
        }
        Ok((p, v.state.ok_or_else(|| malformed("no home history"))?))
    }
    /// The verified state the home holds and, when its history stops at an unresolved fork
    /// (§8.6 rule 3), the seq of the fork: the state is then the verified prefix before it. A
    /// format stop keeps the last verified state for §13.6; other failures are errors.
    fn context_any(&self, now_ms: i64) -> Result<(Persisted, State, Option<u64>)> {
        let (p, v) = self.verified_history(now_ms)?;
        let stopped = v.is_stopped();
        let fork = match v.stop {
            None => None,
            Some(Stop::Fork { seq }) => Some(seq),
            Some(Stop::Held { seq, .. })
                if self.drafts.keys().any(|id| {
                    law_receipt_entry(&p, id)
                        .is_some_and(|entry| entry.seq == seq)
                }) =>
            {
                None
            }
            Some(_) if stopped => None,
            Some(stop) => return Err(stop_failure(stop)),
        };
        Ok((
            p,
            v.state.ok_or_else(|| malformed("no home history"))?,
            fork,
        ))
    }
    fn admission_context(&self, now_ms: i64) -> Result<(Persisted, Cow<'_, State>, Option<u64>)> {
        if let Some((p, st)) = self
            .parsed
            .as_deref()
            .and_then(|p| super::resume_point(&Objects::default(), p, now_ms).map(|st| (p, st)))
        {
            return Ok((p.clone(), Cow::Borrowed(st), None));
        }
        let (p, st, fork) = self.context_any(now_ms)?;
        Ok((p, Cow::Owned(st), fork))
    }
    /// [`State::waiting_law_times`] over what this home holds; none when its history can't be read.
    fn waiting_law(&self, now_ms: i64) -> Vec<(String, i64, i64)> {
        let Ok((persisted, st, _)) = self.admission_context(now_ms) else {
            return Vec::new();
        };
        if st.waiting_proposals().is_empty() {
            return Vec::new();
        }
        let pending: Vec<_> = self.pending.iter().map(|p| p.envelope.clone()).collect();
        let heads = persisted.objects().map(|o| o.heads.clone()).unwrap_or_default();
        st.waiting_law_times(&Pending::parse(&pending), &HeadSet::parse(&heads), |id| {
            let body: Value = serde_json::from_slice(&self.drafts.get(id)?.body).ok()?;
            crate::v05::encoding::parse_date(body["received"].as_str()?)
        })
    }
    /// The seq of the unresolved fork the home's history stops at, if it does.
    pub fn fork_seq(&self, now_ms: i64) -> Result<Option<u64>> {
        Ok(self.context_any(now_ms)?.2)
    }
    fn add(
        &mut self,
        env: &AuthEnvelope,
        bytes: &[u8],
        kind: &str,
        target: String,
        units: BTreeSet<String>,
        expires_ms: Option<i64>,
    ) -> Result<()> {
        let seq = self.next_cursor;
        self.next_cursor = seq
            .checked_add(1)
            .filter(|n| *n <= bounds::MAX_INTEGER)
            .ok_or_else(|| Failure::Unavailable("home cursor exhausted".into()))?;
        self.pending.push(PendingObject {
            seq,
            digest: env.digest.clone(),
            kind: kind.into(),
            envelope: bytes.to_vec(),
            target,
            units,
            expires_ms,
        });
        Ok(())
    }
    /// Ask for this home's signature under the receipt of an entry. An earlier request stands.
    fn draft_law_receipt(&mut self, account: &str, entry: &str, now_ms: i64) -> Result<()> {
        let draft = ReceiptToSign {
            object: entry.to_owned(),
            body: canonical(&json!({
                "protocol": "colophon/receipt/5",
                "account": account,
                "object": entry,
                "received": crate::v05::write::format_date(now_ms),
                "by": self.home,
            }))?,
        };
        self.drafts.entry(entry.to_owned()).or_insert(draft);
        Ok(())
    }
    fn store_law_receipt(&mut self, target: &str, bytes: &[u8]) -> Result<()> {
        if self
            .pending
            .iter()
            .any(|p| p.kind == "receipt" && p.target == target)
        {
            return Ok(());
        }
        let env = AuthEnvelope::parse(bytes, bounds::RECEIPT_BODY, bounds::RECEIPT_ENVELOPE, true)?;
        self.add(
            &env,
            bytes,
            "receipt",
            target.to_owned(),
            BTreeSet::new(),
            None,
        )
    }

    /// The target of the first stored object that is not a receipt, by digest: what a receipt of
    /// that object is listed by. Built once for a pass over every stored object, so the pass is
    /// not quadratic in what the home stores.
    fn receipted_targets(&self) -> BTreeMap<&str, &str> {
        let mut out = BTreeMap::new();
        for p in self.pending.iter().filter(|p| p.kind != "receipt") {
            out.entry(p.digest.as_str()).or_insert(p.target.as_str());
        }
        out
    }
    /// Whether `object` is still listed: its target not recorded (a receipt's, the target of
    /// the object it receipts, when the home stores that object) not in `recorded` (the verified
    /// state's recorded transitions) and not expired. `targets` is
    /// [`HomeState::receipted_targets`] of this state.
    fn visible(
        &self,
        object: &PendingObject,
        recorded: &BTreeSet<String>,
        now_ms: i64,
        targets: &BTreeMap<&str, &str>,
    ) -> bool {
        !recorded.contains(if object.kind == "receipt" {
            targets
                .get(object.target.as_str())
                .copied()
                .unwrap_or(&object.target)
        } else {
            &object.target
        }) && object.expires_ms.is_none_or(|end| now_ms <= end)
    }
    /// GET pending, after a local cursor. Access authorization is the caller's §13.4 call check.
    pub fn pending_page(&self, after: u64, limit: usize, now_ms: i64) -> Result<PendingPage> {
        require((1..=64).contains(&limit), "pending page limit must be 1–64")?;
        let (_, state, _) = self.context_any(now_ms)?;
        let targets = self.receipted_targets();
        let mut iter = self
            .pending
            .iter()
            .filter(|p| p.seq > after && self.visible(p, &state.recorded, now_ms, &targets));
        let objects = iter.by_ref().take(limit).cloned().collect();
        Ok(PendingPage {
            objects,
            more: iter.next().is_some(),
        })
    }
    /// GET pending/digest, with every held receipt, or absent. The caller authorizes the read.
    pub fn pending_object(&self, digest: &str, now_ms: i64) -> Result<Option<PendingDetail>> {
        let (_, state, _) = self.context_any(now_ms)?;
        let targets = self.receipted_targets();
        let Some(object) = self.pending.iter().find(|p| {
            p.digest == digest
                && p.kind != "receipt"
                && self.visible(p, &state.recorded, now_ms, &targets)
        }) else {
            return Ok(None);
        };
        let receipts = self
            .pending
            .iter()
            .filter(|p| p.kind == "receipt" && p.target == digest)
            .map(|p| p.envelope.clone())
            .collect();
        Ok(Some(PendingDetail {
            envelope: object.envelope.clone(),
            receipts,
        }))
    }
}
/// What [`HomeState::guard_head`] returns when a head may be drafted: `write::calls::prepare_head`
/// takes it, so a host cannot prepare a head for signing without having passed the guard. Only
/// `guard_head` makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadGuard {
    home: String,
    seq: u64,
    digest: String,
    issued: String,
}
impl HeadGuard {
    /// The home member ID the guard was issued to.
    pub fn home(&self) -> &str {
        &self.home
    }
    /// The seq it permits.
    pub fn seq(&self) -> u64 {
        self.seq
    }
    /// The digest it permits.
    pub fn digest(&self) -> &str {
        &self.digest
    }
    /// The `issued` it permits.
    pub fn issued(&self) -> &str {
        &self.issued
    }
}

/// Whether the entry `first` is displaced by `second` under §8.6 rule 1: walk both back to the
/// seq where their branches first differ; the verdict decided that conflict for `second`'s side,
/// and at least one of the two entries there is a recording entry.
pub(crate) fn displaced_by_rule_1(
    entries: &BTreeMap<String, super::Entry>,
    conflicts: &[(u64, String, Vec<String>)],
    first: &str,
    second: &str,
) -> bool {
    let (mut a, mut b) = (first.to_string(), second.to_string());
    loop {
        let (Some(x), Some(y)) = (entries.get(&a), entries.get(&b)) else {
            return false;
        };
        if x.seq != y.seq {
            return false;
        }
        if x.previous == y.previous {
            let recording =
                |e: &super::Entry| ["activate", "vetoed", "final"].contains(&e.kind.as_str());
            return a != b
                && (recording(x) || recording(y))
                && conflicts.iter().any(|(s, standing, losers)| {
                    *s == x.seq && *standing == b && losers.contains(&a)
                });
        }
        let (Some(pa), Some(pb)) = (x.previous.clone(), y.previous.clone()) else {
            return false;
        };
        a = pa;
        b = pb;
    }
}

fn check_intervals(intervals: &[ServingInterval]) -> Result<()> {
    require(
        intervals
            .iter()
            .all(|i| i.through_ms.is_none_or(|end| end >= i.from_ms))
            && intervals
                .windows(2)
                .all(|p| p[0].through_ms.is_some_and(|end| end < p[1].from_ms)),
        "invalid serving intervals",
    )
}
fn validate_head(st: &State, bytes: &[u8], now_ms: i64) -> Result<()> {
    let homes: Vec<_> = st
        .current_homes()
        .iter()
        .filter(|m| m.expires_ms.is_none_or(|end| now_ms <= end))
        .map(|m| (m.request.member_id(), m.request.signing.clone()))
        .collect();
    let ctx = crate::v05::heads::HeadContext {
        account: st.account(),
        history: st.history(),
        homes: &homes,
        now_ms,
    };
    match crate::v05::heads::verify_head(bytes, ctx) {
        Ok(_) => Ok(()),
        Err(Failure::Unavailable(why)) if why == "history not held up to the head" => Ok(()),
        // A current home's head over another digest at a held seq is the evidence of a fork
        // (§8.6 rules 2 and 3 weigh the heads covering each candidate): kept, bounded per home
        // ([`kept_heads`]), and never a reason to sign or serve anything else.
        Err(Failure::Refused(crate::v05::Reason::Fork)) => Ok(()),
        Err(f) => Err(f),
    }
}
fn stop_failure(stop: Stop) -> Failure {
    match stop {
        Stop::Failed { failure, .. } => failure,
        Stop::Held { why, .. } => Failure::Unavailable(why),
        Stop::Fork { .. } => Failure::Refused(crate::v05::Reason::Fork),
    }
}
fn check_receipt(st: &State, bytes: &[u8], target: &str, issued: i64) -> Result<(String, i64)> {
    // Outer whitespace is allowed on transport, while embedded envelopes are canonical.
    let canonical_envelope = canonical(&crate::v05::encoding::strict_parse(bytes)?)?;
    state::check_receipt(st, &canonical_envelope, target, issued)
}
fn promote_receipts(
    home: &mut HomeState,
    st: &State,
    env: &AuthEnvelope,
    issued: i64,
    expiry: Option<i64>,
) -> Result<()> {
    let mut promoted = Vec::new();
    for observed in &home.unmatched_receipts {
        if check_receipt(st, &observed.envelope, &env.digest, issued).is_ok() {
            let receipt = AuthEnvelope::parse(
                &observed.envelope,
                bounds::RECEIPT_BODY,
                bounds::RECEIPT_ENVELOPE,
                false,
            )?;
            promoted.push((receipt, observed.clone()));
        }
    }
    for (receipt, observed) in promoted {
        if let Some(fact) = home.facts.get_mut(&env.digest) {
            if observed.first_seen_ms < fact.first_seen_ms {
                fact.first_seen_ms = observed.first_seen_ms;
                fact.serving = observed.serving;
            }
        }
        if !home.pending.iter().any(|p| p.digest == receipt.digest) {
            home.add(
                &receipt,
                &observed.envelope,
                "receipt",
                env.digest.clone(),
                BTreeSet::new(),
                expiry,
            )?;
        }
        home.unmatched_receipts
            .retain(|r| r.envelope != observed.envelope);
    }
    Ok(())
}
fn receipts_for(home: &HomeState, digest: &str) -> Vec<Vec<u8>> {
    home.pending
        .iter()
        .filter(|p| p.kind == "receipt" && p.target == digest)
        .map(|p| p.envelope.clone())
        .collect()
}
fn chosen_receipts(home: &HomeState, st: &State, env: &AuthEnvelope) -> Result<Vec<Vec<u8>>> {
    let issued = date(
        env.value
            .get("issued")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("issued"))?,
        "issued",
    )?;
    let mut best: BTreeMap<String, (String, Vec<u8>)> = BTreeMap::new();
    for bytes in receipts_for(home, &env.digest) {
        if let Ok((by, _)) = check_receipt(st, &bytes, &env.digest, issued) {
            let r = AuthEnvelope::parse(
                &bytes,
                bounds::RECEIPT_BODY,
                bounds::RECEIPT_ENVELOPE,
                false,
            )?;
            if best.get(&by).is_none_or(|(digest, _)| r.digest < *digest) {
                best.insert(
                    by,
                    (
                        r.digest,
                        canonical(&crate::v05::encoding::strict_parse(&bytes)?)?,
                    ),
                );
            }
        }
    }
    Ok(best
        .into_values()
        .take(st.keyring.policy.head_quorum() as usize)
        .map(|(_, bytes)| bytes)
        .collect())
}

/// Admit one incoming object at an explicit §2.2 clock date. No IO or signature creation.
pub fn admit(home: &HomeState, incoming: &[u8], now: &str) -> Admission {
    admit_with(home, incoming, &[], now)
}

/// [`admit`] for one entry of an upload, with the entries that follow it in the same request
/// (`later`). They are used for one thing only: whether a primary head covers this entry
/// (§13.1 "Other homes store them once a primary head covers them"), since the primary's head may
/// name a later entry of the same upload. Nothing in `later` is admitted here.
pub fn admit_with(home: &HomeState, incoming: &[u8], later: &[Vec<u8>], now: &str) -> Admission {
    admit_with_receipts(home, incoming, later, &[], now)
}

/// Admit an entry with the signed receipts sent alongside it in an authority upload.
pub fn admit_with_receipts(
    home: &HomeState,
    incoming: &[u8],
    later: &[Vec<u8>],
    receipts: &[Vec<u8>],
    now: &str,
) -> Admission {
    admit_full(home, incoming, later, receipts, now)
}

/// The only new objects a stopped home can judge. Receipts of these objects are needed to
/// finish its own signing requests; unrelated and unmatched receipts are refused (§13.6).
fn stopped_object(
    home: &HomeState,
    st: &State,
    env: &AuthEnvelope,
    incoming: &[u8],
    now_ms: i64,
) -> Result<()> {
    let newer = || Failure::NewerFormat("the home is stopped; update it".into());
    let protocol = env
        .value
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let transition = match protocol {
        "colophon/transition/5" => env.value.clone(),
        "colophon/veto/5" => {
            let target = env
                .value
                .get("transition")
                .and_then(Value::as_str)
                .ok_or_else(newer)?;
            let held = home
                .pending
                .iter()
                .find(|p| p.kind == "transition" && p.digest == target)
                .ok_or_else(newer)?;
            AuthEnvelope::parse(
                &held.envelope,
                bounds::TRANSITION_ENVELOPE,
                bounds::TRANSITION_ENVELOPE,
                false,
            )?
            .value
        }
        "colophon/receipt/5" => {
            let target = env
                .value
                .get("object")
                .and_then(Value::as_str)
                .ok_or_else(newer)?;
            let held = home
                .pending
                .iter()
                .find(|p| p.kind != "receipt" && p.digest == target)
                .ok_or_else(newer)?;
            let object = AuthEnvelope::parse(
                &held.envelope,
                bounds::TRANSITION_ENVELOPE,
                bounds::TRANSITION_ENVELOPE,
                false,
            )?;
            return stopped_object(home, st, &object, &held.envelope, now_ms);
        }
        _ => return Err(newer()),
    };
    let anchor = &transition["anchor"];
    if !anchor["seq"]
        .as_u64()
        .zip(anchor["digest"].as_str())
        .is_some_and(|(s, d)| st.on_branch_digest(s, d))
    {
        return Err(newer());
    }
    // Classification authenticates the original envelope, including its cosignatures.
    if protocol == "colophon/transition/5"
        && !state::admission_transition(st, incoming)?.removal_only
    {
        return Err(newer());
    }
    let issued = env
        .value
        .get("issued")
        .and_then(Value::as_str)
        .and_then(crate::v05::encoding::parse_date)
        .ok_or_else(newer)?;
    if now_ms < issued || now_ms > issued.saturating_add(WINDOW) {
        return Err(newer());
    }
    Ok(())
}

/// [`admit_with`], with the receipts of the same `POST {base}/pending` batch (`batch`): a veto
/// that is late at this home is judged with an in-window receipt in its own batch.
fn admit_full(
    home: &HomeState,
    incoming: &[u8],
    later: &[Vec<u8>],
    batch: &[Vec<u8>],
    now: &str,
) -> Admission {
    let mut next = home.clone();
    let mut receipts = Vec::new();
    let mut admitted_head: Option<Vec<u8>> = None;
    let mut notices = Vec::new();
    let result = (|| -> AdmitResult<()> {
        let now_ms = date(now, "home clock")?;
        let (persisted, prefix, fork) = home.admission_context(now_ms)?;
        let stopped = persisted.stop_floor().is_some()
            || persisted.stopped().is_some()
            || prefix.stopped_at().is_some();
        if stopped {
            // Judge only §13.6's two receipt exceptions, before changing any stored facts.
            let env = AuthEnvelope::parse(
                incoming,
                bounds::AUTHORITY_BODY,
                bounds::AUTHORITY_BODY * 2,
                false,
            )?;
            // §14 equality still acknowledges held bytes. A stopped home never revives an
            // additive object's old signing draft or vouches for a head by re-uploading it.
            if next.pending.iter().any(|p| p.digest == env.digest) {
                if stopped_object(home, &prefix, &env, incoming, now_ms).is_ok() {
                    if let Some(draft) = next.drafts.get(&env.digest) {
                        receipts.push(draft.clone());
                    }
                }
                return Ok(());
            }
            if matches!(
                env.value.get("protocol").and_then(Value::as_str),
                Some("colophon/authority/5" | super::law::PROTOCOL)
            ) && prefix.history().contains(&env.digest)
            {
                return Ok(());
            }
            stopped_object(home, &prefix, &env, incoming, now_ms)?;
        }
        // §14: a transition or veto, and its receipts, are listed until 7 days after the
        // transition's due time; then the home drops them (it MAY). Nothing can be recorded of
        // the transition after that (§8.7: 7 days after due); a recording entry already made
        // embeds them; the stored files stay where they are served.
        let before = next.pending.len();
        next.pending
            .retain(|p| stopped || p.expires_ms.is_none_or(|e| now_ms <= e));
        if next.pending.len() != before {
            let kept: BTreeSet<String> = next.pending.iter().map(|p| p.digest.clone()).collect();
            next.facts
                .retain(|d, _| d.starts_with(AUTHORITY_FACT) || kept.contains(d));
            next.drafts
                .retain(|d, _| kept.contains(d) || law_receipt_entry(&persisted, d).is_some());
        }
        // Receipts of objects that never came expire (`unmatched_expiry`).
        next.unmatched_receipts.retain(|r| {
            stopped || r.received_ms == 0 || now_ms <= unmatched_expiry(r.received_ms, &prefix)
        });
        let env = AuthEnvelope::parse(
            incoming,
            bounds::AUTHORITY_BODY,
            bounds::AUTHORITY_BODY * 2,
            false,
        )?;
        // Equality is by body. Re-uploading a stored object never replaces its envelope.
        if next.pending.iter().any(|p| p.digest == env.digest) {
            if let Some(draft) = next.drafts.get(&env.digest) {
                let issued = env
                    .value
                    .get("issued")
                    .and_then(Value::as_str)
                    .and_then(crate::v05::encoding::parse_date);
                if issued.is_some_and(|at| now_ms >= at && now_ms <= at.saturating_add(WINDOW)) {
                    receipts.push(draft.clone());
                }
            }
            return Ok(());
        }
        let protocol = env
            .value
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if prefix.combined_frozen() {
            // A retry may re-send the page that closed this home. Only previously accepted
            // authority bodies are acknowledged after freeze.
            return if matches!(protocol, "colophon/authority/5" | super::law::PROTOCOL)
                && prefix.history().contains(&env.digest)
            {
                Ok(())
            } else {
                Err(Failure::Refused(crate::v05::Reason::NotGranted).into())
            };
        }
        require(
            prefix.current_homes().iter().any(|m| {
                m.request.member_id() == home.home && m.expires_ms.is_none_or(|end| now_ms <= end)
            }),
            "home is no longer current and unexpired",
        )?;
        // At an unresolved fork (§8.6 rule 3) the home answers `refused:fork` for everything that
        // depends on either branch until a `resolve` activates: a `resolve` transition, its
        // vetoes and their receipts are judged on the branch the transition is anchored on (the
        // branch it keeps); entries and heads against what the home holds.
        let st = match fork {
            None => prefix,
            Some(_) => match protocol {
                "colophon/transition/5" | "colophon/veto/5" | "colophon/receipt/5" => {
                    match resolve_anchor(&next, &env, protocol) {
                        Some(anchor) => Cow::Owned(branch_state(&persisted, &anchor, now_ms)?),
                        None if protocol == "colophon/receipt/5" => prefix,
                        None => return Err(Failure::Refused(crate::v05::Reason::Fork).into()),
                    }
                }
                _ => prefix,
            },
        };
        let issued = env
            .value
            .get("issued")
            .and_then(Value::as_str)
            .map(|s| date(s, "issued"))
            .transpose()?;
        match protocol {
            "colophon/transition/5" => {
                let env = AuthEnvelope::parse(
                    incoming,
                    bounds::TRANSITION_ENVELOPE,
                    bounds::TRANSITION_ENVELOPE,
                    false,
                )?;
                let t = state::admission_transition(&st, incoming)?;
                let at = issued.ok_or_else(|| malformed("issued"))?;
                // `refused:early` comes first (§13.1 "Clock"), before the caps and before any
                // sighting is recorded: a later in-window receipt must not be judged against a
                // sighting before the transition's own `issued`.
                if now_ms < at {
                    return Err(Refusal::Early);
                }
                next.facts.entry(t.digest.clone()).or_insert(Fact {
                    first_seen_ms: now_ms,
                    serving: home.serving.clone(),
                    refuse_activation: false,
                });
                let active: Vec<_> = next
                    .pending
                    .iter()
                    // Not receipts: their listing needs no receipted targets.
                    .filter(|p| {
                        p.kind == "transition"
                            && next.visible(p, &st.recorded, now_ms, &BTreeMap::new())
                    })
                    .collect();
                // The proposer is the primary signer's unit; cosigners are not charged (§13.1).
                if active
                    .iter()
                    .filter(|p| p.units.contains(&t.proposer))
                    .count()
                    >= 2
                {
                    return Err(Refusal::ProposerFull);
                }
                let units: BTreeSet<_> = st
                    .keyring
                    .controllers
                    .values()
                    .filter(|c| {
                        (c.has(&Role::Control) || c.has(&Role::Recover))
                            && st.controller_provisional(&c.id()).is_none()
                    })
                    .map(|c| st.keyring.unit_of(c))
                    .collect();
                if active.len() >= 2 * units.len() {
                    return Err(Refusal::PendingFull);
                }
                // Late valid transitions are retained and served, but do not get a receipt.
                next.add(
                    &env,
                    incoming,
                    "transition",
                    t.digest.clone(),
                    BTreeSet::from([t.proposer.clone()]),
                    Some(listed_until(&t, at)),
                )?;
                promote_receipts(&mut next, &st, &env, at, Some(listed_until(&t, at)))?;
                if now_ms > at.saturating_add(WINDOW) {
                    return Err(Refusal::Late);
                }
                let draft = ReceiptToSign {
                    object: env.digest.clone(),
                    body: canonical(
                        &json!({"protocol":"colophon/receipt/5", "account":st.account.as_str(), "object":env.digest, "received":now, "by":home.home}),
                    )?,
                };
                // A full set takes effect at once: nothing waits and nobody could stop it.
                if !t.full_set {
                    notices.push(Notice::new(&env, "transition", at, t.deadline_ms));
                }
                next.drafts.insert(env.digest, draft.clone());
                receipts.push(draft);
            }
            "colophon/veto/5" => {
                let env =
                    AuthEnvelope::parse(incoming, bounds::VETO_BODY, bounds::VETO_ENVELOPE, false)?;
                let target = env
                    .value
                    .get("transition")
                    .and_then(Value::as_str)
                    .ok_or_else(|| malformed("transition"))?;
                let stored = next
                    .pending
                    .iter()
                    .find(|p| p.kind == "transition" && p.digest == target)
                    .ok_or_else(|| Failure::Unavailable("veto's transition is not held".into()))?;
                let transition = AuthEnvelope::parse(
                    &stored.envelope,
                    bounds::TRANSITION_ENVELOPE,
                    bounds::TRANSITION_ENVELOPE,
                    false,
                )?;
                let rs = chosen_receipts(&next, &st, &transition)?;
                if rs.len()
                    < (st.keyring.policy.head_quorum() as usize).min(st.current_homes().len())
                {
                    return Err(Failure::Unavailable(
                        "transition receipt quorum is not held".into(),
                    )
                    .into());
                }
                // The once-only recording check belongs to replay, not receipt admission:
                // a veto may displace a provisional activate (§13.6), or be evidence after
                // finality. Authenticate its signers in the latest verified state.
                let mut veto_state = st.as_ref().clone();
                veto_state.recorded.remove(target);
                state::check_pending_veto(&veto_state, &stored.envelope, &rs, incoming)?;
                let t = state::check_transition(&st, &stored.envelope, &rs, true, false)?;
                let units: BTreeSet<_> = env
                    .signer_ids()
                    .iter()
                    .filter_map(|id| st.unit(id))
                    .collect();
                let vetoes: Vec<_> = next
                    .pending
                    .iter()
                    .filter(|p| {
                        p.kind == "veto"
                            && p.target == target
                            && next.visible(p, &st.recorded, now_ms, &BTreeMap::new())
                    })
                    .collect();
                if vetoes.len() >= 8 || vetoes.iter().any(|p| !p.units.is_disjoint(&units)) {
                    return Err(Refusal::VetoFull);
                }
                let at = issued.ok_or_else(|| malformed("issued"))?;
                if now_ms < at {
                    return Err(Refusal::Early);
                }
                // A veto that reaches the home after its own window is stored only when it comes
                // with at least one in-window receipt from another current home, held already
                // as for a forwarded transition (§13.1); the home signs no receipt of its own.
                // §13.6 witnesses arrival within the veto's own window even after the
                // transition's deadline. Such a receipt cannot make a late veto count:
                // every reader still enforces that deadline at its recording entry.
                let late =
                    now_ms > at.saturating_add(WINDOW) || (!stopped && now_ms > t.deadline_ms);
                // The receipt may be held already (forwarded before the veto), or come in the
                // same batch as the veto: it is judged here either way, never through the
                // buffer's capacity.
                if late
                    && !next
                        .unmatched_receipts
                        .iter()
                        .map(|r| &r.envelope)
                        .chain(batch.iter())
                        .any(|r| {
                            check_receipt(&st, r, &env.digest, at).is_ok_and(|(by, received)| {
                                by != home.home && received <= t.deadline_ms
                            })
                        })
                {
                    return Err(Refusal::Late);
                }
                next.add(
                    &env,
                    incoming,
                    "veto",
                    target.to_string(),
                    units,
                    Some(t.due_ms.saturating_add(WEEK)),
                )?;
                promote_receipts(
                    &mut next,
                    &st,
                    &env,
                    at,
                    Some(t.due_ms.saturating_add(WEEK)),
                )?;
                if late {
                    return Ok(());
                }
                let draft = ReceiptToSign {
                    object: env.digest.clone(),
                    body: canonical(
                        &json!({"protocol":"colophon/receipt/5", "account":st.account.as_str(), "object":env.digest, "received":now, "by":home.home}),
                    )?,
                };
                notices.push(Notice::new(&env, "veto", at, t.deadline_ms));
                next.drafts.insert(env.digest, draft.clone());
                receipts.push(draft);
            }
            "colophon/receipt/5" => {
                let raw = RawEnvelope::parse_bounded(
                    incoming,
                    bounds::RECEIPT_BODY,
                    bounds::RECEIPT_ENVELOPE,
                    false,
                )?;
                let mut o = Obj::new(raw.value.clone(), "receipt")?;
                require(
                    o.string("protocol")? == protocol
                        && o.string("account")? == st.account.as_str(),
                    "receipt account or protocol",
                )?;
                let target = o.digest("object")?;
                let (_, received) = o.date("received")?;
                let by = o.key_id("by")?;
                o.finish_closed()?;
                if let Some(entry) = next
                    .pending
                    .iter()
                    .all(|p| p.digest != target)
                    .then(|| law_receipt_entry(&persisted, &target))
                    .flatten()
                {
                    let before = state_found_by(&persisted, &entry, now_ms)?;
                    let recorder = before
                        .law_recording_home()
                        .ok_or_else(|| malformed("law entry has no ordering home"))?;
                    before.law_receipt_time(&entry, &recorder, incoming)?;
                    next.store_law_receipt(&target, incoming)?;
                    return Ok(());
                }
                let key = st
                    .home_key(&by)
                    .ok_or_else(|| bad_signature("receipt home is not current"))?;
                raw.verify(&key).map_err(|e| bad_signature(e.to_string()))?;
                // Keep authenticated forwarded receipts even if their object has not arrived.
                // Its time window is checked against the object before it can count.
                let stored = next
                    .pending
                    .iter()
                    .find(|p| p.digest == target && p.kind != "receipt");
                let expiry = stored.and_then(|p| p.expires_ms);
                if stored.is_none() {
                    if !next
                        .unmatched_receipts
                        .iter()
                        .any(|r| r.envelope == incoming)
                    {
                        // Each signing home has its own share: one home filling its share
                        // never refuses another's receipts. A receipt sent with its object in
                        // one batch never needs this buffer (`admit_pending_batch`).
                        let share = next
                            .unmatched_receipts
                            .iter()
                            .filter(|r| r.by == by)
                            .count();
                        if share >= UNMATCHED_PER_HOME {
                            return Err(Failure::Unavailable(
                                "unmatched receipt capacity of this home".into(),
                            )
                            .into());
                        }
                        next.unmatched_receipts.push(ObservedReceipt {
                            envelope: incoming.to_vec(),
                            first_seen_ms: now_ms,
                            serving: next.serving.clone(),
                            by: by.clone(),
                            received_ms: received,
                        });
                    }
                    return Err(Failure::Unavailable("receipt's object is not held".into()).into());
                }
                if let Some(object) = stored {
                    let object = AuthEnvelope::parse(
                        &object.envelope,
                        bounds::TRANSITION_ENVELOPE,
                        bounds::TRANSITION_ENVELOPE,
                        false,
                    )?;
                    let at = date(
                        object
                            .value
                            .get("issued")
                            .and_then(Value::as_str)
                            .ok_or_else(|| malformed("issued"))?,
                        "issued",
                    )?;
                    check_receipt(&st, incoming, &target, at)?;
                }
                // One signed receipt per home/object, using the first envelope.
                for prior in next
                    .pending
                    .iter()
                    .filter(|p| p.kind == "receipt" && p.target == target)
                {
                    let prior = RawEnvelope::parse_bounded(
                        &prior.envelope,
                        bounds::RECEIPT_BODY,
                        bounds::RECEIPT_ENVELOPE,
                        false,
                    )?;
                    if prior.value.get("by").and_then(Value::as_str) == Some(&by) {
                        return Ok(());
                    }
                }
                // §14: the admission caps bound a listing at 10,368 objects. Only what is still
                // listed counts: settled (recorded) and expired objects do not.
                let targets = next.receipted_targets();
                let live = next
                    .pending
                    .iter()
                    .filter(|p| next.visible(p, &st.recorded, now_ms, &targets))
                    .count();
                if live >= 10_368 {
                    return Err(Failure::Unavailable("home pending storage full".into()).into());
                }
                next.facts.entry(target.clone()).or_insert(Fact {
                    first_seen_ms: now_ms,
                    serving: home.serving.clone(),
                    refuse_activation: false,
                });
                let _ = received;
                next.add(&env, incoming, "receipt", target, BTreeSet::new(), expiry)?;
            }
            "colophon/head/5" => {
                validate_head(&st, incoming, now_ms)?;
                // Kept or pruned with the other heads below ([`refresh_checkpoint`]).
                admitted_head = Some(incoming.to_vec());
            }
            "colophon/authority/5" | super::law::PROTOCOL => {
                if let Some(draft) = next.drafts.values().find(|draft| {
                    draft.object != env.digest
                        && law_receipt_entry(&persisted, &draft.object)
                            .is_some_and(|entry| entry.seq > st.seq())
                }) {
                    // A crash can leave one already recorded entry waiting for its signature.
                    // Finish that receipt before admitting a competing entry at the same seq.
                    receipts.push(draft.clone());
                    return Err(Refusal::Early);
                }
                notices.extend(admit_entry(
                    &mut next, &persisted, &st, &env, incoming, now_ms, fork, later, batch,
                )?);
                if let Some(draft) = next.drafts.get(&env.digest) {
                    receipts.push(draft.clone());
                }
            }
            _ => return Err(malformed("unknown home object protocol").into()),
        }
        Ok(())
    })();
    // The checkpoint's pending objects and heads are replaced whenever they change (a refusal
    // can store a late transition too), so `persisted()` is never stale.
    let changed = admitted_head.is_some()
        || next.pending.len() != home.pending.len()
        || next.checkpoint_changed(home);
    if changed || result.is_ok() {
        let refreshed = date(now, "home clock")
            .and_then(|now_ms| refresh_checkpoint(&mut next, admitted_head.as_deref(), now_ms));
        if let Err(f) = refreshed {
            return Admission {
                state: home.clone(),
                result: Err(f.into()),
                receipts: Vec::new(),
                notices: Vec::new(),
            };
        }
    }
    Admission {
        state: next,
        result,
        receipts,
        notices,
    }
}

/// The heads a home keeps (§13.3: "a home keeps only what the guard needs"; the verifier's
/// share is the same): per home and `(seq, digest)` the newest `issued`, and of those each
/// home's latest plus every head at a seq after the highest final activation (`settled`), where
/// §8.6 can still ask which homes covered an entry or `final` can still need a witness. A head
/// on the unsettled branch also keeps its earliest signature. A refresh must not hide
/// a regression by making a standing claim look newer than a competing one.
fn kept_heads(
    heads: &[Vec<u8>],
    settled: u64,
    branch: &[String],
    recordings: &[(u64, i64)],
) -> Vec<Vec<u8>> {
    struct Held<'a> {
        by: String,
        seq: u64,
        digest: String,
        issued: i64,
        bytes: &'a Vec<u8>,
    }
    let parsed: Vec<Held> = heads
        .iter()
        .filter_map(|b| {
            let raw = RawEnvelope::parse(b, bounds::HEAD_BODY, false).ok()?;
            let v = &raw.value;
            let a = v.get("authority")?;
            Some(Held {
                by: v.get("by")?.as_str()?.to_string(),
                seq: a.get("seq")?.as_u64()?,
                digest: a.get("digest")?.as_str()?.to_string(),
                issued: crate::v05::encoding::parse_date(v.get("issued")?.as_str()?)?,
                bytes: b,
            })
        })
        .collect();
    let newer = |a: &Held, b: &Held| (a.issued, a.bytes) > (b.issued, b.bytes);
    let mut best: BTreeMap<(&str, u64, &str), &Held> = BTreeMap::new();
    let mut earliest: BTreeMap<(&str, u64), &Held> = BTreeMap::new();
    let mut latest: BTreeMap<&str, &Held> = BTreeMap::new();
    for h in &parsed {
        if h.seq > settled && crate::v05::encoding::nth(branch, h.seq) == Some(&h.digest) {
            let first = earliest.entry((&h.by, h.seq)).or_insert(h);
            if newer(first, h) {
                *first = h;
            }
        }
        let slot = best.entry((&h.by, h.seq, &h.digest)).or_insert(h);
        if newer(h, slot) {
            *slot = h;
        }
        let l = latest.entry(&h.by).or_insert(h);
        if newer(h, l) {
            *l = h;
        }
    }
    let mut kept: Vec<&Held> = best
        .into_values()
        .filter(|h| {
            h.seq > settled
                || latest
                    .get(h.by.as_str())
                    .is_some_and(|l| std::ptr::eq(*l, *h))
        })
        .collect();
    for h in earliest.into_values() {
        if !kept.iter().any(|other| std::ptr::eq(*other, h)) {
            kept.push(h);
        }
    }
    // Until a receipt is held, the first covering head can be the law's only
    // signed recording. Preserve it across refreshes of the same claim.
    for &(seq, issued) in recordings {
        let mut first = BTreeMap::<&str, &Held>::new();
        for h in &parsed {
            if h.seq >= seq
                && h.issued >= issued
                && h.issued <= issued.saturating_add(WINDOW)
                && crate::v05::encoding::nth(branch, h.seq) == Some(&h.digest)
            {
                let prior = first.entry(&h.by).or_insert(h);
                if (h.issued, h.bytes) < (prior.issued, prior.bytes) {
                    *prior = h;
                }
            }
        }
        for h in first.into_values() {
            if !kept.iter().any(|other| other.bytes == h.bytes) {
                kept.push(h);
            }
        }
    }
    // Fork evidence (a head over another digest than the home's history holds at that seq) is
    // kept too, but at most `OFF_BRANCH` per home, the newest: a hostile home cannot grow the
    // state by signing heads over digests nobody holds.
    let off = |h: &Held| {
        usize::try_from(h.seq.saturating_sub(1))
            .ok()
            .and_then(|i| branch.get(i))
            .is_some_and(|d| *d != h.digest)
    };
    let mut off_count: BTreeMap<&str, usize> = BTreeMap::new();
    let mut newest_first: Vec<&&Held> = kept.iter().filter(|h| off(h)).collect();
    newest_first.sort_by(|a, b| (b.issued, b.bytes).cmp(&(a.issued, a.bytes)));
    let mut dropped: BTreeSet<*const Held> = BTreeSet::new();
    for h in newest_first {
        let n = off_count.entry(h.by.as_str()).or_insert(0);
        *n += 1;
        if *n > OFF_BRANCH {
            dropped.insert(std::ptr::from_ref::<Held>(h));
        }
    }
    kept.into_iter()
        .filter(|h| !dropped.contains(&std::ptr::from_ref::<Held>(h)))
        .map(|h| h.bytes.clone())
        .collect()
}
/// Fork-evidence heads kept per home ([`kept_heads`]).
const OFF_BRANCH: usize = 4;

/// Replace the checkpoint's pending objects with exactly what the home stores and its heads with
/// [`kept_heads`] (plus `new_head`, when one was just admitted). The checkpoint is rebuilt from
/// those objects, not merged with the old ones, so nothing dropped comes back; the head marks,
/// the higher high-water mark is kept.
fn verification_clock(p: &Persisted, now_ms: i64) -> i64 {
    if p.stop_floor().is_some() || p.stopped().is_some() {
        p.objects()
            .into_iter()
            .flat_map(|o| &o.entries)
            .filter_map(|b| parse_entry(b).ok().map(|e| e.issued))
            .max()
            .unwrap_or(now_ms)
            .max(now_ms)
    } else {
        now_ms
    }
}

fn refresh_checkpoint(next: &mut HomeState, new_head: Option<&[u8]>, now_ms: i64) -> Result<()> {
    if new_head.is_none()
        && next.pending.is_empty()
        && next.parsed.as_ref().is_some_and(|p| {
            p.folded_here
                && p.checkpoint_clock() == Some(now_ms)
                && p.stopped().is_none()
                && p.stop_floor().is_none()
                && p.objects()
                    .is_some_and(|o| o.heads.is_empty() && o.pending.is_empty())
        })
    {
        // The verifier just judged these exact objects at this clock. There are
        // no pending objects or heads to prune, and no stop floor to install.
        return Ok(());
    }
    let mut p = next.persisted()?;
    let now_ms = verification_clock(&p, now_ms);
    let before = p.objects().cloned().unwrap_or_default();
    let mut heads = before.heads.clone();
    if let Some(h) = new_head {
        if !heads.iter().any(|x| x == h) {
            heads.push(h.to_vec());
        }
    }
    let verdict = verify_history(&Objects::default(), &p, now_ms);
    // Both causes have the same monotone memory. A final raise's retained evidence may
    // later disappear too; rebuilding or pruning a checkpoint must never clear its stop.
    if let Some(seq) = p.stopped().or(verdict.stopped) {
        p = p.with_stop_floor(seq, None);
    }
    let st = verdict.state;
    let settled = st
        .as_ref()
        .and_then(|st| {
            st.activations()
                .iter()
                .filter(|a| a.final_)
                .map(|a| a.seq)
                .max()
        })
        .unwrap_or(0);
    let branch = st
        .as_ref()
        .map(|s| s.history().to_vec())
        .unwrap_or_default();
    let receipts: BTreeSet<_> = next
        .pending
        .iter()
        .filter(|p| p.kind == "receipt")
        .map(|p| p.target.as_str())
        .collect();
    let recordings: Vec<_> = before
        .entries
        .iter()
        .filter(|_| !heads.is_empty())
        .filter_map(|raw| {
            let entry = parse_entry(raw).ok()?;
            (entry.needs_law_recording()
                && !receipts.contains(entry.env.digest.as_str())
                && crate::v05::encoding::nth(&branch, entry.seq) == Some(&entry.env.digest))
            .then_some((entry.seq, entry.issued))
        })
        .collect();
    let heads = kept_heads(&heads, settled, &branch, &recordings);
    let pending: Vec<Vec<u8>> = next.pending.iter().map(|o| o.envelope.clone()).collect();
    if heads == before.heads && pending == before.pending {
        next.set_checkpoint(p);
        return Ok(());
    }
    let objects = Objects {
        entries: before.entries,
        pending,
        heads,
        libraries: before.libraries,
    };
    let mut rebuilt = Persisted::rebuild(&objects, &p.to_bytes()?, now_ms);
    let lower = match (&p.high_water, &rebuilt.high_water) {
        (Some((old, _)), Some((new, _))) => old > new,
        (Some(_), None) => true,
        _ => false,
    };
    if lower {
        rebuilt.high_water = p.high_water.clone();
    }
    next.set_checkpoint(rebuilt);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn admit_entry(
    next: &mut HomeState,
    persisted: &Persisted,
    st: &State,
    env: &AuthEnvelope,
    incoming: &[u8],
    now_ms: i64,
    fork: Option<u64>,
    later: &[Vec<u8>],
    batch: &[Vec<u8>],
) -> AdmitResult<Vec<Notice>> {
    let entry = super::entry_from_envelope(env.clone(), incoming)?;
    // It may be built on another recording of the last entry than the state here is.
    let other = entry.carried().filter(|receipt| {
        entry.previous.as_ref() == st.history().last()
            && entry.recorded.as_deref() != st.recording()
            && st.may_be_recorded_by(receipt)
    });
    let told = other.and_then(|receipt| {
        if entry.recorded.as_ref().is_some_and(|named| st.also_recorded_by(named)) {
            return Some(st.built_on(&entry, &HeadSet::default(), now_ms).ok()?.into_owned());
        }
        let objects = Objects { pending: vec![receipt], ..Default::default() };
        let with = verify_history(&objects, persisted, now_ms).state.filter(|with| with.history() == st.history())?;
        Some(with.built_on(&entry, &HeadSet::default(), now_ms).ok()?.into_owned())
    });
    let st = told.as_ref().unwrap_or(st);
    // A reader passes over a kind it can't read; a home records only what it can judge whole.
    if crate::v05::kinds::declares_newer(&entry.env.value) {
        return Err(unreadable_entry(&entry, None));
    }
    let recording = matches!(entry.kind.as_str(), "activate" | "vetoed" | "final");
    // §13.1 Ordering: a non-primary home stores an immediate entry once a primary head covers
    // it. The head may name a later entry of the same upload (`later`), so those count as the
    // entry's descendants here; nothing else is taken from them.
    let extends = fork.is_none()
        && entry.seq == st.seq() + 1
        && entry.previous.as_ref() == st.history().last();
    let fast_append = extends
        && !recording
        && entry.issued <= now_ms
        && next.pending.is_empty()
        && persisted.can_append_home_entry(now_ms)
        && st.primary_home().is_none_or(|p| p == next.home);
    let held_entries: Vec<super::Entry> = if fast_append {
        Vec::new()
    } else {
        persisted
            .objects()
            .into_iter()
            .flat_map(|o| &o.entries)
            .filter_map(|b| parse_entry(b).ok())
            .collect()
    };
    // Equality is by body. On the clean append path every held entry is already
    // on the verified branch, including entries restored by an earlier full fold.
    if (fast_append && st.history().contains(&env.digest))
        || held_entries.iter().any(|e| e.env.digest == env.digest)
    {
        return Ok(Vec::new());
    }
    // Coverage is judged in the state before the entry's seq, on its own branch (a head counts only
    // when its home is current there, §8.6): for a candidate, the state at its parent.
    let parent_state;
    let cover_st: &State = match entry
        .previous
        .as_ref()
        .filter(|p| !extends && held_entries.iter().any(|e| &e.env.digest == *p))
    {
        Some(_) => {
            parent_state = state_found_by(persisted, &entry, now_ms)?;
            &parent_state
        }
        None => st,
    };
    let primary = cover_st.primary_home().filter(|p| *p != next.home);
    let covered = !recording
        && primary.as_ref().is_some_and(|p| {
            let extra: Vec<super::Entry> = std::iter::once(incoming)
                .chain(later.iter().map(Vec::as_slice))
                .filter_map(|b| parse_entry(b).ok())
                .collect();
            let refs: Vec<&super::Entry> = held_entries.iter().chain(extra.iter()).collect();
            let heads = HeadSet::parse(
                &persisted
                    .objects()
                    .map(|o| o.heads.clone())
                    .unwrap_or_default(),
            );
            let pending = if refs.iter().any(|entry| entry.is_law()) {
                let mut bytes = persisted
                    .objects()
                    .map(|o| o.pending.clone())
                    .unwrap_or_default();
                bytes.extend(batch.iter().cloned());
                Pending::parse(&bytes)
            } else {
                Pending::default()
            };
            state::covered_by_home_head(cover_st, &heads, &refs, &entry, p, &pending)
        });
    if !extends {
        if fork.is_none() && entry.seq > st.seq() + 1 {
            return Err(Refusal::Conflict); // a gap
        }
        return admit_candidate(
            next,
            persisted,
            st,
            cover_st,
            &entry,
            incoming,
            now_ms,
            fork,
            &held_entries,
            covered,
            later,
        );
    }
    let mut objects = Objects {
        entries: vec![incoming.to_vec()],
        ..Default::default()
    };
    // One that is valid at no time is refused below, for its own reason.
    let turns = persisted.turns_on_recording(st, &entry, now_ms);
    let recorder = (turns || entry.needs_law_recording())
        .then(|| st.law_recording_home())
        .flatten();
    // An entry that comes back after another stood in its place keeps the time it was recorded
    // at: with a second one it could be enacted twice.
    let recorded = next.pending.iter().filter(|p| p.kind == "receipt" && p.target == env.digest);
    let carried: Vec<Vec<u8>> = later
        .iter()
        .filter_map(|b| parse_entry(b).ok().filter(|e| e.previous.as_ref() == Some(&env.digest))?.carried())
        .collect();
    let receipt = recorder.as_ref().and_then(|home| {
        batch
            .iter()
            .chain(&carried)
            .chain(recorded.map(|p| &p.envelope))
            .chain(next.unmatched_receipts.iter().map(|r| &r.envelope))
            .filter_map(|bytes| {
                st.law_receipt_time(&entry, home, bytes)
                    .ok()
                    .map(|at| (at, bytes))
            })
            .min()
            .map(|(_, bytes)| bytes.clone())
    });
    let covered = covered || receipt.is_some();
    let local_recording = receipt.is_none() && recorder.as_ref().is_some_and(|home| home.id == next.home);
    require(
        !local_recording || recorder.is_some_and(|home| home.records_at(now_ms)),
        "home is no longer current and unexpired",
    )?;
    if let Some(bytes) = &receipt {
        objects.pending.push(bytes.clone());
    }
    // Preview what is judged when it is recorded, an act above all, at that time. Only the signed
    // receipt can move the verified branch through it, including after a crash or retry.
    let preview = local_recording && turns;
    let reuse = fast_append && receipt.is_none();
    let mut folded = None;
    let verdict = if preview {
        persisted
            .preview(st, &entry, Some(now_ms), now_ms)
            .map_err(|outcome| step_failure(&entry, &outcome))?;
        if reuse {
            // With no signed receipt or head, the actual fold stops at this entry.
            // Persist the verified prefix, never the result of the preview.
            folded = super::resume_unchanged(&Objects::default(), persisted, now_ms);
            if let Some(prefix) = &mut folded {
                prefix.required_version = None;
            }
        }
        None
    } else {
        let clock = if entry.is_law() {
            now_ms
        } else {
            now_ms.max(entry.issued)
        };
        if reuse {
            folded = persisted.judge_home_append(&entry, clock);
        }
        Some(
            folded
                .take()
                .unwrap_or_else(|| verify_history(&objects, persisted, clock)),
        )
    };
    let sighting = format!("{AUTHORITY_FACT}{}", env.digest);
    let first_seen = next
        .facts
        .get(&sighting)
        .map_or(now_ms, |fact| fact.first_seen_ms);
    let mut completing_combine = false;
    if let Some(verdict) = &verdict {
        if let Some(failure) = verdict
            .set_aside
            .get(&crate::v05::encoding::digest(incoming))
        {
            // Law verification authenticates update-required candidates before reporting them.
            // They leave no evidence in this home's history, pending objects or receipt drafts.
            return Err(set_aside_refusal(&entry, failure));
        }
        if let Some(stop) = &verdict.stop {
            // An entry this home cannot read, at N+1 on our own head, is set aside: refused and not
            // retained, and the home is NOT stopped (galley issue 178, gap 1). One unreadable entry
            // must never stop a library for everyone; the devices that can read it keep it, and the
            // home takes it once it is updated. Only a final layout raise (below) stops a home.
            if verdict.stopped == Some(entry.seq)
                && verdict
                    .state
                    .as_ref()
                    .is_some_and(|s| s.history() == st.history())
            {
                if !recording {
                    if entry.issued > now_ms.saturating_add(60_000) {
                        return Err(Refusal::Early);
                    }
                    if !covered && entry.issued < first_seen.saturating_sub(WINDOW) {
                        return Err(Refusal::Late);
                    }
                    if !next.facts.contains_key(&sighting) {
                        if next
                            .facts
                            .range(AUTHORITY_FACT.to_owned()..)
                            .take_while(|(key, _)| key.starts_with(AUTHORITY_FACT))
                            .count()
                            >= MAX_AUTHORITY_FACTS
                        {
                            return Err(Failure::Unavailable(
                                "unreadable authority sighting capacity".into(),
                            )
                            .into());
                        }
                        next.facts.insert(
                            sighting,
                            Fact {
                                first_seen_ms: now_ms,
                                serving: Vec::new(),
                                refuse_activation: false,
                            },
                        );
                    }
                }
                let Stop::Failed { failure, .. } = stop else {
                    return Err(unreadable_entry(&entry, None));
                };
                return Err(unreadable_entry(&entry, Some(failure)));
            }
            // The entry making a layout raise final is verified and retained. The next entry
            // will be refused by the stopped-home gate, including in the same upload.
            if !(verdict.stopped.is_some()
                && verdict
                    .state
                    .as_ref()
                    .is_some_and(|s| s.history().last() == Some(&env.digest)))
            {
                return Err(stop_failure(stop.clone()).into());
            }
        }
        completing_combine = entry.kind == super::CombinedLibrary::KIND
            || verdict.state.as_ref().is_some_and(State::combined_frozen);
    }
    if entry.issued > now_ms.saturating_add(60_000)
        || ((entry.is_enactment() || local_recording) && entry.issued > now_ms)
    {
        return Err(Refusal::Early);
    }
    let mut full = false;
    if entry.kind == "activate" {
        full = check_activation(next, st, env, now_ms)?;
    }
    // §13.1 Clock: an immediate entry or a full set more than 300 s behind the clock is
    // `refused:late`, except at a non-primary home for an immediate entry a primary head
    // covers: the primary admitted it in time (its clock is the one the rule is about), and a
    // home that was offline must be able to take what the primary admitted meanwhile.
    let admission_time = if recording { now_ms } else { first_seen };
    // Whoever writes a 1.0 enactment does not choose its time, and may write it long after.
    let dated = entry.is_enactment() && st.is_v1();
    // A locally committed successor or freeze must survive a publishing interruption. Both
    // still have to verify over the home's exact current prefix and follow primary ordering.
    if (!recording || full)
        && !covered
        && !completing_combine
        && !dated
        && entry.issued < admission_time.saturating_sub(WINDOW)
    {
        return Err(Refusal::Late);
    }
    if !recording && !covered {
        if let Some(p) = &primary {
            return Err(Refusal::PrimaryRequired(endpoints_of(st, p)));
        }
    }
    if let Some(bytes) = receipt {
        next.store_law_receipt(&env.digest, &bytes)?;
    } else if local_recording {
        next.draft_law_receipt(st.account.as_str(), &env.digest, now_ms)?;
    }
    objects.pending = next.pending.iter().map(|p| p.envelope.clone()).collect();
    let checkpoint = match verdict
        .or(folded)
        .filter(|_| reuse && objects.pending.is_empty())
    {
        Some(verdict) => {
            let held = persisted
                .objects()
                .map_or(&[][..], |o| o.entries.as_slice());
            let mut entries = Vec::with_capacity(held.len() + objects.entries.len());
            entries.extend(held.iter().cloned());
            entries.extend(objects.entries);
            let all = Objects {
                entries,
                ..Default::default()
            };
            Persisted::from_verdict(all, persisted, now_ms, verdict, true)
        }
        None => Persisted::checkpoint(&objects, persisted, now_ms),
    };
    if checkpoint
        .checkpoint
        .as_ref()
        .and_then(|c| c.state.as_ref())
        .is_some_and(|s| s.seq() > st.seq())
    {
        // The sightings were alternatives to the next entry, which has now been verified.
        next.facts.retain(|key, _| !key.starts_with(AUTHORITY_FACT));
    }
    next.set_checkpoint(checkpoint);
    Ok(suspend_notice(&entry, st).into_iter().collect())
}

fn suspend_notice(entry: &super::Entry, before: &State) -> Option<Notice> {
    if entry.kind != "suspend" {
        return None;
    }
    embedded_bytes(
        &entry.env.value["transition"],
        "transition",
        bounds::TRANSITION_ENVELOPE,
    )
    .and_then(|transition| state::check_transition(before, &transition, &[], false, false))
    .ok()
    .map(|checked| Notice::new(&entry.env, "suspend", entry.issued, checked.deadline_ms))
}

fn endpoints_of(st: &State, home: &str) -> Vec<String> {
    st.current_homes()
        .into_iter()
        .find(|m| m.request.member_id() == home)
        .and_then(|m| m.request.endpoints.clone())
        .unwrap_or_default()
}

/// The checks an `activate` passes before a home stores it, on whichever path it arrives (one
/// extending the home's branch, or a candidate against another entry at that seq, §8.6): its
/// transition is valid in `st`, the state before the entry on the entry's own branch, and due; no
/// valid veto of it is held (§13.1); and the permanent late-activation rule (§13.1): a home that
/// neither receipted the transition nor first saw it (or a forwarded receipt of it) within 300 s
/// of its `issued`, while serving during that window, refuses that `activate` for ever, and still
/// stores and serves the transition and its receipts. A full set that revokes this home is
/// exempt from the late-activation rule there. Returns whether it is a full set.
fn check_activation(
    next: &mut HomeState,
    st: &State,
    env: &AuthEnvelope,
    now_ms: i64,
) -> AdmitResult<bool> {
    let t_bytes = embedded_bytes(
        env.value.get("transition").unwrap_or(&Value::Null),
        "transition",
        bounds::TRANSITION_ENVELOPE,
    )?;
    let t_env = AuthEnvelope::parse(
        &t_bytes,
        bounds::TRANSITION_ENVELOPE,
        bounds::TRANSITION_ENVELOPE,
        true,
    )?;
    let rs: Vec<_> = env
        .value
        .get("receipts")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("receipts"))?
        .iter()
        .map(|r| embedded_bytes(r, "receipt", bounds::RECEIPT_ENVELOPE))
        .collect::<Result<_>>()?;
    let t = state::check_transition(st, &t_bytes, &rs, true, true)?;
    // A full set that revokes this home needs no receipt from it and has it as no witness
    // (§8.7 validity 2, "Revoking a home"): the rules below protect the veto window this home
    // witnesses, and it witnesses nothing of its own removal by a full set, so it stores it.
    let leaves_me = state::receipt_exempt(t.full_set, &t.revokes).contains(&next.home);
    let full = t.full_set;
    if t.due_ms > now_ms {
        return Err(Refusal::Early);
    }
    // A held valid veto forbids storing the activation, even before its recording exists.
    for v in next
        .pending
        .iter()
        .filter(|p| p.kind == "veto" && p.target == t.digest)
    {
        let veto_env =
            AuthEnvelope::parse(&v.envelope, bounds::VETO_BODY, bounds::VETO_ENVELOPE, false)?;
        let veto_receipts = chosen_receipts(next, st, &veto_env)?;
        if state::receipted_veto(st, &t_bytes, &rs, &v.envelope, &veto_receipts).is_ok() {
            return Err(malformed("home holds a valid veto").into());
        }
    }
    let own_receipt = receipts_for(next, &t.digest).iter().any(|r| {
        RawEnvelope::parse_bounded(r, bounds::RECEIPT_BODY, bounds::RECEIPT_ENVELOPE, false)
            .is_ok_and(|r| r.value.get("by").and_then(Value::as_str) == Some(&next.home))
    });
    let at = date(
        t_env
            .value
            .get("issued")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("issued"))?,
        "issued",
    )?;
    let fact = next.facts.entry(t.digest.clone()).or_insert(Fact {
        first_seen_ms: now_ms,
        serving: next.serving.clone(),
        refuse_activation: false,
    });
    let timely = fact.first_seen_ms >= at && fact.first_seen_ms <= at.saturating_add(WINDOW);
    let served = next.serving.iter().any(|i| {
        i.from_ms <= at.saturating_add(WINDOW) && i.through_ms.is_none_or(|end| end >= at)
    });
    if !leaves_me && (fact.refuse_activation || (!own_receipt && !timely && served)) {
        fact.refuse_activation = true;
        fact.serving = next.serving.clone();
        // Even a permanently refused activation must leave the transition available to veto.
        if !next.pending.iter().any(|p| p.digest == t.digest) {
            next.add(
                &t_env,
                &t_bytes,
                "transition",
                t.digest.clone(),
                BTreeSet::from([t.proposer.clone()]),
                Some(t.due_ms.saturating_add(WEEK)),
            )?;
        }
        for bytes in &rs {
            let receipt =
                AuthEnvelope::parse(bytes, bounds::RECEIPT_BODY, bounds::RECEIPT_ENVELOPE, true)?;
            if !next.pending.iter().any(|p| p.digest == receipt.digest) {
                next.add(
                    &receipt,
                    bytes,
                    "receipt",
                    t.digest.clone(),
                    BTreeSet::new(),
                    Some(t.due_ms.saturating_add(WEEK)),
                )?;
            }
        }
        return Err(Refusal::Late);
    }
    Ok(full)
}

/// An entry that does not extend the home's branch: one at a seq the home holds with other
/// bytes (a candidate, §8.6), one continuing another candidate's branch, or any entry while the
/// home's history stops at an unresolved fork. It is stored only when it is valid in its place
/// (its own branch verifies through it) and either it stands (the verdict with it puts it on the
/// branch: a displacement under §8.6 rule 1 or 2, or the `resolve` or `settle` that ends a fork), or
/// it is an immediate entry a primary head covers and the home now holds a fork (§13.1: a non-primary
/// home stores what a primary head covers; §8.6 rule 3). Otherwise: `refused:fork` at a fork,
/// 421 at a non-primary home for an entry no primary head covers, 409 (§14) at the primary.
#[allow(clippy::too_many_arguments)]
fn admit_candidate(
    next: &mut HomeState,
    persisted: &Persisted,
    st: &State,
    before: &State,
    entry: &super::Entry,
    incoming: &[u8],
    now_ms: i64,
    fork: Option<u64>,
    held: &[super::Entry],
    covered: bool,
    later: &[Vec<u8>],
) -> AdmitResult<Vec<Notice>> {
    let recording = matches!(entry.kind.as_str(), "activate" | "vetoed" | "final");
    let Some(parent) = entry
        .previous
        .as_ref()
        .filter(|p| held.iter().any(|e| &e.env.digest == *p))
    else {
        return Err(Refusal::Conflict);
    };
    if entry.issued > now_ms.saturating_add(60_000)
        || (entry.is_enactment() && entry.issued > now_ms)
    {
        return Err(Refusal::Early);
    }
    let pending: Vec<Vec<u8>> = next.pending.iter().map(|p| p.envelope.clone()).collect();
    let heads = persisted
        .objects()
        .map(|o| o.heads.clone())
        .unwrap_or_default();
    // A `settle` that turns on its recording is held for it, and the fork stands until it has one.
    let recorded = || next.pending.iter().any(|p| p.kind == "receipt" && p.target == entry.env.digest);
    let records = |home: super::law::RecordingHome| home.id == next.home && home.records_at(now_ms);
    if let Some(seq) = fork.filter(|_| {
        entry.settles().is_some()
            && !recorded()
            && before.law_recording_home().is_some_and(records)
            && persisted.turns_on_recording(before, entry, now_ms)
    }) {
        persisted
            .preview(before, entry, Some(now_ms), now_ms)
            .map_err(|outcome| step_failure(entry, &outcome))?;
        if entry.issued > now_ms {
            return Err(Refusal::Early);
        }
        if entry.issued < now_ms.saturating_sub(WINDOW) {
            return Err(Refusal::Late);
        }
        // One that would leave the fork open is not kept: there could be any number of them.
        let objects = Objects { entries: vec![incoming.to_vec()], pending, ..Default::default() };
        if !persisted.would_end_at(&objects, entry, now_ms) {
            return Err(Failure::Refused(crate::v05::Reason::Fork).into());
        }
        // The side that gives way stays as evidence of the home whose head covers it.
        let head_set = HeadSet::parse(&heads);
        let refs: Vec<&super::Entry> = held.iter().collect();
        let receipts = Pending::parse(&objects.pending);
        let mut slots = next.candidate_slots.get(&seq).cloned().unwrap_or_default();
        for side in held.iter().filter(|e| e.seq == seq) {
            if slots.values().any(|digest| digest == &side.env.digest) {
                continue;
            }
            let homes = before.current_homes().into_iter().map(|m| m.request.member_id().to_string());
            let mut free = homes.filter(|home| !slots.contains_key(home));
            if let Some(home) = free.find(|h| state::covered_by_home_head(before, &head_set, &refs, side, h, &receipts)) {
                slots.insert(home, side.env.digest.clone());
            }
        }
        next.candidate_slots.insert(seq, slots);
        next.draft_law_receipt(before.account.as_str(), &entry.env.digest, now_ms)?;
        next.set_checkpoint(Persisted::checkpoint(&objects, persisted, now_ms));
        return Ok(Vec::new());
    }
    // Valid in its place: the entry's own branch, from the genesis, verifies through it.
    let mut chain = ancestry(held, parent);
    chain.push(incoming.to_vec());
    let own = verify_history(
        &Objects {
            entries: chain,
            pending: pending.clone(),
            heads: heads.clone(),
            ..Default::default()
        },
        &Persisted {
            libraries: persisted.libraries.clone(),
            ..Default::default()
        },
        now_ms.max(entry.issued),
    );
    if let Some(failure) = own.set_aside.get(&crate::v05::encoding::digest(incoming)) {
        return Err(set_aside_refusal(entry, failure));
    }
    let stops_here = own.stopped.is_some()
        && own
            .state
            .as_ref()
            .is_some_and(|s| s.history().last() == Some(&entry.env.digest));
    if let Some(stop) = own.stop {
        if !stops_here {
            return Err(stop_failure(stop).into());
        }
    }
    // An `activate` passes the same checks as on the branch (§13.1), judged on its own branch:
    // its transition valid and due there, no valid veto held, and the permanent late-activation
    // rule, which a candidate against another entry at that seq must not bypass.
    let mut full = false;
    if entry.kind == "activate" {
        full = check_activation(next, before, &entry.env, now_ms)?;
    }
    let objects = Objects {
        entries: vec![incoming.to_vec()],
        pending,
        ..Default::default()
    };
    let verdict = verify_history(&objects, persisted, now_ms.max(entry.issued));
    let verified = verdict.stop.is_none()
        || (verdict.stopped.is_some()
            && verdict
                .state
                .as_ref()
                .is_some_and(|s| s.on_branch_digest(entry.seq, &entry.env.digest)));
    let stands = verified
        && usize::try_from(entry.seq - 1)
            .ok()
            .and_then(|i| verdict.branch.get(i))
            == Some(&entry.env.digest);
    let forks = matches!(verdict.stop, Some(Stop::Fork { .. }));
    let extra: Vec<super::Entry> = std::iter::once(incoming)
        .chain(later.iter().map(Vec::as_slice))
        .filter_map(|b| parse_entry(b).ok())
        .collect();
    let refs: Vec<&super::Entry> = held.iter().chain(extra.iter()).collect();
    let head_set = HeadSet::parse(&heads);
    let pending_for_heads = if refs.iter().any(|entry| entry.is_law()) {
        Pending::parse(&objects.pending)
    } else {
        Pending::default()
    };
    let mut homes: Vec<String> = before
        .current_homes()
        .iter()
        .map(|m| m.request.member_id().to_string())
        .collect();
    // Stage ownership with the checkpoint. A candidate we do not store
    // must not prune or transfer evidence using a different set of homes.
    let mut slots = next
        .candidate_slots
        .get(&entry.seq)
        .cloned()
        .unwrap_or_default();
    if stands {
        slots.retain(|h, _| homes.contains(h));
    }
    let local = &next.home;
    homes.sort_by_key(|h| h == local);
    // Keep one durable owner per displaced body. Prefer a covering peer so
    // our slot can prove a later correction even if only we signed it.
    let free_owner = |candidate: &super::Entry, used: &BTreeMap<String, String>| {
        homes
            .iter()
            .find(|h| {
                !used.contains_key(*h)
                    && state::covered_by_home_head(
                        before,
                        &head_set,
                        &refs,
                        candidate,
                        h,
                        &pending_for_heads,
                    )
            })
            .cloned()
    };
    // A peer's covering head may arrive after we reserved our own slot.
    // Transfer only to an unused verified owner. Never recycle a peer slot
    // when its head is pruned.
    if let Some(e) = slots.get(local).and_then(|d| {
        held.iter()
            .find(|e| e.seq == entry.seq && &e.env.digest == d)
    }) {
        if let Some(peer) = free_owner(e, &slots) {
            slots.remove(local);
            slots.insert(peer, e.env.digest.clone());
        }
    }
    let old_branch = st.history();
    for e in held
        .iter()
        .filter(|e| e.seq == entry.seq && (stands || !old_branch.contains(&e.env.digest)))
    {
        if slots.values().any(|d| d == &e.env.digest) {
            continue;
        }
        if let Some(h) = free_owner(e, &slots) {
            slots.insert(h, e.env.digest.clone());
        } else if !slots.contains_key(local)
            && homes.contains(local)
            && next
                .signed_heads
                .iter()
                .any(|(s, d, _)| *s == e.seq && d == &e.env.digest)
        {
            // guard_head counts even a draft after its head has rotated out.
            slots.insert(local.clone(), e.env.digest.clone());
        }
    }
    let owner = free_owner(entry, &slots);
    if stands || (forks && covered && owner.is_some()) {
        if (!recording || full) && !covered && entry.issued < now_ms.saturating_sub(WINDOW) {
            return Err(Refusal::Late);
        }
        if let Some(h) = owner {
            slots.insert(h, entry.env.digest.clone());
        }
        let mut p = Persisted::checkpoint(&objects, persisted, now_ms);
        let mut notices = Vec::new();
        if stands {
            // Ordinary catch-up sends entries before heads. If the old winner
            // was locally signed and our own slot is already occupied, keep a
            // single retry copy while a covering peer still has room. Never
            // claim that peer's slot without its head or retain unsigned churn.
            if slots.len() < homes.len() {
                if let Some(old) = held.iter().find(|e| {
                    e.seq == entry.seq
                        && st.on_branch_digest(e.seq, &e.env.digest)
                        && !slots.values().any(|d| d == &e.env.digest)
                        && next
                            .signed_heads
                            .iter()
                            .any(|(q, d, _)| *q == e.seq && d == &e.env.digest)
                }) {
                    next.deferred_signing = Some(DeferredSigning {
                        seq: old.seq,
                        digest: old.env.digest.clone(),
                        entry: old.raw.clone(),
                    });
                }
            }
            // A grinding controller may replace the winner arbitrarily often. Keep only
            // the new winner and one piece of evidence per current covering home at this seq.
            let mut kept = p.objects().cloned().unwrap_or_default();
            kept.entries.retain(|b| {
                parse_entry(b).is_ok_and(|e| {
                    e.seq != entry.seq
                        || e.env.digest == entry.env.digest
                        || slots.values().any(|d| d == &e.env.digest)
                })
            });
            let mut rebuilt = Persisted::rebuild(&kept, &p.to_bytes()?, now_ms);
            rebuilt.high_water = p.high_water.clone();
            p = rebuilt;
            // A replacement can also bring previously held descendants onto the branch.
            let common = old_branch
                .iter()
                .zip(&verdict.branch)
                .take_while(|(a, b)| a == b)
                .count();
            let suspends: BTreeMap<_, _> = held
                .iter()
                .chain(std::iter::once(entry))
                .filter(|e| e.kind == "suspend")
                .map(|e| (e.env.digest.as_str(), e))
                .collect();
            for digest in &verdict.branch[common..] {
                let Some(suspend) = suspends.get(digest.as_str()) else {
                    continue;
                };
                if suspend.env.digest == entry.env.digest {
                    notices.extend(suspend_notice(suspend, before));
                } else if let Some(parent) = &suspend.previous {
                    let parent_state = branch_state(&p, parent, now_ms.max(suspend.issued))?;
                    notices.extend(suspend_notice(suspend, &parent_state));
                }
            }
        }
        next.candidate_slots.insert(entry.seq, slots);
        next.set_checkpoint(p);
        return Ok(notices);
    }
    // Non-standing evidence consumes one durable slot of a current covering home; the
    // standing entry is retained alongside at most eight evidence slots.
    if full && entry.issued < now_ms.saturating_sub(WINDOW) {
        return Err(Refusal::Late);
    }
    let stored_as_evidence = (verdict.stop.is_none() || forks) && owner.is_some();
    if stored_as_evidence {
        if let Some(h) = owner {
            slots.insert(h, entry.env.digest.clone());
        }
        next.candidate_slots.insert(entry.seq, slots);
        next.set_checkpoint(Persisted::checkpoint(&objects, persisted, now_ms));
    }
    if fork.is_some() || (stored_as_evidence && forks) {
        return Err(Failure::Refused(crate::v05::Reason::Fork).into());
    }
    if stored_as_evidence {
        return Err(Refusal::Conflict);
    }
    if let Some(p) = st.primary_home().filter(|p| *p != next.home) {
        if !recording && !covered {
            return Err(Refusal::PrimaryRequired(endpoints_of(st, &p)));
        }
    }
    Err(Refusal::Conflict)
}

/// The held entries from the genesis to `tip`, following `previous` (seq order).
fn ancestry(held: &[super::Entry], tip: &str) -> Vec<Vec<u8>> {
    let by: BTreeMap<&str, &super::Entry> =
        held.iter().map(|e| (e.env.digest.as_str(), e)).collect();
    let mut out = Vec::new();
    let mut at = Some(tip.to_string());
    while let Some(d) = at {
        let Some(e) = by.get(d.as_str()) else { break };
        out.push(e.raw.clone());
        at = e.previous.clone();
    }
    out.reverse();
    out
}

/// The anchor digest of the `resolve` transition an object belongs to: the transition itself, a
/// veto of a held one, or a receipt of either. `None` when it is not a `resolve`'s.
fn resolve_anchor(home: &HomeState, env: &AuthEnvelope, protocol: &str) -> Option<String> {
    let parse = |b: &[u8]| {
        AuthEnvelope::parse(
            b,
            bounds::TRANSITION_ENVELOPE,
            bounds::TRANSITION_ENVELOPE,
            false,
        )
        .ok()
    };
    let held = |d: &str| {
        home.pending
            .iter()
            .find(|p| p.kind != "receipt" && p.digest == d)
    };
    let transition: Value = match protocol {
        "colophon/transition/5" => env.value.clone(),
        "colophon/veto/5" => parse(&held(env.value.get("transition")?.as_str()?)?.envelope)?.value,
        _ => {
            let object = held(env.value.get("object")?.as_str()?)?;
            let v = parse(&object.envelope)?.value;
            if object.kind == "veto" {
                parse(&held(v.get("transition")?.as_str()?)?.envelope)?.value
            } else {
                v
            }
        }
    };
    transition.get("change")?.get("resolve")?;
    transition
        .get("anchor")?
        .get("digest")?
        .as_str()
        .map(str::to_string)
}

/// The verified state of the branch ending at `anchor` (the entries that follow `previous`
/// back from it), with every held pending object and head: where a `resolve` is judged while
/// the home's history stops at the fork it settles (as `write::authority` builds its
/// `activate`).
fn branch_state(persisted: &Persisted, anchor: &str, now_ms: i64) -> Result<State> {
    let empty = Objects::default();
    let o = persisted.objects().unwrap_or(&empty);
    verify_branch(o, persisted, anchor, now_ms)
}

/// The state that an entry finds, on its own branch: after its parent, by the recording it carries.
fn state_found_by(persisted: &Persisted, entry: &super::Entry, now_ms: i64) -> Result<State> {
    let parent = entry.previous.as_deref().ok_or_else(|| malformed("the entry has no parent"))?;
    let mut o = persisted.objects().cloned().unwrap_or_default();
    o.pending.extend(entry.carried());
    let after = verify_branch(&o, persisted, parent, now_ms)?;
    match after.built_on(entry, &HeadSet::default(), now_ms) {
        Ok(state) => Ok(state.into_owned()),
        Err(state::Outcome::Fail(failure)) => Err(failure),
        Err(state::Outcome::Held(why)) => Err(malformed(why)),
    }
}

pub(crate) fn verify_branch(
    o: &Objects,
    persisted: &Persisted,
    anchor: &str,
    now_ms: i64,
) -> Result<State> {
    let held: Vec<super::Entry> = o
        .entries
        .iter()
        .filter_map(|b| parse_entry(b).ok())
        .collect();
    let chain = ancestry(&held, anchor);
    require(
        chain
            .last()
            .and_then(|b| parse_entry(b).ok())
            .is_some_and(|e| e.env.digest == anchor),
        "the resolve's anchor is not held",
    )?;
    let v = verify_history(
        &Objects {
            entries: chain,
            pending: o.pending.clone(),
            heads: o.heads.clone(),
            ..Default::default()
        },
        &Persisted {
            libraries: persisted.libraries.clone(),
            ..Default::default()
        },
        now_ms,
    );
    if let Some(stop) = v.stop {
        return Err(stop_failure(stop));
    }
    v.state.ok_or_else(|| malformed("no branch state"))
}

fn law_receipt_entry(persisted: &Persisted, target: &str) -> Option<super::Entry> {
    persisted.objects()?.entries.iter().find_map(|bytes| {
        let entry = parse_entry(bytes).ok()?;
        (entry.env.digest == target).then_some(entry)
    })
}

fn step_failure(entry: &super::Entry, outcome: &state::Outcome) -> Refusal {
    match outcome {
        state::Outcome::Fail(f) => set_aside_refusal(entry, f),
        state::Outcome::Held(_) => Refusal::Early,
    }
}

/// Verify and store the host's raw signature over a previously returned receipt body.
pub fn finish_receipt(
    home: &HomeState,
    object: &str,
    envelope: &[u8],
    now: &str,
) -> Result<HomeState> {
    let now_ms = date(now, "home clock")?;
    let draft = home
        .drafts
        .get(object)
        .ok_or_else(|| malformed("no receipt signing request"))?;
    let raw = RawEnvelope::parse_bounded(
        envelope,
        bounds::RECEIPT_BODY,
        bounds::RECEIPT_ENVELOPE,
        false,
    )?;
    require(
        raw.body == draft.body,
        "receipt differs from signing request",
    )?;
    let (_, state, _) = home.context_any(now_ms)?;
    let key = state
        .home_key(&home.home)
        .ok_or_else(|| bad_signature("not a current home"))?;
    raw.verify(&key).map_err(|e| bad_signature(e.to_string()))?;
    if law_receipt_entry(&home.persisted()?, object).is_some() {
        let mut next = home.clone();
        next.store_law_receipt(object, envelope)?;
        next.drafts.remove(object);
        refresh_checkpoint(&mut next, None, now_ms)?;
        return Ok(next);
    }
    let stored = home
        .pending
        .iter()
        .find(|p| p.digest == object && p.kind != "receipt")
        .ok_or_else(|| malformed("receipt's object missing"))?;
    let object_env = AuthEnvelope::parse(
        &stored.envelope,
        bounds::TRANSITION_ENVELOPE,
        bounds::TRANSITION_ENVELOPE,
        false,
    )?;
    let issued = date(
        object_env
            .value
            .get("issued")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("issued"))?,
        "issued",
    )?;
    require(
        now_ms >= issued && now_ms <= issued.saturating_add(WINDOW),
        "receipt signing window has ended",
    )?;
    let result = admit(home, envelope, now);
    result.result.map_err(|r| match r {
        Refusal::Verification(f) => f,
        _ => malformed(r.code()),
    })?;
    let mut next = result.state;
    next.drafts.remove(object);
    Ok(next)
}

/// What a first upload leaves a home with (§13.1 "First upload").
#[derive(Clone, Debug)]
pub enum FirstUpload {
    /// The entries so far verify, but this home is not yet appointed in them. They are the
    /// whole of what the home holds; the host keeps them and the next entry continues them.
    Held(Vec<Vec<u8>>),
    /// The entry appointed this home: from here on the home admits with [`admit`].
    Home(Box<HomeState>),
}

/// Admit one entry of an account's first upload to a home that is not yet in its history
/// (§13.1 "First upload"). `account` is the account this home slot was provisioned for: the
/// first entry must be that account's genesis (its body digest is the account ID), and nothing
/// else is held, so nobody else's history can occupy the slot. `held` is every entry the home
/// holds so far, seq 1 upward.
///
/// The entry must verify under §8 with what is held, continue `held` or equal what is held at
/// its seq (`Refusal::Conflict` otherwise), and is `refused:early` more than 60 s ahead of the
/// clock. The rest of the clock rule (`refused:late`, 300 s behind) and the receipt windows apply
/// **from this home's appointment on**: every entry handled here is at or before the entry that
/// appoints the home, written while the home did not serve the account, so its clock witnessed
/// none of them (an account created last week can appoint a new home today and upload its
/// history). Once the history shows this home as a current home, the result is its
/// [`HomeState`], whose serving history starts now, and later entries go through [`admit`].
pub fn admit_first(
    home: &str,
    account: &str,
    held: &[Vec<u8>],
    incoming: &[u8],
    now: &str,
) -> AdmitResult<FirstUpload> {
    admit_first_with_libraries(home, account, held, incoming, now, &Default::default())
}

/// Verify a first upload against the other libraries already verified by this home.
pub fn admit_first_with_libraries(
    home: &str,
    account: &str,
    held: &[Vec<u8>],
    incoming: &[u8],
    now: &str,
    libraries: &super::law::VerifiedLibraries,
) -> AdmitResult<FirstUpload> {
    admit_first_recorded(home, account, held, &[], incoming, now, libraries)
}

/// Verify a first upload carrying authority receipts in the existing receipt list.
pub fn admit_first_recorded(
    home: &str,
    account: &str,
    held: &[Vec<u8>],
    receipts: &[Vec<u8>],
    incoming: &[u8],
    now: &str,
    libraries: &super::law::VerifiedLibraries,
) -> AdmitResult<FirstUpload> {
    let now_ms = date(now, "home clock")?;
    let entry = parse_entry(incoming)?;
    let have = held.len() as u64;
    if entry.seq <= have {
        let prior = parse_entry(&held[(entry.seq - 1) as usize])?;
        if prior.env.digest != entry.env.digest {
            return Err(Refusal::Conflict);
        }
        // The same entry again: what is held may have become this home's appointment since
        // (an entry held for its time is decided once the clock reaches it, §8.1).
        return first_upload(home, held.to_vec(), receipts, now_ms, libraries);
    }
    if entry.seq != have + 1 {
        return Err(Refusal::Conflict);
    }
    if have == 0 && crate::v05::ids::AccountId::of_genesis(&entry.env.body).as_str() != account {
        // Not this slot's account: refused, and nothing is held.
        return Err(Failure::Refused(crate::v05::Reason::OutOfScope).into());
    }
    if entry.issued > now_ms.saturating_add(60_000) {
        return Err(Refusal::Early);
    }
    let mut entries = held.to_vec();
    entries.push(incoming.to_vec());
    first_upload(home, entries, receipts, now_ms, libraries)
}

/// The entries of a first upload judged at the home's clock (§8.1: an entry more than 60 s
/// ahead of it, or one waiting for a due time, is held until it is not), the same clock
/// [`HomeState::new`] judges them at: this home is a home from the first time the history it
/// holds names it as current at that clock, and until then holds the entries.
fn first_upload(
    home: &str,
    entries: Vec<Vec<u8>>,
    receipts: &[Vec<u8>],
    now_ms: i64,
    libraries: &super::law::VerifiedLibraries,
) -> AdmitResult<FirstUpload> {
    let objects = Objects {
        pending: authority_receipts(&entries, receipts)
            .into_iter()
            .cloned()
            .collect(),
        entries,
        ..Default::default()
    };
    let verdict = verify_history(&objects, &Persisted::from_libraries(libraries), now_ms);
    if let Some(bytes) = objects.entries.last() {
        if let Some(failure) = verdict.set_aside.get(&crate::v05::encoding::digest(bytes)) {
            return Err(set_aside_refusal(&parse_entry(bytes)?, failure));
        }
    }
    if let Some(stop) = verdict.stop {
        return Err(stop_failure(stop).into());
    }
    let appointed = verdict.state.as_ref().is_some_and(|st| {
        st.current_homes()
            .iter()
            .any(|m| m.request.member_id() == home && m.expires_ms.is_none_or(|end| now_ms <= end))
    });
    if !appointed {
        return Ok(FirstUpload::Held(objects.entries));
    }
    let serving = vec![ServingInterval {
        from_ms: now_ms,
        through_ms: None,
    }];
    Ok(FirstUpload::Home(Box::new(HomeState::new_with_libraries(
        home.to_string(),
        &objects,
        serving,
        now_ms,
        libraries,
    )?)))
}

/// POST pending batch, 1–16 objects, checked in request order. Refusals are per object.
pub fn admit_pending_batch(
    home: &HomeState,
    objects: &[Vec<u8>],
    now: &str,
) -> Result<(HomeState, Vec<AdmitResult<()>>, Vec<ReceiptToSign>)> {
    let (next, results, receipts, _) = admit_pending_batch_notices(home, objects, now)?;
    Ok((next, results, receipts))
}

/// A pending batch's admission: the next state, each object's result, the receipts to sign and
/// the public metadata of newly witnessed objects.
pub type NoticedBatch = (
    HomeState,
    Vec<AdmitResult<()>>,
    Vec<ReceiptToSign>,
    Vec<Notice>,
);

/// Admit a pending batch and return the public metadata of newly witnessed objects.
pub fn admit_pending_batch_notices(
    home: &HomeState,
    objects: &[Vec<u8>],
    now: &str,
) -> Result<NoticedBatch> {
    require(
        (1..=16).contains(&objects.len()),
        "pending batch must contain 1–16 objects",
    )?;
    let mut next = home.clone();
    let mut results = Vec::new();
    let mut receipts = Vec::new();
    let mut notices = Vec::new();
    let stopped = home.is_stopped(date(now, "home clock")?)?;
    // Transitions and vetoes first, in request order, each judged with the receipts of the
    // batch (a veto more than 300 s after its `issued` is stored with an in-window receipt of
    // it from another current home, §13.1, and that receipt may come in this very request);
    // then the receipts, which find their objects stored. A receipt sent with its object never
    // depends on the buffer of receipts whose object is not held. Results stay in request order.
    let is_receipt = |o: &Vec<u8>| {
        RawEnvelope::parse(o, bounds::RECEIPT_BODY, false).is_ok_and(|e| {
            e.value.get("protocol").and_then(Value::as_str) == Some("colophon/receipt/5")
        })
    };
    let batch: Vec<Vec<u8>> = objects
        .iter()
        .filter(|o| is_receipt(o))
        .filter_map(|o| {
            crate::v05::encoding::strict_parse(o)
                .and_then(|v| canonical(&v))
                .ok()
        })
        .collect();
    let mut by_index: Vec<Option<AdmitResult<()>>> = vec![None; objects.len()];
    let order: Vec<usize> = (0..objects.len())
        .filter(|i| !is_receipt(&objects[*i]))
        .chain((0..objects.len()).filter(|i| is_receipt(&objects[*i])))
        .collect();
    for i in order {
        let object = &objects[i];
        let parsed = AuthEnvelope::parse(
            object,
            bounds::TRANSITION_ENVELOPE,
            bounds::TRANSITION_ENVELOPE,
            false,
        )
        .and_then(|env| {
            if !matches!(
                env.value.get("protocol").and_then(Value::as_str),
                Some("colophon/transition/5" | "colophon/veto/5" | "colophon/receipt/5")
            ) {
                return Err(if stopped {
                    Failure::NewerFormat("the home is stopped; update it".into())
                } else {
                    malformed("not a pending object")
                });
            }
            Ok(env)
        });
        let result = match parsed {
            Ok(_) => admit_full(&next, object, &[], &batch, now),
            Err(f) => Admission {
                state: next.clone(),
                result: Err(f.into()),
                receipts: Vec::new(),
                notices: Vec::new(),
            },
        };
        next = result.state;
        by_index[i] = Some(result.result);
        receipts.extend(result.receipts);
        notices.extend(result.notices);
    }
    results.extend(
        by_index
            .into_iter()
            .map(|r| r.unwrap_or(Err(Refusal::Conflict))),
    );
    Ok((next, results, receipts, notices))
}

#[cfg(test)]
mod visible_tests {
    use super::*;

    fn object(
        seq: u64,
        digest: &str,
        kind: &str,
        target: &str,
        expires_ms: Option<i64>,
    ) -> PendingObject {
        PendingObject {
            seq,
            digest: digest.into(),
            kind: kind.into(),
            envelope: Vec::new(),
            target: target.into(),
            units: BTreeSet::new(),
            expires_ms,
        }
    }

    /// The listing rule as it was first written: a receipt is looked up by a scan of every
    /// stored object, so a pass over all of them was quadratic.
    fn listed_by_scan(
        home: &HomeState,
        object: &PendingObject,
        recorded: &BTreeSet<String>,
        now_ms: i64,
    ) -> bool {
        !recorded.contains(if object.kind == "receipt" {
            home.pending
                .iter()
                .find(|p| p.kind != "receipt" && p.digest == object.target)
                .map(|p| &p.target)
                .unwrap_or(&object.target)
        } else {
            &object.target
        }) && object.expires_ms.is_none_or(|end| now_ms <= end)
    }

    /// Transitions (one recorded), vetoes naming them, receipts of each, of a receipt, of an
    /// object the home never stored, two stored objects under one digest (the first one's target
    /// counts), and expiries on both sides of the clock: the one-pass map lists exactly what the
    /// scan listed.
    #[test]
    fn the_receipted_targets_map_lists_what_the_scan_listed() {
        let pending = vec![
            object(1, "t1", "transition", "t1", None),
            object(2, "t2", "transition", "t2", Some(1_000)),
            object(3, "v1", "veto", "t1", None),
            object(4, "v2", "veto", "t2", None),
            object(5, "r1", "receipt", "t1", None),
            object(6, "r2", "receipt", "t2", Some(500)),
            object(7, "r3", "receipt", "v1", None),
            object(8, "r4", "receipt", "v2", Some(2_000)),
            object(9, "r5", "receipt", "unknown", None),
            object(10, "r6", "receipt", "r1", None),
            object(11, "d", "transition", "t1", None),
            object(12, "d", "veto", "t2", None),
            object(13, "r7", "receipt", "d", None),
        ];
        let home = HomeState {
            version: STATE_VERSION,
            home: String::new(),
            checkpoint_bytes: Vec::new(),
            next_cursor: pending.len() as u64 + 1,
            pending,
            facts: BTreeMap::new(),
            drafts: BTreeMap::new(),
            serving: Vec::new(),
            unmatched_receipts: Vec::new(),
            signed_heads: Vec::new(),
            candidate_slots: BTreeMap::new(),
            deferred_signing: None,
            parsed: None,
        };
        let targets = home.receipted_targets();
        let mut compared = 0;
        for recorded in [
            vec![],
            vec!["t1"],
            vec!["t2"],
            vec!["t1", "t2", "unknown", "g"],
        ] {
            let recorded: BTreeSet<String> = recorded.into_iter().map(String::from).collect();
            for now_ms in [0, 500, 501, 1_000, 1_001, 2_001] {
                for o in &home.pending {
                    assert_eq!(
                        home.visible(o, &recorded, now_ms, &targets),
                        listed_by_scan(&home, o, &recorded, now_ms),
                        "{} at {now_ms} with {recorded:?}",
                        o.digest
                    );
                    compared += 1;
                }
            }
        }
        assert_eq!(compared, 4 * 6 * 13);
    }
}
