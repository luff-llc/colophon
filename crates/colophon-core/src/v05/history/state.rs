//! The folded state (§17.2) and the rows of §8.7's state table.
use super::envelope::{embedded_bytes, AuthEnvelope, SigItem};
use super::keyring::Keyring;
use super::law::Asked;
use super::Entry;
use crate::v05::descriptor::{Controller, Policy, Role};
use crate::v05::encoding::{bounds, Obj};
use crate::v05::ids::{key_id, AccountId};
use crate::v05::kinds::{Kind, Kinds};
use crate::v05::members::{
    parse_epochs, AuthorityHeader, Grant, GrantContext, Renew, Request, Revoke, Widen,
};
use crate::v05::signature::{
    verify_authority_signature_with, AuthorityRule, Checked, PreparedKeys, RawEnvelope,
};
use crate::v05::terms::{valid_namespace, Access, RecordsEntry, Terms};
use crate::v05::{bad_signature, malformed, Failure, Result};
use colophon_law::rules::Answer;
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const SEC: i64 = 1_000;
/// How far ahead of this clock an entry or its home's recording may be dated (`clockLeadSeconds`).
pub(super) const LEAD: i64 = 60 * SEC;
const DAY: i64 = 86_400 * SEC;
pub(super) const RECEIPT_WINDOW: i64 = 300 * SEC;

/// Why an entry wasn't applied.
#[derive(Clone, Debug)]
pub(crate) enum Outcome {
    Fail(Failure),
    Held(String),
}
impl From<Failure> for Outcome {
    fn from(f: Failure) -> Self {
        Self::Fail(f)
    }
}
type Step<T> = std::result::Result<T, Outcome>;

/// A law closed this writing permission with a signed list, changed the rules it is used under
/// with one, or opened it again (None).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct WriteChange {
    pub(super) seq: u64,
    pub(super) issued_ms: i64,
    pub(super) namespace: String,
    pub(super) level: super::law::Writing,
    pub(super) digests: Option<Vec<String>>,
    /// The newest approved headers of the member's chains here: each keeps itself and every
    /// header its chain reaches back to, so a long history is named by a few digests.
    pub(super) heads: Vec<String>,
    /// The permission had run out by itself, at this time, before the change.
    #[serde(default)]
    pub(super) until_ms: Option<i64>,
    /// The permission stayed: under other rules, with what is named here kept.
    #[serde(default)]
    pub(super) stays: bool,
    /// The law and its rules as they were before the entry are asked about what it keeps
    /// ([`State::as_before`]).
    #[serde(default)]
    pub(super) asks: bool,
}
impl WriteChange {
    /// Whether it closed the permission.
    pub(super) fn closes(&self) -> bool {
        !self.stays && self.digests.is_some()
    }
    /// Whether it lists this record itself.
    pub(super) fn names(&self, digest: &str) -> bool {
        let digests = self.digests.as_deref().unwrap_or_default();
        digests.binary_search_by(|d| d.as_str().cmp(digest)).is_ok()
    }
}

/// A member (§9) and, for a home, its status.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MemberRecord {
    /// The request it was admitted with.
    pub request: Request,
    /// Granted terms.
    pub terms: Terms,
    /// Seq of its grant or appointing activation.
    pub granted_seq: u64,
    /// Current expiry.
    pub expires_ms: Option<i64>,
    /// `(seq, expiry)` of each renewal.
    pub renewals: Vec<(u64, i64)>,
    /// The previous record entry for each namespace changed by a widen, in authority order.
    record_widens: Vec<(u64, String, Option<crate::v05::terms::RecordsEntry>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) writing: Vec<WriteChange>,
    /// Seqs of `endSessions`.
    pub end_sessions: Vec<u64>,
    /// Revocation seq.
    pub revoked_seq: Option<u64>,
    /// Seq of the activation that added it, when that activation isn't final yet.
    pub provisional: Option<u64>,
    /// `(namespace, epoch)` of every epoch an entry of the verified history sealed to this
    /// member (a grant's or renew's `shares`, a `rekey`'s or `revoke`'s `epochs`): what a
    /// shares-only `renew` (§9.4) may not repeat.
    #[serde(default)]
    pub sealed: BTreeSet<(String, u64)>,
    /// Home status.
    pub home: HomeStatus,
    /// The approver's grant it was let in under, when no owner let it in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<super::law::Via>,
}
impl MemberRecord {
    /// Give the member more record access from entry `seq` on: each entry replaces the one for
    /// its namespace or adds it, and `sealed` are the epochs the entry sealed to the member.
    pub(super) fn widen(
        &mut self,
        seq: u64,
        entries: Vec<crate::v05::terms::RecordsEntry>,
        sealed: BTreeSet<(String, u64)>,
    ) {
        self.sealed.extend(sealed);
        let mut records = self.terms.records().unwrap_or_default().to_vec();
        for entry in entries {
            let namespace = entry.namespace.clone();
            let previous =
                if let Some(prior) = records.iter_mut().find(|r| r.namespace == namespace) {
                    Some(std::mem::replace(prior, entry))
                } else {
                    records.push(entry);
                    None
                };
            self.record_widens.push((seq, namespace, previous));
        }
        self.terms.replace_records(records);
    }
    /// Whether it was let in, or given more or longer, by an entry after `seq`.
    pub(super) fn given_since(&self, seq: u64) -> bool {
        self.granted_seq > seq
            || self.renewals.iter().any(|(at, _)| *at > seq)
            || self.record_widens.iter().any(|(at, ..)| *at > seq)
    }
    /// The end its terms had at entry `seq`.
    pub(super) fn expires_ms_at(&self, seq: u64) -> Option<i64> {
        let renewed = self.renewals.iter().rev().find(|(at, _)| *at <= seq);
        renewed.map(|(_, end)| *end).or_else(|| self.terms.expires_ms())
    }
    /// The record grant in force at the authority sequence cited by a record.
    pub(crate) fn record_entry_at(
        &self,
        namespace: &str,
        seq: u64,
    ) -> Option<&crate::v05::terms::RecordsEntry> {
        if seq < self.granted_seq {
            return None;
        }
        if let Some((_, _, previous)) = self
            .record_widens
            .iter()
            .find(|(at, ns, _)| *at > seq && ns == namespace)
        {
            return previous.as_ref();
        }
        self.terms
            .records()?
            .iter()
            .find(|e| e.namespace == namespace)
    }

    /// A later end is for a member that has one: after what it has and after `issued`.
    pub(crate) fn check_later_end(&self, issued: i64, expires_ms: i64) -> Result<()> {
        use crate::v05::require;
        require(
            self.revoked_seq.is_none() && self.provisional.is_none(),
            "a later end for a member that isn't current",
        )?;
        require(expires_ms > issued, "the later end must be after issued")?;
        require(
            self.expires_ms.is_some_and(|current| expires_ms > current),
            "a later end must extend the member's end",
        )
    }

    /// Validate the proposed changes and return exactly the namespaces newly readable.
    pub(crate) fn check_widen<'a>(
        &self,
        issued: i64,
        namespaces: &[String],
        records: &'a [crate::v05::terms::RecordsEntry],
    ) -> Result<Vec<&'a str>> {
        use crate::v05::require;
        require(
            self.revoked_seq.is_none()
                && self.provisional.is_none()
                && self.expires_ms.is_none_or(|e| issued <= e),
            "widen: the member is not current",
        )?;
        let mut added = Vec::new();
        for entry in records {
            require(
                namespaces.contains(&entry.namespace),
                "widen: undeclared namespace",
            )?;
            if let Some(prior) = self.record_entry_at(&entry.namespace, u64::MAX) {
                let (covers, adds) = match (&prior.kinds, &entry.kinds) {
                    (None, None) => (true, false),
                    (None, Some(_)) => (false, false),
                    (Some(_), None) => (true, true),
                    (Some(old), Some(new)) => {
                        (old.iter().all(|k| new.contains(k)), new.len() > old.len())
                    }
                };
                require(
                    entry.access >= prior.access && covers,
                    "widen: access would narrow",
                )?;
                require(entry.access > prior.access || adds, "widen: no change")?;
            } else {
                added.push(entry.namespace.as_str());
            }
        }
        Ok(added)
    }
}

/// A home's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HomeStatus {
    /// Not a home.
    NotHome,
    /// A current home.
    Home,
    /// Revoked by the activation at this seq, which isn't final yet: still current (§8.7).
    RevocationPending(u64),
}
/// An activation and its finality (§8.7).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Activation {
    /// Its seq.
    pub seq: u64,
    /// The `activate` body digest.
    pub digest: String,
    /// The transition body digest.
    pub transition: String,
    /// Its `by`.
    pub by: String,
    /// Its witnesses.
    pub witnesses: BTreeSet<String>,
    /// Removal-only.
    pub removal_only: bool,
    /// Final.
    pub final_: bool,
    /// Final through a `final` entry's heads, not by excusal, an empty witness set or a later
    /// full set: witnessed by homes (§8.6 rule 3, `resolve`).
    #[serde(default)]
    pub witnessed: bool,
    /// The transition's due time.
    pub due_ms: i64,
    /// Homes it revokes.
    pub revokes: Vec<String>,
}
/// An outstanding suspension.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Suspension {
    /// The suspended key.
    pub key: String,
    /// The suspending unit.
    pub unit: String,
    /// The transition's body digest.
    pub transition: String,
    /// The transition and its receipts, to re-check validity.
    pub(crate) t_bytes: Vec<u8>,
    pub(crate) receipts: Vec<Vec<u8>>,
    /// The transition's due time.
    pub due_ms: i64,
}
impl Suspension {
    /// The instant the suspension ends by the clock: due + 7 days.
    pub fn ends_ms(&self) -> i64 {
        self.due_ms.saturating_add(7 * DAY)
    }
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct CtrlMeta {
    pub(super) added_seq: u64,
    /// The charged signer of the immediate `keyring` entry that added it.
    pub(super) planter: Option<String>,
    /// The activation that added it, while not final.
    pub(super) provisional: Option<u64>,
}
/// The home's recordings held here of an entry that needs one, each as
/// [`super::law::written_receipt`] writes it, the earliest first.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub(super) struct Recordings {
    /// Those that allow it.
    pub(super) by: Vec<String>,
    /// Those that will, once this clock has passed them. A clock moves, so they are not kept.
    #[serde(skip)]
    pub(super) ahead: Vec<String>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct RateItem {
    issued: i64,
    charged: String,
    size: usize,
    account: bool,
    /// A member's own `endSessions`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    own: bool,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Retiring {
    current_at_anchor: BTreeSet<String>,
}

type KindHistory = BTreeMap<String, BTreeMap<String, Vec<(u64, Option<Kinds>)>>>;

/// A destination attested by the source library's amend rule.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CombinedLibrary {
    /// The kept library's ID.
    pub into: AccountId,
    /// Its HTTPS home endpoint.
    pub address: String,
    /// When the source recorded the successor.
    pub at: String,
    /// The kept library's label at the time of the combine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl CombinedLibrary {
    pub(crate) const KIND: &str = "library.combined";

    pub(crate) fn check_address(address: &str) -> Result<()> {
        Self::check_recorded_address(address, true)
    }

    /// The same of a record in a history that is of a 1.0 library (`v1`) or an older one, whose homes had
    /// more addresses ([`crate::v05::terms::older_address`]).
    fn check_recorded_address(address: &str, v1: bool) -> Result<()> {
        use crate::v05::terms::{older_address, valid_address};
        crate::v05::require(
            if v1 { valid_address(address) } else { older_address(address) },
            "the kept library needs an HTTPS home address",
        )
    }

    pub(crate) fn check_label(label: Option<&str>, v1: bool) -> Result<()> {
        if v1 {
            return label.map_or(Ok(()), |label| crate::v05::names::check_shown(label, 200));
        }
        crate::v05::require(
            label.is_none_or(|label| (1..=200).contains(&label.len())),
            "the kept library's label must be 1–200 bytes",
        )
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct ClosedTestCopy {
    pub(super) expiry: u64,
    home: Option<String>,
    release_keys: BTreeSet<String>,
}

/// The folded state of §17.2 at one entry.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct State {
    #[serde(skip)]
    pub(super) prepared: PreparedKeys,
    pub(super) constitution: super::law::Constitution,
    pub(super) libraries: super::law::LibrarySnapshot,
    pub(crate) account: AccountId,
    /// The marker every entry of this library carries: the one its genesis has.
    pub(super) protocol: String,
    #[serde(default)]
    pub(crate) combined_into: Option<CombinedLibrary>,
    #[serde(default)]
    combined_history_readers: BTreeSet<String>,
    /// The signed deadline and keys that could release the slot just before the freeze.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) combined_test_copy: Option<ClosedTestCopy>,
    pub(crate) digests: Vec<String>,
    pub(crate) issued: Vec<i64>,
    /// The recordings by which the last entry is allowed. None where it is allowed without one ([`judged`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) recordings: Option<Recordings>,
    /// Where several allow the last entry: the state it stands in, and the entry ([`State::built_on`]).
    #[serde(skip)]
    stood: Option<Arc<(State, Entry)>>,
    pub(crate) keyring: Keyring,
    #[serde(with = "keyring_history")]
    keyring_at: Vec<Arc<BTreeSet<String>>>,
    delay_at: Vec<u64>,
    pub(crate) policies: Vec<(u64, Policy)>,
    pub(super) meta: BTreeMap<String, CtrlMeta>,
    /// Every controller ever present, with the seqs it was present at.
    pub(crate) ever: BTreeMap<String, Vec<(u64, Option<Controller>)>>,
    /// In a 1.0 library, every key that could ever sign a call, those named for recovery alone too, with the
    /// seqs. Only calls are judged by it.
    #[serde(default)]
    pub(crate) callers: BTreeMap<String, Vec<(u64, Option<Controller>)>>,
    pub(super) namespaces: Vec<String>,
    /// The kind documents of each namespace a `namespace.add` declared with them.
    #[serde(default, with = "kinds_by_namespace")]
    kinds: BTreeMap<String, Arc<Kinds>>,
    /// The outgoing document and the sequence that replaced it, in authority order; `None`
    /// for a kind that `kind.update` added, before which no document applies.
    #[serde(default)]
    kind_history: KindHistory,
    #[serde(default)]
    member_links: BTreeMap<String, Value>,
    #[serde(default)]
    local_link_signers: BTreeMap<String, String>,
    /// Changes in the authority of each member linked to this account's controller.
    #[serde(default)]
    controller_members: BTreeMap<String, Vec<(u64, bool)>>,
    pub(super) epochs: BTreeMap<String, u64>,
    pub(crate) members: Vec<MemberRecord>,
    pub(crate) recorded: BTreeSet<String>,
    pub(crate) activations: Vec<Activation>,
    v: BTreeMap<String, u64>,
    pub(crate) suspensions: Vec<Suspension>,
    rate: Vec<RateItem>,
    retiring: Option<Retiring>,
    pub(super) excused: BTreeSet<String>,
    pub(crate) points: BTreeSet<Vec<u8>>,
    /// `(seq, digest)` of the entry each `resolve` activation on this branch kept.
    #[serde(default)]
    pub(super) resolved: Vec<(u64, String)>,
    /// The control rule in force after each seq: `(threshold, countBy holders)`, so the keyring
    /// before a fork can be judged (§8.4 `resolve`).
    #[serde(default)]
    pub(super) rule_at: Vec<(u64, bool)>,
    /// Finalization of a format raise stops this reader.
    /// Seqs of the activations on this branch that raise the layout above 2 (§20). The reader
    /// is stopped once one of them is final ([`State::stopped_at`]); while provisional, a
    /// `vetoed` or a resolved fork can still displace it.
    #[serde(default)]
    pub(crate) raises: Vec<u64>,
    /// What stood before each entry that keeps only what the law then allowed, by its seq.
    #[serde(default)]
    pub(super) before: BTreeMap<u64, super::law::Before>,
}

mod keyring_history {
    use super::{Arc, BTreeSet};
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        history: &[Arc<BTreeSet<String>>],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(history.len()))?;
        for ids in history {
            seq.serialize_element(ids.as_ref())?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Arc<BTreeSet<String>>>, D::Error> {
        let sets = Vec::<BTreeSet<String>>::deserialize(deserializer)?;
        let mut history: Vec<Arc<BTreeSet<String>>> = Vec::with_capacity(sets.len());
        for ids in sets {
            let shared = match history.last() {
                Some(previous) if previous.as_ref() == &ids => Arc::clone(previous),
                _ => Arc::new(ids),
            };
            history.push(shared);
        }
        Ok(history)
    }

    #[cfg(test)]
    #[test]
    fn preserves_legacy_json_and_shares_consecutive_sets() {
        #[derive(serde::Serialize, Deserialize)]
        struct History(#[serde(with = "super::keyring_history")] Vec<Arc<BTreeSet<String>>>);

        let legacy = vec![
            BTreeSet::from(["b".to_owned(), "a".to_owned()]),
            BTreeSet::from(["a".to_owned(), "b".to_owned()]),
            BTreeSet::from(["b".to_owned()]),
        ];
        let bytes = serde_json::to_vec(&legacy).expect("encode legacy history");
        let history: History = serde_json::from_slice(&bytes).expect("read legacy history");
        assert!(Arc::ptr_eq(&history.0[0], &history.0[1]));
        assert!(!Arc::ptr_eq(&history.0[1], &history.0[2]));
        assert_eq!(
            serde_json::to_vec(&history).expect("encode shared history"),
            bytes
        );
    }
}

mod kinds_by_namespace {
    use super::{Arc, BTreeMap, Kinds};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(
        v: &BTreeMap<String, Arc<Kinds>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        v.iter()
            .map(|(ns, kinds)| (ns, kinds.as_ref()))
            .collect::<BTreeMap<_, _>>()
            .serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<String, Arc<Kinds>>, D::Error> {
        let held = BTreeMap::<String, Kinds>::deserialize(d)?;
        Ok(held.into_iter().map(|(ns, k)| (ns, Arc::new(k))).collect())
    }
}

/// One namespace a `namespace.add` declares: its name and, when it has them, its kinds.
pub(crate) struct AddedNamespace {
    name: String,
    pub(crate) kinds: Option<Arc<Kinds>>,
    grants: BTreeMap<String, Access>,
}

/// The layout a 0.5 reader understands (§8.2, §20).
pub(crate) const LAYOUT_5: u64 = 2;

impl State {
    /// The recording that the next entry carries: the earliest by which the last one is allowed.
    pub fn recording(&self) -> Option<&str> {
        self.recordings.as_ref()?.by.first().map(String::as_str)
    }
    /// Whether the last entry is allowed by this recording, as an entry carries it, and this state
    /// is the one after it by an earlier one.
    pub(super) fn also_recorded_by(&self, receipt: &str) -> bool {
        self.recording() != Some(receipt) && self.recordings.iter().flat_map(|r| &r.by).any(|r| r == receipt)
    }
    /// This state as `e` finds it. Until an entry follows, the last entry is judged by the earliest
    /// recording held here. From then on it is judged by the one that `e` carries and no other, for
    /// when it was recorded can decide what it did, and not every reader holds the same ones.
    pub(super) fn built_on(&self, e: &Entry, heads: &HeadSet, now_ms: i64) -> Step<Cow<'_, State>> {
        match e.recorded.as_ref().filter(|named| self.also_recorded_by(named)) {
            Some(named) => self.by_recording(named, heads, now_ms).map(Cow::Owned),
            None => Ok(Cow::Borrowed(self)),
        }
    }
    /// These recordings are held of `e`, the last entry, which stands in the state `before`.
    pub(super) fn recorded_as(&mut self, recordings: Option<Recordings>, before: &State, e: &Entry) {
        let several = recordings.as_ref().is_some_and(|r| r.by.len() > 1);
        self.stood = several.then(|| Arc::new((State { stood: None, ..before.clone() }, e.clone())));
        self.recordings = recordings;
    }
    /// The state after the last entry by this one of the recordings that allow it.
    pub(super) fn by_recording(&self, named: &str, heads: &HeadSet, now_ms: i64) -> Step<State> {
        let stood = self.stood.as_ref().ok_or_else(|| malformed("the state before the last entry is not held"))?;
        let (before, last) = &**stood;
        let receipt = crate::v05::encoding::decode_base64(named, bounds::RECEIPT_ENVELOPE)?;
        let next = apply(before, last, &Pending::parse(&[receipt]), heads, now_ms)?;
        let recordings = Some(Recordings { by: vec![named.to_owned()], ahead: Vec::new() });
        Ok(State { recordings, stood: self.stood.clone(), ..next })
    }
    /// Whether this may be a recording of the last entry that is not held here: one that a home of
    /// this library signed, now or before. It costs one signature.
    pub(super) fn may_be_recorded_by(&self, receipt: &[u8]) -> bool {
        let last = self.digests.last().filter(|_| self.recordings.is_some());
        last.is_some_and(|last| {
            let home = |by: &str| {
                let mut homes = self.members.iter().filter(|m| m.home != HomeStatus::NotHome);
                let home = homes.find(|m| m.request.member_id() == by);
                home.map(|m| m.request.signing.clone()).ok_or_else(|| malformed("not from a home"))
            };
            check_receipt_with(self, receipt, last, self.last_issued(), home).is_ok()
        })
    }
    pub(crate) fn combined_frozen(&self) -> bool {
        self.combined_into.is_some() && self.frozen_law()
    }

    /// Whether the library names the one that keeps its records and can close at once. Where a change
    /// of law waits, naming one stops nobody: others still have that time to object.
    pub(crate) fn closing(&self) -> bool {
        self.combined_into.is_some() && (self.combined_frozen() || self.law_in_force().amend_delay == 0)
    }

    pub(super) fn frozen_law(&self) -> bool {
        let mut frozen = colophon_law::Law::single(colophon_law::Validator::Nobody);
        frozen.revision = self.law_revision();
        self.law_in_force() == &frozen
    }

    /// The member that may still read the history of a library that was combined into another, until its terms end.
    pub(crate) fn combined_history_reader(&self, id: &str, now_ms: i64) -> std::result::Result<&MemberRecord, NotCurrent> {
        if !self.combined_frozen() || !self.combined_history_readers.contains(id) {
            return Err(NotCurrent::Revoked);
        }
        let member = self.members.iter().rev().find(|m| m.request.member_id() == id).ok_or(NotCurrent::Absent)?;
        if member.expires_ms.is_some_and(|end| now_ms > end) {
            return Err(NotCurrent::Expired);
        }
        Ok(member)
    }

    pub(crate) fn check_combined_signers(&self, signers: &[String], asked: impl Into<Asked>) -> Result<()> {
        let asked = asked.into();
        if signers.is_empty()
            || signers.iter().any(|id| {
                !self.signer_directory().contains_key(id)
                    || self.controller_provisional(id).is_some()
                    || self.suspended(id, asked.ms())
            })
            || !self.may_combine(signers, asked)?
        {
            return Err(bad_signature(
                "the left library's amend rule must sign the successor",
            ));
        }
        Ok(())
    }

    pub(crate) fn test_copy_release_home(&self) -> Option<&str> {
        if let Some(copy) = &self.combined_test_copy {
            return copy.home.as_deref();
        }
        self.test_copy_expiry()?;
        let homes = self.current_homes();
        let [home] = homes.as_slice() else {
            return None;
        };
        let [endpoint] = home.request.endpoints.as_deref()? else {
            return None;
        };
        Some(endpoint)
    }

    pub(crate) fn can_release_test_copy(&self, id: &str, now_ms: i64) -> bool {
        if let Some(copy) = &self.combined_test_copy {
            return self.combined_frozen()
                && copy.release_keys.contains(id)
                && !self.suspended(id, now_ms);
        }
        self.test_copy_expiry().is_some()
            && self.law_in_force().amend_delay == 0
            && self
                .check_combined_signers(&[id.to_owned()], now_ms)
                .is_ok()
    }

    /// Check a member's wider record access (a `widen`, or the `access` of a change of law):
    /// the member's index and the epochs the shares seal to it. With `complete`, every
    /// existing epoch of each newly readable namespace must be sealed; without, the member
    /// is owed what is missing (a change that waited out a delay may miss later epochs).
    pub(super) fn widened(
        &self,
        issued: i64,
        w: &Widen,
        complete: bool,
    ) -> Result<(usize, BTreeSet<(String, u64)>)> {
        let (index, m) = self
            .members
            .iter()
            .enumerate()
            .find(|(_, m)| m.request.member_id() == w.member)
            .ok_or_else(|| malformed("widen of an unknown member"))?;
        let added = m.check_widen(issued, &self.namespaces, &w.records)?;
        let mut seen = BTreeSet::new();
        for share in &w.shares {
            crate::v05::require(
                added.contains(&share.namespace.as_str())
                    && self.epochs.get(&share.namespace).is_some_and(|last| share.epoch <= *last)
                    && share.recipients.len() == 1 && share.recipients.contains(&w.member)
                    && seen.insert((share.namespace.clone(), share.epoch)),
                "widen: shares must seal existing epochs of newly readable namespaces once, only to the member",
            )?;
        }
        let expected: u64 = added
            .iter()
            .map(|ns| self.epochs.get(*ns).copied().unwrap_or(0))
            .sum();
        crate::v05::require(
            !complete || seen.len() as u64 == expected,
            "widen: missing historical shares",
        )?;
        Ok((index, seen))
    }

    pub(super) fn check_checkpoint_shape(&self) -> Result<()> {
        let len = self.digests.len();
        crate::v05::require(
            len > 0
                && self.issued.len() == len
                && self.keyring_at.len() == len
                && self.delay_at.len() == len
                && self.delay_at.iter().all(|d| *d <= 2_592_000)
                && self.kinds.keys().all(|ns| self.namespaces.contains(ns))
                && self
                    .epochs
                    .values()
                    .chain(self.v.values())
                    .all(|n| *n < (1u64 << 53))
                && self.policies.iter().all(|(_, p)| {
                    p.recovery_delay() <= 2_592_000
                        && p.call_window() <= 3_600
                        && p.link_max_age() <= 2_592_000
                        && p.head_max_age() <= 86_400
                        && p.head_quorum() <= 8
                }),
            "invalid folded checkpoint shape",
        )?;
        // This is corruption detection, not authentication of a peer's state.
        let parsed = Keyring::parse_kept(self.keyring.raw.clone(), 0, self.is_v1())?;
        crate::v05::require(
            parsed == self.keyring,
            "checkpoint keyring differs from its validated representation",
        )?;
        crate::v05::require(
            self.rule_at.len() == len && self.rule_at.iter().all(|(t, _)| (1..=64).contains(t)),
            "checkpoint rule history differs from the entries",
        )?;
        Ok(())
    }

    /// Whether the verified branch holds `digest` at `seq`.
    pub(super) fn on_branch_digest(&self, seq: u64, digest: &str) -> bool {
        self.on_branch(seq, digest)
    }

    /// The `(seq, digest)` of the entry each `resolve` activation on this branch kept.
    pub fn resolved_forks(&self) -> &[(u64, String)] {
        &self.resolved
    }

    /// Account identifier.
    pub fn account(&self) -> &AccountId {
        &self.account
    }
    /// Whether the library was founded in 1.0: its genesis has the 1.0 marker.
    pub fn is_v1(&self) -> bool {
        self.protocol == super::law::PROTOCOL
    }
    /// The marker every entry of this library but a law entry carries.
    pub fn protocol(&self) -> &str {
        &self.protocol
    }
    /// Held history digests from seq 1.
    pub fn history(&self) -> &[String] {
        &self.digests
    }
    /// The current keyring.
    pub fn keyring(&self) -> &Keyring {
        &self.keyring
    }
    /// True while the vault is retiring (§8.3).
    pub fn vault_retiring(&self) -> bool {
        self.retiring.is_some()
    }
    /// As for a transition without a replacement vault, stop sealing epochs to a seed
    /// the departing controller may already have opened. Keep an earlier retirement anchor.
    pub(super) fn retire_law_slots(&mut self, before: &State, removed: &BTreeSet<String>) {
        // A terminal freeze admits no future writes and has no signer left to rotate.
        // Keep its historical slots so the source can reopen and retry publication.
        if removed.is_empty() || self.frozen_law() {
            return;
        }
        let slots = &mut self.keyring.slots;
        let count = slots.len();
        slots.retain(|slot| {
            !Keyring::slot_ids(slot)
                .iter()
                .any(|id| removed.contains(id))
        });
        if slots.len() != count {
            self.keyring.raw["slots"] = Value::Array(slots.clone());
            self.retiring.get_or_insert_with(|| Retiring {
                current_at_anchor: before.keyring.controllers.keys().cloned().collect(),
            });
        }
    }
    /// Declared namespaces: the genesis's and those added since, sorted.
    pub fn namespaces(&self) -> &[String] {
        &self.namespaces
    }
    /// The kind documents of a namespace declared with them.
    pub fn kinds(&self, namespace: &str) -> Option<&Arc<Kinds>> {
        self.kinds.get(namespace)
    }
    /// The document applicable to a record citing this authority sequence.
    pub fn kind_at(&self, namespace: &str, name: &str, seq: u64) -> Option<&Kind> {
        let previous = self
            .kind_history
            .get(namespace)
            .and_then(|by_kind| by_kind.get(name));
        if let Some(previous) = previous {
            let i = previous.partition_point(|(replaced, _)| *replaced <= seq);
            if let Some((_, document)) = previous.get(i) {
                return document.as_ref().and_then(|d| d.get(name));
            }
        }
        self.kinds(namespace)?.get(name)
    }

    pub(crate) fn kinds_changed_between(&self, namespace: &str, after: u64, through: u64) -> bool {
        self.kind_history.get(namespace).is_some_and(|kinds| {
            kinds.values().any(|history| {
                history
                    .iter()
                    .any(|(seq, _)| after < *seq && *seq <= through)
            })
        })
    }

    pub(crate) fn check_kind_update(&self, mut fields: Obj) -> Result<(String, Kind, Kinds)> {
        let namespace = fields.string("namespace")?;
        let kind = Kind::parse(fields.value("document")?)?;
        fields.finish_closed()?;
        let old = self
            .kinds(&namespace)
            .ok_or_else(|| malformed("kind.update: unknown kind namespace"))?;
        let next = old.update(kind.clone())?;
        Ok((namespace, kind, next))
    }

    /// Check the fields of a `namespace.add` against this state (the entry's signatures and
    /// rule are the caller's): `namespaces`, one or more `{namespace, kinds}` sorted by name,
    /// each new to the account, with `kinds` empty or a namespace's kind documents; and
    /// `epochs`, epoch 1 of each in the same order, sealed to the vault and its named members.
    pub(crate) fn check_namespace_add(
        &self,
        mut fields: Obj,
        v2: bool,
        issued: i64,
    ) -> Result<Vec<AddedNamespace>> {
        use crate::v05::require;
        require(
            self.retiring.is_none(),
            "namespace.add: no epoch may be introduced while the vault is retiring",
        )?;
        let declared = fields.array("namespaces")?;
        require(
            !declared.is_empty(),
            "namespace.add: namespaces must not be empty",
        )?;
        super::check_namespace_count(self.namespaces.len().saturating_add(declared.len()))?;
        let mut added: Vec<AddedNamespace> = Vec::new();
        for item in declared {
            let mut o = Obj::new(item, "namespaces")?;
            let name = o.string("namespace")?;
            require(
                valid_namespace(&name) && !name.starts_with("colophon."),
                "namespace.add: invalid or reserved namespace",
            )?;
            require(
                added.last().is_none_or(|p| p.name < name),
                "namespace.add: namespaces are sorted and distinct",
            )?;
            require(
                !self.namespaces.contains(&name),
                "namespace.add: the namespace is already declared",
            )?;
            let documents = o.array("kinds")?;
            let kinds = if documents.is_empty() {
                None
            } else {
                Some(Arc::new(Kinds::parse_with_rules_format(
                    documents,
                    v2 || self.is_v1(),
                )?))
            };
            let mut grants = BTreeMap::new();
            if v2 {
                for grant in o.opt_nonempty_array("members")?.unwrap_or_default() {
                    let mut grant = Obj::new(grant, "namespace.add.members")?;
                    let member = grant.key_id("member")?;
                    let access = match grant.string("access")?.as_str() {
                        "read" => Access::Read,
                        "propose" => Access::Propose,
                        "write" => Access::Write,
                        _ => return Err(malformed("namespace.add: unknown member access")),
                    };
                    grant.finish_closed()?;
                    require(
                        grants.last_key_value().is_none_or(|(id, _)| *id < member),
                        "namespace.add: members must be sorted and distinct",
                    )?;
                    let Ok(Principal::Member(record)) =
                        self.current_principal(&member, Claim::Member, issued)
                    else {
                        return Err(malformed("namespace.add: member must be current"));
                    };
                    require(
                        record.home == HomeStatus::NotHome,
                        "namespace.add: a home may not receive a namespace grant",
                    )?;
                    grants.insert(member, access);
                }
            }
            o.finish_closed()?;
            added.push(AddedNamespace {
                name,
                kinds,
                grants,
            });
        }
        let mut unknown = crate::v05::Unknown::default();
        let epochs = parse_epochs(fields.array("epochs")?, "epochs", &mut unknown)?;
        require(
            unknown.is_empty(),
            "namespace.add: unexpected field in epochs",
        )?;
        fields.finish_closed()?;
        let vault = crate::v05::vault::VaultPublic::from_pair(&self.keyring.vault).id();
        require(
            epochs.len() == added.len()
                && epochs.iter().zip(&added).all(|(e, declaration)| {
                    e.namespace == declaration.name
                        && e.epoch == 1
                        && e.recipients.len() == declaration.grants.len() + 1
                        && e.recipients.contains(&vault)
                        && declaration.grants.keys().all(|id| e.recipients.contains(id))
                }),
            "namespace.add: epoch 1 of each namespace, in order, sealed to the vault and exactly the granted members",
        )?;
        Ok(added)
    }
    /// Whether the member proved possession of a controller identity in this account.
    pub(crate) fn member_is_controller_at(&self, member: &str, seq: u64) -> bool {
        self.controller_members.get(member).is_some_and(|history| {
            let i = history.partition_point(|(at, _)| *at <= seq);
            i > 0 && history[i - 1].1
        })
    }

    /// The project's current claim for a member. A foreign claim needs verification at its home.
    pub fn member_link(&self, member: &str) -> Option<&Value> {
        self.member_links.get(member)
    }

    pub(crate) fn check_member_link(
        &self,
        proof: &Value,
        issued: i64,
    ) -> Result<crate::v05::member_link::MemberLink> {
        let link = crate::v05::member_link::MemberLink::parse(proof)?;
        crate::v05::require(
            link.project == self.account,
            "member.link: proof names another project",
        )?;
        crate::v05::require(
            matches!(self.current_principal(&link.member, Claim::Member, issued), Ok(Principal::Member(m)) if m.home == HomeStatus::NotHome),
            "member.link: proof must name a current project member",
        )?;
        if link.person == self.account {
            crate::v05::member_link::verify_local(proof, self, issued)?;
        }
        Ok(link)
    }

    /// Keep a person's claim to a member of this library.
    pub(super) fn link_member(&mut self, proof: Value, seq: u64, issued: i64) -> Result<()> {
        let link = self.check_member_link(&proof, issued)?;
        self.member_links.insert(link.member.clone(), proof);
        if link.person == self.account {
            self.local_link_signers.insert(link.member, link.controller);
        } else if self.local_link_signers.remove(&link.member).is_some() {
            self.record_controller_member(link.member, seq, issued);
        }
        Ok(())
    }

    /// Whether a member linked by this key, or by the one it has, is one of the owner's devices.
    pub(super) fn links_an_owners(&self, member: &str, link: Option<(&AccountId, &str)>) -> bool {
        let key = match link {
            Some((person, key)) => (*person == self.account).then_some(key),
            None => self.local_link_signers.get(member).map(String::as_str),
        };
        key.is_some_and(|key| self.controller_in_law(key))
    }

    fn record_controller_member(&mut self, member: String, seq: u64, at: i64) {
        let active = self.local_link_signers.get(&member).is_some_and(|id| {
            self.current_principal(
                id,
                Claim::Controller {
                    roles: &[Role::Control],
                    suspended_ok: false,
                },
                at,
            )
            .is_ok()
        });
        let history = self.controller_members.entry(member).or_default();
        if history
            .last()
            .is_none_or(|(_, previous)| *previous != active)
        {
            history.push((seq, active));
        }
    }

    /// Members.
    pub fn members(&self) -> &[MemberRecord] {
        &self.members
    }
    /// Activations and their finality.
    pub fn activations(&self) -> &[Activation] {
        &self.activations
    }
    /// Whether the transition with this body digest is recorded on this branch (an `activate`
    /// or a `vetoed` of it is in the history), so nothing more can be recorded of it (§8.7).
    pub fn is_recorded(&self, transition_digest: &str) -> bool {
        self.recorded.contains(transition_digest)
    }
    /// Suspensions that remain in force at the caller's clock (§8.7 Clock).
    /// Expired records remain in the folded state for checks of historical entries.
    pub fn active_suspensions(&self, now_ms: i64) -> Vec<&Suspension> {
        self.suspensions
            .iter()
            .filter(|sp| now_ms <= sp.ends_ms())
            .collect()
    }
    /// v(u) per unit.
    pub fn veto_counts(&self) -> &BTreeMap<String, u64> {
        &self.v
    }
    /// The seq of the entry that added controller `id` to the keyring (1 for the genesis; the
    /// activation's seq for a transition).
    pub fn controller_added_seq(&self, id: &str) -> Option<u64> {
        self.meta.get(id).map(|m| m.added_seq)
    }
    /// The provisional activation that added controller `id`, if any.
    pub fn controller_provisional(&self, id: &str) -> Option<u64> {
        self.meta.get(id).and_then(|m| m.provisional)
    }
    pub(super) fn seq(&self) -> u64 {
        self.digests.len() as u64
    }
    pub(super) fn last_issued(&self) -> i64 {
        self.issued.last().copied().unwrap_or(i64::MIN)
    }
    /// A controller counts: present and not added by a provisional activation.
    fn current(&self, id: &str) -> Option<&Controller> {
        let c = self.signer_directory().get(id)?;
        if !self.controller_in_law(id) {
            return None;
        }
        if self.meta.get(id).is_some_and(|m| m.provisional.is_some()) {
            return None;
        }
        Some(c)
    }
    pub(crate) fn suspended(&self, id: &str, at_ms: i64) -> bool {
        self.suspensions
            .iter()
            .any(|s| s.key == id && at_ms <= s.ends_ms())
    }
    pub(crate) fn unit(&self, id: &str) -> Option<String> {
        self.signer_directory()
            .get(id)
            .map(|c| self.keyring.unit_of(c))
    }
    /// Homes current in this state: final home members not finally revoked, not excused.
    /// A home whose revocation is pending stays current (§8.7).
    ///
    /// Once the law names its places (`home.add`), they bind: an appointed home the law does
    /// not name carries nothing for this library.
    pub fn current_homes(&self) -> Vec<&MemberRecord> {
        let places = colophon_law::modules::places::homes(self.law_in_force());
        self.members
            .iter()
            .filter(|m| {
                (places.is_empty() || places.contains(&m.request.member_id()))
                    && m.home != HomeStatus::NotHome
                    && m.provisional.is_none()
                    && m.revoked_seq.is_none()
                    && !self.excused.contains(&m.request.member_id())
                    && self.member_granted(&m.request.member_id(), false)
            })
            .collect()
    }
    /// Current, unexpired signing keys for checking a head (§13.3).
    pub(crate) fn current_home_keys(&self, now_ms: i64) -> Vec<(String, Vec<u8>)> {
        self.current_homes()
            .into_iter()
            .filter(|m| m.expires_ms.is_none_or(|e| now_ms <= e))
            .map(|m| (m.request.member_id(), m.request.signing.clone()))
            .collect()
    }
    pub(super) fn home_key(&self, id: &str) -> Option<Vec<u8>> {
        self.current_homes()
            .into_iter()
            .find(|m| m.request.member_id() == id)
            .map(|m| m.request.signing.clone())
    }
    /// The current homes, the one that orders changes first.
    pub(crate) fn homes_in_order(&self) -> Vec<String> {
        let first = self.primary_home();
        let mut homes: Vec<_> = self
            .current_homes()
            .iter()
            .map(|m| m.request.member_id())
            .collect();
        homes.sort_by_key(|id| Some(id) != first.as_ref());
        homes
    }
    /// The home that orders this library's changes and stamps their receipts.
    pub fn main_home(&self) -> Option<String> {
        self.primary_home()
    }
    pub(super) fn primary_home(&self) -> Option<String> {
        if self.is_v1() {
            // As of the last entry, as every question about who is in is asked.
            let mut current = self.current_homes();
            current.retain(|m| m.expires_ms.is_none_or(|end| self.last_issued_ms() <= end));
            return colophon_law::modules::places::ordering(self.law_in_force())
                .find(|id| current.iter().any(|m| m.request.member_id() == *id))
                .map(str::to_owned);
        }
        // The home the law gives the ordering of changes (`home.main`), while it is current.
        if let Some(main) = colophon_law::modules::places::main_home(self.law_in_force()) {
            if self
                .current_homes()
                .iter()
                .any(|m| m.request.member_id() == main)
            {
                return Some(main);
            }
        }
        if let Some(p) = self.keyring.policy.primary_home() {
            return Some(p.to_string());
        }
        self.current_homes().first().map(|m| m.request.member_id())
    }
    fn on_branch(&self, seq: u64, d: &str) -> bool {
        crate::v05::encoding::nth(&self.digests, seq).is_some_and(|x| x == d)
    }

    /// The seq of the activation that stopped this reader (§1 "A stop", §20): the first
    /// activation on this branch that raises the layout above 2 and is final (§8.7 "Final",
    /// which with no home is at once). A raise that is still provisional stops nothing, so a
    /// `vetoed` or a resolved fork that displaces it is applied as usual. Once stopped, the
    /// reader applies no further entry.
    pub fn stopped_at(&self) -> Option<u64> {
        self.raises
            .iter()
            .copied()
            .find(|r| self.activations.iter().any(|a| a.seq == *r && a.final_))
    }

    /// The one **current principal** check of §8.5, used wherever a principal's signature is
    /// accepted, before any unknown content is looked at. `id` is a controller or member ID;
    /// `claim` says what it signs as; `at_ms` is the entry's `issued` (for a call, the
    /// verifier's clock). On success returns the principal; on failure says why, and
    /// [`NotCurrent::failure`] gives the authority result (`badSignature`). A call maps
    /// [`NotCurrent::Expired`] to `refused:expired` and the rest to `refused:revoked` (§12.3).
    pub fn current_principal(
        &self,
        id: &str,
        claim: Claim<'_>,
        at_ms: i64,
    ) -> std::result::Result<Principal<'_>, NotCurrent> {
        match claim {
            Claim::Controller { suspended_ok, .. } | Claim::CallSigner { suspended_ok } => {
                let (id, c) = self
                    .signer_directory()
                    .get_key_value(id)
                    .ok_or(NotCurrent::Absent)?;
                let in_law = match claim {
                    Claim::Controller { .. } => self.controller_in_law(id),
                    _ => self.call_signer_in_law(id, at_ms),
                };
                if !in_law {
                    return Err(NotCurrent::Absent);
                }
                if self.meta.get(id).is_some_and(|m| m.provisional.is_some()) {
                    return Err(NotCurrent::Provisional);
                }
                if !suspended_ok && self.suspended(id, at_ms) {
                    return Err(NotCurrent::Suspended);
                }
                if let Claim::Controller { roles, .. } = claim {
                    if !roles.is_empty() && !roles.iter().any(|r| c.has(r)) {
                        return Err(NotCurrent::Role);
                    }
                }
                Ok(Principal::Controller(c))
            }
            Claim::Member | Claim::Home => {
                // The latest record for this ID: a member ID names one key (§3.3).
                let m = self
                    .members
                    .iter()
                    .rev()
                    .find(|m| m.request.member_id() == id)
                    .ok_or(NotCurrent::Absent)?;
                if m.revoked_seq.is_some() || !self.member_granted_at(id, false, at_ms) {
                    // An end that the law sets is an end as the terms' own is. `Revoked` is left for a removal: a
                    // member that can't fetch the history has only its home's word for which of the two it is.
                    let ended = self.member_ran_out(id, at_ms);
                    return Err(if ended { NotCurrent::Expired } else { NotCurrent::Revoked });
                }
                if m.provisional.is_some() {
                    return Err(NotCurrent::Provisional);
                }
                if m.expires_ms.is_some_and(|e| at_ms > e) {
                    return Err(NotCurrent::Expired);
                }
                if matches!(claim, Claim::Home) {
                    if m.home == HomeStatus::NotHome || self.excused.contains(id) {
                        return Err(NotCurrent::Role);
                    }
                    return Ok(Principal::Home(m));
                }
                Ok(Principal::Member(m))
            }
        }
    }
}

/// What a signer signs as, for [`State::current_principal`].
#[derive(Clone, Copy, Debug)]
pub enum Claim<'a> {
    /// A controller holding one of `roles` (any role when empty). `suspended_ok` for what a
    /// suspended key may still sign (§8.7).
    Controller {
        /// Roles the rule allows.
        roles: &'a [Role],
        /// A suspended key may sign this.
        suspended_ok: bool,
    },
    /// A descriptor key signing a call. The call verifier checks permission for its purpose.
    CallSigner {
        /// A suspended key may sign this call.
        suspended_ok: bool,
    },
    /// A member (member rule, links, calls, records).
    Member,
    /// A home: a current member appointed by a final activation, its revocation not final.
    Home,
}

/// A current principal (§8.5).
#[derive(Clone, Copy, Debug)]
pub enum Principal<'a> {
    /// A controller of the keyring.
    Controller(&'a Controller),
    /// A member.
    Member(&'a MemberRecord),
    /// A home.
    Home(&'a MemberRecord),
}

/// Why a signer is not a current principal (§8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotCurrent {
    /// Not in the keyring or member table.
    Absent,
    /// Revoked, or without the grant that let it in.
    Revoked,
    /// Added by an activation that is not final.
    Provisional,
    /// Past its end at the instant judged: its terms' or one that the law sets.
    Expired,
    /// Suspended (§8.7).
    Suspended,
    /// Holds no role the rule allows, or is not a home.
    Role,
}
impl NotCurrent {
    /// The authority result: a signer that is not current is `badSignature` (§8.5).
    pub fn failure(self) -> Failure {
        bad_signature(format!("the signer is not a current principal: {self:?}"))
    }
}

/// Seq of a raw entry, for reporting an entry whose header doesn't parse.
pub(super) fn raw_body(bytes: &[u8]) -> Option<Value> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    let b = crate::v05::encoding::decode_base64(v.get("body")?.as_str()?, bounds::AUTHORITY_BODY)
        .ok()?;
    serde_json::from_slice(&b).ok()
}

pub(crate) fn raw_seq(bytes: &[u8]) -> Option<u64> {
    raw_body(bytes)?.get("seq")?.as_u64()
}

// ---------------------------------------------------------------------------------------------
// Pending objects and heads.

/// Transitions, vetoes and receipts held outside the history.
#[derive(Clone, Debug, Default)]
pub(crate) struct Pending {
    pub transitions: BTreeMap<String, Vec<u8>>,
    pub receipts: BTreeMap<String, Vec<Vec<u8>>>,
    // Only the home may preview its incoming act at the time it is about to sign.
    pub recording: Option<(String, i64)>,
}
impl Pending {
    pub fn parse(objs: &[Vec<u8>]) -> Self {
        let mut p = Self::default();
        p.add(objs);
        p
    }
    /// The receipts that entries carry for the entry before them count wherever they come from:
    /// each is the word of its home, which signed it.
    pub fn carried<'a>(&mut self, entries: impl IntoIterator<Item = &'a Entry>) {
        for e in entries {
            let Some(receipt) = e.carried() else { continue };
            let object = RawEnvelope::parse_bounded(&receipt, bounds::RECEIPT_BODY, bounds::RECEIPT_ENVELOPE, true);
            if object.is_ok_and(|r| r.value["object"].as_str() == e.previous.as_deref()) {
                self.add(&[receipt]);
            }
        }
    }
    fn add(&mut self, objs: &[Vec<u8>]) {
        let p = self;
        for o in objs {
            if let Ok(e) = AuthEnvelope::parse(
                o,
                bounds::TRANSITION_ENVELOPE,
                bounds::TRANSITION_ENVELOPE,
                false,
            ) {
                match e.value["protocol"].as_str() {
                    Some("colophon/transition/5") => {
                        p.transitions.insert(e.digest, o.clone());
                    }
                    Some("colophon/receipt/5") => {
                        if let Some(target) = e.value["object"].as_str() {
                            p.receipts.entry(target.into()).or_default().push(o.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}
/// A head as parsed (not yet verified against a key).
#[derive(Clone, Debug)]
pub(crate) struct RawHead {
    pub raw: Vec<u8>,
    pub env: RawEnvelope,
    pub by: String,
    pub seq: u64,
    pub digest: String,
    pub issued: i64,
    pub account: String,
    /// It has the fields of a head and no other.
    pub closed: bool,
}
fn parse_head(bytes: &[u8], embedded: bool) -> Result<RawHead> {
    let env = RawEnvelope::parse(bytes, bounds::HEAD_BODY, embedded)?;
    let mut o = Obj::new(env.value.clone(), "head")?;
    crate::v05::require(o.string("protocol")? == "colophon/head/5", "not a head")?;
    let account = o.string("account")?;
    let mut a = o.obj("authority")?;
    let seq = a.uint("seq")?;
    let digest = a.digest("digest")?;
    let (_, issued) = o.date("issued")?;
    let by = o.key_id("by")?;
    let closed = a.finish_closed().is_ok() && o.finish_closed().is_ok();
    Ok(RawHead {
        account,
        closed,
        raw: bytes.to_vec(),
        env,
        by,
        seq,
        digest,
        issued,
    })
}
#[derive(Clone, Debug, Default)]
pub(crate) struct HeadSet {
    pub heads: Vec<RawHead>,
}
impl HeadSet {
    pub fn parse(objs: &[Vec<u8>]) -> Self {
        Self {
            heads: objs
                .iter()
                .filter_map(|h| parse_head(h, false).ok())
                .collect(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Signatures.

fn check_item(
    c: &Controller,
    body: &[u8],
    item: &SigItem,
    rule: AuthorityRule,
    undecidable: &mut bool,
    prepared: &PreparedKeys,
) -> Result<()> {
    match verify_authority_signature_with(
        c,
        body,
        &item.signature,
        item.assertion_bytes(),
        rule,
        Some(prepared),
    )? {
        Checked::Verified => Ok(()),
        Checked::UndecidableForm => {
            *undecidable = true;
            Ok(())
        }
    }
}

/// Signer units holding a role.
fn units(k: &Keyring, ids: &[String], role: &Role) -> BTreeSet<String> {
    ids.iter()
        .filter_map(|i| k.controllers.get(i))
        .filter(|c| c.has(role))
        .map(|c| k.unit_of(c))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Genesis.

/// A library founded with a kind of key this version does not have is one of a later version,
/// whatever else such a key holds: another algorithm has other points and other signatures.
fn known_key_forms(genesis: &Value) -> Result<()> {
    let keys = genesis["keyring"]["controllers"].as_array().into_iter().flatten();
    let strange = keys.filter_map(|key| key["key"]["form"].as_str()).find(|form| !["raw", "webauthn"].contains(form));
    strange.map_or(Ok(()), |form| Err(Failure::NewerFormat(format!("a key of the form {form:?}"))))
}

pub(crate) fn genesis(e: &Entry, now_ms: i64, prepared: &PreparedKeys) -> Step<State> {
    if e.seq != 1 || e.kind != "genesis" {
        return Err(malformed("seq 1 must be a genesis").into());
    }
    // The law counts seconds from 1970, and before that no grant would ever end.
    crate::v05::require(!e.is_v1() || e.issued >= 0, "a library is not founded before 1970")?;
    let v = &e.env.value;
    if e.is_v1() {
        known_key_forms(v)?;
    }
    // Step 1 reads the keyring's controllers to bind the signer.
    let keyring = v.get("keyring").cloned().unwrap_or(Value::Null);
    let keyring = if e.is_v1() { Keyring::parse_founding(keyring)? } else { Keyring::parse(keyring, 1)? };
    let by = keyring
        .controllers
        .get(&e.by)
        .ok_or_else(|| bad_signature("by is not a controller of the genesis keyring"))?;
    let primary = e
        .env
        .primary
        .as_ref()
        .ok_or_else(|| bad_signature("genesis is unsigned"))?;
    let mut undecidable = false;
    check_item(
        by,
        &e.env.body,
        primary,
        AuthorityRule::Control,
        &mut undecidable,
        prepared,
    )?;
    for c in &e.env.cosignatures {
        let k = keyring
            .controllers
            .get(&c.signer)
            .ok_or_else(|| bad_signature("foreign cosigner"))?;
        check_item(
            k,
            &e.env.body,
            c,
            AuthorityRule::Control,
            &mut undecidable,
            prepared,
        )?;
    }
    for a in &e.env.additions {
        let k = keyring
            .controllers
            .get(&a.signer)
            .ok_or_else(|| bad_signature("foreign possession proof"))?;
        crate::v05::require(
            a.signer != e.by,
            "the primary signer needs no additions item",
        )
        .map_err(Outcome::from)?;
        check_item(
            k,
            &e.env.body,
            a,
            AuthorityRule::Possession,
            &mut undecidable,
            prepared,
        )?;
    }
    // Control rule over its keyring; possession by every other controller (§8.4).
    let signers = e.env.signer_ids();
    let control = units(&keyring, &signers, &Role::Control);
    if (control.len() as u64) < keyring.threshold
        || signers.iter().any(|s| {
            !keyring.controllers[s].has(&Role::Control)
                && (e.is_v1() || !keyring.controllers[s].has(&Role::Recover))
        })
    {
        return Err(bad_signature("genesis: control rule not met").into());
    }
    if keyring
        .controllers
        .keys()
        .any(|id| id != &e.by && !e.env.additions.iter().any(|a| &a.signer == id))
    {
        return Err(bad_signature("genesis: possession proof missing").into());
    }
    if e.issued > now_ms.saturating_add(LEAD) {
        return Err(Outcome::Held("issued more than 60 s ahead".into()));
    }
    // Step 4: unknown content.
    let mut unknown = super::prescan("genesis", v);
    unknown.0.extend(keyring.unknown.0.iter().cloned());
    unknown.check()?;
    if undecidable {
        return Err(Failure::NewerFormat("a signer's key form is unknown".into()).into());
    }
    // Step 5: schema.
    let (_, mut o) = AuthorityHeader::split(v.clone())?;
    let label = o.string("label")?;
    crate::v05::require(
        (1..=200).contains(&label.len()),
        "label must be 1–200 bytes",
    )?;
    if e.is_v1() {
        crate::v05::names::check_shown(&label, 200)?;
    }
    let ns = o.array("namespaces")?;
    let mut namespaces = Vec::new();
    for n in ns {
        let n = n
            .as_str()
            .ok_or_else(|| malformed("namespace"))?
            .to_string();
        crate::v05::require(
            crate::v05::terms::valid_namespace(&n) && !(e.is_v1() && n.starts_with("colophon.")),
            "invalid or reserved namespace",
        )?;
        crate::v05::require(
            namespaces.last().is_none_or(|l: &String| l < &n),
            "namespaces sorted and distinct",
        )?;
        namespaces.push(n);
    }
    super::check_namespace_count(namespaces.len())?;
    keyring.policy.check_homes(&[])?;
    let mut points = BTreeSet::new();
    let mut uses = Vec::new();
    for c in keyring.controllers.values() {
        uses.push((
            crate::v05::members::Principal::Controller(c.id()),
            crate::v05::members::Usage::Signing,
            c.key().signing().to_vec(),
        ));
        if let Some(a) = c.key().agreement() {
            uses.push((
                crate::v05::members::Principal::Controller(c.id()),
                crate::v05::members::Usage::Agreement,
                a.to_vec(),
            ));
        }
    }
    uses.push((
        crate::v05::members::Principal::Vault(0),
        crate::v05::members::Usage::Signing,
        keyring.vault.0.clone(),
    ));
    uses.push((
        crate::v05::members::Principal::Vault(0),
        crate::v05::members::Usage::Agreement,
        keyring.vault.1.clone(),
    ));
    crate::v05::members::check_principals(&uses)?;
    for (_, _, p) in &uses {
        points.insert(p.clone());
        points.insert(key_id(p).into_bytes());
    }
    let ids: BTreeSet<String> = keyring.controllers.keys().cloned().collect();
    let mut ever = BTreeMap::new();
    let mut meta = BTreeMap::new();
    for (id, c) in &keyring.controllers {
        ever.insert(id.clone(), vec![(1, Some(c.clone()))]);
        meta.insert(
            id.clone(),
            CtrlMeta {
                added_seq: 1,
                planter: None,
                provisional: None,
            },
        );
    }
    let delay = keyring.policy.recovery_delay();
    let rule0 = (keyring.threshold, keyring.holders);
    let policy = keyring.policy.clone();
    let epochs = namespaces.iter().map(|n| (n.clone(), 0)).collect();
    let mut state = State {
        constitution: super::law::Constitution::derive(&keyring, e.is_v1()),
        libraries: Default::default(),
        prepared: prepared.clone(),
        account: AccountId::of_genesis(&e.env.body),
        protocol: e.protocol().to_owned(),
        combined_into: None,
        combined_history_readers: BTreeSet::new(),
        combined_test_copy: None,
        digests: vec![e.env.digest.clone()],
        issued: vec![e.issued],
        recordings: None,
        stood: None,
        keyring,
        keyring_at: vec![Arc::new(ids)],
        delay_at: vec![delay],
        rule_at: vec![rule0],
        policies: vec![(1, policy)],
        meta,
        callers: ever.clone(),
        ever,
        namespaces,
        kinds: BTreeMap::new(),
        kind_history: BTreeMap::new(),
        member_links: BTreeMap::new(),
        local_link_signers: BTreeMap::new(),
        controller_members: BTreeMap::new(),
        epochs,
        members: Vec::new(),
        recorded: BTreeSet::new(),
        activations: Vec::new(),
        v: BTreeMap::new(),
        suspensions: Vec::new(),
        rate: Vec::new(),
        retiring: None,
        excused: BTreeSet::new(),
        points,
        resolved: Vec::new(),
        before: BTreeMap::new(),
        raises: Vec::new(),
    };
    let signers = state.ever.keys().cloned().collect();
    state.note_callers(signers, 1);
    Ok(state)
}

// ---------------------------------------------------------------------------------------------
// Transitions.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    Control,
    Recovery,
}

/// A transition judged in a state (§8.7 "Validity of T at an entry E").
#[derive(Clone, Debug)]
pub(crate) struct TCheck {
    pub digest: String,
    pub by: String,
    /// The unit of the primary signer (`by`): the proposer a home charges (§13.1 step 1).
    pub proposer: String,
    pub units: BTreeSet<String>,
    pub anchor_seq: u64,
    pub change: Map<String, Value>,
    pub full_set: bool,
    pub due_ms: i64,
    pub deadline_ms: i64,
    /// The transition's `issued`, ms.
    pub issued_ms: i64,
    pub removal_only: bool,
    pub revokes: Vec<String>,
    pub undecidable: bool,
    pub unknown: crate::v05::Unknown,
}

/// Which rules each component allows, consent, and removal-only (§8.4, §8.7).
struct Classified {
    control_ok: bool,
    recovery_ok: bool,
    recovery_ok_if_full: bool,
    consent: bool,
    removal_only: bool,
    adds_anything: bool,
    new_threshold: Option<u64>,
    added_ids: Vec<String>,
    holder_set_ids: Vec<String>,
    revokes: Vec<String>,
    unknown: crate::v05::Unknown,
}

fn policy_loosens(old: &Policy, f: &str, v: &Value) -> bool {
    let n = v.as_u64();
    match f {
        "headMaxAge" => n.is_some_and(|n| n > old.head_max_age()),
        "callWindow" => n.is_some_and(|n| n > old.call_window()),
        "linkMaxAge" => n.is_some_and(|n| n > old.link_max_age()),
        "memberRule" => v.as_str() == Some("single"),
        "history" => v.as_str() == Some("public"),
        "rate" => true,
        _ => true,
    }
}
fn policy_tightens(old: &Policy, f: &str, v: &Value) -> bool {
    let n = v.as_u64();
    match f {
        "headMaxAge" => n.is_some_and(|n| n < old.head_max_age()),
        "callWindow" => n.is_some_and(|n| n < old.call_window()),
        "linkMaxAge" => n.is_some_and(|n| n < old.link_max_age()),
        "memberRule" => v.as_str() == Some("control"),
        "history" => v.as_str() == Some("members"),
        _ => false,
    }
}

fn classify(s: &State, change: &Map<String, Value>) -> Result<Classified> {
    let k = &s.keyring;
    let mut c = Classified {
        control_ok: true,
        recovery_ok: true,
        recovery_ok_if_full: true,
        consent: false,
        removal_only: true,
        adds_anything: false,
        new_threshold: None,
        added_ids: Vec::new(),
        holder_set_ids: Vec::new(),
        revokes: Vec::new(),
        unknown: crate::v05::Unknown::default(),
    };
    crate::v05::require(!change.is_empty(), "change has no component")?;
    let recover_of = |id: &str| k.controllers.get(id).is_some_and(|x| x.has(&Role::Recover));
    for (name, comp) in change {
        match name.as_str() {
            "keyring" => {
                let m = comp
                    .as_object()
                    .ok_or_else(|| malformed("keyring component"))?;
                for (f, v) in m {
                    match f.as_str() {
                        "remove" => {
                            for id in v.as_array().ok_or_else(|| malformed("remove"))? {
                                let id = id.as_str().ok_or_else(|| malformed("remove id"))?;
                                if recover_of(id) {
                                    c.consent = true;
                                }
                            }
                        }
                        "keep" => {
                            c.control_ok = false;
                            c.recovery_ok_if_full &= true;
                            let _ = v.as_array().ok_or_else(|| malformed("keep"))?;
                        }
                        "add" => {
                            for x in v.as_array().ok_or_else(|| malformed("add"))? {
                                let ctl = Controller::parse(x.clone(), "keyring.add[]")?;
                                c.unknown.0.extend(ctl.unknown().0.iter().cloned());
                                c.adds_anything = true;
                                c.removal_only = false;
                                if ctl.has(&Role::Recover) {
                                    c.recovery_ok = false;
                                    c.recovery_ok_if_full = false;
                                    c.consent = true;
                                }
                                if ctl.holder().is_some() {
                                    c.holder_set_ids.push(ctl.id());
                                }
                                if !k.controllers.contains_key(&ctl.id()) {
                                    c.added_ids.push(ctl.id());
                                }
                            }
                        }
                        "update" => {
                            for x in v.as_array().ok_or_else(|| malformed("update"))? {
                                let ctl = Controller::parse(x.clone(), "keyring.update[]")?;
                                c.unknown.0.extend(ctl.unknown().0.iter().cloned());
                                let id = ctl.id();
                                if let Some(old) = k.controllers.get(&id) {
                                    let demote_only = ctl.roles().iter().all(|r| old.has(r))
                                        && ctl.key() == old.key()
                                        && ctl.verification() == old.verification()
                                        && ctl.holder() == old.holder();
                                    if !demote_only {
                                        c.recovery_ok = false;
                                        c.recovery_ok_if_full = false;
                                        c.removal_only = false;
                                        c.adds_anything = true;
                                    }
                                    if old.has(&Role::Recover)
                                        && (ctl.key() != old.key()
                                            || ctl.roles() != old.roles()
                                            || ctl.holder() != old.holder()
                                            || ctl.verification() != old.verification())
                                    {
                                        c.consent = true;
                                    }
                                    if ctl.has(&Role::Recover) && !old.has(&Role::Recover) {
                                        c.consent = true;
                                    }
                                    if ctl.holder() != old.holder() {
                                        c.holder_set_ids.push(id);
                                    }
                                }
                            }
                        }
                        "threshold" => {
                            let t = v.as_u64().ok_or_else(|| malformed("threshold"))?;
                            c.recovery_ok = false;
                            c.recovery_ok_if_full = false;
                            c.new_threshold = Some(t);
                            if t > k.threshold {
                                c.consent = true;
                            } else {
                                c.removal_only = false;
                            }
                        }
                        "recoverThreshold" | "addThreshold" | "countBy" => {
                            c.recovery_ok = false;
                            c.recovery_ok_if_full = false;
                            if f != "addThreshold" {
                                c.consent = true;
                            }
                            let raises = v.as_u64().is_some_and(|n| {
                                n > if f == "recoverThreshold" {
                                    k.recover_threshold
                                } else {
                                    k.add_threshold
                                }
                            });
                            if !raises {
                                c.removal_only = false;
                            }
                        }
                        other => c.unknown.push(format!("change.keyring.{other}")),
                    }
                }
            }
            "policy" => {
                let m = comp
                    .as_object()
                    .ok_or_else(|| malformed("policy component"))?;
                for (f, v) in m {
                    match f.as_str() {
                        "primaryHome" | "headQuorum" => {
                            c.consent = true;
                            c.removal_only = false;
                            if k.recover_threshold < k.threshold {
                                c.recovery_ok = false;
                            }
                        }
                        "recoveryDelay" | "rate" => {
                            c.consent = true;
                            c.recovery_ok = false;
                            c.recovery_ok_if_full = false;
                            c.removal_only = false;
                        }
                        _ => {
                            c.recovery_ok = false;
                            c.recovery_ok_if_full = false;
                            if !policy_tightens(&k.policy, f, v) {
                                c.removal_only = false;
                            }
                            let _ = policy_loosens(&k.policy, f, v);
                        }
                    }
                }
            }
            "vault" => {
                // `{vault, slots, previousVault}` (§8.3); another member is unknown content.
                let m = comp
                    .as_object()
                    .ok_or_else(|| malformed("vault component"))?;
                for f in m.keys() {
                    if !matches!(f.as_str(), "vault" | "slots" | "previousVault") {
                        c.unknown.push(format!("change.vault.{f}"));
                    }
                }
                // Optional in a transition (§8.3), and of the one shape where present.
                if let Some(previous) = m.get("previousVault") {
                    previous_vault_shape(previous, &mut c.unknown)?;
                }
                c.removal_only = false;
                c.adds_anything = true;
                let has_removal = change
                    .get("keyring")
                    .and_then(Value::as_object)
                    .is_some_and(|m| m.contains_key("remove") || m.contains_key("keep"));
                if !has_removal {
                    c.recovery_ok = false;
                    c.recovery_ok_if_full = false;
                }
                if k.slots
                    .iter()
                    .any(|sl| Keyring::slot_ids(sl).iter().any(|id| recover_of(id)))
                {
                    c.consent = true;
                }
            }
            "homes" => {
                let m = comp
                    .as_object()
                    .ok_or_else(|| malformed("homes component"))?;
                c.consent = true;
                for (f, v) in m {
                    match f.as_str() {
                        "revoke" => {
                            for id in v.as_array().ok_or_else(|| malformed("homes.revoke"))? {
                                c.revokes.push(
                                    id.as_str().ok_or_else(|| malformed("home id"))?.to_string(),
                                );
                            }
                        }
                        "appoint" => {
                            c.adds_anything = true;
                            c.removal_only = false;
                            if k.recover_threshold < k.threshold {
                                c.recovery_ok = false;
                            }
                        }
                        other => c.unknown.push(format!("change.homes.{other}")),
                    }
                }
            }
            "grant" => {
                c.adds_anything = true;
                c.removal_only = false;
                c.recovery_ok = false;
                c.recovery_ok_if_full = false;
            }
            "resolve" => {
                let (_, _, extra) = resolve_target(comp)?;
                for f in extra {
                    c.unknown.push(format!("change.resolve.{f}"));
                }
                c.consent = true;
                c.removal_only = false;
                c.adds_anything = true;
                c.recovery_ok = false;
                c.recovery_ok_if_full = false;
            }
            "layout" => {
                comp.as_u64()
                    .filter(|n| *n <= crate::v05::encoding::bounds::MAX_INTEGER)
                    .ok_or_else(|| malformed("layout must be an integer"))?;
                c.consent = true;
                c.removal_only = false;
                c.adds_anything = true;
                c.recovery_ok = false;
                c.recovery_ok_if_full = false;
            }
            other => {
                c.unknown.push(format!("change.{other}"));
                c.removal_only = false;
                c.recovery_ok = false;
                c.recovery_ok_if_full = false;
            }
        }
    }
    if !c.revokes.is_empty() && c.adds_anything {
        return Err(malformed(
            "a transition that revokes a home and adds anything",
        ));
    }
    Ok(c)
}

/// A `resolve` component (§8.7): `{kept: {seq, digest}}`, the entry at a forked seq that the
/// activation's own branch keeps. Returns its seq, its digest and any unknown member names.
fn resolve_target(comp: &Value) -> Result<(u64, String, Vec<String>)> {
    let m = comp
        .as_object()
        .ok_or_else(|| malformed("resolve component"))?;
    let d = m
        .get("kept")
        .and_then(Value::as_object)
        .ok_or_else(|| malformed("resolve.kept"))?;
    let seq = d
        .get("seq")
        .and_then(Value::as_u64)
        .filter(|n| (2..=crate::v05::encoding::bounds::MAX_INTEGER).contains(n))
        .ok_or_else(|| malformed("resolve.kept.seq"))?;
    let digest = d
        .get("digest")
        .and_then(Value::as_str)
        .filter(|x| x.len() == 64 && x.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or_else(|| malformed("resolve.kept.digest"))?
        .to_string();
    crate::v05::require(d.len() == 2, "resolve.kept has other members")?;
    let extra = m.keys().filter(|k| *k != "kept").cloned().collect();
    Ok((seq, digest, extra))
}

/// The signer units that held `control` in the keyring before seq `fork_seq` (the state after
/// seq `fork_seq − 1`), and that keyring's threshold.
fn control_units_before(
    s: &State,
    fork_seq: u64,
    signers: &[String],
) -> Option<(BTreeSet<String>, u64)> {
    let idx = usize::try_from(fork_seq.checked_sub(2)?).ok()?;
    let (threshold, holders) = *s.rule_at.get(idx)?;
    let ids = s.keyring_at.get(idx)?;
    let before = fork_seq - 1;
    let mut units = BTreeSet::new();
    for id in signers.iter().filter(|id| ids.contains(*id)) {
        let c = s
            .ever
            .get(id)?
            .iter()
            .rev()
            .find(|(q, _)| *q <= before)
            .and_then(|(_, c)| c.as_ref());
        if let Some(c) = c.filter(|c| c.has(&Role::Control)) {
            units.insert(if holders {
                format!("holder:{}", c.holder().unwrap_or_default())
            } else {
                c.id()
            });
        }
    }
    Some((units, threshold))
}

fn delay_at(s: &State, seq: u64) -> u64 {
    usize::try_from(seq.saturating_sub(1))
        .ok()
        .and_then(|i| s.delay_at.get(i))
        .copied()
        .unwrap_or(0)
}

/// Judge a transition in state `s`. `receipts` are the entry's chosen receipts (embedded
/// envelopes); `with_receipts` false judges it as a held object (no receipt check).
pub(crate) fn check_transition(
    s: &State,
    t_bytes: &[u8],
    receipts: &[Vec<u8>],
    with_receipts: bool,
    embedded: bool,
) -> Result<TCheck> {
    #[cfg(test)]
    super::work::PENDING_CHECKS.with(|c| {
        let (t, r) = c.get();
        c.set((t + 1, r));
    });
    let env = AuthEnvelope::parse(
        t_bytes,
        bounds::TRANSITION_ENVELOPE,
        bounds::TRANSITION_ENVELOPE,
        embedded,
    )?;
    crate::v05::require(
        !s.is_v1(),
        "transition: a 1.0 library does this by a change of law",
    )?;
    let mut o = Obj::new(env.value.clone(), "transition")?;
    crate::v05::require(
        o.string("protocol")? == "colophon/transition/5",
        "not a colophon/transition/5 transition",
    )?;
    crate::v05::require(
        o.string("account")? == s.account.as_str(),
        "transition names another account",
    )?;
    let mut a = o.obj("anchor")?;
    let anchor_seq = a.uint("seq")?;
    let anchor_digest = a.digest("digest")?;
    a.finish_closed()?;
    let (_, issued) = o.date("issued")?;
    let by = o.key_id("by")?;
    let signers_field: Vec<String> = o
        .array("signers")?
        .into_iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| malformed("signers"))
        })
        .collect::<Result<_>>()?;
    let change = match o.value("change")? {
        Value::Object(m) => m,
        _ => return Err(malformed("change must be an object")),
    };
    let mut unknown = crate::v05::Unknown::default();
    o.finish(&mut unknown);
    // `signers` must match the envelope, checked before the rule (§8.5).
    let signers = env.signer_ids();
    crate::v05::require(
        signers == signers_field,
        "signers doesn't match the envelope",
    )?;
    crate::v05::require(
        env.primary.as_ref().is_some_and(|p| p.signer == by),
        "transition is unsigned",
    )?;
    // Signatures (§8.5 step 2): every signer is a controller of S.
    let mut undecidable = false;
    for item in env.primary.iter().chain(&env.cosignatures) {
        let c = s
            .signer_directory()
            .get(&item.signer)
            .ok_or_else(|| bad_signature("transition signer is not a controller"))?;
        check_item(
            c,
            &env.body,
            item,
            AuthorityRule::Transition,
            &mut undecidable,
            &s.prepared,
        )?;
    }
    let cls = classify(s, &change)?;
    unknown.0.extend(cls.unknown.0.iter().cloned());
    // Possession by every added controller and every key whose holder is set.
    let added: BTreeMap<String, Controller> = change
        .get("keyring")
        .and_then(|k| k.get("add"))
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(|x| Controller::parse(x.clone(), "add").ok())
                .map(|c| (c.id(), c))
                .collect()
        })
        .unwrap_or_default();
    for item in &env.additions {
        let c = added
            .get(&item.signer)
            .or_else(|| s.keyring.controllers.get(&item.signer))
            .ok_or_else(|| bad_signature("foreign possession proof"))?;
        check_item(
            c,
            &env.body,
            item,
            AuthorityRule::Possession,
            &mut undecidable,
            &s.prepared,
        )?;
    }
    for id in cls.added_ids.iter().chain(&cls.holder_set_ids) {
        crate::v05::require(
            env.additions.iter().any(|a| &a.signer == id),
            "possession proof missing",
        )
        .map_err(|_| bad_signature("possession proof missing"))?;
    }
    // Rule, consent, escalation, currency (§8.7 validity 1).
    for id in &signers {
        if s.current(id).is_none() {
            return Err(bad_signature("a transition signer is not current"));
        }
    }
    let k = &s.keyring;
    let all: BTreeSet<_> = signers.iter().filter_map(|id| s.unit(id)).collect();
    let (rule, full_set) = if s.adopted() {
        s.check_law_transition(&signers, &change, issued)?;
        // A /5 full-set shortcut waives witnesses. Under a constitution it requires
        // all named controllers as well as authority at the amend level.
        let full = all.len() >= 2 && s.all_controllers_signed(&signers);
        (Rule::Control, full)
    } else {
        legacy_transition_votes(s, &cls, &signers, &all)?
    };
    // `resolve` needs BOTH the ordinary control rule in S (above: the keyring of the branch the
    // activation is recorded on) AND the control rule of the keyring before the fork (§8.4):
    // the signers that held `control` then must reach that keyring's threshold, so a controller
    // added after the fork adds nothing.
    if let Some(comp) = change.get("resolve") {
        let (seq, _, _) = resolve_target(comp)?;
        if let Some((pre, threshold)) = control_units_before(s, seq, &signers) {
            if (pre.len() as u64) < threshold {
                return Err(bad_signature(
                    "resolve: the control rule of the keyring before the fork is not met",
                ));
            }
        }
    }
    let max_v = all
        .iter()
        .map(|u| s.v.get(u).copied().unwrap_or(0))
        .max()
        .unwrap_or(0);
    if (all.len() as u64) < 1 + max_v {
        return Err(bad_signature("escalation: too few signer units"));
    }
    let left_out = left_out_homes(&cls, full_set, rule);
    // Receipts (§8.7 validity 2). A home witnesses from its appointment until its revocation is
    // final, whatever its grant's expiry says (§8.5): a date never removes the veto window.
    // `headQuorum` (at most the homes counted) from distinct homes counted: the homes current in
    // S, or, for a full set, those that remain after the homes it revokes (the homes its
    // activation leaves out of its witnesses), none if no home remains. Only a full set may leave
    // a home out: anything that can be vetoed needs the receipts that witness its window.
    let homes = s.current_homes();
    let exempt = receipt_exempt(full_set, &left_out);
    let remaining = homes
        .iter()
        .filter(|m| !exempt.contains(&m.request.member_id()))
        .count();
    let quorum = k.policy.head_quorum() as usize;
    let mut latest_receipt = issued;
    if with_receipts {
        if homes.is_empty() {
            crate::v05::require(receipts.is_empty(), "receipts without a home")?;
        } else {
            let mut last: Option<String> = None;
            let mut all_remaining = true;
            for r in receipts {
                let (home, received) = check_receipt(s, r, &env.digest, issued)?;
                crate::v05::require(
                    last.as_ref().is_none_or(|l| l < &home),
                    "receipts: not sorted by home or not distinct",
                )?;
                all_remaining &= !exempt.contains(&home);
                last = Some(home);
                latest_receipt = latest_receipt.max(received);
            }
            let every_home = receipts.len() == quorum.min(homes.len());
            let remaining_homes =
                full_set && all_remaining && receipts.len() == quorum.min(remaining);
            crate::v05::require(every_home || remaining_homes, "receipts: wrong count")?;
        }
    }
    // Anchor on this branch (validity 3) and issued not before the anchor's.
    crate::v05::require(
        s.on_branch(anchor_seq, &anchor_digest),
        "anchor is not on this branch",
    )?;
    crate::v05::require(
        issued >= s.issued[(anchor_seq - 1) as usize],
        "issued earlier than the anchor's",
    )?;
    let delay = delay_at(s, anchor_seq).max(k.policy.recovery_delay()) as i64 * SEC;
    // A full set is due at its latest chosen receipt, or at its `issued` with none (no home, or
    // none remaining after the homes it revokes).
    let due_ms = if full_set {
        latest_receipt
    } else if homes.is_empty() {
        issued
    } else {
        issued.saturating_add(RECEIPT_WINDOW).saturating_add(delay)
    };
    let proposer = s.unit(&by).unwrap_or_default();
    Ok(TCheck {
        digest: env.digest.clone(),
        by,
        proposer,
        units: all,
        anchor_seq,
        change,
        full_set,
        due_ms,
        deadline_ms: issued.saturating_add(delay),
        issued_ms: issued,
        removal_only: cls.removal_only,
        revokes: left_out,
        undecidable,
        unknown,
    })
}

fn legacy_transition_votes(
    s: &State,
    cls: &Classified,
    signers: &[String],
    all: &BTreeSet<String>,
) -> Result<(Rule, bool)> {
    let k = &s.keyring;
    let control = units(k, signers, &Role::Control);
    let recover = units(k, signers, &Role::Recover);
    let all_control_or_recover = signers
        .iter()
        .all(|id| k.controllers[id].has(&Role::Control) || k.controllers[id].has(&Role::Recover));
    let all_recover = signers
        .iter()
        .all(|id| k.controllers[id].has(&Role::Recover));
    let need = cls.new_threshold.unwrap_or(k.threshold).max(k.threshold);
    let control_met = all_control_or_recover && control.len() as u64 >= need;
    let recovery_met =
        k.recover_threshold > 0 && all_recover && recover.len() as u64 >= k.recover_threshold;
    let current_ids: Vec<&String> = k
        .controllers
        .keys()
        .filter(|id| s.current(id).is_some())
        .collect();
    let every = |role: &Role| {
        current_ids
            .iter()
            .filter(|id| k.controllers[**id].has(role))
            .all(|id| signers.contains(id))
    };
    let full_a = all.len() >= 2 && recovery_met && every(&Role::Recover);
    let consent_met =
        k.recover_threshold == 0 || !cls.consent || recover.len() as u64 >= k.recover_threshold;
    let full_b = all.len() >= 2
        && control_met
        && every(&Role::Control)
        && (!cls.consent || every(&Role::Recover));
    let control_permits = control_met && cls.control_ok && consent_met;
    let recovery_permits = recovery_met && (cls.recovery_ok || (full_a && cls.recovery_ok_if_full));
    let rule = if control_permits {
        Rule::Control
    } else if recovery_permits {
        Rule::Recovery
    } else {
        return Err(bad_signature("the transition's rule or consent is not met"));
    };
    // A full set when either definition holds and the rule it belongs to may make this
    // transition (§8.7 "Full set"), whichever rule the transition is otherwise judged under: a
    // full set (a) whose signers also meet the control rule is still a full set.
    let full_set = (full_a && recovery_permits) || (full_b && control_permits);
    Ok((rule, full_set))
}

/// The homes an activation of a transition leaves out of its witnesses (§8.7 "Revoking a
/// home"): those it revokes under the stronger authority (a full set, or the recovery rule).
fn left_out_homes(cls: &Classified, full_set: bool, rule: Rule) -> Vec<String> {
    if full_set || rule == Rule::Recovery {
        cls.revokes.clone()
    } else {
        Vec::new()
    }
}

/// Of the homes an activation leaves out (`left_out`, [`TCheck::revokes`]), those whose receipts
/// a transition need not carry (§8.7 validity 2): all of them for a full set, none otherwise.
/// One function for the verifier and the write side, so receipts and witnesses never drift.
pub(crate) fn receipt_exempt(full_set: bool, left_out: &[String]) -> &[String] {
    if full_set {
        left_out
    } else {
        &[]
    }
}

/// The homes whose receipt of the held transition `t_bytes` an entry recording it in `s` need
/// not carry ([`receipt_exempt`]); empty when the transition does not judge in `s`.
pub(crate) fn transition_receipt_exempt(s: &State, t_bytes: &[u8]) -> Vec<String> {
    check_transition(s, t_bytes, &[], false, true)
        .map(|t| receipt_exempt(t.full_set, &t.revokes).to_vec())
        .unwrap_or_default()
}

/// A receipt (§13.5): returns the home and `received`.
pub(super) fn check_receipt(
    s: &State,
    bytes: &[u8],
    object: &str,
    object_issued: i64,
) -> Result<(String, i64)> {
    check_receipt_with(s, bytes, object, object_issued, |by| {
        s.home_key(by)
            .ok_or_else(|| malformed("receipt by a key that is not a current home"))
    })
}

pub(super) fn check_receipt_with(
    s: &State,
    bytes: &[u8],
    object: &str,
    object_issued: i64,
    home_key: impl FnOnce(&str) -> Result<Vec<u8>>,
) -> Result<(String, i64)> {
    let env =
        RawEnvelope::parse_bounded(bytes, bounds::RECEIPT_BODY, bounds::RECEIPT_ENVELOPE, true)?;
    let mut o = Obj::new(env.value.clone(), "receipt")?;
    crate::v05::require(
        o.string("protocol")? == "colophon/receipt/5",
        "not a receipt",
    )?;
    crate::v05::require(
        o.string("account")? == s.account.as_str(),
        "receipt names another account",
    )?;
    let obj = o.digest("object")?;
    let (_, received) = o.date("received")?;
    let by = o.key_id("by")?;
    o.finish_closed()?;
    let key = home_key(&by)?;
    #[cfg(test)]
    super::work::PENDING_CHECKS.with(|c| {
        let (t, r) = c.get();
        c.set((t, r + 1));
    });
    s.prepared
        .verify_raw(&key, &env.body, &env.signature)
        .map_err(|e| bad_signature(format!("receipt: {e}")))?;
    crate::v05::require(obj == object, "receipt names another object")?;
    crate::v05::require(
        received >= object_issued && received <= object_issued.saturating_add(RECEIPT_WINDOW),
        "receipt outside its window",
    )?;
    Ok((by, received))
}

fn embedded_list(v: &Value, field: &str, bound: usize) -> Result<Vec<Vec<u8>>> {
    v.get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| malformed(format!("{field} must be an array")))?
        .iter()
        .map(|x| embedded_bytes(x, field, bound))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Applying deltas.

pub(super) fn apply_delta(s: &State, t: &TCheck, act_seq: u64) -> Result<State> {
    let mut n = s.clone();
    let k = &s.keyring;
    let mut raw = k.raw_controllers();
    let mut overrides = Map::new();
    let mut changed = false;
    let mut removed: Vec<String> = Vec::new();
    let mut demoted: Vec<String> = Vec::new();
    // Controllers whose `agreement` changes: their slots drop like a demotion's (§8.3).
    let mut rekeyed: Vec<String> = Vec::new();
    let mut added: Vec<String> = Vec::new();
    let anchor = t.anchor_seq;
    if let Some(kc) = t.change.get("keyring").and_then(Value::as_object) {
        for x in kc
            .get("add")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let c = Controller::parse(x.clone(), "add")?;
            match k.controllers.get(&c.id()) {
                Some(old) if old.roles() == c.roles() => {}
                Some(_) => return Err(malformed("void: add of a present key with other roles")),
                None => {
                    raw.insert(c.id(), x.clone());
                    added.push(c.id());
                    changed = true;
                }
            }
        }
        for x in kc
            .get("update")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let c = Controller::parse(x.clone(), "update")?;
            let old = k
                .controllers
                .get(&c.id())
                .ok_or_else(|| malformed("void: update of an absent key"))?;
            if old.roles().iter().any(|r| !c.has(r)) {
                demoted.push(c.id());
            }
            if old.key().agreement() != c.key().agreement() {
                rekeyed.push(c.id());
            }
            if raw.get(&c.id()) != Some(x) {
                changed = true;
            }
            raw.insert(c.id(), x.clone());
        }
        for id in kc
            .get("remove")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let id = id.as_str().unwrap_or_default();
            if raw.remove(id).is_some() {
                removed.push(id.to_string());
                changed = true;
            }
        }
        if let Some(keep) = kc.get("keep").and_then(Value::as_array) {
            let keep: BTreeSet<&str> = keep.iter().filter_map(Value::as_str).collect();
            let ids: Vec<String> = raw.keys().cloned().collect();
            for id in ids {
                let is_recover = k
                    .controllers
                    .get(&id)
                    .is_some_and(|c| c.has(&Role::Recover));
                if !is_recover && !keep.contains(id.as_str()) && !added.contains(&id) {
                    raw.remove(&id);
                    removed.push(id);
                    changed = true;
                }
            }
        }
        for f in ["threshold", "recoverThreshold", "addThreshold", "countBy"] {
            if let Some(v) = kc.get(f) {
                if k.raw.get(f) != Some(v) {
                    changed = true;
                }
                overrides.insert(f.into(), v.clone());
            }
        }
    }
    // Keys a removed key planted after the anchor go too, unless kept (§8.3).
    let keep: BTreeSet<String> = t
        .change
        .get("keyring")
        .and_then(|k| k.get("keep"))
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut frontier = removed.clone();
    while let Some(r) = frontier.pop() {
        for (id, m) in &s.meta {
            if m.planter.as_deref() == Some(r.as_str())
                && m.added_seq > anchor
                && !keep.contains(id)
                && raw.remove(id).is_some()
            {
                removed.push(id.clone());
                frontier.push(id.clone());
            }
        }
    }
    if let Some(pc) = t.change.get("policy").and_then(Value::as_object) {
        let mut policy = k.raw.get("policy").cloned().unwrap_or(Value::Null);
        if let Some(pm) = policy.as_object_mut() {
            for (f, v) in pc {
                if v.is_null() && f == "primaryHome" {
                    pm.remove(f);
                } else {
                    pm.insert(f.clone(), v.clone());
                }
            }
        }
        if Some(&policy) != k.raw.get("policy") {
            changed = true;
        }
        overrides.insert("policy".into(), policy);
    }
    // Slots: drops for removed, demoted or re-keyed slotted controllers; a vault component.
    let mut slots: Vec<Value> = k.slots.clone();
    let gone: BTreeSet<&String> = removed.iter().chain(&demoted).collect();
    let before = slots.len();
    slots.retain(|sl| {
        !Keyring::slot_ids(sl)
            .iter()
            .any(|id| gone.contains(id) || rekeyed.contains(id))
    });
    let dropped = slots.len() != before;
    if let Some(vc) = t.change.get("vault").and_then(Value::as_object) {
        overrides.insert(
            "vault".into(),
            vc.get("vault").cloned().unwrap_or(Value::Null),
        );
        let mut new_slots: Vec<Value> = vc
            .get("slots")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        new_slots.retain(|sl| {
            !Keyring::slot_ids(sl)
                .iter()
                .any(|id| gone.contains(id) || added.contains(id))
        });
        slots = new_slots;
        n.retiring = None;
        changed = true;
    } else if dropped {
        n.retiring = Some(Retiring {
            current_at_anchor: s
                .keyring_at
                .get((anchor - 1) as usize)
                .map(|ids| ids.as_ref().clone())
                .unwrap_or_default(),
        });
        changed = true;
    }
    overrides.insert("slots".into(), Value::Array(slots));
    let raw_keyring = k.rebuild(&raw, &overrides);
    // Homes.
    let (new_members, mut unknown) = transition_members(s, &t.change, act_seq, t.issued_ms, true)?;
    if !new_members.is_empty() {
        changed = true;
    }
    if let Some(hc) = t.change.get("homes").and_then(Value::as_object) {
        for id in hc
            .get("revoke")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let id = id.as_str().unwrap_or_default();
            let m = n
                .members
                .iter_mut()
                .find(|m| m.request.member_id() == id && m.home != HomeStatus::NotHome);
            match m {
                Some(m) if m.revoked_seq.is_none() => {
                    m.home = HomeStatus::RevocationPending(act_seq);
                    changed = true;
                }
                _ => {}
            }
        }
    }
    // §8.2 "Layout": a component that does not raise the layout voids the transition; one that
    // raises it above 2 is the upgrade door: recorded once every other check has passed (at the
    // end of this function), and a stop once its activation is final.
    let raises_layout = match t.change.get("layout") {
        Some(v) => {
            let to = v
                .as_u64()
                .ok_or_else(|| malformed("layout must be an integer"))?;
            if to <= LAYOUT_5 {
                return Err(malformed(
                    "void: the layout component does not raise the layout",
                ));
            }
            changed = true;
            Some(to)
        }
        None => None,
    };
    if let Some(comp) = t.change.get("resolve") {
        // Valid when the kept entry is on this branch. It discards every other candidate at
        // that seq for a verifier following this branch; with none held it changes nothing but
        // is still valid, so no honest verifier is stopped by it (§8.6 "Resolving a fork").
        let (seq, digest, _) = resolve_target(comp)?;
        if !s.on_branch(seq, &digest) {
            return Err(malformed(
                "void: the resolve keeps an entry not on this branch",
            ));
        }
        n.resolved.push((seq, digest));
        changed = true;
    }
    if !changed {
        return Err(malformed("void: the transition changes nothing"));
    }
    let new_k = Keyring::parse(raw_keyring, 0)
        .map_err(|e| malformed(format!("void: the result breaks §6: {}", e.detail())))?;
    check_keyring_keys(s, &new_k).map_err(|e| malformed(format!("void: {}", e.detail())))?;
    // A member this delta adds uses no key, and no key ID, of the keyring it puts in place
    // (§3.3 rule 2, "including within one entry or transition").
    let mut keyring_points: Vec<Vec<u8>> = Vec::new();
    for c in new_k.controllers.values() {
        keyring_points.push(c.key().signing().to_vec());
        keyring_points.extend(c.key().agreement().map(<[u8]>::to_vec));
    }
    keyring_points.push(new_k.vault.0.clone());
    keyring_points.push(new_k.vault.1.clone());
    for m in &new_members {
        crate::v05::require(
            !member_collides(
                &keyring_points,
                &[&m.request.signing, &m.request.agreement],
                key_id,
            ),
            "void: a member key or key ID is one of the keyring (§3.3)",
        )?;
    }
    // Unknown content the delta brought into the keyring (a policy field, a slot or vault
    // member this reader does not know): the keyring before had none (§2.3).
    unknown.0.extend(new_k.unknown.0.iter().cloned());
    for m in new_members {
        n.members.push(m);
    }
    for id in &added {
        n.meta.insert(
            id.clone(),
            CtrlMeta {
                added_seq: act_seq,
                planter: None,
                provisional: Some(act_seq),
            },
        );
    }
    for id in &removed {
        n.meta.remove(id);
    }
    n.keyring = new_k;
    let homes: Vec<String> = n
        .current_homes()
        .iter()
        .map(|m| m.request.member_id())
        .collect();
    n.keyring
        .policy
        .check_homes(&homes)
        .map_err(|e| malformed(format!("void: {}", e.detail())))?;
    // Unknown content inside the delta is reported only once the delta is otherwise valid, as
    // an immediate entry reports it after its checks (§1, §2.3).
    unknown.check()?;
    // A raise above 2 changes no rule this reader applies: it is recorded, and the reader stops
    // once its activation is final ([`State::stopped_at`]).
    if raises_layout.is_some_and(|to| to > LAYOUT_5) {
        n.raises.push(act_seq);
    }
    record_points(&mut n);
    Ok(n)
}

/// §3.3 rule 2 within one transition: a member point equals a keyring point, or the two have
/// the same key ID under `kid` (a parameter so a test can substitute a colliding function; a
/// real collision needs 128 bits of work).
fn member_collides(
    keyring: &[Vec<u8>],
    member: &[&Vec<u8>],
    kid: impl Fn(&[u8]) -> String,
) -> bool {
    let ids: BTreeSet<String> = keyring.iter().map(|p| kid(p)).collect();
    member
        .iter()
        .any(|p| keyring.iter().any(|k| k == *p) || ids.contains(&kid(p)))
}

/// `previousVault` (§8.3): the current vault seed (32 bytes) sealed to the new vault, an HPKE
/// sealed key of §11.1, `{enc, ciphertext}` with `enc` a valid 65-byte point and `ciphertext`
/// the 32-byte seed and the 16-byte tag. A wrong shape is `malformed`; another member is unknown
/// content, as in a seal of `shares` or `epochs`.
fn previous_vault_shape(v: &Value, unknown: &mut crate::v05::Unknown) -> Result<()> {
    let mut o = Obj::new(v.clone(), "previousVault")?;
    let enc = o.bytes("enc", 65)?;
    crate::v05::require(
        crate::v05::descriptor::valid_point(&enc),
        "previousVault.enc is not a valid point",
    )?;
    crate::v05::require(
        o.bytes("ciphertext", 48)?.len() == 48,
        "previousVault.ciphertext must be 48 bytes",
    )?;
    o.finish(unknown);
    Ok(())
}

/// §3.3 for a keyring an entry would put in place (a `keyring` entry, a transition's delta, a
/// vault rotation): within it, every point and key ID belongs to one principal and one usage;
/// and a point it uses that a principal of the history ever used (in `s.points`) is allowed
/// only where rule 3 allows it: the same controller (by ID) in the same usage, now or at any
/// earlier seq (a retained, updated or re-added controller), or the unchanged current vault.
/// A grant's keys are judged by [`crate::v05::members::check_granted`] against the same set.
fn check_keyring_keys(s: &State, k: &Keyring) -> Result<()> {
    use crate::v05::members::{check_principals, Principal, Usage};
    if s.adopted() && k.slots != s.keyring.slots {
        let mut named: BTreeSet<String> = colophon_law::law_keys(s.law_in_force()).into_iter().collect();
        // In a 1.0 library the law's own names, for only when it drops one does the vault retire.
        if !s.is_v1() {
            named.extend(s.controller_ids());
        }
        crate::v05::require(
            k.slots
                .iter()
                .flat_map(Keyring::slot_ids)
                .all(|id| named.contains(&id)),
            "a vault slot names a key outside the law",
        )?;
    }
    let mut uses = Vec::new();
    for c in k.controllers.values() {
        uses.push((
            Principal::Controller(c.id()),
            Usage::Signing,
            c.key().signing().to_vec(),
        ));
        if let Some(a) = c.key().agreement() {
            uses.push((Principal::Controller(c.id()), Usage::Agreement, a.to_vec()));
        }
    }
    uses.push((Principal::Vault(0), Usage::Signing, k.vault.0.clone()));
    uses.push((Principal::Vault(0), Usage::Agreement, k.vault.1.clone()));
    check_principals(&uses)?;
    let known = |p: &[u8]| s.points.contains(p) || s.points.contains(key_id(p).as_bytes());
    for (principal, usage, p) in &uses {
        let own = match principal {
            // One the law names for everyday acts alone is in the keyring, and was never more.
            Principal::Controller(id) => s
                .ever
                .get(id)
                .into_iter()
                .flatten()
                .filter_map(|(_, c)| c.as_ref())
                .chain(s.keyring.controllers.get(id))
                .any(|c| match usage {
                    Usage::Signing => c.key().signing() == p.as_slice(),
                    Usage::Agreement => c.key().agreement() == Some(p.as_slice()),
                }),
            _ => k.vault == s.keyring.vault,
        };
        crate::v05::require(
            own || !known(p),
            "a key that is or was another principal's (§3.3)",
        )?;
    }
    Ok(())
}

/// §3.3: every point and key ID any principal of the state uses (controllers, the vault,
/// members) joins the set no later key may reuse. Called after every entry that can add a
/// principal by a path other than an immediate `grant` or `keyring` entry (which add their own
/// keys): a transition's delta and a vault rotation. Nothing is ever removed.
fn record_points(n: &mut State) {
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for c in n.keyring.controllers.values() {
        keys.push(c.key().signing().to_vec());
        if let Some(a) = c.key().agreement() {
            keys.push(a.to_vec());
        }
    }
    keys.push(n.keyring.vault.0.clone());
    keys.push(n.keyring.vault.1.clone());
    for m in &n.members {
        keys.push(m.request.signing.clone());
        keys.push(m.request.agreement.clone());
    }
    for p in keys {
        n.points.insert(key_id(&p).into_bytes());
        n.points.insert(p);
    }
    let ids: Vec<String> = n.keyring.controllers.keys().cloned().collect();
    for id in ids {
        n.points.insert(id.into_bytes());
    }
}

/// The members a transition's `change` adds (§9.3 "A grant inside a transition"): each
/// `homes.appoint` item, then the `grant` component, judged by the immediate grant's rules
/// ([`crate::v05::members::parse_transition_grant`]) against every point and key ID any
/// principal has used, including the members added before it by the same change. Returns them
/// with their unknown content (§2.3), which the caller reports after its own checks. The write
/// side runs the same function before it asks anyone to sign, and a home before it takes one: only
/// what a history has `recorded` is read by the rule for older addresses.
pub(crate) fn transition_members(
    s: &State,
    change: &Map<String, Value>,
    act_seq: u64,
    issued_ms: i64,
    recorded: bool,
) -> Result<(Vec<MemberRecord>, crate::v05::Unknown)> {
    let mut known = s.points.clone();
    let mut members = Vec::new();
    let mut unknown = crate::v05::Unknown::default();
    let appoint = change
        .get("homes")
        .and_then(|h| h.get("appoint"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|a| (a, "change.homes.appoint[]", true));
    for (v, path, home) in appoint.chain(change.get("grant").map(|g| (g, "change.grant", false))) {
        let (request, terms, u) = crate::v05::members::parse_transition_grant(
            v.clone(),
            path,
            &s.account,
            &s.namespaces,
            &known,
            issued_ms,
            home,
            s.is_v1() || !recorded,
        )?;
        unknown.0.extend(u.0);
        for p in [&request.signing, &request.agreement] {
            known.insert(p.clone());
            known.insert(key_id(p).into_bytes());
        }
        members.push(member_record(request, terms, act_seq, home));
    }
    Ok((members, unknown))
}

pub(super) fn member_record(request: Request, terms: Terms, seq: u64, home: bool) -> MemberRecord {
    MemberRecord {
        expires_ms: terms.expires_ms(),
        request,
        terms,
        granted_seq: seq,
        renewals: Vec::new(),
        record_widens: Vec::new(),
        writing: Vec::new(),
        end_sessions: Vec::new(),
        revoked_seq: None,
        provisional: Some(seq),
        sealed: Default::default(),
        home: if home {
            HomeStatus::Home
        } else {
            HomeStatus::NotHome
        },
        via: None,
    }
}

/// Make an activation final, with what it added (§8.7).
fn make_final(n: &mut State, seq: u64) {
    let Some(a) = n.activations.iter_mut().find(|a| a.seq == seq) else {
        return;
    };
    if a.final_ {
        return;
    }
    a.final_ = true;
    let revokes = a.revokes.clone();
    let removal_only = a.removal_only;
    for m in n.meta.values_mut() {
        if m.provisional == Some(seq) {
            m.provisional = None;
        }
    }
    for m in n.members.iter_mut() {
        if m.provisional == Some(seq) {
            m.provisional = None;
        }
        if m.home == HomeStatus::RevocationPending(seq) {
            m.revoked_seq = Some(seq);
        }
    }
    if removal_only {
        for h in revokes {
            n.excused.insert(h);
        }
    }
}

/// Excusals can make other activations final, including removals that excuse more homes.
/// Reach the least fixed point after an entry; no empty `final` object is needed. Finality this
/// way obeys Order (§8.7): an activation that is not removal-only becomes final only when every
/// earlier activation that is not removal-only is final.
fn finalize_empty_witnesses(n: &mut State) {
    loop {
        let ready: Vec<u64> = n
            .activations
            .iter()
            .filter(|a| {
                !a.final_
                    && a.witnesses.iter().all(|h| n.excused.contains(h))
                    && (a.removal_only
                        || !n
                            .activations
                            .iter()
                            .any(|b| b.seq < a.seq && !b.removal_only && !b.final_))
            })
            .map(|a| a.seq)
            .collect();
        if ready.is_empty() {
            return;
        }
        for seq in ready {
            make_final(n, seq);
        }
    }
}

fn witnesses_of(s: &State, t: &TCheck, after: Option<&State>) -> BTreeSet<String> {
    let mut w: BTreeSet<String> = s
        .current_homes()
        .iter()
        .map(|m| m.request.member_id())
        .collect();
    for h in &t.revokes {
        w.remove(h);
    }
    if t.full_set {
        if let Some(a) = after {
            let remaining: BTreeSet<String> = a
                .members
                .iter()
                .filter(|m| m.home != HomeStatus::NotHome && m.revoked_seq.is_none())
                .map(|m| m.request.member_id())
                .collect();
            w.retain(|h| remaining.contains(h));
        }
    }
    w
}

// ---------------------------------------------------------------------------------------------
// Entries.

fn recorded_issued(prev: i64, at: i64) -> i64 {
    prev.max(at)
}

/// The act the law is asked about for an entry of this kind, which this version does not have. It
/// is no name of an act of this version: one who may do that act could make every reader stop.
fn later_act(s: &State, kind: &str) -> String {
    if s.is_v1() { format!("{}{kind}", colophon_law::model::LATER_KIND) } else { kind.to_owned() }
}

/// Every kind of entry this version reads.
const KINDS: [&str; 18] = [
    "genesis", "law", "grant", "renew", "widen", "revoke", "endSessions", "rekey", "namespace.add",
    "namespace.add.v2", "kind.update", "member.link", "keyring", "vault", "activate", "vetoed", "final", "suspend",
];

/// Whether keys this library knows signed the entry, every signature of it. Says nothing of what they may do.
pub(super) fn signed_by_known_keys(s: &State, e: &Entry) -> bool {
    e.env.primary.is_some()
        && e.env.primary.iter().chain(&e.env.cosignatures).all(|sig| {
            s.signer_directory().get(&sig.signer).is_some_and(|c| {
                let rule = s.immediate_signature_rule(&e.kind);
                let assertion = sig.assertion_bytes();
                verify_authority_signature_with(c, &e.env.body, &sig.signature, assertion, rule, Some(&s.prepared))
                    .is_ok_and(|checked| checked == Checked::Verified)
            })
        })
}

/// Whether a later version may read an entry this one cannot: it is of a kind this version does
/// not have, and by signers the law may let make it, or whether they may turns on a rule this
/// version cannot run. In a 1.0 library nothing else asks for a newer one: the marker says which
/// fields the known kinds have.
pub(super) fn needs_a_newer_reader(s: &State, e: &Entry) -> bool {
    let known = KINDS.contains(&e.kind.as_str());
    // More shares for a member are sent by whoever may do either.
    let acts: &[&str] = if e.kind == "renew" { &["renew", "rekey"] } else { &[&e.kind] };
    // An entry of an unknown kind is that only once its signers were found to be allowed it.
    let turns = |act: &&str| match known {
        true => s.answer_at(&e.env.signer_ids(), act, e.issued) == Answer::Unknown,
        false => s.answer_at(&e.env.signer_ids(), &later_act(s, act), Asked::MightFrom(e.issued)) == Answer::Yes,
    };
    e.kind != CombinedLibrary::KIND
        && signed_by_known_keys(s, e)
        && acts.iter().any(turns)
}

/// Whether a rejected body has an authenticated current signer. Used only to
/// distinguish diagnostics from write barriers after the ordinary entry checks fail.
pub(super) fn authenticated_body(s: &State, e: &Entry) -> bool {
    let Some(primary) = &e.env.primary else {
        return false;
    };
    if let Ok(Principal::Member(m)) = s.current_principal(&e.by, Claim::Member, e.issued) {
        return e.kind == "endSessions"
            && primary.assertion.is_none()
            && e.env.cosignatures.is_empty()
            && s.prepared
                .verify_raw(&m.request.signing, &e.env.body, &primary.signature)
                .is_ok();
    }
    std::iter::once(primary)
        .chain(&e.env.cosignatures)
        .all(|sig| {
            let claim = Claim::Controller {
                roles: &[],
                suspended_ok: false,
            };
            let Ok(Principal::Controller(c)) = s.current_principal(&sig.signer, claim, e.issued)
            else {
                return false;
            };
            matches!(
                verify_authority_signature_with(
                    c,
                    &e.env.body,
                    &sig.signature,
                    sig.assertion_bytes(),
                    AuthorityRule::Single,
                    Some(&s.prepared)
                ),
                Ok(Checked::Verified)
            )
        })
}

fn check_entry_header(s: &State, e: &Entry) -> Step<()> {
    // A final layout raise stops the reader: nothing after it is applied (§1 "A stop", §20).
    if let Some(r) = s.stopped_at() {
        return Err(Failure::NewerFormat(format!(
            "the account raised its layout above {LAYOUT_5} at seq {r}, and that is final"
        ))
        .into());
    }
    // §8.5 step 1: header.
    if e.seq != s.seq() + 1 || e.previous.as_deref() != s.digests.last().map(String::as_str) {
        return Err(malformed("seq or previous doesn't follow").into());
    }
    if e.issued < s.last_issued() {
        return Err(malformed("issued earlier than the preceding entry's").into());
    }
    if s.combined_frozen() {
        return Err(Failure::Refused(crate::v05::Reason::NotGranted).into());
    }
    // One marker throughout. A library founded before 1.0 has the 1.0 marker on law entries only.
    crate::v05::require(
        e.protocol() == s.protocol || e.is_law(),
        "the entry's version is not its library's",
    )?;
    if s.is_v1() {
        // Its first sections have no key yet, so nothing else comes before their first epochs.
        crate::v05::require(
            e.seq != 2 || s.namespaces.is_empty() || e.kind == "rekey",
            "seq 2 must introduce epochs",
        )?;
        crate::v05::require(e.env.additions.is_empty(), "the entry proves no addition")?;
        crate::v05::require(
            e.recorded.is_some() == s.recordings.is_some(),
            "an entry carries the home's recording of the entry before it where that one needs it, and only there",
        )?;
        check_kept_in_v1(s, e)?;
    }
    Ok(())
}

/// Refuse, in a library founded in 1.0, the entries a change of law replaces: letting a member
/// in, giving it more, ending it, linking it, and changing keys, homes and policy.
fn check_kept_in_v1(s: &State, e: &Entry) -> Step<()> {
    let v = &e.env.value;
    let kept = match e.kind.as_str() {
        "grant" | "widen" | "revoke" | "member.link" | "namespace.add.v2" | "suspend" => false,
        // A transition, with its wait and its witnesses. A fork is settled by a `settle` of the law.
        "activate" | "vetoed" | "final" => false,
        // The shares form seals epochs a member lacks. A later end is an act of the law.
        "renew" => v.get("expires").is_none(),
        // A way into the vault. Everything else it repeats: the keys and the policy are the law's.
        "keyring" => {
            check_fields(s, "keyring", v)?;
            let new = Keyring::parse_kept(v.get("keyring").cloned().unwrap_or(Value::Null), 0, true)?;
            let mut same = new.raw;
            same["slots"] = s.keyring.raw["slots"].clone();
            same == s.keyring.raw
        }
        _ => true,
    };
    crate::v05::require(
        kept,
        &format!("{}: a 1.0 library does this by a change of law", e.kind),
    )?;
    Ok(())
}

/// Whether the entry is of a kind, or a form of one, that 1.0 libraries do not have.
pub(super) fn retired_in_v1(s: &State, e: &Entry) -> bool {
    s.is_v1() && check_kept_in_v1(s, e).is_err()
}

/// What an entry dated ahead of this clock waits for. In a 1.0 library one that would be set aside
/// is set aside at once, whatever its date.
fn check_issued<T>(s: &State, e: &Entry, result: Step<T>, now_ms: i64) -> Step<T> {
    let stands = match &result {
        Ok(_) => true,
        Err(Outcome::Fail(Failure::NewerFormat(_))) => {
            !s.is_v1() || e.is_law() || needs_a_newer_reader(s, e)
        }
        Err(_) => false,
    };
    if stands && e.issued > now_ms.saturating_add(LEAD) {
        return Err(Outcome::Held("issued more than 60 s ahead".into()));
    }
    result
}

/// What `judge` makes of an entry, whose signers it asks the law about. In a 1.0 library what they
/// may do by no grant that has an end, and without a rule, does not depend on when they do it.
/// Anything else is judged at the time the ordering home recorded the entry: `issued` is the
/// signer's own word, and could be from before the grant ended or the rule said no. A home that
/// signed several recordings allows it by any of them, and the next entry says by which
/// ([`State::built_on`]).
pub(super) fn judged<T>(
    s: &State,
    e: &Entry,
    pending: &Pending,
    now_ms: i64,
    judge: impl Fn(Asked) -> Step<T>,
) -> Step<(T, Option<Recordings>)> {
    // An enactment's time is no signer's choice.
    if !s.is_v1() || e.is_enactment() {
        return Ok((judge(Asked::At(e.issued))?, None));
    }
    // An act is always judged when it was recorded.
    if !e.is_law_act() {
        match judge(Asked::AtAnyTime(e.issued)) {
            Err(Outcome::Fail(failure)) if !matches!(failure, Failure::NewerFormat(_)) => {}
            judged => return Ok((judged?, None)),
        }
    }
    // Nothing waits for the recording of what no time and no rule would allow.
    match judge(Asked::MightFrom(e.issued)) {
        Ok(_) | Err(Outcome::Fail(Failure::NewerFormat(_))) => {}
        Err(refused) => return Err(refused),
    }
    if let Some((_, at)) = pending.recording.as_ref().filter(|(digest, _)| *digest == e.env.digest) {
        return Ok((judge(Asked::At(*at))?, Some(Recordings::default())));
    }
    let recorded = s.recorded_at(e, s.law_recording_home().as_ref(), pending);
    if recorded.is_empty() {
        return Err(Outcome::Held("awaiting the home's signed recording".into()));
    }
    let (mut allowed, mut refused, mut recordings) = (None, None, Recordings::default());
    for (at, receipt) in recorded {
        match judge(Asked::At(at)) {
            Ok(judged) if at <= now_ms.saturating_add(LEAD) => {
                allowed.get_or_insert(judged);
                recordings.by.push(receipt);
            }
            Ok(_) => {
                refused.get_or_insert(Outcome::Held("the entry's recording is in the future".into()));
                recordings.ahead.push(receipt);
            }
            Err(outcome) => {
                refused.get_or_insert(outcome);
            }
        }
    }
    match (allowed, refused) {
        (Some(allowed), _) => Ok((allowed, Some(recordings))),
        (None, Some(refused)) => Err(refused),
        (None, None) => Err(Outcome::Held("awaiting the home's signed recording".into())),
    }
}

/// That the state is the one after the entry before it by the recording that `e` carries. One from
/// over a minute ahead of this clock waits, as the entry it is of would.
fn check_recorded(s: &State, e: &Entry) -> Step<()> {
    let (Some(named), Some(held)) = (&e.recorded, &s.recordings) else {
        return Ok(());
    };
    if s.recording() == Some(named) {
        return Ok(());
    }
    if held.ahead.contains(named) {
        return Err(Outcome::Held("the recording it carries is in the future".into()));
    }
    Err(malformed("the recording it carries does not allow the entry before it").into())
}

/// Whether the entry, right after `s`, is valid or not by the time its ordering home records it:
/// an act, or one that [`judged`] judges then. It is an error if it is valid at no time.
pub(super) fn turns_on_recording(s: &State, e: &Entry, now_ms: i64) -> Step<bool> {
    let (pending, heads) = (Pending::default(), HeadSet::default());
    if e.is_law_act() {
        return Ok(true);
    }
    if !s.is_v1() || e.is_enactment() {
        return Ok(false);
    }
    check_entry_header(s, e)?;
    let judge = |asked| apply_asked(s, e, &pending, &heads, now_ms, asked);
    if matches!(judge(Asked::AtAnyTime(e.issued)), Ok(_) | Err(Outcome::Fail(Failure::NewerFormat(_)))) {
        return Ok(false);
    }
    judge(Asked::MightFrom(e.issued)).map(|_| true)
}

/// Whether one of these entries, which follow `s`, counts only once a home has recorded it. What is
/// refused, or does not follow, is left to be found where the entries are taken in.
pub(crate) fn awaits_recording(s: &State, entries: &[(u64, Vec<u8>)], now_ms: i64) -> bool {
    let mut st = Cow::Borrowed(s);
    for (_, bytes) in entries {
        let Ok(e) = super::parse_entry(bytes) else { return false };
        match turns_on_recording(&st, &e, now_ms) {
            Ok(false) if entries.len() > 1 => {}
            answer => return answer.unwrap_or(false),
        }
        let Ok(next) = apply(&st, &e, &Pending::default(), &HeadSet::default(), now_ms) else { return false };
        st = Cow::Owned(next);
    }
    false
}

/// Apply entry `e` to state `s` (§8.7's table).
pub(crate) fn apply(
    s: &State,
    e: &Entry,
    pending: &Pending,
    heads: &HeadSet,
    now_ms: i64,
) -> Step<State> {
    let s = &*s.built_on(e, heads, now_ms)?;
    check_entry_header(s, e)?;
    let result = judged(s, e, pending, now_ms, |asked| {
        apply_asked(s, e, pending, heads, now_ms, asked)
    });
    let (mut n, recordings) = check_issued(s, e, result, now_ms)?;
    check_recorded(s, e)?;
    n.recorded_as(recordings, s, e);
    finish_entry(s, &mut n, e)?;
    Ok(n)
}

/// The state after `e`, by what the law says of its signers when `asked`.
fn apply_asked(
    s: &State,
    e: &Entry,
    pending: &Pending,
    heads: &HeadSet,
    now_ms: i64,
    asked: Asked,
) -> Step<State> {
    match e.kind.as_str() {
        "law" if e.is_law() => {
            crate::v05::require(
                e.seq != 2 || s.namespaces.is_empty(),
                "seq 2 must introduce epochs",
            )?;
            let eighths = s.day_eighths(e);
            s.apply_law(e, pending, heads, now_ms, asked).and_then(|mut n| {
                // An enactment has one time, so it can't wait for a day with room.
                if !(s.is_v1() && e.is_enactment()) {
                    charge_rate(&mut n, e, Some(eighths))?;
                }
                Ok(n)
            })
        }
        "activate" => activate(s, e, now_ms),
        "vetoed" => vetoed(s, e),
        "final" => final_entry(s, e),
        "suspend" => suspend(s, e),
        "vault" => vault_entry(s, e, asked),
        "genesis" => Err(malformed("a second genesis").into()),
        _ => prepare_immediate(s, e, asked).map(|plan| match plan {
            Immediate::Update(change, rate) => {
                let mut next = s.clone();
                change.commit(&mut next, e.seq);
                record_rate(&mut next, rate);
                next
            }
            Immediate::Folded(next) => *next,
        }),
    }
}

/// Judge a lone candidate against the current state. Rejection leaves the folded state intact.
pub(super) fn apply_in_place(
    s: &mut State,
    e: &Entry,
    pending: &Pending,
    heads: &HeadSet,
    now_ms: i64,
) -> Step<()> {
    // Keep the copy path when the post-entry checks need a view of the candidate's
    // state, including possible revocations when an activation becomes final.
    // A library with a successor can freeze when its law changes, requiring a snapshot.
    // With several recordings of one entry, the state before it is needed again.
    if !linear_immediate(&e.kind)
        || s.stood.is_some()
        || pending.receipts.get(&e.env.digest).is_some_and(|held| held.len() > 1)
        || s.combined_into.is_some()
        || !s.suspensions.is_empty()
        || s.activations.iter().any(|a| !a.final_)
    {
        *s = apply(s, e, pending, heads, now_ms)?;
        return Ok(());
    }
    check_entry_header(s, e)?;
    let plan = judged(s, e, pending, now_ms, |asked| prepare_immediate(s, e, asked));
    let (plan, recordings) = check_issued(s, e, plan, now_ms)?;
    check_recorded(s, e)?;
    let Immediate::Update(change, rate) = plan else {
        unreachable!("linear immediate entry has a prepared update");
    };
    let law = s.law_after_immediate(change.added(), change.revoked(s), e.issued)?;
    change.commit(s, e.seq);
    s.recordings = recordings;
    record_rate(s, rate);
    s.install_entry_law(law);
    record_entry(s, e);
    Ok(())
}

fn finish_entry(previous: &State, n: &mut State, e: &Entry) -> Step<()> {
    finalize_empty_witnesses(n);
    // Suspensions end with an entry past their due time + 7 days, or when the entry makes
    // their transition invalid at a hypothetical activate.
    let issued = e.issued;
    let keep: Vec<bool> = n
        .suspensions
        .iter()
        .map(|sp| {
            issued <= sp.ends_ms()
                && !n.recorded.contains(&sp.transition)
                && check_transition(n, &sp.t_bytes, &sp.receipts, true, true).is_ok()
        })
        .collect();
    let mut i = 0;
    n.suspensions.retain(|_| {
        i += 1;
        keep[i - 1]
    });
    n.update_law_after(previous, e.issued)?;
    if n.combined_frozen() {
        n.combined_test_copy = previous.test_copy_expiry().map(|expiry| {
            let release_keys = previous
                .signer_directory()
                .keys()
                .filter(|id| previous.can_release_test_copy(id, e.issued))
                .cloned()
                .collect();
            ClosedTestCopy {
                expiry,
                home: previous.test_copy_release_home().map(str::to_owned),
                release_keys,
            }
        });
        n.combined_history_readers = previous
            .members
            .iter()
            .map(|m| m.request.member_id())
            .filter(|id| {
                previous
                    .current_principal(id, Claim::Member, e.issued)
                    .is_ok()
            })
            .collect();
    }
    record_entry(n, e);
    Ok(())
}

impl State {
    /// Bring [`State::callers`] up to `seq`: `signers`, and in a 1.0 library the keys of the law's recovery,
    /// which call a home for that alone.
    fn note_callers(&mut self, mut signers: BTreeSet<String>, seq: u64) {
        if !self.is_v1() {
            self.callers.clear();
            return;
        }
        signers.extend(self.law_in_force().recovery.keys());
        let mut callers = std::mem::take(&mut self.callers);
        note_present(&mut callers, self.signer_directory(), &signers, seq);
        self.callers = callers;
    }

    /// Every key that could ever sign a call, with the seqs from which it could and could not.
    pub(crate) fn ever_callers(&self) -> &BTreeMap<String, Vec<(u64, Option<Controller>)>> {
        if self.is_v1() { &self.callers } else { &self.ever }
    }
}

fn record_entry(n: &mut State, e: &Entry) {
    // A new kind or law operation is raised in `readers` in the change that adds it here.
    debug_assert!(crate::v05::readers::needs(&e.env.value) <= crate::v05::readers::READS);
    n.digests.push(e.env.digest.clone());
    n.issued.push(e.issued);
    let ids = match n.keyring_at.last() {
        Some(ids) if ids.iter().eq(n.keyring.controllers.keys()) => Arc::clone(ids),
        _ => Arc::new(n.keyring.controllers.keys().cloned().collect()),
    };
    n.keyring_at.push(ids);
    n.delay_at.push(n.keyring.policy.recovery_delay());
    n.rule_at.push((n.keyring.threshold, n.keyring.holders));
    if n.policies.last().map(|(_, p)| p) != Some(&n.keyring.policy) {
        let p = n.keyring.policy.clone();
        n.policies.push((e.seq, p));
    }
    // Track control standing and descriptor keys that can sign calls.
    let mut signers = n.controller_ids();
    signers.extend(n.call_signer_ids(None));
    let mut ever = std::mem::take(&mut n.ever);
    note_present(&mut ever, n.signer_directory(), &signers, e.seq);
    n.ever = ever;
    n.note_callers(signers, e.seq);
    for member in n.local_link_signers.keys().cloned().collect::<Vec<_>>() {
        n.record_controller_member(member, e.seq, e.issued);
    }
}

/// Bring a list of keys and the seqs they were there up to `seq`, where those of `ids` are.
fn note_present(
    ever: &mut BTreeMap<String, Vec<(u64, Option<Controller>)>>,
    directory: &BTreeMap<String, Controller>,
    ids: &BTreeSet<String>,
    seq: u64,
) {
    for (id, c) in directory.iter().filter(|(id, _)| ids.contains(*id)) {
        let list = ever.entry(id.clone()).or_default();
        if list.last().and_then(|(_, x)| x.as_ref()) != Some(c) {
            list.push((seq, Some(c.clone())));
        }
    }
    for (id, list) in ever.iter_mut() {
        let present = ids.contains(id) && directory.contains_key(id);
        if !present && list.last().is_some_and(|(_, c)| c.is_some()) {
            list.push((seq, None));
        }
    }
}

fn unsigned(e: &Entry) -> Result<()> {
    crate::v05::require(e.env.primary.is_none(), "a recording entry is unsigned")
}

fn activate(s: &State, e: &Entry, now_ms: i64) -> Step<State> {
    unsigned(e)?;
    let v = &e.env.value;
    let t_bytes = embedded_bytes(
        v.get("transition").unwrap_or(&Value::Null),
        "transition",
        bounds::TRANSITION_ENVELOPE,
    )?;
    let receipts = embedded_list(v, "receipts", bounds::RECEIPT_ENVELOPE)?;
    // Table order: `by` = T's `by`; T not recorded on the branch; then T valid at E.
    let peek = AuthEnvelope::parse(
        &t_bytes,
        bounds::TRANSITION_ENVELOPE,
        bounds::TRANSITION_ENVELOPE,
        true,
    )?;
    if peek.value.get("by").and_then(Value::as_str) != Some(e.by.as_str()) {
        return Err(bad_signature("activate: by is not the transition's by").into());
    }
    if s.recorded.contains(&peek.digest) {
        return Err(malformed("the transition is already recorded on this branch").into());
    }
    let t = check_transition(s, &t_bytes, &receipts, true, true)?;
    // Determined issued; the 7-day bound; held until due.
    let want = recorded_issued(s.last_issued(), t.due_ms);
    if want > t.due_ms.saturating_add(7 * DAY) {
        return Err(malformed("activate more than 7 days after the due time").into());
    }
    if e.issued != want {
        return Err(malformed("activate: issued is not determined").into());
    }
    let mut unknown = super::prescan("activate", v);
    unknown.0.extend(t.unknown.0.iter().cloned());
    unknown.check()?;
    if t.undecidable {
        return Err(
            Failure::NewerFormat("a transition signer's key form is unknown".into()).into(),
        );
    }
    let mut n = apply_delta(s, &t, e.seq)?;
    if t.due_ms > now_ms {
        return Err(Outcome::Held(
            "the activate's due time is after the clock".into(),
        ));
    }
    n.recorded.insert(t.digest.clone());
    for u in &t.units {
        n.v.insert(u.clone(), 0);
    }
    n.suspensions.retain(|sp| sp.transition != t.digest);
    let witnesses = witnesses_of(s, &t, Some(&n));
    n.activations.push(Activation {
        seq: e.seq,
        digest: e.env.digest.clone(),
        transition: t.digest.clone(),
        by: t.by.clone(),
        witnesses: witnesses.clone(),
        removal_only: t.removal_only,
        final_: false,
        witnessed: false,
        due_ms: t.due_ms,
        revokes: t
            .change
            .get("homes")
            .and_then(|h| h.get("revoke"))
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
    });
    // An activation with no witnesses is final by the fixed point, which `apply` reaches
    // after this entry and which obeys Order (§8.7).
    if t.full_set {
        let earlier: Vec<u64> = n
            .activations
            .iter()
            .filter(|a| a.seq <= t.anchor_seq)
            .map(|a| a.seq)
            .collect();
        for sq in earlier {
            make_final(&mut n, sq);
        }
    }
    Ok(n)
}

/// Validate a veto before or after receipts, sharing the recording-entry checks.
fn check_veto(
    s: &State,
    t: &TCheck,
    veto: &AuthEnvelope,
    receipts: &[Vec<u8>],
    with_receipts: bool,
) -> Step<(i64, bool)> {
    let mut o = Obj::new(veto.value.clone(), "veto")?;
    crate::v05::require(o.string("protocol")? == "colophon/veto/5", "not a veto")
        .map_err(Outcome::from)?;
    crate::v05::require(
        o.string("account")? == s.account.as_str(),
        "veto names another account",
    )
    .map_err(Outcome::from)?;
    crate::v05::require(
        o.digest("transition")? == t.digest,
        "veto names another transition",
    )
    .map_err(Outcome::from)?;
    let (_, v_issued) = o.date("issued")?;
    let v_by = o.key_id("by")?;
    let v_signers: Vec<String> = o
        .array("signers")?
        .into_iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect();
    if veto.primary.as_ref().is_none_or(|p| p.signer != v_by) {
        return Err(bad_signature("vetoed: by is not the veto's by").into());
    }
    let signers = veto.signer_ids();
    crate::v05::require(
        signers == v_signers,
        "veto signers doesn't match its envelope",
    )
    .map_err(Outcome::from)?;
    let mut undecidable = t.undecidable;
    for item in veto.primary.iter().chain(&veto.cosignatures) {
        let c = s
            .signer_directory()
            .get(&item.signer)
            .ok_or_else(|| bad_signature("veto signer is not a controller"))?;
        check_item(
            c,
            &veto.body,
            item,
            AuthorityRule::Veto,
            &mut undecidable,
            &s.prepared,
        )?;
    }
    if s.recorded.contains(&t.digest) {
        return Err(malformed("the transition is already recorded on this branch").into());
    }
    if t.full_set {
        return Err(malformed("a full set can't be vetoed").into());
    }
    let k = &s.keyring;
    for id in &signers {
        let c = s
            .current(id)
            .ok_or_else(|| malformed("a vetoer is not current"))?;
        if !(s.adopted() || c.has(&Role::Control) || c.has(&Role::Recover)) {
            return Err(malformed("a vetoer holds neither control nor recover").into());
        }
    }
    if s.adopted() && !s.decides_at(&signers, "veto", v_issued)? {
        return Err(bad_signature("law does not authorize the veto").into());
    }
    let v_units: BTreeSet<_> = signers.iter().filter_map(|id| s.unit(id)).collect();
    if v_units.len() < t.units.len() {
        return Err(malformed("the veto has fewer units than the transition").into());
    }
    if v_units.iter().any(|u| t.units.contains(u)) {
        return Err(malformed("a vetoing unit signed the transition").into());
    }
    // The veto's receipts: chosen, within 300 s of its issued, before the deadline.
    let homes = s.current_homes();
    let quorum = (k.policy.head_quorum() as usize).min(homes.len());
    crate::v05::require(
        !with_receipts || receipts.len() == quorum,
        "veto receipts: wrong count",
    )
    .map_err(Outcome::from)?;
    let mut latest = i64::MIN;
    let mut last: Option<String> = None;
    for r in receipts {
        let (home, received) = check_receipt(s, r, &veto.digest, v_issued)?;
        crate::v05::require(
            last.as_ref().is_none_or(|l| l < &home),
            "veto receipts not sorted or distinct",
        )
        .map_err(Outcome::from)?;
        last = Some(home);
        if received > t.deadline_ms {
            return Err(malformed("a veto receipt is after the veto deadline").into());
        }
        latest = latest.max(received);
    }
    let mut unknown = crate::v05::Unknown::default();
    o.finish(&mut unknown);
    unknown.check()?;
    Ok((latest, undecidable))
}

fn vetoed(s: &State, e: &Entry) -> Step<State> {
    unsigned(e)?;
    let v = &e.env.value;
    let t_bytes = embedded_bytes(
        v.get("transition").unwrap_or(&Value::Null),
        "transition",
        bounds::TRANSITION_ENVELOPE,
    )?;
    let t_receipts = embedded_list(v, "transitionReceipts", bounds::RECEIPT_ENVELOPE)?;
    let veto_bytes = embedded_bytes(
        v.get("veto").unwrap_or(&Value::Null),
        "veto",
        bounds::VETO_ENVELOPE,
    )?;
    let receipts = embedded_list(v, "receipts", bounds::RECEIPT_ENVELOPE)?;
    let veto = AuthEnvelope::parse(&veto_bytes, bounds::VETO_BODY, bounds::VETO_ENVELOPE, true)?;
    // Table order: `by` = V's `by`; T not recorded on the branch; then T valid at E.
    if veto.value.get("by").and_then(Value::as_str) != Some(e.by.as_str()) {
        return Err(bad_signature("vetoed: by is not the veto's by").into());
    }
    let peek = AuthEnvelope::parse(
        &t_bytes,
        bounds::TRANSITION_ENVELOPE,
        bounds::TRANSITION_ENVELOPE,
        true,
    )?;
    if s.recorded.contains(&peek.digest) {
        return Err(malformed("the transition is already recorded on this branch").into());
    }
    let t = check_transition(s, &t_bytes, &t_receipts, true, true)?;
    let (latest, undecidable) = check_veto(s, &t, &veto, &receipts, true)?;
    let want = recorded_issued(s.last_issued(), latest);
    if e.issued != want || want > latest.saturating_add(7 * DAY) {
        return Err(malformed("vetoed: issued is not determined").into());
    }
    let mut unknown = super::prescan("vetoed", v);
    unknown.0.extend(t.unknown.0.iter().cloned());
    unknown.check()?;
    if undecidable {
        return Err(Failure::NewerFormat("a signer's key form is unknown".into()).into());
    }
    let mut n = s.clone();
    n.recorded.insert(t.digest.clone());
    for u in &t.units {
        *n.v.entry(u.clone()).or_insert(0) += 1;
    }
    n.suspensions.retain(|sp| sp.transition != t.digest);
    Ok(n)
}

fn final_entry(s: &State, e: &Entry) -> Step<State> {
    unsigned(e)?;
    let v = &e.env.value;
    let act = v
        .get("activation")
        .ok_or_else(|| malformed("final: activation"))?;
    let a_seq = act
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed("final: activation.seq"))?;
    let a_digest = act
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("final: activation.digest"))?;
    let a = s
        .activations
        .iter()
        .find(|a| a.seq == a_seq && a.digest == a_digest)
        .ok_or_else(|| malformed("final: not an activate on this branch"))?;
    if e.by != a.by {
        return Err(bad_signature("final: by is not the activation's by").into());
    }
    if a.final_ {
        return Err(malformed("final: the activation is already final").into());
    }
    if !a.removal_only
        && s.activations
            .iter()
            .any(|b| b.seq < a.seq && !b.removal_only && !b.final_)
    {
        return Err(malformed("final: an earlier activation is not final").into());
    }
    let heads = embedded_list(v, "heads", bounds::HEAD_BODY * 2 + 4_096)?;
    if heads.is_empty() {
        return Err(malformed("a final with no heads").into());
    }
    // Home keys in the state before A: the members that were homes then.
    let before_key = |id: &str| -> Option<Vec<u8>> {
        s.members
            .iter()
            .find(|m| {
                m.request.member_id() == id
                    && m.home != HomeStatus::NotHome
                    && m.granted_seq < a.seq
            })
            .map(|m| m.request.signing.clone())
    };
    let mut by_home: BTreeMap<String, u64> = BTreeMap::new();
    let mut latest = i64::MIN;
    let mut last: Option<String> = None;
    for h in &heads {
        let rh = parse_head(h, true)?;
        let key = before_key(&rh.by)
            .ok_or_else(|| malformed("final: a head by a key that was not a home"))?;
        s.prepared
            .verify_raw(&key, &rh.env.body, &rh.env.signature)
            .map_err(|x| bad_signature(format!("final: head signature: {x}")))?;
        if !s.on_branch(rh.seq, &rh.digest) || rh.seq < a.seq {
            return Err(
                malformed("final: a head doesn't cover the activation on this branch").into(),
            );
        }
        crate::v05::require(
            last.as_ref().is_none_or(|l| l < &rh.by),
            "final: heads not sorted by home or not distinct",
        )
        .map_err(Outcome::from)?;
        last = Some(rh.by.clone());
        by_home.insert(rh.by.clone(), rh.seq);
        latest = latest.max(rh.issued);
    }
    let homes: BTreeSet<String> = by_home.keys().cloned().collect();
    let required: BTreeSet<String> = a
        .witnesses
        .iter()
        .filter(|h| !s.excused.contains(*h))
        .cloned()
        .collect();
    if homes != required {
        return Err(malformed("final: heads are not exactly one per witness").into());
    }
    if e.issued != recorded_issued(s.last_issued(), latest) {
        return Err(malformed("final: issued is not determined").into());
    }
    super::prescan("final", v).check()?;
    let mut n = s.clone();
    make_final(&mut n, a.seq);
    mark_witnessed(&mut n, a.seq);
    // Earlier activations whose witnesses all have a head here covering them.
    let earlier: Vec<(u64, BTreeSet<String>)> = n
        .activations
        .iter()
        .filter(|b| !b.final_ && b.seq < a_seq)
        .map(|b| (b.seq, b.witnesses.clone()))
        .collect();
    for (sq, w) in earlier {
        // Homes this very `final` excuses don't count yet: excusal follows A's finality.
        if w.iter()
            .filter(|h| !s.excused.contains(*h))
            .all(|h| by_home.get(h).is_some_and(|hs| *hs >= sq))
        {
            make_final(&mut n, sq);
            mark_witnessed(&mut n, sq);
        }
    }
    Ok(n)
}

/// An activation made final by a `final` entry's heads was witnessed by homes (§8.6 rule 3).
fn mark_witnessed(n: &mut State, seq: u64) {
    if let Some(a) = n.activations.iter_mut().find(|a| a.seq == seq && a.final_) {
        a.witnessed = true;
    }
}

fn suspend(s: &State, e: &Entry) -> Step<State> {
    let v = &e.env.value;
    let by = s
        .signer_directory()
        .get(&e.by)
        .ok_or_else(|| bad_signature("by is not a controller"))?;
    let primary = e
        .env
        .primary
        .as_ref()
        .ok_or_else(|| bad_signature("suspend is unsigned"))?;
    let mut undecidable = false;
    check_item(
        by,
        &e.env.body,
        primary,
        AuthorityRule::Suspend,
        &mut undecidable,
        &s.prepared,
    )?;
    crate::v05::require(
        e.env.cosignatures.is_empty() && e.env.additions.is_empty(),
        "suspend has one signer",
    )
    .map_err(Outcome::from)?;
    let t_bytes = embedded_bytes(
        v.get("transition").unwrap_or(&Value::Null),
        "transition",
        bounds::TRANSITION_ENVELOPE,
    )?;
    let receipts = embedded_list(v, "receipts", bounds::RECEIPT_ENVELOPE)?;
    let key = v
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("suspend: key"))?
        .to_string();
    // The signer must be a signer of T (badSignature) — read before validity.
    let t_env = AuthEnvelope::parse(
        &t_bytes,
        bounds::TRANSITION_ENVELOPE,
        bounds::TRANSITION_ENVELOPE,
        true,
    )?;
    if !t_env.signer_ids().contains(&e.by) {
        return Err(bad_signature("the suspending key is not a signer of the transition").into());
    }
    // A suspended key may sign transitions and vetoes, never a `suspend` (§8.7).
    let claim = Claim::Controller {
        roles: &[],
        suspended_ok: false,
    };
    if s.adopted() && !s.decides_at(std::slice::from_ref(&e.by), "suspend", e.issued)? {
        return Err(bad_signature("law does not authorize suspension").into());
    }
    if let Err(n) = s.current_principal(&e.by, claim, e.issued) {
        return Err(bad_signature(format!("the suspending key is not current: {n:?}")).into());
    }
    let t = check_transition(s, &t_bytes, &receipts, true, true)?;
    if s.recorded.contains(&t.digest) {
        return Err(malformed("suspend: the transition is recorded").into());
    }
    let removes = t
        .change
        .get("keyring")
        .and_then(Value::as_object)
        .is_some_and(|kc| {
            kc.get("remove")
                .and_then(Value::as_array)
                .is_some_and(|l| l.iter().any(|x| x.as_str() == Some(key.as_str())))
                || kc.get("update").and_then(Value::as_array).is_some_and(|l| {
                    l.iter()
                        .filter_map(|x| Controller::parse(x.clone(), "u").ok())
                        .any(|c| {
                            c.id() == key
                                && s.keyring
                                    .controllers
                                    .get(&key)
                                    .is_some_and(|o| o.roles().iter().any(|r| !c.has(r)))
                        })
                })
                || kc.get("keep").and_then(Value::as_array).is_some_and(|l| {
                    !l.iter().any(|x| x.as_str() == Some(key.as_str()))
                        && s.keyring
                            .controllers
                            .get(&key)
                            .is_some_and(|c| !c.has(&Role::Recover))
                })
        });
    if !removes {
        return Err(malformed("suspend: the transition doesn't remove or demote the key").into());
    }
    apply_delta(s, &t, e.seq).map_err(Outcome::from)?;
    let unit = s.unit(&e.by).unwrap_or_default();
    if s.suspensions
        .iter()
        .any(|sp| sp.unit == unit && e.issued <= sp.ends_ms())
    {
        return Err(malformed("suspend: the unit already has a suspension outstanding").into());
    }
    let mut unknown = super::prescan("suspend", v);
    unknown.0.extend(t.unknown.0.iter().cloned());
    unknown.check()?;
    if undecidable {
        return Err(Failure::NewerFormat("a signer's key form is unknown".into()).into());
    }
    let mut n = s.clone();
    charge_rate(&mut n, e, None)?;
    n.suspensions.push(Suspension {
        key,
        unit,
        transition: t.digest.clone(),
        t_bytes,
        receipts,
        due_ms: t.due_ms,
    });
    Ok(n)
}

fn vault_entry(s: &State, e: &Entry, asked: Asked) -> Step<State> {
    let v = &e.env.value;
    let primary = e
        .env
        .primary
        .as_ref()
        .ok_or_else(|| bad_signature("vault is unsigned"))?;
    // In a library from before 1.0 one key does it, and nobody asked what else is signed.
    let signers = if s.is_v1() { e.env.signer_ids() } else { vec![e.by.clone()] };
    let mut undecidable = false;
    for item in std::iter::once(primary).chain(e.env.cosignatures.iter().filter(|_| s.is_v1())) {
        let c = s
            .signer_directory()
            .get(&item.signer)
            .ok_or_else(|| bad_signature("a signer is not a controller"))?;
        check_item(
            c,
            &e.env.body,
            item,
            AuthorityRule::KeyringEntry,
            &mut undecidable,
            &s.prepared,
        )?;
    }
    if s.is_v1() {
        // The law alone says who may, however late the key came. Whoever makes a vault opens every
        // key sealed to it, so as with an epoch's key one of the signers may read alone.
        s.check_immediate_votes("vault", &signers, asked)?;
        if !signers.iter().any(|id| s.controller_may_read(id, asked)) {
            return Err(bad_signature("a vault is made only by who may read with it").into());
        }
        crate::v05::require(s.retiring.is_some(), "vault: no key that opens the vault is out")?;
    } else {
        let claim = Claim::Controller {
            roles: if s.adopted() {
                &[]
            } else {
                &[Role::Control, Role::Recover]
            },
            suspended_ok: false,
        };
        let ok = (!s.adopted() || s.decides_at(&signers, "vault", asked)?)
            && s.current_principal(&e.by, claim, e.issued).is_ok()
            && s.retiring
                .as_ref()
                .is_some_and(|r| r.current_at_anchor.contains(&e.by));
        if !ok {
            return Err(bad_signature("vault: the signer may not rotate the vault now").into());
        }
    }
    check_fields(s, "vault", v)?;
    let slots = v
        .get("slots")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("vault: slots"))?;
    if !slots.iter().any(|sl| Keyring::slot_ids(sl).iter().any(|id| signers.contains(id))) {
        return Err(malformed("vault: no slot names a signer").into());
    }
    let Some(previous) = v.get("previousVault") else {
        return Err(malformed("vault: previousVault missing").into());
    };
    let mut unknown = crate::v05::Unknown::default();
    previous_vault_shape(previous, &mut unknown)?;
    let mut raw = s.keyring.raw.clone();
    if let Some(m) = raw.as_object_mut() {
        m.insert(
            "vault".into(),
            v.get("vault").cloned().unwrap_or(Value::Null),
        );
        m.insert("slots".into(), Value::Array(slots.clone()));
    }
    let mut n = s.clone();
    n.keyring = Keyring::parse_kept(raw, 1, s.is_v1())?;
    check_keyring_keys(s, &n.keyring)?;
    crate::v05::require(
        !s.is_v1() || n.keyring.vault != s.keyring.vault,
        "vault: the vault there is already",
    )?;
    n.retiring = None;
    charge_rate(&mut n, e, None)?;
    // Unknown content in `previousVault`, the new vault or slots (§2.3), as for a `keyring`
    // entry. A 1.0 library's marker says which fields there are.
    unknown.0.extend(n.keyring.unknown.0.iter().cloned());
    crate::v05::require(!s.is_v1() || unknown.is_empty(), "vault: unexpected field")?;
    unknown.check()?;
    record_points(&mut n);
    Ok(n)
}

/// The charged signer of an immediate entry (§13.1).
fn charged(s: &State, by: &str) -> String {
    let mut c = by.to_string();
    let mut guard = 0;
    while let Some(p) = s.meta.get(&c).and_then(|m| m.planter.clone()) {
        c = p;
        guard += 1;
        if guard > 64 {
            break;
        }
    }
    c
}

/// `eighths`: how much of the library's own limit may be used with this entry in it. None for one
/// that counts for its signer alone.
fn charge_rate(n: &mut State, e: &Entry, eighths: Option<u64>) -> Result<()> {
    let item = check_rate(n, e, eighths)?;
    record_rate(n, item);
    Ok(())
}

/// The limit of what a member signs for itself, whatever the law lets it do. Every reader keeps
/// such an entry for good, so in a 1.0 library it is a few a day, in a small part of the
/// library's day.
fn check_own_rate(s: &State, e: &Entry) -> Result<RateItem> {
    if !s.is_v1() {
        return check_rate(s, e, None);
    }
    let mut item = check_rate(s, e, Some(super::law::OWN_SESSIONS))?;
    item.own = true;
    let today = |r: &&RateItem| r.own && r.issued > e.issued.saturating_sub(DAY) && r.charged == item.charged;
    crate::v05::require(
        s.rate.iter().filter(today).count() < super::law::OWN_SESSIONS_A_DAY,
        "rate: a member ends its own sessions twice a day",
    )?;
    Ok(item)
}

fn check_rate(s: &State, e: &Entry, eighths: Option<u64>) -> Result<RateItem> {
    let who = charged(s, &e.by);
    let from = e.issued.saturating_sub(DAY);
    let window: Vec<&RateItem> = s
        .rate
        .iter()
        .filter(|r| r.issued > from && r.issued <= e.issued)
        .collect();
    let signer_entries = window.iter().filter(|r| r.charged == who).count() + 1;
    let signer_bytes: usize = window
        .iter()
        .filter(|r| r.charged == who)
        .map(|r| r.size)
        .sum::<usize>()
        + e.size;
    let p = &s.keyring.policy;
    crate::v05::require(
        signer_entries as u64 <= p.rate_signer().entries()
            && signer_bytes as u64 <= p.rate_signer().bytes(),
        "rate: the signer's limit is exceeded",
    )?;
    if let Some(eighths) = eighths {
        let acc_entries = window.iter().filter(|r| r.account).count() + 1;
        let acc_bytes: usize = window
            .iter()
            .filter(|r| r.account)
            .map(|r| r.size)
            .sum::<usize>()
            + e.size;
        crate::v05::require(
            acc_entries as u64 <= p.rate_account().entries() * eighths / 8
                && acc_bytes as u64 <= p.rate_account().bytes() * eighths / 8,
            "rate: the account's limit is exceeded",
        )?;
    }
    Ok(RateItem {
        issued: e.issued,
        charged: who,
        size: e.size,
        account: eighths.is_some(),
        own: false,
    })
}

impl State {
    /// What one key may sign in a day.
    pub(crate) fn signer_day(&self) -> crate::v05::descriptor::RateLimit {
        self.keyring.policy.rate_signer()
    }

    /// The most bytes an entry of `by` issued at `issued` may have for the day to stay within
    /// `eighths` of the limits [`check_rate`] holds it to. None when they have no room for
    /// one more entry.
    pub(crate) fn room_today(&self, by: &str, issued: i64, account: bool, eighths: u64) -> u64 {
        let who = charged(self, by);
        let from = issued.saturating_sub(DAY);
        let room = |limit: crate::v05::descriptor::RateLimit, counts: &dyn Fn(&RateItem) -> bool| {
            let (mut entries, mut bytes) = (1_u64, 0_u64);
            for item in &self.rate {
                if item.issued > from && item.issued <= issued && counts(item) {
                    entries += 1;
                    bytes += item.size as u64;
                }
            }
            if entries > limit.entries() * eighths / 8 {
                return 0;
            }
            (limit.bytes() * eighths / 8).saturating_sub(bytes)
        };
        let policy = &self.keyring.policy;
        let signer = room(policy.rate_signer(), &|item| item.charged == who);
        if !account {
            return signer;
        }
        signer.min(room(policy.rate_account(), &|item| item.account))
    }
}

fn record_rate(n: &mut State, item: RateItem) {
    let cutoff = item.issued.saturating_sub(DAY);
    n.rate.push(item);
    n.rate.retain(|r| r.issued > cutoff);
}

fn limited_rule_error(error: Outcome) -> Outcome {
    match error {
        Outcome::Fail(Failure::NewerFormat(reason)) => malformed(reason).into(),
        other => other,
    }
}

fn linear_immediate(kind: &str) -> bool {
    matches!(
        kind,
        "grant" | "renew" | "widen" | "revoke" | "endSessions" | "rekey"
    )
}

enum Immediate<'a> {
    Update(ImmediateChange<'a>, RateItem),
    Folded(Box<State>),
}

enum ImmediateChange<'a> {
    Grant(Box<MemberRecord>),
    Renew(Renew, Option<super::law::Via>),
    Widen(usize, Widen, BTreeSet<(String, u64)>),
    Revoke(usize, Revoke),
    EndSessions(String),
    Rekey(&'a [Value]),
}

impl ImmediateChange<'_> {
    fn added(&self) -> Option<&MemberRecord> {
        match self {
            Self::Grant(member) => Some(member),
            _ => None,
        }
    }

    fn revoked(&self, s: &State) -> Option<&str> {
        match self {
            Self::Revoke(index, revoke) if s.members[*index].revoked_seq.is_none() => {
                Some(&revoke.member)
            }
            _ => None,
        }
    }

    fn commit(self, n: &mut State, seq: u64) {
        match self {
            Self::Grant(member) => {
                for point in [&member.request.signing, &member.request.agreement] {
                    n.points.insert(point.clone());
                    n.points.insert(key_id(point).into_bytes());
                }
                n.members.push(*member);
            }
            Self::Renew(renew, via) => {
                if let Some(m) = n
                    .members
                    .iter_mut()
                    .find(|m| m.request.member_id() == renew.member)
                {
                    m.via = via;
                    if let Some(expires) = renew.expires_ms {
                        m.expires_ms = Some(expires);
                        m.renewals.push((seq, expires));
                    }
                    for share in &renew.shares {
                        if share.recipients.contains(&renew.member) {
                            m.sealed.insert((share.namespace.clone(), share.epoch));
                        }
                    }
                }
            }
            Self::Widen(index, widen, sealed) => n.members[index].widen(seq, widen.records, sealed),
            Self::Revoke(index, revoke) => {
                n.members[index].revoked_seq = Some(seq);
                for ep in &revoke.epochs {
                    n.epochs.insert(ep.namespace.clone(), ep.epoch);
                    for m in &mut n.members {
                        if ep.recipients.contains(&m.request.member_id()) {
                            m.sealed.insert((ep.namespace.clone(), ep.epoch));
                        }
                    }
                }
            }
            Self::EndSessions(member) => {
                if let Some(m) = n
                    .members
                    .iter_mut()
                    .find(|m| m.request.member_id() == member)
                {
                    m.end_sessions.push(seq);
                }
            }
            Self::Rekey(epochs) => {
                for ep in epochs {
                    if let (Some(ns), Some(no)) = (
                        ep.get("namespace").and_then(Value::as_str),
                        ep.get("epoch").and_then(Value::as_u64),
                    ) {
                        n.epochs.insert(ns.to_string(), no);
                        if let Some(seals) = ep.get("seals").and_then(Value::as_object) {
                            for m in &mut n.members {
                                if seals.contains_key(&m.request.member_id()) {
                                    m.sealed.insert((ns.to_string(), no));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn prepare_immediate<'a>(s: &State, e: &'a Entry, asked: Asked) -> Step<Immediate<'a>> {
    let limited_rule = linear_immediate(&e.kind)
        && (s.immediate_signature_rule(&e.kind) == AuthorityRule::Single
            || (e.kind == "endSessions" && !s.controller_in_law(&e.by)));
    let result = immediate(s, e, asked);
    if limited_rule {
        result.map_err(limited_rule_error)
    } else {
        result
    }
}

/// Immediate entries (§8.4) and unknown kinds.
fn immediate<'a>(s: &State, e: &'a Entry, asked: Asked) -> Step<Immediate<'a>> {
    let v = &e.env.value;
    let mut undecidable = false;
    if matches!(e.kind.as_str(), "rekey" | "revoke" | "namespace.add" | "namespace.add.v2") {
        crate::v05::members::check_introduced(s.is_v1(), &v["epochs"])?;
    }
    let primary = e
        .env
        .primary
        .as_ref()
        .ok_or_else(|| bad_signature("unsigned entry"))?;
    // endSessions by the member itself (member rule). A `by` that names a member must be a
    // current principal (§8.5): an expired, provisional or revoked member's `endSessions` is
    // `badSignature`, before its content is looked at.
    if e.kind == "endSessions" && !s.controller_in_law(&e.by) {
        let m = match s.current_principal(&e.by, Claim::Member, e.issued) {
            Ok(Principal::Member(m)) => Some(m),
            Ok(_) => None,
            Err(NotCurrent::Absent) => None,
            Err(n) => return Err(n.failure().into()),
        };
        if let Some(m) = m {
            crate::v05::require(
                e.env.cosignatures.is_empty() && primary.assertion.is_none(),
                "member rule: raw, one signer",
            )
            .map_err(|_| bad_signature("member rule"))?;
            s.prepared
                .verify_raw(&m.request.signing, &e.env.body, &primary.signature)
                .map_err(|x| bad_signature(x.to_string()))?;
            check_fields(s, "endSessions", v)?;
            let (_, mut o) = AuthorityHeader::split(v.clone())?;
            let member = o.key_id("member")?;
            crate::v05::require(
                member == e.by,
                "member rule: endSessions names another member",
            )
            .map_err(Outcome::from)?;
            let rate = check_own_rate(s, e)?;
            return Ok(Immediate::Update(
                ImmediateChange::EndSessions(member),
                rate,
            ));
        }
    }
    let by = s
        .signer_directory()
        .get(&e.by)
        .ok_or_else(|| bad_signature("unknown signer"))?;
    let rule_for_sig = s.immediate_signature_rule(&e.kind);
    check_item(
        by,
        &e.env.body,
        primary,
        rule_for_sig,
        &mut undecidable,
        &s.prepared,
    )?;
    for c in &e.env.cosignatures {
        let k = s
            .signer_directory()
            .get(&c.signer)
            .ok_or_else(|| bad_signature("foreign cosigner"))?;
        check_item(
            k,
            &e.env.body,
            c,
            rule_for_sig,
            &mut undecidable,
            &s.prepared,
        )?;
    }
    let signers = e.env.signer_ids();
    for id in &signers {
        if s.controller_provisional(id).is_some() || s.suspended(id, e.issued) {
            return Err(bad_signature("a signer is provisional or suspended").into());
        }
    }
    if e.kind == CombinedLibrary::KIND {
        s.check_combined_signers(&signers, asked)?;
    } else if e.kind != "keyring" || s.adopted() {
        let act = match e.kind.as_str() {
            "renew" => s.renew_act(v.get("expires").is_some(), &signers, asked)?,
            kind if KINDS.contains(&kind) => kind,
            kind => &later_act(s, kind),
        };
        s.check_immediate_votes(act, &signers, asked)?;
    }
    // Whoever makes an epoch knows its key, so one of its signers may read alone. Two who read
    // only together make none: the device that made the key would read without the other. A key
    // that alone changes the law counts, though a change of law may have to wait.
    if s.is_v1()
        && matches!(e.kind.as_str(), "rekey" | "namespace.add")
        && !signers.iter().any(|id| s.controller_may_read(id, asked))
    {
        return Err(bad_signature("a key is made only by who may read with it").into());
    }
    let (change, rate) = match e.kind.as_str() {
        "grant" => {
            let mut unknown = super::prescan("grant", v);
            unknown.check()?;
            let (_, fields) = AuthorityHeader::split(v.clone())?;
            let ctx = GrantContext {
                account: &s.account,
                issued_ms: e.issued,
                namespaces: &s.namespaces,
                known_keys: &s.points,
                epochs: Some(&s.epochs),
                complete: true,
            };
            let g = Grant::parse_recorded(fields, ctx, s.is_v1())?;
            unknown.0.extend(g.unknown.0.iter().cloned());
            unknown.check()?;
            if g.terms.serves_home() || g.terms.import() {
                return Err(malformed("a home or import grant is a transition").into());
            }
            let via = s.check_admission("grant", &signers, e.issued, &g.terms, None)?;
            let rate = check_rate(s, e, Some(8))?;
            let mut member = member_record(g.request, g.terms, e.seq, false);
            member.provisional = None;
            member.via = via;
            let id = member.request.member_id();
            for sh in &g.shares {
                if sh.recipients.contains(&id) {
                    member.sealed.insert((sh.namespace.clone(), sh.epoch));
                }
            }
            (ImmediateChange::Grant(Box::new(member)), rate)
        }
        "renew" => {
            check_fields(s, "renew", v)?;
            let (_, fields) = AuthorityHeader::split(v.clone())?;
            let member = fields_member(v)?;
            let m = s.members.iter().find(|m| m.request.member_id() == member);
            let current = m.is_some_and(|m| {
                m.revoked_seq.is_none()
                    && m.provisional.is_none()
                    && s.member_granted_at(&member, false, e.issued)
            });
            crate::v05::require(
                m.is_none() || s.member_granted_at(&member, false, e.issued) || !s.adopted(),
                "renew: law does not grant membership",
            )?;
            if m.is_some_and(|m| m.home != HomeStatus::NotHome) {
                return Err(malformed("renewing a home is a transition").into());
            }
            let r = Renew::parse(fields, e.issued, current, m.and_then(|m| m.expires_ms))?;
            let m = m.ok_or_else(|| malformed("renew of an unknown member"))?;
            let mut seen = BTreeSet::new();
            for share in &r.shares {
                share.check_share(&r.member, &m.terms, Some(&s.epochs))?;
                if r.expires_ms.is_none() {
                    let key = (share.namespace.clone(), share.epoch);
                    // In a 1.0 library a second share repairs a wrong one: `check` tells them apart.
                    crate::v05::require(
                        s.is_v1() || !m.sealed.contains(&key),
                        "renew: a share for an epoch the member already has",
                    )?;
                    crate::v05::require(seen.insert(key), "renew: one share per epoch")?;
                }
            }
            let act = s.renew_act(r.expires_ms.is_some(), &signers, asked)?;
            // Shares are sealed by who has the key, to who may read with it.
            if act == "rekey" || (s.is_v1() && r.expires_ms.is_none()) {
                let alone = |id: &String| s.permits_by_keys(std::slice::from_ref(id), "read", asked);
                if s.is_v1() && !signers.iter().any(alone) {
                    return Err(bad_signature(
                        "renew: an owner alone seals only what both may read",
                    )
                    .into());
                }
                crate::v05::require(
                    s.permits_by_keys(&signers, "read", asked)
                        && r.shares.iter().all(|share| {
                            s.law_allows_records_at(
                                &r.member,
                                &share.namespace,
                                Access::Read,
                                e.issued,
                            )
                        }),
                    "renew: an owner alone seals only what both may read",
                )?;
            }
            // Shares change neither what the member may do nor until when, so nobody needs to have
            // let it in to send them.
            let via = if s.is_v1() && r.expires_ms.is_none() {
                m.via.clone()
            } else {
                s.check_extension(act, &signers, e.issued, m, r.expires_ms, &[], None)?
            };
            let share = if s.is_v1() { super::law::RENEW } else { 8 };
            (ImmediateChange::Renew(r, via), check_rate(s, e, Some(share))?)
        }
        "widen" => {
            super::prescan("widen", v).check()?;
            let (_, fields) = AuthorityHeader::split(v.clone())?;
            let w = Widen::parse(fields)?;
            let (index, seen) = s.widened(e.issued, &w, true)?;
            let m = &s.members[index];
            s.check_extension("widen", &signers, e.issued, m, None, &w.records, None)?;
            (
                ImmediateChange::Widen(index, w, seen),
                check_rate(s, e, None)?,
            )
        }
        "revoke" => {
            super::prescan("revoke", v).check()?;
            let (_, fields) = AuthorityHeader::split(v.clone())?;
            let r = Revoke::parse(fields)?;
            // §8.3: while the vault is retiring hosts MUST NOT introduce epochs; a `revoke`
            // MAY carry empty `epochs`. A new epoch would be readable by the removed key.
            crate::v05::require(
                s.retiring.is_none() || r.epochs.is_empty(),
                "revoke: no epoch may be introduced while the vault is retiring",
            )
            .map_err(Outcome::from)?;
            let m = s
                .members
                .iter()
                .find(|m| m.request.member_id() == r.member && m.revoked_seq.is_none());
            let Some(m) = m else {
                return Err(malformed("revoke of a member that isn't current").into());
            };
            if m.home != HomeStatus::NotHome {
                return Err(malformed("revoking a home is a transition").into());
            }
            // §9.5: `epochs` introduces a new epoch in every namespace the member could read
            // (empty if none); while the vault is retiring none may be introduced (§8.3).
            if s.retiring.is_none() {
                let have: BTreeSet<&str> = r.epochs.iter().map(|e| e.namespace.as_str()).collect();
                let covered = m
                    .terms
                    .records()
                    .unwrap_or_default()
                    .iter()
                    .all(|e| have.contains(e.namespace.as_str()));
                crate::v05::require(
                    covered,
                    "revoke: a new epoch in every namespace the member could read",
                )
                .map_err(Outcome::from)?;
            }
            // The epochs a revoke introduces are checked like a `rekey`'s (consecutive, one per
            // declared namespace) and folded into `epochs`, so a later `rekey` and the grant
            // share-completeness check see them.
            let mut seen = BTreeSet::new();
            for ep in &r.epochs {
                crate::v05::require(
                    seen.insert(ep.namespace.clone()),
                    "revoke: at most one epoch per namespace",
                )
                .map_err(Outcome::from)?;
                let cur = s
                    .epochs
                    .get(&ep.namespace)
                    .copied()
                    .ok_or_else(|| malformed("revoke: undeclared namespace"))?;
                crate::v05::require(
                    cur.checked_add(1) == Some(ep.epoch),
                    "revoke: epochs are consecutive",
                )
                .map_err(Outcome::from)?;
            }
            let rate = check_rate(s, e, None)?;
            // The legacy fold checks the current record and updates the first match.
            let index = s
                .members
                .iter()
                .position(|m| m.request.member_id() == r.member)
                .ok_or_else(|| malformed("revoke of a member that isn't current"))?;
            (ImmediateChange::Revoke(index, r), rate)
        }
        "endSessions" => {
            check_fields(s, "endSessions", v)?;
            let member = fields_member(v)?;
            crate::v05::require(
                s.members
                    .iter()
                    .any(|m| m.request.member_id() == member && m.revoked_seq.is_none()),
                "endSessions of a member that isn't current",
            )
            .map_err(Outcome::from)?;
            (
                ImmediateChange::EndSessions(member),
                check_rate(s, e, None)?,
            )
        }
        "rekey" => {
            if s.is_v1() {
                let (_, mut fields) = AuthorityHeader::split(v.clone())?;
                let mut unknown = crate::v05::Unknown::default();
                let made = parse_epochs(fields.array("epochs")?, "epochs", &mut unknown)?;
                crate::v05::require(unknown.is_empty(), "rekey: unexpected field in epochs")?;
                fields.finish_closed()?;
                // As for a section that is added later: nobody else is in yet.
                let vault = crate::v05::vault::VaultPublic::from_pair(&s.keyring.vault).id();
                crate::v05::require(
                    e.seq != 2
                        || made.iter().all(|e| e.recipients.len() == 1 && e.recipients.contains(&vault)),
                    "rekey: the first epochs are sealed to the vault alone",
                )?;
            }
            let epochs = v
                .get("epochs")
                .and_then(Value::as_array)
                .ok_or_else(|| malformed("rekey: epochs"))?;
            crate::v05::require(!epochs.is_empty(), "rekey: epochs must not be empty")
                .map_err(Outcome::from)?;
            // §8.3: no epoch while the vault is retiring.
            crate::v05::require(
                s.retiring.is_none(),
                "rekey: no epoch may be introduced while the vault is retiring",
            )
            .map_err(Outcome::from)?;
            let mut seen = BTreeSet::new();
            for ep in epochs {
                let ns = ep
                    .get("namespace")
                    .and_then(Value::as_str)
                    .ok_or_else(|| malformed("rekey: namespace"))?;
                let no = ep
                    .get("epoch")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| malformed("rekey: epoch"))?;
                crate::v05::require(
                    seen.insert(ns.to_string()),
                    "rekey: at most one epoch per namespace",
                )
                .map_err(Outcome::from)?;
                let cur = s
                    .epochs
                    .get(ns)
                    .copied()
                    .ok_or_else(|| malformed("rekey: undeclared namespace"))?;
                crate::v05::require(no == cur + 1, "rekey: epochs are consecutive")
                    .map_err(Outcome::from)?;
            }
            if e.seq == 2 && !s.namespaces.is_empty() {
                crate::v05::require(
                    seen.len() == s.namespaces.len(),
                    "seq 2 must introduce epoch 1 in every namespace",
                )
                .map_err(Outcome::from)?;
            }
            (ImmediateChange::Rekey(epochs), check_rate(s, e, None)?)
        }
        _ => {
            return other_immediate(s, e, &signers, undecidable)
                .map(|n| Immediate::Folded(Box::new(n)))
        }
    };
    check_immediate_tail(s, e, undecidable)?;
    Ok(Immediate::Update(change, rate))
}

/// The fields of a kind this reader knows. A 1.0 library's marker says which it has; in an
/// earlier library another one asks for a newer reader.
fn check_fields(s: &State, kind: &str, v: &Value) -> Result<()> {
    if s.is_v1() {
        let unknown = crate::v05::prescan::entry_fields(kind, v);
        return crate::v05::require(unknown.is_empty(), &format!("{kind}: unexpected field"));
    }
    super::prescan(kind, v).check()
}

pub(super) fn other_immediate(s: &State, e: &Entry, signers: &[String], mut undecidable: bool) -> Step<State> {
    let v = &e.env.value;
    let mut n = s.clone();
    match e.kind.as_str() {
        CombinedLibrary::KIND => {
            crate::v05::require(
                s.combined_into.is_none(),
                "the library already has a successor",
            )?;
            // From here its homes take no more records, which nobody could undo while the close waits.
            crate::v05::require(
                !s.is_v1() || s.law_in_force().amend_delay == 0,
                "a library whose changes wait names no successor",
            )?;
            let (_, mut fields) = AuthorityHeader::split(v.clone())?;
            let into = AccountId::parse(&fields.string("into")?)?;
            let address = fields.string("address")?;
            let (at, at_ms) = fields.date("at")?;
            let label = fields.opt_string("label")?;
            fields.finish_closed()?;
            CombinedLibrary::check_recorded_address(&address, s.is_v1())?;
            CombinedLibrary::check_label(label.as_deref(), s.is_v1())?;
            crate::v05::require(
                &into != s.account(),
                "the successor must be another library",
            )?;
            crate::v05::require(at_ms == e.issued, "the successor time must match issued")?;
            charge_rate(&mut n, e, (!s.is_v1()).then_some(8))?;
            n.combined_into = Some(CombinedLibrary {
                into,
                address,
                at,
                label,
            });
        }
        "member.link" => {
            let (_, fields) = AuthorityHeader::split(v.clone())?;
            charge_rate(&mut n, e, None)?;
            n.link_member(link_proof(fields)?, e.seq, e.issued)?;
        }
        "kind.update" => {
            let (_, fields) = AuthorityHeader::split(v.clone())?;
            let (namespace, kind, next) = s.check_kind_update(fields)?;
            // An added kind had no document before this entry: records citing earlier
            // authority find none.
            let previous = match s.kinds(&namespace).and_then(|k| k.get(&kind.name)) {
                Some(p) => Some(Kinds::parse(vec![p.document.clone()])?),
                None => None,
            };
            charge_rate(&mut n, e, None)?;
            n.kind_history
                .entry(namespace.clone())
                .or_default()
                .entry(kind.name)
                .or_default()
                .push((e.seq, previous));
            n.kinds.insert(namespace, Arc::new(next));
        }
        "namespace.add" | "namespace.add.v2" => {
            let (_, fields) = AuthorityHeader::split(v.clone())?;
            let added = s.check_namespace_add(fields, e.kind == "namespace.add.v2", e.issued)?;
            charge_rate(&mut n, e, None)?;
            for AddedNamespace {
                name: namespace,
                kinds,
                grants,
            } in added
            {
                for member in &mut n.members {
                    if let Some(access) = grants.get(&member.request.member_id()) {
                        member.terms.add_namespace(RecordsEntry {
                            namespace: namespace.clone(),
                            access: *access,
                            kinds: None,
                        });
                        member.sealed.insert((namespace.clone(), 1));
                    }
                }
                n.epochs.insert(namespace.clone(), 1);
                if let Some(kinds) = kinds {
                    n.kinds.insert(namespace.clone(), kinds);
                }
                n.namespaces.push(namespace);
            }
            n.namespaces.sort();
        }
        "keyring" => keyring_entry(s, &mut n, e, signers, &mut undecidable)?,
        other => {
            // Unknown kind: control rule passed; now its content is unknown.
            return Err(Failure::NewerFormat(format!("unknown kind {other}")).into());
        }
    }
    check_immediate_tail(s, e, undecidable)?;
    Ok(n)
}

fn check_immediate_tail(s: &State, e: &Entry, undecidable: bool) -> Step<()> {
    if !s.namespaces.is_empty() && e.seq == 2 && e.kind != "rekey" {
        return Err(malformed("seq 2 must be a rekey when the account declares namespaces").into());
    }
    if undecidable {
        return Err(Failure::NewerFormat("a signer's key form is unknown".into()).into());
    }
    Ok(())
}

fn link_proof(mut fields: Obj) -> Result<Value> {
    let proof = fields.value("proof")?;
    fields.finish_closed()?;
    Ok(proof)
}

fn fields_member(v: &Value) -> Result<String> {
    v.get("member")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| malformed("member"))
}

fn keyring_entry(
    s: &State,
    n: &mut State,
    e: &Entry,
    signers: &[String],
    undecidable: &mut bool,
) -> Step<()> {
    let v = &e.env.value;
    let new_raw = v
        .get("keyring")
        .cloned()
        .ok_or_else(|| malformed("keyring: keyring"))?;
    let old = &s.keyring;
    let new = Keyring::parse_kept(new_raw, 0, s.is_v1())?;
    check_keyring_keys(s, &new)?;
    let mut unknown = new.unknown.clone();
    unknown.0.extend(super::prescan("keyring", v).0);
    let by = &e.by;
    // Added, removed and changed controllers.
    for id in old.controllers.keys() {
        if !new.controllers.contains_key(id) {
            return Err(malformed("keyring: a removal is a transition").into());
        }
    }
    let added: Vec<&Controller> = new
        .controllers
        .iter()
        .filter(|(id, _)| !old.controllers.contains_key(*id))
        .map(|(_, c)| c)
        .collect();
    crate::v05::require(
        added.len() <= 4,
        "keyring: at most four controllers per entry",
    )
    .map_err(Outcome::from)?;
    for c in &added {
        crate::v05::require(
            c.roles() == [Role::Approve] || c.roles() == [Role::Sign],
            "keyring: only approve or sign controllers are added at once",
        )
        .map_err(Outcome::from)?;
    }
    for (id, nc) in &new.controllers {
        let Some(oc) = old.controllers.get(id) else {
            continue;
        };
        if nc == oc {
            continue;
        }
        let same_but_label = nc.key() == oc.key()
            && nc.roles() == oc.roles()
            && nc.verification() == oc.verification()
            && nc.holder() == oc.holder()
            && nc.audiences() == oc.audiences();
        if same_but_label {
            continue;
        }
        // Tightening the signer's own authentication.
        let own = id == by;
        let tighten = own
            && nc.roles() == oc.roles()
            && nc.holder() == oc.holder()
            && nc.audiences() == oc.audiences()
            && nc.key().signing() == oc.key().signing()
            && (nc.verification() || !oc.verification())
            && match (nc.key().webauthn(), oc.key().webauthn()) {
                (Some(nw), Some(ow)) => {
                    nw.rp() == ow.rp()
                        && nw.credential() == ow.credential()
                        && nw.origins().iter().all(|x| ow.origins().contains(x))
                        && match (nw.authority_origins(), ow.authority_origins()) {
                            (Some(na), Some(oa)) => na.iter().all(|x| oa.contains(x)),
                            (None, None) => true,
                            _ => false,
                        }
                }
                (None, None) => nc.key() == oc.key(),
                _ => false,
            };
        if !tighten {
            return Err(malformed("keyring: this change of a controller is a transition").into());
        }
    }
    for (f, a, b) in [
        ("threshold", old.threshold, new.threshold),
        (
            "recoverThreshold",
            old.recover_threshold,
            new.recover_threshold,
        ),
        ("addThreshold", old.add_threshold, new.add_threshold),
    ] {
        crate::v05::require(a == b, &format!("keyring: changing {f} is a transition"))
            .map_err(Outcome::from)?;
    }
    crate::v05::require(
        old.holders == new.holders,
        "keyring: changing countBy is a transition",
    )
    .map_err(Outcome::from)?;
    crate::v05::require(
        old.vault == new.vault,
        "keyring: changing the vault is a transition",
    )
    .map_err(Outcome::from)?;
    // Policy: lowering only.
    let op = old
        .raw
        .get("policy")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let np = new
        .raw
        .get("policy")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for (f, nv) in &np {
        if op.get(f) != Some(nv) && !policy_tightens(&old.policy, f, nv) {
            return Err(malformed(format!(
                "keyring: changing policy.{f} this way is a transition"
            ))
            .into());
        }
    }
    for f in op.keys() {
        crate::v05::require(
            np.contains_key(f),
            "keyring: removing a policy field is a transition",
        )
        .map_err(Outcome::from)?;
    }
    // Slots: every existing slot stays; new ones only for added or existing non-sign keys.
    let mut old_keys: Vec<Vec<u8>> = old.slots.iter().map(Keyring::slot_key).collect();
    let mut new_slots = Vec::new();
    for sl in &new.slots {
        let key = Keyring::slot_key(sl);
        if let Some(i) = old_keys.iter().position(|k| k == &key) {
            old_keys.remove(i);
        } else {
            new_slots.push(sl);
        }
    }
    crate::v05::require(
        old_keys.is_empty(),
        "keyring: deleting or changing a slot is a transition",
    )
    .map_err(Outcome::from)?;
    let controllers_changed = new.controllers.len() != old.controllers.len()
        || new
            .controllers
            .iter()
            .any(|(id, c)| old.controllers.get(id) != Some(c));
    let policy_changed = op != np;
    let self_slot = !controllers_changed
        && !policy_changed
        && !new_slots.is_empty()
        && new_slots
            .iter()
            .all(|sl| Keyring::slot_ids(sl) == [by.clone()])
        && signers.len() == 1
        && old.controllers.get(by).is_some_and(|c| !c.has(&Role::Sign));
    if !self_slot && !s.adopted() {
        let control = units(old, signers, &Role::Control);
        let ok = signers
            .iter()
            .all(|id| old.controllers[id].has(&Role::Control))
            && control.len() as u64 >= old.add_threshold;
        if !ok {
            return Err(bad_signature("keyring: addThreshold control units are needed").into());
        }
        if !e.env.cosignatures.is_empty()
            || e.env
                .primary
                .as_ref()
                .is_some_and(|p| p.assertion.is_some())
        {
            // UV is enforced by the KeyringEntry rule on every signature.
        }
    }
    // Possession by every added controller.
    for c in &added {
        let item = e
            .env
            .additions
            .iter()
            .find(|a| a.signer == c.id())
            .ok_or_else(|| bad_signature("keyring: possession proof missing"))?;
        check_item(
            c,
            &e.env.body,
            item,
            AuthorityRule::Possession,
            undecidable,
            &s.prepared,
        )?;
    }
    crate::v05::require(
        s.is_v1() || new.controllers.len() <= 56,
        "keyring: more than 56 controllers",
    )
    .map_err(Outcome::from)?;
    crate::v05::require(
        s.is_v1() || new.slots.len() <= 224,
        "keyring: more than 224 slots",
    )
    .map_err(Outcome::from)?;
    unknown.check()?;
    // Rate, charged to the adder for planted keys. In 1.0 it brings no keys, and counts for its
    // signer alone, as every entry that is neither of the law nor a `renew`.
    charge_rate(n, e, (!s.is_v1()).then_some(8))?;
    let who = charged(s, by);
    for c in &added {
        n.meta.insert(
            c.id(),
            CtrlMeta {
                added_seq: e.seq,
                planter: Some(who.clone()),
                provisional: None,
            },
        );
        n.points.insert(c.key().signing().to_vec());
        n.points.insert(c.id().into_bytes());
        if let Some(a) = c.key().agreement() {
            n.points.insert(a.to_vec());
            n.points.insert(key_id(a).into_bytes());
        }
    }
    n.keyring = new;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Conflicts (§8.6).

const RECORDING: [&str; 3] = ["activate", "vetoed", "final"];

fn due_and_object(s: &State, e: &Entry) -> (i64, String) {
    let v = &e.env.value;
    match e.kind.as_str() {
        "activate" | "vetoed" => {
            let tb = v
                .get("transition")
                .and_then(|t| embedded_bytes(t, "transition", bounds::TRANSITION_ENVELOPE).ok())
                .unwrap_or_default();
            let receipts = embedded_list(
                v,
                if e.kind == "activate" {
                    "receipts"
                } else {
                    "transitionReceipts"
                },
                bounds::RECEIPT_ENVELOPE,
            )
            .unwrap_or_default();
            match check_transition(s, &tb, &receipts, true, true) {
                Ok(t) => (t.due_ms, t.digest),
                Err(_) => (i64::MAX, String::new()),
            }
        }
        "final" => {
            let seq = v
                .get("activation")
                .and_then(|a| a.get("seq"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            s.activations
                .iter()
                .find(|a| a.seq == seq)
                .map(|a| (a.due_ms, a.transition.clone()))
                .unwrap_or((i64::MAX, String::new()))
        }
        _ => (i64::MAX, String::new()),
    }
}
/// The clock time from which a candidate held at `s` can be judged again: the earlier of its
/// issued-ahead release and (for an `activate`) its due time. A lower bound is safe; it only
/// brings a replay forward.
pub(crate) fn release_time(s: Option<&State>, e: &Entry) -> i64 {
    if e.is_enactment() {
        return e.issued;
    }
    let ahead = e.issued.saturating_sub(LEAD);
    match (s, e.kind.as_str()) {
        (Some(s), "activate") => ahead.min(due_and_object(s, e).0),
        _ => ahead,
    }
}
fn kind_rank(k: &str) -> u8 {
    match k {
        "activate" => 0,
        "vetoed" => 1,
        "final" => 2,
        _ => 3,
    }
}
/// Digests of entries reachable from `from` by `previous` links (its descendants and itself).
pub(crate) fn descendants(all: &[&Entry], from: &str) -> BTreeSet<String> {
    let mut set: BTreeSet<String> = [from.to_string()].into();
    loop {
        let before = set.len();
        for e in all {
            if e.previous.as_ref().is_some_and(|p| set.contains(p)) {
                set.insert(e.env.digest.clone());
            }
        }
        if set.len() == before {
            return set;
        }
    }
}
/// What a conflict needs besides the candidates: the held objects and the clock.
pub(crate) struct Ctx<'a> {
    /// The state before each candidate, as that one finds it ([`State::built_on`]).
    pub from: &'a [Cow<'a, State>],
    pub heads: &'a HeadSet,
    pub all: &'a [&'a Entry],
    pub pending: &'a Pending,
    pub now_ms: i64,
    /// Of each candidate, whether it is one that gives way: an enactment, or signed by someone for
    /// itself alone ([`for_itself`]), with nothing after it that the law's keys signed.
    pub loose: &'a [bool],
}
/// Whether a `final` covers the activate `act`, whose state after it is `after` (§8.6 rule 1,
/// §8.7 "Final"): the activation is final, in any of the ways §8.7 gives, in `after` or in the
/// state after any valid entry that follows it on its own branch. "Final" is `Activation::final_`,
/// the one predicate the rest of the engine uses, so a `vetoed` never rolls back anything §8.7
/// calls final. A parsed object that no branch contains, or one that fails its checks, covers
/// nothing. When a `vetoed` displaces the activation instead, the entries after it leave with it
/// (§8.7 rollback).
fn final_covers(ctx: &Ctx, act: &Entry, after: &State) -> bool {
    let is_final = |st: &State| {
        st.activations
            .iter()
            .any(|a| a.seq == act.seq && a.digest == act.env.digest && a.final_)
    };
    if is_final(after) {
        return true;
    }
    // Entries after `act`, in seq order, each applied to the state of its `previous`. Every step
    // raises seq, so the walk is bounded by the entries held.
    let mut later: Vec<&Entry> = ctx
        .all
        .iter()
        .copied()
        .filter(|e| e.seq > act.seq)
        .collect();
    later.sort_by(|x, y| (x.seq, &x.env.digest).cmp(&(y.seq, &y.env.digest)));
    let mut states: BTreeMap<&str, State> = BTreeMap::new();
    states.insert(act.env.digest.as_str(), after.clone());
    for f in later {
        let Some(prev) = f.previous.as_deref().and_then(|p| states.get(p)) else {
            continue;
        };
        let Ok(next) = apply(prev, f, ctx.pending, ctx.heads, ctx.now_ms) else {
            continue;
        };
        if is_final(&next) {
            return true;
        }
        states.insert(f.env.digest.as_str(), next);
    }
    false
}
pub(super) fn covered_by_home_head(
    s: &State,
    heads: &HeadSet,
    all: &[&Entry],
    y: &Entry,
    home: &str,
    pending: &Pending,
) -> bool {
    // A head counts only when its home is current on the branch it covers at the seq it covers
    // (not finally revoked there) and unexpired at the head's own `issued` (§8.6, §13.3): a
    // revoked or expired home's later heads decide nothing.
    let Some(m) = s
        .current_homes()
        .into_iter()
        .find(|m| m.request.member_id() == home)
    else {
        return false;
    };
    let branch = descendants(all, &y.env.digest);
    heads.heads.iter().any(|h| {
        h.by == home
            && h.seq >= y.seq
            && (!s.is_v1()
                || (h.closed
                    && h.account == s.account().as_str()
                    && all.iter().any(|e| e.seq == h.seq && e.env.digest == h.digest)))
            && m.expires_ms.is_none_or(|e| h.issued <= e)
            && branch.contains(&h.digest)
            && s.prepared
                .verify_raw(&m.request.signing, &h.env.body, &h.env.signature)
                .is_ok()
            && home_current_at(s, all, y, home, &h.digest, pending, heads)
    })
}

/// Whether `home` is still a current home (§8.7: appointed by a final activation, its
/// revocation not final, not excused) in the state after the entry `head` on the branch from `y`:
/// the entries from `y` to it, each applied to the state before it. The clock is not consulted
/// (nothing is held for time), so the answer depends only on the entries. An entry on the way
/// that does not apply leaves the head counting for nothing.
fn home_current_at(
    s: &State,
    all: &[&Entry],
    y: &Entry,
    home: &str,
    head: &str,
    pending: &Pending,
    heads: &HeadSet,
) -> bool {
    // Every envelope over a body: one that does not verify stands in for none that does.
    let mut by_digest: BTreeMap<&str, Vec<&Entry>> = BTreeMap::new();
    for e in all {
        by_digest.entry(e.env.digest.as_str()).or_default().push(e);
    }
    let mut path: Vec<&Vec<&Entry>> = Vec::new();
    let mut d = head;
    loop {
        let Some(envelopes) = by_digest.get(d) else {
            return false;
        };
        path.push(envelopes);
        let e = envelopes[0];
        if e.env.digest == y.env.digest {
            break;
        }
        match (e.seq > y.seq, e.previous.as_deref()) {
            (true, Some(p)) => d = p,
            _ => return false,
        }
    }
    let mut st = s.clone();
    let empty_pending = Pending::default();
    let empty_heads = HeadSet::default();
    for envelopes in path.into_iter().rev() {
        let (pending, heads) = if envelopes[0].is_law() || s.is_v1() {
            (pending, heads)
        } else {
            (&empty_pending, &empty_heads)
        };
        match envelopes.iter().find_map(|e| apply(&st, e, pending, heads, i64::MAX).ok()) {
            Some(n) => st = n,
            None => return false,
        }
    }
    st.current_homes()
        .iter()
        .any(|m| m.request.member_id() == home)
}

/// How many homes' heads cover the entry, and whether they are the law's `headQuorum`.
pub(super) fn covering(s: &State, e: &Entry, heads: &HeadSet, all: &[&Entry], pending: &Pending) -> (usize, bool) {
    let homes = s.current_homes();
    let covered = |m: &&&MemberRecord| covered_by_home_head(s, heads, all, e, &m.request.member_id(), pending);
    let count = homes.iter().filter(covered).count();
    (count, !homes.is_empty() && count >= s.keyring.policy.head_quorum() as usize)
}

/// Whether an entry is one its signer makes for itself alone, whatever the law lets it do: a member
/// that ends its own sessions, or a holder that gives up its grant.
pub(super) fn for_itself(s: &State, e: &Entry) -> bool {
    (e.kind == "endSessions" && !s.controller_in_law(&e.by))
        || (e.is_law() && e.env.value["operation"] == "leave")
}

/// Decide a conflict among valid candidates at one seq (§8.6). `None` is a fork.
pub(crate) fn resolve_conflict(s: &State, valid: &[(&Entry, State)], ctx: &Ctx) -> Option<usize> {
    // The pairwise rules need not be transitive. A fold can return a loser in a
    // cycle, or stop at an unresolved pair before reaching a candidate that beats both.
    // Stand only a candidate that wins against every other valid candidate (§8.6).
    (0..valid.len())
        .find(|&i| (0..valid.len()).all(|j| i == j || pair(s, valid, i, j, ctx) == Some(i)))
}
/// Which of two enactments, or of two entries signed for oneself alone, stands: one that something
/// signed under the law follows, then the earlier, then the one with the lower digest.
fn of_two(valid: &[(&Entry, State)], i: usize, j: usize, ctx: &Ctx) -> usize {
    let rank = |k: usize| (ctx.loose[k], valid[k].0.issued, &valid[k].0.env.digest);
    if rank(i) < rank(j) { i } else { j }
}

/// Which of two candidates stands before the other, if either does.
pub(super) fn pair(s: &State, valid: &[(&Entry, State)], i: usize, j: usize, ctx: &Ctx) -> Option<usize> {
    let (heads, all) = (ctx.heads, ctx.all);
    let (x, y) = (valid[i].0, valid[j].0);
    let xr = RECORDING.contains(&x.kind.as_str());
    let yr = RECORDING.contains(&y.kind.as_str());
    match (xr, yr) {
        (true, false) | (false, true) => {
            let (rec, other, ri, oi) = if xr { (x, y, i, j) } else { (y, x, j, i) };
            let (due, _) = due_and_object(s, rec);
            let primary = s.primary_home();
            let covered = primary
                .is_some_and(|p| covered_by_home_head(s, heads, all, other, &p, ctx.pending));
            let rec_idx = if xr { i } else { j };
            let finalized = rec.kind == "activate" && final_covers(ctx, rec, &valid[rec_idx].1);
            Some(if covered && other.issued <= due && !finalized {
                oi
            } else {
                ri
            })
        }
        (true, true) => {
            let (dx, ox) = due_and_object(s, x);
            let (dy, oy) = due_and_object(s, y);
            // activate vs vetoed of one transition: the vetoed stands unless a final covers it.
            if ox == oy
                && ((x.kind == "activate" && y.kind == "vetoed")
                    || (x.kind == "vetoed" && y.kind == "activate"))
            {
                let (act, ai, vi) = if x.kind == "activate" {
                    (x, i, j)
                } else {
                    (y, j, i)
                };
                return Some(if final_covers(ctx, act, &valid[ai].1) {
                    ai
                } else {
                    vi
                });
            }
            // A recording entry whose activation is final on its branch stands and is not
            // displaced by a recording entry of another object (§8.6 rule 1): final means
            // witnessed or excused, never undone. If both are final the order below decides.
            let finals = |e: &Entry, st: &State| match e.kind.as_str() {
                "activate" => final_covers(ctx, e, st),
                "final" => true,
                _ => false,
            };
            let (fx, fy) = (finals(x, &valid[i].1), finals(y, &valid[j].1));
            // Entries for one transition that differ only in receipts or heads keep the order
            // below (the lower digest stands, the other is dropped).
            if ox != oy && fx != fy {
                return Some(if fx { i } else { j });
            }
            let kx = (dx, ox, kind_rank(&x.kind), x.env.digest.clone());
            let ky = (dy, oy, kind_rank(&y.kind), y.env.digest.clone());
            Some(if kx <= ky { i } else { j })
        }
        // One change has one enactment here, unless its home signed two receipts for it with
        // different times. Then the same one stands for every reader, whatever heads it holds.
        (false, false)
            if s.is_v1()
                && x.is_enactment()
                && y.is_enactment()
                && x.env.value["proposal"] == y.env.value["proposal"] =>
        {
            Some(of_two(valid, i, j, ctx))
        }
        (false, false) => {
            let (cx, x_stands) = covering(&ctx.from[i], x, heads, all, ctx.pending);
            let (cy, y_stands) = covering(&ctx.from[j], y, heads, all, ctx.pending);
            if x_stands && cy == 0 {
                Some(i)
            } else if y_stands && cx == 0 {
                Some(j)
            } else if s.is_v1() {
                // Nobody signs an enactment, so of two the one that stood when the law's keys signed
                // something after it stands: nobody puts another in its place later.
                if x.is_enactment() && y.is_enactment() {
                    return Some(of_two(valid, i, j, ctx));
                }
                // What someone signs for itself alone stops nobody: it gives way to an entry
                // judged by the law, and the earlier of two such stands.
                match (ctx.loose[i] && !x.is_enactment(), ctx.loose[j] && !y.is_enactment()) {
                    (true, false) => return Some(j),
                    (false, true) => return Some(i),
                    (true, true) => return Some(of_two(valid, i, j, ctx)),
                    (false, false) => {}
                }
                // For the same reason none can stop the library by standing beside a signed
                // entry: it counts there only where a home covers it.
                match (x.is_enactment(), y.is_enactment()) {
                    (true, false) if cx == 0 => Some(j),
                    (false, true) if cy == 0 => Some(i),
                    _ => None,
                }
            } else {
                None
            }
        }
    }
}

/// Check a held transition against a state (as a home or verifier would before receipting).
pub fn check_pending_transition(s: &State, bytes: &[u8]) -> Result<()> {
    check_transition(s, bytes, &[], false, false).map(|_| ())
}

/// Check a pending veto against the latest verified state, before issuing its receipt.
/// The transition receipts are required; the veto's own receipts are not yet required.
pub fn check_pending_veto(
    s: &State,
    transition: &[u8],
    transition_receipts: &[Vec<u8>],
    bytes: &[u8],
) -> Result<()> {
    let t = check_transition(s, transition, transition_receipts, true, false)?;
    check_pending_veto_with(s, &t, bytes)
}

pub(crate) fn check_pending_veto_with(s: &State, t: &TCheck, bytes: &[u8]) -> Result<()> {
    let veto = AuthEnvelope::parse(bytes, bounds::VETO_BODY, bounds::VETO_ENVELOPE, false)?;
    let (_, undecidable) = check_veto(s, t, &veto, &[], false).map_err(|o| match o {
        Outcome::Fail(f) => f,
        Outcome::Held(why) => malformed(why),
    })?;
    t.unknown.check()?;
    super::prescan("veto", &veto.value).check()?;
    if undecidable {
        return Err(Failure::NewerFormat(
            "a signer's key form is unknown".into(),
        ));
    }
    Ok(())
}

pub(super) fn admission_transition(s: &State, bytes: &[u8]) -> Result<TCheck> {
    let t = check_transition(s, bytes, &[], false, false)?;
    t.unknown.check()?;
    if t.undecidable {
        return Err(Failure::NewerFormat(
            "a signer's key form is unknown".into(),
        ));
    }
    if s.recorded.contains(&t.digest) {
        return Err(malformed("transition is already recorded"));
    }
    transition_members(s, &t.change, s.seq() + 1, t.issued_ms, false)?;
    apply_delta(s, &t, s.seq() + 1)?;
    Ok(t)
}

pub(super) fn receipted_veto(
    s: &State,
    transition: &[u8],
    transition_receipts: &[Vec<u8>],
    veto: &[u8],
    receipts: &[Vec<u8>],
) -> Result<()> {
    let t = check_transition(s, transition, transition_receipts, true, false)?;
    let env = AuthEnvelope::parse(veto, bounds::VETO_BODY, bounds::VETO_ENVELOPE, false)?;
    check_veto(s, &t, &env, receipts, true).map_err(|o| match o {
        Outcome::Fail(f) => f,
        Outcome::Held(why) => malformed(why),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// L1 (§3.3 rule 2): a member and a keyring key with one key ID in one transition are
    /// refused. A real collision needs 128 bits of work, so the key-ID function is substituted:
    /// one that maps every point to the same ID makes any two distinct points collide.
    #[test]
    fn a_member_with_a_keyring_key_id_in_one_transition_collides() {
        let keyring = vec![vec![4u8; 65], vec![5u8; 65]];
        let member = vec![6u8; 65];
        let other = vec![7u8; 65];
        // Distinct points, distinct real key IDs: no collision.
        assert!(!member_collides(&keyring, &[&member, &other], key_id));
        // The same point: a collision whatever the key-ID function.
        assert!(member_collides(&keyring, &[&keyring[1]], key_id));
        // Distinct points with one key ID: a collision (the rule before L1 compared points only).
        let same = |_: &[u8]| "00000000000000000000000000000000".to_string();
        assert!(member_collides(&keyring, &[&member], same));
        // A function that collides only for one chosen pair.
        let pair = |p: &[u8]| {
            if p == [6u8; 65].as_slice() || p == [5u8; 65].as_slice() {
                "c0111de0c0111de0c0111de0c0111de0".to_string()
            } else {
                key_id(p)
            }
        };
        assert!(member_collides(&keyring, &[&member], pair));
        assert!(!member_collides(&keyring, &[&other], pair));
    }
}
