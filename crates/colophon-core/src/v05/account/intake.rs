//! Bounded, device-local intake. Only objects with their verification dependencies
//! reach the held-set budget and derivation.
use super::{check_bounds, derived, union, Incoming, MAX_RECORD_BYTES};
use crate::v05::encoding::{bounds, Obj};
use crate::v05::history::{
    check_receipt, envelope::AuthEnvelope, verify_history, Objects, Persisted, State,
};
use crate::v05::records::{HeldRecord, OperationHeader};
use crate::v05::signature::RawEnvelope;
use crate::v05::{Failure, Result};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

/// Maximum waiting objects and bytes per open account. Defaults to 256 objects and
/// 4 MiB. Either limit may be zero. Waiting items are kept in memory only.
#[derive(Clone, Copy, Debug)]
pub struct WaitingLimits {
    /// Number of items kept while their verification dependencies are missing.
    pub objects: usize,
    /// Total envelope and record path bytes.
    pub bytes: usize,
}

impl Default for WaitingLimits {
    fn default() -> Self {
        Self {
            objects: 256,
            bytes: 4 * 1024 * 1024,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Item {
    Record(Arc<HeldRecord>),
    Receipt(Arc<Vec<u8>>),
}

impl Item {
    fn bytes(&self) -> usize {
        match self {
            Self::Record(r) => r.bytes.len() + r.path.len(),
            Self::Receipt(b) => b.len(),
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Waiting {
    items: VecDeque<Item>,
    bytes: usize,
    limits: WaitingLimits,
}

impl Waiting {
    pub(super) fn new(limits: WaitingLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    fn push(&mut self, item: Item) -> bool {
        if self.items.contains(&item) {
            return false;
        }
        let bytes = item.bytes();
        if self.limits.objects == 0 || bytes > self.limits.bytes {
            return true;
        }
        let mut skipped = false;
        while self.items.len() >= self.limits.objects || bytes > self.limits.bytes - self.bytes {
            let Some(old) = self.items.pop_front() else {
                break;
            };
            self.bytes -= old.bytes();
            skipped = true;
        }
        self.bytes += bytes;
        self.items.push_back(item);
        skipped
    }

    pub(super) fn set_limits(&mut self, limits: WaitingLimits) {
        let items = std::mem::replace(self, Self::new(limits)).items;
        for item in items {
            self.push(item);
        }
    }

    pub(super) fn push_record(&mut self, record: HeldRecord) -> bool {
        self.push(Item::Record(Arc::new(record)))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub(super) fn object_limit(&self) -> usize {
        self.limits.objects
    }
}

#[derive(Default)]
pub(crate) struct Intake {
    pub records: Vec<HeldRecord>,
    pub receipts: Vec<Vec<u8>>,
    pub skipped: bool,
    pub(super) foreign_paths: BTreeSet<String>,
}

pub(crate) struct Receipt {
    pub object: String,
    pub by: String,
    pub received: i64,
    pub account: String,
    pub raw: RawEnvelope,
}

impl Receipt {
    // The fold checks the ordering home at the entry. Intake and join also
    // check the signature before storing a historical recording.
    pub(crate) fn verifies_law_recording(&self, state: &State, issued: i64) -> bool {
        self.account == state.account().as_str()
            && self.received >= issued
            && self.received <= issued.saturating_add(300_000)
            && state.members().iter().any(|m| {
                m.home != crate::v05::history::HomeStatus::NotHome
                    && m.request.member_id() == self.by
                    && self.raw.verify(&m.request.signing).is_ok()
            })
    }
}

pub(crate) fn receipt(bytes: &[u8]) -> Result<Receipt> {
    let raw =
        RawEnvelope::parse_bounded(bytes, bounds::RECEIPT_BODY, bounds::RECEIPT_ENVELOPE, true)?;
    let mut body = Obj::new(raw.value.clone(), "receipt")?;
    crate::v05::require(
        body.string("protocol")? == "colophon/receipt/5",
        "not a receipt",
    )?;
    let account = body.digest("account")?;
    let object = body.digest("object")?;
    let by = body.key_id("by")?;
    let (_, received) = body.date("received")?;
    body.finish_closed()?;
    Ok(Receipt {
        object,
        by,
        received,
        account,
        raw,
    })
}

fn envelope(bytes: &[u8]) -> Result<AuthEnvelope> {
    AuthEnvelope::parse(
        bytes,
        bounds::TRANSITION_ENVELOPE,
        bounds::TRANSITION_ENVELOPE,
        true,
    )
}

fn pending_target(bytes: &[u8]) -> Option<(String, i64)> {
    let env = envelope(bytes).ok()?;
    match env.value["protocol"].as_str()? {
        "colophon/transition/5" | "colophon/veto/5" => {
            let issued = crate::v05::encoding::parse_date(env.value["issued"].as_str()?)?;
            Some((env.digest, issued))
        }
        _ => None,
    }
}

pub(super) struct Screen<'a> {
    pub held: &'a Objects,
    pub state: Option<&'a State>,
    pub persisted: &'a Persisted,
    pub now: i64,
    pub scope: &'a Option<BTreeSet<String>>,
    pub take_records: bool,
    pub recheck: bool,
}

impl Screen<'_> {
    pub(super) fn apply(self, incoming: &mut Incoming, waiting: &mut Waiting) -> Result<Intake> {
        let mut out = Intake::default();
        let mut receipts = Vec::new();
        for bytes in std::mem::take(&mut incoming.objects.pending) {
            if receipt(&bytes).is_ok() {
                receipts.push(Item::Receipt(Arc::new(bytes)));
            } else if envelope(&bytes).is_ok_and(|e| {
                matches!(
                    e.value["protocol"].as_str(),
                    Some("colophon/transition/5" | "colophon/veto/5")
                )
            }) {
                incoming.objects.pending.push(bytes);
            }
        }
        let authority_input = !incoming.objects.entries.is_empty()
            || !incoming.objects.heads.is_empty()
            || !incoming.objects.pending.is_empty();
        if receipts.is_empty()
            && incoming.records.is_empty()
            && (waiting.is_empty() || !(authority_input || self.recheck))
        {
            return Ok(out);
        }
        // Only verified names can move items into the held set. Derive authority from this
        // batch as well, since the dependency and its dependent may arrive together.
        let mut objects = None;
        let verdict;
        let state = if let Some(state) = self.state.filter(|_| !authority_input) {
            state
        } else {
            check_bounds(self.held, &[], &incoming.objects, &[])?;
            let mut combined = self.held.clone();
            union(&mut combined, &incoming.objects);
            verdict = verify_history(&combined, self.persisted, self.now);
            objects = Some(combined);
            verified_state(&verdict)?
        };

        // Keep the previous arrival order of old items even though receipts must be screened
        // before records. Receipts may move the authority branch used to check the records.
        let mut older: Vec<_> = if authority_input || self.recheck || !receipts.is_empty() {
            waiting.bytes = 0;
            std::mem::take(&mut waiting.items)
                .into_iter()
                .map(Some)
                .collect()
        } else {
            Vec::new()
        };
        let mut accepted = BTreeSet::new();
        if !receipts.is_empty() || older.iter().any(|i| matches!(i, Some(Item::Receipt(_)))) {
            let pending = objects.as_ref().unwrap_or(self.held);
            let candidates = older.iter().filter_map(Option::as_ref).chain(&receipts);
            accepted = verified_receipts(state, pending, candidates);
        }
        let screen_receipt = |bytes: &[u8]| {
            if accepted.contains(bytes) {
                return ReceiptStanding::Admit;
            }
            let Ok(r) = receipt(bytes) else {
                return ReceiptStanding::Discard;
            };
            // Home keys are also member keys in the verified history.
            if r.account == state.account().as_str()
                && state
                    .members()
                    .iter()
                    .find(|m| m.request.member_id() == r.by)
                    .is_some_and(|m| r.raw.verify(&m.request.signing).is_ok())
            {
                return ReceiptStanding::Wait;
            }
            ReceiptStanding::Discard
        };
        for item in &mut older {
            if let Some(Item::Receipt(bytes)) = item {
                match screen_receipt(bytes) {
                    ReceiptStanding::Admit => {
                        out.receipts.push((**bytes).clone());
                        *item = None;
                    }
                    ReceiptStanding::Discard => *item = None,
                    ReceiptStanding::Wait => {}
                }
            }
        }
        receipts.retain(|item| {
            let Item::Receipt(bytes) = item else {
                return false;
            };
            match screen_receipt(bytes) {
                ReceiptStanding::Admit | ReceiptStanding::Discard => false,
                ReceiptStanding::Wait => true,
            }
        });
        let final_verdict;
        let state = if accepted.is_empty() {
            state
        } else {
            incoming.objects.pending.extend(
                accepted
                    .into_iter()
                    .filter(|bytes| self.held.pending.binary_search(bytes).is_err()),
            );
            let mut combined = self.held.clone();
            union(&mut combined, &incoming.objects);
            final_verdict = verify_history(&combined, self.persisted, self.now);
            verified_state(&final_verdict)?
        };

        let members: BTreeMap<_, _> = state
            .members()
            .iter()
            .map(|m| (m.request.member_id(), &m.request.signing))
            .collect();
        let foreign_limit = waiting.object_limit();
        let mut fresh = receipts;
        for r in std::mem::take(&mut incoming.records) {
            match record_standing(state, &members, &r, &mut out.foreign_paths, foreign_limit) {
                RecordStanding::Admit => incoming.records.push(r),
                RecordStanding::Wait => fresh.push(Item::Record(Arc::new(r))),
                RecordStanding::Discard => {}
            }
        }
        for item in older.into_iter().flatten() {
            if let Item::Record(r) = &item {
                if !self.take_records {
                    out.skipped = true;
                    continue;
                }
                if !super::path_in_scope(self.scope, &r.path) {
                    continue;
                }
                match record_standing(state, &members, r, &mut out.foreign_paths, foreign_limit) {
                    RecordStanding::Admit => {
                        // A record that waited must prove its signature before promotion.
                        if OperationHeader::parse(&r.bytes).is_ok_and(|(h, raw)| {
                            members
                                .get(&h.author)
                                .is_some_and(|key| OperationHeader::verify(&raw, key).is_ok())
                        }) {
                            out.records.push((**r).clone());
                            incoming.records.push((**r).clone());
                        }
                        continue;
                    }
                    RecordStanding::Discard => continue,
                    RecordStanding::Wait => {}
                }
            }
            out.skipped |= waiting.push(item);
        }
        for item in fresh {
            out.skipped |= waiting.push(item);
        }
        Ok(out)
    }
}

pub(super) fn verified_state(verdict: &crate::v05::history::Verdict) -> Result<&State> {
    verdict.state.as_ref().ok_or_else(|| match &verdict.stop {
        Some(crate::v05::history::Stop::Failed { failure, .. }) => failure.clone(),
        _ => Failure::Unavailable("the held objects hold no verified genesis".into()),
    })
}

enum ReceiptStanding {
    Admit,
    Wait,
    Discard,
}

fn verified_receipts<'a>(
    state: &State,
    objects: &Objects,
    candidates: impl Iterator<Item = &'a Item>,
) -> BTreeSet<Vec<u8>> {
    let targets: BTreeMap<_, _> = objects
        .pending
        .iter()
        .filter_map(|b| pending_target(b))
        .collect();
    let law_targets: BTreeMap<_, _> = objects
        .entries
        .iter()
        .filter_map(|entry| crate::v05::history::law::recording_target(entry))
        .collect();
    if targets.is_empty() && law_targets.is_empty() {
        return BTreeSet::new();
    }
    let matched: Vec<_> = candidates
        .filter_map(|item| {
            let Item::Receipt(bytes) = item else {
                return None;
            };
            let r = receipt(bytes).ok()?;
            if let Some(issued) = law_targets.get(&r.object) {
                if !r.verifies_law_recording(state, *issued) {
                    return None;
                }
            } else {
                check_receipt(state, bytes, &r.object, *targets.get(&r.object)?).ok()?;
            }
            Some((r.object, bytes.as_ref()))
        })
        .collect();
    if matched.is_empty() {
        return BTreeSet::new();
    }
    // A receipt for a veto can only be authenticated after the transition's receipts are
    // available, including the ones from this batch.
    let pending = Objects {
        pending: objects
            .pending
            .iter()
            .chain(matched.iter().map(|(_, b)| *b))
            .cloned()
            .collect(),
        ..Objects::default()
    };
    let (_, verified) = derived::effective_objects(&pending, state);
    let digests: BTreeSet<_> = verified
        .iter()
        .filter_map(|b| pending_target(b).map(|(d, _)| d))
        .collect();
    matched
        .into_iter()
        .filter(|(object, _)| digests.contains(object) || law_targets.contains_key(object))
        .map(|(_, bytes)| bytes.clone())
        .collect()
}

enum RecordStanding {
    Admit,
    Wait,
    Discard,
}

fn record_standing(
    state: &State,
    members: &BTreeMap<String, &Vec<u8>>,
    r: &HeldRecord,
    foreign: &mut BTreeSet<String>,
    foreign_limit: usize,
) -> RecordStanding {
    use crate::v05::engine::paths::{classify, Kind};
    if r.bytes.len() > MAX_RECORD_BYTES {
        return RecordStanding::Discard;
    }
    let Some(Kind::Op { author, .. }) = classify(&r.path) else {
        return RecordStanding::Discard;
    };
    if members.contains_key(&author) {
        return RecordStanding::Admit;
    }
    let Ok((header, _)) = OperationHeader::parse(&r.bytes) else {
        return RecordStanding::Discard;
    };
    if header.check_path(&r.path).is_err() {
        return RecordStanding::Discard;
    }
    if &header.account != state.account() {
        // Retain only the previous namespace-view diagnostic, never the foreign bytes.
        if foreign.len() < foreign_limit {
            foreign.insert(r.path.clone());
        }
        return RecordStanding::Discard;
    }
    RecordStanding::Wait
}
