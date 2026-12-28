//! Links and calls (§12.1–§12.3) as a pure function over a **given** verified view.
//!
//! The view ([`AccountView`]) is built from the history verifier's verdict by
//! [`AccountView::from_history_verifier`]; [`AccountView::from_parts_unverified`] assembles one
//! from parts the caller vouches for (tests and tools only). Both check every invariant and
//! validates every structural invariant and returns an error instead of panicking. Its only
//! production caller is the history verifier of plan Step 3 (§17.2); this crate does not
//! verify authority histories yet, so the controllers, members and policies it is given are
//! the caller's claim. Heads are never taken on trust: the view holds head *envelopes*, and
//! [`verify_call`] verifies each with [`super::heads::verify_head`] at the call's clock.
//!
//! Statuses that come from pending transitions (pending addition or removal, suspension,
//! additions not yet final) are inputs; §8.7 is outside this step.
//!
//! The replay store (§12.4) is read at step 3 and reserved by compare-and-swap only after step
//! 8, so no refusal reserves; the reservation is left `Pending` for the service.
use super::descriptor::{Controller, KeyForm, Policy, Role};
use super::encoding::{
    bounds, canonical, canonical_body, decode_base64, decode_request_id, digest, is_digest, Obj,
};
use super::heads::{verify_head, verify_head_ahead, HeadContext};
use super::history::{Claim, NotCurrent, State};
use colophon_law::rules::Answer;
use super::ids::{key_id, AccountId};
use super::members::MemberKind;
use super::replay::{ReplayKey, ReplayStore, Reservation, MAX_WINDOW_MS};
use super::signature::{
    verify_assertion_possession, verify_raw, verify_webauthn, AssertionBytes, OriginRule,
    RawEnvelope, SigFailure,
};
use super::terms::{valid_audience, valid_purpose, Terms, TermsKind, Truth};
use super::{bad_signature, malformed, require, Failure, Reason, Result, Unknown};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The purpose a `recover`-only (or suspended) controller may call (§12.3 step 5, §13.4).
pub const HISTORY_READ: &str = "colophon.history.read";
/// The purposes a home accepts at its own endpoints without configuration (§12.3 step 7).
pub const HOME_PURPOSES: [&str; 4] = [HISTORY_READ, HOME_READ, HOME_WRITE, HOME_STREAM];
/// The purpose of a call that reads at a home (§14).
pub const HOME_READ: &str = "colophon.home.read";
/// The purpose of a call that writes at a home (§14).
pub const HOME_WRITE: &str = "colophon.home.write";
/// The purpose of a call that mints a home stream ticket (Colophon 0.6 draft,
/// `docs/colophon-0.6-stream.md`): accepted only for `POST {base}/stream/ticket`, from the
/// principals that may read records at the home (§14 `colophon.home.read`), through links only
/// when every link's terms grant this purpose there.
pub const HOME_STREAM: &str = "colophon.home.stream";
/// The reserved purpose of a membership proof: a current member's own call (no links) that says
/// only "this key is a member of this library now", for a paid service checking that the device
/// on a relay tunnel belongs to the library it pays for. It needs no service grant, and only
/// [`verify_membership_call_parsed`] accepts it; every other verifier refuses it.
pub const MEMBERSHIP: &str = "colophon.membership";

/// A controller's status from pending transitions (§8.7), supplied by the history verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControllerStatus {
    /// No pending change affects it.
    Active,
    /// A pending transition would add it: not a controller yet (`refused:revoked`).
    PendingAddition,
    /// A pending transition would remove it: it works until activation.
    PendingRemoval,
    /// Suspended by a `suspend` entry: it may call only `colophon.history.read`.
    Suspended,
    /// Added by an activation that is not yet final at this verifier (`refused:revoked`).
    AddedNotFinal,
}
/// A member's status from activations (§8.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberStatus {
    /// Granted by an immediate entry, or by a final activation.
    Active,
    /// Added (for example appointed as a home) by an activation that isn't final yet: its
    /// calls are `refused:revoked` and, as a home, its heads don't count.
    AddedNotFinal,
}

/// A controller in the view: its state after each held entry that changed it.
#[derive(Clone, Debug)]
pub struct ViewController {
    id: String,
    versions: Vec<(u64, Option<Controller>)>,
    status: ControllerStatus,
}
impl ViewController {
    /// `versions` is `(seq, state)` in strictly increasing seq order from 1, `None` meaning
    /// removed at that seq; every state names the same key. A controller whose addition is
    /// pending may have no versions (`id` names it).
    pub fn new(
        id: String,
        versions: Vec<(u64, Option<Controller>)>,
        status: ControllerStatus,
    ) -> Result<Self> {
        require(super::ids::is_key_id(&id), "controller ID is not a key ID")?;
        require(
            !versions.is_empty() || status == ControllerStatus::PendingAddition,
            "controller has no versions",
        )?;
        require(
            versions.first().is_none_or(|(_, c)| c.is_some()),
            "a controller's first version is its addition",
        )?;
        require(
            versions.first().is_none_or(|(s, _)| *s >= 1),
            "seqs start at 1",
        )?;
        require(
            versions.windows(2).all(|w| w[0].0 < w[1].0),
            "versions must be in strictly increasing seq order",
        )?;
        require(
            versions
                .iter()
                .all(|(_, c)| c.as_ref().is_none_or(|c| c.id() == id)),
            "a version names another key",
        )?;
        Ok(Self {
            id,
            versions,
            status,
        })
    }
    /// The controller ID.
    pub fn id(&self) -> &str {
        &self.id
    }
    fn at(&self, seq: u64) -> Option<&Controller> {
        self.versions
            .iter()
            .rev()
            .find(|(s, _)| *s <= seq)
            .and_then(|(_, c)| c.as_ref())
    }
    fn latest(&self) -> Option<&Controller> {
        self.versions.last().and_then(|(_, c)| c.as_ref())
    }
    fn removed_after(&self, seq: u64) -> bool {
        self.versions.iter().any(|(s, c)| *s > seq && c.is_none())
    }
}

/// A member in the view.
#[derive(Clone, Debug)]
pub struct ViewMember {
    id: String,
    signing: Vec<u8>,
    kind: MemberKind,
    terms: Terms,
    granted_seq: u64,
    renewals: Vec<(u64, i64)>,
    end_sessions: Vec<u64>,
    revoked_seq: Option<u64>,
    status: MemberStatus,
}
impl ViewMember {
    /// A member granted at `granted_seq`, with each `renew` as `(seq, new expiry ms)`, each
    /// `endSessions` seq and the revocation seq, all after the grant and in increasing order.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        signing: Vec<u8>,
        kind: MemberKind,
        terms: Terms,
        granted_seq: u64,
        renewals: Vec<(u64, i64)>,
        end_sessions: Vec<u64>,
        revoked_seq: Option<u64>,
        status: MemberStatus,
    ) -> Result<Self> {
        require(
            super::descriptor::valid_point(&signing),
            "member signing point is invalid",
        )?;
        require(granted_seq >= 1, "granted_seq must be at least 1")?;
        require(
            renewals.iter().all(|(s, _)| *s > granted_seq)
                && renewals.windows(2).all(|w| w[0].0 < w[1].0),
            "renewals must follow the grant in increasing seq order",
        )?;
        require(
            end_sessions.iter().all(|s| *s > granted_seq)
                && end_sessions.windows(2).all(|w| w[0] < w[1]),
            "endSessions must follow the grant in increasing seq order",
        )?;
        require(
            revoked_seq.is_none_or(|r| r > granted_seq),
            "revocation must follow the grant",
        )?;
        Ok(Self {
            id: key_id(&signing),
            signing,
            kind,
            terms,
            granted_seq,
            renewals,
            end_sessions,
            revoked_seq,
            status,
        })
    }
    /// The member ID.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// The member's kind.
    pub fn kind(&self) -> &MemberKind {
        &self.kind
    }
    fn expiry_at(&self, seq: u64) -> Option<i64> {
        self.renewals
            .iter()
            .rev()
            .find(|(s, _)| *s <= seq)
            .map(|(_, e)| *e)
            .or(self.terms.expires_ms())
    }
    fn max_seq(&self) -> u64 {
        [
            Some(self.granted_seq),
            self.renewals.last().map(|r| r.0),
            self.end_sessions.last().copied(),
            self.revoked_seq,
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(0)
    }
    /// True when this member counts as a home at `now_ms`: `serves` home, final, not revoked,
    /// not expired (§13.1, §13.3).
    pub fn is_current_home(&self, now_ms: i64) -> bool {
        self.terms.serves_home()
            && self.status == MemberStatus::Active
            && self.revoked_seq.is_none()
            && self.expiry_at(u64::MAX).is_none_or(|e| now_ms <= e)
    }
}

/// What the history verifier hands the call pipeline.
#[derive(Clone, Debug)]
pub struct HistoryVerifierOutput {
    /// The account.
    pub account: AccountId,
    /// Body digests of the held verified history; `history[0]` is seq 1.
    pub history: Vec<String>,
    /// `(seq, policy in force from seq)`, strictly increasing, the first at seq 1.
    pub policies: Vec<(u64, Policy)>,
    /// Every controller ever present (and any whose addition is pending).
    pub controllers: Vec<ViewController>,
    /// Every member ever granted.
    pub members: Vec<ViewMember>,
    /// Head envelopes as received; verified at each call.
    pub heads: Vec<Vec<u8>>,
    /// An unresolved vouched fork (§8.6), as classified by the history verifier.
    pub vouched_fork: bool,
    /// Every principal's point in the held history (§3.3 rule 4).
    pub principal_points: BTreeSet<Vec<u8>>,
}

/// The verified view a call is evaluated over. Sealed: see the module documentation.
#[derive(Clone, Debug)]
pub struct AccountView {
    v: HistoryVerifierOutput,
    /// `Some(seq)` when the reader is stopped for the account at `seq` (§1 "A stop",
    /// [`crate::v05::history::Verdict::stopped`]).
    stopped: Option<u64>,
    /// The verified state the view was built from, when it was built by the history verifier:
    /// whether a controller, member or home is current is judged by its one helper
    /// ([`State::current_principal`], §8.5).
    state: Option<Box<State>>,
    /// Claims on branches displaced by a verified rule 1 decision.
    displaced: BTreeSet<(u64, String)>,
}
/// Most head envelopes a view holds (more homes than §13.1's 8 can't be current).
pub const MAX_VIEW_HEADS: usize = 64;

/// The largest head envelope a view takes: twice the head body bound and 4 KiB.
pub const MAX_HEAD_ENVELOPE: usize = bounds::HEAD_BODY * 2 + 4_096;

/// A head as [`view_heads`] ranks it: class, fresh, seq, `issued`, home, envelope.
type ViewHead<'a> = (u8, bool, u64, i64, String, &'a Vec<u8>);

/// The heads a view is built from (0.5.7). An envelope over [`MAX_HEAD_ENVELOPE`] is no head
/// and is left out (it used to fail the whole view). When the rest fit in [`MAX_VIEW_HEADS`]
/// they are all taken; the account keeps its held heads well below it (`prune_heads`).
/// Otherwise each is judged as §12.3 step 4 judges it ([`verify_head`] over the held history,
/// the current unexpired homes and the clock), one envelope per signed body, and they are taken
/// in this order until the bound: the newest head that contradicts the held history (one fork
/// head is enough for `refused:fork`); for each current home its best head, accepted or ahead of the held history
/// (fresh first, then the highest seq, the newest: the coverage step 4 counts); then the other
/// accepted, ahead or fork heads, fresh first, by seq and `issued`, newest first; then
/// everything else. The bound is applied only to the view built from held objects, never to
/// what a home sends.
fn view_heads(heads: &[Vec<u8>], st: &State, now_ms: i64) -> Vec<Vec<u8>> {
    let sized: Vec<&Vec<u8>> = heads
        .iter()
        .filter(|h| h.len() <= MAX_HEAD_ENVELOPE)
        .collect();
    if sized.len() <= MAX_VIEW_HEADS {
        return sized.into_iter().cloned().collect();
    }
    let homes = st.current_home_keys(now_ms);
    let ctx = HeadContext {
        account: st.account(),
        history: st.history(),
        homes: &homes,
        now_ms,
    };
    // (class, fresh, seq, issued, by, bytes): 0 fork, 2 accepted or ahead, 3 the rest; each
    // current home's best of class 2 becomes class 1. Each
    // envelope is judged first; of several envelopes over one signed body only the best judged
    // one is kept, so an invalid re-encoding never stands in for a genuine head.
    let max_age = st.keyring().policy.head_max_age();
    let mut order: Vec<ViewHead<'_>> = Vec::new();
    for b in sized {
        let Ok(raw) = RawEnvelope::parse(b, bounds::HEAD_BODY, false) else {
            order.push((3, false, 0, i64::MIN, String::new(), b));
            continue;
        };
        let v = &raw.value;
        let by = v
            .get("by")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let seq = v
            .get("authority")
            .and_then(|a| a.get("seq"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let issued = v
            .get("issued")
            .and_then(Value::as_str)
            .and_then(super::encoding::parse_date)
            .unwrap_or(i64::MIN);
        let (class, fresh) = match verify_head(b, ctx) {
            Err(Failure::Refused(Reason::Fork)) => (0, false),
            Err(Failure::Unavailable(why)) if why == "history not held up to the head" => {
                // Ahead of the held history: judged as a signer judges it, fresh or not.
                let fresh = verify_head_ahead(b, ctx).is_ok_and(|h| h.fresh(now_ms, max_age));
                (2, fresh)
            }
            Ok(h) => (2, h.fresh(now_ms, max_age)),
            Err(_) => (3, false),
        };
        order.push((class, fresh, seq, issued, by, b));
    }
    // One envelope per signed body: the best judged.
    order.sort_by_key(|o| (o.0, std::cmp::Reverse(o.1)));
    let mut bodies: BTreeSet<Vec<u8>> = BTreeSet::new();
    order.retain(|o| {
        RawEnvelope::parse(o.5, bounds::HEAD_BODY, false)
            .map_or(true, |raw| bodies.insert(raw.body))
    });
    // Each current home's best head, accepted or ahead (fresh first, then the highest seq, the
    // newest), comes right after the fork evidence, so no home can crowd out another's.
    let mut best: BTreeMap<String, (bool, u64, i64, usize)> = BTreeMap::new();
    for (i, (class, fresh, seq, issued, by, _)) in order.iter().enumerate() {
        if *class == 2
            && best
                .get(by)
                .is_none_or(|(f, s, t, _)| (*fresh, *seq, *issued) > (*f, *s, *t))
        {
            best.insert(by.clone(), (*fresh, *seq, *issued, i));
        }
    }
    for (_, _, _, i) in best.values() {
        order[*i].0 = 1;
    }
    // One fork head is enough for step 4 to refuse: the newest stays first, the others compete
    // with the accepted heads, so no home can crowd out the others with fork heads either.
    let newest_fork = order
        .iter()
        .enumerate()
        .filter(|(_, o)| o.0 == 0)
        .max_by_key(|(_, o)| (o.3, o.5))
        .map(|(i, _)| i);
    for (i, o) in order.iter_mut().enumerate() {
        if o.0 == 0 && Some(i) != newest_fork {
            o.0 = 2;
        }
    }
    order.sort_by_key(|o| (o.0, std::cmp::Reverse((o.1, o.2, o.3, o.5))));
    let mut chosen: Vec<Vec<u8>> = order
        .into_iter()
        .take(MAX_VIEW_HEADS)
        .map(|o| o.5.clone())
        .collect();
    chosen.sort();
    chosen
}

impl AccountView {
    /// Build a view from the history verifier's verdict over `objects` (§8, §17.2), at the
    /// verifier's clock. Statuses come from the verdict: controllers added by an activation with
    /// no finality are `AddedNotFinal`; outstanding suspensions (until their transition's due
    /// time + 7 days) are `Suspended`; held transitions that are valid against the state and not
    /// recorded make the keys they add `PendingAddition` and the keys they remove
    /// `PendingRemoval`. An unresolved fork makes every call `refused:fork`.
    pub fn from_history_verifier(
        verdict: &crate::v05::history::Verdict,
        objects: &crate::v05::history::Objects,
        now_ms: i64,
    ) -> Result<Self> {
        use crate::v05::history::{check_pending_transition, HomeStatus, Stop};
        let st = verdict
            .state
            .as_ref()
            .ok_or_else(|| Failure::Unavailable("no verified history".into()))?;
        let mut statuses: BTreeMap<String, ControllerStatus> = BTreeMap::new();
        for id in st.signer_directory().keys() {
            if st.controller_provisional(id).is_some() {
                statuses.insert(id.clone(), ControllerStatus::AddedNotFinal);
            }
        }
        for sp in &st.suspensions {
            if now_ms <= sp.ends_ms() {
                statuses.insert(sp.key.clone(), ControllerStatus::Suspended);
            }
        }
        let mut pending_add: Vec<String> = Vec::new();
        for o in &objects.pending {
            let Ok(env) = crate::v05::history::envelope::AuthEnvelope::parse(
                o,
                bounds::TRANSITION_ENVELOPE,
                bounds::TRANSITION_ENVELOPE,
                false,
            ) else {
                continue;
            };
            if env.value.get("protocol").and_then(Value::as_str) != Some("colophon/transition/5")
                || st.recorded.contains(&env.digest)
                || check_pending_transition(st, o).is_err()
            {
                continue;
            }
            let kc = env.value.get("change").and_then(|c| c.get("keyring"));
            for id in kc
                .and_then(|k| k.get("remove"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(id) = id.as_str() {
                    statuses
                        .entry(id.to_string())
                        .or_insert(ControllerStatus::PendingRemoval);
                }
            }
            for c in kc
                .and_then(|k| k.get("add"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Ok(c) = Controller::parse(c.clone(), "add") {
                    if !st.controller_in_law(&c.id()) {
                        pending_add.push(c.id());
                    }
                }
            }
        }
        let mut controllers = Vec::new();
        for (id, versions) in st.ever_callers() {
            let status = statuses
                .get(id)
                .copied()
                .unwrap_or(ControllerStatus::Active);
            controllers.push(ViewController::new(id.clone(), versions.clone(), status)?);
        }
        for id in pending_add {
            if !st.ever_callers().contains_key(&id) {
                controllers.push(ViewController::new(
                    id,
                    Vec::new(),
                    ControllerStatus::PendingAddition,
                )?);
            }
        }
        let mut members = Vec::new();
        for m in st.members() {
            let status = if m.provisional.is_some() {
                MemberStatus::AddedNotFinal
            } else {
                MemberStatus::Active
            };
            let _ = HomeStatus::Home;
            members.push(ViewMember::new(
                m.request.signing.clone(),
                m.request.kind.clone(),
                m.terms.clone(),
                m.granted_seq,
                m.renewals.clone(),
                m.end_sessions.clone(),
                m.revoked_seq,
                status,
            )?);
        }
        let mut view = Self::from_parts_unverified(HistoryVerifierOutput {
            account: st.account().clone(),
            history: st.history().to_vec(),
            policies: st.policies.clone(),
            controllers,
            members,
            heads: view_heads(&objects.heads, st, now_ms),
            vouched_fork: matches!(verdict.stop, Some(Stop::Fork { .. })),
            principal_points: st
                .points
                .iter()
                .filter(|p| p.len() == 65)
                .cloned()
                .collect(),
        })?;
        // A truncated view could hide a signed regression. Keep failing closed there, at
        // unresolved conflicts and when either entry is absent from the verified history.
        if verdict.stop.is_none()
            && !verdict.conflicts.is_empty()
            && objects
                .heads
                .iter()
                .filter(|h| h.len() <= MAX_HEAD_ENVELOPE)
                .count()
                <= MAX_VIEW_HEADS
        {
            // Look up the branches only when a held head actually differs. The same
            // ancestry rule also applies to two heads above the original conflict.
            let mut entries = None;
            for envelope in &view.v.heads {
                let Some((seq, digest, _, _)) = head_claim(envelope) else {
                    continue;
                };
                let Some(winner) = index(seq).ok().and_then(|i| st.history().get(i)) else {
                    continue;
                };
                if winner == &digest {
                    continue;
                }
                let entries = entries.get_or_insert_with(|| {
                    objects
                        .entries
                        .iter()
                        .filter_map(|b| super::history::parse_entry(b).ok())
                        .map(|e| (e.env.digest.clone(), e))
                        .collect()
                });
                if super::history::home::displaced_by_rule_1(
                    entries,
                    &verdict.conflicts,
                    &digest,
                    winner,
                ) {
                    view.displaced.insert((seq, digest));
                }
            }
        }
        view.stopped = verdict.stopped;
        view.state = Some(Box::new(st.clone()));
        Ok(view)
    }
    /// Assemble a view from parts the caller vouches for, checking every structural invariant.
    /// Production code builds views with [`AccountView::from_history_verifier`]; this is for
    /// tests and tools, and anything it is given is outside this crate's guarantees.
    pub fn from_parts_unverified(v: HistoryVerifierOutput) -> Result<Self> {
        let held = v.history.len() as u64;
        require(held >= 1, "a view needs at least the genesis")?;
        require(
            v.history.iter().all(|d| is_digest(d)),
            "history digests must be 64 lowercase hex",
        )?;
        require(
            v.policies.first().is_some_and(|(s, _)| *s == 1),
            "the first policy is at seq 1",
        )?;
        require(
            v.policies.windows(2).all(|w| w[0].0 < w[1].0),
            "policies must be in increasing seq order",
        )?;
        require(
            v.policies.iter().all(|(s, _)| *s <= held),
            "a policy is beyond the held history",
        )?;
        let mut ids = BTreeSet::new();
        for c in &v.controllers {
            require(ids.insert(c.id.clone()), "duplicate controller in the view")?;
            require(
                c.versions.iter().all(|(s, _)| *s <= held),
                "a controller version is beyond the held history",
            )?;
        }
        let mut mids = BTreeSet::new();
        for m in &v.members {
            require(mids.insert(m.id.clone()), "duplicate member in the view")?;
            require(
                m.max_seq() <= held,
                "a member change is beyond the held history",
            )?;
        }
        require(v.heads.len() <= MAX_VIEW_HEADS, "too many head envelopes")?;
        require(
            v.heads.iter().all(|h| h.len() <= MAX_HEAD_ENVELOPE),
            "head envelope exceeds its bound",
        )?;
        Ok(Self {
            v,
            stopped: None,
            state: None,
            displaced: BTreeSet::new(),
        })
    }
    /// `Some(seq)` when the reader is **stopped** for the account (§1 "A stop"): its verdict on
    /// the authority entry at `seq` is `newerFormat`. A stopped view verifies no call, accepts
    /// no head and builds no link or call: each is `unavailable`, whatever S would be.
    pub fn stopped(&self) -> Option<u64> {
        self.stopped
    }
    /// Whether `id` is a current principal as `claim` at `now_ms` (§8.5): expiry, provisional
    /// additions, suspension and revocation judged one way. A view built by the history verifier
    /// asks its state's [`State::current_principal`]; a view assembled from parts the caller
    /// vouches for ([`AccountView::from_parts_unverified`]) has no state and is judged from the
    /// statuses it was given, the same questions in the same order.
    fn principal(
        &self,
        id: &str,
        claim: Claim<'_>,
        now_ms: i64,
    ) -> std::result::Result<(), NotCurrent> {
        if let Some(st) = &self.state {
            return st.current_principal(id, claim, now_ms).map(|_| ());
        }
        match claim {
            // Authority claims need the verified law. This test/tool view only
            // has the signing history and status of each descriptor.
            Claim::Controller { .. } => Err(NotCurrent::Absent),
            Claim::CallSigner { suspended_ok } => {
                let c = self
                    .v
                    .controllers
                    .iter()
                    .find(|c| c.id == id)
                    .ok_or(NotCurrent::Absent)?;
                c.latest().ok_or(NotCurrent::Absent)?;
                match c.status {
                    ControllerStatus::PendingAddition => return Err(NotCurrent::Absent),
                    ControllerStatus::AddedNotFinal => return Err(NotCurrent::Provisional),
                    ControllerStatus::Suspended if !suspended_ok => {
                        return Err(NotCurrent::Suspended)
                    }
                    _ => {}
                }
                Ok(())
            }
            Claim::Member | Claim::Home => {
                let m = self
                    .v
                    .members
                    .iter()
                    .find(|m| m.id == id)
                    .ok_or(NotCurrent::Absent)?;
                if m.revoked_seq.is_some() {
                    return Err(NotCurrent::Revoked);
                }
                if m.status == MemberStatus::AddedNotFinal {
                    return Err(NotCurrent::Provisional);
                }
                if m.expiry_at(u64::MAX).is_some_and(|e| now_ms > e) {
                    return Err(NotCurrent::Expired);
                }
                if matches!(claim, Claim::Home) && !m.is_current_home(now_ms) {
                    return Err(NotCurrent::Role);
                }
                Ok(())
            }
        }
    }
    /// The account.
    pub fn account(&self) -> &AccountId {
        &self.v.account
    }
    /// The status of controller `id` in this view.
    pub fn controller_status(&self, id: &str) -> Option<ControllerStatus> {
        self.v
            .controllers
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.status)
    }
    /// Held history digests.
    pub fn history(&self) -> &[String] {
        &self.v.history
    }
    /// The member's expiry and session generation for a long-lived stream opened by a
    /// verified call. A delegated stream also expires with its last (narrowest) link.
    pub fn stream_grant(&self, verified: &VerifiedCall) -> Option<(Option<i64>, u64)> {
        let CallSigner::Member(id) = &verified.call.signer else {
            return None;
        };
        let member = self.v.members.iter().find(|m| &m.id == id)?;
        let links = &verified.call.links;
        let expires = links
            .last()
            .map(|link| link.expires_ms)
            .or_else(|| member.expiry_at(verified.evaluated_at));
        let session = links
            .first()
            .and_then(|link| link.session)
            .unwrap_or(member.end_sessions.len() as u64);
        Some((expires, session))
    }
    fn policy_at(&self, seq: u64) -> Option<&Policy> {
        self.v
            .policies
            .iter()
            .rev()
            .find(|(s, _)| *s <= seq)
            .map(|(_, p)| p)
    }
    /// Current homes at `now_ms`: `(member ID, signing point)`. None for a stopped view: a
    /// stopped reader answers no question of currency (§1 "A stop").
    pub fn current_homes(&self, now_ms: i64) -> Vec<(String, Vec<u8>)> {
        if self.stopped.is_some() {
            return Vec::new();
        }
        self.v
            .members
            .iter()
            .filter(|m| self.principal(&m.id, Claim::Home, now_ms).is_ok())
            .map(|m| (m.id.clone(), m.signing.clone()))
            .collect()
    }
    /// Whether a new head of `home` is all that is missing to judge calls now (§12.3 step 4): it is a current home
    /// without a fresh head here, and with one the head quorum would be met.
    pub fn lacks_only_head_of(&self, home: &str, now_ms: i64) -> bool {
        let homes = self.current_homes(now_ms);
        let Some(policy) = self.policy_at(self.v.history.len() as u64) else { return false };
        if self.v.vouched_fork || !homes.iter().any(|(id, _)| id == home) {
            return false;
        }
        let fresh: BTreeSet<String> = self
            .v
            .heads
            .iter()
            .filter_map(|envelope| {
                let ctx = HeadContext { account: &self.v.account, history: &self.v.history, homes: &homes, now_ms };
                verify_head(envelope, ctx).ok()
            })
            .filter(|h| h.fresh(now_ms, policy.head_max_age()))
            .map(|h| h.by().to_string())
            .collect();
        !fresh.contains(home) && u64::try_from(fresh.len()).is_ok_and(|n| n + 1 == policy.head_quorum())
    }
}

/// The verifier's own configuration.
#[derive(Clone, Copy, Debug)]
pub struct CallConfig<'a> {
    /// The verifier's clock, ms.
    pub now_ms: i64,
    /// The verifier's own audiences.
    pub audiences: &'a [String],
    /// Call-ceremony origins per `rp`.
    pub call_origins: &'a BTreeMap<String, Vec<String>>,
    /// Purposes allowed for controller calls.
    pub controller_purposes: &'a [String],
    /// This verifier's own home endpoints, when it is a home of the account: there it accepts
    /// `colophon.history.read`, `colophon.home.read` and `colophon.home.write` without
    /// configuration, as §13.4 and §14 allow them.
    pub home_endpoints: &'a [String],
}

/// Who signed the call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallSigner {
    /// A member, by ID.
    Member(String),
    /// A controller, by ID.
    Controller(String),
}

/// A parsed link (§12.1).
#[derive(Clone, Debug)]
pub struct Link {
    env: RawEnvelope,
    account: String,
    from: String,
    pub(crate) to: Vec<u8>,
    session: Option<u64>,
    terms: Terms,
    not_before_ms: i64,
    expires_ms: i64,
}

/// A parsed call.
#[derive(Clone, Debug)]
pub struct Call {
    /// Exact body bytes.
    pub body: Vec<u8>,
    /// Body digest.
    pub digest: String,
    signature: Vec<u8>,
    assertion: Option<(Vec<u8>, Vec<u8>)>,
    /// The account named.
    pub account: String,
    /// `asOf`.
    pub as_of: (u64, String),
    /// The signer.
    pub signer: CallSigner,
    /// The acting key.
    pub key: Vec<u8>,
    links: Vec<Link>,
    /// Audience.
    pub audience: String,
    /// Purpose.
    pub purpose: String,
    /// Arguments.
    pub args: Value,
    /// `requestId` as sent.
    pub request_id: String,
    created_ms: i64,
    unknown: Unknown,
}

impl Call {
    /// Whether the call acts through links (a delegated key), not with the signer's own key.
    pub fn has_links(&self) -> bool {
        !self.links.is_empty()
    }
}

/// A call that passed every step, with its reservation left `Pending`.
#[derive(Clone, Debug)]
pub struct VerifiedCall {
    /// The call.
    pub call: Call,
    /// S, the seq the signer was evaluated at.
    pub evaluated_at: u64,
    /// The reservation key; the service completes or abandons it.
    pub replay_key: ReplayKey,
}

pub(crate) fn parse_link(text: &Value, first: bool, unknown: &mut Unknown) -> Result<Link> {
    let Value::String(text) = text else {
        return Err(malformed("links entries must be strings"));
    };
    let bytes = decode_base64(text, bounds::LINK_BODY * 2 + 4_096)?;
    let env = RawEnvelope::parse(&bytes, bounds::LINK_BODY, true)?;
    let mut o = Obj::new(env.value.clone(), "link")?;
    require(
        o.string("protocol")? == "colophon/link/5",
        "embedded link is not colophon/link/5",
    )?;
    let account = o.string("account")?;
    AccountId::parse(&account)?;
    let from = o.key_id("from")?;
    let mut to = o.obj("to")?;
    let to_point = to.bytes("signing", 65)?;
    require(
        super::descriptor::valid_point(&to_point),
        "link to.signing is not a valid point",
    )?;
    to.finish(unknown);
    let session = o.opt_uint("session")?;
    require(
        session.is_some() == first,
        "session is present exactly on the first link",
    )?;
    let terms = Terms::parse(o.value("terms")?, TermsKind::Link)?;
    unknown
        .0
        .extend(terms.unknown_outside_conditions().0.iter().cloned());
    let (_, not_before_ms) = o.date("notBefore")?;
    let (_, expires_ms) = o.date("expires")?;
    let _created = o.date("created")?;
    require(
        not_before_ms <= expires_ms,
        "link notBefore is after expires",
    )?;
    o.finish(unknown);
    Ok(Link {
        env,
        account,
        from,
        to: to_point,
        session,
        terms,
        not_before_ms,
        expires_ms,
    })
}

impl Call {
    /// §12.3 step 1: bounds, protocol, embedded links and well-formed fields. Unknown content
    /// is collected for step 8.
    pub fn parse(envelope: &[u8]) -> Result<Self> {
        require(
            envelope.len() <= bounds::CALL_BODY * 2 + 4 * bounds::CLIENT_DATA,
            "call envelope exceeds its bound",
        )?;
        let outer = super::encoding::strict_parse(envelope)?;
        let mut e = Obj::new(outer, "envelope")?;
        let body = decode_base64(&e.string("body")?, bounds::CALL_BODY)?;
        let assertion = match e.opt_obj("assertion")? {
            None => None,
            Some(mut a) => {
                let data = a.bytes("authenticatorData", bounds::CLIENT_DATA)?;
                let client = a.bytes("clientData", bounds::CLIENT_DATA)?;
                a.finish_closed()?;
                Some((data, client))
            }
        };
        let signature = decode_base64(
            &e.string("signature")?,
            if assertion.is_some() { 72 } else { 64 },
        )?;
        e.finish_closed()?;
        let value = canonical_body(&body, bounds::CALL_BODY)?;
        let mut unknown = Unknown::default();
        let mut o = Obj::new(value, "call")?;
        require(
            o.string("protocol")? == "colophon/call/5",
            "not a colophon/call/5 call",
        )?;
        let account = o.string("account")?;
        AccountId::parse(&account)?;
        let mut as_of = o.obj("asOf")?;
        let as_of_seq = as_of.uint("seq")?;
        require(as_of_seq >= 1, "asOf.seq must be at least 1")?;
        let as_of_digest = as_of.digest("digest")?;
        as_of.finish(&mut unknown);
        let signer_value = o.value("signer")?;
        let signer = match &signer_value {
            Value::Object(m) if m.len() == 1 => match m.iter().next() {
                Some((k, Value::String(id))) if k == "member" && super::ids::is_key_id(id) => {
                    CallSigner::Member(id.clone())
                }
                Some((k, Value::String(id))) if k == "controller" && super::ids::is_key_id(id) => {
                    CallSigner::Controller(id.clone())
                }
                _ => return Err(malformed("signer must be {member} or {controller}")),
            },
            _ => return Err(malformed("signer must be {member} or {controller}")),
        };
        let key = o.bytes("key", 65)?;
        require(
            super::descriptor::valid_point(&key),
            "key is not a valid point",
        )?;
        let links = match o.opt_nonempty_array("links")? {
            None => Vec::new(),
            Some(items) => {
                require(
                    matches!(signer, CallSigner::Member(_)),
                    "a controller call carries no links",
                )?;
                require(items.len() <= 4, "at most 4 links")?;
                items
                    .iter()
                    .enumerate()
                    .map(|(i, l)| parse_link(l, i == 0, &mut unknown))
                    .collect::<Result<Vec<_>>>()?
            }
        };
        let mut seen = BTreeSet::new();
        for l in &links {
            require(
                seen.insert(l.to.clone()),
                "a link to.signing repeats within the call (§3.3 rule 4)",
            )?;
        }
        let audience = o.string("audience")?;
        require(valid_audience(&audience), "invalid audience")?;
        let purpose = o.string("purpose")?;
        require(valid_purpose(&purpose), "invalid purpose")?;
        let args = o.value("args")?;
        require(args.is_object(), "args must be an object")?;
        require(
            canonical(&args)?.len() <= bounds::CALL_ARGS,
            "args exceed 16,384 bytes",
        )?;
        let request_id = o.string("requestId")?;
        decode_request_id(&request_id)?;
        let (_, created_ms) = o.date("created")?;
        o.finish(&mut unknown);
        if assertion.is_some() {
            require(
                matches!(signer, CallSigner::Controller(_)),
                "only a WebAuthn controller's call carries an assertion",
            )?;
        }
        Ok(Self {
            digest: digest(&body),
            body,
            signature,
            assertion,
            account,
            as_of: (as_of_seq, as_of_digest),
            signer,
            key,
            links,
            audience,
            purpose,
            args,
            request_id,
            created_ms,
            unknown,
        })
    }
    /// Whether a passkey or security key made this call, and if so whether it also checked who
    /// touched it (a fingerprint, a face or a PIN) and not only that someone did. A call
    /// whose authenticator says that nobody touched it has none, and is refused anyway (§4.3).
    pub fn user_verified(&self) -> Option<bool> {
        let flags = *self.assertion.as_ref()?.0.get(32)?;
        (flags & 0x01 != 0).then_some(flags & 0x04 != 0)
    }
    fn assertion_bytes(&self) -> Option<AssertionBytes<'_>> {
        self.assertion.as_ref().map(|(d, c)| AssertionBytes {
            authenticator_data: d,
            client_data: c,
        })
    }
    /// §12.3 step 2: possession, the signature over the body under `key` (and, for a WebAuthn
    /// controller's call, its assertion), before anything is looked up. [`verify_call`] runs
    /// exactly this as its step 2; a service may run it first to refuse a call cheaply only
    /// after possession, as §12.3 orders it.
    pub fn verify_possession(&self) -> Result<()> {
        match self.assertion_bytes() {
            None => verify_raw(&self.key, &self.body, &self.signature)
                .map_err(|e| bad_signature(format!("possession: {e}")))?,
            Some(a) => {
                verify_assertion_possession(&self.key, &self.body, &self.signature, a).map_err(
                    |e| match e {
                        SigFailure::ClientDataBound => malformed("clientData exceeds 8,192 bytes"),
                        e => bad_signature(format!("possession: {e}")),
                    },
                )?;
            }
        }
        Ok(())
    }
    /// The reservation key.
    pub fn replay_key(&self) -> ReplayKey {
        ReplayKey {
            account: self.account.clone(),
            audience: self.audience.clone(),
            acting_key: key_id(&self.key),
            purpose: self.purpose.clone(),
            request_id: self.request_id.clone(),
        }
    }
    /// The delegation terms and expiry of each link, from the member outward.
    pub fn link_terms(&self) -> impl Iterator<Item = (&Terms, i64)> {
        self.links.iter().map(|link| (&link.terms, link.expires_ms))
    }
}

/// `|a − b| ≤ window`, in checked arithmetic over any `i64` inputs.
fn within(a_ms: i64, b_ms: i64, window_ms: i128) -> bool {
    (i128::from(a_ms) - i128::from(b_ms)).abs() <= window_ms
}
fn secs(s: u64) -> i128 {
    i128::from(s) * 1_000
}
fn revoked() -> Failure {
    Failure::Refused(Reason::Revoked)
}
/// A signer that is not a current principal, as a call reports it (§12.3 step 5): expired is
/// `refused:expired`, anything else `refused:revoked`.
fn not_current(n: NotCurrent) -> Failure {
    match n {
        NotCurrent::Expired => refused(Reason::Expired),
        _ => revoked(),
    }
}
fn refused(r: Reason) -> Failure {
    Failure::Refused(r)
}
fn require_refused(ok: bool, reason: Reason) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Failure::Refused(reason))
    }
}
fn require_sig(ok: bool, why: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(bad_signature(why))
    }
}
/// §1 "A stop", §12.3 step 4: a stopped reader verifies no call and builds no link or call,
/// whatever S would be: `unavailable`. Every entry point that verifies or builds a call or link
/// consults this before it reads any authority state.
fn not_stopped(view: &AccountView) -> Result<()> {
    match view.stopped {
        Some(seq) => Err(Failure::Unavailable(format!(
            "stopped for the account at seq {seq}: newer format, update to continue"
        ))),
        None => Ok(()),
    }
}
fn index(seq: u64) -> Result<usize> {
    usize::try_from(seq.checked_sub(1).ok_or_else(|| malformed("seq 0"))?)
        .map_err(|_| malformed("seq"))
}

/// Read the claim for ancestry lookup. Only verify_head can authenticate it.
fn head_claim(envelope: &[u8]) -> Option<(u64, String, String, i64)> {
    let raw = RawEnvelope::parse(envelope, bounds::HEAD_BODY, false).ok()?;
    let a = &raw.value["authority"];
    Some((
        a["seq"].as_u64()?,
        a["digest"].as_str()?.to_owned(),
        raw.value["by"].as_str()?.to_owned(),
        super::encoding::parse_date(raw.value["issued"].as_str()?)?,
    ))
}

/// §12.3 step 4: S, the highest seq covered by `headQuorum` fresh heads of current homes, and
/// the policy at S made stricter by every later held policy.
fn evaluate_at_s(view: &AccountView, now_ms: i64) -> Result<(u64, Policy)> {
    evaluate(view, now_ms, false).map(|(s, p, _)| (s, p))
}

/// [`evaluate_at_s`], for a verifier (`signer` false) or for a call's own signer judging its call
/// before sending it (`signer` true). A signer may not hold the history its call is to fetch: a
/// fresh head that verifies but names an entry beyond the held history counts, for a signer
/// only, as covering the held history (S is never beyond what is held), and the third value says
/// that the signer is behind a home (§13.3: such a head is not wrong, the history is fetched
/// further). A verifier is never lenient: it fetches first (§12.3 step 4).
fn evaluate(view: &AccountView, now_ms: i64, signer: bool) -> Result<(u64, Policy, bool)> {
    // A stopped reader accepts no head (§1 "A stop").
    not_stopped(view)?;
    let v = &view.v;
    let held = v.history.len() as u64;
    let latest_policy = view
        .policy_at(held)
        .ok_or_else(|| Failure::Unavailable("no policy".into()))?;
    let homes = view.current_homes(now_ms);
    let mut best: BTreeMap<String, u64> = BTreeMap::new();
    let mut behind = false;
    let mut standing = Vec::new();
    let mut displaced = Vec::new();
    for envelope in &v.heads {
        let ctx = HeadContext {
            account: &v.account,
            history: &v.history,
            homes: &homes,
            now_ms,
        };
        let judged = if signer {
            verify_head_ahead(envelope, ctx)
        } else {
            verify_head(envelope, ctx)
        };
        match judged {
            Ok(h) => {
                if h.fresh(now_ms, latest_policy.head_max_age()) {
                    behind |= h.seq() > held;
                    let e = best.entry(h.by().to_string()).or_insert(0);
                    *e = (*e).max(h.seq().min(held));
                }
                if !view.displaced.is_empty() && h.seq() <= held {
                    standing.push(h);
                }
            }
            Err(Failure::Refused(Reason::Fork)) => {
                // verify_head authenticated this signature before reporting a fork.
                let (seq, digest, by, issued) =
                    head_claim(envelope).ok_or_else(|| refused(Reason::Fork))?;
                if !view.displaced.contains(&(seq, digest)) {
                    return Err(refused(Reason::Fork));
                }
                displaced.push((by, seq, issued));
            }
            Err(Failure::Unavailable(m)) if m.contains("not held") => {
                return Err(Failure::Unavailable(
                    "not fetched up to the highest head".into(),
                ))
            }
            // A head that doesn't verify is evidence of nothing and doesn't count.
            Err(_) => {}
        }
    }
    // A later signed head on the winning branch can cover the correction (§13.3).
    // The first such signature must be later. A refresh cannot erase a regression.
    // Never count a displaced head towards quorum or recheck a signature in this loop.
    for (by, seq, issued) in displaced {
        let first = standing
            .iter()
            .filter(|h| h.by() == by && h.seq() >= seq)
            .map(|h| h.issued_ms())
            .min();
        if first.is_none_or(|at| at <= issued) {
            return Err(refused(Reason::Fork));
        }
    }
    let quorum = usize::try_from(latest_policy.head_quorum()).unwrap_or(usize::MAX);
    if homes.is_empty() || quorum == 0 || best.len() < quorum {
        return Err(Failure::Unavailable(
            "too few fresh heads from current homes".into(),
        ));
    }
    let mut seqs: Vec<u64> = best.values().copied().collect();
    seqs.sort_unstable_by(|a, b| b.cmp(a));
    let s = seqs[quorum - 1];
    let mut policy = view
        .policy_at(s)
        .cloned()
        .ok_or_else(|| Failure::Unavailable("no policy at S".into()))?;
    for (_, later) in v.policies.iter().filter(|(seq, _)| *seq > s) {
        policy = policy.restrict_for_calls(later);
    }
    Ok((s, policy, behind))
}

/// §12.3 step 5 for a member: present, not revoked, not added without finality, not expired.
fn member_at_s<'a>(view: &'a AccountView, id: &str, s: u64, now_ms: i64) -> Result<&'a ViewMember> {
    let m = view
        .v
        .members
        .iter()
        .find(|m| m.id == id)
        .ok_or_else(revoked)?;
    // Grants after S don't count (§12.3 step 5).
    if m.granted_seq > s {
        return Err(revoked());
    }
    // Revocation and finality beyond S apply at once: current now, as §8.5 judges it.
    view.principal(id, Claim::Member, now_ms)
        .map_err(not_current)?;
    // A renewal after S doesn't count: the expiry is the one in force at S.
    if m.expiry_at(s).is_some_and(|e| now_ms > e) {
        return Err(refused(Reason::Expired));
    }
    Ok(m)
}

/// What a chain is judged at.
struct ChainAt<'a> {
    s: u64,
    now_ms: i64,
    policy: &'a Policy,
    principals: &'a BTreeSet<Vec<u8>>,
    /// Allow `notBefore` after the clock (a link built ahead of its use).
    future_not_before: bool,
}

/// §12.3 step 6: every binding, the acting key when there is one, then link by link.
fn check_chain(
    m: &ViewMember,
    links: &[Link],
    account: &str,
    acting: Option<&[u8]>,
    at: ChainAt<'_>,
) -> Result<()> {
    let mut prev_key: &[u8] = &m.signing;
    for l in links {
        require_sig(
            l.env.verify(prev_key).is_ok() && l.account == account && l.from == key_id(prev_key),
            "link does not verify under the previous key, or names another account or from",
        )?;
        prev_key = &l.to;
    }
    if let Some(key) = acting {
        require_sig(
            key == prev_key,
            "the acting key is not the last link's to.signing",
        )?;
    }
    let mut prev_terms: &Terms = &m.terms;
    let mut prev_expiry: Option<i64> = m.expiry_at(at.s);
    for (i, l) in links.iter().enumerate() {
        if i == 0 {
            require_refused(
                l.session == Some(m.end_sessions.len() as u64),
                Reason::Ended,
            )?;
        }
        let in_time = (at.future_not_before || l.not_before_ms <= at.now_ms)
            && at.now_ms <= l.expires_ms
            && prev_expiry.is_none_or(|e| l.expires_ms <= e)
            && i128::from(l.expires_ms) - i128::from(l.not_before_ms)
                <= secs(at.policy.link_max_age());
        require_refused(in_time, Reason::Expired)?;
        require_refused(l.terms.narrows(prev_terms), Reason::NotNarrower)?;
        if at.principals.contains(&l.to) {
            return Err(malformed(
                "a link's to.signing is a principal's key (§3.3 rule 4)",
            ));
        }
        prev_terms = &l.terms;
        prev_expiry = Some(l.expires_ms);
    }
    Ok(())
}

/// A parsed, checked link chain for the write side: the member's signing point and the
/// current expiry are read from the view, never supplied.
pub(crate) struct ChainParent {
    pub(crate) signing: Vec<u8>,
    pub(crate) first: bool,
}

/// The key that signs the next link of `member`'s chain after `prior` (the member's key, or
/// the last prior link's `to.signing`).
pub(crate) fn chain_parent(
    view: &AccountView,
    member: &str,
    prior: &[Vec<u8>],
) -> Result<ChainParent> {
    not_stopped(view)?;
    let m = view
        .v
        .members
        .iter()
        .find(|m| m.id == member)
        .ok_or_else(revoked)?;
    let mut signing = m.signing.clone();
    let mut unknown = Unknown::default();
    for (i, bytes) in prior.iter().enumerate() {
        let link = parse_link(
            &Value::String(super::encoding::encode_base64(bytes)),
            i == 0,
            &mut unknown,
        )?;
        signing = link.to;
    }
    Ok(ChainParent {
        signing,
        first: prior.is_empty(),
    })
}

/// The verifier's own judgement of `prior` followed by `link` for `member` over `view`: §12.3
/// steps 4, 5 and 6 with the verifier's code. A link whose `notBefore` is still in the future
/// passes (it may be built ahead of its use); every other rule is the call verifier's.
pub(crate) fn check_link_chain(
    view: &AccountView,
    member: &str,
    prior: &[Vec<u8>],
    link: &[u8],
    now_ms: i64,
) -> Result<()> {
    not_stopped(view)?;
    let (s, policy) = evaluate_at_s(view, now_ms)?;
    let m = member_at_s(view, member, s, now_ms)?;
    let mut unknown = Unknown::default();
    let mut links = Vec::new();
    for (i, bytes) in prior.iter().map(Vec::as_slice).chain([link]).enumerate() {
        links.push(parse_link(
            &Value::String(super::encoding::encode_base64(bytes)),
            i == 0,
            &mut unknown,
        )?);
    }
    let mut seen = BTreeSet::new();
    for l in &links {
        require(
            seen.insert(l.to.clone()),
            "a link to.signing repeats within the chain (§3.3 rule 4)",
        )?;
    }
    unknown.check()?;
    check_chain(
        m,
        &links,
        view.v.account.as_str(),
        None,
        ChainAt {
            s,
            now_ms,
            policy: &policy,
            principals: &view.v.principal_points,
            future_not_before: true,
        },
    )?;
    check_law_delegation(view, member, now_ms)
}

fn check_law_delegation(view: &AccountView, id: &str, now_ms: i64) -> Result<()> {
    require_refused(
        view.state
            .as_ref()
            .is_none_or(|s| s.member_granted_at(id, true, now_ms)),
        Reason::NotNarrower,
    )
}

/// Verify a call envelope (§12.3) over `view`. On success the reservation is `Pending` in
/// `store`; the service MUST complete or abandon it (§12.4).
pub fn verify_call(
    envelope: &[u8],
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
) -> Result<VerifiedCall> {
    verify(envelope, view, cfg, store, Mode::default())
}

/// One record a `colophon.home.write` call writes at a home (§14), as its path names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HomeWrite {
    /// `ops/<author>/<namespace>/…`.
    Record {
        /// The author ID the path names.
        author: String,
        /// The namespace the path names.
        namespace: String,
    },
    /// `history/<author>/<namespace>/…`: an earlier value of a live one.
    Earlier {
        /// The author ID the path names.
        author: String,
        /// The namespace the path names.
        namespace: String,
    },
    /// `state/<author>/<namespace>/<slot>.json`.
    Live {
        /// The author ID the path names.
        author: String,
        /// The namespace the path names.
        namespace: String,
    },
    /// `blobs/<digest>`: content-addressed, it names no author.
    Blob,
}

/// [`verify_call`] at a home for a `colophon.home.write` call that writes `writes` (§14: "to
/// any member writing only paths under its own author ID"). Besides what [`verify_call`] allows,
/// a current member is allowed when every write is under its own author ID (in a 1.0 library a
/// record may be under anyone's, and its own needs no grant any more) in a namespace its terms grant (`propose` or more for a record, `write` for a live value), or is a blob chunk
/// and its terms grant `propose` or more in some namespace; through links, every link's terms
/// must also grant `colophon.home.write` at the audience. Nothing else changes: the member must
/// pass steps 1–6 as for any call, so a revoked, expired or ended member is refused there.
pub fn verify_home_write(
    envelope: &[u8],
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
    writes: &[HomeWrite],
) -> Result<VerifiedCall> {
    verify(
        envelope,
        view,
        cfg,
        store,
        Mode {
            writes,
            names_writes: true,
            ..Mode::default()
        },
    )
}

/// The `args` a home binds a call to (§14, as a home checks it): exactly the method, the path
/// and query relative to the home's base as sent, and the lowercase hex SHA-256 of the request
/// body (of the empty string when there is none). One function, used by a home to check a call
/// and by a signer to build one.
pub fn home_call_args(method: &str, path: &str, body_sha256: &str) -> Value {
    serde_json::json!({"method": method, "path": path, "body": body_sha256})
}

/// The purpose a signer gives a call to a home: `colophon.home.read` for GET and HEAD,
/// `colophon.home.write` otherwise (§14). For a request with a known path, use
/// [`home_purposes`], which also recognizes the batch read route.
pub fn home_call_purpose(method: &str) -> &'static str {
    if is_read(method) {
        HOME_READ
    } else {
        HOME_WRITE
    }
}

/// The purposes a home accepts for a request with `method` at `path` (relative to the home's
/// base, as sent): for GET and HEAD, `colophon.home.read`, and `colophon.history.read` too when
/// the path serves the history ([`home_path_serves_history`]; §12.3 step 7 and §13.4 limit that
/// purpose to the history). `POST /records/batch` and the inbox of join requests
/// ([`is_inbox_path`]) take only `colophon.home.read`. Other
/// requests take `colophon.home.write`.
pub fn home_purposes(method: &str, path: &str) -> &'static [&'static str] {
    if method == "POST" && path == "/records/batch" {
        &[HOME_READ]
    } else if is_inbox_path(path) || path == "/readers" {
        // Who follows the library (`super::readers`) and the inbox of join requests
        // (`super::inbox`) are beside the library, not in it: listing them and declining a
        // request write nothing a member's terms govern.
        &[HOME_READ]
    } else if method == "POST" && path == "/stream/ticket" {
        &[HOME_STREAM]
    } else if !is_read(method) {
        &[HOME_WRITE]
    } else if home_path_serves_history(path) {
        &[HOME_READ, HISTORY_READ]
    } else {
        &[HOME_READ]
    }
}

/// Whether `path` (relative to a home's base) is the inbox of join requests: `/requests`,
/// `/requests/<member ID>` or `/requests/<member ID>/decline` (`super::inbox`).
pub fn is_inbox_path(path: &str) -> bool {
    match path.strip_prefix("/requests") {
        Some("") => true,
        Some(rest) => {
            let rest = rest.strip_prefix('/').unwrap_or("-");
            let id = rest.strip_suffix("/decline").unwrap_or(rest);
            super::ids::is_key_id(id)
        }
        None => false,
    }
}

/// Whether `path` (relative to a home's base, as sent, its query ignored) serves the history,
/// transitions, vetoes, receipts or the head (§13.4): `/authority`, `/pending`,
/// `/pending/<digest>`, and `/records/<p>` for `p` an authority entry, a
/// transition or veto, a receipt or a head by the record store's path grammar. Everything else
/// (the change feed, records, live values, blob chunks, anything that does not parse) does not.
pub fn home_path_serves_history(path: &str) -> bool {
    use super::engine::paths::{classify, Kind};
    let bare = path.split('?').next().unwrap_or_default();
    if matches!(bare, "/authority" | "/pending") {
        return true;
    }
    if let Some(d) = bare.strip_prefix("/pending/") {
        return d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit());
    }
    bare.strip_prefix("/records/").is_some_and(|p| {
        matches!(
            classify(p),
            Some(Kind::Authority(_) | Kind::Pending | Kind::Receipt | Kind::Head)
        )
    })
}

fn is_read(method: &str) -> bool {
    matches!(method, "GET" | "HEAD")
}

/// What a `PUT {base}/records/<record_path>` writes, by the record store's path grammar (§14): a
/// record or engagement evidence under its author and namespace, a live value, or a blob chunk.
/// `None` for anything else (a head, the history, which arrive otherwise, or a path that does not
/// parse). One function, used by a home to judge a write and by a signer to build its call.
pub fn home_record_writes(record_path: &str) -> Option<Vec<HomeWrite>> {
    use super::engine::paths::{classify, Kind};
    match classify(record_path)? {
        Kind::Op {
            author, namespace, ..
        } => Some(vec![HomeWrite::Record { author, namespace }]),
        Kind::History => {
            let mut parts = record_path.split('/');
            let (_, author, namespace) = (parts.next()?, parts.next()?, parts.next()?);
            Some(vec![HomeWrite::Earlier {
                author: author.to_string(),
                namespace: namespace.to_string(),
            }])
        }
        Kind::Live {
            author, namespace, ..
        } => Some(vec![HomeWrite::Live { author, namespace }]),
        Kind::Blob(_) => Some(vec![HomeWrite::Blob]),
        _ => None,
    }
}

/// One request at a home, as the home received it (or as a signer will send it).
#[derive(Clone, Copy, Debug)]
pub struct HomeRequest<'a> {
    /// The HTTP method, upper case.
    pub method: &'a str,
    /// The path and query relative to the home's base, exactly as sent.
    pub path: &'a str,
    /// The lowercase hex SHA-256 of the request body (of the empty string when none).
    pub body_sha256: &'a str,
    /// What the request writes ([`home_record_writes`]); empty for a read.
    pub writes: &'a [HomeWrite],
}

/// Verify a call that came with a request at a home (§12.3, §13.4, §14): its purpose fits the
/// method and path ([`home_purposes`], else `refused:outOfScope`, judged in §12.3's order: after
/// parsing, possession, audience, window and replay look-up and the stop, before any history is
/// read, and reserving nothing); then [`verify_call`], or [`verify_home_write`] for a write that names what it writes;
/// and the call's `args` are exactly [`home_call_args`] for this request (else
/// `refused:outOfScope`, and nothing is reserved). The rule a home applies and a signer builds
/// by ([`check_home_call_as_signer`]).
pub fn verify_home_request(
    envelope: &[u8],
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
    req: &HomeRequest<'_>,
) -> Result<VerifiedCall> {
    home_request(envelope, view, cfg, store, req, false)
}

/// A call parsed from the envelope it came in ([`ParsedCall::parse`]), for a verifier that looks
/// at it before verifying it (its purpose, say) and verifies it without parsing it again. Read
/// only: what is verified is exactly what was signed.
#[derive(Clone, Debug)]
pub struct ParsedCall(Call);
impl ParsedCall {
    /// [`Call::parse`] of the envelope.
    pub fn parse(envelope: &[u8]) -> Result<Self> {
        Call::parse(envelope).map(Self)
    }
    /// The parsed call.
    pub fn call(&self) -> &Call {
        &self.0
    }
}

/// [`verify_call`] for a call parsed already ([`ParsedCall`]): the same rule and the same
/// refusals in the same order, without parsing the envelope again.
pub fn verify_call_parsed(
    call: ParsedCall,
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
) -> Result<VerifiedCall> {
    verify_parsed(call.0, view, cfg, store, Mode::default())
}

/// A membership proof ([`MEMBERSHIP`]): the same pipeline as [`verify_call_parsed`] (possession,
/// audience, window, replay, history, the member current at S), but the purpose must be
/// [`MEMBERSHIP`], the signer a member acting with its own key, and no grant is asked for. The
/// service binds the call to its request (the library and tunnel it names) as for any call.
pub fn verify_membership_call_parsed(
    call: ParsedCall,
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
) -> Result<VerifiedCall> {
    verify_parsed(
        call.0,
        view,
        cfg,
        store,
        Mode {
            membership: true,
            ..Mode::default()
        },
    )
}

/// [`verify_home_request`] for a call the home has already parsed ([`ParsedCall`]) from the
/// envelope that came with the request (to look at its purpose before any history work, say): the
/// same rule and the same refusals in the same order, without parsing the envelope again.
pub fn verify_home_request_parsed(
    call: ParsedCall,
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
    req: &HomeRequest<'_>,
) -> Result<VerifiedCall> {
    home_request_with(call.0, view, cfg, store, req, false, &[])
}

/// The signer's own judgement of a call it built for a request at a home, before it sends it:
/// [`verify_home_request`] with a fresh replay store, except where the signer cannot know what
/// the home knows because it is behind the home's fresh head (it has not fetched the history the
/// call is for): S is then judged at the signer's held history, and a signer that does not find
/// itself there may still read with its own key (an approval it has not fetched yet), and one past
/// its end may still ask for the history (a renewal it has not fetched yet). Everything
/// the signer does know is judged by the verifier's own code: a signer that holds its own
/// revocation or ended session, or a call for another request, is refused.
pub fn check_home_call_as_signer(
    envelope: &[u8],
    view: &AccountView,
    cfg: &CallConfig<'_>,
    req: &HomeRequest<'_>,
) -> Result<()> {
    let mut store = super::replay::MemoryReplayStore::new();
    home_request(envelope, view, cfg, &mut store, req, true).map(|_| ())
}

/// [`check_home_call_as_signer`] for `POST /records/batch` serving `paths`: the signer's own
/// judgement of a batch call by the home's rule ([`verify_home_batch`]), so a signer refuses
/// exactly the batches a home refuses for a path out of the scope of its terms or links.
pub fn check_home_batch_as_signer(
    envelope: &[u8],
    view: &AccountView,
    cfg: &CallConfig<'_>,
    req: &HomeRequest<'_>,
    paths: &[String],
) -> Result<()> {
    let mut store = super::replay::MemoryReplayStore::new();
    home_request_with(
        Call::parse(envelope)?,
        view,
        cfg,
        &mut store,
        req,
        true,
        paths,
    )
    .map(|_| ())
}

/// [`verify_home_request`] for `POST /records/batch` serving `paths` (record paths relative to
/// `{base}/records/`). A batch must not reach further than single-record reads: besides the
/// conditions on the batch's own `args`, the conditions of the member's terms and of every link
/// must hold for the `args` a single `GET {base}/records/<path>` would carry
/// ([`home_call_args`] with the empty body), for every path. Any path out of scope refuses the
/// whole batch with `refused:outOfScope` at §12.3 step 7, reserving nothing.
pub fn verify_home_batch(
    envelope: &[u8],
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
    req: &HomeRequest<'_>,
    paths: &[String],
) -> Result<VerifiedCall> {
    home_request_with(Call::parse(envelope)?, view, cfg, store, req, false, paths)
}

/// [`verify_home_batch`] for a call parsed already ([`verify_home_request_parsed`]).
pub fn verify_home_batch_parsed(
    call: ParsedCall,
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
    req: &HomeRequest<'_>,
    paths: &[String],
) -> Result<VerifiedCall> {
    home_request_with(call.0, view, cfg, store, req, false, paths)
}

fn home_request(
    envelope: &[u8],
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
    req: &HomeRequest<'_>,
    signer: bool,
) -> Result<VerifiedCall> {
    home_request_with(Call::parse(envelope)?, view, cfg, store, req, signer, &[])
}

fn home_request_with(
    call: Call,
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
    req: &HomeRequest<'_>,
    signer: bool,
    batch_paths: &[String],
) -> Result<VerifiedCall> {
    let bound = home_call_args(req.method, req.path, req.body_sha256);
    let purposes = home_purposes(req.method, req.path);
    let writes = if purposes.contains(&HOME_WRITE) {
        req.writes
    } else {
        &[]
    };
    verify_parsed(
        call,
        view,
        cfg,
        store,
        Mode {
            writes,
            bound: Some(&bound),
            signer,
            purposes: Some(purposes),
            names_writes: false,
            // Route upkeep (listing, registering and deleting its own routes) is available
            // even to a suspended or recover-only controller: it is how such a key keeps
            // hearing of pending changes. Member links still need an explicit service grant.
            route_write: is_route_upkeep(req.method, req.path),
            history_write: req.method == "POST" && matches!(req.path, "/authority" | "/pending"),
            batch_paths,
            release_copy: req.method == "POST"
                && req
                    .path
                    .strip_prefix("/release?generation=")
                    .is_some_and(|generation| super::encoding::is_lower_hex(generation, 32)),
            history_read: req.method == "GET"
                && req.path.split('?').next() == Some("/authority"),
            membership: false,
        },
    )
}

/// Whether a request at a home is notice-route upkeep: `GET /routes`, `POST /routes` (register
/// or replace one's own route), or `DELETE /routes/<64 lowercase hex>`.
pub fn is_route_upkeep(method: &str, path: &str) -> bool {
    match method {
        "GET" | "POST" => path == "/routes",
        "DELETE" => path
            .strip_prefix("/routes/")
            .is_some_and(super::home_stream::is_route_id),
        _ => false,
    }
}

/// Whether a member's grants cover a home write, before checking links and conditions. `law` says
/// what the library's law lets the member write, which may be less than its terms. In a 1.0 library
/// (`v1`) whoever may write in a section also hands in what others signed there under `ops/`, and anyone what
/// it signed itself: later clocks are measured from it (`recordClocks` in `format.json`).
pub(crate) fn member_allows_home_write(
    id: &str,
    terms: &Terms,
    endpoint: &str,
    writes: &[HomeWrite],
    v1: bool,
    law: impl Fn(&str, super::terms::Access) -> bool,
) -> bool {
    if terms.allows(endpoint, HOME_WRITE) {
        return true;
    }
    use super::terms::Access;
    // A path does not say the level a record was written at, and a law may let a member write
    // without letting it propose. The record itself is judged at its own level.
    let grants = |ns: &str, needed: Access| {
        let held = terms.records().unwrap_or_default();
        [Access::Propose, Access::Write].into_iter().any(|level| {
            level >= needed
                && held.iter().any(|e| e.namespace == ns && e.access >= level)
                && law(ns, level)
        })
    };
    !writes.is_empty()
        && writes.iter().all(|w| match w {
            HomeWrite::Record { author, namespace } => {
                (v1 && author == id)
                    || ((v1 || author == id) && grants(namespace, Access::Propose))
            }
            HomeWrite::Earlier { author, namespace } => {
                author == id && grants(namespace, Access::Propose)
            }
            HomeWrite::Live { author, namespace } => {
                author == id && grants(namespace, Access::Write)
            }
            HomeWrite::Blob => terms
                .records()
                .is_some_and(|rs| rs.iter().any(|e| grants(&e.namespace, Access::Propose))),
        })
}

pub(crate) fn controller_allows_call(
    at_s: &Controller,
    latest: &Controller,
    audience: &str,
    purpose: &str,
) -> bool {
    let both = |r: &Role| at_s.has(r) && latest.has(r);
    both(&Role::Approve)
        || both(&Role::Control)
        || (both(&Role::Sign)
            && [at_s, latest].iter().all(|c| {
                c.audiences()
                    .is_some_and(|a| a.iter().any(|s| s == audience))
            }))
        || (both(&Role::Recover) && purpose == HISTORY_READ)
}

/// How [`verify`] runs: what a home write writes, the `args` a home binds the call to, and
/// whether the call's own signer is judging it.
#[derive(Clone, Copy, Default)]
struct Mode<'a> {
    writes: &'a [HomeWrite],
    bound: Option<&'a Value>,
    signer: bool,
    /// The purposes the request at a home allows ([`home_purposes`]); another is
    /// `refused:outOfScope`, judged after possession and the stop, before any history is read.
    purposes: Option<&'a [&'a str]>,
    /// A home write must name what it writes (`malformed` otherwise), judged at the same point.
    names_writes: bool,
    route_write: bool,
    /// The request hands in history (`POST /authority`, `POST /pending`), the one write of a key that only recovers.
    history_write: bool,
    /// The record paths a batch read serves ([`verify_home_batch`]): the conditions of the
    /// member's and every link's terms must also hold for the `args` a single `GET` of each.
    batch_paths: &'a [String],
    /// A `GET` of the library's history (`/authority`).
    history_read: bool,
    release_copy: bool,
    /// A membership proof ([`verify_membership_call_parsed`]).
    membership: bool,
}

fn verify(
    envelope: &[u8],
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
    mode: Mode<'_>,
) -> Result<VerifiedCall> {
    // 1. Parse.
    verify_parsed(Call::parse(envelope)?, view, cfg, store, mode)
}

/// [`verify`] from step 2, for a call parsed already.
fn verify_parsed(
    call: Call,
    view: &AccountView,
    cfg: &CallConfig<'_>,
    store: &mut dyn ReplayStore,
    mode: Mode<'_>,
) -> Result<VerifiedCall> {
    let writes = mode.writes;
    let v = &view.v;
    // 2. Possession, under `key`, before anything is looked up.
    call.verify_possession()?;
    // 3. Audience, window, read-only replay look-up.
    require_refused(
        cfg.audiences.iter().any(|a| a == &call.audience),
        Reason::Audience,
    )?;
    require_refused(
        within(call.created_ms, cfg.now_ms, i128::from(MAX_WINDOW_MS)),
        Reason::Window,
    )?;
    let replay_key = call.replay_key();
    if let Some(existing) = store.lookup(&replay_key, cfg.now_ms) {
        return Err(refused(if existing.digest() == call.digest {
            Reason::Replay
        } else {
            Reason::Conflict
        }));
    }
    // 4. History and heads.
    // A stopped reader: `unavailable`, whatever S would be and whatever the call names.
    not_stopped(view)?;
    // The request's own rules at a home (§13.4, §14), in the pipeline's order: after possession
    // and the stop, and before any history is read, so a call for another kind of request
    // (a `colophon.history.read` call at a record path) is refused and reserves nothing.
    if let Some(allowed) = mode.purposes {
        require_refused(allowed.contains(&call.purpose.as_str()), Reason::OutOfScope)?;
    }
    if mode.names_writes {
        require(!writes.is_empty(), "a home write names what it writes")?;
    }
    // The membership purpose is reserved: only the membership verifier takes it, from a member's
    // own key, and that verifier takes nothing else.
    if mode.membership || call.purpose == MEMBERSHIP {
        require_refused(
            mode.membership
                && call.purpose == MEMBERSHIP
                && call.links.is_empty()
                && matches!(call.signer, CallSigner::Member(_)),
            Reason::OutOfScope,
        )?;
    }
    if call.account != v.account.as_str() {
        return Err(Failure::Unavailable(
            "no verified history for this account".into(),
        ));
    }
    let held = v.history.len() as u64;
    let (as_of_seq, as_of_digest) = &call.as_of;
    if *as_of_seq > held {
        return Err(Failure::Unavailable(
            "asOf is beyond the held history".into(),
        ));
    }
    if &v.history[index(*as_of_seq)?] != as_of_digest {
        return Err(refused(Reason::Fork));
    }
    let combined = view
        .state
        .as_deref()
        .filter(|state| mode.history_read && state.combined_frozen());
    let closed_release = view
        .state
        .as_deref()
        .filter(|state| mode.release_copy && state.is_closed_test_copy());
    let (s, policy, behind) = if combined.is_some() {
        // A terminal branch has no current home to sign a fresh head. This exception is
        // restricted to direct member reads of its authority history.
        require_refused(
            call.links.is_empty()
                && cfg
                    .home_endpoints
                    .iter()
                    .any(|endpoint| endpoint == &call.audience)
                && matches!(call.signer, CallSigner::Member(_)),
            Reason::OutOfScope,
        )?;
        (
            held,
            view.policy_at(held)
                .cloned()
                .ok_or_else(|| malformed("missing policy"))?,
            false,
        )
    } else if mode.release_copy && (mode.signer || closed_release.is_some()) {
        // The signer can use its verified history. A frozen library has no fresh head,
        // so its home judges release against the verified terminal history.
        (
            held,
            view.policy_at(held)
                .cloned()
                .ok_or_else(|| malformed("missing policy"))?,
            false,
        )
    } else {
        match evaluate(view, cfg.now_ms, mode.signer) {
            // The home's head stands on another entry than ours. Only its history says which of
            // the two stands (§8.6), so the signer may still ask that home for it.
            Err(Failure::Refused(Reason::Fork))
                if mode.signer
                    && !v.vouched_fork
                    && mode.history_read
                    && call.links.is_empty()
                    && cfg.home_endpoints.iter().any(|e| e == &call.audience) =>
            {
                let policy = view.policy_at(held).cloned().ok_or_else(|| malformed("missing policy"))?;
                (held, policy, false)
            }
            judged => judged?,
        }
    };
    require_refused(
        within(call.created_ms, cfg.now_ms, secs(policy.call_window())),
        Reason::Window,
    )?;
    let at_home = cfg.home_endpoints.iter().any(|e| e == &call.audience)
        && HOME_PURPOSES.contains(&call.purpose.as_str());
    if v.vouched_fork {
        return Err(refused(Reason::Fork));
    }
    // A library that is closing takes no more records, so what its last reader finds is all there is.
    // The home decides: a writer may not have read the entry yet.
    require_refused(
        mode.signer || writes.is_empty() || view.state.as_deref().is_none_or(|state| !state.closing()),
        Reason::NotGranted,
    )?;
    // 5. Signer at S, with removals beyond S applied.
    let mut undecidable = false;
    let mut law_unknown = false;
    let mut member: Option<&ViewMember> = None;
    // A signer behind a home that does not find itself in what it holds, or whose time ran out there, cannot
    // know its own standing (an approval or a renewal it has not fetched yet): it may still ask that home, with
    // its own key, and the home, which holds the history, decides (§12.3 step 5 there).
    let mut standing_unknown = false;
    // A controller acts with its own key, so a call whose controller ID is not its key's ID can
    // never pass. It is refused as an absent controller is, before the ID is looked up: a caller
    // that does not hold a controller's key learns nothing about that controller (0.5.7).
    if let CallSigner::Controller(id) = &call.signer {
        require_refused(id == &key_id(&call.key), Reason::Revoked)?;
    }
    if mode.release_copy {
        require_refused(
            at_home && call.links.is_empty() && matches!(call.signer, CallSigner::Controller(_)),
            Reason::OutOfScope,
        )?;
    }
    match &call.signer {
        CallSigner::Controller(id) => {
            let (at_s, latest) = if let Some(state) = closed_release {
                // The freeze ends current standing. The directory still verifies the key,
                // and the release check below requires its authority immediately before the freeze.
                let key = state.signer_directory().get(id).ok_or_else(revoked)?;
                (key, key)
            } else {
                let vc = v
                    .controllers
                    .iter()
                    .find(|c| &c.id == id)
                    .ok_or_else(revoked)?;
                match (vc.at(s), vc.latest()) {
                    (Some(at_s), Some(latest)) if !vc.removed_after(s) => (at_s, latest),
                    _ => return Err(revoked()),
                }
            };
            if mode.release_copy {
                require_refused(
                    view.state.as_deref().is_some_and(|state| {
                        state.can_release_test_copy(id, cfg.now_ms.max(state.last_issued_ms()))
                            && state.test_copy_release_home().is_some_and(|endpoint| {
                                endpoint.trim_end_matches('/')
                                    == call.audience.trim_end_matches('/')
                            })
                    }),
                    Reason::OutOfScope,
                )?;
            } else {
                // Current now (§8.5): present, final, and not suspended unless the call is the one a
                // suspended key may make. Roles are judged below, at S and latest together.
                view.principal(
                    id,
                    Claim::CallSigner {
                        suspended_ok: call.purpose == HISTORY_READ || (at_home && mode.route_write),
                    },
                    cfg.now_ms,
                )
                .map_err(|_| revoked())?;
                // Route upkeep is open to any controller at its own home (see `Mode::route_write`).
                let role_ok = match view.state.as_deref().filter(|st| st.adopted()) {
                    Some(st) => {
                        let answer =
                            st.controller_answers_call(latest, &call.audience, &call.purpose, cfg.now_ms);
                        law_unknown = answer == Answer::Unknown;
                        let request = mode.purposes.is_some() || !mode.writes.is_empty();
                        let beyond = call.purpose == HOME_WRITE
                            && request
                            && !mode.history_write
                            && st.only_recovers(id, cfg.now_ms);
                        answer != Answer::No && !beyond
                    }
                    None => {
                        (at_home && mode.route_write)
                            || controller_allows_call(at_s, latest, &call.audience, &call.purpose)
                    }
                };
                require_refused(role_ok, Reason::OutOfScope)?;
            }
            require_sig(
                latest.key().signing() == call.key.as_slice()
                    && at_s.key().signing() == call.key.as_slice(),
                "controller key differs from the call key",
            )?;
            // The call must meet both states' form and UV requirements.
            let uv = at_s.verification() || latest.verification();
            let mut origin: Option<String> = None;
            for c in [at_s, latest] {
                match (c.key().form(), call.assertion_bytes()) {
                    (KeyForm::Unknown(_), _) => undecidable = true,
                    (KeyForm::Raw { .. }, None) => {}
                    (KeyForm::WebAuthn(w), Some(a)) => {
                        let ok = verify_webauthn(
                            c.key().signing(),
                            w,
                            &call.body,
                            &call.signature,
                            a,
                            uv,
                            OriginRule::General,
                        )
                        .map_err(|e| match e {
                            SigFailure::ClientDataBound => {
                                malformed("clientData exceeds 8,192 bytes")
                            }
                            e => bad_signature(e.to_string()),
                        })?;
                        origin = Some(ok.origin);
                    }
                    _ => {
                        return Err(bad_signature(
                            "the call's form disagrees with the controller's descriptor",
                        ))
                    }
                }
            }
            if let (Some(origin), Some(w)) = (origin, latest.key().webauthn()) {
                let configured = cfg
                    .call_origins
                    .get(w.rp())
                    .is_some_and(|list| list.iter().any(|o| o == &origin));
                // A home's own history read (§4.3 "Call origins", §13.4, 0.5.7): an origin the
                // controller's descriptor allows for authority signatures, at S and latest, is a
                // call-ceremony origin of every home for `colophon.history.read` at its own
                // endpoints. Such an origin can already sign the entries that add a member, so
                // reading the history from it grants nothing new.
                let authority = at_home
                    && call.purpose == HISTORY_READ
                    && [at_s, latest].iter().all(|c| {
                        c.key()
                            .webauthn()
                            .is_some_and(|w| w.authority_origin_allowed(&origin))
                    });
                require_refused(configured || authority, Reason::Origin)?;
            }
        }
        CallSigner::Member(id) if combined.is_some() => {
            let state = combined.ok_or_else(revoked)?;
            state
                .combined_history_reader(id, cfg.now_ms)
                .map_err(not_current)?;
            member = Some(v.members.iter().find(|m| &m.id == id).ok_or_else(revoked)?);
        }
        CallSigner::Member(id) => match member_at_s(view, id, s, cfg.now_ms) {
            Ok(m) => member = Some(m),
            Err(_)
                if mode.signer
                    && behind
                    && at_home
                    && call.links.is_empty()
                    && call.purpose != HOME_WRITE
                    && !v.members.iter().any(|m| &m.id == id) =>
            {
                standing_unknown = true;
            }
            Err(e) if mode.signer => {
                // Its time ran out in the history it holds, by its terms or by the law. Behind the home it may have
                // been given a later end, so it may ask for the history, and only that.
                let ran_out = matches!(e, Failure::Refused(Reason::Expired));
                let own_key = v.members.iter().any(|m| &m.id == id && m.signing == call.key);
                if !ran_out {
                    return Err(e);
                }
                if !(behind && at_home && mode.history_read && call.links.is_empty() && own_key) {
                    return Err(refused(Reason::Expired));
                }
                standing_unknown = true;
            }
            Err(e) => return Err(e),
        },
    }
    // 6. Chain: first every binding and the acting key (badSignature), then link by link.
    if let Some(m) = member {
        check_chain(
            m,
            &call.links,
            &call.account,
            Some(&call.key),
            ChainAt {
                s,
                now_ms: cfg.now_ms,
                policy: &policy,
                principals: &v.principal_points,
                future_not_before: false,
            },
        )?;
    }
    if let Some(m) = member.filter(|_| !call.links.is_empty()) {
        check_law_delegation(view, &m.id, cfg.now_ms)?;
    }
    // 7. Purpose. Conditions are three-valued: false refuses, unknown waits for step 8.
    let mut condition_unknown = false;
    match member {
        // A home read with the member's own key, as a current member may (checked above).
        None if standing_unknown => {}
        // A membership proof asks for no grant: being a current member at S is the whole claim.
        Some(_) if mode.membership => {}
        Some(m) => {
            let home_read = at_home && call.links.is_empty() && call.purpose != HOME_WRITE;
            let grant_allows = if at_home && call.purpose == HOME_WRITE {
                let law = |ns: &str, need| {
                    view.state
                        .as_deref()
                        .is_none_or(|state| state.may_store(&m.id, ns, need, cfg.now_ms))
                };
                let v1 = view.state.as_deref().is_some_and(|state| state.is_v1());
                member_allows_home_write(&m.id, &m.terms, &call.audience, writes, v1, law)
                    || (mode.route_write && call.links.is_empty())
            } else {
                m.terms.allows(&call.audience, &call.purpose)
            };
            let allowed = home_read
                || (grant_allows
                    && call
                        .links
                        .iter()
                        .all(|l| l.terms.allows(&call.audience, &call.purpose)));
            require_refused(allowed, Reason::OutOfScope)?;
            let on = |args: &Value| {
                Truth::all(
                    std::iter::once(m.terms.conditions_on(args))
                        .chain(call.links.iter().map(|l| l.terms.conditions_on(args))),
                )
            };
            // A batch read: each path as a single-record GET would carry it, too.
            let empty = digest(b"");
            let truth = Truth::all(
                std::iter::once(on(&call.args)).chain(
                    mode.batch_paths
                        .iter()
                        .map(|p| on(&home_call_args("GET", &format!("/records/{p}"), &empty))),
                ),
            );
            require_refused(truth != Truth::False, Reason::OutOfScope)?;
            condition_unknown = truth == Truth::Unknown;
        }
        None => require_refused(
            at_home || cfg.controller_purposes.iter().any(|p| p == &call.purpose),
            Reason::OutOfScope,
        )?,
    }
    // 8. Extensions: unknown content in the call, links and every terms object used, including
    // terms supplied by the view; an undecided condition; a key of unknown form.
    call.unknown.check()?;
    if let Some(m) = member {
        m.terms.unknown_outside_conditions().check()?;
    }
    if condition_unknown {
        return Err(Failure::NewerFormat(
            "an unknown condition operator decided the call".into(),
        ));
    }
    if undecidable {
        return Err(Failure::NewerFormat(
            "the controller's key has an unknown form".into(),
        ));
    }
    if law_unknown {
        return Err(crate::v05::history::law::cannot_tell());
    }
    // A home's binding of the call to the request it arrived on (§14 as the home checks it): a
    // call made for another request is out of its scope, and nothing is reserved for it.
    if let Some(bound) = mode.bound {
        require_refused(&call.args == bound, Reason::OutOfScope)?;
    }
    // Reservation, after every step and before any effect.
    match store.reserve(&replay_key, &call.digest, cfg.now_ms) {
        Reservation::Reserved => {}
        Reservation::Replay => return Err(refused(Reason::Replay)),
        Reservation::Conflict => return Err(refused(Reason::Conflict)),
    }
    Ok(VerifiedCall {
        call,
        evaluated_at: s,
        replay_key,
    })
}
