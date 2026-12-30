//! Law acts (`colophon/authority/6` `law` entries): change the account's law, cancel or enact a
//! held change, or record a named act under the law.
//!
//! Two steps, because every signer signs the statement twice over: once as evidence inside the
//! body and once over the body itself. [`Account::begin_law_evidence`] names the statement each
//! signer signs; [`Account::begin_law`] takes those signatures, builds the body and returns the
//! usual [`PendingAction`] for [`Account::finish`]. An enact has no evidence: its proposal's
//! signers are checked again, and the home records it.
use super::{Account, Keeps, PendingAction};
use crate::v05::descriptor::{Controller, Role};
use crate::v05::history::law::{self as authority, Retained, Writing};
use crate::v05::live::LiveHead;
use crate::v05::readers::Asks;
use crate::v05::records::{kept_set, operation_path, HeldRecord, Judged, Level, OperationHeader, Outcome};
use crate::v05::history::{Objects, State};
use crate::v05::write::authority::{kept_side, prepare_law, PendingBatch};
use crate::v05::write::records::{CARRIED_BYTES, MAX_KEPT_DIGESTS};
use crate::v05::terms::Access;
use crate::v05::write::SignatureResult;
use crate::v05::{malformed, require, Failure, Reason, Result};
use colophon_law::modules::{grants, named, places};
use colophon_law::signed::Signable;
use colophon_law::rules::Answer;
use colophon_law::Law;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

mod admission;
mod cosign;
mod modules;
pub(super) use admission::Admitted;
pub use admission::{admitted_request, Admission, LawStatement};
pub(crate) use modules::Asked;

/// What a law entry does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LawChange {
    /// Install this law at once (the current law's amend rule, no delay).
    Amend(Law),
    /// Hold this law until the current law's delay has passed.
    Propose(Law),
    /// Hold this law under the recovery rule.
    ProposeRecovery(Law),
    /// Cancel every held change (the veto rule).
    Cancel,
    /// Let members in, or give members more, without a change of law (`member.add` or
    /// `member.access`), by keys the law lets do that act alone.
    Admit(String),
    /// End members without a change of law (`member.remove`), by keys the law lets do that act
    /// alone, or that let all of these in. The members it ends.
    End(Vec<String>),
    /// Record a named act, judged under the law in force when the home records it.
    Act(String),
    /// Record one act that several accounts take together, by account ID: the library and
    /// accounts it owns. Every part is allowed by its own account's law, or none is recorded.
    Together(BTreeMap<String, String>),
    /// End a grant by its holder's word alone, without a change of law: `grant` in the law of
    /// `account`. A member's own membership is the grant with its ID.
    Leave {
        /// The library, or an account it owns.
        account: String,
        /// The grant's ID.
        grant: String,
    },
    /// Go on with one side of a fork ([`Account::fork_candidates`]): the one whose entry at the
    /// forked place has this seq and digest. It is written at the end of that side, by keys that
    /// may change the law before the fork, there and on the other sides. No change waits after it.
    Settle {
        /// The forked place.
        seq: u64,
        /// The entry kept there.
        digest: String,
    },
}

impl LawChange {
    /// The law it writes.
    fn law(&self) -> Option<&Law> {
        match self {
            Self::Amend(law) | Self::Propose(law) | Self::ProposeRecovery(law) => Some(law),
            _ => None,
        }
    }
}

/// How much a change keeps of what one member wrote ([`Account::law_change_keeps`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WritingKept {
    /// Whose writing.
    pub member: String,
    /// The part of the library and the level (`write`, `propose` or `owner`) it is about. None for
    /// a member the change ends: all it wrote.
    pub scope: Option<(String, String)>,
    /// How many records this device holds that the change keeps.
    pub kept: usize,
    /// How many records this device holds that the change would lose.
    pub lost: usize,
    /// The change says here what is kept of writing that, as this device sees it, it doesn't end.
    /// What such a row does to the records can't be counted.
    pub unexpected: bool,
}

/// What named acts come to: the law they leave, what the entry carries for them and the
/// descriptors of the keys they bring in.
pub(crate) struct Built {
    pub law: Law,
    pub carried: authority::Carried,
    pub keys: Vec<Value>,
    /// What an installed module asks to do with records, for each key that does it.
    pub asked: Vec<Asked>,
}

/// One seed for each of several acts in an entry. The first keeps the seed as given.
fn act_seed(seed: Option<[u8; 32]>, index: usize) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    seed.map(|seed| match index {
        0 => seed,
        _ => Sha256::new()
            .chain_update(b"colophon act seed")
            .chain_update(seed)
            .chain_update((index as u64).to_be_bytes())
            .finalize()
            .into(),
    })
}

impl LawChange {
    fn name(&self) -> &'static str {
        match self {
            LawChange::Amend(_) => "law.amend",
            LawChange::Propose(_) => "law.propose",
            LawChange::ProposeRecovery(_) => "law.proposeRecovery",
            LawChange::Cancel => "law.cancel",
            LawChange::Admit(_) => "law.admit",
            LawChange::End(_) => "law.end",
            LawChange::Act(_) | LawChange::Together(_) => "law.act",
            LawChange::Leave { .. } => "law.leave",
            LawChange::Settle { .. } => "law.settle",
        }
    }
}

/// The statement each signer signs before the body exists.
#[derive(Clone, Debug)]
pub struct LawEvidence {
    change: LawChange,
    statement: Signable,
    keys: Vec<Value>,
    signers: Vec<String>,
    issued_ms: i64,
    revision: u64,
    carried: authority::Carried,
    /// The permissions the change takes away that its owner has yet to approve.
    to_approve: Vec<Value>,
    copies: Vec<HeldRecord>,
    /// Goes ahead without what came in since it was made.
    as_made: bool,
    left_out: usize,
    library: String,
    /// Whether the library asks a key the change brings in to prove it is held.
    prove: bool,
}

/// A key a change brings in that has yet to prove it is held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnprovenKey {
    /// The key's id.
    pub id: String,
    /// Its label, to name it to a person.
    pub label: String,
    /// The bytes it signs: a raw key directly, a passkey or security key under the challenge
    /// that is their SHA-256. Presence is enough.
    pub statement: Vec<u8>,
}

/// What [`Account::ground`] finds.
enum Ground<'a> {
    Head(&'a State),
    Side(Box<(Objects, State)>),
}
impl Ground<'_> {
    fn state(&self) -> &State {
        match self {
            Self::Head(state) => state,
            Self::Side(side) => &side.1,
        }
    }
    /// The entry the change follows.
    fn head(&self) -> Result<(u64, String)> {
        let line = self.state().history();
        let last = line.last().ok_or_else(|| malformed("no history"))?;
        Ok((line.len() as u64, last.clone()))
    }
}

/// What a change that ends writing keeps of it.
#[derive(Default)]
struct Kept {
    /// By member, or by permission.
    rows: Vec<Value>,
    /// Last positions, as the operations to store.
    copies: Vec<HeldRecord>,
    /// How many records this device holds that the change does not keep.
    left_out: usize,
    /// Every record that counts now, by row, before the rows are made short: a removed member's have no part.
    found: BTreeMap<(String, String, Writing), BTreeSet<String>>,
}

/// How far ahead of this clock a record may be dated for the clocks to be the reason.
const CLOCKS_APART_MS: i64 = 10 * 60 * 1_000;

impl LawEvidence {
    /// The change with the documents of the rules its laws name, for those the library does not
    /// have yet. One the laws do not name is left out.
    #[must_use]
    pub fn with_rules(mut self, documents: impl IntoIterator<Item = Value>) -> Self {
        self.carried.rules.extend(documents);
        self
    }

    fn law_bytes(&self) -> usize {
        law_bytes(self.change.law(), &self.carried.accounts)
    }

    /// How many records this device holds of whom the change ends or narrows that it does not
    /// keep: dated well ahead of now, citing entries that do not exist, or more than an entry can
    /// list. A host shows it before the owner signs.
    pub fn left_out(&self) -> usize {
        self.left_out
    }

    /// Confirm the exact permissions shown to the owner before the final exchange.
    /// A host that never requested this approval cannot silently close a writing interval.
    pub fn approve_final_sync(mut self, approved: &[Value]) -> Result<Self> {
        require(
            self.to_approve.is_empty() || !approved.is_empty(),
            "approve a final sync before narrowing writing access",
        )?;
        require(
            self.to_approve == approved,
            "the writing permissions changed during sync: preview the change again",
        )?;
        self.to_approve.clear();
        Ok(self)
    }

    /// The keys the change brings in that must still prove they are held: those that do not sign
    /// the change and whose descriptor came without a `proof`.
    pub fn unproven_keys(&self) -> Result<Vec<UnprovenKey>> {
        let mut out = Vec::new();
        for value in self.keys.iter().filter(|_| self.prove) {
            let c = Controller::parse(value.clone(), "keys[]")?;
            let id = c.id();
            if !self.signers.contains(&id) && !self.carried.proofs.contains_key(&id) {
                out.push(UnprovenKey {
                    label: value["label"].as_str().unwrap_or(&id).to_owned(),
                    statement: authority::key_statement(&self.library, value)?,
                    id,
                });
            }
        }
        Ok(out)
    }

    /// Add one new key's own signature over its [`UnprovenKey::statement`].
    pub fn prove_key(mut self, id: &str, signature: &SignatureResult) -> Result<Self> {
        let mut found = None;
        for value in &self.keys {
            let c = Controller::parse(value.clone(), "keys[]")?;
            if c.id() == id {
                found = Some((c, value));
            }
        }
        let (c, value) = found.ok_or_else(|| malformed("the change does not bring in that key"))?;
        let proof = signature_proof(signature);
        authority::check_key_proof(&self.library, value, &c, &proof, None)?;
        if self.prove && !self.signers.contains(&c.id()) {
            self.carried.proofs.insert(c.id(), proof);
        }
        Ok(self)
    }

    /// Records of this device the change makes durable. They stay here when the change goes to
    /// another key to sign ([`Self::with_copies`] puts them back).
    pub fn copies(&self) -> &[HeldRecord] {
        &self.copies
    }
    /// The same change with this device's own records.
    pub fn with_copies(mut self, copies: Vec<HeldRecord>) -> Self {
        self.copies = copies;
        self
    }
    /// The change exactly as it was made, losing what whoever it takes access from wrote since:
    /// otherwise someone being removed could put it off for ever by writing.
    pub fn as_made(mut self) -> Self {
        self.as_made = true;
        self
    }
    /// The same change without the epoch shares it carries, for one that another owner must sign
    /// too: whoever holds it could open them before it is in force. The members are owed them.
    pub fn without_shares(mut self) -> Self {
        leave_out_shares(&mut self.carried);
        self
    }
    /// What the change brings: the laws it founds (an app's, a machine's), members, links.
    pub(crate) fn carried(&self) -> &authority::Carried {
        &self.carried
    }

    /// The exact bytes every signer signs, in [`Self::signers`] order: a raw key directly
    /// (`r ‖ s`), a passkey or security key as an assertion whose challenge is
    /// [`Self::challenge`], with user verification.
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.statement.bytes()
    }
    /// The WebAuthn challenge a passkey or security key signs the statement under.
    pub fn challenge(&self) -> String {
        crate::v05::signature::challenge(&self.statement_bytes())
    }
    /// The statement as JSON, for a host to show what is being agreed to.
    pub fn statement_json(&self) -> Value {
        self.statement.to_json()
    }
    /// The signers, in order; the first is the entry's primary.
    pub fn signers(&self) -> &[String] {
        &self.signers
    }
    /// What the entry does.
    pub fn change(&self) -> &LawChange {
        &self.change
    }
}

fn leave_out_shares(carried: &mut authority::Carried) {
    for item in carried.members.iter_mut().chain(&mut carried.access) {
        item["shares"] = json!([]);
    }
}

/// A last position as an operation that stays: a slot says nothing once its writer has lost the
/// permission.
fn stored_position(head: &LiveHead) -> HeldRecord {
    HeldRecord {
        path: operation_path(&head.author, &head.namespace, head.generation, &head.id),
        bytes: head.bytes.clone(),
    }
}

/// What a change's laws take of its entry.
fn law_bytes(law: Option<&Law>, accounts: &BTreeMap<String, Law>) -> usize {
    law.into_iter()
        .chain(accounts.values())
        .map(|law| colophon_law::file::law_json(law).to_string().len())
        .sum()
}

fn signature_proof(signature: &SignatureResult) -> Value {
    authority::proof_json(
        &signature.signature,
        signature
            .assertion
            .as_ref()
            .map(|(a, c)| (a.as_slice(), c.as_slice())),
    )
}

/// The bytes a new key signs to prove it is held before `library` lets it in, and the descriptor
/// with that proof: what a device or passkey hands over to be added in one step.
/// `descriptor` is the key as the change will carry it (label, roles and key).
pub fn new_key_statement(library: &str, descriptor: &Value) -> Result<Vec<u8>> {
    Controller::parse(descriptor.clone(), "key")?;
    authority::key_statement(library, descriptor)
}

/// `descriptor` with its own signature over [`new_key_statement`] as `proof`, checked. The acts
/// and laws that bring in a key take it in this form.
pub fn proven_key(library: &str, descriptor: &Value, signature: &SignatureResult) -> Result<Value> {
    let c = Controller::parse(descriptor.clone(), "key")?;
    let proof = signature_proof(signature);
    authority::check_key_proof(library, descriptor, &c, &proof, None)?;
    let mut offered = descriptor.clone();
    offered["proof"] = proof;
    Ok(offered)
}

/// Whether a key may join a library that exists with the roles it asks for. Recovering is not a
/// standing an act can give: the library's rules name who recovers it, when it is made or in a
/// change of the rules themselves.
pub fn check_added_roles(key: &Controller) -> Result<()> {
    require(
        key.has(&Role::Control) || (key.has(&Role::Approve) && !key.has(&Role::Recover)),
        "a key that only recovers a library can't be added to one that exists: choose the recovery key \
         when you make the library, or ask for a key that lets others in or changes everything",
    )
}

/// The descriptor and the proof of a key offered as [`proven_key`] makes it, the proof checked.
pub fn read_offered_key(library: &str, offered: &Value) -> Result<(Value, Option<Value>)> {
    let mut descriptor = offered.clone();
    let proof = descriptor
        .as_object_mut()
        .and_then(|key| key.remove("proof"));
    let c = Controller::parse(descriptor.clone(), "key")?;
    if let Some(proof) = &proof {
        authority::check_key_proof(library, &descriptor, &c, proof, None)?;
    }
    Ok((descriptor, proof))
}

impl Account {
    /// Start a law entry: the statement `signers` sign as evidence. `keys` are descriptors for
    /// keys the new law names that the account does not hold yet (each may also sign), each with
    /// its `proof` as [`proven_key`] makes it. A proof still missing is named by
    /// [`LawEvidence::unproven_keys`].
    pub fn begin_law_evidence(
        &self,
        change: LawChange,
        keys: Vec<Value>,
        signers: &[String],
    ) -> Result<LawEvidence> {
        self.law_evidence(change, keys, signers, authority::Carried::default())
    }

    fn law_evidence(
        &self,
        change: LawChange,
        keys: Vec<Value>,
        signers: &[String],
        mut carried: authority::Carried,
    ) -> Result<LawEvidence> {
        let ground = self.ground(&change)?;
        require(!signers.is_empty(), "a law entry needs a signer")?;
        let mut unique = signers.to_vec();
        unique.sort();
        unique.dedup();
        require(unique.len() == signers.len(), "each signer signs once")?;
        let st = ground.state();
        let library = st.account().as_str();
        let prove = st.proves_new_keys();
        let mut descriptors = Vec::new();
        for offered in &keys {
            let (descriptor, proof) = read_offered_key(library, offered)?;
            let id = Controller::parse(descriptor.clone(), "keys[]")?.id();
            if let Some(proof) = proof.filter(|_| prove && !signers.contains(&id)) {
                carried.proofs.insert(id, proof);
            }
            descriptors.push(descriptor);
        }
        let statement: Signable = match &change {
            LawChange::Amend(law) | LawChange::Propose(law) => (&authority::statement(st, law)).into(),
            LawChange::ProposeRecovery(law) => (&authority::recovery_statement(st, law)).into(),
            LawChange::Cancel => (&authority::cancel_statement(st)).into(),
            LawChange::Admit(act) => {
                require(keys.is_empty(), "admitting a member adds no keys")?;
                (&authority::act_statement(st, act)).into()
            }
            LawChange::End(_) => {
                require(keys.is_empty(), "ending a member adds no keys")?;
                (&authority::act_statement(st, authority::MEMBER_REMOVE)).into()
            }
            LawChange::Act(name) => {
                require(
                    name != "cancel" && name != authority::LAW_SETTLE,
                    "that is LawChange::Cancel or LawChange::Settle",
                )?;
                require(keys.is_empty(), "an act cannot add keys")?;
                (&authority::act_statement(st, name)).into()
            }
            LawChange::Together(parts) => {
                require(keys.is_empty(), "an act cannot add keys")?;
                require(!parts.is_empty(), "a joint act has at least one part")?;
                Signable::Joint(authority::joint_statement(st, parts)?)
            }
            LawChange::Leave { account, grant } => {
                require(keys.is_empty(), "giving up access adds no keys")?;
                Signable::Leave(authority::leave_statement(st, account, grant)?)
            }
            LawChange::Settle { .. } => {
                require(keys.is_empty(), "settling a fork adds no keys")?;
                (&authority::settle_statement(st)).into()
            }
        };
        let issued_ms = self.now_ms.max(st.last_issued_ms());
        let mut copies = Vec::new();
        let mut left_out = 0;
        // Whoever gives up a grant is shown nothing to approve: all of it is kept.
        let mut to_approve = Vec::new();
        let laws = law_bytes(change.law(), &carried.accounts);
        let rest = laws + serde_json::json!([descriptors, carried.proofs]).to_string().len();
        if let LawChange::Amend(law) | LawChange::Propose(law) | LawChange::ProposeRecovery(law) =
            &change
        {
            st.check_wait(law, &carried.members)?;
            if !matches!(change, LawChange::Amend(_)) {
                let recovery = matches!(change, LawChange::ProposeRecovery(_));
                st.check_can_come_due(law, &carried, recovery, issued_ms)?;
            }
            let scopes = self.writing_scopes(law, &carried);
            to_approve = self.taken_away(&scopes);
            let kept = self.final_writes(scopes, &st.preview_law(law, &carried.accounts))?;
            (carried.retained, copies, left_out) = (kept.rows, kept.copies, kept.left_out);
            // A member the change ends keeps what this device holds of its writing.
            let kept = self.kept_of(&st.members_ended(law, &carried.accounts), laws)?;
            carried.removed = kept.rows;
            copies.extend(kept.copies);
            left_out += kept.left_out;
            if !matches!(change, LawChange::Amend(_)) {
                // Anyone who holds the entry could open them before it is in force. The member
                // is owed them from then on.
                leave_out_shares(&mut carried);
            }
        }
        if let Signable::Leave(leave) = &statement {
            let (ended, scopes, next) = st.ends_with(leave, issued_ms)?;
            let kept = self.final_writes(scopes, &next)?;
            // Only a change of the rules may keep anything for them.
            require(
                !kept.rows.iter().any(|row| next.row_stays(row, issued_ms)),
                "without this grant the rules refuse something written under it: an owner can end it and keep that",
            )?;
            (carried.retained, copies, left_out) = (kept.rows, kept.copies, kept.left_out);
            let kept = self.kept_of(&ended, laws)?;
            carried.removed = kept.rows;
            copies.extend(kept.copies);
            left_out += kept.left_out;
        }
        crate::v05::write::records::trim_shares(&self.d.auth, &mut carried, rest);
        Ok(LawEvidence {
            statement,
            keys: descriptors,
            signers: signers.to_vec(),
            library: library.to_owned(),
            prove,
            issued_ms,
            revision: st.law_revision(),
            to_approve,
            copies,
            as_made: false,
            left_out,
            carried,
            change,
        })
    }

    /// The history a law entry is written on: this account's own, or for a `settle` the side of the
    /// fork it keeps.
    fn ground(&self, change: &LawChange) -> Result<Ground<'_>> {
        let LawChange::Settle { seq, digest } = change else {
            self.require_writable()?;
            return Ok(Ground::Head(self.d.auth.state()));
        };
        self.refuse_if_stopped()?;
        if self.d.verdict.rollback {
            return Err(Failure::Refused(Reason::Rollback));
        }
        require(
            self.fork_candidates().iter().any(|(at, id, _)| at == seq && id == digest),
            "the history does not fork at that entry",
        )?;
        let (objects, state) = kept_side(&self.writable_objects(), self.now_ms, digest)?;
        Ok(Ground::Side(Box::new((objects, state))))
    }

    /// For each member, what is kept of its writing when it ends: all this device holds of it.
    /// With it, the copies under `ops/` of its last live positions, which are named too. What it leaves out
    /// is lost, so every part a member could write must be here. The entry's laws take `laws` bytes
    /// ([`law_bytes`]) and these lists no more than what is left, so the same change always comes to the same lists.
    fn kept_of(&self, members: &[String], laws: usize) -> Result<Kept> {
        if let Some(scope) = &self.scope {
            let st = self.d.auth.state();
            let wrote = st.members().iter().filter(|m| members.contains(&m.request.member_id()));
            require(
                wrote
                    .flat_map(|m| m.terms.records().unwrap_or_default())
                    .all(|e| e.access < Access::Propose || !st.namespaces().contains(&e.namespace) || scope.contains(&e.namespace)),
                "open every part of the library the member could write first: what it wrote elsewhere would be lost",
            )?;
        }
        let objects = self.writable_objects();
        let mut kept = Kept::default();
        let mut room = CARRIED_BYTES.saturating_sub(laws);
        for member in members {
            let theirs = format!("ops/{member}/");
            let positions = self.live_heads().iter().filter(|h| &h.author == member && !self.holds_copy(&h.digest));
            let positions: Vec<HeldRecord> = positions.map(stored_position).collect();
            let of_theirs = self.records.iter().filter(|r| r.path.starts_with(&theirs));
            let held: Vec<HeldRecord> = of_theirs.chain(&positions).cloned().collect();
            let (row, left_out) =
                crate::v05::write::records::removed_member(&objects, &held, self.now_ms, member, room)?;
            room = room.saturating_sub(row.to_string().len() + 1);
            kept.rows.push(row);
            kept.left_out += left_out;
            // What was refused already is lost whatever the change says.
            let counts = self.d.judgement.records.iter().filter(|r| {
                r.author.as_deref() == Some(member) && !matches!(r.outcome, Outcome::Refused(_) | Outcome::Invalid(_))
            });
            let digests = counts.filter_map(|r| r.digest.clone());
            let live = self.live_heads().iter().filter(|h| &h.author == member).map(|h| h.digest.clone());
            kept.found.insert((member.clone(), String::new(), Writing::Write), digests.chain(live).collect());
            kept.copies.extend(positions);
        }
        Ok(kept)
    }

    /// Whether the immutable copy of a live record is held already.
    fn holds_copy(&self, digest: &str) -> bool {
        self.d.judgement.records.iter().any(|r| r.digest.as_deref() == Some(digest))
    }

    /// Take only records admitted by the verified local fold after the final
    /// exchange. Refusals and reservations are not evidence. Earlier intervals already
    /// have their own signed lists and must not grow on a later narrowing. Nothing a member
    /// writes stops the change: what this device can't judge yet is listed, to be judged later,
    /// and what no reader could take (dated far ahead, or citing entries nobody made) is left out.
    ///
    /// `scopes` are what the change closes. A permission that stays under other rules gets a row
    /// too where the rules of `next` would refuse something accepted so far.
    fn final_writes(&self, scopes: Vec<authority::Scope>, next: &State) -> Result<Kept> {
        self.final_writes_at(scopes, next, self.issue_ms(), false)
    }

    /// [`Self::final_writes`] of a change dated `issued_ms`. Only `counting` what it does, every
    /// record that isn't refused is found, whatever its date: one that is dated after the change is lost.
    fn final_writes_at(
        &self,
        scopes: Vec<authority::Scope>,
        next: &State,
        issued_ms: i64,
        counting: bool,
    ) -> Result<Kept> {
        let st = self.d.auth.state();
        let asked_anew = st.writing_asked_anew(next, issued_ms);
        let mut rows = BTreeMap::new();
        let stays = |id: &str, ns: &str, level: Writing| asked_anew.iter().any(|(m, n, l)| m == id && n == ns && *l == level);
        // Nothing the rules refuse, or can't be asked about here, is let in by a row of those.
        let accepted = |id: &str, ns: &str, need: Access, at: i64, said: Option<Retained>| {
            self.d.auth.answers_before(st.asked_before(None, said), id, ns, need, at) == Answer::Yes
        };
        // What the new rules would refuse of those that stay. Nothing else needs a word.
        let mut refused: BTreeSet<&str> = BTreeSet::new();
        for (id, ns, level) in &asked_anew {
            require(
                self.scope.as_ref().is_none_or(|scope| scope.contains(ns)),
                "the change puts other rules on who writes in a part of the library that isn't open here: \
                 open it first, or what was written there could be lost",
            )?;
            rows.insert((id.as_str(), ns.as_str(), *level), BTreeSet::new());
        }
        if scopes.is_empty() && rows.is_empty() {
            return Ok(Kept::default());
        }
        for scope in &scopes {
            let (id, ns, level) = scope;
            require(
                self.scope.as_ref().is_none_or(|scope| scope.contains(ns))
                    // Only what the change takes away needs more than the headers here: what is
                    // closed beside that must not keep an owner from changing the law.
                    && (!st.may_still_write(scope, issued_ms)
                        || (self.may_read(ns) && self.is_namespace_open(ns))),
                "the owner must sync and open every affected namespace first",
            )?;
            rows.insert((id.as_str(), ns.as_str(), *level), BTreeSet::new());
        }
        let mut copies = Vec::new();
        let mut left_out: BTreeSet<&str> = BTreeSet::new();
        // Each record this device holds of the members concerned, for the chains' order.
        let mut chains: BTreeMap<&str, &Judged> = BTreeMap::new();
        let mut settled: BTreeSet<(&str, Writing)> = BTreeSet::new();
        for r in &self.d.judgement.records {
            let (Some(id), Some(ns), Some(level), Some(digest)) = (
                r.author.as_deref(),
                r.namespace.as_deref(),
                r.level,
                r.digest.as_deref(),
            ) else {
                continue; // malformed, unsigned or unreadable header
            };
            if !r.live && scopes.iter().chain(&asked_anew).any(|(m, n, _)| m == id && n == ns) {
                chains.insert(digest, r);
            }
            let proposal = level == Level::Propose;
            let written = if proposal { Writing::Propose } else { Writing::Write };
            for of in [written, Writing::Owner] {
                let Some(digests) = rows.get_mut(&(id, ns, of)) else {
                    continue;
                };
                // An earlier close already decides it, or it never counted as an owner's.
                let said = st.retained_write(id, ns, proposal, r.authority, r.created_ms, digest, |_| None);
                let decided = if of == Writing::Owner {
                    r.live || !st.still_an_owners(id, ns, r.authority)
                } else {
                    said.is_some_and(|said| !matches!(said, Retained::InTime(_) | Retained::MaybeKept))
                };
                if decided {
                    settled.insert((digest, of));
                    continue;
                }
                if stays(id, ns, of) {
                    let need = if proposal { Access::Propose } else { Access::Write };
                    if !accepted(id, ns, need, r.created_ms, said) {
                        continue;
                    }
                    if next.member_answers_records_at(id, ns, need, r.created_ms) != Answer::Yes {
                        refused.insert(digest);
                    } else if r.created_ms > issued_ms {
                        // The new rules take it: a clock a little ahead holds nothing up.
                        continue;
                    }
                }
                if counting {
                    if !matches!(r.outcome, Outcome::Refused(_) | Outcome::Invalid(_)) {
                        digests.insert(digest);
                    }
                    continue;
                }
                match r.outcome {
                    Outcome::Admitted | Outcome::NewerFormat => {}
                    Outcome::Refused(_) | Outcome::Invalid(_) => continue,
                    Outcome::Held("authorityBehind") => {
                        left_out.insert(digest);
                        continue;
                    }
                    Outcome::Held(_) => {}
                }
                if r.created_ms > issued_ms.saturating_add(CLOCKS_APART_MS) {
                    left_out.insert(digest);
                    continue;
                }
                require(
                    r.created_ms <= issued_ms,
                    "a record is dated after this sync: check the device clock and retry",
                )?;
                digests.insert(digest);
            }
        }
        for head in self.live_heads() {
            let Some(digests) =
                rows.get_mut(&(head.author.as_str(), head.namespace.as_str(), Writing::Write))
            else {
                continue;
            };
            if !digests.contains(head.digest.as_str()) {
                let (header, _) = OperationHeader::parse(&head.bytes)?;
                let at = header.created.1;
                if stays(&head.author, &head.namespace, Writing::Write) {
                    let said = st.retained_write(
                        &head.author, &head.namespace, false, header.authority, at, &head.digest, |_| None,
                    );
                    if matches!(said, Some(Retained::Kept(_) | Retained::Lost))
                        || !accepted(&head.author, &head.namespace, Access::Write, at, said)
                        || next.member_answers_records_at(&head.author, &head.namespace, Access::Write, at) == Answer::Yes
                    {
                        continue;
                    }
                    refused.insert(head.digest.as_str());
                }
                if !counting && at > issued_ms.saturating_add(CLOCKS_APART_MS) {
                    left_out.insert(head.digest.as_str());
                    continue;
                }
                require(counting || at <= issued_ms, "check the playback device clock before reducing access")?;
                digests.insert(head.digest.as_str());
                copies.push(stored_position(head));
            }
        }
        let reached = with_those_before(&chains, refused);
        for ((id, ns, level), digests) in &mut rows {
            if stays(id, ns, *level) {
                digests.retain(|digest| reached.contains(digest));
            }
        }
        rows.retain(|(id, ns, level), digests| !(digests.is_empty() && stays(id, ns, *level)));
        let found = rows.iter().map(|((id, ns, level), digests)| {
            (((*id).to_owned(), (*ns).to_owned(), *level), digests.iter().map(|d| (*d).to_owned()).collect())
        });
        let found = found.collect();
        let mut named = Vec::new();
        for ((id, ns, level), digests) in &mut rows {
            named.push(if st.is_v1() {
                name_chains(&chains, &settled, id, ns, *level, digests)
            } else {
                Vec::new()
            });
        }
        if st.is_v1() {
            let clock = |digest: &str| chains.get(digest).map_or(0, |r| r.clock);
            left_out.extend(leave_out_the_newest(&mut rows, MAX_KEPT_DIGESTS, clock));
        }
        require(
            rows.values().map(BTreeSet::len).sum::<usize>() <= MAX_KEPT_DIGESTS,
            "too many records for one change of access: narrow fewer permissions at once",
        )?;
        let rows = rows
            .into_iter()
            .zip(named)
            .map(|(((id, ns, level), digests), heads)| {
                let mut scope = Self::writing_scope(id, ns, level);
                scope["digests"] = json!(digests);
                if st.is_v1() {
                    scope["heads"] = json!(heads);
                }
                scope
            })
            .collect();
        Ok(Kept { rows, copies, left_out: left_out.len(), found })
    }

    /// Start one named act (`device.add`, `app.add`, `home.main` …) with its arguments: the
    /// change the act's module builds against the law in force, as a statement to sign. It is
    /// installed at once, or held for the law's delay when the law has one. `keys` are
    /// descriptors for keys the act brings in.
    ///
    /// It lets nobody in: an act with a `request` (`member.add`, a new home's `home.add`) is
    /// `refused:outOfScope`. [`Self::begin_approve`] and [`Self::begin_acts_admitting`] take
    /// what was checked of it.
    pub fn begin_act(
        &self,
        act: &str,
        args: &Value,
        keys: Vec<Value>,
        signers: &[String],
        seed: Option<[u8; 32]>,
    ) -> Result<LawEvidence> {
        self.begin_acts(&[(act.to_owned(), args.clone())], keys, signers, seed)
    }

    /// [`Self::begin_acts`] signed by the library's recovery keys: held under the recovery
    /// rule for its delay, whoever may change or veto the law can cancel it meanwhile.
    pub fn begin_recovery_acts(
        &self,
        acts: &[(String, Value)],
        keys: Vec<Value>,
        signers: &[String],
        seed: Option<[u8; 32]>,
    ) -> Result<LawEvidence> {
        self.acts_evidence(acts, keys, signers, seed, true, Admitted::nobody())
    }

    /// Several named acts as one change of law, in order: each is built against the law the
    /// one before leaves, and they are signed and installed together or not at all.
    pub fn begin_acts(
        &self,
        acts: &[(String, Value)],
        keys: Vec<Value>,
        signers: &[String],
        seed: Option<[u8; 32]>,
    ) -> Result<LawEvidence> {
        self.acts_evidence(acts, keys, signers, seed, false, Admitted::nobody())
    }

    fn acts_evidence(
        &self,
        acts: &[(String, Value)],
        keys: Vec<Value>,
        signers: &[String],
        seed: Option<[u8; 32]>,
        recovery: bool,
        admitted: Admitted,
    ) -> Result<LawEvidence> {
        let st = self.d.auth.state();
        let let_in = self.spend_admissions(acts, admitted)?;
        let mut built = self.build_acts(acts, seed)?;
        require(
            let_in.is_none_or(|count| count == built.carried.members.len()),
            "a change lets in only whom was checked",
        )?;
        modules::kinds_in_place(&built.asked)?;
        if acts.iter().any(|(act, _)| {
            matches!(act.as_str(), "device.remove" | "key.remove" | "owner.remove")
        }) {
            st.check_key_removal(&built.law, self.now_ms, self.vaults_together)?;
        }
        built.keys.splice(0..0, keys);
        let change = if recovery {
            LawChange::ProposeRecovery(built.law)
        } else if st.law_in_force().amend_delay > 0 {
            LawChange::Propose(built.law)
        } else {
            LawChange::Amend(built.law)
        };
        self.law_evidence(change, built.keys, signers, built.carried)
    }

    /// Give a member more (`member.access`), whichever way the signers may: keys that may change
    /// the law do it as a change of law, and others that the law lets do this one act record it
    /// without one. [`Self::begin_approve`] lets a member in the same way, by a confirmed pairing;
    /// `member.add` here is `refused:outOfScope`.
    pub fn begin_admit(
        &self,
        act: &str,
        args: &Value,
        signers: &[String],
        seed: Option<[u8; 32]>,
    ) -> Result<LawEvidence> {
        self.admit_evidence(act, args, signers, seed, Admitted::nobody())
    }

    pub(super) fn admit_evidence(
        &self,
        act: &str,
        args: &Value,
        signers: &[String],
        seed: Option<[u8; 32]>,
        admitted: Admitted,
    ) -> Result<LawEvidence> {
        require(
            matches!(act, "member.add" | "member.access"),
            "only member.add and member.access admit",
        )?;
        let st = self.d.auth.state();
        let amend = &st.law_in_force().amend;
        // An owner who decides with others starts the change, and they complete it.
        let may = st.answer_at(signers, act, self.now_ms);
        let shares = may == Answer::No && amend.keys().iter().any(|key| signers.contains(key));
        if shares || st.speaks_at(signers, authority::LAW_AMEND, self.now_ms) == Answer::Yes {
            let acts = [(act.to_owned(), args.clone())];
            return self.acts_evidence(&acts, Vec::new(), signers, seed, false, admitted);
        }
        self.spend_admissions(&[(act.to_owned(), args.clone())], admitted)?;
        let (_, carried) = self.act_members(act, args, seed, &mut self.unchanged())?;
        require(
            !carried.members.is_empty() || !carried.access.is_empty(),
            "member.access: its terms already give that. Only a key that may change the law lifts the law's limit",
        )?;
        st.check_admit(act, &carried, signers, self.issue_ms())?;
        self.law_evidence(
            LawChange::Admit(act.to_owned()),
            Vec::new(),
            signers,
            carried,
        )
    }

    /// End a member without a change of law, for keys the law lets do that alone (owners who
    /// decide together each may) or that let it in ([`Self::may_end_own`]). All this device holds
    /// of its writing is kept. The keys of what it read stay as they are until one who may
    /// renew them does.
    pub fn begin_end_member(&self, member: &str, signers: &[String]) -> Result<LawEvidence> {
        let ended = self.d.auth.state().ended_with(member)?;
        require(
            self.keys_may(authority::MEMBER_REMOVE, signers)? || self.d.auth.state().ends_own(signers, &ended, self.now_ms)?,
            "these keys may not end a member alone",
        )?;
        let kept = self.kept_of(&ended, 0)?;
        let carried = authority::Carried { removed: kept.rows, ..Default::default() };
        let evidence = self.law_evidence(LawChange::End(ended), Vec::new(), signers, carried)?;
        let mut evidence = evidence.with_copies(kept.copies);
        evidence.left_out = kept.left_out;
        Ok(evidence)
    }

    /// Whether these keys, which may not end just any member, may end this one because they let it in:
    /// it came through a grant they still hold, only reads or calls services, and is named nowhere else.
    pub fn may_end_own(&self, member: &str, signers: &[String]) -> Result<bool> {
        let st = self.d.auth.state();
        st.ends_own(signers, &st.ended_with(member)?, self.now_ms)
    }

    /// The law in force, before any act.
    fn unchanged(&self) -> Built {
        Built {
            law: self.d.auth.state().law_in_force().clone(),
            carried: authority::Carried::default(),
            keys: Vec::new(),
            asked: Vec::new(),
        }
    }

    /// When the member's access ends once the acts `built` holds are in: its terms' end, ms, and the law's second.
    fn access_ends(&self, member: &str, built: &Built) -> Result<(i64, Option<i64>)> {
        let none = crate::v05::account::read::NO_END_MS;
        let st = self.d.auth.state();
        let mut terms = st.members().iter().rev().find(|m| m.request.member_id() == member).and_then(|m| m.expires_ms).unwrap_or(none);
        for given in built.carried.access.iter().filter(|a| a["member"] == member) {
            if let Some(later) = given["expires"].as_str() {
                terms = terms.max(crate::v05::encoding::date(later, "expires")?);
            }
        }
        let law = built.law.grants.iter().find(|g| g.id == member).and_then(|g| g.expires);
        Ok((terms, law.map(|end| i64::try_from(end).unwrap_or(none / 1000).min(none / 1000))))
    }

    /// What named acts come to against the law in force: the one place an act is built, for
    /// signing, for a draft and for a preview.
    pub(crate) fn build_acts(
        &self,
        acts: &[(String, Value)],
        seed: Option<[u8; 32]>,
    ) -> Result<Built> {
        require(!acts.is_empty(), "name an act")?;
        let st = self.d.auth.state();
        let mut built = self.unchanged();
        for (index, (act, args)) in acts.iter().enumerate() {
            let refused = |r: colophon_law::modules::Refused| malformed(r.0);
            let (args, mut carried) =
                self.act_members(act, args, act_seed(seed, index), &mut built)?;
            // A law that names no places is served by the homes the library has. Naming one
            // would leave the others out, so the first change of a home names them all.
            if act.starts_with("home.") && places::homes(&built.law).is_empty() {
                built.law =
                    places::homes_named(&built.law, &st.homes_in_order()).map_err(refused)?;
                let named = args["home"]
                    .as_str()
                    .is_some_and(|home| places::homes(&built.law).iter().any(|h| h == home));
                if (act == "home.add" && named)
                    || (act == "home.main"
                        && places::main_home(&built.law).as_deref() == args["home"].as_str())
                {
                    continue;
                }
            }
            let change =
                named::build(&built.law, st.account().as_str(), act, &args).map_err(refused)?;
            require(
                act != "member.access" || !carried.access.is_empty() || change.law != built.law,
                "member.access: no change",
            )?;
            built.law = change.law;
            built.carried.accounts.extend(change.created);
            built.carried.founded.extend(change.nonces);
            built.carried.rules.extend(change.rules);
            built.carried.members.append(&mut carried.members);
            built.carried.access.append(&mut carried.access);
            built.carried.links.append(&mut carried.links);
        }
        st.check_still_changeable(acts, &built.law, &built.carried.accounts)?;
        Ok(built)
    }

    /// The arguments a named act's module takes, and what the entry carries for it.
    /// `member.add` admits a key: its `request` and `terms` become the member the entry
    /// carries, and the module is told the key and whether it may start sessions. So does
    /// `home.add` with a home's `request` and `terms`. `member.access` gives a member more: its
    /// `records` travel with the shares, and `expires` is a later end. `member.link` carries
    /// the `proof` a person's key signed. `built` holds the acts before this one.
    fn act_members(
        &self,
        act: &str,
        args: &Value,
        seed: Option<[u8; 32]>,
        built: &mut Built,
    ) -> Result<(Value, authority::Carried)> {
        let mut carried = authority::Carried::default();
        match act {
            "member.add" => {
                let (id, pass_on, _) = self.act_member(act, args, seed, &mut carried)?;
                Ok((json!({"member": id, "passOn": pass_on}), carried))
            }
            "home.add" if args.get("request").is_some() => {
                let (id, _, home) = self.act_member(act, args, seed, &mut carried)?;
                require(home, "home.add: the terms do not serve as a home")?;
                Ok((json!({"home": id, "admit": true}), carried))
            }
            "member.access" => {
                let known =
                    |name: &String| ["member", "records", "expires"].contains(&name.as_str());
                require(
                    args.as_object().is_some_and(|o| o.keys().all(known)),
                    "member.access takes \"member\", \"records\" and \"expires\"",
                )?;
                let member = args["member"]
                    .as_str()
                    .ok_or_else(|| malformed("member.access: \"member\" is a key"))?;
                let records = match args.get("records") {
                    None => &[][..],
                    Some(records) => records
                        .as_array()
                        .ok_or_else(|| malformed("member.access: \"records\" is a list"))?,
                };
                let expires = match args.get("expires") {
                    None => None,
                    Some(expires) => Some(
                        expires
                            .as_str()
                            .ok_or_else(|| malformed("member.access: \"expires\" is a date"))?,
                    ),
                };
                let (terms, law) = self.access_ends(member, built)?;
                let ends = expires.map(|at| crate::v05::encoding::date(at, "expires")).transpose()?;
                // This only gives: an end before the one it has would be passed over in silence.
                require(
                    ends.is_none_or(|ends| ends >= terms.min(law.map_or(terms, |end| end * 1000))),
                    "member.access: that is before its access ends now. member.limit ends it sooner",
                )?;
                // What its terms already give is the law's alone to let up: the entry carries the rest.
                let give = crate::v05::write::records::member_access(
                    &self.writable_objects(),
                    self.now_ms,
                    member,
                    records,
                    expires.map(|at| (at, terms)),
                    &self.d.keys,
                    seed,
                )?;
                carried.access.extend(give);
                // A member the law holds to less, or lets in for less long, is let up to what
                // it is given here.
                let mut module = json!({ "member": member, "scope": {} });
                for r in records {
                    if let (Some(ns), Some(level)) = (r["namespace"].as_str(), r["access"].as_str())
                    {
                        module["scope"][ns] = json!(level);
                    }
                }
                if let Some(ends) = ends {
                    // The law counts whole seconds and holds through the last. Terms that end where asked say the
                    // rest; where they run longer, part of a second is left out, never added.
                    let whole = ends.rem_euclid(1000) == 0;
                    let second = match (terms <= ends, whole) {
                        (true, false) => ends.div_euclid(1000) + 1,
                        (false, false) => (ends + 1).div_euclid(1000) - 1,
                        _ => ends.div_euclid(1000),
                    };
                    require(
                        terms <= ends || whole || law.is_none_or(|end| end.max(second) * 1000 + 999 <= ends),
                        "member.access: the library's rules end access on a whole second. Ask for one",
                    )?;
                    module["expires"] = json!(second.max(0));
                }
                Ok((module, carried))
            }
            "member.link" => {
                require(
                    args.as_object().is_some_and(|o| o.len() == 1),
                    "member.link takes \"proof\"",
                )?;
                let link = self
                    .d
                    .auth
                    .state()
                    .check_member_link(&args["proof"], self.now_ms)?;
                carried.links.push(args["proof"].clone());
                Ok((json!({ "member": link.member }), carried))
            }
            "module.install" | "module.upgrade" => {
                self.module_access(act, args, seed, built, &mut carried)?;
                Ok((args.clone(), carried))
            }
            // Holding a member to less is for a member the library let in itself: an app's or
            // a machine's key changes with app.access, which its own account's law decides.
            "member.limit" => {
                let member = args["member"].as_str().unwrap_or_default();
                require(
                    !self.d.auth.state().runs_owned(member),
                    "that key runs an app of this library: change its access with app.access",
                )?;
                Ok((args.clone(), carried))
            }
            // A key the law does not know yet comes as its descriptor: the entry carries it,
            // and the module is told its id.
            "device.add" | "passkey.add" | "securityKey.add" | "approver.add" | "owner.add"
                if args["key"].is_object() =>
            {
                let (descriptor, _) =
                    read_offered_key(self.d.auth.state().account().as_str(), &args["key"])?;
                let c = Controller::parse(descriptor, "key")?;
                c.check_names()?;
                check_added_roles(&c)?;
                let mut module = args.clone();
                module["key"] = json!(c.id());
                built.keys.push(args["key"].clone());
                Ok((module, carried))
            }
            _ => Ok((args.clone(), carried)),
        }
    }

    /// The member an act's `request` and `terms` let in: its ID, whether it may start
    /// sessions, and whether it is a home.
    fn act_member(
        &self,
        act: &str,
        args: &Value,
        seed: Option<[u8; 32]>,
        carried: &mut authority::Carried,
    ) -> Result<(String, bool, bool)> {
        require(
            args.as_object().is_some_and(|o| o.len() == 2) && args.get("terms").is_some(),
            &format!("{act} takes \"request\" and \"terms\""),
        )?;
        let request = admitted_request(act, args)?
            .ok_or_else(|| malformed(format!("{act} lets nobody in")))?;
        crate::v05::members::Request::parse(&request, true)?.check_names()?;
        let (id, parsed, member) = crate::v05::write::records::admitted_member(
            &self.writable_objects(),
            self.now_ms,
            &request,
            args["terms"].clone(),
            &self.d.keys,
            seed,
        )?;
        let home = parsed.serves_home();
        require(!home || act == "home.add", "a home is let in with home.add")?;
        carried.members.push(member);
        Ok((id, parsed.depth() > 0, home))
    }

    /// The law a named act would leave in force, for a preview before anyone signs.
    pub fn act_draft(&self, act: &str, args: &Value) -> Result<Law> {
        Ok(self
            .build_acts(&[(act.to_owned(), args.clone())], None)?
            .law)
    }

    /// The namespaces a named act takes a reader away from. Each needs a new key epoch once
    /// the act is in force ([`Account::begin_rekey`]), so the reader that left cannot open
    /// what is written next: the new epoch is sealed only to those the law still lets read.
    pub fn act_ends_reading(&self, act: &str, args: &Value) -> Result<Vec<String>> {
        self.acts_end_reading(&[(act.to_owned(), args.clone())])
    }

    /// [`Self::act_ends_reading`] for several acts signed as one change.
    pub fn acts_end_reading(&self, acts: &[(String, Value)]) -> Result<Vec<String>> {
        let built = self.build_acts(acts, None)?;
        Ok(self.ended_readers(&built.law, &built.carried.accounts))
    }

    /// Namespaces requiring a new epoch after installing a draft directly.
    pub fn law_ends_reading(&self, draft: &Law) -> Vec<String> {
        self.ended_readers(draft, &BTreeMap::new())
    }

    /// The law a waiting change would put in force.
    pub fn waiting_law(&self, id: &str) -> Result<Law> {
        Ok(*self.d.auth.state().proposed_law(id)?.0)
    }

    /// Whether the waiting change `id` is what `would` makes now and nothing beside it: the same law, the same keys, the
    /// same members ended and held to less, and nobody let in, widened, linked or founded. `end_of`: the grant whose end
    /// the caller compares, for one counted from another day.
    pub fn waiting_is(&self, id: &str, would: &LawEvidence, end_of: Option<&str>) -> bool {
        let (LawChange::Amend(new) | LawChange::Propose(new)) = &would.change else {
            return false;
        };
        let waiting = self.d.auth.state().waiting_proposals().into_iter().find(|(held, ..)| held == id);
        let (Some((_, by, _, entry)), Ok(law)) = (waiting, self.waiting_law(id)) else {
            return false;
        };
        let bare = |law: &Law| undated(law, end_of);
        let rows = |name: &str| entry[name].as_array().cloned().unwrap_or_default();
        // What is kept of their writing grows with what they write: whom it is about is what counts.
        let whom = |rows: &[Value]| -> std::collections::BTreeSet<String> {
            rows.iter().map(|r| json!([r["member"], r["namespace"], r["level"]]).to_string()).collect()
        };
        // In one order of fields: the entry and the draft may list a key's in different ones.
        let keys = |rows: &[Value]| -> std::collections::BTreeSet<Option<Vec<u8>>> {
            rows.iter()
                .map(|k| {
                    let mut k = k.clone();
                    if let Some(fields) = k.as_object_mut() {
                        fields.remove("proof");
                    }
                    crate::v05::encoding::canonical(&k).ok()
                })
                .collect()
        };
        let c = &would.carried;
        let none = |name: &str| names_none(&entry[name]);
        would.signers.first() == Some(&by)
            && entry["operation"] == "propose"
            && ["members", "access", "links", "accounts", "founded"].iter().all(|name| none(name))
            && c.members.is_empty() && c.access.is_empty() && c.links.is_empty() && c.accounts.is_empty() && c.founded.is_empty()
            && keys(&rows("keys")) == keys(&would.keys)
            && whom(&rows("removed")) == whom(&c.removed)
            && whom(&self.closed_rows(new, &c.accounts, rows("retained"))) == whom(&self.closed_rows(new, &c.accounts, c.retained.clone()))
            && bare(&law) == bare(new)
    }

    /// The request of the one device or app the waiting change `id` lets in, as the entry holds it (base64), when it is
    /// what `member.add` of that request makes now and does nothing beside it. Read from what the change says, so a
    /// device without the library's keys can ask.
    pub fn waiting_lets_in(&self, id: &str) -> Option<String> {
        let st = self.d.auth.state();
        let (.., entry) = st.waiting_proposals().into_iter().find(|(held, ..)| held == id)?;
        let [row] = entry["members"].as_array()?.as_slice() else {
            return None;
        };
        let request = row["request"].as_str()?;
        let args = json!({"request": request, "terms": row["terms"]});
        let would = self.build_acts(&[("member.add".to_owned(), args)], None).ok()?;
        let [member] = would.carried.members.as_slice() else {
            return None;
        };
        let alone = entry["operation"] == "propose"
            && ["request", "terms"].iter().all(|name| row[name] == member[name])
            && ["access", "links", "accounts", "founded", "keys", "removed", "retained", "rules"].iter().all(|name| names_none(&entry[name]))
            && undated(&self.waiting_law(id).ok()?, None) == undated(&would.law, None)
            && self.newer_access_cut(id).is_ok_and(|cut| cut.is_empty());
        alone.then(|| request.to_owned())
    }

    /// The `retained` rows of a change to this law that close something: not those for what only
    /// gets other rules.
    pub(crate) fn closed_rows(
        &self,
        next: &Law,
        accounts: &BTreeMap<String, Law>,
        mut rows: Vec<Value>,
    ) -> Vec<Value> {
        let next = self.d.auth.state().preview_law(next, accounts);
        rows.retain(|row| !next.row_stays(row, self.issue_ms()));
        rows
    }

    /// The members let in while the change `id` waited, whom it would put out: [`Account::begin_law_enact`] refuses it.
    pub fn newcomers_ended(&self, id: &str) -> Result<Vec<String>> {
        self.d.auth.state().newcomers_ended(id, self.now_ms)
    }

    /// The members let in, or given more, while the change `id` waited, from whom it would take any of that, those of
    /// [`Account::newcomers_ended`] among them: [`Account::begin_law_enact`] refuses it.
    pub fn newer_access_cut(&self, id: &str) -> Result<Vec<String>> {
        self.d.auth.state().newer_access_cut(id, self.now_ms)
    }

    /// Every member the waiting change `id` would end now, those let in since it was signed too.
    pub fn members_it_ends(&self, id: &str) -> Result<Vec<String>> {
        self.d.auth.state().ended_by_waiting(id, self.now_ms)
    }

    /// Namespaces to rekey on enactment and whether to check for new writing first.
    pub fn proposal_effects(&self, id: &str) -> Result<(Vec<String>, bool)> {
        let st = self.d.auth.state();
        let (law, effects) = st.proposed_law(id)?;
        let unsaid = st.unsaid(id, &law, &effects, self.issue_ms())?;
        Ok((
            self.ended_readers(&law, &effects.accounts),
            !effects.retained.is_empty()
                || !effects.removed.is_empty()
                || !unsaid.closed.is_empty()
                || !unsaid.ran_out.is_empty()
                || !self.ended_unsaid(&law, &effects).is_empty()
                || !self.writing_scopes(&law, &effects).is_empty(),
        ))
    }

    /// The members a waiting change ends without a word of what they wrote: let in after it was
    /// signed.
    fn ended_unsaid(&self, law: &Law, effects: &authority::Carried) -> Vec<String> {
        let mut ended = self.d.auth.state().members_ended(law, &effects.accounts);
        ended.retain(|id| effects.removed.iter().all(|row| row["member"] != id.as_str()));
        ended
    }

    pub(crate) fn ended_readers(&self, law: &Law, owned: &BTreeMap<String, Law>) -> Vec<String> {
        let st = self.d.auth.state();
        let mut namespaces = st.readers_lost(law, owned, self.now_ms);
        namespaces.extend(grants::readers_changed(st.law_in_force(), law));
        namespaces
            .into_iter()
            .filter(|ns| st.namespaces().contains(ns))
            .collect()
    }

    /// What the entry that would carry this change asks of whoever reads the library, before
    /// anyone signed it.
    pub(crate) fn law_change_asks(&self, evidence_for: &LawEvidence) -> Result<Asks> {
        let ground = self.ground(&evidence_for.change)?;
        let st = ground.state();
        let body = self.law_change_body(st, evidence_for, &BTreeMap::new())?;
        let body = serde_json::from_slice(&body).map_err(|_| malformed("unreadable change"))?;
        Ok(law_asks(st, evidence_for, crate::v05::readers::needs(&body)))
    }

    fn law_change_body(
        &self,
        st: &State,
        evidence_for: &LawEvidence,
        proofs: &BTreeMap<String, Value>,
    ) -> Result<Vec<u8>> {
        let change = match &evidence_for.change {
            LawChange::Amend(law) => authority::Change::Amend(law),
            LawChange::Propose(law) => authority::Change::Propose(law),
            LawChange::ProposeRecovery(law) => authority::Change::ProposeRecovery(law),
            LawChange::Cancel => authority::Change::Cancel,
            LawChange::Admit(_) => authority::Change::Admit,
            LawChange::End(_) => authority::Change::End,
            LawChange::Act(_) | LawChange::Together(_) => authority::Change::Act,
            LawChange::Leave { .. } => authority::Change::Leave,
            LawChange::Settle { seq, digest } => authority::Change::Settle(*seq, digest),
        };
        authority::signed_body_with(
            st,
            change,
            &evidence_for.carried,
            &evidence_for.statement,
            &evidence_for.keys,
            proofs,
            &evidence_for.signers[0],
            evidence_for.issued_ms,
        )
    }

    /// Whether `signer`, one of the evidence's signers whose key the library names, signed its
    /// statement: another owner's signature is checked before the change is shown as theirs, and
    /// before anyone here signs.
    pub fn check_law_signature(
        &self,
        evidence_for: &LawEvidence,
        signer: &str,
        signature: &SignatureResult,
    ) -> Result<()> {
        let ground = self.ground(&evidence_for.change)?;
        require(evidence_for.signers.iter().any(|s| s == signer), "that key does not sign this change")?;
        let added = added_signers(ground.state(), evidence_for)?;
        check_statement(law_signer(ground.state(), &added, signer)?, &evidence_for.statement_bytes(), signature)
    }

    /// Build the law entry from the evidence signatures (one per signer, in order)
    /// and return the action whose steps sign the body. Each evidence signature is checked
    /// against its signer's key before anything is built.
    pub fn begin_law(
        &self,
        evidence_for: LawEvidence,
        signatures: Vec<SignatureResult>,
    ) -> Result<PendingAction> {
        let ground = self.ground(&evidence_for.change)?;
        let st = ground.state();
        require(
            evidence_for.to_approve.is_empty(),
            "approve a final sync before narrowing writing access",
        )?;
        require(
            st.law_revision() == evidence_for.revision,
            "the law changed since the statement was made: start again",
        )?;
        require(
            signatures.len() == evidence_for.signers.len(),
            "one evidence signature per signer",
        )?;
        if let Some(key) = evidence_for.unproven_keys()?.first() {
            return Err(crate::v05::bad_signature(format!(
                "the new key \"{}\" has not proved it is held: it must sign its own statement",
                key.label
            )));
        }
        let added = added_signers(st, &evidence_for)?;
        self.keeps_what_it_lists(&evidence_for)?;
        let statement_bytes = evidence_for.statement_bytes();
        let mut proofs = BTreeMap::new();
        for (id, sig) in evidence_for.signers.iter().zip(signatures) {
            check_statement(law_signer(st, &added, id)?, &statement_bytes, &sig)?;
            proofs.insert(id.clone(), signature_proof(&sig));
        }
        let body = self.law_change_body(st, &evidence_for, &proofs)?;
        let objects = match &ground {
            Ground::Head(_) => self.writable_objects(),
            Ground::Side(side) => std::borrow::Cow::Borrowed(&side.0),
        };
        let batch = prepare_law(&objects, self.now_ms, body, &evidence_for.signers)?;
        let name = evidence_for.change.name();
        let laws = evidence_for.law_bytes();
        let Asks { ends, takes, .. } = law_asks(st, &evidence_for, 0);
        let after = self.state_after(&evidence_for)?.map(Box::new);
        let mut action = self.batch_with_records(name, batch, evidence_for.copies);
        (action.ends, action.takes) = (ends, takes);
        if !evidence_for.as_made {
            let authority::Carried { removed, retained, .. } = evidence_for.carried;
            action.only_if(Keeps::Listed { removed, retained, laws, after });
        }
        Ok(action)
    }

    /// Enact a held change whose delay has passed: a body the home records, with no signature.
    /// It is refused when it would take back something written while it waited, or access given
    /// since to a member it doesn't end or did not know of, because whoever signed it could not
    /// know of that: cancel it and propose again, or lose it with
    /// [`Account::begin_law_enact_as_signed`].
    pub fn begin_law_enact(&self, proposal: &str) -> Result<PendingAction> {
        self.keeps_all(proposal)?;
        let mut action = self.begin_law_enact_as_signed(proposal)?;
        // Asked again when it is finished: more may have come in by then.
        action.only_if(Keeps::Proposal(proposal.to_owned()));
        Ok(action)
    }

    /// Whether the held change takes back nothing this device knows of: what was written, and access given since.
    pub(super) fn keeps_all(&self, proposal: &str) -> Result<()> {
        require(
            !self.takes_back(self.enactment(proposal)?)?,
            "someone this takes access from wrote during the delay: cancel and propose again to keep that",
        )?;
        let cut = self.newer_access_cut(proposal)?;
        if !cut.is_empty() {
            let out = self.newcomers_ended(proposal)?;
            let names = self.key_names();
            let named = |ids: &mut dyn Iterator<Item = &String>| -> String {
                let named: Vec<String> = ids.map(|id| format!("\"{}\"", names.get(id).unwrap_or(id))).collect();
                named.join(", ")
            };
            let (gone, less) =
                (named(&mut cut.iter().filter(|id| out.contains(id))), named(&mut cut.iter().filter(|id| !out.contains(id))));
            let mut why = Vec::new();
            if !gone.is_empty() {
                why.push(format!("put out {gone}, let in while it waited"));
            }
            if !less.is_empty() {
                why.push(format!("take back some of what was given to {less} while it waited"));
            }
            return Err(malformed(format!("this would {}: cancel and propose again to keep that", why.join(", and "))));
        }
        Ok(())
    }

    /// Whether a change still keeps everything this device holds of whoever it takes access from:
    /// [`Account::begin_law`] refuses one that does not, unless it goes [`LawEvidence::as_made`].
    pub fn keeps_what_it_lists(&self, evidence: &LawEvidence) -> Result<()> {
        if evidence.as_made {
            return Ok(());
        }
        let after = self.state_after(evidence)?;
        self.keeps(&evidence.carried.removed, &evidence.carried.retained, evidence.law_bytes(), after.as_ref())
            .map(drop)
    }

    /// How much of what this device holds each row of a change keeps, whoever made the rows: a member
    /// it ends, or a permission to write that it closes. What a row keeps is found as every reader of
    /// the library will find it, so a row that is not made as this version makes them can't pass for
    /// one that keeps more, and as of the date the change carries, which is what they judge it by. Refused while this device can't tell, as with a part of the library that
    /// is not open here.
    pub fn law_change_keeps(&self, evidence: &LawEvidence) -> Result<Vec<WritingKept>> {
        type Part = (String, Option<(String, String)>);
        let of = |row: &Value, name: &str| row[name].as_str().unwrap_or_default().to_owned();
        let digests = |list: &Value| -> BTreeSet<String> {
            list.as_array().into_iter().flatten().filter_map(|d| d.as_str().map(str::to_owned)).collect()
        };
        let v1 = self.d.auth.state().is_v1();
        let held = crate::v05::records::walkable(self.d.judgement.records.iter().map(|r| &**r));
        let carried = &evidence.carried;
        let mut later: BTreeSet<String> = BTreeSet::new();
        if !carried.retained.is_empty() {
            let late = self.d.judgement.records.iter().filter(|r| r.created_ms > evidence.issued_ms);
            later.extend(late.filter_map(|r| r.digest.clone()));
            for head in self.live_heads() {
                if OperationHeader::parse(&head.bytes)?.0.created.1 > evidence.issued_ms {
                    later.insert(head.digest.clone());
                }
            }
        }
        let mut theirs: BTreeMap<Part, BTreeSet<String>> = BTreeMap::new();
        for row in &carried.removed {
            let heads = row["heads"].as_array().into_iter().flatten();
            let heads: Vec<_> = heads.map(|h| (of(h, "namespace"), of(h, "digest"))).collect();
            let member = of(row, "member");
            let kept = kept_set(&digests(&row["kept"]), &heads, &member, &held, v1).digests;
            theirs.entry((member, None)).or_insert(kept);
        }
        for row in &carried.retained {
            let (member, namespace) = (of(row, "member"), of(row, "namespace"));
            let heads: Vec<_> = digests(&row["heads"]).into_iter().map(|d| (namespace.clone(), d)).collect();
            let mut kept = kept_set(&digests(&row["digests"]), &heads, &member, &held, v1).digests;
            // Naming a record dated after the change keeps nothing of it.
            kept.retain(|digest| !later.contains(digest));
            theirs.entry((member, Some((namespace, of(row, "level"))))).or_insert(kept);
        }
        let mut ours: BTreeMap<Part, BTreeSet<String>> = BTreeMap::new();
        if let Some(law) = evidence.change.law() {
            let (st, laws) = (self.d.auth.state(), law_bytes(Some(law), &carried.accounts));
            let next = st.preview_law(law, &carried.accounts);
            let scopes = self.writing_scopes_at(law, carried, evidence.issued_ms);
            let found = self.final_writes_at(scopes, &next, evidence.issued_ms, true)?.found;
            for ((member, namespace, level), records) in found {
                ours.insert((member, Some((namespace, level.as_str().to_owned()))), records);
            }
            for ((member, ..), records) in self.kept_of(&st.members_ended(law, &carried.accounts), laws)?.found {
                ours.insert((member, None), records);
            }
        }
        // Each is judged by the row of its own level, and told by part: who loses writing there loses
        // suggesting beside it.
        let nothing = BTreeSet::new();
        let mut told: BTreeMap<_, (String, [BTreeSet<&String>; 2], bool)> = BTreeMap::new();
        let parts: BTreeSet<&Part> = theirs.keys().chain(ours.keys()).collect();
        for part @ (member, scope) in parts {
            let (level, [all, lost], unexpected) = told.entry((member, scope.as_ref().map(|(ns, _)| ns))).or_default();
            if let Some((_, of)) = scope {
                *level = std::mem::take(level).max(of.clone());
            }
            *unexpected |= !ours.contains_key(part);
            let records = ours.get(part).unwrap_or(&nothing);
            all.extend(records);
            lost.extend(records.difference(theirs.get(part).unwrap_or(&nothing)));
        }
        Ok(told
            .into_iter()
            .map(|((member, namespace), (level, [all, lost], unexpected))| WritingKept {
                member: member.clone(),
                scope: namespace.map(|namespace| (namespace.clone(), level)),
                kept: all.len() - lost.len(),
                lost: lost.len(),
                unexpected,
            })
            .collect())
    }

    /// The library once a change that says what is kept of writing is in force.
    fn state_after(&self, evidence: &LawEvidence) -> Result<Option<State>> {
        let st = self.d.auth.state();
        Ok(match (&evidence.change, &evidence.statement) {
            (LawChange::Amend(law) | LawChange::Propose(law) | LawChange::ProposeRecovery(law), _) => {
                Some(st.preview_law(law, &evidence.carried.accounts))
            }
            (LawChange::Leave { .. }, Signable::Leave(leave)) => Some(st.ends_with(leave, evidence.issued_ms)?.2),
            _ => None,
        })
    }

    /// Whether these rows still name everything this device holds of whom they are about, and
    /// the records to store with them.
    pub(super) fn keeps(
        &self,
        removed: &[Value],
        retained: &[Value],
        laws: usize,
        after: Option<&State>,
    ) -> Result<Vec<HeldRecord>> {
        let ended: Vec<String> =
            removed.iter().filter_map(|row| row["member"].as_str().map(str::to_owned)).collect();
        let Kept { rows: current, mut copies, .. } = self.kept_of(&ended, laws)?;
        require(
            current == removed,
            "a member this removes wrote since the change was made: make it again to keep that, and cancel it first if it waits",
        )?;
        let Some(after) = after else {
            // Only a change of law and giving up a grant say what is kept of writing that ends.
            require(retained.is_empty(), "this change ends no writing, so it keeps nothing of it")?;
            return Ok(copies);
        };
        let scopes = retained
            .iter()
            .filter(|row| !after.row_stays(row, self.issue_ms()))
            .map(|row| {
                let id = row["member"]
                    .as_str()
                    .ok_or_else(|| malformed("missing member"))?;
                let ns = row["namespace"]
                    .as_str()
                    .ok_or_else(|| malformed("missing namespace"))?;
                let level = row["level"].as_str().and_then(Writing::named);
                Ok((id.to_owned(), ns.to_owned(), level.ok_or_else(|| malformed("missing level"))?))
            })
            .collect::<Result<Vec<_>>>()?;
        let Kept { rows: current, copies: more, .. } = self.final_writes(scopes, after)?;
        copies.extend(more);
        // A device that is the owner's no longer loses no record it wrote since, so its writing
        // holds up no change: a new key would wait for as long as it writes.
        let about = |rows: &[Value]| -> Vec<Value> {
            rows.iter().filter(|row| row["level"] != Writing::Owner.as_str()).cloned().collect()
        };
        require(
            about(&current) == about(retained),
            "someone who loses access, or whose rules it changes, wrote since the change was made: make it again to keep that, and cancel it first if it waits",
        )?;
        Ok(copies)
    }

    /// [`Account::begin_law_enact`], losing what was written since the change was signed by
    /// whoever it takes access from, and what was given since. Otherwise someone being
    /// removed could put it off for ever by writing, or an approver by letting people in.
    pub fn begin_law_enact_as_signed(&self, proposal: &str) -> Result<PendingAction> {
        self.require_writable()?;
        Ok(self.batch_action("law.enact", self.enactment(proposal)?))
    }

    fn enactment(&self, proposal: &str) -> Result<PendingBatch> {
        let objects = self.writable_objects();
        let body =
            authority::enact_body(self.d.auth.state(), &objects.pending, proposal, self.issue_ms())?;
        prepare_law(&objects, self.now_ms, body, &[])
    }

    /// Whether something this device holds that stands now, or still may, would not after the
    /// unsigned entry in `batch`.
    fn takes_back(&self, batch: PendingBatch) -> Result<bool> {
        let mut objects = self.writable_objects().into_owned();
        objects.entries.extend(batch.finish(Vec::new())?.entries.into_iter().map(|(_, entry)| entry));
        let (records, live) = self.d.judged_under(&objects, &self.records, &self.live, self.now_ms)?;
        let mut stands = BTreeSet::new();
        let mut refused = BTreeSet::new();
        for r in &records.records {
            let digest = r.digest.as_deref().unwrap_or_default();
            match r.outcome {
                Outcome::Admitted => stands.insert(digest),
                Outcome::Refused(_) | Outcome::Invalid(_) => refused.insert(digest),
                Outcome::Held(_) | Outcome::NewerFormat => false,
            };
        }
        let ahead = self.issue_ms().saturating_add(CLOCKS_APART_MS);
        let taken = self.d.judgement.records.iter().any(|r| {
            // No change keeps what no reader could take ([`LawEvidence::left_out`]), so it holds none off.
            if r.outcome == Outcome::Held("authorityBehind") || r.created_ms > ahead {
                return false;
            }
            let digest = r.digest.as_deref().unwrap_or_default();
            match r.outcome {
                Outcome::Admitted => !stands.contains(digest),
                Outcome::Refused(_) | Outcome::Invalid(_) => false,
                Outcome::Held(_) | Outcome::NewerFormat => !stands.contains(digest) && refused.contains(digest),
            }
        });
        stands.extend(live.heads.iter().map(|head| head.digest.as_str()));
        Ok(taken || self.live_heads().iter().any(|head| !stands.contains(head.digest.as_str())))
    }
}

/// Take the newest from the longest rows until all together list at most `most`, so that nobody
/// holds up a change, or crowds out what another wrote, by writing a lot. What it took is returned.
fn leave_out_the_newest<'a, K>(
    rows: &mut BTreeMap<K, BTreeSet<&'a str>>,
    most: usize,
    clock: impl Fn(&str) -> u64,
) -> Vec<&'a str> {
    let mut lengths: Vec<usize> = rows.values().map(BTreeSet::len).collect();
    lengths.sort_unstable();
    let (mut room, mut left, mut cap) = (most, lengths.len(), usize::MAX);
    for length in lengths {
        if length > room / left {
            cap = room / left;
            break;
        }
        room -= length;
        left -= 1;
    }
    let mut out = Vec::new();
    for digests in rows.values_mut().filter(|digests| digests.len() > cap) {
        let mut oldest_first: Vec<&str> = digests.iter().copied().collect();
        oldest_first.sort_by_key(|digest| (clock(digest), *digest));
        for digest in oldest_first.split_off(cap) {
            digests.remove(digest);
            out.push(digest);
        }
    }
    out
}

/// These records and every one of the same writer there that their chains reach back to.
fn with_those_before<'a>(chains: &BTreeMap<&'a str, &'a Judged>, of: BTreeSet<&'a str>) -> BTreeSet<&'a str> {
    let mut out = BTreeSet::new();
    for first in of {
        let mut at = Some(first);
        while let Some(digest) = at.filter(|digest| out.insert(*digest)) {
            at = chains.get(digest).and_then(|r| {
                let before = chains.get(r.previous.as_deref()?)?;
                let same = before.author == r.author && before.namespace == r.namespace;
                before.digest.as_deref().filter(|_| same)
            });
        }
    }
    out
}

/// The heads that name `approved` records of one member by their chains, taking what they reach
/// out of `approved`. `settled` records are decided by an earlier close, so reaching one says
/// nothing. A chain is followed back from its newest record. A head never reaches a
/// record of this permission that was not approved, or a header not held: what is newer than
/// one stays listed.
fn name_chains<'a>(
    chains: &BTreeMap<&'a str, &'a Judged>,
    settled: &BTreeSet<(&'a str, Writing)>,
    id: &str,
    ns: &str,
    level: Writing,
    approved: &mut BTreeSet<&'a str>,
) -> Vec<&'a str> {
    let mine = |r: &Judged| r.author.as_deref() == Some(id) && r.namespace.as_deref() == Some(ns);
    let named: BTreeSet<&str> = chains
        .values()
        .filter(|r| mine(r))
        .filter_map(|r| r.previous.as_deref())
        .collect();
    let mut found: Vec<Vec<&'a str>> = Vec::new();
    for (tip, _) in chains.iter().filter(|(d, r)| mine(r) && !named.contains(*d)) {
        // The approved part of this chain, oldest reached last; emptied at anything else.
        let mut run: Vec<&'a str> = Vec::new();
        let mut at = Some(*tip);
        for _ in 0..=chains.len() {
            let Some(digest) = at else { break };
            let Some(r) = chains.get(digest).filter(|r| mine(r)) else {
                run.clear();
                break;
            };
            let ours = match level {
                Writing::Write => r.level == Some(Level::Write),
                Writing::Propose => r.level == Some(Level::Propose),
                Writing::Owner => true,
            } && !settled.contains(&(digest, level));
            if ours && !approved.contains(digest) {
                run.clear();
            } else if ours {
                run.push(digest);
            }
            at = r.previous.as_deref().and_then(|p| chains.get_key_value(p).map(|(d, _)| *d));
            if at.is_none() && r.previous.is_some() {
                run.clear();
            }
        }
        // One record is as short listed as named.
        if run.len() > 1 {
            found.push(run);
        }
    }
    found.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    found.truncate(crate::v05::history::law::MAX_RETAINED_HEADS);
    let mut heads: Vec<&str> = found.iter().map(|run| run[0]).collect();
    heads.sort_unstable();
    heads.dedup();
    for digest in found.into_iter().flatten() {
        approved.remove(digest);
    }
    heads
}

/// Whom a change of law ends, and whether it only takes: [`readers`](crate::v05::readers) asks
/// `need` of whoever reads it.
fn law_asks(st: &State, evidence_for: &LawEvidence, need: u32) -> Asks {
    let carried = &evidence_for.carried;
    let mut asks = Asks { need, ..Asks::default() };
    asks.ends.extend(carried.removed.iter().filter_map(|row| row["member"].as_str().map(str::to_owned)));
    match &evidence_for.change {
        LawChange::End(_) | LawChange::Leave { .. } => asks.takes = true,
        LawChange::Amend(law) | LawChange::Propose(law) => {
            asks.ends.extend(st.grants_dropped(law));
            asks.takes = evidence_for.keys.is_empty() && st.only_takes(law, carried);
        }
        _ => {}
    }
    asks
}

/// The keys that may sign this change beside those the law names: the ones it brings in, and for
/// a grant given up, the ones that hold it.
fn added_signers(st: &State, evidence: &LawEvidence) -> Result<BTreeMap<String, Controller>> {
    let mut added = match &evidence.change {
        LawChange::Leave { .. } => st.leaving_directory()?,
        _ => BTreeMap::new(),
    };
    for value in &evidence.keys {
        let c = Controller::parse(value.clone(), "keys[]")?;
        added.insert(c.id(), c);
    }
    Ok(added)
}

fn law_signer<'a>(st: &'a State, added: &'a BTreeMap<String, Controller>, id: &str) -> Result<&'a Controller> {
    let known = st.signer_directory().get(id).or_else(|| added.get(id));
    known.ok_or_else(|| malformed("a law signer is not in the law's directory"))
}

/// One signer's signature over a law statement.
fn check_statement(c: &Controller, statement: &[u8], sig: &SignatureResult) -> Result<()> {
    let assertion = sig.assertion.as_ref().map(|(a, c)| crate::v05::signature::AssertionBytes {
        authenticator_data: a,
        client_data: c,
    });
    let checked = crate::v05::signature::verify_authority_signature(
        c,
        statement,
        &sig.signature,
        assertion,
        crate::v05::signature::AuthorityRule::Control,
    );
    if !matches!(checked, Ok(crate::v05::signature::Checked::Verified)) {
        return Err(crate::v05::bad_signature("invalid law statement signature"));
    }
    Ok(())
}

/// A law without what only says when: its revision, and since when each grant holds. `end_of`: a grant whose end is left out too.
fn undated(law: &Law, end_of: Option<&str>) -> Law {
    let mut law = law.clone();
    law.revision = 0;
    for g in &mut law.grants {
        g.since = 0;
        if end_of == Some(g.id.as_str()) {
            g.expires = None;
        }
    }
    law
}

/// Whether an entry's field is absent or empty.
fn names_none(field: &Value) -> bool {
    match field {
        Value::Null => true,
        Value::Array(rows) => rows.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_writes_a_lot_crowds_nobody_out() {
        let of = |digests: &[&'static str]| digests.iter().copied().collect::<BTreeSet<_>>();
        let clock = |digest: &str| digest[1..].parse().unwrap_or(0);
        let mut rows = BTreeMap::from([("few", of(&["a1", "a2"])), ("many", of(&["b1", "b10", "b2", "b3", "b9"]))]);
        assert!(leave_out_the_newest(&mut rows, 7, clock).is_empty());
        assert_eq!(leave_out_the_newest(&mut rows, 5, clock), ["b9", "b10"]);
        assert_eq!(rows, BTreeMap::from([("few", of(&["a1", "a2"])), ("many", of(&["b1", "b2", "b3"]))]));
        assert_eq!(leave_out_the_newest(&mut rows, 3, clock), ["a2", "b2", "b3"]);
    }
}
