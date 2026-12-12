//! Constitution entries and the effective law of a verified library.
//! Each voter signs the adoption statement. The ordinary authority envelope
//! additionally authenticates the placement of the entry and its public descriptors.

use super::state::{self, HeadSet, Outcome, Pending, RECEIPT_WINDOW};
use super::{keyring::Keyring, Entry, MemberRecord, Objects, Persisted, State};
use crate::v05::descriptor::{Controller, KeyForm, MemberRule, Role};
use crate::v05::encoding::{bounds, canonical, encode_base64, Obj};
use crate::v05::heads::{verify_head, HeadContext};
use crate::v05::members::AuthorityHeader;
use crate::v05::signature::AuthorityRule;
use crate::v05::{bad_signature, malformed, require, Failure, Result};
use colophon_law::{evidence, file, model, Grant, Law, Level, Link, Validator, World};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Only the law entry uses this authority version.
pub const PROTOCOL: &str = "colophon/authority/6";

/// Bind the exact replacement law and the verified revisions visible to the author.
pub fn statement(state: &State, law: &Law) -> model::Statement {
    make_statement(state, model::What::Amend(evidence::law_digest(law)), false)
}

/// Bind the exact replacement law and the verified revisions that can authorize recovery.
pub fn recovery_statement(state: &State, law: &Law) -> model::Statement {
    make_statement(state, model::What::Amend(evidence::law_digest(law)), true)
}

/// Bind cancellation to this account and the revisions visible to the vetoer.
pub fn cancel_statement(state: &State) -> model::Statement {
    make_statement(state, model::What::Act("cancel".into()), false)
}

fn make_statement(state: &State, what: model::What, recovery: bool) -> model::Statement {
    let target = state.account().as_str();
    let world = state.world();
    // The map emits a strictly ordered seen list with one revision per account.
    let mut seen = BTreeMap::from([(target.to_owned(), state.law_revision())]);
    let law = state.law_in_force();
    let validator = if recovery { &law.recovery } else { &law.amend };
    let mut pending = validator.accounts();
    if what == model::What::Act("cancel".into()) {
        pending.extend(state.law_in_force().veto.accounts());
    }
    let mut visited = BTreeSet::new();
    while let Some((account, level)) = pending.pop() {
        if visited.insert((account.clone(), level)) {
            if let Some(law) = world.law(&account) {
                seen.insert(account, law.revision);
                pending.extend(law.validator(level).accounts());
            }
        }
    }
    model::Statement {
        domain: evidence::DOMAIN.into(),
        target: state.account().as_str().into(),
        what,
        seen: seen.into_iter().collect(),
    }
}

/// Operations within the versioned law body. Enact records an already signed proposal.
pub enum Change<'a> {
    /// Install immediately when the current law has no delay.
    Amend(&'a Law),
    /// Hold this law for enactment after the current law's delay.
    Propose(&'a Law),
    /// Hold this law for enactment by the recovery rule after its own delay.
    ProposeRecovery(&'a Law),
    /// Invalidate pending proposals by advancing the revision.
    Cancel,
}

/// Prepare a signed authority body. Every envelope signer also signs exactly `statement`.
/// Its `seen` may be narrowed by the author to just the libraries on which the vote relies.
pub fn signed_body(
    state: &State,
    change: Change<'_>,
    statement: &model::Statement,
    keys: &[Value],
    proofs: &BTreeMap<String, String>,
    by: &str,
    issued_ms: i64,
) -> Result<Vec<u8>> {
    let mut fields = match change {
        Change::Amend(law) => json!({"operation":"amend", "law":file::law_json(law)}),
        Change::Propose(law) => json!({"operation":"propose", "law":file::law_json(law)}),
        Change::ProposeRecovery(law) => {
            json!({"operation":"proposeRecovery", "law":file::law_json(law)})
        }
        Change::Cancel => json!({"operation":"cancel"}),
    };
    fields["keys"] = json!(keys);
    fields["evidence"] = json!(proofs);
    fields["statement"] = file::statement_json(statement);
    law_body(state, fields, by, issued_ms)
}

/// Prepare an enactment that a verifier can judge once it has the recording evidence.
pub fn enact_body(state: &State, proposal: &str, issued_ms: i64) -> Result<Vec<u8>> {
    prepare_enactment(state, proposal, issued_ms, None)
}

/// Carry the signed receipt or head that records the proposal so the home can serve a
/// self-contained authority history after the recording evidence is pruned elsewhere.
pub fn enact_body_with_recording(
    state: &State,
    proposal: &str,
    issued_ms: i64,
    recording: &[u8],
) -> Result<Vec<u8>> {
    prepare_enactment(state, proposal, issued_ms, Some(recording))
}

fn prepare_enactment(
    state: &State,
    proposal: &str,
    issued_ms: i64,
    recording: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let (_, entry) = state.waiting_proposal(proposal)?;
    let mut fields = json!({"operation":"enact", "proposal":proposal});
    if let Some(recording) = recording {
        fields["recording"] = json!(encode_base64(recording));
    }
    law_body(state, fields, &entry.by, issued_ms)
}

fn law_body(state: &State, mut fields: Value, by: &str, issued_ms: i64) -> Result<Vec<u8>> {
    let h = crate::v05::write::authority::next_header(state, issued_ms, by)?;
    fields["protocol"] = json!(PROTOCOL);
    fields["kind"] = json!("law");
    fields["seq"] = json!(h.seq);
    fields["previous"] = json!(h.previous);
    fields["issued"] = json!(h.issued);
    fields["by"] = json!(by);
    fields["revision"] = json!(state.law_revision());
    let body = canonical(&fields)?;
    require(
        body.len() <= bounds::AUTHORITY_BODY,
        "law exceeds authority body bound",
    )?;
    Ok(body)
}

/// A /5 membership grant carries the scoped terms of the member's verified request.
pub const MEMBER: &str = "member";

/// A k-of-n over distinct control units. Keys with the same holder are alternatives.
pub fn derived_law(keyring: &Keyring) -> Law {
    let mut units: BTreeMap<String, Vec<Validator>> = BTreeMap::new();
    let mut approvers = Vec::new();
    let mut rekey = Vec::new();
    for (id, c) in &keyring.controllers {
        let key = Validator::Key(id.clone());
        if c.has(&Role::Control) {
            units
                .entry(keyring.unit_of(c))
                .or_default()
                .push(key.clone());
        }
        if c.has(&Role::Approve) {
            approvers.push(key.clone());
        }
        if c.has(&Role::Control) || c.has(&Role::Recover) {
            rekey.push(key);
        }
    }
    let choices: Vec<_> = units.into_values().map(either).collect();
    let amend = Validator::AtLeast(keyring.threshold as usize, choices);
    let single = keyring.policy.member_rule() == MemberRule::Single;
    let mut law = Law::single(amend);
    law.default_level = Level::Amend;
    // Every legacy controller may read. Approval and rekey are distinct rules, so the
    // extra single-key rekey authority is a grant confined to that one sensitive act.
    law.use_ = either(keyring.controllers.keys().cloned().map(Validator::Key));
    law.sensitive = if single {
        either(approvers)
    } else {
        law.amend.clone()
    };
    if single {
        law.grants.push(Grant {
            id: "colophon.rekey".into(),
            holder: either(rekey),
            acts: vec!["rekey".into()],
            pass_on: false,
            reach: Level::Sensitive,
            since: 0,
            expires: None,
            cap: None,
            budget: None,
        });
    }
    law.levels.insert("read".into(), Level::Use);
    law.levels.insert("rekey".into(), Level::Sensitive);
    for act in ["grant", "renew", "revoke", "endSessions"] {
        law.levels.insert(act.into(), Level::Sensitive);
    }
    law.levels.insert(MEMBER.into(), Level::Use);
    law
}

fn either(options: impl IntoIterator<Item = Validator>) -> Validator {
    let mut keys: Vec<_> = options.into_iter().collect();
    match keys.len() {
        0 => Validator::Nobody,
        1 => keys.remove(0),
        _ => Validator::AtLeast(1, keys),
    }
}

// Use the constitution crate's reader and writer for trusted checkpoints too.
#[derive(Clone, Debug)]
struct LawFile(Law);
impl Serialize for LawFile {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        file::law_json(&self.0).serialize(s)
    }
}
impl<'de> Deserialize<'de> for LawFile {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        file::parse_law(&Value::deserialize(d)?)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Constitution {
    law: LawFile,
    proposals: BTreeMap<String, WaitingProposal>,
    // None until adoption. These are descriptors for checking signatures, not votes.
    directory: Option<BTreeMap<String, Controller>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WaitingProposal {
    entry: Vec<u8>,
    home: Option<RecordingHome>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordingHome {
    id: String,
    signing: Vec<u8>,
    expires_ms: Option<i64>,
}

impl Constitution {
    pub(super) fn derive(k: &Keyring) -> Self {
        Self {
            law: LawFile(derived_law(k)),
            proposals: BTreeMap::new(),
            directory: None,
        }
    }
}

fn member_grant(m: &MemberRecord) -> Grant {
    let id = m.request.member_id();
    Grant {
        id: id.clone(),
        holder: Validator::Key(id),
        acts: vec![MEMBER.into()],
        pass_on: m.terms.depth() > 0,
        expires: None,
        reach: Level::Sensitive,
        since: 0,
        cap: None,
        budget: None,
    }
}

/// Laws of other libraries verified locally. Only complete, current histories can enter
/// this snapshot. The target's own law always comes from its state before the candidate.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct LibrarySnapshot {
    accounts: BTreeMap<String, LawFile>,
}

/// A snapshot populated only by verifying library histories.
#[derive(Clone, Default, Debug)]
pub struct VerifiedLibraries(pub(super) LibrarySnapshot);

impl VerifiedLibraries {
    /// Verify a library against the supplied local checkpoint and add its law to the snapshot.
    /// A different law at the same revision is a fork.
    pub fn include(&mut self, objects: &Objects, previous: &Persisted, now_ms: i64) -> Result<()> {
        let objects = super::merged_objects(objects, previous);
        let mut initial = previous.without_checkpoint();
        initial.libraries.accounts.extend(self.0.accounts.clone());
        let v = super::verify_history(&objects, &initial, now_ms);
        require(
            v.stop.is_none() && !v.rollback && previous.stop_floor().is_none(),
            "library history is not current",
        )?;
        let s = v.state.ok_or_else(|| malformed("no verified library"))?;
        let id = s.account().as_str();
        if let Some(old) = self.0.accounts.get(id) {
            let law = s.law_in_force();
            require(
                law.revision > old.0.revision || law == &old.0,
                "conflicting or older library law",
            )?;
        }
        self.0
            .accounts
            .insert(id.into(), LawFile(s.law_in_force().clone()));
        Ok(())
    }
}

impl State {
    /// Law at the folded head, including a legacy keyring's derived constitution.
    pub fn law_in_force(&self) -> &Law {
        &self.constitution.law.0
    }

    /// Revision under which the next amendment is judged. The genesis law starts at revision zero.
    pub fn law_revision(&self) -> u64 {
        self.law_in_force().revision
    }

    pub(crate) fn adopted(&self) -> bool {
        self.constitution.directory.is_some()
    }

    /// Public keys available for signature verification. Permission is judged separately.
    pub(crate) fn signer_directory(&self) -> &BTreeMap<String, Controller> {
        self.constitution
            .directory
            .as_ref()
            .unwrap_or(&self.keyring.controllers)
    }

    fn world(&self) -> World {
        let mut accounts: BTreeMap<_, _> = self
            .libraries
            .accounts
            .iter()
            .map(|(id, law)| (id.clone(), law.0.clone()))
            .collect();
        accounts.insert(
            self.account().as_str().to_owned(),
            self.law_in_force().clone(),
        );
        World { accounts }
    }

    /// Direct permission at the folded head's issue time.
    pub fn permits(&self, keys: &[String], act: &str) -> bool {
        self.permits_at(keys, act, self.last_issued_ms())
    }

    /// Permission at the caller's clock, including a law grant's expiry.
    pub fn permits_at(&self, keys: &[String], act: &str, at_ms: i64) -> bool {
        model::permits_at(
            &self.world(),
            model_time(at_ms),
            keys,
            self.account().as_str(),
            act,
        )
    }

    /// Permission delegated through the named grant at the caller's clock.
    pub fn permits_via(&self, keys: &[String], link: &Link, act: &str, at_ms: i64) -> bool {
        model::permits_chain(
            &self.world(),
            model_time(at_ms),
            keys,
            std::slice::from_ref(link),
            self.account().as_str(),
            act,
        )
    }

    /// A participant at the sensitive or amend level, including through a verified library.
    pub(crate) fn controller_in_law(&self, id: &str) -> bool {
        self.controller_ids().contains(id)
    }

    pub(crate) fn controller_ids(&self) -> BTreeSet<String> {
        if !self.adopted() {
            // The use validator in a derived law lists exactly the keyring's controllers.
            return self.law_in_force().use_.keys().into_iter().collect();
        }
        let mut ids = BTreeSet::new();
        let world = self.world();
        let target = self.account().as_str();
        let mut pending = vec![
            (target.to_owned(), Level::Sensitive),
            (target.to_owned(), Level::Amend),
        ];
        let mut seen = BTreeSet::new();
        while let Some((account, level)) = pending.pop() {
            if !seen.insert((account.clone(), level)) {
                continue;
            }
            if let Some(law) = world.law(&account) {
                let v = law.validator(level);
                ids.extend(v.keys());
                pending.extend(v.accounts());
            }
        }
        ids
    }

    pub(crate) fn check_law_transition(
        &self,
        keys: &[String],
        change: &serde_json::Map<String, Value>,
        issued_ms: i64,
    ) -> Result<()> {
        if !self.permits_at(keys, "transition", issued_ms)
            || !change
                .keys()
                .all(|act| self.permits_at(keys, act, issued_ms))
        {
            return Err(bad_signature(
                "law does not authorize this transition and its components",
            ));
        }
        Ok(())
    }

    pub(super) fn all_controllers_signed(&self, keys: &[String]) -> bool {
        let world = self.world();
        model::speaks(&world, keys, &self.law_in_force().amend)
            && self.controller_ids().iter().all(|id| keys.contains(id))
    }

    pub(crate) fn controller_may_read(&self, id: &str, at_ms: i64) -> bool {
        self.signer_directory().contains_key(id) && self.permits_at(&[id.to_owned()], "read", at_ms)
    }

    /// The controller's call permission after standing, expiry and suspension are checked.
    pub fn controller_allows_call(
        &self,
        controller: &Controller,
        audience: &str,
        purpose: &str,
        at_ms: i64,
    ) -> bool {
        if self.adopted() {
            let id = controller.id();
            self.signer_directory().get(&id) == Some(controller)
                && self.permits_at(&[id], purpose, at_ms)
        } else {
            crate::v05::calls::controller_allows_call(controller, controller, audience, purpose)
        }
    }

    /// Descriptor keys that can sign a call on their own for at least one purpose.
    /// Without a clock, include expiring grants when recording signing history.
    pub(super) fn call_signer_ids(&self, at_ms: Option<i64>) -> BTreeSet<String> {
        if !self.adopted() {
            return self.signer_directory().keys().cloned().collect();
        }
        self.law_call_signers(at_ms, self.signer_directory().keys())
            .into_iter()
            .cloned()
            .collect()
    }

    pub(super) fn call_signer_in_law(&self, id: &String, at_ms: i64) -> bool {
        !self.adopted()
            || !self
                .law_call_signers(Some(at_ms), std::iter::once(id))
                .is_empty()
    }

    fn law_call_signers<'a>(
        &self,
        at_ms: Option<i64>,
        candidates: impl Iterator<Item = &'a String>,
    ) -> Vec<&'a String> {
        let mut world = self.world();
        if let Some(ms) = at_ms {
            world = world.at(model_time(ms));
        }
        let target = self.account().as_str();
        let law = &world.accounts[target];
        let levels: BTreeSet<_> = std::iter::once(law.default_level)
            .chain(law.levels.values().copied())
            .collect();
        let grant_holders = law.grants.iter().filter(|grant| {
            grant.acts.iter().any(|act| {
                let level = law.level_of(act);
                level != Level::Amend && grant.covers(level, act)
            })
        });
        let validators: Vec<_> = levels
            .into_iter()
            .map(|level| law.validator(level))
            .chain(grant_holders.map(|grant| &grant.holder))
            .collect();
        candidates
            .filter(|id| {
                let keys = std::slice::from_ref(*id);
                let speakers = colophon_law::exact::Speakers::compute(&world, keys);
                validators.iter().any(|v| speakers.speaks(keys, v))
            })
            .collect()
    }

    /// Principals sharing a home's replay table, including provisional appointments.
    pub fn replay_principal_count(&self, at_ms: i64) -> usize {
        let mut ids = self.call_signer_ids(Some(at_ms));
        for m in &self.members {
            if m.revoked_seq.is_none() && m.expires_ms.is_none_or(|expires| at_ms <= expires) {
                let id = m.request.member_id();
                if self.member_has_law_grant_at(&id, false, at_ms) {
                    ids.insert(id);
                }
            }
        }
        ids.len()
    }

    /// Semantic warning codes for the law in force, including a law derived from the keyring.
    pub fn law_warning_codes(&self) -> Vec<&'static str> {
        use model::Warning;
        let codes: BTreeSet<_> = model::warnings(&self.world(), self.account().as_str())
            .into_iter()
            .map(|warning| match warning {
                Warning::GrantToBareKey { .. } => "grantToBareKey",
                Warning::LawFrozen => "lawFrozen",
                Warning::LawOpen => "lawOpen",
                Warning::NamesMissingAccount(_) => "namesMissingAccount",
                Warning::LockedOut => "lockedOut",
                Warning::VetoOpen => "vetoOpen",
            })
            .collect();
        codes.into_iter().collect()
    }

    /// Membership carries the /5 terms attached to this exact member ID.
    pub fn member_granted(&self, id: &str, delegate: bool) -> bool {
        self.member_granted_at(id, delegate, self.last_issued_ms())
    }

    /// Whether a live member record has a matching law grant at the caller's clock.
    pub fn member_granted_at(&self, id: &str, delegate: bool, at_ms: i64) -> bool {
        self.members
            .iter()
            .rev()
            .find(|m| m.request.member_id() == id)
            .is_some_and(|m| m.revoked_seq.is_none())
            && self.member_has_law_grant_at(id, delegate, at_ms)
    }

    fn member_has_law_grant_at(&self, id: &str, delegate: bool, at_ms: i64) -> bool {
        let law = self.law_in_force();
        law.level_of(MEMBER) != Level::Amend
            && law.grants.iter().any(|g| {
                g.id == id
                    && g.live(model_time(at_ms))
                    && (!delegate || g.pass_on)
                    && g.covers(law.level_of(MEMBER), MEMBER)
                    && match &g.holder {
                        Validator::Key(k) => k == id,
                        v => model::speaks(&self.world(), &[id.to_owned()], v),
                    }
            })
    }

    pub(crate) fn immediate_signature_rule(&self, act: &str) -> AuthorityRule {
        match act {
            "keyring" => AuthorityRule::KeyringEntry,
            "grant" | "renew" | "revoke" | "endSessions" | "rekey"
                if !self.adopted() && self.keyring.policy.member_rule() == MemberRule::Single =>
            {
                AuthorityRule::Single
            }
            _ => AuthorityRule::Control,
        }
    }

    /// Preserve /5 envelope eligibility (including extra signatures). The law
    /// judges the votes in both derived and adopted histories.
    pub(crate) fn check_immediate_votes(
        &self,
        act: &str,
        keys: &[String],
        at_ms: i64,
    ) -> Result<()> {
        if !self.adopted() {
            let eligible = match self.immediate_signature_rule(act) {
                AuthorityRule::Single => keys.len() == 1,
                _ => keys.iter().all(|id| {
                    self.signer_directory()
                        .get(id)
                        .is_some_and(|c| c.has(&Role::Control) || c.has(&Role::Recover))
                }),
            };
            if !eligible {
                return Err(bad_signature("ineligible signers for the entry's rule"));
            }
        }
        if !self.permits_at(keys, act, at_ms) {
            return Err(bad_signature("the entry's rule is not met"));
        }
        Ok(())
    }

    pub(super) fn update_law_after(&mut self, previous: &State, issued_ms: i64) -> Result<()> {
        let old = previous.law_in_force();
        let mut law = if self.adopted() {
            self.law_in_force().clone()
        } else {
            let mut law = derived_law(&self.keyring);
            law.revision = old.revision;
            for grant in &mut law.grants {
                if let Some(previous) = old.grants.iter().find(|g| g.id == grant.id) {
                    grant.since = previous.since;
                }
            }
            law.grants.extend(
                old.grants
                    .iter()
                    .filter(|g| g.id != "colophon.rekey")
                    .cloned(),
            );
            law
        };
        for m in self.members.iter().skip(previous.members.len()) {
            let grant = member_grant(m);
            if law.grants.iter().any(|g| g.id == grant.id) {
                require(
                    self.member_granted_at(&grant.id, false, issued_ms),
                    "existing grant does not authorize this member",
                )?;
            } else {
                require(
                    law.amend_delay == 0,
                    "install the member grant through propose and enact first",
                )?;
                law.grants.push(grant);
            }
        }
        for (was, m) in previous.members.iter().zip(&self.members) {
            if was.revoked_seq.is_none() && m.revoked_seq.is_some() {
                let id = m.request.member_id();
                // A guarded law can be edited only by enactment. Revocation still
                // ends the /5 record immediately, including all of its session links.
                if law.amend_delay == 0 {
                    law.grants.retain(|g| g.id != id);
                }
            }
        }
        // A /5 entry that changes a validator or grant also invalidates old statements.
        if law != *old && law.revision == old.revision {
            self.constitution.law = LawFile(old.install(&law));
            self.constitution.proposals.clear();
        }
        Ok(())
    }

    fn waiting_proposal(&self, id: &str) -> Result<(&WaitingProposal, Entry)> {
        let waiting = self
            .constitution
            .proposals
            .get(id)
            .ok_or_else(|| malformed("no such pending proposal"))?;
        Ok((waiting, super::parse_entry(&waiting.entry)?))
    }

    fn recording_receipt_time(
        &self,
        proposal: &Entry,
        home: &RecordingHome,
        bytes: &[u8],
    ) -> Result<i64> {
        state::check_receipt_with(self, bytes, &proposal.env.digest, proposal.issued, |by| {
            require(by == home.id, "not the proposal's ordering home")?;
            Ok(home.signing.clone())
        })
        .map(|(_, at)| at)
    }

    pub(crate) fn has_law_proposal_receipt(&self, object: &str, bytes: &[u8]) -> bool {
        self.waiting_proposal(object).is_ok_and(|(waiting, proposal)| {
            waiting.home.as_ref().is_some_and(|home| {
                self.recording_receipt_time(&proposal, home, bytes).is_ok()
            })
        })
    }

    fn recording_head_time(
        &self,
        proposal: &Entry,
        home: &RecordingHome,
        bytes: &[u8],
    ) -> Option<i64> {
        let head = verify_head(
            bytes,
            HeadContext {
                account: self.account(),
                history: self.history(),
                homes: &[(home.id.clone(), home.signing.clone())],
                // This is historical evidence. Enactment checks the verifier's clock below.
                now_ms: i64::MAX,
            },
        )
        .ok()?;
        let at = head.issued_ms();
        let revoked = self.members.iter().any(|member| {
            member.request.member_id() == home.id
                && member.revoked_seq.is_some_and(|seq| seq <= head.seq())
        });
        (head.seq() >= proposal.seq
            && !revoked
            && at >= proposal.issued
            && at <= proposal.issued.saturating_add(RECEIPT_WINDOW)
            && home.expires_ms.is_none_or(|expires| at <= expires))
        .then_some(at)
    }

    fn first_recording_head<'a>(
        &self,
        proposal: &Entry,
        home: &RecordingHome,
        heads: &'a HeadSet,
    ) -> Option<(i64, &'a [u8])> {
        heads.heads
            .iter()
            .filter(|head| head.by == home.id && head.seq >= proposal.seq)
            .filter_map(|head| {
                self.recording_head_time(proposal, home, &head.raw)
                    .map(|at| (at, head.raw.as_slice()))
            })
            .min()
    }

    /// Keep the first signed covering head while a proposal needs it. A later refresh of the
    /// same claim can otherwise replace the evidence that began the delay.
    pub(super) fn law_recording_heads(&self, heads: &[Vec<u8>]) -> BTreeSet<Vec<u8>> {
        if self.constitution.proposals.is_empty() {
            return BTreeSet::new();
        }
        let heads = HeadSet::parse(heads);
        self.constitution
            .proposals
            .values()
            .filter_map(|waiting| {
                let home = waiting.home.as_ref()?;
                let proposal = super::parse_entry(&waiting.entry).ok()?;
                self.first_recording_head(&proposal, home, &heads)
                    .map(|(_, bytes)| bytes.to_vec())
            })
            .collect()
    }

    fn recording_time(
        &self,
        proposal: &Entry,
        home: Option<&RecordingHome>,
        recording: Option<&[u8]>,
        pending: &Pending,
        heads: &HeadSet,
    ) -> std::result::Result<i64, Outcome> {
        let held = || Outcome::Held("awaiting the home's recording of the law proposal".into());
        let home = home.ok_or_else(held)?;
        let receipt_time = |bytes: &[u8]| self.recording_receipt_time(proposal, home, bytes).ok();
        if let Some(bytes) = recording {
            return receipt_time(bytes)
                .or_else(|| self.recording_head_time(proposal, home, bytes))
                .ok_or_else(|| malformed("invalid home recording of the law proposal").into());
        }
        let receipts = pending
            .receipts
            .get(&proposal.env.digest)
            .into_iter()
            .flatten();
        receipts
            .filter_map(|bytes| receipt_time(bytes))
            .chain(self.first_recording_head(proposal, home, heads).map(|(at, _)| at))
            .min()
            .ok_or_else(held)
    }

    fn law_fields(&self, entry: &Entry) -> Result<(String, Obj)> {
        let (_, mut fields) = AuthorityHeader::split(entry.env.value.clone())?;
        require(
            fields.uint("revision")? == self.law_revision(),
            "law revision does not match",
        )?;
        Ok((fields.string("operation")?, fields))
    }

    pub(super) fn apply_law(
        &self,
        entry: &Entry,
        pending: &Pending,
        heads: &HeadSet,
        now_ms: i64,
    ) -> std::result::Result<Self, Outcome> {
        let (operation, mut fields) = self.law_fields(entry)?;
        let enact = operation == "enact";
        let waiting;
        let mut recording = None;
        let mut home = None;
        let (proposal, operation, mut fields) = if enact {
            let (saved, pending_entry) = self.waiting_proposal(&fields.digest("proposal")?)?;
            waiting = pending_entry;
            home = saved.home.as_ref();
            recording = fields.opt_bytes("recording", bounds::HEAD_BODY * 2)?;
            fields.finish_closed()?;
            require(
                entry.env.primary.is_none() && entry.by == waiting.by,
                "invalid enact recording envelope",
            )?;
            let (kind, body) = self.law_fields(&waiting)?;
            require(waiting.is_law_proposal(), "enact must name a proposal")?;
            (&waiting, kind, body)
        } else {
            (entry, operation, fields)
        };
        let recovery = operation == "proposeRecovery";
        let law = match operation.as_str() {
            "amend" | "propose" | "proposeRecovery" => Some(fields.value("law")?),
            "cancel" => None,
            _ => return Err(malformed("unreadable law operation").into()),
        };
        let statement = file::parse_statement(&fields.value("statement")?)
            .map_err(|e| malformed(e.to_string()))?;
        let world = self.world();
        let target = self.account().as_str();
        require(
            statement.target == target && statement.domain == evidence::DOMAIN,
            "statement domain or target does not match",
        )?;
        require(
            world.fresh(&statement.seen)
                && statement
                    .seen
                    .contains(&(statement.target.clone(), self.law_revision())),
            "statement revisions are stale or omit the target",
        )?;
        let mut directory = self.signer_directory().clone();
        let mut next = self.clone();
        for value in fields.array("keys")? {
            let c = Controller::parse(value, "keys[]")?;
            require(c.unknown().is_empty(), "unreadable law key descriptor")?;
            for point in std::iter::once(c.key().signing()).chain(c.key().agreement()) {
                require(
                    next.points.insert(point.to_vec())
                        && next
                            .points
                            .insert(crate::v05::ids::key_id(point).into_bytes()),
                    "law descriptor reuses a principal key",
                )?;
            }
            require(
                directory.insert(c.id(), c).is_none(),
                "law key descriptor already present",
            )?;
        }
        let proofs: BTreeMap<String, String> = serde_json::from_value(fields.value("evidence")?)
            .map_err(|_| malformed("expected law evidence by signer ID"))?;
        let signed = self.verify_votes(proposal, entry.issued, &statement, &directory, &proofs)?;
        let keys = model::keys_for(&signed, &statement);
        fields.finish_closed()?;
        let installed = match law {
            Some(value) => {
                let text = serde_json::to_string(&value).map_err(|e| malformed(e.to_string()))?;
                let current = self.law_in_force();
                let visible = world.restrict(&statement.seen);
                let (validator, delay) = if recovery {
                    (&current.recovery, current.recovery_delay)
                } else {
                    (&current.amend, current.amend_delay)
                };
                let law = match file::open_law(&text) {
                    file::Reading::Law(law) => {
                        require(file::law_json(&law) == value, "expected the canonical law file")?;
                        require(
                            statement.what == model::What::Amend(evidence::law_digest(&law)),
                            "the statement does not name the law",
                        )?;
                        Ok(law)
                    }
                    file::Reading::UpdateRequired(version) => {
                        // Bind the exact file even when this reader cannot interpret it.
                        require(
                            statement.what == model::What::Amend(evidence::digest(text.as_bytes())),
                            "the statement does not name the law",
                        )?;
                        Err(version)
                    }
                    file::Reading::Malformed(detail) => return Err(malformed(detail).into()),
                };
                if !model::speaks(&visible, &keys, validator) {
                    let detail = if recovery {
                        "the signers cannot speak for recovery".to_owned()
                    } else {
                        format!("{:?}", model::Refusal::NotAtAmendLevel(validator.clone()))
                    };
                    return Err(bad_signature(detail).into());
                }
                let law = law.map_err(|version| {
                    Failure::Unavailable(format!("law language version {version} requires an update"))
                })?;
                if proposal.is_law_proposal() && !enact {
                    // Neither the proposal nor its descriptors confer rights until enactment.
                    let mut pending = self.clone();
                    let home = self.primary_home().and_then(|id| {
                        self.current_homes()
                            .into_iter()
                            .find(|member| member.request.member_id() == id)
                            .map(|member| RecordingHome {
                                id,
                                signing: member.request.signing.clone(),
                                expires_ms: member.expires_ms,
                            })
                    });
                    pending.constitution.proposals.insert(
                        proposal.env.digest.clone(),
                        WaitingProposal { entry: proposal.raw.clone(), home },
                    );
                    return Ok(pending);
                }
                let now = amendment_model_time(now_ms);
                let made_at = if enact {
                    let received = self.recording_time(
                        proposal, home, recording.as_deref(), pending, heads,
                    )?;
                    // The model uses whole seconds. Keep the complete wait at the wire's
                    // millisecond precision, including when the signed recording is fractional.
                    let due = i128::from(received) + i128::from(delay) * 1000;
                    require(
                        i128::from(entry.issued) >= due,
                        "enactment issued before the law delay ended",
                    )?;
                    if now_ms < entry.issued {
                        return Err(Outcome::Held("law enactment is in the future".into()));
                    }
                    amendment_model_time(received)
                } else {
                    now
                };
                if recovery {
                    model::propose_recovery(&visible, made_at, &keys, target, *law)
                        .and_then(|proposal| model::recover(&visible, now, &proposal))
                } else {
                    evidence::amend_statement_law(
                        &world, now, made_at, evidence::DOMAIN, &signed, &statement, &law,
                    )
                }
                .ok_or_else(|| bad_signature("the signed law or amendment timing does not match"))?
            }
            None => {
                require(
                    statement.what == model::What::Act("cancel".into()),
                    "expected a cancellation statement",
                )?;
                model::cancel(&world.restrict(&statement.seen), &keys, target).ok_or_else(|| {
                    bad_signature("cancellation requires the amend or veto validator")
                })?
            }
        };
        let law = installed
            .accounts
            .get(target)
            .ok_or_else(|| malformed("missing installed law"))?;
        if operation == "cancel" {
            // Cancellation changes only the revision. Even a descriptor used to verify
            // the veto signature is not installed by a cancellation.
            let mut cancelled = self.clone();
            cancelled.constitution.law = LawFile(law.clone());
            cancelled.constitution.proposals.clear();
            return Ok(cancelled);
        }
        // A /5 link signs its session count. End links rooted in changed or removed grants
        // in this entry, so they cannot revive if the same grant ID returns later.
        let old = self.law_in_force();
        let mut ended: BTreeSet<_> = old.restamped(law).into_iter().collect();
        ended.extend(
            old.grants
                .iter()
                .filter(|grant| !law.grants.iter().any(|replacement| replacement.id == grant.id))
                .map(|grant| grant.id.clone()),
        );
        for m in &mut next.members {
            if ended.contains(&m.request.member_id()) {
                m.end_sessions.push(entry.seq);
            }
        }
        next.constitution = Constitution {
            law: LawFile(law.clone()),
            proposals: BTreeMap::new(),
            directory: Some(directory),
        };
        Ok(next)
    }
    fn verify_votes(
        &self,
        proposal: &Entry,
        issued_ms: i64,
        statement: &model::Statement,
        directory: &BTreeMap<String, Controller>,
        proofs: &BTreeMap<String, String>,
    ) -> Result<Vec<model::Signed>> {
        let keys = proposal.env.signer_ids();
        require(
            proposal.env.primary.is_some()
                && proposal.env.additions.is_empty()
                && proofs.keys().eq(keys.iter()),
            "law evidence and envelope signers differ",
        )?;
        let mut signed = Vec::new();
        for item in proposal
            .env
            .primary
            .iter()
            .chain(&proposal.env.cosignatures)
        {
            let id = &item.signer;
            let c = directory
                .get(id)
                .ok_or_else(|| bad_signature("unknown law signer"))?;
            if self.controller_provisional(id).is_some() || self.suspended(id, issued_ms) {
                return Err(bad_signature("law signer is provisional or suspended"));
            }
            require(
                item.assertion.is_none() && matches!(c.key().form(), KeyForm::Raw { .. }),
                "law evidence requires a raw P-256 signer",
            )?;
            self.prepared
                .verify_raw(c.key().signing(), &proposal.env.body, &item.signature)
                .map_err(|e| bad_signature(e.to_string()))?;
            if !evidence::verify(&encode_base64(c.key().signing()), statement, &proofs[id]) {
                return Err(bad_signature("invalid law statement signature"));
            }
            signed.push(model::Signed {
                key: id.clone(),
                statement: statement.clone(),
            });
        }

        Ok(signed)
    }
}

fn model_time(ms: i64) -> u64 {
    ms.div_euclid(1000).max(0) as u64
}

// Amendment timing compares two absolute instants in the model's unsigned seconds.
// Start at the wire date range's lower bound so dates before 1970 still keep their distance.
fn amendment_model_time(ms: i64) -> u64 {
    ms.saturating_sub(crate::v05::write::DATE_RANGE_MS.0)
        .div_euclid(1000)
        .max(0) as u64
}
