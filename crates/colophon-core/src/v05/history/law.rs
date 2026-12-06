//! Constitution entries and the effective law of a verified library.
//! Each voter signs the adoption statement. The ordinary authority envelope
//! additionally authenticates the placement of the entry and its public descriptors.

use super::{keyring::Keyring, Entry, MemberRecord, Objects, Persisted, State};
use crate::v05::descriptor::{Controller, KeyForm, MemberRule, Role};
use crate::v05::encoding::{bounds, canonical, encode_base64, Obj};
use crate::v05::members::AuthorityHeader;
use crate::v05::signature::AuthorityRule;
use crate::v05::{bad_signature, malformed, require, Result};
use colophon_law::{evidence, file, model, Grant, Law, Level, Link, Validator, World};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Only the law entry uses this authority version.
pub const PROTOCOL: &str = "colophon/authority/6";

/// Bind the exact replacement law and the verified revisions visible to the author.
pub fn statement(state: &State, law: &Law) -> model::Statement {
    make_statement(state, model::What::Amend(evidence::law_digest(law)))
}

/// Bind cancellation to this account and the revisions visible to the vetoer.
pub fn cancel_statement(state: &State) -> model::Statement {
    make_statement(state, model::What::Act("cancel".into()))
}

fn make_statement(state: &State, what: model::What) -> model::Statement {
    let target = state.account().as_str();
    let world = state.world();
    let mut seen = BTreeMap::from([(target.to_owned(), state.law_revision())]);
    let mut pending = state.law_in_force().amend.accounts();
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
        Change::Cancel => json!({"operation":"cancel"}),
    };
    fields["keys"] = json!(keys);
    fields["evidence"] = json!(proofs);
    fields["statement"] = file::statement_json(statement);
    law_body(state, fields, by, issued_ms)
}

/// Record a proposal after its delay. Its original signers and signed law are checked again.
pub fn enact_body(state: &State, proposal: &str, issued_ms: i64) -> Result<Vec<u8>> {
    let entry = state.waiting_proposal(proposal)?;
    law_body(
        state,
        json!({"operation":"enact", "proposal":proposal}),
        &entry.by,
        issued_ms,
    )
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
    proposals: BTreeMap<String, Vec<u8>>,
    // None until adoption. These are descriptors for checking signatures, not votes.
    directory: Option<BTreeMap<String, Controller>>,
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

    /// Permission delegated through the named grant.
    pub fn permits_via(&self, keys: &[String], link: &Link, act: &str) -> bool {
        model::permits_chain(
            &self.world(),
            model_time(self.last_issued_ms()),
            keys,
            std::slice::from_ref(link),
            self.account().as_str(),
            act,
        )
    }

    /// A participant in any validator, including a validator of a verified library.
    /// Signing as a participant still requires the full validator for the specific act.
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
        let mut pending: Vec<_> = Level::ALL
            .into_iter()
            .map(|level| (self.account().as_str().to_owned(), level))
            .collect();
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
        self.controller_in_law(id) && self.permits_at(&[id.to_owned()], "read", at_ms)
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
            self.controller_in_law(&id) && self.permits_at(&[id], purpose, at_ms)
        } else {
            crate::v05::calls::controller_allows_call(controller, controller, audience, purpose)
        }
    }

    /// Principals sharing a home's replay table, including provisional appointments.
    pub fn replay_principal_count(&self) -> usize {
        self.signer_directory()
            .keys()
            .filter(|id| self.controller_in_law(id))
            .count()
            + self
                .members
                .iter()
                .filter(|m| {
                    m.revoked_seq.is_none() && self.member_granted(&m.request.member_id(), false)
                })
                .count()
    }

    /// Membership carries the /5 terms attached to this exact member ID.
    pub fn member_granted(&self, id: &str, delegate: bool) -> bool {
        self.member_granted_at(id, delegate, self.last_issued_ms())
    }

    pub(crate) fn member_granted_at(&self, id: &str, delegate: bool, at_ms: i64) -> bool {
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

    fn waiting_proposal(&self, id: &str) -> Result<Entry> {
        let bytes = self
            .constitution
            .proposals
            .get(id)
            .ok_or_else(|| malformed("no such pending proposal"))?;
        super::parse_entry(bytes)
    }

    fn law_fields(&self, entry: &Entry) -> Result<(String, Obj)> {
        let (_, mut fields) = AuthorityHeader::split(entry.env.value.clone())?;
        require(
            fields.uint("revision")? == self.law_revision(),
            "law revision does not match",
        )?;
        Ok((fields.string("operation")?, fields))
    }

    pub(super) fn apply_law(&self, entry: &Entry) -> Result<Self> {
        let (operation, mut fields) = self.law_fields(entry)?;
        let enact = operation == "enact";
        let pending;
        let (proposal, operation, mut fields) = if enact {
            pending = self.waiting_proposal(&fields.digest("proposal")?)?;
            fields.finish_closed()?;
            require(
                entry.env.primary.is_none() && entry.by == pending.by,
                "invalid enact recording envelope",
            )?;
            let (kind, body) = self.law_fields(&pending)?;
            require(kind == "propose", "enact must name a proposal")?;
            (&pending, kind, body)
        } else {
            (entry, operation, fields)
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
        let restricted = world.restrict(&statement.seen);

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
        let installed = match operation.as_str() {
            "amend" | "propose" => {
                let value = fields.value("law")?;
                let law = file::parse_law(&value).map_err(|e| malformed(e.to_string()))?;
                require(
                    file::law_json(&law) == value,
                    "expected the canonical law file",
                )?;
                fields.finish_closed()?;
                let digest = evidence::law_digest(&law);
                require(
                    statement.what == model::What::Amend(digest.clone()),
                    "statement does not name this law digest",
                )?;
                let amended = model::amend_statement(
                    &world,
                    evidence::DOMAIN,
                    &signed,
                    &statement,
                    &law,
                    &digest,
                )
                .ok_or_else(|| {
                    match model::amend_checked(&restricted, &keys, target, law.clone()) {
                        Err(reason) => bad_signature(format!("{reason:?}")),
                        Ok(_) => bad_signature("amend_statement refused the signed statement"),
                    }
                })?;
                if operation == "amend" {
                    require(
                        self.law_in_force().amend_delay == 0,
                        "the current law requires a delayed proposal",
                    )?;
                    amended
                } else {
                    // The model's clock is in seconds. Use the signed proposal instant
                    // as its origin so fractional dates still wait the entire delay.
                    let p =
                        model::propose(&restricted, 0, &keys, target, law).ok_or_else(|| {
                            bad_signature("the proposal does not meet the amend validator")
                        })?;
                    if !enact {
                        // The proposal, including its descriptors, confers no rights until enactment.
                        let mut pending = self.clone();
                        pending
                            .constitution
                            .proposals
                            .insert(proposal.env.digest.clone(), proposal.raw.clone());
                        return Ok(pending);
                    }
                    model::enact(&restricted, model_time(entry.issued - proposal.issued), &p)
                        .ok_or_else(|| {
                            bad_signature(
                                "the proposal cannot be enacted at this time and revision",
                            )
                        })?
                }
            }
            "cancel" => {
                fields.finish_closed()?;
                require(
                    statement.what == model::What::Act("cancel".into()),
                    "expected a cancellation statement",
                )?;
                model::cancel(&restricted, &keys, target).ok_or_else(|| {
                    bad_signature("cancellation requires the amend or veto validator")
                })?
            }
            _ => return Err(malformed("unreadable law operation")),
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
        // A /5 session link signs its session count. Rotate that count when its root grant
        // changes, so an old link cannot revive if the same grant ID returns later.
        for m in &mut next.members {
            let id = m.request.member_id();
            let root = |law: &Law| law.grants.iter().find(|g| g.id == id).map(|g| g.since);
            if root(self.law_in_force()) != root(law) {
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
