//! Law acts (`colophon/authority/6` `law` entries): change the account's law, cancel or enact a
//! held change, or record a named act under the law.
//!
//! Two steps, because every signer signs the statement twice over: once as evidence inside the
//! body and once over the body itself. [`Account::begin_law_evidence`] names the statement each
//! signer signs; [`Account::begin_law`] takes those signatures, builds the body and returns the
//! usual [`PendingAction`] for [`Account::finish`]. An enact has no evidence: its proposal's
//! signers are checked again, and the home records it.
use super::{Account, PendingAction};
use crate::v05::history::law as authority;
use crate::v05::write::authority::prepare_law;
use crate::v05::write::SignatureResult;
use crate::v05::{malformed, require, Result};
use colophon_law::modules::{grants, named};
use colophon_law::{evidence, file, model, Law};
use serde_json::Value;
use std::collections::BTreeMap;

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
    /// Record a named act, judged under the law in force when the home records it.
    Act(String),
}

impl LawChange {
    fn name(&self) -> &'static str {
        match self {
            LawChange::Amend(_) => "law.amend",
            LawChange::Propose(_) => "law.propose",
            LawChange::ProposeRecovery(_) => "law.proposeRecovery",
            LawChange::Cancel => "law.cancel",
            LawChange::Act(_) => "law.act",
        }
    }
}

/// The statement each signer signs before the body exists.
#[derive(Clone, Debug)]
pub struct LawEvidence {
    change: LawChange,
    statement: model::Statement,
    keys: Vec<Value>,
    signers: Vec<String>,
    issued_ms: i64,
    revision: u64,
    founded: BTreeMap<String, Law>,
}

impl LawEvidence {
    /// The exact bytes every signer signs, in [`Self::signers`] order: a raw key directly
    /// (`r ‖ s`), a passkey or security key as an assertion whose challenge is
    /// [`Self::challenge`], with user verification.
    pub fn statement_bytes(&self) -> Vec<u8> {
        evidence::statement_bytes(&self.statement)
    }
    /// The WebAuthn challenge a passkey or security key signs the statement under.
    pub fn challenge(&self) -> String {
        crate::v05::signature::challenge(&self.statement_bytes())
    }
    /// The statement as JSON, for a host to show what is being agreed to.
    pub fn statement_json(&self) -> Value {
        file::statement_json(&self.statement)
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

impl Account {
    /// Start a law entry: the statement `signers` sign as evidence. `keys` are descriptors for
    /// keys the new law names that the account does not hold yet (each may also sign).
    pub fn begin_law_evidence(
        &self,
        change: LawChange,
        keys: Vec<Value>,
        signers: &[String],
    ) -> Result<LawEvidence> {
        self.require_writable()?;
        require(!signers.is_empty(), "a law entry needs a signer")?;
        let mut unique = signers.to_vec();
        unique.sort();
        unique.dedup();
        require(unique.len() == signers.len(), "each signer signs once")?;
        let st = self.d.auth.state();
        let statement = match &change {
            LawChange::Amend(law) | LawChange::Propose(law) => authority::statement(st, law),
            LawChange::ProposeRecovery(law) => authority::recovery_statement(st, law),
            LawChange::Cancel => authority::cancel_statement(st),
            LawChange::Act(name) => {
                require(name != "cancel", "cancel is LawChange::Cancel")?;
                require(keys.is_empty(), "an act cannot add keys")?;
                authority::act_statement(st, name)
            }
        };
        Ok(LawEvidence {
            change,
            statement,
            keys,
            signers: signers.to_vec(),
            issued_ms: self.now_ms.max(st.last_issued_ms()),
            revision: st.law_revision(),
            founded: BTreeMap::new(),
        })
    }

    /// Start one named act (`device.add`, `app.add`, `home.main` …) with its arguments: the
    /// change the act's module builds against the law in force, as a statement to sign. It is
    /// installed at once, or held for the law's delay when the law has one. `keys` are
    /// descriptors for keys the act brings in.
    pub fn begin_act(
        &self,
        act: &str,
        args: &Value,
        keys: Vec<Value>,
        signers: &[String],
    ) -> Result<LawEvidence> {
        let st = self.d.auth.state();
        let built = named::build(st.law_in_force(), st.account().as_str(), act, args)
            .map_err(|refused| malformed(refused.0))?;
        let change = if st.law_in_force().amend_delay > 0 {
            LawChange::Propose(built.law)
        } else {
            LawChange::Amend(built.law)
        };
        let mut evidence = self.begin_law_evidence(change, keys, signers)?;
        evidence.founded = built.created;
        Ok(evidence)
    }

    /// The law a named act would leave in force, for a preview before anyone signs.
    pub fn act_draft(&self, act: &str, args: &Value) -> Result<Law> {
        let st = self.d.auth.state();
        named::build(st.law_in_force(), st.account().as_str(), act, args)
            .map(|change| change.law)
            .map_err(|refused| malformed(refused.0))
    }

    /// The namespaces a named act takes a reader away from. Each needs a new key epoch once
    /// the act is in force ([`Account::begin_rekey`]), so the reader that left cannot open
    /// what is written next: the new epoch is sealed only to those the law still lets read.
    pub fn act_ends_reading(&self, act: &str, args: &Value) -> Result<Vec<String>> {
        let st = self.d.auth.state();
        let built = named::build(st.law_in_force(), st.account().as_str(), act, args)
            .map_err(|refused| malformed(refused.0))?;
        // A grant that could read is gone or narrowed, or a member's key now reads less: as
        // when a device becomes an app that is granted fewer namespaces than it had.
        let mut namespaces = st.readers_lost(&built.law, &built.created, self.now_ms);
        namespaces.extend(grants::readers_changed(st.law_in_force(), &built.law));
        Ok(namespaces
            .into_iter()
            .filter(|ns| st.namespaces().contains(ns))
            .collect())
    }

    /// Build the law entry from the evidence signatures (one per signer, in order)
    /// and return the action whose steps sign the body. Each evidence signature is checked
    /// against its signer's key before anything is built.
    pub fn begin_law(
        &self,
        evidence_for: LawEvidence,
        signatures: Vec<SignatureResult>,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let st = self.d.auth.state();
        require(
            st.law_revision() == evidence_for.revision,
            "the law changed since the statement was made: start again",
        )?;
        require(
            signatures.len() == evidence_for.signers.len(),
            "one evidence signature per signer",
        )?;
        let mut added = BTreeMap::new();
        for value in &evidence_for.keys {
            let c = crate::v05::descriptor::Controller::parse(value.clone(), "keys[]")?;
            added.insert(c.id(), c);
        }
        let statement_bytes = evidence_for.statement_bytes();
        let mut proofs = BTreeMap::new();
        for (id, sig) in evidence_for.signers.iter().zip(signatures) {
            let c = st
                .signer_directory()
                .get(id)
                .or_else(|| added.get(id))
                .ok_or_else(|| malformed("a law signer is not in the law's directory"))?;
            let assertion = sig.assertion.as_ref().map(|(a, c)| {
                crate::v05::signature::AssertionBytes {
                    authenticator_data: a,
                    client_data: c,
                }
            });
            let checked = crate::v05::signature::verify_authority_signature(
                c,
                &statement_bytes,
                &sig.signature,
                assertion,
                crate::v05::signature::AuthorityRule::Control,
            );
            if !matches!(checked, Ok(crate::v05::signature::Checked::Verified)) {
                return Err(crate::v05::bad_signature("invalid law statement signature"));
            }
            let proof = authority::proof_json(
                &sig.signature,
                sig.assertion.as_ref().map(|(a, c)| (a.as_slice(), c.as_slice())),
            );
            proofs.insert(id.clone(), proof);
        }
        let change = match &evidence_for.change {
            LawChange::Amend(law) => authority::Change::Amend(law),
            LawChange::Propose(law) => authority::Change::Propose(law),
            LawChange::ProposeRecovery(law) => authority::Change::ProposeRecovery(law),
            LawChange::Cancel => authority::Change::Cancel,
            LawChange::Act(_) => authority::Change::Act,
        };
        let body = authority::signed_body_with(
            st,
            change,
            &evidence_for.founded,
            &evidence_for.statement,
            &evidence_for.keys,
            &proofs,
            &evidence_for.signers[0],
            evidence_for.issued_ms,
        )?;
        let batch = prepare_law(
            &self.writable_objects(),
            self.now_ms,
            body,
            &evidence_for.signers,
        )?;
        Ok(self.batch_action(evidence_for.change.name(), batch))
    }

    /// Enact a held change whose delay has passed: a body the home records, with no signature.
    pub fn begin_law_enact(&self, proposal: &str) -> Result<PendingAction> {
        self.require_writable()?;
        let st = self.d.auth.state();
        let body = authority::enact_body(st, proposal, self.now_ms.max(st.last_issued_ms()))?;
        let batch = prepare_law(&self.writable_objects(), self.now_ms, body, &[])?;
        Ok(self.batch_action("law.enact", batch))
    }
}
