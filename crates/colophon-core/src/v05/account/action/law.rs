//! Law acts (`colophon/authority/6` `law` entries): change the account's law, cancel or enact a
//! held change, or record a named act under the law.
//!
//! Two steps, because every signer signs the statement twice over: once as evidence inside the
//! body and once over the body itself. [`Account::begin_law_evidence`] names the statement each
//! signer signs; [`Account::begin_law`] takes those signatures, builds the body and returns the
//! usual [`PendingAction`] for [`Account::finish`]. An enact has no evidence: its proposal's
//! signers are checked again, and the home records it.
use super::{Account, PendingAction};
use crate::v05::descriptor::Controller;
use crate::v05::history::law as authority;
use crate::v05::records::{operation_path, HeldRecord, Level, OperationHeader, Outcome};
use crate::v05::write::authority::prepare_law;
use crate::v05::write::SignatureResult;
use crate::v05::{malformed, require, Result};
use colophon_law::modules::{grants, named};
use colophon_law::{evidence, file, model, Law};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

mod cosign;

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
    carried: authority::Carried,
    approved: bool,
    copies: Vec<HeldRecord>,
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

impl LawEvidence {
    /// Confirm the exact permissions shown to the owner before the final exchange.
    /// A host that never requested this approval cannot silently close a writing interval.
    pub fn approve_final_sync(mut self, approved: &[Value]) -> Result<Self> {
        require(
            self.carried.retained.is_empty() || !approved.is_empty(),
            "approve a final sync before narrowing writing access",
        )?;
        require(
            self.carried.retained.len() == approved.len()
                && self
                    .carried
                    .retained
                    .iter()
                    .zip(approved)
                    .all(|(row, scope)| {
                        scope.as_object().is_some_and(|fields| fields.len() == 3)
                            && ["member", "namespace", "level"]
                                .iter()
                                .all(|key| row[*key] == scope[*key])
                    }),
            "the writing permissions changed during sync: preview the change again",
        )?;
        self.approved = true;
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
    /// The laws the change founds (an app's, a machine's), by account id.
    pub(crate) fn founded(&self) -> &BTreeMap<String, Law> {
        &self.carried.accounts
    }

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

fn signature_proof(signature: &SignatureResult) -> Value {
    authority::proof_json(
        &signature.signature,
        signature.assertion.as_ref().map(|(a, c)| (a.as_slice(), c.as_slice())),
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

/// The descriptor and the proof of a key offered as [`proven_key`] makes it, the proof checked.
pub fn read_offered_key(library: &str, offered: &Value) -> Result<(Value, Option<Value>)> {
    let mut descriptor = offered.clone();
    let proof = descriptor.as_object_mut().and_then(|key| key.remove("proof"));
    let c = Controller::parse(descriptor.clone(), "key")?;
    if let Some(proof) = &proof {
        authority::check_key_proof(library, &descriptor, &c, proof, None)?;
    }
    Ok((descriptor, proof))
}

/// The law a change installs, now or after its delay.
fn evidence_law(change: &LawChange) -> Law {
    match change {
        LawChange::Amend(law) | LawChange::Propose(law) | LawChange::ProposeRecovery(law) => {
            law.clone()
        }
        LawChange::Cancel | LawChange::Act(_) => unreachable!("a named act changes the law"),
    }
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
        self.require_writable()?;
        require(!signers.is_empty(), "a law entry needs a signer")?;
        let mut unique = signers.to_vec();
        unique.sort();
        unique.dedup();
        require(unique.len() == signers.len(), "each signer signs once")?;
        let st = self.d.auth.state();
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
        let issued_ms = self.now_ms.max(st.last_issued_ms());
        let mut copies = Vec::new();
        if let LawChange::Amend(law) | LawChange::Propose(law) | LawChange::ProposeRecovery(law) =
            &change
        {
            let scopes = self.writing_scopes(law, &carried.accounts);
            if !scopes.is_empty() {
                (carried.retained, copies) = self.final_writes(scopes)?;
            }
        }
        Ok(LawEvidence {
            change,
            statement,
            keys: descriptors,
            signers: signers.to_vec(),
            library: library.to_owned(),
            prove,
            issued_ms,
            revision: st.law_revision(),
            approved: carried.retained.is_empty(),
            copies,
            carried,
        })
    }

    /// Take only records admitted by the verified local fold after the final
    /// exchange. Refusals and reservations are not evidence. Earlier intervals already
    /// have their own signed lists and must not grow on a later narrowing.
    fn final_writes(
        &self,
        scopes: Vec<(String, String, bool)>,
    ) -> Result<(Vec<Value>, Vec<HeldRecord>)> {
        let mut rows = BTreeMap::new();
        for (id, ns, proposal) in &scopes {
            require(
                self.scope.as_ref().is_none_or(|scope| scope.contains(ns))
                    && self.may_read(ns)
                    && self.is_namespace_open(ns),
                "the owner must sync and open every affected namespace first",
            )?;
            rows.insert((id.as_str(), ns.as_str(), *proposal), BTreeSet::new());
        }
        let mut copies = Vec::new();
        let issued_ms = self.now_ms.max(self.d.auth.state().last_issued_ms());
        for r in &self.d.judgement.records {
            let (Some(id), Some(ns), Some(level), Some(digest)) = (
                r.author.as_deref(),
                r.namespace.as_deref(),
                r.level,
                r.digest.as_deref(),
            ) else {
                continue; // malformed, unsigned or unreadable header
            };
            let proposal = level == Level::Propose;
            let Some(digests) = rows.get_mut(&(id, ns, proposal)) else {
                continue;
            };
            match r.outcome {
                Outcome::Admitted => {}
                Outcome::Refused(_) | Outcome::Invalid(_) => continue,
                Outcome::Held(_) | Outcome::NewerFormat => {
                    return Err(malformed(
                        "resolve pending records before reducing writing access",
                    ));
                }
            }
            require(
                r.created_ms <= issued_ms,
                "a record is dated after this sync: check the device clock and retry",
            )?;
            if self
                .d
                .auth
                .state()
                .retained_write(id, ns, proposal, r.authority, r.created_ms, digest)
                .is_none()
            {
                digests.insert(digest);
            }
        }
        // Preserve the final verified position under ops/. A mutable slot
        // itself cannot be an anchor once the writer has lost permission.
        for head in self.live_heads() {
            let Some(digests) =
                rows.get_mut(&(head.author.as_str(), head.namespace.as_str(), false))
            else {
                continue;
            };
            if digests.insert(head.digest.as_str()) {
                let (header, _) = OperationHeader::parse(&head.bytes)?;
                require(
                    header.created.1 <= issued_ms,
                    "check the playback device clock before reducing access",
                )?;
                copies.push(HeldRecord {
                    path: operation_path(&head.author, &head.namespace, head.generation, &head.id),
                    bytes: head.bytes.clone(),
                });
            }
        }
        require(
            rows.values().map(BTreeSet::len).sum::<usize>()
                <= crate::v05::write::records::MAX_KEPT_DIGESTS,
            "too many records for one change of access: narrow fewer permissions at once",
        )?;
        let snapshot = rows
            .into_iter()
            .map(|((id, ns, proposal), digests)| {
                let mut scope = Self::writing_scope(id, ns, proposal);
                scope["digests"] = json!(digests);
                scope
            })
            .collect();
        Ok((snapshot, copies))
    }

    /// Start one named act (`device.add`, `app.add`, `home.main` …) with its arguments: the
    /// change the act's module builds against the law in force, as a statement to sign. It is
    /// installed at once, or held for the law's delay when the law has one. `keys` are
    /// descriptors for keys the act brings in.
    ///
    /// `member.add` admits a key: its arguments are the key's signed `request` (base64) and
    /// the `terms` it is given. The entry carries both, with every existing epoch of the
    /// granted namespaces sealed to the key when `seed` is given.
    pub fn begin_act(
        &self,
        act: &str,
        args: &Value,
        mut keys: Vec<Value>,
        signers: &[String],
        seed: Option<[u8; 32]>,
    ) -> Result<LawEvidence> {
        let st = self.d.auth.state();
        let (args, mut carried) = self.act_members(act, args, seed, &mut keys)?;
        let args = &args;
        let built = named::build(st.law_in_force(), st.account().as_str(), act, args)
            .map_err(|refused| malformed(refused.0))?;
        if matches!(act, "device.remove" | "key.remove" | "owner.remove") {
            st.check_key_removal(&built.law, self.now_ms)?;
        }
        let change = if st.law_in_force().amend_delay > 0 {
            LawChange::Propose(built.law)
        } else {
            LawChange::Amend(built.law)
        };
        carried.accounts = built.created;
        carried.founded = built.nonces;
        let mut evidence = self.law_evidence(change, keys, signers, carried)?;
        // A member the act ends keeps what this device holds of its writing.
        for member in st.members_ended(&evidence_law(&evidence.change)) {
            evidence.carried.removed.push(crate::v05::write::records::removed_member(
                &self.writable_objects(),
                &self.records,
                self.now_ms,
                &member,
            )?);
        }
        Ok(evidence)
    }

    /// The arguments a named act's module takes, and what the entry carries for it.
    /// `member.add` admits a key: its `request` and `terms` become the member the entry
    /// carries, and the module is told the key and whether it may start sessions.
    /// `member.access` gives a member more: its `records` entries travel with the shares.
    pub(crate) fn act_members(
        &self,
        act: &str,
        args: &Value,
        seed: Option<[u8; 32]>,
        carried_keys: &mut Vec<Value>,
    ) -> Result<(Value, authority::Carried)> {
        let mut carried = authority::Carried::default();
        let fields = |names: [&str; 2], what: &str| {
            require(
                args.as_object().is_some_and(|o| o.len() == 2)
                    && names.iter().all(|n| args.get(*n).is_some()),
                what,
            )
        };
        match act {
            "member.add" => {
                fields(["request", "terms"], "member.add takes \"request\" and \"terms\"")?;
                let request = args["request"]
                    .as_str()
                    .and_then(|text| crate::v05::encoding::decode_base64(text, 1 << 20).ok())
                    .ok_or_else(|| malformed("member.add: \"request\" is the key's signed request"))?;
                let (id, pass_on, member) = crate::v05::write::records::admitted_member(
                    &self.writable_objects(),
                    self.now_ms,
                    &request,
                    args["terms"].clone(),
                    &self.d.keys,
                    seed,
                )?;
                carried.members.push(member);
                Ok((json!({"member": id, "passOn": pass_on}), carried))
            }
            "member.access" => {
                fields(["member", "records"], "member.access takes \"member\" and \"records\"")?;
                let (Some(member), Some(records)) = (args["member"].as_str(), args["records"].as_array())
                else {
                    return Err(malformed("member.access: \"member\" is a key, \"records\" a list"));
                };
                carried.access.push(crate::v05::write::records::widened_member(
                    &self.writable_objects(),
                    self.now_ms,
                    member,
                    records,
                    &self.d.keys,
                    seed,
                )?);
                // A member the law holds to less is let up to what it is given here.
                let mut scope = serde_json::Map::new();
                for r in records {
                    if let (Some(ns), Some(level)) = (r["namespace"].as_str(), r["access"].as_str()) {
                        scope.insert(ns.to_owned(), json!(level));
                    }
                }
                Ok((json!({"member": member, "scope": scope}), carried))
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
                if args["key"].is_object() => {
                let (descriptor, _) =
                    read_offered_key(self.d.auth.state().account().as_str(), &args["key"])?;
                let c = Controller::parse(descriptor, "key")?;
                let mut module = args.clone();
                module["key"] = json!(c.id());
                carried_keys.push(args["key"].clone());
                Ok((module, carried))
            }
            _ => Ok((args.clone(), carried)),
        }
    }

    /// The law a named act would leave in force, for a preview before anyone signs.
    pub fn act_draft(&self, act: &str, args: &Value) -> Result<Law> {
        let st = self.d.auth.state();
        let (args, _) = self.act_members(act, args, None, &mut Vec::new())?;
        named::build(st.law_in_force(), st.account().as_str(), act, &args)
            .map(|change| change.law)
            .map_err(|refused| malformed(refused.0))
    }

    /// The namespaces a named act takes a reader away from. Each needs a new key epoch once
    /// the act is in force ([`Account::begin_rekey`]), so the reader that left cannot open
    /// what is written next: the new epoch is sealed only to those the law still lets read.
    pub fn act_ends_reading(&self, act: &str, args: &Value) -> Result<Vec<String>> {
        let st = self.d.auth.state();
        let (args, _) = self.act_members(act, args, None, &mut Vec::new())?;
        let built = named::build(st.law_in_force(), st.account().as_str(), act, &args)
            .map_err(|refused| malformed(refused.0))?;
        Ok(self.ended_readers(&built.law, &built.created))
    }

    /// Namespaces requiring a new epoch after installing a draft directly.
    pub fn law_ends_reading(&self, draft: &Law) -> Vec<String> {
        self.ended_readers(draft, &BTreeMap::new())
    }

    /// Namespaces to rekey on enactment and whether to check for new writing first.
    pub fn proposal_effects(&self, id: &str) -> Result<(Vec<String>, bool)> {
        let (law, effects) = self.d.auth.state().proposed_law(id)?;
        Ok((
            self.ended_readers(&law, &effects.accounts),
            !effects.retained.is_empty(),
        ))
    }

    fn ended_readers(&self, law: &Law, owned: &BTreeMap<String, Law>) -> Vec<String> {
        let st = self.d.auth.state();
        let mut namespaces = st.readers_lost(law, owned, self.now_ms);
        namespaces.extend(grants::readers_changed(st.law_in_force(), law));
        namespaces
            .into_iter()
            .filter(|ns| st.namespaces().contains(ns))
            .collect()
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
            evidence_for.approved,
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
        let mut added = BTreeMap::new();
        for value in &evidence_for.keys {
            let c = Controller::parse(value.clone(), "keys[]")?;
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
            proofs.insert(id.clone(), signature_proof(&sig));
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
            &evidence_for.carried,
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
        Ok(self.batch_with_records(evidence_for.change.name(), batch, evidence_for.copies))
    }

    /// Enact a held change whose delay has passed: a body the home records, with no signature.
    pub fn begin_law_enact(&self, proposal: &str) -> Result<PendingAction> {
        self.require_writable()?;
        let st = self.d.auth.state();
        let rows = st.proposed_law(proposal)?.1.retained;
        if !rows.is_empty() {
            let scopes = rows
                .iter()
                .map(|row| {
                    let id = row["member"]
                        .as_str()
                        .ok_or_else(|| malformed("missing member"))?;
                    let ns = row["namespace"]
                        .as_str()
                        .ok_or_else(|| malformed("missing namespace"))?;
                    Ok((id.to_owned(), ns.to_owned(), row["level"] == "propose"))
                })
                .collect::<Result<Vec<_>>>()?;
            let (current, copies) = self.final_writes(scopes)?;
            require(
                current == rows && copies.is_empty(),
                "writing changed during the delay: cancel and propose again",
            )?;
        }
        let body = authority::enact_body(st, proposal, self.now_ms.max(st.last_issued_ms()))?;
        let batch = prepare_law(&self.writable_objects(), self.now_ms, body, &[])?;
        Ok(self.batch_action("law.enact", batch))
    }
}
