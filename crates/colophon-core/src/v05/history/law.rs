//! Constitution entries and the effective law of a verified library.
//! Each voter signs the adoption statement. The ordinary authority envelope
//! additionally authenticates the placement of the entry and its public descriptors.

use super::envelope::embedded_bytes;
use super::state::{self, HeadSet, Outcome, Pending, RECEIPT_WINDOW};
use super::{keyring::Keyring, Entry, MemberRecord, Objects, Persisted, State};
use crate::v05::calls::{HISTORY_READ, HOME_PURPOSES, HOME_READ, HOME_WRITE};
use crate::v05::descriptor::{Controller, KeyForm, MemberRule, Role};
use crate::v05::encoding::{bounds, canonical, Obj};
use crate::v05::heads::{verify_head, HeadContext};
use crate::v05::members::{AccessChange, AuthorityHeader};
use crate::v05::signature::{low_s, AuthorityRule, PreparedKeys, RawEnvelope};
use crate::v05::terms::{Access, Terms, TermsKind};
use crate::v05::{bad_signature, malformed, require, Failure, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_law::modules::grants::{parse_record_act, record_act, RecordAct};
use colophon_law::signed::Signable;
use colophon_law::rules::Answer;
use colophon_law::{evidence, file, model, Grant, Law, Level, Link, Validator, World};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

mod asking;
mod handing;
mod leaving;
mod naming;
mod ruling;
mod writing;

pub(crate) use ruling::{cannot_tell, decided, willing, LAW_AMEND, LAW_RECOVER, LAW_VETO};
pub(super) use ruling::permitted;
use ruling::Rules;
pub use asking::MOST_ASKED;
pub use ruling::{Asked, RULES, RULE_NOT_RUN};
pub(crate) use writing::{Brought, Retained};
pub use writing::{Scope, Writing, MAX_RETAINED_HEADS};

pub use handing::Via;
pub use leaving::{joint_statement, leave_statement, EndedGrant};

/// How long a stream stands before an installed rule that gave it is asked again.
const RULED_STANDING_MS: i64 = 300_000;

/// The longest nonce an owned account's id is derived with.
pub const MAX_NONCE_BYTES: usize = 128;

/// The marker of 1.0: every entry of a library founded in it, and the law entries of an
/// earlier one.
pub const PROTOCOL: &str = "colophon/authority/6";
/// The domain of the statement a new key signs to prove it is held ([`key_statement`]).
pub const KEY_DOMAIN: &str = "colophon-law/key/v1";

/// The bytes a key signs to prove it is held before a change of law brings it into `library`:
/// its descriptor exactly as the entry's `keys[]` carries it, for that library only. It says
/// nothing about what the key may do, which is the owners' to decide, and it never goes stale:
/// a key enters a library once.
pub fn key_statement(library: &str, descriptor: &Value) -> Result<Vec<u8>> {
    canonical(&json!({"domain": KEY_DOMAIN, "target": library, "key": descriptor}))
}

/// Check a new key's own signature over [`key_statement`]. A passkey or security key shows it is
/// present; it need not verify its user, whom the owners' signatures already speak for.
pub(crate) fn check_key_proof(
    library: &str,
    descriptor: &Value,
    key: &Controller,
    proof: &Value,
    prepared: Option<&PreparedKeys>,
) -> Result<()> {
    let (signature, assertion) = parse_proof(proof)?;
    let assertion = assertion
        .as_ref()
        .map(|(a, c)| crate::v05::signature::AssertionBytes {
            authenticator_data: a,
            client_data: c,
        });
    let checked = crate::v05::signature::verify_authority_signature_with(
        key,
        &key_statement(library, descriptor)?,
        &signature,
        assertion,
        AuthorityRule::Possession,
        prepared,
    );
    if matches!(checked, Ok(crate::v05::signature::Checked::Verified)) {
        Ok(())
    } else {
        Err(bad_signature("a new key's proof is not its own signature"))
    }
}

/// The body and issued time of an entry whose receipt belongs to the history: whether an entry of
/// a 1.0 library is judged when it was recorded depends on the law it stands under, so whatever
/// receipt there is of one is kept and passed on with it.
pub fn recording_target(bytes: &[u8]) -> Option<(String, i64)> {
    let entry = super::parse_entry(bytes).ok()?;
    (entry.is_v1() && entry.seq > 1).then_some((entry.env.digest, entry.issued))
}

/// Whether the ordering home records this entry whatever the law says of its signers.
pub fn always_recorded(bytes: &[u8]) -> bool {
    super::parse_entry(bytes).is_ok_and(|entry| entry.needs_law_recording())
}

/// Bind the exact replacement law and the verified revisions visible to the author.
pub fn statement(state: &State, law: &Law) -> model::Statement {
    make_statement(state, model::What::Amend(evidence::law_digest(law)), false)
}

/// Bind the replacement to the home account and the revisions needed for recovery.
pub fn recovery_statement(state: &State, law: &Law) -> model::Statement {
    make_statement(state, model::What::Amend(evidence::law_digest(law)), true)
}

/// Bind cancellation to this account and the revisions visible to the vetoer.
pub fn cancel_statement(state: &State) -> model::Statement {
    make_statement(state, model::What::Act("cancel".into()), false)
}

/// The act a `settle` states. Like `cancel`, it is no act of an `act` entry.
pub const LAW_SETTLE: &str = "law.settle";

/// Bind the settlement of a fork to this account and the revisions where it is written.
pub fn settle_statement(state: &State) -> model::Statement {
    make_statement(state, model::What::Act(LAW_SETTLE.into()), false)
}

/// Bind an ordinary act (not `cancel`) to this account. Everyday acts are judged under the law
/// in force when the home records them, so their revisions need not be current.
pub fn act_statement(state: &State, act: &str) -> model::Statement {
    make_statement(state, model::What::Act(act.into()), false)
}

fn make_statement(state: &State, what: model::What, recovery: bool) -> model::Statement {
    let target = state.account().as_str();
    let world = state.world();
    // The map emits a strictly ordered seen list with one revision per account.
    let mut seen = BTreeMap::from([(target.to_owned(), state.law_revision())]);
    let law = state.law_in_force();
    let validator = if recovery { &law.recovery } else { &law.amend };
    let mut pending = validator.accounts();
    if let model::What::Act(act) = &what {
        if act == "cancel" {
            pending.extend(law.veto.accounts());
        } else if act != LAW_SETTLE {
            let level = law.level_of(act);
            pending.extend(law.validator(level).accounts());
            pending.extend(
                law.grants
                    .iter()
                    .filter(|g| level != Level::Amend && g.covers(level, act))
                    .flat_map(|g| g.holder.accounts()),
            );
        }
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
    /// Hold the change under the current law's recovery rule and delay.
    ProposeRecovery(&'a Law),
    /// Invalidate pending proposals by advancing the revision.
    Cancel,
    /// Let members in, or give members more, at the act's own level: the law stays as it is
    /// but for the grants of who comes in.
    Admit,
    /// End members at the act's own level: the law stays as it is.
    End,
    /// Record a named act under the target's law, or one act several accounts take together.
    Act,
    /// End a grant by its holder's word alone.
    Leave,
    /// Go on with the side of a fork that has this entry (its seq and digest).
    Settle(u64, &'a str),
}

/// Prepare a signed authority body. Every envelope signer also signs exactly `statement`.
/// Its `seen` may be narrowed by the author to just the libraries on which the vote relies.
pub fn signed_body(
    state: &State,
    change: Change<'_>,
    statement: impl Into<Signable>,
    keys: &[Value],
    proofs: &impl Serialize,
    by: &str,
    issued_ms: i64,
) -> Result<Vec<u8>> {
    signed_body_with(
        state,
        change,
        &Carried::default(),
        statement,
        keys,
        proofs,
        by,
        issued_ms,
    )
}

/// What a change of law carries besides the law: the directory of who the law speaks about.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Carried {
    /// The laws of accounts this library owns that the change founds or replaces, by id: its
    /// apps and machines.
    pub accounts: BTreeMap<String, Law>,
    /// The nonce of each account in `accounts` that this change founds, by id: with the law
    /// beside it, what the id is derived from.
    pub founded: BTreeMap<String, String>,
    /// The members the change admits: each its signed request, the terms it is given and the
    /// epoch shares sealed to it.
    pub members: Vec<Value>,
    /// More for members already in: each `{"member"}` with wider record access (`"records"`,
    /// `"shares"`), a later end (`"expires"`), or both.
    pub access: Vec<Value>,
    /// Proofs a person's own key signed, each saying a member is that person's.
    pub links: Vec<Value>,
    /// For each member the change ends, what is kept of what it wrote.
    pub removed: Vec<Value>,
    /// For each writing permission lost by a continuing member, the approved records:
    /// `digests`, and in a 1.0 library `heads`, whose chains they are found by.
    pub retained: Vec<Value>,
    /// By key id, the proof of each key in `keys` that does not itself sign the entry
    /// ([`key_statement`]).
    pub proofs: BTreeMap<String, Value>,
    /// Documents of the rules the laws here name. The entry carries those the library does not
    /// have yet.
    pub rules: Vec<Value>,
}
impl Carried {
    /// The members `access` gives a later end, each with it.
    pub(crate) fn later_ends(&self) -> Vec<(String, i64)> {
        let end = |change: &Value| {
            let end = crate::v05::encoding::parse_date(change["expires"].as_str()?)?;
            Some((change["member"].as_str()?.to_owned(), end))
        };
        self.access.iter().filter_map(end).collect()
    }
}

/// `v` with `gone` taken out as every act that removes a key does it: a count of voices stays.
fn without_keys(v: &Validator, gone: &BTreeSet<String>) -> Validator {
    gone.iter().fold(v.clone(), |v, k| colophon_law::modules::without(&v, &Validator::Key(k.clone())))
}

/// [`signed_body`] for a change that also founds or replaces the laws of accounts this
/// library owns (`accounts`, by id): its apps and machines. `members` are the keys the change
/// admits: each its signed request, the terms it is given and the epoch shares sealed to it.
/// `removed` says, for each member the change ends, what is kept of what it wrote.
#[allow(clippy::too_many_arguments)]
pub fn signed_body_with(
    state: &State,
    change: Change<'_>,
    carried: &Carried,
    statement: impl Into<Signable>,
    keys: &[Value],
    proofs: &impl Serialize,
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
        Change::Admit => json!({"operation":"admit"}),
        Change::End => json!({"operation":"end"}),
        Change::Act => json!({"operation":"act"}),
        Change::Leave => json!({"operation":"leave"}),
        Change::Settle(seq, digest) => {
            json!({"operation":"settle", "kept":{"seq":seq, "digest":digest}})
        }
    };
    if !carried.accounts.is_empty() {
        let laws: serde_json::Map<String, Value> = carried
            .accounts
            .iter()
            .map(|(id, law)| (id.clone(), file::law_json(law)))
            .collect();
        fields["accounts"] = Value::Object(laws);
    }
    if state.is_v1() && !carried.founded.is_empty() {
        fields["founded"] = json!(carried.founded);
    }
    for (name, items) in [
        ("members", &carried.members),
        ("access", &carried.access),
        ("links", &carried.links),
        ("removed", &carried.removed),
        ("retained", &carried.retained),
    ] {
        if !items.is_empty() {
            fields[name] = json!(items);
        }
    }
    if !carried.proofs.is_empty() {
        fields["proofs"] = json!(carried.proofs);
    }
    if let Change::Amend(law) | Change::Propose(law) | Change::ProposeRecovery(law) = change {
        let laws = std::iter::once(law).chain(carried.accounts.values());
        if let Some(rules) = state.rules_to_carry(&carried.rules, laws)? {
            fields["rules"] = rules;
        }
    }
    fields["keys"] = json!(keys);
    fields["evidence"] = json!(proofs);
    fields["statement"] = statement.into().to_json();
    law_body(state, fields, by, issued_ms)
}

/// Record a proposal after its delay. Its original signers and signed law are checked again.
/// In a 1.0 library the entry carries the home's receipt for the proposal, the earliest of
/// `receipts`, and that determines its `issued`: `issued_ms` says only whether it is time.
pub fn enact_body(
    state: &State,
    receipts: &[Vec<u8>],
    proposal: &str,
    issued_ms: i64,
) -> Result<Vec<u8>> {
    let entry = state.waiting_proposal(proposal)?;
    let mut fields = json!({"operation":"enact", "proposal":proposal});
    if !state.is_v1() {
        return law_body(state, fields, &entry.by, issued_ms);
    }
    let home = state.constitution.proposal_homes.get(proposal);
    let (received, receipt) = receipts
        .iter()
        .filter_map(|bytes| Some((state.law_receipt_time(&entry, home?, bytes).ok()?, bytes)))
        .min()
        .ok_or_else(|| malformed("the home's recording of this change is not here yet: sync first"))?;
    fields["receipt"] = json!(written_receipt(receipt)?);
    let issued = state.enacted_at(&entry, received);
    require(issued <= issued_ms, "enactment issued before the law delay ended")?;
    law_body(state, fields, &entry.by, issued)
}

/// A receipt as an entry carries it: in base64, its canonical envelope with the low one of the two
/// forms of its signature. Anyone can turn one into the other, and the entry would have another digest.
pub(super) fn written_receipt(bytes: &[u8]) -> Result<String> {
    let raw = RawEnvelope::parse_bounded(bytes, bounds::RECEIPT_BODY, bounds::RECEIPT_ENVELOPE, true)?;
    let receipt = canonical(&json!({
        "body": STANDARD.encode(&raw.body),
        "signature": STANDARD.encode(low_s(&raw.signature)?),
    }))?;
    Ok(STANDARD.encode(receipt))
}

fn law_body(state: &State, mut fields: Value, by: &str, issued_ms: i64) -> Result<Vec<u8>> {
    let h = crate::v05::write::authority::next_header(state, issued_ms, by)?;
    fields["protocol"] = json!(PROTOCOL);
    fields["kind"] = json!("law");
    fields["seq"] = json!(h.seq);
    fields["previous"] = json!(h.previous);
    if let Some(recorded) = h.recorded {
        fields["recorded"] = json!(recorded);
    }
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

/// One signer's evidence over the statement, as the body carries it. A raw key's is the padded
/// base64 of its 64-byte signature, as before. A passkey's or security key's is an object with
/// the DER signature and the assertion it was made in, whose challenge is the statement's.
pub fn proof_json(signature: &[u8], assertion: Option<(&[u8], &[u8])>) -> Value {
    match assertion {
        None => json!(STANDARD.encode(signature)),
        Some((authenticator_data, client_data)) => json!({
            "signature": STANDARD.encode(signature),
            "authenticatorData": STANDARD.encode(authenticator_data),
            "clientData": STANDARD.encode(client_data),
        }),
    }
}

/// Whether `law` gives `id` its membership.
fn carries_member(law: &Law, id: &str) -> bool {
    law.grants.iter().any(|g| g.id == id && g.acts.iter().any(|a| a == MEMBER))
}

/// The keys a law's own levels name.
fn deciding(law: &Law) -> BTreeSet<String> {
    [&law.use_, &law.sensitive, &law.amend].iter().flat_map(|v| v.keys()).collect()
}

/// The accounts a law names anywhere: in a level, a rule or a grant's holder.
fn named_accounts(law: &Law) -> BTreeSet<String> {
    [
        &law.use_,
        &law.sensitive,
        &law.amend,
        &law.veto,
        &law.recovery,
    ]
    .into_iter()
    .chain(law.grants.iter().map(|g| &g.holder))
    .flat_map(Validator::accounts)
    .map(|(id, _)| id)
    .collect()
}

type Proof = (Vec<u8>, Option<(Vec<u8>, Vec<u8>)>);

fn parse_proof(value: &Value) -> Result<Proof> {
    let bytes = |v: &Value| {
        v.as_str()
            .and_then(|text| STANDARD.decode(text).ok())
            .ok_or_else(|| bad_signature("invalid law statement signature"))
    };
    match value {
        Value::String(_) => Ok((bytes(value)?, None)),
        Value::Object(fields) => {
            require(
                fields.len() == 3,
                "law evidence from a passkey has a signature and its assertion",
            )?;
            let part = |name: &str| {
                fields
                    .get(name)
                    .ok_or_else(|| malformed("law evidence from a passkey lacks a field"))
                    .and_then(bytes)
            };
            Ok((
                part("signature")?,
                Some((part("authenticatorData")?, part("clientData")?)),
            ))
        }
        _ => Err(malformed("expected law evidence by signer ID")),
    }
}

/// A /5 membership grant carries the scoped terms of the member's verified request.
pub const MEMBER: &str = "member";

/// The act that ends a member. A law that leaves it out keeps it for whoever may change the law.
pub const MEMBER_REMOVE: &str = "member.remove";

/// A k-of-n over distinct control units. Keys with the same holder are alternatives.
pub fn derived_law(keyring: &Keyring, v1: bool) -> Law {
    let mut units: BTreeMap<String, Vec<Validator>> = BTreeMap::new();
    let mut recover: BTreeMap<String, Vec<Validator>> = BTreeMap::new();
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
        if c.has(&Role::Recover) {
            recover
                .entry(keyring.unit_of(c))
                .or_default()
                .push(key.clone());
        }
        if c.has(&Role::Control) || c.has(&Role::Recover) {
            rekey.push(key);
        }
    }
    let choices: Vec<_> = units.into_values().map(either).collect();
    let amend = Validator::AtLeast(keyring.threshold, choices);
    let single = keyring.policy.member_rule() == MemberRule::Single;
    let mut law = Law::single(amend);
    law.default_level = Level::Amend;
    // The recovery keys change the law too, but only after the library's recovery delay.
    if !recover.is_empty() {
        let units = recover.into_values().map(either).collect();
        law.recovery = Validator::AtLeast(keyring.recover_threshold, units);
        law.recovery_delay = keyring.policy.recovery_delay();
    }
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
    // The acts a 1.0 library has, and the entry kinds only an earlier one does.
    let acts = ["member.add", "member.access", "renew", "endSessions"];
    let before_v1 = ["grant", "widen", "revoke"];
    for act in acts.iter().chain(before_v1.iter().filter(|_| !v1)) {
        law.levels.insert((*act).into(), Level::Sensitive);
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
#[derive(Clone, Debug, PartialEq)]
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
    // Recreated from the proposal's place in the fold when a checkpoint is reopened.
    #[serde(skip)]
    proposal_homes: BTreeMap<String, RecordingHome>,
    // None in a library from before 1.0 until its first law entry. These are descriptors for
    // checking signatures, not votes.
    directory: Option<BTreeMap<String, Controller>>,
    // The laws of the accounts this library owns (its apps and machines), by account id.
    // Each is amended only by this library, so it lives and changes here.
    #[serde(default)]
    owned: BTreeMap<String, LawFile>,
    // The grants that ended without a change of law, for good.
    #[serde(default)]
    left: Vec<EndedGrant>,
    /// Whoever went out without a change of law since the last one, and the entry that did it.
    #[serde(default)]
    put_out: BTreeMap<String, u64>,
    /// Every rule the history carried, for good: what was judged by one is judged again.
    #[serde(default)]
    rules: Rules,
}

/// What stood before an entry that keeps only what the law then allowed.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct Before {
    /// The laws, where they might refuse something.
    laws: Option<LawsBefore>,
    /// Whether the entry is no change of law, so they are asked about the members it ends too.
    of_ended: bool,
}
/// The laws in force, with the grants that had ended.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct LawsBefore {
    law: LawFile,
    owned: BTreeMap<String, LawFile>,
    left: Vec<EndedGrant>,
}

/// Whether an act is one an `act` entry may take: the others have an operation of their own.
fn ordinary(act: &str) -> bool {
    act != "cancel" && act != LAW_SETTLE
}

const VOTE: &[&str] = &["keys", "evidence", "statement"];
const CHANGE: &[&str] = &["law", "keys", "evidence", "statement"];
const CARRIED: &[&str] =
    &["accounts", "founded", "members", "access", "links", "removed", "retained", "proofs", "rules"];
/// The operations of a law entry: the fields each has beside the header, and those it may have.
pub const OPERATIONS: &[(&str, &[&str], &[&str])] = &[
    ("amend", CHANGE, CARRIED),
    ("propose", CHANGE, CARRIED),
    ("proposeRecovery", CHANGE, CARRIED),
    ("admit", VOTE, &["members", "access"]),
    ("end", &["keys", "evidence", "statement", "removed"], &[]),
    ("cancel", VOTE, &["proofs"]),
    ("act", VOTE, &[]),
    ("leave", VOTE, &["removed", "retained"]),
    ("settle", &["keys", "evidence", "statement", "kept"], &[]),
    ("enact", &["proposal", "receipt"], &[]),
];

/// How much of the library's day may be used once an entry of each operation is in, in eighths.
/// What more keys may do has less, so that no key can fill the day and hold off what is done
/// against it: an end, then a proposal, then a change of law and the end of a wait. A
/// cancellation has all of it while a change waits ([`IDLE_CANCEL`]). An enactment is not
/// counted: its proposal was, and at its one time it could not wait for a day with room.
pub const DAY_EIGHTHS: &[(&str, u64)] = &[
    ("act", 4),
    ("admit", 4),
    ("leave", 4),
    ("end", 5),
    ("proposeRecovery", 5),
    ("propose", 6),
    ("amend", 8),
    ("cancel", 8),
    ("settle", 8),
];
/// The same for a cancellation while nothing waits.
pub const IDLE_CANCEL: u64 = 4;
/// How much of the day may be used once a `renew` is in, in eighths.
pub const RENEW: u64 = 4;
/// The same once a member ended its own sessions, which it may do whatever the law says.
pub const OWN_SESSIONS: u64 = 2;
/// How often a member may do that in a day.
pub const OWN_SESSIONS_A_DAY: usize = 2;

/// Whether a law entry has the fields of its operation, before anything in them is read. In a
/// library from before 1.0 (not `v1`) an enactment carries no receipt.
fn check_operation(body: &Value, v1: bool) -> Result<()> {
    const HEADER: &[&str] = &["protocol", "seq", "previous", "issued", "by", "kind", "revision", "operation"];
    let (_, required, optional) = OPERATIONS
        .iter()
        .find(|(name, ..)| body["operation"] == *name)
        .ok_or_else(|| malformed("unreadable law operation"))?;
    let required = if v1 || body["operation"] != "enact" { *required } else { &["proposal"] };
    for field in required {
        require(body.get(field).is_some(), &format!("missing field: {field}"))?;
    }
    let has = |field: &str| HEADER.iter().chain(required).chain(*optional).any(|known| *known == field);
    let recorded = |field: &str| v1 && field == "recorded";
    let other = body.as_object().into_iter().flatten().find(|(field, _)| !has(field) && !recorded(field));
    require(other.is_none(), &format!("unexpected field in a law entry: {other:?}"))
}

#[derive(Clone, Debug)]
pub(super) struct RecordingHome {
    pub(super) id: String,
    signing: Vec<u8>,
    expires_ms: Option<i64>,
}

impl RecordingHome {
    /// Whether it records still at this time.
    pub(super) fn records_at(&self, ms: i64) -> bool {
        self.expires_ms.is_none_or(|end| ms <= end)
    }
}

impl Constitution {
    pub(super) fn derive(k: &Keyring, v1: bool) -> Self {
        Self {
            law: LawFile(derived_law(k, v1)),
            proposals: BTreeMap::new(),
            proposal_homes: BTreeMap::new(),
            // A 1.0 library has its law from the first entry on, and nothing else says who may do what.
            directory: v1.then(|| k.controllers.clone()),
            owned: BTreeMap::new(),
            left: Vec::new(),
            put_out: BTreeMap::new(),
            rules: Rules::default(),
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
#[derive(Clone, Default, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct LibrarySnapshot {
    accounts: BTreeMap<String, LawFile>,
    /// The rules those laws name.
    rules: Rules,
}

impl LibrarySnapshot {
    /// Whether every library `other` holds is here: which laws a history is judged by stays as it
    /// was first judged.
    pub(super) fn covers(&self, other: &Self) -> bool {
        other.accounts.keys().all(|id| self.accounts.contains_key(id))
    }

    /// Take the libraries of `other` that are not here yet.
    pub(super) fn extend(&mut self, other: &Self) {
        for (id, law) in &other.accounts {
            self.accounts.entry(id.clone()).or_insert_with(|| law.clone());
        }
        self.rules.extend(&other.rules);
    }
}

/// A snapshot populated only by verifying library histories.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct VerifiedLibraries(pub(super) LibrarySnapshot);

impl VerifiedLibraries {
    /// Take the libraries of `other` that are not here yet.
    pub(crate) fn extend(&mut self, other: &Self) {
        self.0.extend(&other.0);
    }

    /// Verify a library against the supplied local checkpoint and add its law to the snapshot.
    /// A different law at the same revision is a fork.
    pub fn include(&mut self, objects: &Objects, previous: &Persisted, now_ms: i64) -> Result<()> {
        let objects = super::merged_objects(objects, previous);
        let mut initial = previous.without_checkpoint();
        initial.libraries.accounts.extend(self.0.accounts.clone());
        initial.libraries.rules.extend(&self.0.rules);
        let v = super::verify_history(&objects, &initial, now_ms);
        require(
            v.stop.is_none() && !v.rollback && previous.stop_floor().is_none(),
            "library history is not current",
        )?;
        let s = v.state.ok_or_else(|| malformed("no verified library"))?;
        let id = s.account().as_str();
        if let Some(old) = self.0.accounts.get(id) {
            let law = s.law_in_force();
            // Letting a member in and ending a grant leave the revision as it is.
            let rules = |law: &Law| Law { grants: Vec::new(), ..law.clone() };
            require(
                law.revision > old.0.revision || rules(law) == rules(&old.0),
                "conflicting or older library law",
            )?;
        }
        self.0
            .accounts
            .insert(id.into(), LawFile(s.standing_law().into_owned()));
        self.0.rules.extend(&s.constitution.rules);
        Ok(())
    }
}

impl State {
    /// Law at the folded head, including a legacy keyring's derived constitution.
    pub fn law_in_force(&self) -> &Law {
        &self.constitution.law.0
    }

    /// Expiry of the signed test-copy marker, in milliseconds since the Unix epoch.
    pub fn test_copy_expiry(&self) -> Option<u64> {
        if let Some(copy) = &self.combined_test_copy {
            return Some(copy.expiry);
        }
        self.law_in_force()
            .grants
            .iter()
            .find(|g| {
                g.id == "library.test-copy" && g.holder == Validator::Nobody && g.acts.is_empty()
            })
            .and_then(|g| g.expires)?
            .checked_mul(1000)
    }

    /// Whether a temporary library has closed into its signed successor.
    pub fn is_closed_test_copy(&self) -> bool {
        self.combined_frozen() && self.combined_test_copy.is_some()
    }

    /// Whether the signed test-copy expiry has passed on this clock.
    pub fn test_copy_expired(&self, now_ms: i64) -> bool {
        u64::try_from(now_ms)
            .ok()
            .is_some_and(|now| self.test_copy_expiry().is_some_and(|expiry| now >= expiry))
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

    /// This library's law in force with the verified laws of the libraries it relies on.
    pub fn world(&self) -> World {
        let mut accounts: BTreeMap<_, _> = self
            .libraries
            .accounts
            .iter()
            .chain(&self.constitution.owned)
            .map(|(id, law)| (id.clone(), law.0.clone()))
            .collect();
        accounts.insert(
            self.account().as_str().to_owned(),
            self.law_in_force().clone(),
        );
        self.without_ended(World { accounts })
    }

    /// The laws of the accounts this library owns (its apps and machines), by account id.
    pub fn owned_laws_in_force(&self) -> BTreeMap<String, Law> {
        self.constitution
            .owned
            .iter()
            .map(|(id, law)| (id.clone(), law.0.clone()))
            .collect()
    }

    /// Direct permission at the folded head's issue time.
    pub fn permits(&self, keys: &[String], act: &str) -> bool {
        self.permits_at(keys, act, self.last_issued_ms())
    }

    /// Permission at the caller's clock, including a law grant's expiry.
    pub fn permits_at(&self, keys: &[String], act: &str, at_ms: i64) -> bool {
        self.answer_at(keys, act, at_ms) == Answer::Yes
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

    /// Whether the law's recovery rule names this key.
    pub(crate) fn recovery_key(&self, id: &str) -> bool {
        self.law_in_force()
            .recovery
            .keys()
            .iter()
            .any(|key| key == id)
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
        // A plain no settles it. Otherwise one part that turns on a rule this version cannot run
        // leaves the whole undecided.
        let acts = std::iter::once("transition").chain(change.keys().map(String::as_str));
        let answers: Vec<Answer> = acts.map(|act| self.answer_at(keys, act, issued_ms)).collect();
        let answer = [Answer::No, Answer::Unknown]
            .into_iter()
            .find(|answer| answers.contains(answer))
            .unwrap_or(Answer::Yes);
        ruling::permitted(answer, "law does not authorize this transition and its components")
    }

    pub(super) fn all_controllers_signed(&self, keys: &[String]) -> bool {
        let world = self.world();
        model::speaks(&world, keys, &self.law_in_force().amend)
            && self.controller_ids().iter().all(|id| keys.contains(id))
    }

    /// Whether a key of the library opens what the library holds: the law lets it read, or it
    /// can change the rules alone (it could let itself read), as a passkey that restores the
    /// library on a device with nothing yet.
    pub(crate) fn controller_may_read(&self, id: &str, asked: impl Into<Asked>) -> bool {
        let keys = [id.to_owned()];
        self.signer_directory().contains_key(id)
            && (self.permits_by_keys(&keys, "read", asked)
                || (self.adopted()
                    && model::speaks(&self.world(), &keys, &self.law_in_force().amend)))
    }

    /// Whether this is a key that `recovery` names and that may not read records at a home: it takes the
    /// history from there, hands in its change of law, and asks for nothing else.
    pub(crate) fn only_recovers(&self, id: &str, at_ms: i64) -> bool {
        self.is_v1()
            && self.recovery_key(id)
            && self
                .signer_directory()
                .get(id)
                .is_some_and(|c| self.controller_answers_call(c, "", HOME_READ, at_ms) != Answer::Yes)
    }

    /// The controller's call permission after standing, expiry and suspension are checked.
    pub fn controller_allows_call(
        &self,
        controller: &Controller,
        audience: &str,
        purpose: &str,
        at_ms: i64,
    ) -> bool {
        self.controller_answers_call(controller, audience, purpose, at_ms) == Answer::Yes
    }

    /// The same, as far as this version can tell.
    pub(crate) fn controller_answers_call(
        &self,
        controller: &Controller,
        audience: &str,
        purpose: &str,
        at_ms: i64,
    ) -> Answer {
        let known = |yes: bool| if yes { Answer::Yes } else { Answer::No };
        if !self.adopted() {
            return known(crate::v05::calls::controller_allows_call(controller, controller, audience, purpose));
        }
        let id = controller.id();
        if self.signer_directory().get(&id) != Some(controller) {
            return Answer::No;
        }
        let may = |act: &str| self.answer_at(std::slice::from_ref(&id), act, at_ms);
        let own = may(purpose);
        // A recovery key reads the history and hands in its change of law, and
        // nothing more: the records stay closed to it.
        if own == Answer::Yes || ([HISTORY_READ, HOME_WRITE].contains(&purpose) && self.recovery_key(&id)) {
            return Answer::Yes;
        }
        if !HOME_PURPOSES.contains(&purpose) {
            return own;
        }
        // An owner who decides with others still syncs alone.
        // What it may read there is still the law's to say.
        if self.controller_in_law(&id) && self.permits_by_keys(std::slice::from_ref(&id), "read", at_ms) {
            return Answer::Yes;
        }
        // Letting someone in is judged on the history and lands at a home, so a key
        // that may do it may read and write there. What it wrote is judged as ever.
        match may("member.add") {
            Answer::No => own,
            letting_in => letting_in,
        }
    }

    /// Until when the controller's standing for these calls may be taken as it is now, where an
    /// installed rule gives it: a rule may answer otherwise at any later time.
    pub fn controller_call_ends(&self, id: &str, purpose: &str, at_ms: i64) -> Option<i64> {
        let keys = [id.to_owned()];
        let by_keys = !self.adopted()
            || self.permits_by_keys(&keys, purpose, at_ms)
            || self.permits_by_keys(&keys, "member.add", at_ms)
            || (self.controller_in_law(id) && self.permits_by_keys(&keys, "read", at_ms));
        (!by_keys).then(|| at_ms.saturating_add(RULED_STANDING_MS))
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
            || (self.is_v1() && self.recovery_key(id))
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
            // With every rule saying yes: a key counts if it may call at some hour.
            .filter(|id| validators.iter().any(|v| asking::might_speak(&world, std::slice::from_ref(*id), v)))
            .collect()
    }

    /// Principals sharing a home's replay table, including provisional appointments.
    pub fn replay_principal_count(&self, at_ms: i64) -> usize {
        let mut ids = self.call_signer_ids(Some(at_ms));
        ids.extend(self.law_in_force().recovery.keys());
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
                Warning::ChangeWaitsOnRule => "changeWaitsOnRule",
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

    /// When the law ends a member's membership (`member.limit` with an end), ms; none when
    /// only its terms end it.
    pub fn member_law_end_ms(&self, id: &str) -> Option<i64> {
        colophon_law::modules::grants::member_grant(&self.standing_law(), id)
            .and_then(|g| g.expires)
            .and_then(|s| i64::try_from(s.saturating_mul(1000)).ok())
    }

    /// Whether time alone keeps a member from being current at `at_ms`: its terms' end or one that the law sets
    /// passed, and nobody removed it. The law ends it with its own grant or with the one it came in through.
    pub fn member_ran_out(&self, id: &str, at_ms: i64) -> bool {
        let record = self.members.iter().rev().find(|m| m.request.member_id() == id);
        let Some(m) = record.filter(|m| m.revoked_seq.is_none() && m.provisional.is_none()) else {
            return false;
        };
        if m.expires_ms.is_none_or(|end| at_ms <= end) && self.member_granted_at(id, false, at_ms) {
            return false;
        }
        // Grants only ever run out: one that let it in at any time did so when the first of them ended.
        let law = self.standing_law();
        let via = m.via.as_ref().map(|via| via.grant.as_str());
        let ends = law.grants.iter().filter(|g| g.id == id || Some(g.id.as_str()) == via).filter_map(|g| g.expires);
        let first = ends.filter_map(|s| i64::try_from(s.saturating_mul(1000)).ok()).min();
        self.member_granted_at(id, false, first.map_or(at_ms, |end| end.min(at_ms)))
    }

    /// The namespaces key `id` writes as an everyday act of an app or machine the library
    /// granted them to: the write is at the use level of the library's law, and the key runs
    /// the account at its use level. Nothing asks for a person there, so a host need not lock
    /// such a key out of its own namespaces. A plain member, and a key the account names only
    /// for sensitive acts, has none.
    pub fn everyday_writes(&self, id: &str, at_ms: i64) -> Vec<String> {
        let runs = self
            .constitution
            .owned
            .values()
            .any(|law| law.0.use_.keys().iter().any(|k| k == id));
        if !runs {
            return Vec::new();
        }
        let world = self.world();
        let me = self.account().as_str();
        let granted: BTreeSet<String> = self
            .standing_law()
            .grants
            .iter()
            .flat_map(|g| g.acts.clone())
            .filter_map(|act| match parse_record_act(&act) {
                Some((ns, RecordAct::Write)) => Some(ns.to_owned()),
                _ => None,
            })
            .collect();
        granted
            .into_iter()
            .filter(|ns| {
                let act = record_act(ns, RecordAct::Write);
                world.everyday(me, &act) && self.permits_at(&[id.to_owned()], &act, at_ms)
            })
            .collect()
    }

    /// Whether `m` reads `namespace` at `at_ms`: any `records` entry for it, in force and settled.
    pub(crate) fn member_reads_at(&self, m: &MemberRecord, namespace: &str, at_ms: i64) -> bool {
        let id = m.request.member_id();
        m.terms
            .records()
            .is_some_and(|r| r.iter().any(|e| e.namespace == namespace))
            && self.member_granted_at(&id, false, at_ms)
            && self.law_allows_records_at(&id, namespace, Access::Read, at_ms)
            && m.revoked_seq.is_none()
            && m.provisional.is_none()
            && m.expires_ms.is_none_or(|e| at_ms <= e)
    }

    /// Whether the law lets member `id` use `namespace` with `need` at `at_ms`, over and above
    /// its terms. A key an owned account (an app or a machine) runs on acts only as that
    /// account: within what the library granted the account, for as long as it does. Any
    /// other member's terms already say what it may do.
    pub fn law_allows_records_at(
        &self,
        id: &str,
        namespace: &str,
        need: Access,
        at_ms: i64,
    ) -> bool {
        self.law_answers_records_at(id, namespace, need, at_ms) == Answer::Yes
    }

    /// The same, as far as this version can tell. No rule has a say in reading.
    pub(crate) fn law_answers_records_at(
        &self,
        id: &str,
        namespace: &str,
        need: Access,
        at_ms: i64,
    ) -> Answer {
        self.records_answer(id, namespace, need, |keys, act| match need {
            Access::Read if self.permits_by_keys(keys, act, at_ms) => Answer::Yes,
            Access::Read => Answer::No,
            _ => self.answer_at(keys, act, at_ms),
        })
    }

    /// The members and homes whose grant `law` no longer carries.
    pub(crate) fn grants_dropped(&self, law: &Law) -> BTreeSet<String> {
        let kept: BTreeSet<&str> = law.grants.iter().map(|g| g.id.as_str()).collect();
        let had = self.law_in_force().grants.iter().map(|g| g.id.as_str());
        had.filter(|id| !kept.contains(id)).map(|id| id.strip_prefix("home:").unwrap_or(id).to_owned()).collect()
    }

    /// Whether a change of law takes access or a key away and gives nobody anything: no one is
    /// let in or given more, every grant and account is as it was or says less, and no key is new.
    /// Such a change is never put off for the sake of who can't read it, so whatever isn't plainly
    /// less is not one: a rule may only lose the keys that go, and still ask for as many voices.
    pub(crate) fn only_takes(&self, law: &Law, carried: &Carried) -> bool {
        // What is kept of whom it ends (`removed`, `retained`) gives nothing. `access` always gives:
        // the reader refuses a row that is no wider and no longer (`check_widen`, `check_later_end`).
        let Carried { accounts, founded, members, access, links, removed: _, retained: _, proofs: _, rules } = carried;
        if !(founded.is_empty() && members.is_empty() && access.is_empty() && links.is_empty() && rules.is_empty()) {
            return false;
        }
        let Some(mut less) = self.says_less(self.account().as_str(), self.law_in_force(), law) else {
            return false;
        };
        for (id, law) in accounts {
            match self.constitution.owned.get(id).and_then(|old| self.says_less(id, &old.0, law)) {
                Some(l) => less |= l,
                None => return false,
            }
        }
        less
    }

    /// None when the law `new` of `account` may give anyone more than `old`; otherwise whether it
    /// gives anyone less.
    fn says_less(&self, account: &str, old: &Law, new: &Law) -> Option<bool> {
        let Law {
            use_,
            sensitive,
            amend,
            default_level,
            levels,
            grants,
            revision: _,
            amend_delay,
            veto,
            recovery,
            recovery_delay,
            prove_new_keys,
        } = new;
        let has: BTreeSet<String> = colophon_law::law_keys(new).into_iter().collect();
        let gone: BTreeSet<String> = colophon_law::law_keys(old).into_iter().filter(|k| !has.contains(k)).collect();
        let doors = [
            (&old.use_, use_),
            (&old.sensitive, sensitive),
            (&old.amend, amend),
            (&old.veto, veto),
            (&old.recovery, recovery),
        ];
        if doors.into_iter().any(|(was, is)| *is != without_keys(was, &gone))
            || (default_level, levels) != (&old.default_level, &old.levels)
            || (amend_delay, recovery_delay) != (&old.amend_delay, &old.recovery_delay)
            || *prove_new_keys != old.prove_new_keys
        {
            return None;
        }
        let mut less = !gone.is_empty() || grants.len() < old.grants.len();
        for g in grants {
            let was = old.grants.iter().find(|o| o.id == g.id)?;
            less |= self.grant_says_less(account, was, g)?;
        }
        Some(less)
    }

    /// [`Self::says_less`] of one grant that stays.
    fn grant_says_less(&self, account: &str, was: &Grant, is: &Grant) -> Option<bool> {
        use colophon_law::modules::grants::{limited, MEMBER};
        // `since` is never the author's: `Law::install` keeps the old one for a grant that is otherwise
        // exactly as it was, so none begins again by it, and gives any other the new revision.
        let Grant { id, holder, acts, pass_on, expires, reach, since: _, cap, budget } = is;
        if (holder, acts, expires, pass_on, reach, cap, budget)
            == (&was.holder, &was.acts, &was.expires, &was.pass_on, &was.reach, &was.cap, &was.budget)
        {
            return Some(false);
        }
        let held: BTreeSet<String> = holder.keys().into_iter().collect();
        let lost: BTreeSet<String> = was.holder.keys().into_iter().filter(|k| !held.contains(k)).collect();
        let ends_later = match (was.expires, *expires) {
            (Some(was), Some(is)) => is > was,
            (Some(_), None) => true,
            (None, _) => false,
        };
        // A grant that is written anew begins its budget again, and holds again if it had ended: also
        // one that only lists the same acts in another order.
        if (pass_on, reach, cap) != (&was.pass_on, &was.reach, &was.cap)
            || (budget, &was.budget) != (&None, &None)
            || *holder != without_keys(&was.holder, &lost)
            || ends_later
            || self.has_ended(account, was)
        {
            return None;
        }
        // A member's grant that lists no records leaves it all its terms give: to list some is
        // less if it had as much, and to list none any more is not.
        let member = |g: &Grant| account == self.account().as_str() && g.acts.iter().any(|a| a == MEMBER);
        let had = match (member(was), member(is)) {
            (false, false) => Default::default(),
            (true, true) if limited(was) && !limited(is) => return None,
            (true, true) if limited(was) => Default::default(),
            (true, true) => self.key_scope_at(id, self.law_in_force(), u64::MAX),
            _ => return None,
        };
        let in_terms = |act: &str| {
            parse_record_act(act).and_then(|(ns, _)| had.get(ns).map(|level| level.acts(ns)))
        };
        let had_act = |act: &String| was.acts.contains(act) || in_terms(act).is_some_and(|had| had.contains(act));
        let set = |acts: &'_ [String]| acts.iter().cloned().collect::<BTreeSet<_>>();
        acts.iter()
            .all(had_act)
            .then(|| !lost.is_empty() || *expires != was.expires || set(acts) != set(&was.acts))
    }

    /// What key `id` was given of each part once entry `seq` was in, `law` being the law then in
    /// force: its terms, held to its own grant where that says less. What the apps it runs may do
    /// is not asked.
    pub(crate) fn key_scope_at(&self, id: &str, law: &Law, seq: u64) -> colophon_law::modules::grants::Scope {
        use colophon_law::modules::grants::{limited, member_grant, scope_of, Access as Level};
        // The record it had then: a key let in again has a later one.
        let then = self.members.iter().rev().find(|m| m.request.member_id() == id && m.granted_seq <= seq);
        let Some(m) = then else { return Default::default() };
        let most = member_grant(law, id).filter(|g| limited(g)).map(scope_of);
        m.terms
            .records()
            .unwrap_or_default()
            .iter()
            .filter_map(|e| {
                let level = match m.record_entry_at(&e.namespace, seq)?.access {
                    Access::Read => Level::Read,
                    Access::Propose => Level::Propose,
                    Access::Write => Level::Write,
                };
                let level = match &most {
                    Some(most) => level.min(*most.get(&e.namespace)?),
                    None => level,
                };
                Some((e.namespace.clone(), level))
            })
            .collect()
    }

    /// Whether member `id` may write there at `at_ms`: it is in, and the law lets it.
    pub(crate) fn member_answers_records_at(
        &self,
        id: &str,
        namespace: &str,
        need: Access,
        at_ms: i64,
    ) -> Answer {
        if !self.member_granted_at(id, false, at_ms) {
            return Answer::No;
        }
        self.law_answers_records_at(id, namespace, need, at_ms)
    }

    fn records_answer(
        &self,
        id: &str,
        namespace: &str,
        need: Access,
        judge: impl Fn(&[String], &str) -> Answer,
    ) -> Answer {
        let act = match need {
            Access::Read => RecordAct::Read,
            Access::Propose => RecordAct::Propose,
            Access::Write => RecordAct::Write,
        };
        // A member the law holds to less than its terms (`member.limit`): its grant's record
        // acts are the most it may do, in every namespace.
        if let Some(g) = colophon_law::modules::grants::member_grant(&self.standing_law(), id) {
            if colophon_law::modules::grants::limited(g)
                && !g.acts.contains(&record_act(namespace, act))
            {
                return Answer::No;
            }
        }
        if !self.runs_owned(id) {
            return Answer::Yes;
        }
        judge(&[id.to_owned()], &record_act(namespace, act))
    }

    /// Whether member `id` could write there at some hour, whatever a rule says now.
    pub(crate) fn could_write(&self, id: &str, namespace: &str, need: Access, at_ms: i64) -> bool {
        let some_hour = |keys: &[String], act: &str| match self.permits_at_some_hour(keys, act, at_ms) {
            true => Answer::Yes,
            false => Answer::No,
        };
        self.records_answer(id, namespace, need, some_hour) == Answer::Yes
    }

    /// Whether `id` is a key of an account this library founded (an app's or a machine's).
    pub(crate) fn runs_owned(&self, id: &str) -> bool {
        self.constitution.owned.values().any(|law| {
            [&law.0.use_, &law.0.sensitive]
                .into_iter()
                .any(|v| v.keys().iter().any(|k| k == id))
        })
    }

    /// The keys an account this library founded runs on, if it is one.
    pub(crate) fn owned_keys(&self, account: &str) -> Option<Vec<String>> {
        self.constitution.owned.get(account).map(|law| law.0.use_.keys())
    }

    /// The members whose membership ends if `law` is installed: each had its grant and the
    /// law no longer carries it, as when its key is removed or the app it ran is.
    pub fn members_ended(&self, law: &Law, founded: &BTreeMap<String, Law>) -> Vec<String> {
        let next = self.preview_law(law, founded);
        self.members
            .iter()
            .filter(|m| m.revoked_seq.is_none() && m.home == super::state::HomeStatus::NotHome)
            .map(|m| m.request.member_id())
            .filter(|id| {
                carries_member(self.law_in_force(), id)
                    && !carries_member(next.law_in_force(), id)
            })
            .collect()
    }

    /// The members let in while the change `id` waited, whom it would end: whoever signed it could not know of them.
    pub(crate) fn newcomers_ended(&self, id: &str, now_ms: i64) -> Result<Vec<String>> {
        let signed = self.waiting_proposal(id)?.seq;
        let mut ended = self.ended_by_waiting(id, now_ms)?;
        ended.retain(|id| self.latest_member(id).is_some_and(|m| m.granted_seq > signed));
        Ok(ended)
    }

    /// The members let in, or given more, while the change `id` waited, from whom it would take some of that: all of it,
    /// its last days or a part of the library. Whoever signed it could not know. A member who was in by then and whom
    /// it ends is not named, whatever they were given since: they were meant to go.
    pub(crate) fn newer_access_cut(&self, id: &str, now_ms: i64) -> Result<Vec<String>> {
        let signed = self.waiting_proposal(id)?.seq;
        let since: Vec<&MemberRecord> = self
            .members
            .iter()
            .filter(|m| m.revoked_seq.is_none() && m.home == state::HomeStatus::NotHome && m.given_since(signed))
            .collect();
        if since.is_empty() {
            return Ok(Vec::new());
        }
        let (law, effects) = self.proposed_law(id)?;
        let next = self.preview_law(&law, &effects.accounts);
        let carried = next.standing_law().into_owned();
        // Access only changes by itself where something ends, so the last moment before each end, and one after them
        // all, stand for every moment from now on.
        let laws = [self.world(), next.world()];
        let ends = laws.iter().flat_map(|w| w.accounts.values()).flat_map(|law| &law.grants);
        let ends: BTreeSet<i64> = ends.filter_map(|g| g.expires).map(last_ms).collect();
        let cut = since.into_iter().filter(|m| {
            let id = m.request.member_id();
            let was_in = m.granted_seq <= signed;
            if was_in && !carries_member(&carried, &id) {
                return false;
            }
            let until = m.expires_ms_at(signed);
            let mut times: BTreeSet<i64> = ends.iter().copied().chain(m.expires_ms).chain(until).collect();
            times.retain(|at| *at >= now_ms);
            times.insert(times.last().map_or(now_ms, |last| last.saturating_add(1)));
            times.into_iter().any(|at| {
                if m.expires_ms.is_some_and(|end| at > end) {
                    return false;
                }
                let had = was_in && until.is_none_or(|end| at <= end);
                let taken = |delegate: bool| {
                    self.member_has_law_grant_at(&id, delegate, at)
                        && !had
                        && !next.member_has_law_grant_at(&id, delegate, at)
                };
                taken(false)
                    || taken(true)
                    || m.terms.records().unwrap_or_default().iter().any(|entry| {
                        let then = m.record_entry_at(&entry.namespace, signed).filter(|_| had);
                        [Access::Read, Access::Propose, Access::Write].into_iter().any(|need| {
                            let lets = |state: &Self| {
                                state.member_has_law_grant_at(&id, false, at)
                                    && state.law_allows_records_at(&id, &entry.namespace, need, at)
                            };
                            let known = then.is_some_and(|then| {
                                then.access >= need && (need == Access::Read || then.kinds == entry.kinds)
                            });
                            entry.access >= need && !known && lets(self) && !lets(&next)
                        })
                    })
            })
        });
        Ok(cut.map(|m| m.request.member_id()).collect())
    }

    /// The members the waiting change `id` ends if it takes effect at `now_ms`. One whose time is up loses nothing.
    pub(crate) fn ended_by_waiting(&self, id: &str, now_ms: i64) -> Result<Vec<String>> {
        let (law, effects) = self.proposed_law(id)?;
        let mut ended = self.members_ended(&law, &effects.accounts);
        ended.retain(|id| {
            self.member_granted_at(id, false, now_ms)
                && self
                    .latest_member(id)
                    .is_some_and(|m| m.expires_ms.is_none_or(|end| now_ms <= end))
        });
        Ok(ended)
    }

    /// `removed` says what is kept of the writing of each member a change ends. One it left out
    /// would lose everything it wrote. A library from before 1.0 may hold such an entry.
    fn check_removed(&self, removed: &[String], ended: &[String]) -> Result<()> {
        require(
            removed.iter().all(|id| ended.contains(id)),
            "removed names a member the change does not end",
        )?;
        require(
            !self.is_v1() || ended.iter().all(|id| removed.contains(id)),
            "removed must say what is kept of each member the change ends",
        )
    }

    /// Keep descriptors for signature verification and the keyring's thresholds. The law
    /// decides who still speaks, and no slot may survive a key's removal from the law.
    fn removed_controllers(&self, law: &Law) -> BTreeSet<String> {
        let named: BTreeSet<_> = model::law_keys(law).into_iter().collect();
        model::law_keys(self.law_in_force())
            .into_iter()
            .filter(|id| self.keyring.controllers.contains_key(id) && !named.contains(id))
            .collect()
    }

    /// Make the keyring name the keys the law in force does: each that decides (`use`,
    /// `sensitive` or `amend`), whenever its descriptor came, for only such a key can be given
    /// a way into the vault; and none that is gone, so there is always room for the next. What
    /// a key may do is the law's to say. Those the library was founded with stay, for they
    /// carry the thresholds. A closed library keeps the keyring it had, as it keeps its slots.
    fn settle_keyring(&mut self, seq: u64) -> Result<()> {
        if self.frozen_law() {
            return Ok(());
        }
        let law = self.law_in_force();
        let named: BTreeSet<String> = model::law_keys(law).into_iter().collect();
        let deciding = deciding(law);
        let before = self.keyring.raw_controllers();
        let mut controllers = before.clone();
        controllers.retain(|id, _| named.contains(id) || self.controller_added_seq(id) == Some(1));
        for id in deciding {
            let Some(c) = self.signer_directory().get(&id) else {
                continue; // a member, or a key of an account whose law is not here
            };
            if controllers.contains_key(&id) {
                continue;
            }
            // Under a law the keyring's roles decide nothing, and its thresholds count them: the
            // keyring holds the key with the one role that touches no threshold.
            let mut value = c.value();
            value["roles"] = json!(["approve"]);
            controllers.insert(id.clone(), value);
            let meta = super::state::CtrlMeta { added_seq: seq, planter: None, provisional: None };
            self.meta.entry(id).or_insert(meta);
        }
        if controllers != before {
            let raw = self.keyring.rebuild(&controllers, &serde_json::Map::new());
            self.keyring = super::keyring::Keyring::parse_kept(raw, 0, true)
                .map_err(|e| malformed(format!("the keys break the keyring: {}", e.detail())))?;
        }
        Ok(())
    }

    /// A named removal that retires the vault must leave a usable way to rotate it.
    /// Drafting a custom law (including a deliberate freeze) remains a separate choice.
    /// `together`: whoever asks can have several keys sign the new vault.
    pub(crate) fn check_key_removal(&self, law: &Law, at_ms: i64, together: bool) -> Result<()> {
        let removed = self.removed_controllers(law);
        let slots: Vec<_> = self.keyring.slots.iter().map(Keyring::slot_ids).collect();
        if !slots.iter().flatten().any(|id| removed.contains(id)) {
            return Ok(());
        }
        let mut next = self.clone();
        next.constitution.law = LawFile(self.law_in_force().install(law));
        next.constitution.directory = Some(self.signer_directory().clone());
        let stays = |id: &String| {
            !removed.contains(id) && !next.suspended(id, at_ms) && next.controller_provisional(id).is_none()
        };
        let safe = "add another owner with a vault slot who can rotate the vault before removing this key";
        if together && next.is_v1() {
            // All that stay may make it together, as long as one of them has a way in of its own
            // and one, who opens what is sealed to it, may read alone.
            let signers: Vec<String> = next
                .signer_directory()
                .keys()
                .filter(|id| stays(id) && next.controller_in_law(id))
                .cloned()
                .collect();
            return require(
                next.permits_by_keys(&signers, "vault", at_ms)
                    && signers.iter().any(|id| next.controller_may_read(id, at_ms))
                    && slots.iter().any(|ids| ids.iter().all(stays) && ids.iter().any(|id| signers.contains(id))),
                safe,
            );
        }
        require(
            slots.iter().any(|ids| {
                ids.iter().all(stays)
                    && ids.iter().any(|id| {
                        next.controller_in_law(id)
                            && next.permits_by_keys(std::slice::from_ref(id), "vault", at_ms)
                            && (!next.is_v1() || next.controller_may_read(id, at_ms))
                    })
            }),
            safe,
        )
    }

    /// Whether the library's own keys, all of them together, may change its rules.
    fn own_keys_may_amend(&self) -> bool {
        let law = self.law_in_force();
        let own = [&law.use_, &law.sensitive, &law.amend, &law.recovery].into_iter().flat_map(Validator::keys);
        // An installed rule is taken to say yes: what it says of a change no one has written yet can't be known.
        let world = self.world();
        let voices: Vec<String> = own.chain(willing(world.rules())).collect();
        model::speaks(&world, &voices, &law.amend)
    }

    /// A named act never leaves rules that the library's own keys can no longer change. A law someone wrote themselves
    /// may: the drafting tools warn of it.
    pub(crate) fn check_still_changeable(
        &self,
        acts: &[(String, Value)],
        law: &Law,
        founded: &BTreeMap<String, Law>,
    ) -> Result<()> {
        let now = self.law_in_force();
        if (law.amend == now.amend && law.amend.accounts().is_empty())
            || !self.own_keys_may_amend()
            || self.preview_law(law, founded).own_keys_may_amend()
        {
            return Ok(());
        }
        // An owner who decides with others is taken out by the act that keeps the others' say.
        let leaves = acts.iter().any(|(act, args)| {
            matches!(act.as_str(), "key.remove" | "device.remove")
                && args["key"]
                    .as_str()
                    .is_some_and(|key| colophon_law::modules::validators::owner_remove(now, key).is_ok())
        });
        Err(malformed(if leaves {
            "nobody could change this library's rules any more: its owners decide together. Take an owner out with owner.remove, which leaves the others their say"
        } else {
            "nobody could change this library's rules any more: add another owner first"
        }))
    }

    // Preview the same account and grant changes that installation makes, including
    // keys shared by an account being removed and one that stays.
    pub(crate) fn preview_law(&self, law: &Law, founded: &BTreeMap<String, Law>) -> Self {
        let mut next = self.clone();
        next.constitution.law = LawFile(self.law_in_force().install(law));
        next.constitution.directory = Some(self.signer_directory().clone());
        next.install_owned(founded);
        next
    }

    fn install_owned(&mut self, founded: &BTreeMap<String, Law>) -> BTreeSet<String> {
        let named = named_accounts(self.law_in_force());
        let owned = &mut self.constitution.owned;
        for (id, law) in founded {
            let law = owned
                .get(id)
                .map_or_else(|| law.clone(), |old| old.0.install(law));
            owned.insert(id.clone(), LawFile(law));
        }
        // Removing an app ends membership only for keys that run no remaining account.
        let mut ended: BTreeSet<String> = owned
            .iter()
            .filter(|(id, _)| !named.contains(*id))
            .flat_map(|(_, law)| law.0.use_.keys())
            .collect();
        owned.retain(|id, _| named.contains(id));
        for key in owned.values().flat_map(|law| law.0.use_.keys()) {
            ended.remove(&key);
        }
        // Dropping or changing the grant a member was let in under ends the member.
        ended.extend(self.orphaned(self.law_in_force()));
        self.constitution
            .law
            .0
            .grants
            .retain(|g| !ended.contains(&g.id));
        ended
    }

    /// The namespaces in which someone stops reading if the law and its accounts are installed.
    pub fn readers_lost(
        &self,
        law: &Law,
        founded: &BTreeMap<String, Law>,
        at_ms: i64,
    ) -> BTreeSet<String> {
        let next = self.preview_law(law, founded);
        let removed = self.removed_controllers(law);
        if self
            .keyring
            .slots
            .iter()
            .flat_map(Keyring::slot_ids)
            .any(|id| removed.contains(&id))
            || removed.iter().any(|id| {
                self.controller_may_read(id, at_ms) && !next.controller_may_read(id, at_ms)
            })
        {
            return self.namespaces().iter().cloned().collect();
        }
        let reads = |state: &State, id: &str, namespace: &str| {
            state.member_has_law_grant_at(id, false, at_ms)
                && state.law_allows_records_at(id, namespace, Access::Read, at_ms)
        };
        let mut lost = BTreeSet::new();
        for m in self.members.iter().filter(|m| m.revoked_seq.is_none()) {
            let id = m.request.member_id();
            for entry in m.terms.records().unwrap_or_default() {
                if reads(self, &id, &entry.namespace) && !reads(&next, &id, &entry.namespace) {
                    lost.insert(entry.namespace.clone());
                }
            }
        }
        lost
    }

    fn member_has_law_grant_at(&self, id: &str, delegate: bool, at_ms: i64) -> bool {
        let law = self.standing_law();
        law.level_of(MEMBER) != Level::Amend
            && self.admission_stands(id, at_ms)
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
            "grant" | "renew" | "widen" | "revoke" | "endSessions" | "rekey"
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
        asked: impl Into<Asked>,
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
        if !self.decides_at(keys, act, asked)? {
            // More than one voice decides here: say so, for an owner who is one of them.
            if self.adopted() && keys.iter().any(|id| self.controller_in_law(id)) {
                return Err(bad_signature("the entry's rule is not met: other owners must sign this too"));
            }
            return Err(bad_signature("the entry's rule is not met"));
        }
        Ok(())
    }

    /// The act a `renew` is judged as. One that gives no more time only seals what the law
    /// already lets the member read, so whoever may start a new key there may do it.
    pub(crate) fn renew_act(&self, gives_time: bool, keys: &[String], asked: impl Into<Asked>) -> Result<&'static str> {
        let asked = asked.into();
        if !gives_time
            && self.adopted()
            && !self.decides_at(keys, "renew", asked)?
            && self.decides_at(keys, "rekey", asked)?
        {
            Ok("rekey")
        } else {
            Ok("renew")
        }
    }

    pub(super) fn update_law_after(&mut self, previous: &State, issued_ms: i64) -> Result<()> {
        let law = self.law_after_members(
            previous.law_in_force(),
            self.members.iter().skip(previous.members.len()),
            previous
                .members
                .iter()
                .zip(&self.members)
                .filter(|(was, m)| was.revoked_seq.is_none() && m.revoked_seq.is_some())
                .map(|(_, m)| m.request.member_id()),
            |id| self.member_granted_at(id, false, issued_ms),
        )?;
        self.install_entry_law(law);
        Ok(())
    }

    pub(super) fn law_after_immediate(
        &self,
        added: Option<&MemberRecord>,
        revoked: Option<&str>,
        issued_ms: i64,
    ) -> Result<Option<Law>> {
        self.law_after_members(
            self.law_in_force(),
            added.into_iter(),
            revoked.into_iter(),
            // The new record is the latest for its ID and starts unrevoked. The law and
            // libraries used to check its grant are still those of the preceding state.
            |id| self.member_has_law_grant_at(id, false, issued_ms),
        )
    }

    fn law_after_members<'a>(
        &self,
        old: &Law,
        added: impl Iterator<Item = &'a MemberRecord>,
        revoked: impl Iterator<Item = impl AsRef<str>>,
        authorized: impl Fn(&str) -> bool,
    ) -> Result<Option<Law>> {
        let mut law = if self.adopted() {
            self.law_in_force().clone()
        } else {
            let mut law = derived_law(&self.keyring, self.is_v1());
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
        let otherwise_same = law == *old;
        for m in added {
            let grant = member_grant(m);
            if law.grants.iter().any(|g| g.id == grant.id) {
                require(
                    authorized(&grant.id),
                    "existing grant does not authorize this member",
                )?;
            } else {
                require(
                    law.amend_delay == 0,
                    "install the member grant through propose and enact first",
                )?;
                // An admission is not a change of law: it leaves the revision and every waiting
                // change alone, or whoever may let one member in could undo a recovery.
                let since = if self.is_v1() && otherwise_same { old.revision } else { grant.since };
                law.grants.push(Grant { since, ..grant });
            }
        }
        if self.is_v1() && otherwise_same {
            return Ok((law != *old).then_some(law));
        }
        for id in revoked {
            // A guarded law can be edited only by enactment. Revocation still
            // ends the /5 record immediately, including all of its session links.
            if law.amend_delay == 0 {
                law.grants.retain(|g| g.id != id.as_ref());
            }
        }
        // A /5 entry that changes a validator or grant also invalidates old statements.
        Ok((law != *old && law.revision == old.revision).then(|| old.install(&law)))
    }

    pub(super) fn install_entry_law(&mut self, law: Option<Law>) {
        if let Some(law) = law {
            let changed = law.revision != self.law_revision();
            self.constitution.law = LawFile(law);
            if changed {
                self.constitution.proposals.clear();
                self.constitution.proposal_homes.clear();
            }
        }
    }

    /// The read and write effects at enactment come from the same signed proposal.
    pub(crate) fn proposed_law(&self, id: &str) -> Result<(Box<Law>, Carried)> {
        let entry = self.waiting_proposal(id)?;
        let (_, mut fields) = self.law_fields(&entry)?;
        let file::Reading::Law(law) = file::open_law_value(&fields.value("law")?) else {
            return Err(malformed("unreadable proposed law"));
        };
        let (accounts, founded) = self.owned_laws(
            fields.opt_value("accounts")?,
            fields.opt_value("founded")?,
            true,
        )?;
        let retained = match fields.opt_value("retained")? {
            Some(Value::Array(rows)) => rows,
            None => Vec::new(),
            _ => return Err(malformed("invalid writing snapshot in proposal")),
        };
        let removed = match fields.opt_value("removed")? {
            Some(Value::Array(rows)) => rows,
            None => Vec::new(),
            _ => return Err(malformed("invalid removal in proposal")),
        };
        Ok((
            law,
            Carried {
                accounts,
                founded,
                retained,
                removed,
                ..Carried::default()
            },
        ))
    }

    /// Every signed change of law still waiting out the law's delay: its ID, who signed it,
    /// when it was issued and its fields (`operation`, `members`, `removed`, `access`).
    pub fn waiting_proposals(&self) -> Vec<(String, String, i64, Value)> {
        self.constitution
            .proposals
            .iter()
            .filter_map(|(id, bytes)| {
                let e = super::parse_entry(bytes).ok()?;
                Some((id.clone(), e.by.clone(), e.issued, e.env.value))
            })
            .collect()
    }

    /// Each change of law still waiting whose recording by its ordering home is known: its ID,
    /// when it was issued and when it takes effect, that recording's time plus the law's delay
    /// (the time its enactment is judged by). `drafted` is a recording this home has yet to sign.
    pub(super) fn waiting_law_times(
        &self,
        pending: &Pending,
        heads: &HeadSet,
        drafted: impl Fn(&str) -> Option<i64>,
    ) -> Vec<(String, i64, i64)> {
        self.waiting_proposals()
            .into_iter()
            .filter_map(|(id, _, issued, _)| {
                let entry = self.waiting_proposal(&id).ok()?;
                let home = self.constitution.proposal_homes.get(&id);
                let signed = self.recording_time(&entry, home, pending, heads).ok();
                let recorded = signed.into_iter().chain(drafted(&id)).min()?;
                Some((id, issued, self.due(&entry, recorded)))
            })
            .collect()
    }

    /// When the ordering home recorded each waiting change, of those `objects` hold a recording of.
    pub(crate) fn proposals_recorded(&self, objects: &super::Objects) -> BTreeMap<String, i64> {
        let pending = Pending::parse(&objects.pending);
        let heads = HeadSet::parse(&objects.heads);
        let homes = self.constitution.proposal_homes.iter();
        homes
            .filter_map(|(id, home)| {
                let proposal = self.waiting_proposal(id).ok()?;
                let at = self.recording_time(&proposal, Some(home), &pending, &heads).ok()?;
                Some((id.clone(), at))
            })
            .collect()
    }

    /// How much of the library's day may be used with this law entry in it, in eighths.
    pub(super) fn day_eighths(&self, entry: &Entry) -> u64 {
        let operation = &entry.env.value["operation"];
        if !self.is_v1() {
            8
        } else if operation == "cancel" && self.constitution.proposals.is_empty() {
            IDLE_CANCEL
        } else {
            DAY_EIGHTHS.iter().find(|(name, _)| operation == *name).map_or(4, |(_, share)| *share)
        }
    }

    fn waiting_proposal(&self, id: &str) -> Result<Entry> {
        let bytes = self
            .constitution
            .proposals
            .get(id)
            .ok_or_else(|| malformed("no such pending proposal"))?;
        super::parse_entry(bytes)
    }

    pub(super) fn law_recording_home(&self) -> Option<RecordingHome> {
        let id = self.primary_home()?;
        let member = self
            .current_homes()
            .into_iter()
            .find(|m| m.request.member_id() == id)?;
        // It records until its terms or its grant end, whichever is first.
        let law = self.standing_law();
        let grant = colophon_law::modules::grants::member_grant(&law, &id).and_then(|g| g.expires);
        let granted = grant.filter(|_| self.is_v1()).map(last_ms);
        Some(RecordingHome {
            signing: member.request.signing.clone(),
            expires_ms: member.expires_ms.into_iter().chain(granted).min(),
            id,
        })
    }

    /// The member that records an entry made now.
    pub(crate) fn recording_home(&self, now_ms: i64) -> Option<String> {
        let home = self.law_recording_home()?;
        home.expires_ms.is_none_or(|end| now_ms <= end).then_some(home.id)
    }

    pub(super) fn law_receipt_time(
        &self,
        entry: &Entry,
        home: &RecordingHome,
        bytes: &[u8],
    ) -> Result<i64> {
        let (_, at) =
            state::check_receipt_with(self, bytes, &entry.env.digest, entry.issued, |by| {
                require(by == home.id, "receipt not from the ordering home")?;
                Ok(home.signing.clone())
            })?;
        require(home.records_at(at), "recording home expired")?;
        Ok(at)
    }

    /// When a proposal the ordering home recorded at `received` has waited out its delay.
    fn due(&self, proposal: &Entry, received: i64) -> i64 {
        let law = self.law_in_force();
        let recovery = proposal.env.value["operation"] == "proposeRecovery";
        let delay = if recovery { law.recovery_delay } else { law.amend_delay };
        received.saturating_add(i64::try_from(delay).unwrap_or(i64::MAX).saturating_mul(1000))
    }

    /// The one `issued` an enactment of it has here in a 1.0 library. Nobody signs an enactment,
    /// so with a choice of times anyone could write a second one that stands before the first.
    fn enacted_at(&self, proposal: &Entry, received: i64) -> i64 {
        self.due(proposal, received).max(self.last_issued())
    }

    /// When the home that was held with the proposal recorded it, by the receipt its enactment
    /// carries. The signature is the low one of its two forms: anyone can turn one into the
    /// other, and the entry would have another digest.
    fn carried_receipt_time(&self, proposal: &Entry, receipt: &[u8]) -> Result<i64> {
        let home = self.constitution.proposal_homes.get(&proposal.env.digest);
        let home = home.ok_or_else(|| malformed("no home orders the proposal"))?;
        let received = self.law_receipt_time(proposal, home, receipt)?;
        let raw = RawEnvelope::parse_bounded(receipt, bounds::RECEIPT_BODY, bounds::RECEIPT_ENVELOPE, true)?;
        require(low_s(&raw.signature)? == raw.signature, "the receipt's signature has a high s")?;
        Ok(received)
    }

    /// The valid recordings held here of an entry by its ordering home: when, and each as
    /// an entry carries it, the earliest first.
    pub(super) fn recorded_at(&self, entry: &Entry, home: Option<&RecordingHome>, pending: &Pending) -> Vec<(i64, String)> {
        let Some(home) = home else { return Vec::new() };
        let receipts = pending.receipts.get(&entry.env.digest).into_iter().flatten();
        let mut recorded: Vec<_> = receipts
            .filter_map(|bytes| Some((self.law_receipt_time(entry, home, bytes).ok()?, written_receipt(bytes).ok()?)))
            .collect();
        recorded.sort();
        recorded.dedup();
        recorded
    }

    fn recording_time(
        &self,
        entry: &Entry,
        home: Option<&RecordingHome>,
        pending: &Pending,
        heads: &HeadSet,
    ) -> std::result::Result<i64, Outcome> {
        let held = || Outcome::Held("awaiting the home's signed recording".into());
        let receipt = self.recorded_at(entry, home, pending).first().map(|(at, _)| *at);
        let home = home.ok_or_else(held)?;
        // Heads come and go, so in a 1.0 library they date nothing: readers that hold different
        // ones would judge an act at different times.
        if self.is_v1() {
            return receipt.ok_or_else(held);
        }

        // For an act, the candidate is the next entry and has not been applied. For enactment,
        // the proposal is already on the verified prefix and a later head can cover it too.
        let mut history = self.history().to_vec();
        if entry.is_law_act() {
            history.push(entry.env.digest.clone());
        }
        let keys = [(home.id.clone(), home.signing.clone())];
        let first_head = heads
            .heads
            .iter()
            .filter(|h| {
                h.by == home.id
                    && h.seq >= entry.seq
                    && h.issued >= entry.issued
                    && h.issued <= entry.issued.saturating_add(RECEIPT_WINDOW)
                    && home.records_at(h.issued)
                    && !self.members.iter().any(|m| {
                        m.request.member_id() == home.id
                            && m.revoked_seq.is_some_and(|seq| seq <= h.seq)
                    })
            })
            .filter_map(|h| {
                verify_head(
                    &h.raw,
                    HeadContext {
                        account: self.account(),
                        history: &history,
                        homes: &keys,
                        now_ms: i64::MAX,
                    },
                )
                .ok()
                .map(|head| head.issued_ms())
            })
            .min();

        receipt.into_iter().chain(first_head).min().ok_or_else(held)
    }

    /// When an act is judged in a library from before 1.0: the first time that its ordering home
    /// showed it had the act. In a 1.0 library [`state::judged`] says when.
    fn act_time(
        &self,
        entry: &Entry,
        pending: &Pending,
        heads: &HeadSet,
        now_ms: i64,
    ) -> std::result::Result<i64, Outcome> {
        let received = match &pending.recording {
            Some((digest, at)) if digest == &entry.env.digest => *at,
            _ => self.recording_time(entry, self.law_recording_home().as_ref(), pending, heads)?,
        };
        if received > now_ms.saturating_add(state::LEAD) {
            return Err(Outcome::Held("the entry's recording is in the future".into()));
        }
        Ok(received)
    }

    /// The same law at its next revision, with the grants that ended still in it. No change waits
    /// any longer.
    fn next_revision(&self, prepared: PreparedKeys) -> Self {
        let mut next = self.clone();
        next.prepared = prepared;
        next.constitution.law.0.revision += 1;
        next.constitution.proposals.clear();
        next.constitution.proposal_homes.clear();
        next
    }

    /// What a `settle` keeps is an entry of the history it stands in, after the first.
    fn check_kept(&self, kept: Value) -> Result<()> {
        let mut kept = Obj::new(kept, "kept")?;
        let (seq, digest) = (kept.uint("seq")?, kept.digest("digest")?);
        kept.finish_closed()?;
        require(
            seq > 1 && crate::v05::encoding::nth(&self.digests, seq) == Some(&digest),
            "the entry it keeps is not in this history",
        )
    }

    fn law_fields(&self, entry: &Entry) -> Result<(String, Obj)> {
        let (_, mut fields) = AuthorityHeader::split(entry.env.value.clone())?;
        if entry.is_v1() {
            check_operation(&entry.env.value, self.is_v1())?;
        }
        let revision = fields.uint("revision")?;
        require(
            entry.is_law_act() || revision == self.law_revision(),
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
        asked: Asked,
    ) -> std::result::Result<Self, Outcome> {
        let (operation, mut fields) = self.law_fields(entry)?;
        let enact = operation == "enact";
        let mut receipt = None;
        let waiting;
        let (proposal, operation, mut fields) = if enact {
            waiting = self.waiting_proposal(&fields.digest("proposal")?)?;
            if self.is_v1() {
                let carried = fields.value("receipt")?;
                receipt = Some(embedded_bytes(&carried, "receipt", bounds::RECEIPT_ENVELOPE)?);
            }
            fields.finish_closed()?;
            require(
                entry.env.primary.is_none() && entry.by == waiting.by,
                "invalid enact recording envelope",
            )?;
            let (kind, body) = self.law_fields(&waiting)?;
            require(
                matches!(kind.as_str(), "propose" | "proposeRecovery"),
                "enact must name a proposal",
            )?;
            (&waiting, kind, body)
        } else {
            (entry, operation, fields)
        };
        let law = match operation.as_str() {
            "amend" | "propose" | "proposeRecovery" => Some(fields.value("law")?),
            "cancel" | "act" | "admit" | "end" | "leave" => None,
            "settle" if self.is_v1() => None,
            _ => return Err(malformed("unreadable law operation").into()),
        };
        let told = Signable::parse(&fields.value("statement")?)
            .map_err(|e| malformed(e.to_string()))?;
        if self.is_v1() {
            match &told {
                Signable::Joint(s) => s.parts.iter().try_for_each(|(_, act)| naming::check_act(act))?,
                Signable::Single(model::Statement { what: model::What::Act(act), .. }) => naming::check_act(act)?,
                _ => {}
            }
        }
        let statement = match (operation.as_str(), told) {
            ("act", told @ Signable::Joint(_)) | ("leave", told @ Signable::Leave(_)) => {
                return self.apply_together(entry, &told, fields, asked);
            }
            (operation, Signable::Single(statement))
                if operation != "leave"
                    && law.is_some() == matches!(statement.what, model::What::Amend(_)) =>
            {
                statement
            }
            _ => return Err(malformed("a statement of another operation").into()),
        };
        let world = self.world();
        let target = self.account().as_str();
        require(
            statement.target == target && statement.domain == evidence::DOMAIN,
            "statement domain or target does not match",
        )?;
        let act = operation == "act";
        if !act {
            require(
                world.fresh(&statement.seen)
                    && statement
                        .seen
                        .contains(&(statement.target.clone(), self.law_revision())),
                "statement revisions are stale or omit the target",
            )?;
        }
        let mut directory = self.signer_directory().clone();
        let mut next = None;
        let mut carried_keys = Vec::new();
        let mut new_keys = BTreeMap::new();
        for value in fields.array("keys")? {
            carried_keys.push(value.clone());
            let c = Controller::parse(value, "keys[]")?;
            require(c.unknown().is_empty(), "unreadable law key descriptor")?;
            if self.is_v1() {
                c.check_names()?;
            }
            require(
                !self.is_v1() || !c.has(&Role::Sign),
                "a key that signs calls alone is no part of a law",
            )?;
            let next = next.get_or_insert_with(|| self.clone());
            for point in std::iter::once(c.key().signing()).chain(c.key().agreement()) {
                require(
                    next.points.insert(point.to_vec())
                        && next
                            .points
                            .insert(crate::v05::ids::key_id(point).into_bytes()),
                    "law descriptor reuses a principal key",
                )?;
            }
            new_keys.insert(c.id(), carried_keys.len() - 1);
            require(
                directory.insert(c.id(), c).is_none(),
                "law key descriptor already present",
            )?;
        }
        let key_proofs = fields.opt_value("proofs")?;
        let proofs: BTreeMap<String, Value> = serde_json::from_value(fields.value("evidence")?)
            .map_err(|_| malformed("expected law evidence by signer ID"))?;
        // Keys supplied by a candidate must never populate the retained prefix's cache.
        // Carry the fork forward only in the candidate state, which the home keeps on success.
        let prepared = if next.is_some() {
            self.prepared.fork()
        } else {
            self.prepared.clone()
        };
        let keys = self.verify_votes(
            proposal,
            (!act).then_some(entry.issued),
            &evidence::statement_bytes(&statement),
            &directory,
            &proofs,
            &prepared,
        )?;
        self.check_new_keys(&new_keys, &carried_keys, &directory, &proofs, key_proofs, &prepared)?;
        let signed: Vec<model::Signed> = keys
            .iter()
            .map(|key| model::Signed { key: key.clone(), statement: statement.clone() })
            .collect();
        let owned = self.owned_laws(
            fields.opt_value("accounts")?,
            fields.opt_value("founded")?,
            law.is_some(),
        );
        // What is from a newer format is that only if the signers may do this at all.
        let (founded, newer_law) = match owned {
            Err(newer @ Failure::NewerFormat(_)) => (BTreeMap::new(), Some(newer)),
            read => (read?.0, None),
        };
        let kept = if operation == "settle" { Some(fields.value("kept")?) } else { None };
        let admits = operation == "admit";
        let ends = operation == "end";
        let members = fields.opt_value("members")?;
        let given = fields.opt_value("access")?;
        let shares = shares_in(&members) || shares_in(&given);
        // Against the keys the change itself brings too: it may wait, and could never take effect.
        let points = next.as_ref().map_or(&self.points, |next| &next.points);
        let (admitted, unread) = match self.admitted_members(members, entry, points, law.is_some(), admits) {
            Err(newer @ Failure::NewerFormat(_)) => (Vec::new(), Some(newer)),
            read => (read?, newer_law),
        };
        let removed = fields.opt_value("removed")?;
        let keeps_nothing = keep_nothing(&removed);
        let removed = removed_members(removed, law.is_some() || ends)?;
        let retained = fields.opt_value("retained")?;
        require(
            retained.is_none() || law.is_some(),
            "only a change of law retains writing",
        )?;
        let mut unknown = crate::v05::Unknown::default();
        let access = access_changes(given, law.is_some() || admits, &mut unknown)?;
        let unread = unread.or(unknown.check().err());
        let rules = if law.is_some() { fields.opt_value("rules")? } else { None };
        let links = match fields.opt_value("links")? {
            None => Vec::new(),
            Some(Value::Array(proofs)) if law.is_some() && !proofs.is_empty() => proofs,
            _ => {
                return Err(malformed("only a change of law links members, one proof each").into())
            }
        };
        let brought;
        fields.finish_closed()?;
        if admits {
            require(
                directory.len() == self.signer_directory().len(),
                "admitting a member adds no keys",
            )?;
            require(
                matches!(&statement.what, model::What::Act(act) if ["member.add", "member.access"].contains(&act.as_str())),
                "expected the act that lets members in",
            )?;
            permitted(self.answer_statement(&signed, &statement, asked), "the signers may not let members in")?;
            if let Some(newer) = unread {
                return Err(newer.into());
            }
            return Ok(self.admit(entry, &statement, asked, &keys, admitted, access)?);
        }
        if ends {
            require(
                directory.len() == self.signer_directory().len(),
                "ending a member adds no keys",
            )?;
            // Whoever may not end just any member may still end those it let in.
            match self.answer_statement(&signed, &statement, asked) {
                Answer::Yes => {}
                answer => {
                    let own = if keeps_nothing {
                        self.check_own_end(&keys, asked, &removed, Some(&statement.seen))
                    } else {
                        Err(bad_signature("there is nothing to keep of a member that never could write"))
                    };
                    own.map_err(|refused| if answer == Answer::Unknown { ruling::cannot_tell() } else { refused })?;
                }
            }
            return Ok(self.end_members(entry, &statement, &removed)?);
        }
        if let Some(kept) = kept {
            require(
                directory.len() == self.signer_directory().len(),
                "settling a fork adds no keys",
            )?;
            self.check_kept(kept)?;
            require(
                statement.what == model::What::Act(LAW_SETTLE.into()),
                "expected the statement that settles a fork",
            )?;
            permitted(
                self.speaks_in(&world.restrict(&statement.seen), &keys, LAW_AMEND, asked),
                "settling a fork requires the amend validator",
            )?;
            // What the signers had not seen when the fork came waits no longer.
            return Ok(self.next_revision(prepared));
        }
        if act {
            let model::What::Act(name) = &statement.what else {
                return Err(malformed("expected an ordinary act statement").into());
            };
            require(ordinary(name), "use the operation of that name")?;
            require(
                world.everyday(target, name)
                    || entry.env.value["revision"].as_u64() == Some(self.law_revision()),
                "law revision does not match",
            )?;
            require(
                directory.len() == self.signer_directory().len(),
                "an act cannot add keys",
            )?;
            let refusal = "the recorded act is not permitted";
            let asked = if self.is_v1() { asked } else { Asked::At(self.act_time(entry, pending, heads, now_ms)?) };
            if keys.iter().any(|id| self.suspended(id, asked.ms())) {
                return Err(bad_signature(refusal).into());
            }
            permitted(self.answer_statement(&signed, &statement, asked), refusal)?;
            return Ok(self.clone());
        }
        let law = match law {
            Some(value) => {
                let current = self.law_in_force();
                let visible = world.restrict(&statement.seen);
                let recovery = operation == "proposeRecovery";
                let validator = if recovery {
                    &current.recovery
                } else {
                    &current.amend
                };
                let law = match file::open_law_value(&value) {
                    file::Reading::Law(law) => {
                        if self.is_v1() {
                            naming::check_names(&law)?;
                        }
                        let canonical_law = file::law_json_normal(&law);
                        require(canonical_law == value, "expected the canonical law file")?;
                        require(
                            statement.what
                                == model::What::Amend(evidence::digest(
                                    evidence::canonical(&canonical_law).as_bytes(),
                                )),
                            "the statement does not name the law",
                        )?;
                        Ok(law)
                    }
                    file::Reading::UpdateRequired(version) => {
                        let text = evidence::canonical(&value);
                        require(
                            statement.what == model::What::Amend(evidence::digest(text.as_bytes())),
                            "the statement does not name the law",
                        )?;
                        Err(version)
                    }
                    file::Reading::Malformed(detail) => return Err(malformed(detail).into()),
                };
                let door = if recovery { ruling::LAW_RECOVER } else { ruling::LAW_AMEND };
                if !decided(self.speaks_in(&visible, &keys, door, asked))? {
                    let detail = if recovery {
                        "the signers cannot speak for recovery".to_owned()
                    } else {
                        format!("{:?}", model::Refusal::NotAtAmendLevel(validator.clone()))
                    };
                    return Err(bad_signature(detail).into());
                }
                let law = law.map_err(|version| {
                    Failure::NewerFormat(format!(
                        "law language version {version} requires an update"
                    ))
                })?;
                if let Some(newer) = unread {
                    return Err(newer.into());
                }
                require(
                    !self.is_v1() || self.combined_into.is_none() || law.amend_delay == 0,
                    "a library that names its successor closes at once: propose the change again without a wait",
                )?;
                brought = self.carried_rules(rules.as_ref(), std::iter::once(&*law).chain(founded.values()))?;
                if proposal.needs_law_recording() && !enact {
                    let preview = self.preview_law(&law, &founded);
                    let ends = later_ends(&access);
                    let given = Brought { law: true, links: &links, access: &ends };
                    self.check_writing(&preview, given, proposal.issued, entry.seq, entry.seq, retained)?;
                    if self.is_v1() {
                        self.check_removed(&removed, &self.members_ended(&law, &founded))?;
                        // Whoever holds the entry could open them before it is in force.
                        require(
                            !shares,
                            "a change that waits carries no shares: they are owed once it is in force",
                        )?;
                        for proof in &links {
                            let link = crate::v05::member_link::MemberLink::parse(proof)?;
                            require(&link.project == self.account(), "member.link: proof names another project")?;
                        }
                    }
                    if self.is_v1() {
                        preview.check_brought(&admitted, proposal.issued)?;
                    }
                    preview.check_wait_has_home(&admitted)?;
                    // Neither the proposal nor its descriptors confer rights until enactment.
                    let mut next = self.clone();
                    next.prepared = prepared;
                    next.constitution.rules.extend(&brought);
                    let id = &proposal.env.digest;
                    next.constitution
                        .proposals
                        .insert(id.clone(), proposal.raw.clone());
                    if let Some(home) = self.law_recording_home() {
                        next.constitution.proposal_homes.insert(id.clone(), home);
                    }
                    return Ok(next);
                }
                let now = amendment_model_time(now_ms);
                let made_at = if enact {
                    // The model uses seconds. Enforce the signed clocks at full wire precision.
                    let received = if let Some(receipt) = &receipt {
                        let received = self.carried_receipt_time(proposal, receipt)?;
                        // Nobody signs it, so a second spelling of the time would be a second entry.
                        require(
                            entry.env.value["issued"] == crate::v05::write::format_date(entry.issued),
                            "an enactment's `issued` has a fraction only where it isn't a whole second",
                        )?;
                        require(
                            entry.issued == self.enacted_at(proposal, received),
                            "an enactment is issued when the wait ends, or with the entry before it if that is later",
                        )?;
                        received
                    } else {
                        let home = self.constitution.proposal_homes.get(&proposal.env.digest);
                        let received = self.recording_time(proposal, home, pending, heads)?;
                        require(
                            entry.issued >= self.due(proposal, received),
                            "enactment issued before the law delay ended",
                        )?;
                        received
                    };
                    if now_ms < entry.issued {
                        return Err(Outcome::Held("law enactment is in the future".into()));
                    }
                    amendment_model_time(received)
                } else {
                    now
                };
                // Domain, target, exact law digest and visible revisions were checked above.
                // Both the proposal and installation speak under this same unchanged law.
                // The model's delay arithmetic differs for recovery and amendment.
                let due = if recovery {
                    made_at.checked_add(current.recovery_delay)
                } else {
                    Some(made_at.saturating_add(current.amend_delay))
                };
                due.filter(|due| *due <= now)
                    .map(|_| current.install(&law))
                    .ok_or_else(|| {
                        bad_signature("the signed law or amendment timing does not match")
                    })?
            }
            None => {
                require(
                    statement.what == model::What::Act("cancel".into()),
                    "expected a cancellation statement",
                )?;
                permitted(
                    self.cancels_in(&world.restrict(&statement.seen), &keys, asked),
                    "cancellation requires the amend or veto validator",
                )?;
                // Cancellation changes only the revision. Descriptors used to verify
                // the veto signature are not installed.
                return Ok(self.next_revision(prepared));
            }
        };
        // End links rooted in grants that were removed or restamped by this installation.
        let old = self.law_in_force();
        let ended: BTreeSet<_> = old
            .grants
            .iter()
            .filter(|grant| {
                law.grants
                    .iter()
                    .find(|replacement| replacement.id == grant.id)
                    .is_none_or(|replacement| replacement.since != grant.since)
            })
            .map(|grant| grant.id.as_str())
            .collect();
        let mut next = next.unwrap_or_else(|| self.clone());
        next.prepared = prepared;
        for m in &mut next.members {
            if ended.contains(m.request.member_id().as_str()) {
                m.end_sessions.push(entry.seq);
            }
        }
        // A key the change brings that the law itself names is a controller of the keyring too,
        // so it can be given its own way into the library (a slot): in a 1.0 library
        // [`State::settle_keyring`] sees to it. What it may do is the law's to say; the
        // directory keeps its descriptor as given. A key of another account the law relies on
        // is not.
        let own = deciding(&law);
        carried_keys.retain(|value| {
            !self.is_v1()
                && Controller::parse(value.clone(), "keys[]").is_ok_and(|c| own.contains(&c.id()))
        });
        if !carried_keys.is_empty() {
            let mut controllers = next.keyring.raw_controllers();
            for value in carried_keys {
                let c = Controller::parse(value.clone(), "keys[]")?;
                next.meta.insert(
                    c.id(),
                    super::state::CtrlMeta {
                        added_seq: entry.seq,
                        planter: None,
                        provisional: None,
                    },
                );
                // Under a law the keyring's roles decide nothing, and its thresholds count
                // them: the keyring holds the key with the one role that touches no threshold.
                let mut value = value;
                value["roles"] = json!(["approve"]);
                controllers.insert(c.id(), value);
            }
            let raw = next.keyring.rebuild(&controllers, &serde_json::Map::new());
            next.keyring = super::keyring::Keyring::parse_kept(raw, 0, false)
                .map_err(|e| malformed(format!("the keys break the keyring: {}", e.detail())))?;
        }
        let mut kept = std::mem::take(&mut next.constitution.rules);
        kept.extend(&brought);
        next.constitution = Constitution {
            law: LawFile(law),
            proposals: BTreeMap::new(),
            proposal_homes: BTreeMap::new(),
            directory: Some(directory),
            owned: std::mem::take(&mut next.constitution.owned),
            left: std::mem::take(&mut next.constitution.left),
            // A change signed from here on knows who is out.
            put_out: BTreeMap::new(),
            rules: kept,
        };
        let ended = next.install_owned(&founded);
        next.keep_ended(self, proposal.seq);
        for m in &mut next.members {
            if ended.contains(&m.request.member_id()) && m.end_sessions.last() != Some(&entry.seq) {
                m.end_sessions.push(entry.seq);
            }
        }
        next.retire_law_slots(self, &self.removed_controllers(next.law_in_force()));
        if self.is_v1() {
            next.settle_keyring(entry.seq)?;
        }
        // A member whose grant the change ends is revoked here: it is refused from this entry
        // on, and what it wrote before is kept as the entry says (`removed`).
        let mut ended_members = BTreeSet::new();
        let (before, after) = (self.standing_law().into_owned(), next.standing_law().into_owned());
        for m in &mut next.members {
            let id = m.request.member_id();
            let was = carries_member(&before, &id);
            let is = carries_member(&after, &id);
            if was && !is && m.revoked_seq.is_none() {
                m.revoked_seq = Some(entry.seq);
                if m.home == super::state::HomeStatus::NotHome {
                    // A change that waited says nothing of members let in after it was signed:
                    // they end with it, and what they wrote is held.
                    if m.granted_seq <= proposal.seq {
                        ended_members.insert(id);
                    }
                } else {
                    // Nothing recorded before waits any longer for a home that is out.
                    next.excused.insert(id);
                }
            }
        }
        let ended: Vec<String> = ended_members.into_iter().collect();
        // Whoever ended while the change waited is out already, on its own entry's word.
        let gone = self.members_ended_since(proposal.seq);
        let removed: Vec<String> = removed.into_iter().filter(|id| !gone.contains(id)).collect();
        self.check_removed(&removed, &ended)?;
        // The voters signed the proposal's snapshot. Its boundary is the installation,
        // so a waiting or cancelled proposal never changes record admission.
        let ends = later_ends(&access);
        let given = Brought { law: true, links: &links, access: &ends };
        for (index, change) in
            self.check_writing(&next, given, proposal.issued, entry.seq, proposal.seq, retained)?
        {
            next.note_what_stood(self, index, &change);
            next.members[index].writing.push(change);
        }
        // A key the change admits is a member from here on: the law's grant says it belongs,
        // its request and terms say who it is and what it may read and write. A home also
        // needs its place in the law.
        next.check_brought(&admitted, entry.issued)?;
        for member in admitted {
            next.let_in(member)?;
        }
        for change in access.into_iter().filter(|change| !gone.contains(&change.member)) {
            // Shares may miss epochs made while the change waited, which the member is owed.
            next.give_more(entry, change, None)?;
        }
        for proof in links {
            let link = crate::v05::member_link::MemberLink::parse(&proof)?;
            if gone.contains(&link.member) {
                continue;
            }
            next.link_member(proof, entry.seq, entry.issued)?;
        }
        next.check_wait_has_home(&[])?;
        Ok(next)
    }

    /// The same of a law nobody signed yet, with the members the change lets in.
    pub(crate) fn check_wait(&self, law: &Law, members: &[Value]) -> Result<()> {
        let brought = members
            .iter()
            .map(|item| {
                let terms = Terms::parse(item["terms"].clone(), TermsKind::Member)?;
                let home = terms.serves_home();
                let mut member = state::member_record(embedded_request(item)?, terms, self.seq() + 1, home);
                member.provisional = None;
                Ok(member)
            })
            .collect::<Result<Vec<_>>>()?;
        self.preview_law(law, &BTreeMap::new()).check_wait_has_home(&brought)
    }

    /// A change that waits is only worth signing if it can take effect: a home has to record it,
    /// and what it gives must not be over by then, by the member's terms or by the law.
    pub(crate) fn check_can_come_due(
        &self,
        next: &Law,
        carried: &Carried,
        recovery: bool,
        issued_ms: i64,
    ) -> Result<()> {
        if !self.is_v1() {
            return Ok(());
        }
        let home = self.law_recording_home();
        require(
            home.is_some_and(|home| home.expires_ms.is_none_or(|end| end > issued_ms)),
            "a change can wait only while a home records it: add a home first",
        )?;
        let law = self.law_in_force();
        let delay = if recovery { law.recovery_delay } else { law.amend_delay };
        // The wait counts from the recording, which may come this much later.
        let due = i64::try_from(delay.saturating_mul(1000)).map_or(i64::MAX, |delay| {
            issued_ms.saturating_add(RECEIPT_WINDOW).saturating_add(delay)
        });
        // The end the member's terms will have, for each member given anything.
        let mut ends: BTreeMap<String, Option<i64>> = BTreeMap::new();
        for id in self.members_let_up(next) {
            let member = self.members.iter().rev().find(|m| m.request.member_id() == id);
            ends.insert(id, member.and_then(|m| m.expires_ms));
        }
        for item in &carried.access {
            let Some(id) = item["member"].as_str() else { continue };
            let member = self.members.iter().rev().find(|m| m.request.member_id() == id);
            let end = match item["expires"].as_str() {
                Some(end) => Some(crate::v05::encoding::date(end, "expires")?),
                None => member.and_then(|m| m.expires_ms),
            };
            ends.insert(id.to_owned(), end);
        }
        for item in &carried.members {
            let terms = Terms::parse(item["terms"].clone(), TermsKind::Member)?;
            ends.insert(embedded_request(item)?.member_id(), terms.expires_ms());
        }
        // An end the change itself sets, longer or shorter: what is written between it and the
        // change's own moment would be taken back.
        let now = self.law_in_force();
        let set = next.grants.iter().filter(|g| {
            !now.grants.iter().any(|old| old.id == g.id && old.expires == g.expires)
        });
        require(
            set.filter_map(|g| g.expires).all(|end| last_ms(end) > due),
            "that access ends before the change can take effect: choose a later end",
        )?;
        for (id, terms) in ends {
            let grant = colophon_law::modules::grants::member_grant(next, &id);
            let granted = grant.and_then(|g| g.expires).map(last_ms);
            require(
                terms.into_iter().chain(granted).all(|end| end > due),
                "that access ends before the change can take effect: choose a later end",
            )?;
        }
        Ok(())
    }

    /// A wait counts from when the ordering home recorded the change. With no home, or once that
    /// home's access has ended, no change would ever come due, not even the one that brings a
    /// home or ends the wait. `brought` are the members the change lets in once it is in force.
    fn check_wait_has_home(&self, brought: &[MemberRecord]) -> Result<()> {
        if !self.is_v1() || self.law_in_force().amend_delay == 0 {
            return Ok(());
        }
        let mut then = Cow::Borrowed(self);
        if !brought.is_empty() {
            then.to_mut().members.extend(brought.iter().cloned());
        }
        let home = then.law_recording_home();
        let home = home.ok_or_else(|| {
            malformed("changes can wait only while a home records them: add a home first")
        })?;
        require(
            home.expires_ms.is_none(),
            "changes can wait only while a home records them: the home that orders changes may have no end date",
        )
    }
}

/// The signed request a member's item (`members[]`) of a change nobody signed yet carries.
fn embedded_request(item: &Value) -> Result<crate::v05::members::Request> {
    crate::v05::members::Request::parse(&request_bytes(item)?, true)
}

fn request_bytes(item: &Value) -> Result<Vec<u8>> {
    Obj::new(item.clone(), "members[]")?.bytes("request", bounds::REQUEST_BODY * 2 + 4_096)
}

/// What the waiting changes bring in and give, which no admission may take first.
struct WaitingMembers {
    points: BTreeSet<Vec<u8>>,
    given: BTreeSet<String>,
}

impl WaitingMembers {
    fn check_brought(&self, request: &crate::v05::members::Request) -> Result<()> {
        require(
            !self.points.contains(&request.signing) && !self.points.contains(&request.agreement),
            "a change that waits brings this key in",
        )
    }

    fn check_given(&self, change: &AccessChange) -> Result<()> {
        require(
            !self.given.contains(&change.member),
            "a change that waits gives this member access",
        )
    }
}

/// Whether any of an entry's `members` or `access` carries an epoch share.
fn shares_in(items: &Option<Value>) -> bool {
    items
        .iter()
        .filter_map(Value::as_array)
        .flatten()
        .any(|item| {
            item["shares"]
                .as_array()
                .is_some_and(|shares| !shares.is_empty())
        })
}

/// The later ends among them, each with its member.
fn later_ends(access: &[AccessChange]) -> Vec<(String, i64)> {
    access.iter().filter_map(|a| Some((a.member.clone(), a.expires_ms?))).collect()
}

/// What an entry gives members already in (`access`).
fn access_changes(value: Option<Value>, allowed: bool, unknown: &mut crate::v05::Unknown) -> Result<Vec<AccessChange>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    require(allowed, "this change does not give members more")?;
    let Value::Array(items) = value else {
        return Err(malformed("expected the access changes"));
    };
    require(!items.is_empty(), "an empty access list is left out")?;
    items
        .into_iter()
        .map(|item| AccessChange::parse(Obj::new(item, "access[]")?, unknown))
        .collect()
}

/// Whether `removed` keeps no writing of anyone.
fn keep_nothing(removed: &Option<Value>) -> bool {
    let empty = |list: &Value| list.as_array().is_none_or(Vec::is_empty);
    let rows = removed.as_ref().and_then(Value::as_array);
    rows.is_none_or(|rows| rows.iter().all(|row| empty(&row["kept"]) && empty(&row["heads"])))
}

/// The members an entry says it ends (`removed`), each with what is kept of what it wrote:
/// the `kept` and `heads` of a `revoke` (§9.5). The record layer reads them from the entry.
fn removed_members(value: Option<Value>, ends: bool) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    require(ends, "this operation ends no members")?;
    let Value::Array(items) = value else {
        return Err(malformed("expected the removed members"));
    };
    require(!items.is_empty(), "an empty removed list is left out")?;
    let mut out = Vec::new();
    for mut item in items {
        if let Some(object) = item.as_object_mut() {
            require(
                !object.contains_key("epochs"),
                "a removed member carries no epochs",
            )?;
            object.insert("epochs".into(), json!([]));
        }
        let parsed = crate::v05::members::Revoke::parse(Obj::new(item, "removed[]")?)?;
        require(parsed.unknown.is_empty(), "removed: unexpected field")?;
        require(!out.contains(&parsed.member), "a member is removed once")?;
        out.push(parsed.member);
    }
    Ok(out)
}

impl State {
    /// Members let in, or given more, by signers the law lets do that one act without a change
    /// of law. A signer who may only through a grant gives no more than the grant does.
    fn admit(
        &self,
        entry: &Entry,
        statement: &model::Statement,
        asked: Asked,
        signers: &[String],
        admitted: Vec<MemberRecord>,
        access: Vec<AccessChange>,
    ) -> Result<Self> {
        let model::What::Act(act) = &statement.what else {
            return Err(malformed("expected the act that lets members in"));
        };
        let mut next = self.clone();
        let waiting = self.waiting_members()?;
        match act.as_str() {
            "member.add" => {
                require(
                    !admitted.is_empty() && access.is_empty(),
                    "member.add carries the members it lets in",
                )?;
                for mut member in admitted {
                    waiting.check_brought(&member.request)?;
                    member.via =
                        self.check_admission(act, signers, asked, &member.terms, Some(&statement.seen))?;
                    // The member's grant joins the law when the entry is finished.
                    next.let_in(member)?;
                }
            }
            "member.access" => {
                require(
                    admitted.is_empty() && !access.is_empty(),
                    "member.access carries what it gives",
                )?;
                for change in access {
                    waiting.check_given(&change)?;
                    next.give_more(entry, change, Some((signers, &statement.seen, asked)))?;
                }
            }
            _ => return Err(malformed("only member.add and member.access admit")),
        }
        if self.is_v1() {
            // Whether their grants can join the law is known now: nothing waits for a home to record what never can.
            next.clone().update_law_after(self, entry.issued)?;
        }
        Ok(next)
    }

    /// The points the waiting changes bring in, and the members they give more. An admission
    /// that took one of them first would make the change fail when it comes due.
    fn waiting_members(&self) -> Result<WaitingMembers> {
        let (mut points, mut given) = (BTreeSet::new(), BTreeSet::new());
        for bytes in self.constitution.proposals.values() {
            let value = super::parse_entry(bytes)?.env.value;
            let items = |name: &str| value[name].as_array().cloned().unwrap_or_default();
            for key in items("keys") {
                let c = Controller::parse(key, "keys[]")?;
                points.insert(c.key().signing().to_vec());
                points.extend(c.key().agreement().map(<[u8]>::to_vec));
            }
            for item in items("members") {
                // The proposal is in the history, so it is read as the history is.
                let request = self.recorded_request(&item)?;
                points.extend([request.signing, request.agreement]);
            }
            // Nothing waits that this version could not read whole.
            for change in access_changes(value.get("access").cloned(), true, &mut Default::default())? {
                given.insert(change.member);
            }
        }
        Ok(WaitingMembers { points, given })
    }

    fn recorded_request(&self, item: &Value) -> Result<crate::v05::members::Request> {
        crate::v05::members::Request::parse_recorded(&request_bytes(item)?, true, self.is_v1())
    }

    /// Each member a change lets in is one by its grant in the same law, and a home has its place.
    fn check_brought(&self, brought: &[MemberRecord], at_ms: i64) -> Result<()> {
        if brought.is_empty() {
            return Ok(());
        }
        let places = colophon_law::modules::places::homes(self.law_in_force());
        let mut then = self.clone();
        then.members.extend(brought.iter().cloned());
        for member in brought {
            let id = member.request.member_id();
            require(
                then.member_has_law_grant_at(&id, false, at_ms),
                "an admitted member needs its grant in the same law",
            )?;
            require(
                !member.terms.serves_home() || places.contains(&id),
                "an admitted home needs its place in the same law",
            )?;
        }
        Ok(())
    }

    /// A new member, whose keys nobody in the library's history has used.
    fn let_in(&mut self, member: MemberRecord) -> Result<()> {
        for point in [&member.request.signing, &member.request.agreement] {
            require(
                self.points.insert(point.clone())
                    && self
                        .points
                        .insert(crate::v05::ids::key_id(point).into_bytes()),
                "an admitted member reuses a principal key",
            )?;
        }
        self.members.push(member);
        Ok(())
    }

    /// More for a member already in: a later end, wider record access, or both. `admitting` is
    /// who signs, and what they have seen, when no change of law does. The member is owed
    /// whatever epoch the shares leave out.
    fn give_more(
        &mut self,
        entry: &Entry,
        change: AccessChange,
        admitting: Option<(&[String], &handing::Revisions, Asked)>,
    ) -> Result<()> {
        let AccessChange {
            member,
            expires_ms,
            records,
            shares,
        } = change;
        // Who gives it is asked at this time too, so nobody gives to a member that is out by then.
        let at = admitting.map_or(entry.issued, |(_, _, asked)| asked.ms());
        require(
            self.member_granted_at(&member, false, at),
            "access is given only to a member the law grants",
        )?;
        let index = self
            .members
            .iter()
            .rposition(|m| m.request.member_id() == member)
            .ok_or_else(|| malformed("access for an unknown member"))?;
        let m = &self.members[index];
        let via = match admitting {
            Some((signers, seen, asked)) => self.check_extension(
                "member.access",
                signers,
                asked,
                m,
                expires_ms,
                &records,
                Some(seen),
            )?,
            // Whoever may change the law takes a member it renews over from its approver.
            None => m.via.clone().filter(|_| expires_ms.is_none()),
        };
        let mut m = m.clone();
        m.via = via;
        if let Some(expires) = expires_ms {
            m.check_later_end(at, expires)?;
            m.expires_ms = Some(expires);
            m.renewals.push((entry.seq, expires));
        }
        let mut added: BTreeSet<String> = BTreeSet::new();
        if !records.is_empty() {
            require(
                m.home == state::HomeStatus::NotHome,
                "a home reads and writes no records",
            )?;
            added.extend(
                m.check_widen(at, &self.namespaces, &records)?
                    .into_iter()
                    .map(str::to_owned),
            );
            m.widen(entry.seq, records, BTreeSet::new());
        }
        for share in &shares {
            share.check_share(&member, &m.terms, Some(&self.epochs))?;
            require(
                expires_ms.is_some() || added.contains(&share.namespace),
                "a share outside what the change gives",
            )?;
            // One given while the change waited is not a fault of the change.
            require(
                m.sealed.insert((share.namespace.clone(), share.epoch)) || admitting.is_none(),
                "a share for an epoch the member already has",
            )?;
        }
        self.members[index] = m;
        if expires_ms.is_some() && self.is_v1() {
            self.open_writing(index, entry);
        }
        Ok(())
    }

    /// The members an entry admits (`members`): each its signed request, its terms and the
    /// epoch shares sealed to it. Every rule of an admitted member holds (§9.2). A home or an
    /// importer comes in only by a change of law. The shares may miss epochs, made while a
    /// change waited or too many for one entry, which the member is then owed.
    fn admitted_members(
        &self,
        value: Option<Value>,
        entry: &Entry,
        known_keys: &BTreeSet<Vec<u8>>,
        changes_law: bool,
        admits: bool,
    ) -> Result<Vec<MemberRecord>> {
        let Some(value) = value else {
            return Ok(Vec::new());
        };
        require(changes_law || admits, "this operation admits no members")?;
        let Value::Array(items) = value else {
            return Err(malformed("expected the admitted members"));
        };
        require(!items.is_empty(), "an empty members list is left out")?;
        let mut out: Vec<MemberRecord> = Vec::new();
        for item in items {
            let ctx = crate::v05::members::GrantContext {
                account: self.account(),
                issued_ms: entry.issued,
                namespaces: &self.namespaces,
                known_keys,
                epochs: admits.then_some(&self.epochs),
                complete: false,
            };
            let g = crate::v05::members::Grant::parse_recorded(Obj::new(item, "members[]")?, ctx, self.is_v1())?;
            if self.is_v1() {
                g.request.check_names()?;
            }
            const BY_A_CHANGE: &str = "a home or an importer is admitted by a change of law";
            // What is wrong whatever a later version adds is said first.
            require(changes_law || !g.terms.import(), BY_A_CHANGE)?;
            g.unknown.check()?;
            let home = g.terms.serves_home();
            require(changes_law || !home, BY_A_CHANGE)?;
            if home {
                crate::v05::members::check_home_terms(&g.terms)?;
            }
            let id = g.request.member_id();
            let mut member = state::member_record(g.request, g.terms, entry.seq, home);
            member.provisional = None;
            for share in &g.shares {
                require(
                    self.epochs
                        .get(&share.namespace)
                        .is_some_and(|last| share.epoch <= *last),
                    "a share for an epoch that does not exist",
                )?;
                if share.recipients.contains(&id) {
                    member.sealed.insert((share.namespace.clone(), share.epoch));
                }
            }
            out.push(member);
        }
        // A change may wait, and would never come into force with the same key brought in twice.
        // Whether an `admit` may let each of them in is asked first.
        let mut brought = BTreeSet::new();
        require(
            admits
                || out
                    .iter()
                    .flat_map(|m| [&m.request.signing, &m.request.agreement])
                    .all(|point| brought.insert(point)),
            "a key is used twice",
        )?;
        Ok(out)
    }

    /// The laws an entry founds or replaces for accounts this library owns. Each must leave
    /// its amend rule with this library, so nobody else can change it, and none may take the
    /// id of this library or of another library already known here. A law in a later version is
    /// from a newer format, once everything this version can read is sound.
    /// The laws of owned accounts an entry carries, and the nonces of those it founds. In a 1.0
    /// library an account the library does not own yet is founded: its id must be the one its
    /// founding law and nonce give, so nobody can choose it.
    fn owned_laws(
        &self,
        value: Option<Value>,
        nonces: Option<Value>,
        changes_law: bool,
    ) -> Result<(BTreeMap<String, Law>, BTreeMap<String, String>)> {
        let mut founded = BTreeMap::new();
        match nonces {
            None => {}
            Some(Value::Object(given)) if self.is_v1() && !given.is_empty() => {
                for (id, nonce) in given {
                    let Value::String(nonce) = nonce else {
                        return Err(malformed("expected a founding nonce"));
                    };
                    require(
                        (1..=MAX_NONCE_BYTES).contains(&nonce.len()),
                        "a founding nonce is 1 to 128 bytes",
                    )?;
                    founded.insert(id, nonce);
                }
            }
            Some(_) => return Err(malformed("expected the founded accounts' nonces by ID")),
        }
        let Some(value) = value else {
            require(
                founded.is_empty(),
                "a nonce is for an account the entry carries",
            )?;
            return Ok((BTreeMap::new(), founded));
        };
        require(changes_law, "only a change of law founds accounts")?;
        let Value::Object(laws) = value else {
            return Err(malformed("expected owned laws by account ID"));
        };
        require(!laws.is_empty(), "an empty accounts member is left out")?;
        let target = self.account().as_str();
        let mut out = BTreeMap::new();
        require(
            founded.keys().all(|id| laws.contains_key(id)),
            "a nonce is for an account the entry carries",
        )?;
        let mut newer = None;
        for (id, value) in laws {
            let law = match file::open_law_value(&value) {
                file::Reading::Law(law) => law,
                file::Reading::UpdateRequired(version) if self.is_v1() => {
                    newer = Some(Failure::NewerFormat(format!(
                        "an owned account's law in language version {version} requires an update"
                    )));
                    continue;
                }
                _ => return Err(malformed("unreadable owned law")),
            };
            require(
                file::law_json_normal(&law) == value,
                "expected the canonical law file",
            )?;
            require(
                id != target && !self.libraries.accounts.contains_key(&id),
                "an owned account takes the ID of another library",
            )?;
            require(
                law.amend == Validator::Account(target.to_owned(), Level::Amend)
                    && law.recovery == Validator::Nobody,
                "an owned account is amended only by its library",
            )?;
            require(
                self.constitution.owned.get(&id).is_none_or(|law| law.0.can_change()),
                "an owned law at its last revision",
            )?;
            if self.is_v1() {
                naming::check_names(&law)?;
                let new = !self.constitution.owned.contains_key(&id);
                require(
                    new == founded.contains_key(&id),
                    "exactly the accounts an entry founds have a nonce",
                )?;
                if let Some(nonce) = founded.get(&id) {
                    require(
                        id == colophon_law::store::account_id(&law, nonce),
                        "an owned account's ID is not the one its law and nonce give",
                    )?;
                }
            }
            out.insert(id, *law);
        }
        newer.map_or(Ok((out, founded)), Err)
    }

    /// Whether a key a change of law brings in must prove it is held: in a 1.0 library, unless
    /// the law in force says otherwise.
    pub(crate) fn proves_new_keys(&self) -> bool {
        self.is_v1() && self.law_in_force().prove_new_keys
    }

    /// Every key an entry brings in proves it is held: by signing the entry, or by its own
    /// signature in `proofs`. A law in force that asks for no proof still has any given checked.
    fn check_new_keys(
        &self,
        new_keys: &BTreeMap<String, usize>,
        descriptors: &[Value],
        directory: &BTreeMap<String, Controller>,
        evidence: &BTreeMap<String, Value>,
        proofs: Option<Value>,
        prepared: &PreparedKeys,
    ) -> Result<()> {
        let given = match proofs {
            None => Default::default(),
            Some(Value::Object(given)) if self.is_v1() && !given.is_empty() => given,
            Some(_) => return Err(malformed("expected the new keys' proofs by key ID")),
        };
        require(
            given
                .keys()
                .all(|id| new_keys.contains_key(id) && !evidence.contains_key(id)),
            "a proof is for a key the entry brings in and that does not sign it",
        )?;
        for (id, index) in new_keys {
            match given.get(id) {
                Some(proof) => check_key_proof(
                    self.account().as_str(),
                    &descriptors[*index],
                    &directory[id],
                    proof,
                    Some(prepared),
                )?,
                None if evidence.contains_key(id) || !self.proves_new_keys() => {}
                None => return Err(bad_signature("a new key has not proved it is held")),
            }
        }
        Ok(())
    }

    fn verify_votes(
        &self,
        proposal: &Entry,
        at_ms: Option<i64>,
        statement_bytes: &[u8],
        directory: &BTreeMap<String, Controller>,
        proofs: &BTreeMap<String, Value>,
        prepared: &PreparedKeys,
    ) -> Result<Vec<String>> {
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
            if self.controller_provisional(id).is_some()
                || at_ms.is_some_and(|at| self.suspended(id, at))
            {
                return Err(bad_signature("law signer is provisional or suspended"));
            }
            // Each signer signs twice with the same key in the same form: the body, and the
            // statement as evidence. A passkey or security key signs both as assertions, with
            // user verification, as it does for any entry under the control rule.
            let (proof, proof_assertion) = parse_proof(&proofs[id])?;
            require(
                !matches!(c.key().form(), KeyForm::Unknown(_)),
                "law evidence from a key form this reader does not know",
            )?;
            let check = |body: &[u8], signature: &[u8], assertion| {
                crate::v05::signature::verify_authority_signature_with(
                    c,
                    body,
                    signature,
                    assertion,
                    AuthorityRule::Control,
                    Some(prepared),
                )
            };
            let verified = crate::v05::signature::Checked::Verified;
            require(
                check(&proposal.env.body, &item.signature, item.assertion_bytes())? == verified,
                "law signature from a key form this reader does not know",
            )?;
            let statement_assertion = proof_assertion.as_ref().map(|(a, c)| {
                crate::v05::signature::AssertionBytes {
                    authenticator_data: a,
                    client_data: c,
                }
            });
            if check(statement_bytes, &proof, statement_assertion).ok() != Some(verified) {
                return Err(bad_signature("invalid law statement signature"));
            }
            signed.push(id.clone());
        }

        Ok(signed)
    }
}

/// The last millisecond of a second of the law's clock: a grant is live through all of it.
fn last_ms(end: u64) -> i64 {
    i64::try_from(end).ok().and_then(|s| s.checked_mul(1000)?.checked_add(999)).unwrap_or(i64::MAX)
}

fn model_time(ms: i64) -> u64 {
    ms.div_euclid(1000).max(0) as u64
}

// Keep pre-1970 dates distinct on the model's unsigned clock.
fn amendment_model_time(ms: i64) -> u64 {
    model_time(ms.saturating_sub(crate::v05::write::DATE_RANGE_MS.0))
}
