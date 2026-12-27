//! From envelopes (a public key and a signature) to answers: signed statements of every kind, the
//! proof a new key gives, and sessions. Lean `Signatures.lean`, `Possession.lean`, `Sessions.lean`.
//!
//! These are the functions a place offers. `amend_now`, `enact`, `recover`, `amend_statement` and
//! `permits_via` are the steps underneath: they do not ask a new key for proof, and a bare link
//! has no end and no cap.

use serde_json::{json, Map, Value};

use crate::admission::{admitted_may, may_let_in, Admission};
use crate::evidence::{law_digest, verify_bytes};
use crate::file::{as_is, err, name, nat, obj, only_fields, parse_statement, statement_json, FileError};
use crate::leaving::{may_leave, permits_joint, Departure, JointStatement, LeaveStatement};
use crate::model::{
    amend_now, amend_statement_at, enact, keys_for, permits_statement, recover, AccountId, Act,
    KeyId, Law, Level, Proposal, Signed, Statement, What, World,
};
use crate::store::key_id;

/// "This key is held, for this account." Lean: `HoldStatement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldStatement {
    pub domain: String,
    pub target: AccountId,
    pub key: KeyId,
}

/// Letting a key in through a grant, as its holder signs it. When it was issued is for the place
/// that records it to say. Lean: `AdmitStatement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitStatement {
    pub domain: String,
    pub target: AccountId,
    pub grant: String,
    pub since: u64,
    pub member: KeyId,
    pub acts: Vec<Act>,
    pub ends: u64,
    pub seen: Vec<(AccountId, u64)>,
}

/// Everything a key signs. Lean: `Signable`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signable {
    Single(Statement),
    Joint(JointStatement),
    Leave(LeaveStatement),
    Hold(HoldStatement),
    Admit(AdmitStatement),
}

impl From<&Signable> for Signable {
    fn from(s: &Signable) -> Self {
        s.clone()
    }
}
impl From<&Statement> for Signable {
    fn from(s: &Statement) -> Self {
        Self::Single(s.clone())
    }
}

const NOTHING: &Value = &Value::Null;

fn field<'a>(m: &'a Map<String, Value>, key: &str) -> &'a Value {
    m.get(key).unwrap_or(NOTHING)
}

fn text(m: &Map<String, Value>, key: &str) -> Result<String, FileError> {
    name(field(m, key), key)
}

/// A whole number every JSON reader reads the same way.
fn count(m: &Map<String, Value>, key: &str) -> Result<u64, FileError> {
    match nat(field(m, key), key)? {
        n if n <= 9_007_199_254_740_991 => Ok(n),
        n => err(format!("{key} is larger than 2^53 - 1: {n}")),
    }
}

fn list<T>(
    m: &Map<String, Value>,
    key: &str,
    item: impl Fn(&Value) -> Result<T, FileError>,
) -> Result<Vec<T>, FileError> {
    match field(m, key) {
        Value::Array(xs) => xs.iter().map(item).collect(),
        other => err(format!("{key} must be a list, got {other}")),
    }
}

fn seen(m: &Map<String, Value>) -> Result<Vec<(AccountId, u64)>, FileError> {
    list(m, "seen", |p| {
        let p = obj(p, "a seen account")?;
        only_fields(p, &["account", "revision"], "a seen account")?;
        Ok((text(p, "account")?, count(p, "revision")?))
    })
}

impl Signable {
    /// Read a statement. It must have exactly the fields of one kind, each of its own type, inside
    /// and out, so that no signed text can be read as two kinds.
    pub fn parse(j: &Value) -> Result<Signable, FileError> {
        let m = obj(j, "a statement")?;
        if m.contains_key("parts") {
            only_fields(m, &["domain", "parts", "seen"], "a joint statement")?;
            return Ok(Signable::Joint(JointStatement {
                domain: text(m, "domain")?,
                parts: list(m, "parts", |p| {
                    let p = obj(p, "a part")?;
                    only_fields(p, &["target", "act"], "a part")?;
                    Ok((text(p, "target")?, as_is(&text(p, "act")?)?))
                })?,
                seen: seen(m)?,
            }));
        }
        if m.contains_key("leave") {
            only_fields(m, &["domain", "target", "leave", "seen"], "a departure")?;
            let leave = obj(field(m, "leave"), "leave")?;
            only_fields(leave, &["grant", "since"], "leave")?;
            return Ok(Signable::Leave(LeaveStatement {
                domain: text(m, "domain")?,
                target: text(m, "target")?,
                grant: text(leave, "grant")?,
                since: count(leave, "since")?,
                seen: seen(m)?,
            }));
        }
        if m.contains_key("key") {
            only_fields(m, &["domain", "target", "key"], "a key's proof")?;
            return Ok(Signable::Hold(HoldStatement {
                domain: text(m, "domain")?,
                target: text(m, "target")?,
                key: text(m, "key")?,
            }));
        }
        if m.contains_key("letIn") {
            only_fields(m, &["domain", "target", "letIn", "seen"], "an admission")?;
            let let_in = obj(field(m, "letIn"), "letIn")?;
            only_fields(
                let_in,
                &["grant", "since", "member", "acts", "ends"],
                "letIn",
            )?;
            return Ok(Signable::Admit(AdmitStatement {
                domain: text(m, "domain")?,
                target: text(m, "target")?,
                grant: text(let_in, "grant")?,
                since: count(let_in, "since")?,
                member: text(let_in, "member")?,
                acts: list(let_in, "acts", |a| name(a, "an act"))?,
                ends: count(let_in, "ends")?,
                seen: seen(m)?,
            }));
        }
        seen(m)?;
        parse_statement(j).map(Signable::Single)
    }

    pub fn to_json(&self) -> Value {
        let seen = |s: &[(AccountId, u64)]| -> Value {
            s.iter()
                .map(|(a, r)| json!({"account": a, "revision": r}))
                .collect()
        };
        match self {
            Signable::Single(s) => statement_json(s),
            Signable::Joint(s) => json!({
                "domain": s.domain,
                "parts": s.parts.iter().map(|(t, a)| json!({"target": t, "act": a})).collect::<Vec<_>>(),
                "seen": seen(&s.seen),
            }),
            Signable::Leave(s) => json!({
                "domain": s.domain, "target": s.target,
                "leave": {"grant": s.grant, "since": s.since}, "seen": seen(&s.seen),
            }),
            Signable::Hold(s) => json!({"domain": s.domain, "target": s.target, "key": s.key}),
            Signable::Admit(s) => json!({
                "domain": s.domain, "target": s.target,
                "letIn": {"grant": s.grant, "since": s.since, "member": s.member,
                          "acts": s.acts, "ends": s.ends},
                "seen": seen(&s.seen),
            }),
        }
    }

    /// The exact bytes a key signs.
    pub fn bytes(&self) -> Vec<u8> {
        crate::evidence::canonical(&self.to_json()).into_bytes()
    }
}

/// How envelopes are checked. Lean: `Scheme`.
pub trait Scheme {
    type Envelope;
    fn id_of(&self, envelope: &Self::Envelope) -> KeyId;
    fn verify(&self, envelope: &Self::Envelope, bytes: &[u8]) -> bool;
}

/// A public key and its signature, both base64: a compressed P-256 point, and `r || s`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub public_key: String,
    pub signature: String,
}

/// ECDSA on P-256 over SHA-256. A key's id is `"k"` and the SHA-256 of its public key's text.
#[derive(Clone, Copy, Debug)]
pub struct P256;

impl Scheme for P256 {
    type Envelope = Envelope;
    fn id_of(&self, e: &Envelope) -> KeyId {
        key_id(&e.public_key)
    }
    fn verify(&self, e: &Envelope, bytes: &[u8]) -> bool {
        verify_bytes(&e.public_key, bytes, &e.signature)
    }
}

/// The keys that signed exactly this statement. An envelope that does not check is dropped.
/// Lean: `Scheme.voices`.
pub fn voices<S: Scheme>(scheme: &S, envelopes: &[S::Envelope], s: &Signable) -> Vec<KeyId> {
    let bytes = s.bytes();
    envelopes
        .iter()
        .filter(|e| scheme.verify(e, &bytes))
        .map(|e| scheme.id_of(e))
        .collect()
}

fn evidence<S: Scheme>(scheme: &S, envelopes: &[S::Envelope], s: &Statement) -> Vec<Signed> {
    voices(scheme, envelopes, &Signable::Single(s.clone()))
        .into_iter()
        .map(|key| Signed {
            key,
            statement: s.clone(),
        })
        .collect()
}

/// Is what this statement asks for allowed? An amendment, a key's proof and an admission ask for
/// nothing here. Lean: `permitsSigned`.
pub fn permits_signed<S: Scheme>(
    scheme: &S,
    w: &World,
    left: &[Departure],
    now: u64,
    domain: &str,
    envelopes: &[S::Envelope],
    s: &Signable,
) -> bool {
    match s {
        Signable::Single(st) => permits_statement(
            &w.after(left),
            now,
            domain,
            &evidence(scheme, envelopes, st),
            st,
        ),
        Signable::Joint(st) => permits_joint(
            &w.after(left),
            now,
            domain,
            &voices(scheme, envelopes, s),
            st,
        ),
        Signable::Leave(st) => may_leave(w, left, domain, &voices(scheme, envelopes, s), st),
        Signable::Hold(_) | Signable::Admit(_) => false,
    }
}

/// Has this key shown that it is held, by signing the statement itself? Lean: `Scheme.holds`.
pub fn holds<S: Scheme>(
    scheme: &S,
    domain: &str,
    envelopes: &[S::Envelope],
    s: &HoldStatement,
) -> bool {
    s.domain == domain && voices(scheme, envelopes, &Signable::Hold(s.clone())).contains(&s.key)
}

/// The keys in the doors of a law: use, sensitive, amend, recovery, veto. Not grant holders.
/// Lean: `Law.doorKeys`.
pub fn door_keys(law: &Law) -> Vec<KeyId> {
    [
        &law.use_,
        &law.sensitive,
        &law.amend,
        &law.recovery,
        &law.veto,
    ]
    .into_iter()
    .flat_map(|v| v.keys())
    .collect()
}

/// Is every key this law brings into its doors proven, or does the law in force not ask? A proof
/// is no voice: the change still needs those who may make it. Lean: `newKeysProven`.
pub fn new_keys_proven(w: &World, target: &str, new_law: &Law, proven: &[KeyId]) -> bool {
    w.law(target).is_some_and(|old| {
        let doors = door_keys(old);
        !old.prove_new_keys
            || door_keys(new_law)
                .iter()
                .all(|k| doors.contains(k) || proven.contains(k))
    })
}

/// The new keys of this law that proved themselves for this very account. Lean: `Scheme.held`.
pub fn held<S: Scheme>(
    scheme: &S,
    key_domain: &str,
    target: &str,
    new_law: &Law,
    proofs: &[S::Envelope],
) -> Vec<KeyId> {
    let mut keys = door_keys(new_law);
    keys.retain(|key| {
        let s = HoldStatement {
            domain: key_domain.to_owned(),
            target: target.to_owned(),
            key: key.clone(),
        };
        holds(scheme, key_domain, proofs, &s)
    });
    keys
}

/// `amend_now`, with new keys proven. `held` must come from checked proofs for this account, as
/// the function `held` finds them; those who sign the change need no other. Lean: `amendNowProven`.
pub fn amend_now_proven(
    w: &World,
    now: u64,
    keys: &[KeyId],
    held: &[KeyId],
    target: &str,
    new_law: Law,
) -> Option<World> {
    new_keys_proven(w, target, &new_law, &[keys, held].concat())
        .then(|| amend_now(w, now, keys, target, new_law))?
}

/// `enact`, with new keys proven. Lean: `enactProven`.
pub fn enact_proven(w: &World, now: u64, held: &[KeyId], p: &Proposal) -> Option<World> {
    new_keys_proven(w, &p.target, &p.new_law, &[&p.keys, held].concat())
        .then(|| enact(w, now, p))?
}

/// `recover`, with new keys proven. Lean: `recoverProven`.
pub fn recover_proven(w: &World, now: u64, held: &[KeyId], p: &Proposal) -> Option<World> {
    new_keys_proven(w, &p.target, &p.new_law, &[&p.keys, held].concat())
        .then(|| recover(w, now, p))?
}

/// `amend_statement_at`, with new keys proven, for the exact law the statement names.
/// Lean: `amendProven`.
#[allow(clippy::too_many_arguments)]
pub fn amend_proven(
    w: &World,
    now: u64,
    made_at: u64,
    domain: &str,
    ev: &[Signed],
    held: &[KeyId],
    s: &Statement,
    new_law: &Law,
) -> Option<World> {
    let digest = law_digest(new_law);
    new_keys_proven(w, &s.target, new_law, &[&keys_for(ev, s), held].concat())
        .then(|| amend_statement_at(w, now, made_at, domain, ev, s, new_law, &digest))?
}

/// A change of law from envelopes: those on the change, and the new keys' own proofs, each over a
/// `HoldStatement` for `key_domain` and this account. Lean: `amendSigned`.
#[allow(clippy::too_many_arguments)]
pub fn amend_signed<S: Scheme>(
    scheme: &S,
    key_domain: &str,
    w: &World,
    now: u64,
    made_at: u64,
    domain: &str,
    envelopes: &[S::Envelope],
    proofs: &[S::Envelope],
    s: &Statement,
    new_law: &Law,
) -> Option<World> {
    if !matches!(s.what, What::Amend(_)) {
        return None;
    }
    let ev = evidence(scheme, envelopes, s);
    let held = held(scheme, key_domain, &s.target, new_law, proofs);
    amend_proven(w, now, made_at, domain, &ev, &held, s, new_law)
}

/// What a place recorded when a grant's holder let a session key in: the signed statement, when
/// it was recorded, and the world as it was then. Lean: `Session`.
#[derive(Clone, Debug)]
pub struct Session<E> {
    pub statement: AdmitStatement,
    pub envelopes: Vec<E>,
    pub issued: u64,
    pub world: World,
    pub left: Vec<Departure>,
}

impl<E> Session<E> {
    fn admission<S: Scheme<Envelope = E>>(&self, scheme: &S) -> Admission {
        let s = &self.statement;
        Admission {
            target: s.target.clone(),
            grant: s.grant.clone(),
            since: s.since,
            issuer: voices(scheme, &self.envelopes, &Signable::Admit(s.clone())),
            member: s.member.clone(),
            acts: s.acts.clone(),
            issued: self.issued,
            ends: s.ends,
        }
    }
}

/// Were these laws seen well enough for an act? An everyday act is judged under the laws in force.
fn in_force(w: &World, seen: &[(AccountId, u64)], target: &str, act: &str) -> bool {
    w.known(seen)
        && w.law(target)
            .is_some_and(|law| w.fresh(seen) || law.level_of(act) == Level::Use)
}

/// Did keys that speak for the grant's holder sign this session in, within the grant? This is
/// what a place asks when it records one. Lean: `admitsSigned`.
pub fn admits_signed<S: Scheme>(
    scheme: &S,
    let_in: &str,
    domain: &str,
    session: &Session<S::Envelope>,
) -> bool {
    let s = &session.statement;
    s.domain == domain
        && in_force(&session.world, &s.seen, &s.target, let_in)
        && may_let_in(
            &session.world.restrict(&s.seen).after(&session.left),
            let_in,
            &session.admission(scheme),
        )
}

/// An act signed by a session key: the holder of the grant signed once, and nobody is asked again
/// until the session ends. Lean: `permitsSession`.
#[allow(clippy::too_many_arguments)]
pub fn permits_session<S: Scheme>(
    scheme: &S,
    w: &World,
    left: &[Departure],
    now: u64,
    let_in: &str,
    domain: &str,
    session: &Session<S::Envelope>,
    envelopes: &[S::Envelope],
    s: &Statement,
) -> bool {
    let What::Act(act) = &s.what else {
        return false;
    };
    s.domain == domain
        && in_force(w, &s.seen, &s.target, act)
        && admits_signed(scheme, let_in, domain, session)
        && admitted_may(
            &session.world.after(&session.left),
            &w.restrict(&s.seen),
            left,
            now,
            let_in,
            &voices(scheme, envelopes, &Signable::Single(s.clone())),
            &session.admission(scheme),
            &s.target,
            act,
        )
}
