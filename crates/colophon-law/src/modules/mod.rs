//! The six modules of a law (the constitution's Article 3), and the named acts that change them.
//!
//! A named act is a shape of one amendment: a pure function from the law in force to the law
//! that would replace it. Nothing here signs, stores or decides. The caller previews the result
//! (`model::preview_all`, `model::warnings`) and adopts it under the law in force, which alone
//! says whether the change is allowed. So every surface (CLI, phone, web, agent tool) builds
//! the same law for the same act.
//!
//! | Module | What it holds | Acts |
//! |---|---|---|
//! | [`validators`] | who may speak for the account | `device.add/remove`, `passkey.add`, `securityKey.add`, `key.remove` |
//! | [`grants`] | what a holder may do: record acts per namespace | the founding law, `access.set`, `access.end` |
//! | [`approvers`] | who may let others in, and only how far | `approver.add/remove` |
//! | [`signers`] | who may sign calls for named purposes, by a touch | none: a change of law |
//! | [`guards`] | what runs around an act | `delay.set`, `level.set`; which acts cannot be undone |
//! | [`recovery`] | how validators are replaced when lost | `recovery.set` |
//! | [`actors`] | apps, agents, machines and exits acting inside a grant | `app.add/access/remove`, `agent.add/remove`, `machine.add/remove`, `exit.allow/end` |
//! | [`places`] | where state lives | `home.add/main/remove` |
//! | [`installed`] | what a module's document asks for | `module.install/upgrade/remove` |
//!
//! What an app, an agent or a rule adds is not written here. It comes as a document an account
//! installs: see [`installed`].
//!
//! Every law is legal, so an act is refused here only when it cannot be built: a name that is
//! taken, a thing that is not there. A law that locks its owner out is built and flagged by
//! `model::warnings`, never silently prevented.

pub mod actors;
pub mod approvers;
pub mod grants;
pub mod guards;
pub mod installed;
pub mod named;
pub mod places;
pub mod recovery;
pub mod signers;
pub mod validators;

use crate::model::{AccountId, Grant, Law, Validator};
use std::collections::BTreeMap;

/// Why a named act could not be built. Never a judgment of whether it is allowed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

pub(crate) fn refuse<T>(why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(why.into()))
}

/// What one named act asks for: the account's next law, and the founding laws of accounts it
/// creates and owns (an app, a machine). An owned account's amend rule is its owner, so
/// creating it needs nobody else's agreement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub law: Law,
    pub created: BTreeMap<AccountId, Law>,
    /// For each created account, the nonce its id was derived with ([`crate::store::account_id`]).
    pub nonces: BTreeMap<AccountId, String>,
    /// The documents of the rules an installed module brings.
    pub rules: Vec<serde_json::Value>,
}

impl Change {
    pub(crate) fn of(law: Law) -> Change {
        Change {
            law,
            created: BTreeMap::new(),
            nonces: BTreeMap::new(),
            rules: Vec::new(),
        }
    }
}

/// A grant by its id.
pub fn grant<'a>(law: &'a Law, id: &str) -> Option<&'a Grant> {
    law.grants.iter().find(|g| g.id == id)
}

pub(crate) fn put_grant(law: &mut Law, g: Grant) {
    match law.grants.iter_mut().find(|o| o.id == g.id) {
        Some(o) => *o = g,
        None => law.grants.push(g),
    }
}

pub(crate) fn drop_grant(law: &mut Law, id: &str) -> Result<(), Refused> {
    let before = law.grants.len();
    law.grants.retain(|g| g.id != id);
    if law.grants.len() == before {
        return refuse(format!("no grant {id}"));
    }
    Ok(())
}

/// `v`, or `other`: written flat as "at least 1 of" where it can be. Adding what is already an
/// alternative changes nothing.
pub fn or(v: &Validator, other: Validator) -> Validator {
    match v {
        Validator::Nobody => other,
        _ if *v == other => other,
        Validator::AtLeast(1, vs) if vs.contains(&other) => v.clone(),
        Validator::AtLeast(1, vs) => {
            let mut vs = vs.clone();
            vs.push(other);
            Validator::AtLeast(1, vs)
        }
        Validator::Key(_) | Validator::Rule(_) | Validator::Account(..) => Validator::AtLeast(1, vec![v.clone(), other]),
        _ => Validator::either(v.clone(), other),
    }
}

/// `v` with one source taken out wherever it appears. A threshold keeps its count, so "2 of 3"
/// with one removed is "2 of 2", and what can no longer be met reads as `Nobody`. Whatever does not
/// name it stays as it is written: a holder written anew is a new grant, whose links end and whose
/// budget begins again.
pub fn without(v: &Validator, gone: &Validator) -> Validator {
    if !names(v, gone) {
        return v.clone();
    }
    if v == gone {
        return Validator::Nobody;
    }
    match v {
        Validator::Both(a, b) => match (without(a, gone), without(b, gone)) {
            (Validator::Nobody, _) | (_, Validator::Nobody) => Validator::Nobody,
            (a, b) => Validator::both(a, b),
        },
        Validator::Either(a, b) => match (without(a, gone), without(b, gone)) {
            (Validator::Nobody, x) | (x, Validator::Nobody) => x,
            (a, b) => Validator::either(a, b),
        },
        Validator::AtLeast(k, vs) => {
            let left: Vec<Validator> = vs
                .iter()
                .map(|x| without(x, gone))
                .filter(|x| *x != Validator::Nobody)
                .collect();
            match (*k, left.len() as u64) {
                (0, _) => Validator::Anyone,
                (k, n) if k > n => Validator::Nobody,
                (1, 1) => left[0].clone(),
                (k, _) => Validator::AtLeast(k, left),
            }
        }
        other => other.clone(),
    }
}

/// The law in which `gone` holds no grant any more: it is taken out of every holder, whatever stands
/// beside it, and a grant nobody is left to hold goes. `None` if it held none.
pub fn without_holder(law: &Law, gone: &Validator) -> Option<Law> {
    let mut next = law.clone();
    next.grants.retain_mut(|g| {
        if !names(&g.holder, gone) {
            return true;
        }
        g.holder = without(&g.holder, gone);
        g.holder != Validator::Nobody
    });
    (next != *law).then_some(next)
}

/// Does this validator name the source anywhere?
pub fn names(v: &Validator, source: &Validator) -> bool {
    v == source
        || match v {
            Validator::Both(a, b) | Validator::Either(a, b) => names(a, source) || names(b, source),
            Validator::AtLeast(_, vs) => vs.iter().any(|x| names(x, source)),
            _ => false,
        }
}
