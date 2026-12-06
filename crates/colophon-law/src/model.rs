//! The words and the checker, one to one with `docs/constitution/lean/Constitution/Model.lean`
//! (galley, branch `claude/project-thread-l2yjms`). Each item names the Lean definition it
//! follows. Where this file and the Lean model disagree, the model is right and this file is
//! the defect.

use std::collections::BTreeMap;

/// An account's identity, an opaque name. It never changes; keys and laws do. Lean: `AccountId := String`.
pub type AccountId = String;

/// A key is only a name to the checker. Which algorithm proves it is outside the model.
/// Lean: `KeyId := String`.
pub type KeyId = String;

/// An act is a plain name. Products define their own. Lean `LawFile` reads acts as `String`.
pub type Act = String;

/// The three levels of act. Lean: `Level`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Use,
    Sensitive,
    Amend,
}

impl Level {
    pub const ALL: [Level; 3] = [Level::Use, Level::Sensitive, Level::Amend];

    pub fn name(self) -> &'static str {
        match self {
            Level::Use => "use",
            Level::Sensitive => "sensitive",
            Level::Amend => "amend",
        }
    }

    pub fn from_name(s: &str) -> Option<Level> {
        match s {
            "use" => Some(Level::Use),
            "sensitive" => Some(Level::Sensitive),
            "amend" => Some(Level::Amend),
            _ => None,
        }
    }
}

/// Who may speak. Lean: `Validator`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Validator {
    /// this key
    Key(KeyId),
    /// whoever can speak for that account at that level: control passes through it
    Account(AccountId, Level),
    /// both must speak
    Both(Box<Validator>, Box<Validator>),
    /// either may speak
    Either(Box<Validator>, Box<Validator>),
    /// anyone at all
    Anyone,
    /// nobody: this door is closed
    Nobody,
    /// at least k of these (Lean `atLeast`, which the model expands to both/either; theorem
    /// `atLeast_counts` says that equals counting, so it is counted here). k = 0 is anyone; k
    /// greater than the list is nobody.
    AtLeast(usize, Vec<Validator>),
}

impl Validator {
    pub fn both(v: Validator, w: Validator) -> Validator {
        Validator::Both(Box::new(v), Box::new(w))
    }

    pub fn either(v: Validator, w: Validator) -> Validator {
        Validator::Either(Box::new(v), Box::new(w))
    }

    /// Lean `Graph.lean`: `Validator.keys`, in order.
    pub fn keys(&self) -> Vec<KeyId> {
        match self {
            Validator::Key(k) => vec![k.clone()],
            Validator::Account(..) | Validator::Anyone | Validator::Nobody => vec![],
            Validator::AtLeast(_, vs) => vs.iter().flat_map(Validator::keys).collect(),
            Validator::Both(v, w) | Validator::Either(v, w) => {
                let mut out = v.keys();
                out.extend(w.keys());
                out
            }
        }
    }

    /// Lean `Graph.lean`: `Validator.accounts`, in order.
    pub fn accounts(&self) -> Vec<(AccountId, Level)> {
        match self {
            Validator::Account(a, l) => vec![(a.clone(), *l)],
            Validator::Key(_) | Validator::Anyone | Validator::Nobody => vec![],
            Validator::AtLeast(_, vs) => vs.iter().flat_map(Validator::accounts).collect(),
            Validator::Both(v, w) | Validator::Either(v, w) => {
                let mut out = v.accounts();
                out.extend(w.accounts());
                out
            }
        }
    }

    /// Lean `Graph.lean`: `Validator.sources` (keys first, then accounts).
    pub fn sources(&self) -> Vec<Source> {
        let mut out: Vec<Source> = self.keys().into_iter().map(Source::Key).collect();
        out.extend(self.accounts().into_iter().map(|(a, l)| Source::Account(a, l)));
        out
    }
}

/// A decision made once that a holder may do these acts. Lean: `Grant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Lean: `Grant.id`. Unique within a law. A link rests on one grant by its id, so it cannot be
    /// satisfied by another grant, however similar.
    pub id: String,
    pub holder: Validator,
    pub acts: Vec<Act>,
    /// may the holder hand part of it on to a session key?
    pub pass_on: bool,
    /// Lean: `Grant.expires`. Read and kept; not yet used by the model.
    pub expires: Option<u64>,
}

/// An account's law. Lean: `Law`, with `levelOf` written as the law file writes it: a default
/// level and a table of exceptions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Law {
    pub use_: Validator,
    pub sensitive: Validator,
    pub amend: Validator,
    pub default_level: Level,
    pub levels: BTreeMap<Act, Level>,
    pub grants: Vec<Grant>,
}

impl Law {
    /// Lean: `Law.validator`.
    pub fn validator(&self, level: Level) -> &Validator {
        match level {
            Level::Use => &self.use_,
            Level::Sensitive => &self.sensitive,
            Level::Amend => &self.amend,
        }
    }

    /// Lean: `levelOf`, as `LawFile.parseLaw` builds it: `(levels.lookup act).getD defaultLevel`.
    pub fn level_of(&self, act: &str) -> Level {
        self.levels.get(act).copied().unwrap_or(self.default_level)
    }

    /// A law in which one validator holds every level: the silent start of an account.
    pub fn single(v: Validator) -> Law {
        Law {
            use_: v.clone(),
            sensitive: v.clone(),
            amend: v,
            default_level: Level::Use,
            levels: BTreeMap::new(),
            grants: vec![],
        }
    }

    /// Every act this law names, in a stable order: the level table, then grants.
    pub fn named_acts(&self) -> Vec<Act> {
        let mut out: Vec<Act> = self.levels.keys().cloned().collect();
        for g in &self.grants {
            for a in &g.acts {
                if !out.contains(a) {
                    out.push(a.clone());
                }
            }
        }
        out
    }
}

/// Every account that exists, with its law. Lean: `World := AccountId → Option Law`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct World {
    pub accounts: BTreeMap<AccountId, Law>,
}

impl World {
    pub fn law(&self, a: &str) -> Option<&Law> {
        self.accounts.get(a)
    }
}

/// "Who is speaking?" Lean: `speaks`, answered exactly (Lean `Proofs/Exact.lean`: allowed iff a
/// finite derivation exists). There is no depth to tune, so every implementation agrees.
pub fn speaks(w: &World, keys: &[KeyId], v: &Validator) -> bool {
    crate::exact::Speakers::compute(w, keys).speaks(keys, v)
}

/// Why an act was permitted: the two rules of Lean `Authorized`, and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Because {
    /// the keys speak at the act's level under the target's own law
    Level(Level),
    /// the keys hold the target's grant at this index, which covers the act
    Grant(usize),
}

/// "Is it allowed?" with the reason. `None` is a refusal.
///
/// A grant never reaches the amend level: an amend-level act is decided by the law's amend
/// validator alone, exactly as the amendment itself is (Lean `amend_agrees_with_permits`).
pub fn permits_because(w: &World, keys: &[KeyId], target: &str, act: &str) -> Option<Because> {
    let law = w.law(target)?;
    let s = crate::exact::Speakers::compute(w, keys);
    let lvl = law.level_of(act);
    if s.speaks(keys, law.validator(lvl)) {
        return Some(Because::Level(lvl));
    }
    if lvl == Level::Amend {
        return None;
    }
    law.grants
        .iter()
        .position(|g| g.acts.iter().any(|a| a == act) && s.speaks(keys, &g.holder))
        .map(Because::Grant)
}

/// "Is it allowed?" Lean: `permits`.
pub fn permits(w: &World, keys: &[KeyId], target: &str, act: &str) -> bool {
    permits_because(w, keys, target, act).is_some()
}

/// A grant holder hands some acts on to a session key. Lean: `Link`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// the account whose grant it rests on
    pub target: AccountId,
    /// that grant's id
    pub grant: String,
    pub issuer: Vec<KeyId>,
    pub to: KeyId,
    pub acts: Vec<Act>,
    /// Lean: `Link.passOn`, `Link.expires`. Read and kept; for chains of links and time, next.
    pub pass_on: bool,
    pub expires: Option<u64>,
}

/// An act done through a link. Lean: `permitsVia`. Counts only against the one grant of the one
/// account the link names, and never for an act at the amend level.
pub fn permits_via(w: &World, keys: &[KeyId], link: &Link, target: &str, act: &str) -> bool {
    let Some(law) = w.law(target) else {
        return false;
    };
    keys.contains(&link.to)
        && link.target == target
        && law.level_of(act) != Level::Amend
        && link.acts.iter().any(|a| a == act)
        && law.grants.iter().any(|g| {
            g.id == link.grant
                && g.pass_on
                && g.acts.iter().any(|a| a == act)
                && speaks(w, &link.issuer, &g.holder)
        })
}

/// Why an amendment was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoSuchAccount(AccountId),
    /// the keys do not speak at the amend level of the law in force; this is what it asks for
    NotAtAmendLevel(Validator),
}

/// Change a law. Lean: `amend`. Happens only if the keys speak at the amend level of the law in
/// force now. The new law may be anything at all.
pub fn amend_checked(w: &World, keys: &[KeyId], target: &str, new_law: Law) -> Result<World, Refusal> {
    let law = w.law(target).ok_or_else(|| Refusal::NoSuchAccount(target.to_owned()))?;
    if !speaks(w, keys, &law.amend) {
        return Err(Refusal::NotAtAmendLevel(law.amend.clone()));
    }
    let mut next = w.clone();
    next.accounts.insert(target.to_owned(), new_law);
    Ok(next)
}

/// Lean: `amend`, as an option.
pub fn amend(w: &World, keys: &[KeyId], target: &str, new_law: Law) -> Option<World> {
    amend_checked(w, keys, target, new_law).ok()
}

/// Lean: `newlyAllowed`.
pub fn newly_allowed(
    before: &World,
    after: &World,
    keys: &[KeyId],
    target: &str,
    acts: &[Act],
) -> Vec<Act> {
    acts.iter()
        .filter(|a| permits(after, keys, target, a) && !permits(before, keys, target, a))
        .cloned()
        .collect()
}

/// Lean: `newlyRefused`.
pub fn newly_refused(
    before: &World,
    after: &World,
    keys: &[KeyId],
    target: &str,
    acts: &[Act],
) -> Vec<Act> {
    acts.iter()
        .filter(|a| permits(before, keys, target, a) && !permits(after, keys, target, a))
        .cloned()
        .collect()
}

/// Where an arrow starts. Lean `Graph.lean`: `Source`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Key(KeyId),
    Account(AccountId, Level),
}

/// Why an arrow exists. Lean `Graph.lean`: `Reason`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    Level(Level),
    Grant { acts: Vec<Act>, pass_on: bool },
}

/// One arrow. Lean `Graph.lean`: `Edge`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub source: Source,
    pub target: AccountId,
    pub reason: Reason,
}

/// Every arrow into one account. Lean `Graph.lean`: `edgesInto`, in the same order.
pub fn edges_into(w: &World, target: &str) -> Vec<Edge> {
    let Some(law) = w.law(target) else {
        return vec![];
    };
    let mut out = vec![];
    for lvl in Level::ALL {
        for s in law.validator(lvl).sources() {
            out.push(Edge { source: s, target: target.to_owned(), reason: Reason::Level(lvl) });
        }
    }
    for g in &law.grants {
        for s in g.holder.sources() {
            out.push(Edge {
                source: s,
                target: target.to_owned(),
                reason: Reason::Grant { acts: g.acts.clone(), pass_on: g.pass_on },
            });
        }
    }
    out
}

/// The graph over the accounts listed. Lean `Graph.lean`: `graph`.
pub fn graph(w: &World, accounts: &[AccountId]) -> Vec<Edge> {
    accounts.iter().flat_map(|a| edges_into(w, a)).collect()
}
