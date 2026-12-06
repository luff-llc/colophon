//! The words and the checker, one to one with `docs/constitution/lean/Constitution/Model.lean`
//! (galley, branch `claude/project-thread-l2yjms`). Each item names the Lean definition it
//! follows. Where this file and the Lean model disagree, the model is right and this file is
//! the defect.

use std::collections::BTreeMap;

/// An account's identity. It never changes; keys and laws do. Lean: `AccountId := Nat`.
pub type AccountId = u64;

/// A key is only a name to the checker. Which algorithm proves it is outside the model.
/// Lean: `KeyId := Nat`.
pub type KeyId = u64;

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
            Validator::Key(k) => vec![*k],
            Validator::Account(..) | Validator::Anyone | Validator::Nobody => vec![],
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
            Validator::Account(a, l) => vec![(*a, *l)],
            Validator::Key(_) | Validator::Anyone | Validator::Nobody => vec![],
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
    pub holder: Validator,
    pub acts: Vec<Act>,
    /// may the holder hand part of it on to a session key?
    pub pass_on: bool,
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
    pub fn law(&self, a: AccountId) -> Option<&Law> {
        self.accounts.get(&a)
    }
}

/// "Who is speaking?" Lean: `speaks` (with `speaksWith` inlined). Follows ownership through at
/// most `depth` accounts, so it always finishes whatever loops the world holds.
pub fn speaks(w: &World, keys: &[KeyId], depth: u32, v: &Validator) -> bool {
    match v {
        Validator::Key(k) => keys.contains(k),
        Validator::Account(a, lvl) => {
            if depth == 0 {
                return false;
            }
            match w.law(*a) {
                None => false,
                Some(law) => speaks(w, keys, depth - 1, law.validator(*lvl)),
            }
        }
        Validator::Both(x, y) => speaks(w, keys, depth, x) && speaks(w, keys, depth, y),
        Validator::Either(x, y) => speaks(w, keys, depth, x) || speaks(w, keys, depth, y),
        Validator::Anyone => true,
        Validator::Nobody => false,
    }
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
pub fn permits_because(
    w: &World,
    depth: u32,
    keys: &[KeyId],
    target: AccountId,
    act: &str,
) -> Option<Because> {
    let law = w.law(target)?;
    let lvl = law.level_of(act);
    if speaks(w, keys, depth, law.validator(lvl)) {
        return Some(Because::Level(lvl));
    }
    law.grants
        .iter()
        .position(|g| g.acts.iter().any(|a| a == act) && speaks(w, keys, depth, &g.holder))
        .map(Because::Grant)
}

/// "Is it allowed?" Lean: `permits`.
pub fn permits(w: &World, depth: u32, keys: &[KeyId], target: AccountId, act: &str) -> bool {
    permits_because(w, depth, keys, target, act).is_some()
}

/// A grant holder hands some acts on to a session key. Lean: `Link`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub issuer: Vec<KeyId>,
    pub to: KeyId,
    pub acts: Vec<Act>,
}

/// An act done through a link. Lean: `permitsVia`.
pub fn permits_via(
    w: &World,
    depth: u32,
    keys: &[KeyId],
    link: &Link,
    target: AccountId,
    act: &str,
) -> bool {
    let Some(law) = w.law(target) else {
        return false;
    };
    keys.contains(&link.to)
        && link.acts.iter().any(|a| a == act)
        && law.grants.iter().any(|g| {
            g.pass_on
                && g.acts.iter().any(|a| a == act)
                && speaks(w, &link.issuer, depth, &g.holder)
        })
}

/// Change a law. Lean: `amend`. Happens only if the keys speak at the amend level of the law in
/// force now. The new law may be anything at all.
pub fn amend(
    w: &World,
    depth: u32,
    keys: &[KeyId],
    target: AccountId,
    new_law: Law,
) -> Option<World> {
    let law = w.law(target)?;
    if !speaks(w, keys, depth, &law.amend) {
        return None;
    }
    let mut next = w.clone();
    next.accounts.insert(target, new_law);
    Some(next)
}

/// Lean: `newlyAllowed`.
pub fn newly_allowed(
    before: &World,
    after: &World,
    depth: u32,
    keys: &[KeyId],
    target: AccountId,
    acts: &[Act],
) -> Vec<Act> {
    acts.iter()
        .filter(|a| permits(after, depth, keys, target, a) && !permits(before, depth, keys, target, a))
        .cloned()
        .collect()
}

/// Lean: `newlyRefused`.
pub fn newly_refused(
    before: &World,
    after: &World,
    depth: u32,
    keys: &[KeyId],
    target: AccountId,
    acts: &[Act],
) -> Vec<Act> {
    acts.iter()
        .filter(|a| permits(before, depth, keys, target, a) && !permits(after, depth, keys, target, a))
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
pub fn edges_into(w: &World, target: AccountId) -> Vec<Edge> {
    let Some(law) = w.law(target) else {
        return vec![];
    };
    let mut out = vec![];
    for lvl in Level::ALL {
        for s in law.validator(lvl).sources() {
            out.push(Edge { source: s, target, reason: Reason::Level(lvl) });
        }
    }
    for g in &law.grants {
        for s in g.holder.sources() {
            out.push(Edge {
                source: s,
                target,
                reason: Reason::Grant { acts: g.acts.clone(), pass_on: g.pass_on },
            });
        }
    }
    out
}

/// The graph over the accounts listed. Lean `Graph.lean`: `graph`.
pub fn graph(w: &World, accounts: &[AccountId]) -> Vec<Edge> {
    accounts.iter().flat_map(|a| edges_into(w, *a)).collect()
}
