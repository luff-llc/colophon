//! The words and the checker, one to one with `docs/constitution/lean/Constitution/Model.lean`
//! (galley, branch `claude/project-thread-l2yjms`). Each item names the Lean definition it
//! follows. Where this file and the Lean model disagree, the model is right and this file is
//! the defect.

use std::collections::BTreeMap;

use crate::rules::RuleUse;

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

    /// Lean: `Level.rank`.
    pub fn rank(self) -> u8 {
        match self {
            Level::Use => 0,
            Level::Sensitive => 1,
            Level::Amend => 2,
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
    /// this rule says yes. Lean `Rules.lean`: `Validator.rule`, which stands there as a key under
    /// the rule's own name; here it is a word of its own, so nothing mistakes it for a key.
    Rule(RuleUse),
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
    AtLeast(u64, Vec<Validator>),
}

impl Validator {
    pub fn both(v: Validator, w: Validator) -> Validator {
        Validator::Both(Box::new(v), Box::new(w))
    }

    pub fn either(v: Validator, w: Validator) -> Validator {
        Validator::Either(Box::new(v), Box::new(w))
    }

    /// Visit every key, rule and account it names, in order.
    fn each<'a>(&'a self, visit: &mut dyn FnMut(&'a Validator)) {
        match self {
            Validator::Key(_) | Validator::Rule(_) | Validator::Account(..) => visit(self),
            Validator::Anyone | Validator::Nobody => {}
            Validator::AtLeast(_, vs) => vs.iter().for_each(|v| v.each(visit)),
            Validator::Both(v, w) | Validator::Either(v, w) => {
                v.each(visit);
                w.each(visit);
            }
        }
    }

    /// Every key it names, in order. A rule is no key: nobody holds it, it proves nothing and it
    /// opens no records. Lean `Graph.lean`: `Validator.keys` without the names of rules.
    pub fn keys(&self) -> Vec<KeyId> {
        let mut out = vec![];
        self.each(&mut |v| {
            if let Validator::Key(k) = v {
                out.push(k.clone());
            }
        });
        out
    }

    /// Every rule it names, in order.
    pub fn rules(&self) -> Vec<RuleUse> {
        let mut out = vec![];
        self.each(&mut |v| {
            if let Validator::Rule(r) = v {
                out.push(r.clone());
            }
        });
        out
    }

    /// Everything that could speak here: the keys, and the rules by the names they speak under.
    /// Lean `Graph.lean`: `Validator.keys`.
    fn voices(&self) -> Vec<KeyId> {
        let mut out = self.keys();
        out.extend(self.rules().iter().map(|r| r.voice().to_owned()));
        out
    }

    /// Lean `Graph.lean`: `Validator.accounts`, in order.
    pub fn accounts(&self) -> Vec<(AccountId, Level)> {
        let mut out = vec![];
        self.each(&mut |v| {
            if let Validator::Account(a, l) = v {
                out.push((a.clone(), *l));
            }
        });
        out
    }

    fn has_account(&self) -> bool {
        let mut found = false;
        self.each(&mut |v| found |= matches!(v, Validator::Account(..)));
        found
    }

    /// Lean `Tools.lean`: `Validator.open`: accepts someone holding nothing, with every other
    /// account saying no. However it is written: `anyone`, "at least 0 of ...".
    pub fn open(&self) -> bool {
        self.speaks_with(&[], &|_, _| false)
    }

    /// Lean `Tools.lean`: `Validator.closed`: refuses even someone holding every key it names,
    /// with every rule and every account saying yes. `nobody`, "at least 1 of none", "3 of 2".
    pub fn closed(&self) -> bool {
        !self.speaks_with(&self.voices(), &|_, _| true)
    }

    /// Lean: `speaksWith`: does it accept these keys, given an answer for every account?
    pub fn speaks_with(&self, keys: &[KeyId], hop: &dyn Fn(&str, Level) -> bool) -> bool {
        match self {
            Validator::Key(k) => keys.contains(k),
            Validator::Rule(r) => keys.iter().any(|k| k == r.voice()),
            Validator::Account(a, l) => hop(a, *l),
            Validator::Both(x, y) => x.speaks_with(keys, hop) && y.speaks_with(keys, hop),
            Validator::Either(x, y) => x.speaks_with(keys, hop) || y.speaks_with(keys, hop),
            Validator::AtLeast(k, vs) => {
                vs.iter().filter(|v| v.speaks_with(keys, hop)).count() as u64 >= *k
            }
            Validator::Anyone => true,
            Validator::Nobody => false,
        }
    }

    /// Lean `Graph.lean`: `Validator.sources` (keys and rules first, then accounts).
    pub fn sources(&self) -> Vec<Source> {
        let mut out: Vec<Source> = self.keys().into_iter().map(Source::Key).collect();
        out.extend(self.rules().into_iter().map(Source::Rule));
        out.extend(
            self.accounts()
                .into_iter()
                .map(|(a, l)| Source::Account(a, l)),
        );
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
    /// Lean: `Grant.expires`: the last moment it holds.
    pub expires: Option<u64>,
    /// Lean: `Grant.reach`: the highest level of act it covers. Never amend, whatever is written.
    pub reach: Level,
    /// Lean: `Grant.since`: the revision at which it came to be as it is. Set by `install`.
    pub since: u64,
    /// Lean `Bounds.lean`: `Grant.cap`: the most one act under this grant may amount to.
    pub cap: Option<u64>,
    /// Lean `Bounds.lean`: `Grant.budget`: the most all acts under it may amount to together.
    pub budget: Option<u64>,
}

impl Grant {
    /// Lean: `Grant.covers`.
    pub fn covers(&self, lvl: Level, act: &str) -> bool {
        self.acts.iter().any(|a| a == act) && lvl.rank() <= self.reach.rank()
    }

    /// Does it give this act under this law? The level of the act decides, and a grant never reaches
    /// the amend level.
    pub fn reaches(&self, law: &Law, act: &str) -> bool {
        let level = law.level_of(act);
        level != Level::Amend && self.covers(level, act)
    }

    /// Lean `Bounds.lean`: `Grant.within`: is this amount within the grant's bounds, given
    /// what was spent before?
    pub fn within(&self, amount: u64, spent: u64) -> bool {
        self.cap.is_none_or(|c| amount <= c)
            && self
                .budget
                .is_none_or(|b| spent.checked_add(amount).is_some_and(|t| t <= b))
    }

    /// Lean `Time.lean`: `Grant.live`.
    pub fn live(&self, now: u64) -> bool {
        self.expires.is_none_or(|e| now <= e)
    }
}

/// The acts that change a library itself. A law that does not name one gives it no less than the
/// sensitive level.
pub const STRUCTURAL: [&str; 10] = [
    "endSessions", "keyring", "kind.update", "member.access", "member.add", "member.remove", "namespace.add", "rekey",
    "renew", "vault",
];

/// How a law names an entry of a kind its readers do not have: `kind:` and the kind's name.
pub const LATER_KIND: &str = "kind:";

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
    /// Lean: `Law.revision`: how many times this law has been changed.
    pub revision: u64,
    /// Lean: `Law.amendDelay`: how long a change waits between proposal and effect.
    pub amend_delay: u64,
    /// Lean: `Law.veto`: who may cancel a waiting change, besides those who may amend.
    pub veto: Validator,
    /// Lean `Recovery.lean`: `Law.recovery`: who may replace the law when those who may amend
    /// cannot. `Nobody` is no second door.
    pub recovery: Validator,
    /// Lean: `Law.recoveryDelay`: how long a recovery waits; amend or veto may cancel meanwhile.
    pub recovery_delay: u64,
    /// Whether a key a change brings in must prove it is held before the change counts. The
    /// law in force decides, never the one proposed.
    pub prove_new_keys: bool,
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

    /// Lean: `levelOf`, as `LawFile.parseLaw` builds it: `(levels.lookup act).getD defaultLevel`,
    /// but for the acts of [`Law::unnamed_level`].
    pub fn level_of(&self, act: &str) -> Level {
        self.levels.get(act).copied().unwrap_or_else(|| self.unnamed_level(act))
    }

    /// The level of an act the law does not name. A default for everyday acts is not meant for
    /// those that change the library itself, and what a later version may let someone do
    /// ([`LATER_KIND`]) is for whoever changes the law until the law says otherwise.
    pub fn unnamed_level(&self, act: &str) -> Level {
        if act.starts_with(LATER_KIND) {
            Level::Amend
        } else if self.default_level == Level::Use && STRUCTURAL.contains(&act) {
            Level::Sensitive
        } else {
            self.default_level
        }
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
            revision: 0,
            amend_delay: 0,
            veto: Validator::Nobody,
            recovery: Validator::Nobody,
            recovery_delay: 0,
            prove_new_keys: true,
        }
    }

    /// Lean: `Law.wellStamped`: no grant is stamped later than the law's revision.
    pub fn well_stamped(&self) -> bool {
        self.grants.iter().all(|g| g.since <= self.revision)
    }

    /// Lean: `Law.restamped`: grants of this law, in order, that keep their id across the change
    /// to `new` but become new grants, so links under them end. An act preview does not show it.
    pub fn restamped(&self, new: &Law) -> Vec<String> {
        if !self.can_change() {
            return vec![];
        }
        let installed = self.install(new);
        self.grants
            .iter()
            .filter(|o| {
                installed
                    .grants
                    .iter()
                    .find(|g| g.id == o.id)
                    .is_some_and(|g| g.since != o.since)
            })
            .map(|o| o.id.clone())
            .collect()
    }

    /// Would installing `new` leave every grant and every door as it is? The order of the grants
    /// and the stamps an author wrote say nothing.
    pub fn stays(&self, new: &Law) -> bool {
        let sorted = |mut law: Law| {
            law.revision = self.revision;
            law.grants.sort_by(|a, b| a.id.cmp(&b.id));
            law
        };
        sorted(self.install(new)) == sorted(self.clone())
    }

    /// Is there a revision left to move to? A file holds none past 2^53 - 1, and a law nobody could
    /// read back would be worse than a refusal. Every way to change a law asks this first. An
    /// account starts at revision 0, so only a law written to begin near the end gets there.
    /// Lean: `LawFile.installed`.
    pub fn can_change(&self) -> bool {
        self.revision < crate::file::LARGEST
    }

    /// What is installed when `new` replaces `self`, or why nothing is: a law that no file can hold
    /// could never be read back. Lean: `LawFile.installed`.
    pub fn installed(&self, new: &Law) -> Result<Law, String> {
        if !self.can_change() {
            return Err("this law has its last revision".into());
        }
        let law = self.install(new);
        crate::file::check_law(&law).map_err(|e| e.to_string())?;
        Ok(law)
    }

    /// Lean: `Law.install`: what is installed when `new` replaces `self`. The next revision,
    /// and every grant stamped: one exactly as it was keeps its `since`, any other is new as of
    /// this revision. The author's own `revision` and `since` are ignored.
    ///
    /// Whoever changes a world uses [`Law::installed`].
    pub fn install(&self, new: &Law) -> Law {
        let r = self.revision + 1;
        let grants = new
            .grants
            .iter()
            .map(|g| match self.grants.iter().find(|o| o.id == g.id) {
                Some(o)
                    if Grant {
                        since: o.since,
                        ..g.clone()
                    } == *o =>
                {
                    o.clone()
                }
                _ => Grant {
                    since: r,
                    ..g.clone()
                },
            })
            .collect();
        Law {
            revision: r,
            grants,
            ..new.clone()
        }
    }

    /// Lean `Time.lean`: `Law.at`: the grants still alive at `now`.
    pub fn at(&self, now: u64) -> Law {
        Law {
            grants: self
                .grants
                .iter()
                .filter(|g| g.live(now))
                .cloned()
                .collect(),
            ..self.clone()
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

    /// Lean `Time.lean`: `World.at`.
    pub fn at(&self, now: u64) -> World {
        World {
            accounts: self
                .accounts
                .iter()
                .map(|(a, l)| (a.clone(), l.at(now)))
                .collect(),
        }
    }

    /// Lean `Evidence.lean`: `restrict`: only the accounts a statement vouches for.
    pub fn restrict(&self, seen: &[(AccountId, u64)]) -> World {
        World {
            accounts: self
                .accounts
                .iter()
                .filter(|(a, _)| seen.iter().any(|(s, _)| s == *a))
                .map(|(a, l)| (a.clone(), l.clone()))
                .collect(),
        }
    }

    /// Lean `Evidence.lean`: `fresh`: every account seen is still at the revision seen.
    /// The list must be in strictly rising order of account id, each account once
    /// (`seenOrdered`), so the same statement is always the same bytes.
    /// Lean `Evidence.lean`: `known`: in rising order, and every account listed exists.
    pub fn known(&self, seen: &[(AccountId, u64)]) -> bool {
        seen.windows(2).all(|p| p[0].0 < p[1].0) && seen.iter().all(|(a, _)| self.law(a).is_some())
    }

    /// Lean: `everyday`: is this act at the use level under the target's law in force? An
    /// everyday act is judged under the laws in force when it is recorded, whatever revisions
    /// it cites: revocation wins, unrelated changes stale nothing.
    pub fn everyday(&self, target: &str, act: &str) -> bool {
        self.law(target)
            .is_some_and(|l| l.level_of(act) == Level::Use)
    }

    pub fn fresh(&self, seen: &[(AccountId, u64)]) -> bool {
        seen.windows(2).all(|p| p[0].0 < p[1].0)
            && seen
                .iter()
                .all(|(a, r)| self.law(a).is_some_and(|l| l.revision == *r))
    }
}

/// "Who is speaking?" Lean: `speaks`, answered exactly (Lean `Proofs/Exact.lean`: allowed iff a
/// finite derivation exists). There is no depth to tune, so every implementation agrees.
pub fn speaks(w: &World, keys: &[KeyId], v: &Validator) -> bool {
    if v.has_account() {
        crate::exact::Speakers::compute(w, keys).speaks(keys, v)
    } else {
        v.speaks_with(keys, &|_, _| false)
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
///
/// A grant never reaches the amend level: an amend-level act is decided by the law's amend
/// validator alone, exactly as the amendment itself is (Lean `amend_agrees_with_permits`).
pub fn permits_because(w: &World, keys: &[KeyId], target: &str, act: &str) -> Option<Because> {
    let law = w.law(target).filter(|_| nameable(act))?;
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
        .position(|g| g.covers(lvl, act) && s.speaks(keys, &g.holder))
        .map(Because::Grant)
}

/// Could a law name this act? One whose name needs an escape can stand in no law file, so nobody may
/// do it. Lean: `LawFile.asIs`.
pub fn nameable(act: &str) -> bool {
    crate::file::written_as_is(act)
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
    /// the `since` of that grant when the link was made
    pub since: u64,
    /// may the receiver hand part of it on again? (chains, Lean `Time.lean`)
    pub pass_on: bool,
    /// the last moment it holds
    pub expires: Option<u64>,
}

impl Link {
    pub fn live(&self, now: u64) -> bool {
        self.expires.is_none_or(|e| now <= e)
    }
}

/// An act done through a link. Lean: `permitsVia`. Counts only against the one grant of the one
/// account the link names, and never for an act at the amend level.
pub fn permits_via(w: &World, keys: &[KeyId], link: &Link, target: &str, act: &str) -> bool {
    let Some(law) = w.law(target).filter(|_| nameable(act)) else {
        return false;
    };
    let lvl = law.level_of(act);
    keys.contains(&link.to)
        && link.target == target
        && lvl != Level::Amend
        && link.acts.iter().any(|a| a == act)
        && law.grants.iter().any(|g| {
            g.id == link.grant
                && g.since == link.since
                && g.pass_on
                && g.covers(lvl, act)
                && speaks(w, &link.issuer, &g.holder)
        })
}

/// Why an amendment was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoSuchAccount(AccountId),
    /// the keys do not speak at the amend level of the law in force; this is what it asks for
    NotAtAmendLevel(Validator),
    /// it has the last revision a file can hold, so nothing changes it any more
    LastRevision,
    /// no law file could hold the new law, so nobody could read it back; this is why
    Unreadable(String),
}

/// Change a law. Lean: `amend`. Happens only if the keys speak at the amend level of the law in
/// force now. The new law may be anything at all.
pub fn amend_checked(
    w: &World,
    keys: &[KeyId],
    target: &str,
    new_law: Law,
) -> Result<World, Refusal> {
    let law = w
        .law(target)
        .ok_or_else(|| Refusal::NoSuchAccount(target.to_owned()))?;
    if !speaks(w, keys, &law.amend) {
        return Err(Refusal::NotAtAmendLevel(law.amend.clone()));
    }
    if !law.can_change() {
        return Err(Refusal::LastRevision);
    }
    let installed = law.installed(&new_law).map_err(Refusal::Unreadable)?;
    let mut next = w.clone();
    next.accounts.insert(target.to_owned(), installed);
    Ok(next)
}

/// Lean: `amend` (the bare transition), as an option. Callers usually want `amend_now`, which
/// also honours a delay.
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
    Rule(RuleUse),
    Account(AccountId, Level),
}

/// Why an arrow exists. Lean `Graph.lean`: `Reason`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    Level(Level),
    Grant {
        acts: Vec<Act>,
        pass_on: bool,
    },
    /// the law's recovery validator (`Recovery.lean`)
    Recovery,
    /// the law's veto validator (`Guards.lean`): it can cancel what is waiting
    Veto,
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
            out.push(Edge {
                source: s,
                target: target.to_owned(),
                reason: Reason::Level(lvl),
            });
        }
    }
    for g in &law.grants {
        for s in g.holder.sources() {
            out.push(Edge {
                source: s,
                target: target.to_owned(),
                reason: Reason::Grant {
                    acts: g.acts.clone(),
                    pass_on: g.pass_on,
                },
            });
        }
    }
    for s in law.recovery.sources() {
        out.push(Edge {
            source: s,
            target: target.to_owned(),
            reason: Reason::Recovery,
        });
    }
    for s in law.veto.sources() {
        out.push(Edge {
            source: s,
            target: target.to_owned(),
            reason: Reason::Veto,
        });
    }
    out
}

/// The graph over the accounts listed. Lean `Graph.lean`: `graph`.
pub fn graph(w: &World, accounts: &[AccountId]) -> Vec<Edge> {
    accounts.iter().flat_map(|a| edges_into(w, a)).collect()
}

/// An act done through a chain of links. Lean `Time.lean`: `chainOk` and `permitsChain`.
pub fn chain_ok(now: u64, keys: &[KeyId], act: &str, chain: &[Link]) -> bool {
    match chain {
        [] => false,
        [l] => keys.contains(&l.to) && l.acts.iter().any(|a| a == act) && l.live(now),
        [l, next, ..] => {
            l.pass_on
                && l.acts.iter().any(|a| a == act)
                && l.live(now)
                && next.issuer.contains(&l.to)
                && next.target == l.target
                && next.grant == l.grant
                && next.since == l.since
                && chain_ok(now, keys, act, &chain[1..])
        }
    }
}

pub fn permits_chain(
    w: &World,
    now: u64,
    keys: &[KeyId],
    chain: &[Link],
    target: &str,
    act: &str,
) -> bool {
    match chain.first() {
        None => false,
        Some(first) => {
            chain_ok(now, keys, act, chain)
                && permits_via(
                    &w.at(now),
                    std::slice::from_ref(&first.to),
                    first,
                    target,
                    act,
                )
        }
    }
}

/// "Is it allowed, now?" Lean `Time.lean`: `permitsAt`.
pub fn permits_at(w: &World, now: u64, keys: &[KeyId], target: &str, act: &str) -> bool {
    permits(&w.at(now), keys, target, act)
}

/// A proposed change of law, waiting. Lean `Guards.lean`: `Proposal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub target: AccountId,
    pub new_law: Law,
    pub keys: Vec<KeyId>,
    pub made_at: u64,
    pub revision: u64,
}

/// Lean `Guards.lean`: `propose`. Only those who may amend can.
pub fn propose(
    w: &World,
    now: u64,
    keys: &[KeyId],
    target: &str,
    new_law: Law,
) -> Option<Proposal> {
    let law = w.law(target)?;
    speaks(w, keys, &law.amend).then(|| Proposal {
        target: target.to_owned(),
        new_law,
        keys: keys.to_vec(),
        made_at: now,
        revision: law.revision,
    })
}

/// Lean `Guards.lean`: `enact`. The delay has passed, the law has not moved, and the proposers
/// can still amend.
pub fn enact(w: &World, now: u64, p: &Proposal) -> Option<World> {
    let law = w.law(&p.target)?;
    if law.revision == p.revision && p.made_at.saturating_add(law.amend_delay) <= now {
        amend(w, &p.keys, &p.target, p.new_law.clone())
    } else {
        None
    }
}

/// Lean `Guards.lean`: `cancel`: the law moves to its next revision unchanged, so everything
/// proposed against the old one is dead.
pub fn cancel(w: &World, keys: &[KeyId], target: &str) -> Option<World> {
    let law = w.law(target)?;
    if law.can_change() && (speaks(w, keys, &law.amend) || speaks(w, keys, &law.veto)) {
        let mut next = w.clone();
        next.accounts.insert(
            target.to_owned(),
            Law {
                revision: law.revision + 1,
                ..law.clone()
            },
        );
        Some(next)
    } else {
        None
    }
}

/// Lean `Guards.lean`: `amendNow`: propose and enact in the same moment. Works exactly when the
/// keys may amend and the law asks for no delay. This is what "amend" means to a caller.
pub fn amend_now(w: &World, now: u64, keys: &[KeyId], target: &str, new_law: Law) -> Option<World> {
    enact(w, now, &propose(w, now, keys, target, new_law)?)
}

/// What a statement asks for. Lean `Evidence.lean`: `What`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    Act(Act),
    /// an amendment to the law with this digest, and no other
    Amend(String),
}

/// What a key signs. Lean `Evidence.lean`: `Statement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub domain: String,
    pub target: AccountId,
    pub what: What,
    /// every account relied on, with the revision of its law
    pub seen: Vec<(AccountId, u64)>,
}

/// One key's signature over one statement (the signature itself is checked before this).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub key: KeyId,
    pub statement: Statement,
}

/// Lean: `keysFor`: the keys that signed exactly this statement.
pub fn keys_for(ev: &[Signed], s: &Statement) -> Vec<KeyId> {
    ev.iter()
        .filter(|e| e.statement == *s)
        .map(|e| e.key.clone())
        .collect()
}

/// Lean: `permitsStatement`.
pub fn permits_statement(w: &World, now: u64, domain: &str, ev: &[Signed], s: &Statement) -> bool {
    let What::Act(act) = &s.what else {
        return false;
    };
    if !nameable(act)
        || s.domain != domain
        || !(w.fresh(&s.seen) || (w.known(&s.seen) && w.everyday(&s.target, act)))
        || !s.seen.iter().any(|(id, _)| id == &s.target)
    {
        return false;
    }
    let Some(law) = w.law(&s.target) else {
        return false;
    };
    let keys = keys_for(ev, s);
    let level = law.level_of(act);
    // These are the same validators permits_at considers after expiring grants.
    // A reference to another account needs the full restricted world and fixed point.
    let mut validators = std::iter::once(law.validator(level)).chain(
        law.grants
            .iter()
            .filter(|g| level != Level::Amend && g.live(now) && g.covers(level, act))
            .map(|g| &g.holder),
    );
    if validators.clone().any(Validator::has_account) {
        permits_at(&w.restrict(&s.seen), now, &keys, &s.target, act)
    } else {
        validators.any(|v| v.speaks_with(&keys, &|_, _| false))
    }
}

/// Lean: `amendStatement` for a change made at once (no wait): the same as
/// `amend_statement_at` with the proposal recorded now.
pub fn amend_statement(
    w: &World,
    domain: &str,
    ev: &[Signed],
    s: &Statement,
    new_law: &Law,
    digest: &str,
) -> Option<World> {
    amend_statement_at(w, 0, 0, domain, ev, s, new_law, digest)
}

/// Lean: `amendStatement`. The statement must name this exact law by digest, list the target at
/// its current revision, and nothing it saw may have moved; a law with a delay takes effect only
/// once `made_at + amendDelay <= now`, where `made_at` is when the place recorded the proposal.
#[allow(clippy::too_many_arguments)]
pub fn amend_statement_at(
    w: &World,
    now: u64,
    made_at: u64,
    domain: &str,
    ev: &[Signed],
    s: &Statement,
    new_law: &Law,
    digest: &str,
) -> Option<World> {
    let law = w.law(&s.target)?;
    let ok = law.can_change()
        && made_at.saturating_add(law.amend_delay) <= now
        && s.domain == domain
        && w.fresh(&s.seen)
        && s.seen.contains(&(s.target.clone(), law.revision))
        && s.what == What::Amend(digest.to_owned())
        && speaks(&w.restrict(&s.seen), &keys_for(ev, s), &law.amend);
    if !ok {
        return None;
    }
    let mut next = w.clone();
    next.accounts
        .insert(s.target.clone(), law.installed(new_law).ok()?);
    Some(next)
}

/// Why one part of a law exists, with the whole validator it asks for. Lean `Tools`:
/// `requirements` (each level, then each grant), the tree the graph is a projection of.
pub fn requirements(w: &World, target: &str) -> Vec<(Reason, Validator)> {
    let Some(law) = w.law(target) else {
        return vec![];
    };
    let mut out: Vec<(Reason, Validator)> = Level::ALL
        .iter()
        .map(|l| (Reason::Level(*l), law.validator(*l).clone()))
        .collect();
    for g in &law.grants {
        out.push((
            Reason::Grant {
                acts: g.acts.clone(),
                pass_on: g.pass_on,
            },
            g.holder.clone(),
        ));
    }
    out.push((Reason::Recovery, law.recovery.clone()));
    out.push((Reason::Veto, law.veto.clone()));
    out
}

/// Something about a law an owner may want to know. Not a refusal: every law is legal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// a grant held by a bare key: if the key is lost, only a change of law replaces it
    GrantToBareKey { grant: String, key: KeyId },
    /// nobody can ever change this law
    LawFrozen,
    /// anyone can change this law
    LawOpen,
    /// the law names an account this world does not hold
    NamesMissingAccount(AccountId),
    /// anyone at all, holding nothing, can cancel what is waiting
    VetoOpen,
    /// no key named anywhere in this world can change this law, by amendment or by recovery
    LockedOut,
    /// the world's keys can change this law only when a rule says yes: if it says no, or nobody
    /// can run it, nobody can
    ChangeWaitsOnRule,
}

/// Lean `Tools`: `warnings`, in the model's order (validators written as the model spells them).
pub fn warnings(w: &World, target: &str) -> Vec<Warning> {
    let Some(law) = w.law(target) else {
        return vec![];
    };
    let mut out = vec![];
    for g in &law.grants {
        for key in g.holder.keys() {
            out.push(Warning::GrantToBareKey {
                grant: g.id.clone(),
                key,
            });
        }
    }
    if law.amend.closed() {
        out.push(Warning::LawFrozen);
    }
    if law.amend.open() {
        out.push(Warning::LawOpen);
    }
    let mut named: Vec<AccountId> = vec![];
    for (_, v) in requirements(w, target) {
        for (a, _) in v.accounts() {
            if !named.contains(&a) {
                named.push(a);
            }
        }
    }
    for a in named {
        if w.law(&a).is_none() {
            out.push(Warning::NamesMissingAccount(a));
        }
    }
    if law.veto.open() {
        out.push(Warning::VetoOpen);
    }
    if locked_out(w, target) {
        out.push(Warning::LockedOut);
    } else if out_of_reach(w, target, Validator::keys) {
        out.push(Warning::ChangeWaitsOnRule);
    }
    out
}

impl Law {
    /// Every validator of this law: its five doors, then the holder of each grant.
    pub fn validators(&self) -> impl Iterator<Item = &Validator> {
        let doors = [
            &self.use_,
            &self.sensitive,
            &self.amend,
            &self.recovery,
            &self.veto,
        ];
        doors
            .into_iter()
            .chain(self.grants.iter().map(|g| &g.holder))
    }

    /// Every rule this law names, each use once. Whoever judges by this law has to run them.
    pub fn rules(&self) -> Vec<RuleUse> {
        let mut out: Vec<RuleUse> = vec![];
        for r in self.validators().flat_map(Validator::rules) {
            if !out.contains(&r) {
                out.push(r);
            }
        }
        out
    }
}

/// Every key a law names, anywhere in it. Lean `Recovery.lean`: `Law.keys`, without its rules.
pub fn law_keys(l: &Law) -> Vec<KeyId> {
    l.validators().flat_map(Validator::keys).collect()
}

/// Do all of these voices, from every law in the world and held together, still neither amend
/// this law nor recover it?
fn out_of_reach(w: &World, target: &str, voices: fn(&Validator) -> Vec<KeyId>) -> bool {
    let Some(law) = w.law(target) else {
        return false;
    };
    let mut all: Vec<KeyId> = w
        .accounts
        .values()
        .flat_map(Law::validators)
        .flat_map(voices)
        .collect();
    all.sort();
    all.dedup();
    let s = crate::exact::Speakers::compute(w, &all);
    !s.speaks(&all, &law.amend) && !s.speaks(&all, &law.recovery)
}

/// Lean `Recovery.lean`: `lockedOut`: all the keys named in the whole world, held together and
/// with every rule saying yes, can neither amend this law nor recover it. Legal; a drafting tool
/// says so before adoption.
pub fn locked_out(w: &World, target: &str) -> bool {
    out_of_reach(w, target, Validator::voices)
}

/// Lean `Recovery.lean`: `proposeRecovery`. Only those the law names for recovery can.
pub fn propose_recovery(
    w: &World,
    now: u64,
    keys: &[KeyId],
    target: &str,
    new_law: Law,
) -> Option<Proposal> {
    let law = w.law(target)?;
    speaks(w, keys, &law.recovery).then(|| Proposal {
        target: target.to_owned(),
        new_law,
        keys: keys.to_vec(),
        made_at: now,
        revision: law.revision,
    })
}

/// Lean `Recovery.lean`: `recover`: the recovery delay has passed, the law has not moved, and the
/// proposers still speak for recovery. Installs like an amendment; `cancel` kills it.
pub fn recover(w: &World, now: u64, p: &Proposal) -> Option<World> {
    let law = w.law(&p.target)?;
    if law.can_change()
        && law.revision == p.revision
        && p.made_at
            .checked_add(law.recovery_delay)
            .is_some_and(|t| t <= now)
        && speaks(w, &p.keys, &law.recovery)
    {
        let mut next = w.clone();
        next.accounts
            .insert(p.target.clone(), law.installed(&p.new_law).ok()?);
        Some(next)
    } else {
        None
    }
}

/// Lean `Tools`: `previewAll`: for every account in either world, what these keys newly may and
/// may not do. Accounts with no change are left out.
pub fn preview_all(
    before: &World,
    after: &World,
    keys: &[KeyId],
    acts: &[Act],
) -> Vec<(AccountId, Vec<Act>, Vec<Act>)> {
    let mut names: Vec<AccountId> = before.accounts.keys().cloned().collect();
    for a in after.accounts.keys() {
        if !names.contains(a) {
            names.push(a.clone());
        }
    }
    names
        .into_iter()
        .map(|a| {
            let al = newly_allowed(before, after, keys, &a, acts);
            let re = newly_refused(before, after, keys, &a, acts);
            (a, al, re)
        })
        .filter(|(_, al, re)| !al.is_empty() || !re.is_empty())
        .collect()
}

// ---- Lean `Bounds.lean`: how much, not only whether ----

/// What has been spent so far under each grant, by its id and `since`. Lean: `Ledger`. A grant
/// edited or issued again is a new grant with a fresh count.
pub type Ledger = BTreeMap<(String, u64), u64>;

/// Lean: `payingGrant`: the first grant in the law that covers the act, is held by these keys
/// and has room for the amount. Never for an act at the amend level.
pub fn paying_grant(
    w: &World,
    now: u64,
    keys: &[KeyId],
    target: &str,
    act: &str,
    amount: u64,
    spent: &Ledger,
) -> Option<Grant> {
    let live = w.at(now);
    let law = live.law(target).filter(|_| nameable(act))?;
    let lvl = law.level_of(act);
    if lvl == Level::Amend {
        return None;
    }
    law.grants
        .iter()
        .find(|g| {
            g.covers(lvl, act)
                && g.within(
                    amount,
                    spent.get(&(g.id.clone(), g.since)).copied().unwrap_or(0),
                )
                && speaks(&live, keys, &g.holder)
        })
        .cloned()
}

/// Lean: `permitsAmount`: allowed, now, for this amount? Yes if the keys speak for the account at
/// the act's level (not bounded by its grants), or hold a grant with room for it.
pub fn permits_amount(
    w: &World,
    now: u64,
    keys: &[KeyId],
    target: &str,
    act: &str,
    amount: u64,
    spent: &Ledger,
) -> bool {
    let live = w.at(now);
    let Some(law) = live.law(target).filter(|_| nameable(act)) else {
        return false;
    };
    speaks(&live, keys, law.validator(law.level_of(act)))
        || paying_grant(w, now, keys, target, act, amount, spent).is_some()
}

/// Lean: `Ledger.spend`: the ledger after an act of this amount under this grant.
pub fn spend(spent: &mut Ledger, id: &str, since: u64, amount: u64) {
    let n = spent.entry((id.to_owned(), since)).or_insert(0);
    *n = n.saturating_add(amount);
}

// ---- Lean `Layers.lean`: laws on laws ----

/// A law with gaps: a charter, a product's law, or an account's own layer. Lean: `Layer`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layer {
    pub use_: Option<Validator>,
    pub sensitive: Option<Validator>,
    pub amend: Option<Validator>,
    pub veto: Option<Validator>,
    pub recovery: Option<Validator>,
    pub amend_delay: Option<u64>,
    pub recovery_delay: Option<u64>,
    pub default_level: Option<Level>,
    pub levels: BTreeMap<Act, Level>,
    pub grants: Vec<Grant>,
    pub prove_new_keys: Option<bool>,
    /// ids of grants from farther layers that this layer removes
    pub drop: Vec<String>,
}

/// Lean: `layeredGrants`: nearest first; a farther grant survives unless a nearer layer grants
/// the same id (replacing it) or drops it.
pub fn layered_grants(layers: &[Layer]) -> Vec<Grant> {
    match layers {
        [] => vec![],
        [l, rest @ ..] => {
            let mut out = l.grants.clone();
            out.extend(
                layered_grants(rest)
                    .into_iter()
                    .filter(|g| !l.grants.iter().any(|h| h.id == g.id) && !l.drop.contains(&g.id)),
            );
            out
        }
    }
}

/// Lean: `resolve`: fold layers, nearest first, into one ordinary law at revision 0, or nothing
/// when no layer says who may use, do sensitive things, amend, or what an unlisted act costs.
pub fn resolve(layers: &[Layer]) -> Option<Law> {
    fn first<T: Clone>(layers: &[Layer], f: impl Fn(&Layer) -> &Option<T>) -> Option<T> {
        layers.iter().find_map(|l| f(l).clone())
    }
    let mut levels = BTreeMap::new();
    for l in layers.iter().rev() {
        for (a, lvl) in &l.levels {
            levels.insert(a.clone(), *lvl);
        }
    }
    Some(Law {
        use_: first(layers, |l| &l.use_)?,
        sensitive: first(layers, |l| &l.sensitive)?,
        amend: first(layers, |l| &l.amend)?,
        default_level: first(layers, |l| &l.default_level)?,
        levels,
        grants: layered_grants(layers)
            .into_iter()
            .map(|g| Grant { since: 0, ..g })
            .collect(),
        revision: 0,
        amend_delay: first(layers, |l| &l.amend_delay).unwrap_or(0),
        veto: first(layers, |l| &l.veto).unwrap_or(Validator::Nobody),
        recovery: first(layers, |l| &l.recovery).unwrap_or(Validator::Nobody),
        recovery_delay: first(layers, |l| &l.recovery_delay).unwrap_or(0),
        prove_new_keys: first(layers, |l| &l.prove_new_keys).unwrap_or(true),
    })
}
