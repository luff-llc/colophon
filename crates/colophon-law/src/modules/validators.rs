//! Validators: who may speak for the account. Devices, passkeys and security keys.
//!
//! No key is the account. Each of these acts adds or removes a way to prove a speaker, and the
//! account stays the same account with the same state. Removing a key protects what comes
//! after; it cannot take back what was already read.

use super::approvers::HANDING;
use super::{names, or, put_grant, refuse, without, Refused};
use crate::model::{Grant, Law, Level, Validator};
use crate::rules::RULE_PREFIX;

/// What the id of the grant that leaves housekeeping to one owner alone starts with.
pub const UPKEEP: &str = "owners.upkeep:";

/// What each owner may still do alone when the owners decide together: seal what the law
/// already lets someone read, change the lock after a key left, give a key of the law its own
/// way in, and take access away from a member. None of these lets anyone in.
pub const UPKEEP_ACTS: [&str; 5] = ["rekey", "vault", "keyring", "member.remove", "endSessions"];

/// What a device may do once it is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Everyday acts only: it reads and writes records, and cannot change the rules.
    Use,
    /// Everyday and sensitive acts: it can also let others in, and cannot change the rules.
    Approve,
    /// Every level: it can also let others in and change the rules.
    Owner,
}

impl Standing {
    /// The levels it speaks at.
    pub fn levels(self) -> &'static [Level] {
        match self {
            Standing::Use => &[Level::Use],
            Standing::Approve => &[Level::Use, Level::Sensitive],
            Standing::Owner => &Level::ALL,
        }
    }
}

pub(crate) fn key(id: &str) -> Result<Validator, Refused> {
    if id.is_empty() {
        return refuse("a key needs an id");
    }
    if id.starts_with(RULE_PREFIX) {
        return refuse("a key may not be named like a rule");
    }
    Ok(Validator::Key(id.to_owned()))
}

fn add(law: &Law, id: &str, levels: &[Level]) -> Result<Law, Refused> {
    let k = key(id)?;
    let mut next = law.clone();
    for level in levels {
        let slot = match level {
            Level::Use => &mut next.use_,
            Level::Sensitive => &mut next.sensitive,
            Level::Amend => &mut next.amend,
        };
        if together(slot) {
            return refuse(
                "this library's owners decide together, so a new key can't stand alone: say whose \
                 it is with \"beside\", or add another owner with owner.add",
            );
        }
        *slot = or(slot, k.clone());
    }
    if next == *law {
        return refuse("that key is already in");
    }
    Ok(next)
}

/// `device.add`: let a device's key in.
pub fn device_add(law: &Law, id: &str, standing: Standing) -> Result<Law, Refused> {
    add(law, id, standing.levels())
}

/// `passkey.add`: a passkey may approve sensitive acts and change the rules. It is not an
/// everyday key: nothing asks for it on an ordinary read or write.
pub fn passkey_add(law: &Law, id: &str) -> Result<Law, Refused> {
    add(law, id, &[Level::Sensitive, Level::Amend])
}

/// `securityKey.add`: the same standing as a passkey, held on hardware.
pub fn security_key_add(law: &Law, id: &str) -> Result<Law, Refused> {
    add(law, id, &[Level::Sensitive, Level::Amend])
}

/// Does anything here take more than one voice?
pub fn together(v: &Validator) -> bool {
    match v {
        Validator::Both(..) => true,
        Validator::Either(a, b) => together(a) || together(b),
        Validator::AtLeast(k, vs) => *k > 1 || vs.iter().any(together),
        _ => false,
    }
}

/// `v` with `other` able to stand in for `who`, wherever `who` speaks.
fn stand_in(v: &Validator, who: &Validator, other: &Validator) -> Validator {
    match v {
        _ if v == who => Validator::AtLeast(1, vec![who.clone(), other.clone()]),
        Validator::AtLeast(1, vs) if vs.contains(who) => or(v, other.clone()),
        Validator::Both(a, b) => {
            Validator::both(stand_in(a, who, other), stand_in(b, who, other))
        }
        Validator::Either(a, b) => {
            Validator::either(stand_in(a, who, other), stand_in(b, who, other))
        }
        Validator::AtLeast(k, vs) => {
            Validator::AtLeast(*k, vs.iter().map(|x| stand_in(x, who, other)).collect())
        }
        other => other.clone(),
    }
}

/// `beside`: another key of an owner who is in already. It speaks where that owner's key does,
/// at `levels`, and never adds a voice: in a library whose owners decide together, the two keys
/// of one owner are still one owner.
pub fn key_beside(law: &Law, id: &str, who: &str, levels: &[Level]) -> Result<Law, Refused> {
    let (k, who) = (key(id)?, key(who)?);
    if crate::model::law_keys(law).iter().any(|named| named == id) {
        return refuse("that key is already in");
    }
    if !names(&law.amend, &who) {
        return refuse("\"beside\" names a key that may change the rules");
    }
    let mut next = law.clone();
    for level in levels {
        let slot = match level {
            Level::Use => &mut next.use_,
            Level::Sensitive => &mut next.sensitive,
            Level::Amend => &mut next.amend,
        };
        *slot = stand_in(slot, &who, &k);
    }
    if levels.contains(&Level::Amend) {
        next.veto = stand_in(&next.veto, &who, &k);
        for g in next.grants.iter_mut().filter(|g| upkeep(g)) {
            g.holder = stand_in(&g.holder, &who, &k);
        }
    }
    Ok(next)
}

/// `owner.add`: another person's key joins the owners, and from then on they decide together.
/// Each still reads, and keeps house alone ([`UPKEEP_ACTS`]); letting anyone in, ending
/// or widening access and changing the rules take every owner.
pub fn owner_add(law: &Law, id: &str) -> Result<Law, Refused> {
    let k = key(id)?;
    if law.amend.closed() {
        return refuse("nobody can change this law, so no owner can join");
    }
    // One key on two sides would be every owner by itself.
    if crate::model::law_keys(law).iter().any(|named| named == id) {
        return refuse(
            "that key has a place in this library already: another owner needs a key of their own",
        );
    }
    let owners: Vec<Validator> = law.amend.keys().into_iter().map(Validator::Key).collect();
    // An older grant would let one owner go on letting people in alone.
    if let Some(g) = law.grants.iter().find(|g| {
        g.acts.iter().any(|a| HANDING.contains(&a.as_str()))
            && owners.iter().any(|o| names(&g.holder, o))
    }) {
        return refuse(format!(
            "the grant {} lets one owner let others in alone: remove it first",
            g.id
        ));
    }
    let mut next = law.clone();
    next.use_ = or(&law.use_, k.clone());
    next.sensitive = match &law.sensitive {
        Validator::Nobody => Validator::Nobody,
        v => Validator::both(v.clone(), k.clone()),
    };
    next.amend = Validator::both(law.amend.clone(), k.clone());
    // Any owner calls off a change that waits, so no recovery key replaces the owners unseen.
    next.veto = owners
        .iter()
        .cloned()
        .fold(or(&law.veto, k.clone()), |all, one| or(&all, one));
    // An act the law does not name is an amendment, which no grant reaches. One somebody
    // keeps for its amenders on purpose stays theirs.
    if next.default_level != Level::Use {
        for act in UPKEEP_ACTS {
            next.levels.entry(act.to_owned()).or_insert(Level::Sensitive);
        }
    }
    // A grant for each owner, so one who gives theirs up takes nothing from another.
    if !law.grants.iter().any(upkeep) {
        let all = owners
            .iter()
            .cloned()
            .fold(Validator::Nobody, |all, one| or(&all, one));
        if let Some(first) = law.amend.keys().first() {
            put_upkeep(&mut next, first, all);
        }
    }
    put_upkeep(&mut next, id, k);
    Ok(next)
}

fn upkeep(g: &Grant) -> bool {
    g.id.starts_with(UPKEEP)
}

fn put_upkeep(law: &mut Law, id: &str, holder: Validator) {
    put_grant(
        law,
        Grant {
            id: format!("{UPKEEP}{id}"),
            holder,
            acts: UPKEEP_ACTS.iter().map(|a| (*a).to_owned()).collect(),
            pass_on: false,
            expires: None,
            reach: Level::Sensitive,
            since: 0,
            cap: None,
            budget: None,
        },
    );
}

/// `v` without one owner's voice: whoever decided with them decides without them.
fn quiet(v: &Validator, gone: &Validator) -> Validator {
    if !names(v, gone) {
        return v.clone();
    }
    match v {
        _ if v == gone => Validator::Nobody,
        Validator::Both(a, b) => match (quiet(a, gone), quiet(b, gone)) {
            (Validator::Nobody, x) | (x, Validator::Nobody) => x,
            (a, b) => Validator::both(a, b),
        },
        v => without(v, gone),
    }
}

/// `owner.remove`: an owner's key goes, and if it was their last the others decide without
/// them. The change itself still takes every owner, the one who leaves included.
pub fn owner_remove(law: &Law, id: &str) -> Result<Law, Refused> {
    let k = key(id)?;
    if !names(&law.amend, &k) {
        return refuse("that key is not an owner");
    }
    let mut kept = law.clone();
    kept.use_ = quiet(&law.use_, &k);
    kept.sensitive = quiet(&law.sensitive, &k);
    kept.amend = quiet(&law.amend, &k);
    if kept.amend.closed() {
        return refuse("that is the only owner's key: add another first");
    }
    if !crate::model::law_keys(&kept).iter().any(|named| named == id) {
        return Ok(kept);
    }
    key_remove(&kept, id)
}

/// `device.remove` and `key.remove`: take a key out everywhere it speaks: every level, veto,
/// recovery, and every grant it holds. A grant left with nobody to hold it is dropped. If no
/// key could then change the rules, the law is still built: `model::warnings` says `LawFrozen`,
/// and the core signs no such act.
pub fn key_remove(law: &Law, id: &str) -> Result<Law, Refused> {
    let k = key(id)?;
    let named = [
        &law.use_,
        &law.sensitive,
        &law.amend,
        &law.veto,
        &law.recovery,
    ]
    .into_iter()
    .any(|v| names(v, &k))
        || law.grants.iter().any(|g| names(&g.holder, &k));
    if !named {
        return refuse("that key is not in this law");
    }
    let mut next = law.clone();
    next.use_ = without(&law.use_, &k);
    next.sensitive = without(&law.sensitive, &k);
    next.amend = without(&law.amend, &k);
    next.veto = without(&law.veto, &k);
    next.recovery = without(&law.recovery, &k);
    next.grants.retain_mut(|g| {
        if !names(&g.holder, &k) {
            return true;
        }
        g.holder = without(&g.holder, &k);
        g.holder != Validator::Nobody || g.acts.is_empty()
    });
    Ok(next)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::model::speaks;

    fn can(law: &Law, keys: &[&str], v: &Validator) -> bool {
        let keys: Vec<String> = keys.iter().map(|k| (*k).to_owned()).collect();
        let _ = law;
        speaks(&crate::model::World::default(), &keys, v)
    }

    #[test]
    fn removing_a_key_leaves_every_grant_it_does_not_hold_as_it_was() {
        let grant = |id: &str, holder| crate::model::Grant {
            id: id.into(),
            holder,
            acts: vec!["pay".into()],
            pass_on: true,
            expires: None,
            reach: crate::model::Level::Use,
            since: 0,
            cap: Some(10),
            budget: Some(10),
        };
        let phone = || Validator::Key("phone".into());
        let mut law = Law::single(Validator::Key("owner".into()));
        law.use_ = Validator::Key("retired".into());
        law.grants = vec![
            // each written in a way that says the same more shortly
            grant("one", Validator::AtLeast(1, vec![phone()])),
            grant("deep", Validator::Both(Box::new(Validator::AtLeast(1, vec![phone()])), Box::new(Validator::Anyone))),
            grant("shut", Validator::Nobody),
            grant("both", Validator::AtLeast(1, vec![Validator::Key("retired".into()), phone()])),
        ];
        let next = law.install(&key_remove(&law, "retired").unwrap());
        assert_eq!(next.grants[..3], law.grants[..3]);
        assert_eq!(next.grants[3].since, 1);
        assert_eq!(next.grants[3].holder, phone());
    }

    #[test]
    fn owners_decide_together_however_many_keys_each_has() {
        // As a library founds it: "1 of" its one key.
        let one = Law::single(Validator::AtLeast(1, vec![Validator::Key("a".into())]));
        let two = owner_add(&one, "b").unwrap();
        for v in [&two.sensitive, &two.amend] {
            assert!(can(&two, &["a", "b"], v));
            assert!(!can(&two, &["a"], v) && !can(&two, &["b"], v));
        }
        assert!(can(&two, &["b"], &two.use_));
        // Either calls off a waiting change, and each keeps house by a grant of their own.
        assert!(can(&two, &["a"], &two.veto) && can(&two, &["b"], &two.veto));
        assert_eq!(
            two.grants
                .iter()
                .filter(|g| upkeep(g) && !g.pass_on)
                .count(),
            2
        );
        // Nobody sits on two sides, not even a key that so far only recovers the library.
        let mut spare = one.clone();
        spare.recovery = Validator::Key("r".into());
        assert!(owner_add(&spare, "r").is_err() && owner_add(&two, "b").is_err());
        assert!(key_beside(&two, "b", "a", &Level::ALL).is_err());
        // An old grant that lets one owner let others in alone has to go first.
        let mut old = one.clone();
        old.grants.push(Grant {
            id: "old".into(),
            holder: Validator::Key("a".into()),
            acts: vec!["member.add".into()],
            pass_on: true,
            expires: None,
            reach: Level::Sensitive,
            since: 0,
            cap: None,
            budget: None,
        });
        assert!(owner_add(&old, "b").is_err());
        // A plain new key would decide alone, so it is refused; beside "b" it is b's.
        assert!(device_add(&two, "c", Standing::Owner).is_err());
        assert!(passkey_add(&two, "c").is_err());
        let more = key_beside(&two, "b2", "b", &Level::ALL).unwrap();
        assert!(can(&more, &["a", "b2"], &more.amend));
        assert!(!can(&more, &["b", "b2"], &more.amend));
        assert!(key_beside(&more, "a", "b", &Level::ALL).is_err(), "one key is one owner's");
        // One of b's keys goes: still two owners. The last goes: a decides alone.
        let less = owner_remove(&more, "b").unwrap();
        assert!(!can(&less, &["a"], &less.amend) && can(&less, &["a", "b2"], &less.amend));
        let alone = owner_remove(&less, "b2").unwrap();
        assert!(can(&alone, &["a"], &alone.amend));
        assert!(!crate::model::law_keys(&alone).contains(&"b2".to_owned()));
        assert!(owner_remove(&alone, "a").is_err());
    }
}
