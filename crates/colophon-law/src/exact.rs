//! The answer with no depth limit: the least fixed point of "who speaks for which account at
//! which level". This is proposed to the model (6 Dec 2026, GPT review gap D): two clients that
//! follow ownership to different depths can disagree, while the least fixed point is one answer
//! for everyone and equals "a finite derivation exists" (the model's completeness theorem is the
//! bridge). Until the model adopts it, `model::speaks` at the world's depth is normative and
//! this module is checked against the same vectors.

use std::collections::BTreeMap;

use crate::model::{AccountId, Because, KeyId, Level, Validator, World};

/// Which (account, level) pairs these keys speak for, computed exactly.
pub struct Speakers {
    table: BTreeMap<(AccountId, Level), bool>,
}

fn eval(keys: &[KeyId], table: &BTreeMap<(AccountId, Level), bool>, v: &Validator) -> bool {
    match v {
        Validator::Key(k) => keys.contains(k),
        Validator::Account(a, l) => table.get(&(*a, *l)).copied().unwrap_or(false),
        Validator::Both(x, y) => eval(keys, table, x) && eval(keys, table, y),
        Validator::Either(x, y) => eval(keys, table, x) || eval(keys, table, y),
        Validator::Anyone => true,
        Validator::Nobody => false,
    }
}

impl Speakers {
    /// Iterate from "nobody speaks for anything" until nothing changes. Each round can only turn
    /// answers from false to true (validators are monotone), so this takes at most one round per
    /// (account, level) pair plus one.
    pub fn compute(w: &World, keys: &[KeyId]) -> Speakers {
        let mut table: BTreeMap<(AccountId, Level), bool> = BTreeMap::new();
        for a in w.accounts.keys() {
            for l in Level::ALL {
                table.insert((*a, l), false);
            }
        }
        loop {
            let mut changed = false;
            let mut next = table.clone();
            for (a, law) in &w.accounts {
                for l in Level::ALL {
                    let now = eval(keys, &table, law.validator(l));
                    if now && !table[&(*a, l)] {
                        next.insert((*a, l), true);
                        changed = true;
                    }
                }
            }
            table = next;
            if !changed {
                return Speakers { table };
            }
        }
    }

    pub fn speaks(&self, keys: &[KeyId], v: &Validator) -> bool {
        eval(keys, &self.table, v)
    }
}

/// `permits` with no depth limit.
pub fn permits_because(w: &World, keys: &[KeyId], target: AccountId, act: &str) -> Option<Because> {
    let law = w.law(target)?;
    let s = Speakers::compute(w, keys);
    let lvl = law.level_of(act);
    if s.speaks(keys, law.validator(lvl)) {
        return Some(Because::Level(lvl));
    }
    law.grants
        .iter()
        .position(|g| g.acts.iter().any(|a| a == act) && s.speaks(keys, &g.holder))
        .map(Because::Grant)
}

pub fn permits(w: &World, keys: &[KeyId], target: AccountId, act: &str) -> bool {
    permits_because(w, keys, target, act).is_some()
}
