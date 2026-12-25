//! The exact answer: the least fixed point of "who speaks for which account at which level".
//! The model adopted it on 6 Dec 2026 (galley 9add244, `Proofs/Exact.lean`): it equals "a finite
//! derivation exists", so two implementations cannot disagree by following ownership to
//! different depths.

use std::collections::BTreeMap;

use crate::model::{AccountId, KeyId, Level, Validator, World};

/// Which (account, level) pairs these keys speak for, computed exactly.
pub struct Speakers {
    table: BTreeMap<(AccountId, Level), bool>,
}

fn eval(keys: &[KeyId], table: &BTreeMap<(AccountId, Level), bool>, v: &Validator) -> bool {
    match v {
        Validator::Key(k) => keys.contains(k),
        Validator::Rule(r) => keys.iter().any(|k| k == r.voice()),
        Validator::Account(a, l) => table.get(&(a.clone(), *l)).copied().unwrap_or(false),
        Validator::Both(x, y) => eval(keys, table, x) && eval(keys, table, y),
        Validator::Either(x, y) => eval(keys, table, x) || eval(keys, table, y),
        Validator::Anyone => true,
        Validator::Nobody => false,
        Validator::AtLeast(k, vs) => vs.iter().filter(|v| eval(keys, table, v)).count() as u64 >= *k,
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
                table.insert((a.clone(), l), false);
            }
        }
        loop {
            let mut changed = false;
            let mut next = table.clone();
            for (a, law) in &w.accounts {
                for l in Level::ALL {
                    let now = eval(keys, &table, law.validator(l));
                    if now && !table[&(a.clone(), l)] {
                        next.insert((a.clone(), l), true);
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

/// The amend check, exactly, with the reason for a refusal. Same as `model::amend_checked`.
pub use crate::model::amend_checked as amend;
