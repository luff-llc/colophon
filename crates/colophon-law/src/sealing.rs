//! Encryption: when an epoch key may be made, passed on and written under, and who can open what.
//! Lean `Sealing.lean`.
//!
//! The law decides who may read, and epochs follow it. A reader is a key that alone may do the
//! reading act. The model takes the name on each step as given: whoever keeps the records must
//! first check that key's signature over the whole step, the epoch key included.

use std::collections::BTreeSet;

use crate::leaving::Departure;
use crate::model::{law_keys, permits_at, KeyId, World};

/// Is this key, alone, allowed the reading act now? The name of a rule is no key: nothing can be
/// sealed to it. Lean: `canRead`.
pub fn can_read(w: &World, now: u64, target: &str, read: &str, key: &KeyId) -> bool {
    !key.starts_with(crate::rules::RULE_PREFIX)
        && permits_at(w, now, std::slice::from_ref(key), target, read)
}

/// Every key named in the world, even in a grant its holder has left, that alone may read. A key
/// let in for a time is not named in a law: ask `admitted_may` for it. Lean: `readers`.
pub fn readers(w: &World, left: &[Departure], now: u64, target: &str, read: &str) -> Vec<KeyId> {
    let named: BTreeSet<KeyId> = w.accounts.values().flat_map(law_keys).collect();
    let remaining = w.after(left);
    named
        .into_iter()
        .filter(|k| can_read(&remaining, now, target, read, k))
        .collect()
}

/// Lean: `ShelfStep`. Each step names the key that takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShelfStep {
    /// a new epoch, its key made by `by` and sealed to `to`
    Start { by: KeyId, to: Vec<KeyId> },
    /// an epoch, old or new, opened to one more key
    Share { by: KeyId, epoch: usize, to: KeyId },
    /// a record under the latest epoch
    Write { by: KeyId, record: String },
}

/// One encrypted namespace of one account. Epochs count from 0. Lean: `Shelf`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shelf {
    epochs: Vec<BTreeSet<KeyId>>,
    records: Vec<(String, usize)>,
}

impl Shelf {
    /// Take one step. `reads` says who is a reader at this moment. A refused step answers false and
    /// changes nothing. Lean: `Shelf.step`.
    pub fn step(&mut self, reads: &dyn Fn(&KeyId) -> bool, step: &ShelfStep) -> bool {
        match step {
            ShelfStep::Start { by, to } => {
                // Whoever makes an epoch knows its key, so only one of its readers may.
                let allowed = to.contains(by) && to.iter().all(reads);
                if allowed {
                    self.epochs.push(to.iter().cloned().collect());
                }
                allowed
            }
            ShelfStep::Share { by, epoch, to } => match self.epochs.get_mut(*epoch) {
                Some(sealed_to) if sealed_to.contains(by) && reads(by) && reads(to) => {
                    sealed_to.insert(to.clone());
                    true
                }
                _ => false,
            },
            ShelfStep::Write { by, record } => match self.epochs.last() {
                Some(sealed_to) if sealed_to.contains(by) && sealed_to.iter().all(reads) => {
                    self.records.push((record.clone(), self.epochs.len() - 1));
                    true
                }
                _ => false,
            },
        }
    }

    /// The records this key can open. Lean: `Shelf.opens`.
    pub fn opens(&self, key: &KeyId) -> BTreeSet<&str> {
        self.records
            .iter()
            .filter(|(_, epoch)| self.epochs[*epoch].contains(key))
            .map(|(record, _)| record.as_str())
            .collect()
    }
}
