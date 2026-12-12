//! Recovery: how validators are replaced when those who may amend cannot.

use crate::model::{Law, Validator};

/// `recovery.set`: `who` may propose a replacement law, which takes effect after `seconds`
/// unless amend or veto cancels it. `Validator::Nobody` closes the second door.
pub fn recovery_set(law: &Law, who: Validator, seconds: u64) -> Law {
    Law {
        recovery: who,
        recovery_delay: seconds,
        ..law.clone()
    }
}
