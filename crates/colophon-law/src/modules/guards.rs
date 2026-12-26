//! Guards: what runs around an act. A wait before a change takes effect, who may cancel it,
//! which acts need the stronger proof, and which acts cannot be undone.

use super::{refuse, Refused};
use crate::model::{Law, Level, Validator};

/// `delay.set`: changes to the rules wait `seconds` between proposal and effect, and `veto` may
/// cancel one that is waiting (besides those who may amend). Zero seconds is no wait.
pub fn delay_set(law: &Law, seconds: u64, veto: Validator) -> Law {
    Law {
        amend_delay: seconds,
        veto,
        ..law.clone()
    }
}

/// `level.set`: mark an act everyday or sensitive. The amend level is not a setting: changing
/// the law is always an amendment, and a grant never reaches it.
pub fn level_set(law: &Law, act: &str, level: Level) -> Result<Law, Refused> {
    if act.is_empty() {
        return refuse("an act needs a name");
    }
    if level == Level::Amend {
        return refuse("only a change of law is at the amend level");
    }
    let mut next = law.clone();
    if level == law.unnamed_level(act) {
        next.levels.remove(act);
    } else {
        next.levels.insert(act.to_owned(), level);
    }
    Ok(next)
}

/// Named acts that cannot be undone: data leaves the account's protection, or a waiting change
/// takes effect. Friction belongs here and nowhere else.
pub const IRREVERSIBLE: [&str; 5] = ["exit.allow", "export", "rekey", "recover", "change.enact"];

/// Can this named act be undone by another act?
pub fn reversible(act: &str) -> bool {
    !IRREVERSIBLE.contains(&act)
}
