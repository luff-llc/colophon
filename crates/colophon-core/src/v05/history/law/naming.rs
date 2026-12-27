//! What a name in the law of a 1.0 library may be. The law's own language takes any text for a key,
//! an account, a grant or an act. In a library each has one form, so that a later version can
//! give another form a meaning.

use crate::v05::encoding::{byte_len_in, is_lower_hex};
use crate::v05::{names, require, Result};
use colophon_law::model::{Law, Validator};

/// As long as an act that an installed rule can be asked about.
const LONGEST_ACT: usize = 1024;
/// Names that start like this are for later versions, except the one grant a library is founded with.
const RESERVED: &str = "colophon.";
const FOUNDING_GRANT: &str = "colophon.rekey";

fn is_account(id: &str) -> bool {
    is_lower_hex(id, 64) || id.strip_prefix('a').is_some_and(|rest| is_lower_hex(rest, 64))
}

/// An act as a law or a statement names it: 1 to 1024 visible ASCII characters.
pub(super) fn check_act(act: &str) -> Result<()> {
    require(
        byte_len_in(act, 1, LONGEST_ACT) && act.bytes().all(|b| b.is_ascii_graphic()),
        "an act's name is 1 to 1024 visible ASCII characters",
    )
}

fn check_named_act(act: &str) -> Result<()> {
    check_act(act)?;
    require(!act.starts_with(RESERVED), "an act that starts with `colophon.` is for a later version")
}

fn check_rule(rule: &Validator) -> Result<()> {
    match rule {
        Validator::Key(id) => require(is_lower_hex(id, 32), "a law names a key by its ID"),
        Validator::Account(id, _) => require(is_account(id), "a law names an account by its ID"),
        Validator::Both(a, b) | Validator::Either(a, b) => check_rule(a).and_then(|()| check_rule(b)),
        Validator::AtLeast(least, of) => {
            require(
                *least >= 1 && *least <= of.len() as u64,
                "a count is at least 1 and at most the length of its list",
            )?;
            require(
                of.iter().enumerate().all(|(i, rule)| !of[..i].contains(rule)),
                "a rule counts once in a list",
            )?;
            of.iter().try_for_each(check_rule)
        }
        Validator::Rule(_) | Validator::Anyone | Validator::Nobody => Ok(()),
    }
}

fn check_grant_id(id: &str) -> Result<()> {
    names::check_shown(id, 200)?;
    require(
        id == FOUNDING_GRANT || !id.starts_with(RESERVED),
        "a grant that starts with `colophon.` is for a later version",
    )?;
    let home = id.strip_prefix("home:");
    require(home.is_none_or(|id| is_lower_hex(id, 32)), "`home:` stands before a member's ID")
}

/// Check the names in a law a 1.0 library takes, for itself or for an account it owns, and that
/// nobody at all could change it, take it back or stop a change.
pub(super) fn check_names(law: &Law) -> Result<()> {
    for rule in [&law.use_, &law.sensitive, &law.amend, &law.veto, &law.recovery] {
        check_rule(rule)?;
    }
    for rule in [&law.amend, &law.veto, &law.recovery] {
        require(!rule.open(), "not everyone may change a law, recover it or stop a change")?;
    }
    law.levels.iter().try_for_each(|(act, _)| check_named_act(act))?;
    for grant in &law.grants {
        check_grant_id(&grant.id)?;
        check_rule(&grant.holder)?;
        grant.acts.iter().try_for_each(|act| check_named_act(act))?;
    }
    Ok(())
}
