//! Approvers: a key that may let others in, and only as far as its grant says.
//!
//! A key that approves by standing (the law's sensitive level) hands out anything. An approver
//! holds a grant instead. What it hands out must be inside that one grant: the same record
//! acts, the same services, an end no later than the grant's, and access no longer than the
//! grant's `cap` in seconds. Dropping or changing the grant ends everyone let in through it.

use super::grants::{scope_acts, Scope};
use super::{grant, put_grant, refuse, Refused};
use crate::model::{Act, Grant, Law, Level, Validator};
use std::collections::BTreeMap;

/// The acts of letting a member in (`member.add` and the older `grant` entry), giving it
/// longer and giving it more.
pub const HANDING: [&str; 4] = ["member.add", "grant", "renew", "widen"];

/// Services by audience, as a member's terms list them; `None` is every purpose there.
pub type Services = BTreeMap<String, Option<Vec<String>>>;

/// The act that stands for calling `purpose` at `audience`; `None` is every purpose there.
/// Neither part can contain `#`, so the two never run together.
pub fn service_act(audience: &str, purpose: Option<&str>) -> Act {
    format!("{audience}#{}", purpose.unwrap_or("*"))
}

/// The grant an approver holds: `approver:<key>`.
pub fn approver_id(key: &str) -> String {
    format!("approver:{key}")
}

/// `approver.add`: `key` may let others in, up to `scope` and `services`, until `expires`
/// (seconds since the Unix epoch). `longest` is the most seconds of access it may give at once.
/// An approver already in has its grant replaced, which ends whoever it let in under the old one.
pub fn approver_add(
    law: &Law,
    key: &str,
    scope: &Scope,
    services: &Services,
    expires: u64,
    longest: Option<u64>,
) -> Result<Law, Refused> {
    if key.is_empty() {
        return refuse("a key needs an id");
    }
    if scope.is_empty() && services.is_empty() {
        return refuse("an approver needs something to hand out: a scope or a service");
    }
    if scope.keys().any(String::is_empty) {
        return refuse("a namespace needs a name");
    }
    if longest == Some(0) {
        return refuse("\"longest\" is at least one second");
    }
    let mut calls = Vec::new();
    for (audience, purposes) in services {
        if audience.is_empty() || audience.contains('#') {
            return refuse("a service needs an audience without \"#\"");
        }
        match purposes {
            None => calls.push(service_act(audience, None)),
            Some(list) if list.is_empty() => return refuse("a service needs a purpose"),
            Some(list) => {
                if list.iter().any(|p| p.is_empty() || p == "*" || p.contains('#')) {
                    return refuse("a purpose is a name; \"*\" alone is every purpose");
                }
                calls.extend(list.iter().map(|p| service_act(audience, Some(p))));
            }
        }
    }
    let mut next = law.clone();
    // An act the law does not name is an amendment, which no grant reaches. Name what this
    // grant lists; a level someone set on purpose stays, and the grant may not reach it.
    if next.default_level != Level::Use {
        for act in scope_acts(scope) {
            next.levels.entry(act).or_insert(Level::Use);
        }
        for act in HANDING.iter().map(|a| (*a).to_owned()).chain(calls.iter().cloned()) {
            next.levels.entry(act).or_insert(Level::Sensitive);
        }
    }
    let acts = HANDING
        .iter()
        .map(|a| (*a).to_owned())
        .chain(scope_acts(scope))
        .chain(calls)
        .collect();
    put_grant(
        &mut next,
        Grant {
            id: approver_id(key),
            holder: Validator::Key(key.to_owned()),
            acts,
            pass_on: true,
            expires: Some(expires),
            reach: Level::Sensitive,
            since: 0,
            cap: longest,
            budget: None,
        },
    );
    Ok(next)
}

/// `approver.remove`: the key may let nobody in any more, and whoever it let in is out.
pub fn approver_remove(law: &Law, key: &str) -> Result<Law, Refused> {
    let id = approver_id(key);
    if grant(law, &id).is_none() {
        return refuse("that key is not an approver");
    }
    super::grants::end_access(law, &id)
}

/// What is being handed out, as acts, with its end and its length in whole seconds.
#[derive(Clone, Debug)]
pub struct Handing {
    pub acts: Vec<Act>,
    /// Seconds since the Unix epoch, rounded up; `None` never ends.
    pub ends: Option<u64>,
    /// Seconds from the moment it is given to its end, rounded up.
    pub lasts: u64,
}

/// Whether grant `g` of `law` lets its holder hand this out with the act `by`. The error says
/// which limit it passes, in words for the person who asked.
pub fn may_hand(law: &Law, g: &Grant, by: &str, what: &Handing) -> Result<(), Refused> {
    let covers = |act: &str| {
        let level = law.level_of(act);
        level != Level::Amend && g.covers(level, act)
    };
    if !covers(by) || !g.pass_on {
        return refuse(format!("the grant {} does not let its holder let others in", g.id));
    }
    if g.budget.is_some() {
        return refuse(format!("the grant {} has a budget, which letting others in cannot count against", g.id));
    }
    // The whole of a service covers a purpose there, but a level the law names for that very
    // purpose still counts: one it keeps for its amenders is not handed out under "*".
    let named = |act: &str, by: &str| {
        law.levels.get(act).is_none_or(|level| *level != Level::Amend && g.covers(*level, by))
    };
    for act in &what.acts {
        let covered = match act.rsplit_once('#') {
            Some((audience, purpose)) => {
                let whole = service_act(audience, None);
                let every = format!("{audience}#");
                if purpose == "*" {
                    covers(&whole) && law.levels.keys().filter(|a| a.starts_with(&every)).all(|a| named(a, &whole))
                } else {
                    covers(act) || (covers(&whole) && named(act, &whole))
                }
            }
            None => covers(act),
        };
        if !covered {
            return refuse(format!("the grant {} does not cover {act}", g.id));
        }
    }
    let Some(ends) = what.ends else {
        return refuse(format!("access given under the grant {} needs an end", g.id));
    };
    if g.expires.is_some_and(|limit| ends > limit) {
        return refuse(format!("that access would outlast the grant {}", g.id));
    }
    if g.cap.is_some_and(|cap| what.lasts > cap) {
        return refuse(format!("that is longer than the grant {} may give at once", g.id));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_purpose_the_law_keeps_back_is_not_handed_out_under_the_whole_service() {
        let mut law: Law = crate::file::parse_law(&crate::file::parse_json(
            r#"{"defaultLevel":"amend","levels":{"shop#pay":"amend"},"use":{"key":"a"},"sensitive":{"key":"a"},"amend":{"key":"a"}}"#,
        ).unwrap()).unwrap();
        law.default_level = Level::Amend;
        let services = Services::from([("shop".to_owned(), None)]);
        let law = approver_add(&law, "k", &Scope::new(), &services, 1_000, None).unwrap();
        let g = grant(&law, &approver_id("k")).unwrap();
        let hand = |act: &str| {
            let what = Handing { acts: vec![act.to_owned()], ends: Some(900), lasts: 60 };
            may_hand(&law, g, "member.add", &what)
        };
        assert!(hand("shop#browse").is_ok());
        assert!(hand("shop#pay").is_err());
        assert!(hand("shop#*").is_err());
    }
}
