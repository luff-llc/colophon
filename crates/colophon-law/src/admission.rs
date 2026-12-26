//! Letting a key in through a grant, and tokens made for an outside system. Lean
//! `Admission.lean` and `Leaving.lean`.

use crate::leaving::Departure;
use crate::model::{permits_at, permits_via, speaks, AccountId, Act, KeyId, Level, Link, World};

/// A key let in for a time, through one grant. `issued` is when the place recorded it, never a
/// time the issuer writes, and `issuer` are the keys whose signatures on it were checked.
/// Lean: `Admission`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    pub target: AccountId,
    pub grant: String,
    pub since: u64,
    pub issuer: Vec<KeyId>,
    pub member: KeyId,
    pub acts: Vec<Act>,
    pub issued: u64,
    pub ends: u64,
}

/// May this key be let in, under the laws of the moment `m.issued`? `let_in` is the act of letting
/// in. What is handed on is never more than one grant covers, never the letting in itself, and
/// ends with that grant and within its cap, which here is an amount of time. Lean: `mayLetIn`.
pub fn may_let_in(w: &World, let_in: &str, m: &Admission) -> bool {
    let w = w.at(m.issued);
    let Some(law) = w.law(&m.target) else {
        return false;
    };
    let level = law.level_of(let_in);
    let Some(length) = m.ends.checked_sub(m.issued) else {
        return false;
    };
    level != Level::Amend
        && law.grants.iter().any(|g| {
            g.id == m.grant
                && g.since == m.since
                && g.pass_on
                && g.budget.is_none()
                && g.covers(level, let_in)
                && g.expires.is_none_or(|e| m.ends <= e)
                && g.cap.is_none_or(|c| length <= c)
                && m.acts.iter().all(|a| {
                    let level = law.level_of(a);
                    a != let_in && level != Level::Amend && g.covers(level, a)
                })
                && speaks(&w, &m.issuer, &g.holder)
        })
}

/// What a key that was let in may do: judged at issue under the laws of then (`at_issue`), and at
/// every use under the laws of now. Lean: `admittedMay`.
#[allow(clippy::too_many_arguments)]
pub fn admitted_may(
    at_issue: &World,
    w: &World,
    left: &[Departure],
    now: u64,
    let_in: &str,
    keys: &[KeyId],
    m: &Admission,
    target: &str,
    act: &str,
) -> bool {
    let link = Link {
        target: m.target.clone(),
        grant: m.grant.clone(),
        issuer: m.issuer.clone(),
        to: m.member.clone(),
        acts: m.acts.clone(),
        since: m.since,
        pass_on: false,
        expires: None,
    };
    m.issued <= now
        && now <= m.ends
        && may_let_in(at_issue, let_in, m)
        && permits_via(&w.after(left).at(now), keys, &link, target, act)
}

/// A token an outside system understands, carried by one key. Lean: `OutsideToken`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutsideToken {
    pub carrier: KeyId,
    pub target: AccountId,
    pub acts: Vec<Act>,
    pub expires: Option<u64>,
}

/// The token only narrows: whatever is done with it, its carrier may do. Lean: `permitsOutside`.
pub fn permits_outside(w: &World, now: u64, t: &OutsideToken, target: &str, act: &str) -> bool {
    // no rule carries a token
    crate::rules::is_key(&t.carrier)
        && t.target == target
        && t.expires.is_none_or(|e| now <= e)
        && t.acts.iter().any(|a| a == act)
        && w.law(target)
            .is_some_and(|l| l.level_of(act) != Level::Amend)
        && permits_at(w, now, std::slice::from_ref(&t.carrier), target, act)
}
