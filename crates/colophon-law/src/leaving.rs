//! Leaving, and acts that need several accounts. Lean `Leaving.lean` and `Joint.lean`.

use crate::model::{permits_at, speaks, AccountId, Act, KeyId, Law, Level, World};

/// A grant that its holder has left. It names the grant's stamp, so the same id written again
/// later is another grant. Lean: `Departure`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Departure {
    pub account: AccountId,
    pub grant: String,
    pub since: u64,
}

impl World {
    /// Lean: `World.after`: the world without the grants whose holders left them. No revision
    /// moves, so leaving makes nobody's statement stale.
    pub fn after(&self, left: &[Departure]) -> World {
        let mut world = self.clone();
        for (account, law) in &mut world.accounts {
            law.grants.retain(|g| {
                !left
                    .iter()
                    .any(|d| d.account == *account && d.grant == g.id && d.since == g.since)
            });
        }
        world
    }
}

impl Law {
    /// `new` was recorded as a proposal against this law and takes effect now; `late` are the
    /// departures recorded since. These grants of the installed law have ended as well: the same
    /// id, written anew, for the holder who left. The place adds them to its departures as it
    /// installs the law. Another id or another holder makes a new grant, and live.
    /// Lean: `Law.stillLeft`.
    pub fn still_left(&self, new: &Law, account: &str, late: &[Departure]) -> Vec<Departure> {
        if !self.can_change() {
            return vec![];
        }
        let had_left = |id: &str, since: u64| {
            late.iter()
                .any(|d| d.account == account && d.grant == id && d.since == since)
        };
        self.install(new)
            .grants
            .into_iter()
            .filter(|g| {
                self.grants.iter().any(|o| {
                    o.id == g.id
                        && o.holder == g.holder
                        && o.since != g.since
                        && had_left(&o.id, o.since)
                })
            })
            .map(|g| Departure {
                account: account.to_owned(),
                grant: g.id,
                since: g.since,
            })
            .collect()
    }
}

/// "I leave this grant." Lean: `LeaveStatement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaveStatement {
    pub domain: String,
    pub target: AccountId,
    pub grant: String,
    pub since: u64,
    pub seen: Vec<(AccountId, u64)>,
}

/// May these keys, which signed exactly `s`, end that grant? Only its holder may, and needs
/// nobody's permission. A grant that is held with no key at all is everybody's, however it is
/// written, and nobody's to end: that is looked up in all the laws in force, so leaving an account
/// out of `seen` opens nothing. Lean: `mayLeave`.
pub fn may_leave(
    w: &World,
    left: &[Departure],
    domain: &str,
    keys: &[KeyId],
    s: &LeaveStatement,
) -> bool {
    if s.domain != domain || !w.known(&s.seen) {
        return false;
    }
    let seen = w.restrict(&s.seen);
    seen.after(left).law(&s.target).is_some_and(|law| {
        let mut named = law.grants.iter().filter(|g| g.id == s.grant && g.since == s.since);
        named.clone().any(|g| speaks(&seen, keys, &g.holder))
            && !named.any(|g| speaks(w, &[], &g.holder))
    })
}

/// One act in several accounts, all of it or nothing. Lean: `JointStatement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JointStatement {
    pub domain: String,
    /// in strictly rising order of account id, each account once
    pub parts: Vec<(AccountId, Act)>,
    pub seen: Vec<(AccountId, u64)>,
}

/// Is every part allowed by its own account, now, to the keys that signed exactly `s`? No part
/// may change a law. Lean: `permitsJoint`.
pub fn permits_joint(
    w: &World,
    now: u64,
    domain: &str,
    keys: &[KeyId],
    s: &JointStatement,
) -> bool {
    if s.domain != domain
        || s.parts.is_empty()
        || !s.parts.windows(2).all(|p| p[0].0 < p[1].0)
        || !w.known(&s.seen)
    {
        return false;
    }
    let fresh = w.fresh(&s.seen);
    let seen = w.restrict(&s.seen);
    s.parts.iter().all(|(target, act)| {
        seen.law(target).is_some_and(|law| {
            let level = law.level_of(act);
            level != Level::Amend
                && (fresh || level == Level::Use)
                && permits_at(&seen, now, keys, target, act)
        })
    })
}

/// A joint act is done only when the place of every account in it has recorded it. Lean: `settled`.
pub fn settled(s: &JointStatement, recorded_by: &[AccountId]) -> bool {
    !s.parts.is_empty() && s.parts.iter().all(|(a, _)| recorded_by.contains(a))
}
