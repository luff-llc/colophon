//! What a key that may let others in can give them.
//!
//! A signer at the act's own level gives anything the library has. A signer who may only
//! because the law grants it gives no more than that one grant: `modules::approvers` says how
//! a grant is compared with what is handed out. The member remembers the grant it came
//! through, and is a member only while the law still carries that grant as it was.

use super::ruling::Asked;
use super::{model_time, State};
use crate::v05::encoding::Obj;
use crate::v05::history::MemberRecord;
use crate::v05::members::AccessChange;
use crate::v05::terms::{Access, RecordsEntry, ServicesEntry, Terms, TermsKind};
use crate::v05::{bad_signature, malformed, require, Failure, Result};
use colophon_law::exact::Speakers;
use colophon_law::modules::approvers::{may_hand, service_act, Handing};
use colophon_law::modules::{grant, grants};
use colophon_law::{AccountId, Law, Level, World};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The grant a member was let in under: its id, and the law revision it dates from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Via {
    /// The grant's id.
    pub grant: String,
    /// Its `since`: a grant that was changed is another grant.
    pub since: u64,
}

impl Via {
    /// Whether `law` still carries the grant as it was.
    pub(super) fn stands(&self, law: &Law) -> bool {
        grant(law, &self.grant).is_some_and(|g| g.since == self.since)
    }
}

/// Seconds that cover `ms`, rounded up, so a limit is never passed by a fraction.
fn whole_seconds(ms: i64) -> u64 {
    u64::try_from(ms.max(0)).unwrap_or(0).div_ceil(1000)
}

/// Access as the acts a grant lists.
fn acts(records: &[RecordsEntry], services: &[ServicesEntry]) -> Vec<String> {
    let mut out: Vec<String> = records
        .iter()
        .flat_map(|entry| {
            match entry.access {
                Access::Read => grants::Access::Read,
                Access::Propose => grants::Access::Propose,
                Access::Write => grants::Access::Write,
            }
            .acts(&entry.namespace)
        })
        .collect();
    for service in services {
        match &service.purposes {
            None => out.push(service_act(&service.audience, None)),
            Some(list) => out.extend(list.iter().map(|p| service_act(&service.audience, Some(p)))),
        }
    }
    out
}

/// Accounts and the revisions of their laws, as a statement's `seen` lists them.
pub(super) type Revisions = [(AccountId, u64)];
/// The accounts a statement has seen: only they help its signers. `None` where the entry's kind
/// has no statement.
type Seen<'a> = Option<&'a Revisions>;

impl State {
    fn world_seen(&self, seen: Seen) -> World {
        let world = self.world();
        seen.map_or_else(|| world.clone(), |seen| world.restrict(seen))
    }

    /// Whether the signers do `act` by their own standing in the law, not by a grant.
    fn stands_for(&self, signers: &[String], act: &str, asked: Asked, seen: Seen) -> bool {
        let world = self.world_seen(seen).at(asked.grants());
        let law = self.standing_law();
        Speakers::compute(&world, signers).speaks(signers, law.validator(law.level_of(act)))
    }

    /// The limits on `member.add` and `member.access`. `None`: the signers' own standing allows
    /// it. Otherwise the live grant that covers all of `records`, `services` and the end.
    #[allow(clippy::too_many_arguments)]
    fn handed_under(
        &self,
        act: &str,
        signers: &[String],
        asked: Asked,
        records: &[RecordsEntry],
        services: &[ServicesEntry],
        ends_ms: Option<i64>,
        only: Option<&Via>,
        seen: Seen,
    ) -> Result<Option<Via>> {
        if self.stands_for(signers, act, asked, seen) {
            return Ok(None);
        }
        let now = asked.grants();
        let world = self.world_seen(seen).at(now);
        let speakers = Speakers::compute(&world, signers);
        let law = self.standing_law();
        let what = Handing {
            acts: acts(records, services),
            ends: ends_ms.map(whole_seconds),
            lasts: ends_ms.map_or(u64::MAX, |end| whole_seconds(end.saturating_sub(asked.ms()))),
        };
        let mut why = None;
        for g in law.grants.iter().filter(|g| {
            g.live(now)
                && g.covers(law.level_of(act), act)
                && law.level_of(act) != Level::Amend
                && speakers.speaks(signers, &g.holder)
        }) {
            let via = Via {
                grant: g.id.clone(),
                since: g.since,
            };
            if only.is_some_and(|had| had != &via) {
                continue;
            }
            match may_hand(&law, g, act, &what) {
                Ok(()) => return Ok(Some(via)),
                Err(refused) => why = why.or(Some(refused.0)),
            }
        }
        Err(bad_signature(why.unwrap_or_else(|| {
            "a key let in to approve changes only the access it gave itself".to_owned()
        })))
    }

    /// A new member, let in by `act` (`grant`, `member.add`): the grant it comes through, if
    /// the signers need one. The fold keeps the answer as the member's `via`.
    pub(crate) fn check_admission(
        &self,
        act: &str,
        signers: &[String],
        asked: impl Into<Asked>,
        terms: &Terms,
        seen: Seen,
    ) -> Result<Option<Via>> {
        let asked = asked.into();
        self.with_rules(signers, act, asked, |signers| {
            self.handed_under(
                act,
                signers,
                asked,
                terms.records().unwrap_or_default(),
                terms.services().unwrap_or_default(),
                terms.expires_ms(),
                None,
                seen,
            )
        })
    }

    /// What `admit` lets the signers do, checked before anyone signs.
    pub(crate) fn check_admit(
        &self,
        act: &str,
        carried: &super::Carried,
        signers: &[String],
        issued_ms: i64,
    ) -> Result<()> {
        if !self.decides_at(signers, act, issued_ms)? {
            return Err(bad_signature("the signers may not let members in"));
        }
        let waiting = self.waiting_members()?;
        for member in &carried.members {
            waiting.check_brought(&super::embedded_request(member)?)?;
            let terms = Terms::parse(member["terms"].clone(), TermsKind::Member)?;
            require(
                !terms.serves_home() && !terms.import(),
                "a home or an importer is admitted by a change of law",
            )?;
            self.check_admission(act, signers, issued_ms, &terms, None)?;
        }
        for item in &carried.access {
            let change = AccessChange::parse(Obj::new(item.clone(), "access[]")?, &mut Default::default())?;
            waiting.check_given(&change)?;
            let member = self
                .members
                .iter()
                .rev()
                .find(|m| m.request.member_id() == change.member)
                .ok_or_else(|| malformed("the member does not exist"))?;
            self.check_extension(
                act,
                signers,
                issued_ms,
                member,
                change.expires_ms,
                &change.records,
                None,
            )?;
        }
        Ok(())
    }

    /// More time (`ends_ms`) or more records for a member. Under a grant, only for a member
    /// that same grant let in, so nothing it gives outlives it. The answer is the member's
    /// `via` afterwards: an owner who renews a member takes it over.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_extension(
        &self,
        act: &str,
        signers: &[String],
        asked: impl Into<Asked>,
        member: &MemberRecord,
        ends_ms: Option<i64>,
        more: &[RecordsEntry],
        seen: Seen,
    ) -> Result<Option<Via>> {
        if act == "rekey" {
            return Ok(member.via.clone());
        }
        let asked = asked.into();
        self.with_rules(signers, act, asked, |signers| {
            self.extended_under(act, signers, asked, member, ends_ms, more, seen)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn extended_under(
        &self,
        act: &str,
        signers: &[String],
        asked: Asked,
        member: &MemberRecord,
        ends_ms: Option<i64>,
        more: &[RecordsEntry],
        seen: Seen,
    ) -> Result<Option<Via>> {
        if self.stands_for(signers, act, asked, seen) {
            return Ok(member.via.clone().filter(|_| ends_ms.is_none()));
        }
        let Some(had) = &member.via else {
            return Err(bad_signature(
                "a key let in to approve changes only the access it gave itself",
            ));
        };
        let records: Vec<RecordsEntry> = member
            .terms
            .records()
            .unwrap_or_default()
            .iter()
            .chain(more)
            .cloned()
            .collect();
        self.handed_under(
            act,
            signers,
            asked,
            &records,
            member.terms.services().unwrap_or_default(),
            ends_ms.or(member.expires_ms),
            Some(had),
            seen,
        )
    }

    /// Whether the signers may end these members because they let them in: every one came through one and
    /// the same grant, which stands as it was, covers `member.add`, and which the signers hold now. A rule in
    /// that grant's holder is asked about `member.add`, as for letting in. Whether a member could be let in
    /// now doesn't matter: a law that makes changes wait lets nobody in, and these are ended all the same.
    ///
    /// It is for members that never could suggest or write (what such a one wrote is kept only as far as the
    /// entry says, and these signers may not hold it all) and that are named nowhere else: in no other
    /// grant and no rule, of the library or an account it owns. A change that waits is not looked at, as
    /// when an owner ends someone. Nor where the law names `member.remove`
    /// and keeps it for its amenders.
    pub(crate) fn check_own_end(
        &self,
        signers: &[String],
        asked: impl Into<Asked>,
        members: &[String],
        seen: Seen,
    ) -> Result<()> {
        const LETS_IN: &str = "member.add";
        const OWN_ONLY: &str = "a key let in to approve ends only members it let in";
        let asked = asked.into();
        let law = self.standing_law();
        if law.levels.get(super::MEMBER_REMOVE) == Some(&Level::Amend) {
            return Err(bad_signature("the law keeps ending a member for its amenders"));
        }
        let mut came_by = BTreeSet::new();
        for id in members {
            let member = self.latest_member(id).filter(|m| m.revoked_seq.is_none());
            let Some((m, via)) = member.and_then(|m| Some((m, m.via.as_ref()?))) else {
                return Err(bad_signature(OWN_ONLY));
            };
            if self.named_beside(id) {
                return Err(bad_signature("that member holds more than it was let in with: an owner ends it"));
            }
            let writes = m.terms.records().unwrap_or_default().iter().any(|entry| entry.access > Access::Read);
            if writes || !m.writing.is_empty() {
                return Err(bad_signature("an owner ends a member that can write, so that what it wrote is kept"));
            }
            came_by.insert((via.grant.as_str(), via.since));
        }
        let level = law.level_of(LETS_IN);
        self.with_rules(signers, LETS_IN, asked, |signers| {
            let now = asked.grants();
            let world = self.world_seen(seen).at(now);
            let speakers = Speakers::compute(&world, signers);
            let theirs = came_by.len() == 1
                && law.grants.iter().any(|g| {
                    came_by.contains(&(g.id.as_str(), g.since))
                        && g.live(now)
                        && g.pass_on
                        && level != Level::Amend
                        && g.covers(level, LETS_IN)
                        && speakers.speaks(signers, &g.holder)
                });
            if theirs { Ok(()) } else { Err(bad_signature(OWN_ONLY)) }
        })
    }

    /// [`Self::check_own_end`] now, for keys about to sign. Refused when that turns on a rule this
    /// version cannot run.
    pub(crate) fn ends_own(&self, signers: &[String], members: &[String], at_ms: i64) -> Result<bool> {
        match self.check_own_end(signers, at_ms, members, None) {
            Ok(()) => Ok(true),
            Err(refused @ Failure::NewerFormat(_)) => Err(refused),
            Err(_) => Ok(false),
        }
    }

    /// Whether the grant member `id` came through, if any, is still the one it came through.
    pub(super) fn admission_stands(&self, id: &str, at_ms: i64) -> bool {
        self.members
            .iter()
            .rev()
            .find(|m| m.request.member_id() == id)
            .and_then(|m| m.via.as_ref())
            .is_none_or(|via| {
                let law = self.standing_law();
                via.stands(&law)
                    && grant(&law, &via.grant).is_some_and(|g| g.live(model_time(at_ms)))
            })
    }

    /// The current members `law` would end because the grant they came through is gone or
    /// changed in it. `law` is as installed, with its grants stamped.
    pub(super) fn orphaned(&self, law: &Law) -> Vec<String> {
        self.members
            .iter()
            .filter(|m| m.revoked_seq.is_none())
            .filter(|m| m.via.as_ref().is_some_and(|via| !via.stands(law)))
            .map(|m| m.request.member_id())
            .collect()
    }
}
