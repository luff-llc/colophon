//! Ending a grant without a change of law, and one act that several accounts take together.
//!
//! A grant that ended stays written in the law, whose revision does not move, and the state
//! keeps its id and `since`: the law read with it is the law without it ([`State::standing_law`]).
//! A later law that repeats the grant as it was keeps the `since`, so it stays ended.

use super::{
    carries_member, evidence, removed_members, Brought, Entry, Level, MemberRecord, Obj, Scope,
    State,
};
use crate::v05::descriptor::Controller;
use crate::v05::history::state::{HomeStatus, Outcome};
use crate::v05::{bad_signature, malformed, require, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use super::ruling::{permitted, ruled_open, willing, Asked};
use colophon_law::leaving::{Departure, JointStatement, LeaveStatement};
use colophon_law::rules::ruled_leave;
use colophon_law::modules::{grant, grants::parse_record_act};
use colophon_law::signed::Signable;
use colophon_law::{Grant, Law, Validator, World};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

const HOME_STAYS: &str = "a home goes by a change of law, which names who orders the entries next";

/// A grant that ended, and the entry that ended it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndedGrant {
    /// The account whose law gives it: the library, or an account it owns.
    pub account: String,
    /// The grant's id.
    pub grant: String,
    /// Its `since`: one written again later is another grant.
    pub since: u64,
    /// The entry that ended it.
    pub seq: u64,
}

impl EndedGrant {
    fn departure(&self) -> Departure {
        Departure {
            account: self.account.clone(),
            grant: self.grant.clone(),
            since: self.since,
        }
    }
}

/// The accounts `pending` leads to and their revisions, added to `seen`, for as far as this
/// history holds their laws.
fn see(state: &State, mut pending: Vec<(String, Level)>, seen: &mut BTreeMap<String, u64>) {
    let world = state.world();
    let mut visited = BTreeSet::new();
    while let Some((account, level)) = pending.pop() {
        if !state.holds_law_of(&account) || !visited.insert((account.clone(), level)) {
            continue;
        }
        if let Some(law) = world.law(&account) {
            seen.insert(account, law.revision);
            pending.extend(law.validator(level).accounts());
        }
    }
}

/// The statement by which a grant's holder ends it: `grant` in the law of `account`.
pub fn leave_statement(state: &State, account: &str, grant_id: &str) -> Result<LeaveStatement> {
    let world = state.world();
    let law = world
        .law(account)
        .filter(|_| state.holds_law_of(account))
        .ok_or_else(|| malformed("this library does not hold that account's law"))?;
    let given = grant(law, grant_id).ok_or_else(|| malformed("no such grant is in force"))?;
    let mut seen = BTreeMap::from([(account.to_owned(), law.revision)]);
    see(state, given.holder.accounts(), &mut seen);
    Ok(LeaveStatement {
        domain: evidence::DOMAIN.into(),
        target: account.to_owned(),
        grant: given.id.clone(),
        since: given.since,
        seen: seen.into_iter().collect(),
    })
}

/// The statement of one act in several accounts: `parts` gives the act for each account.
pub fn joint_statement(state: &State, parts: &BTreeMap<String, String>) -> Result<JointStatement> {
    let world = state.world();
    let mut seen = BTreeMap::new();
    for (account, act) in parts {
        let law = world
            .law(account)
            .filter(|_| state.holds_law_of(account))
            .ok_or_else(|| malformed("this library does not hold that account's law"))?;
        let level = law.level_of(act);
        seen.insert(account.clone(), law.revision);
        let holders = law.grants.iter().filter(|g| level != Level::Amend && g.covers(level, act));
        let pending = law
            .validator(level)
            .accounts()
            .into_iter()
            .chain(holders.flat_map(|g| g.holder.accounts()))
            .collect();
        see(state, pending, &mut seen);
    }
    Ok(JointStatement {
        domain: evidence::DOMAIN.into(),
        parts: parts.iter().map(|(account, act)| (account.clone(), act.clone())).collect(),
        seen: seen.into_iter().collect(),
    })
}

/// Whether the law's own rules, its grants aside, name a key.
fn ruled_by(law: &Law, id: &str) -> bool {
    [&law.use_, &law.sensitive, &law.amend, &law.recovery, &law.veto]
        .iter()
        .any(|rule| rule.keys().iter().any(|key| key == id))
}

/// A member's own key, as the descriptor its signature is checked with.
fn member_key(member: &MemberRecord) -> Result<Controller> {
    Controller::parse(
        json!({
            "key": {"form": "raw", "signing": STANDARD.encode(&member.request.signing)},
            "label": member.request.label,
            "roles": ["approve"],
        }),
        "member",
    )
}

impl State {
    /// The keys that may sign a departure: a member needs nobody to have written its key into
    /// the law's directory to go.
    pub(crate) fn leaving_directory(&self) -> Result<BTreeMap<String, Controller>> {
        let mut directory = self.signer_directory().clone();
        for m in self.members.iter().filter(|m| m.revoked_seq.is_none()) {
            if let std::collections::btree_map::Entry::Vacant(free) =
                directory.entry(m.request.member_id())
            {
                free.insert(member_key(m)?);
            }
        }
        Ok(directory)
    }

    /// The grants that ended without a change of law.
    pub fn ended_grants(&self) -> &[EndedGrant] {
        &self.constitution.left
    }

    /// The library's law without the grants that ended: what every question about a grant
    /// is asked of. [`State::law_in_force`] is the law as written, which the next change
    /// replaces.
    pub fn standing_law(&self) -> Cow<'_, Law> {
        let law = self.law_in_force();
        let me = self.account().as_str();
        let ended = |g: &Grant| self.has_ended(me, g);
        if self.constitution.left.is_empty() || !law.grants.iter().any(ended) {
            return Cow::Borrowed(law);
        }
        let mut law = law.clone();
        law.grants.retain(|g| !self.has_ended(me, g));
        Cow::Owned(law)
    }

    pub(super) fn has_ended(&self, account: &str, g: &Grant) -> bool {
        self.constitution
            .left
            .iter()
            .any(|l| l.account == account && l.grant == g.id && l.since == g.since)
    }

    /// `world` without the grants that ended.
    pub(super) fn without_ended(&self, world: World) -> World {
        if self.constitution.left.is_empty() {
            return world;
        }
        let left: Vec<Departure> = self
            .constitution
            .left
            .iter()
            .map(EndedGrant::departure)
            .collect();
        world.after(&left)
    }

    /// Whether this history holds the law of `account`: the library's own, or that of an
    /// account it owns. Another library's law is in that library's history.
    fn holds_law_of(&self, account: &str) -> bool {
        account == self.account().as_str() || self.constitution.owned.contains_key(account)
    }

    /// Whether a grant ended after entry `signed`, so that whoever signed it could not know.
    pub(super) fn ended_since(&self, signed: u64) -> bool {
        self.constitution.left.iter().any(|l| l.seq > signed)
    }

    /// The members that ended after entry `signed`. A change signed there may still name them.
    pub(crate) fn members_ended_since(&self, signed: u64) -> BTreeSet<String> {
        self.members
            .iter()
            .filter(|m| m.revoked_seq.is_some_and(|seq| seq > signed))
            .map(|m| m.request.member_id())
            .collect()
    }

    /// The law of `account` as written, if this history holds it.
    fn written_law(&self, account: &str) -> Option<&Law> {
        if account == self.account().as_str() {
            return Some(self.law_in_force());
        }
        self.constitution.owned.get(account).map(|law| &law.0)
    }

    /// A change signed before a grant ended does not bring the grant back by writing it anew
    /// for the same holder. Given to another holder it is another grant, which nobody has
    /// ended. `before` is the state the change replaces.
    pub(super) fn keep_ended(&mut self, before: &State, signed: u64) {
        let ended = &self.constitution.left;
        let late: Vec<_> = ended.iter().filter(|l| l.seq > signed).collect();
        let departures: Vec<Departure> = late.iter().map(|l| l.departure()).collect();
        let mut more = Vec::new();
        for account in late.iter().map(|l| &l.account).collect::<BTreeSet<_>>() {
            let laws = (before.written_law(account), self.written_law(account));
            let (Some(old), Some(new)) = laws else { continue };
            for again in old.still_left(new, account, &departures) {
                let first = late.iter().find(|l| l.account == *account && l.grant == again.grant);
                more.extend(first.map(|l| EndedGrant { since: again.since, ..(*l).clone() }));
            }
        }
        self.constitution.left.extend(more);
        self.keep_out(before, signed);
    }

    /// Whoever went out gets nothing from a change signed before that, by any grant only they
    /// hold, or hold with others who are not in after it.
    fn keep_out(&mut self, before: &State, signed: u64) {
        let mut out = before.constitution.put_out.clone();
        let law = self.standing_law().into_owned();
        // A key that the law's own rules go on naming is never out: it keeps its other grants.
        let stays = |id: &str| ruled_by(before.law_in_force(), id) && ruled_by(&law, id);
        out.retain(|id, seq| *seq > signed && !stays(id));
        let Some(seq) = out.values().max().copied() else { return };
        // The change says who is a member after it.
        let gone = |id: &String| {
            out.contains_key(id)
                || (before.latest_member(id).is_some() && !carries_member(&law, id) && !ruled_by(&law, id))
        };
        let ends = self.held_only_by(gone, |id| out.contains_key(id), seq);
        self.constitution.left.extend(ends);
    }

    /// Every key that may ever speak for `rule`, also as an account this library owns. `None`
    /// when that is open to others: to anyone, or to an account whose law is elsewhere.
    fn speakers(&self, rule: &Validator) -> Option<BTreeSet<String>> {
        let (mut keys, mut visited) = (BTreeSet::new(), BTreeSet::new());
        let mut pending = vec![rule.clone()];
        while let Some(rule) = pending.pop() {
            // A rule is taken to say yes: it keeps nobody else out at every hour.
            if ruled_open(&rule) {
                return None;
            }
            keys.extend(rule.keys());
            for (account, level) in rule.accounts() {
                let law = self.written_law(&account)?;
                if visited.insert((account, level)) {
                    pending.push(law.validator(level).clone());
                }
            }
        }
        Some(keys)
    }

    /// Whether these keys may give up a grant `holder` has: they are all who may ever hold it, so
    /// that nobody loses it by another's word. Every rule is taken to say yes, so none keeps
    /// anyone in.
    pub(crate) fn may_give_up(&self, keys: &[String], holder: &Validator) -> bool {
        let world = self.world();
        self.speakers(holder).is_some_and(|all| all.iter().all(|key| keys.contains(key)))
            && colophon_law::model::speaks(&world, &[keys, &willing(world.rules())].concat(), holder)
    }

    /// The grants of the library and of the accounts it owns that only `gone` keys hold, one of
    /// them `going` now, as ended by entry `seq`.
    fn held_only_by(
        &self,
        gone: impl Fn(&String) -> bool,
        going: impl Fn(&String) -> bool,
        seq: u64,
    ) -> Vec<EndedGrant> {
        let me = self.account().as_str();
        let owned = self.constitution.owned.iter().map(|(id, law)| (id.as_str(), &law.0));
        let mut ends = Vec::new();
        for (account, law) in std::iter::once((me, self.law_in_force())).chain(owned) {
            for g in law.grants.iter().filter(|g| !self.has_ended(account, g)) {
                let theirs = self
                    .speakers(&g.holder)
                    .is_some_and(|keys| keys.iter().all(&gone) && keys.iter().any(&going));
                if theirs {
                    ends.push(EndedGrant {
                        account: account.to_owned(),
                        grant: g.id.clone(),
                        since: g.since,
                        seq,
                    });
                }
            }
        }
        ends
    }

    /// The last record of a member, in or out.
    pub(crate) fn latest_member(&self, id: &str) -> Option<&MemberRecord> {
        self.members.iter().rev().find(|m| m.request.member_id() == id)
    }

    /// Whether a key was a member, is one no longer, and has no part in the law's own rules.
    fn is_out(&self, id: &str) -> bool {
        self.latest_member(id).is_some_and(|m| m.revoked_seq.is_some()) && !ruled_by(self.law_in_force(), id)
    }

    /// This library once these grants, each named by its account, id and `since`, have ended,
    /// and whom that puts out: those in by one, or let in under one. Whoever goes out takes
    /// along every grant that only they hold, or hold with members already out. A key that the
    /// law's own rules name is never out: it keeps its other grants until a change of law.
    fn without(
        &self,
        grants: impl IntoIterator<Item = (String, String, u64)>,
        seq: u64,
    ) -> Result<(Self, Vec<String>)> {
        let mut next = self.clone();
        let ends = |(account, grant, since)| EndedGrant { account, grant, since, seq };
        next.constitution.left.extend(grants.into_iter().map(ends));
        let me = self.account().as_str();
        let mut ended = Vec::new();
        loop {
            let law = next.standing_law().into_owned();
            let out = next.members.iter().position(|m| {
                let id = m.request.member_id();
                m.revoked_seq.is_none()
                    && (m.via.as_ref().is_some_and(|via| !via.stands(&law))
                        || (carries_member(self.law_in_force(), &id) && !carries_member(&law, &id)))
            });
            let Some(index) = out else {
                let gone = |id: &String| {
                    (ended.contains(id) && !ruled_by(self.law_in_force(), id)) || self.is_out(id)
                };
                let more = next.held_only_by(gone, |id| ended.contains(id), seq);
                if more.is_empty() {
                    break;
                }
                next.constitution.left.extend(more);
                continue;
            };
            let member = &mut next.members[index];
            require(member.home == HomeStatus::NotHome, HOME_STAYS)?;
            member.revoked_seq = Some(seq);
            member.end_sessions.push(seq);
            let id = member.request.member_id();
            // Its own grant ends too, when it was the one it came in under that did.
            if let Some(own) = grant(&law, &id) {
                next.constitution.left.push(ends((me.to_owned(), own.id.clone(), own.since)));
            }
            ended.push(id);
        }
        let homes = |law: &Law| colophon_law::modules::places::homes(law);
        require(
            homes(&next.standing_law()) == homes(&self.standing_law()),
            HOME_STAYS,
        )?;
        Ok((next, ended))
    }

    /// What ends with one grant: the members, and the writing permissions continuing members
    /// lose, as [`State::writing_lost`] gives them, and the library after it.
    pub(crate) fn ends_with(
        &self,
        s: &LeaveStatement,
        at_ms: i64,
    ) -> Result<(Vec<String>, Vec<Scope>, Self)> {
        let grant = (s.target.clone(), s.grant.clone(), s.since);
        let (next, ended) = self.without([grant], self.seq() + 1)?;
        let lost = self.writing_lost_in(&next, Brought::default(), at_ms);
        Ok((ended, lost, next))
    }

    /// End these grants, each named by its account, id and `since`, and with them the members
    /// that were in by one or let in under one. As for a change of law, `removed` says what is
    /// kept of each member that ends, and `retained` of each writing permission a continuing
    /// member loses. Who may do this is for the caller to have checked.
    pub(super) fn end_grants(
        &self,
        entry: &Entry,
        grants: Vec<(String, String, u64)>,
        removed: &[String],
        retained: Option<Value>,
    ) -> Result<Self> {
        let seq = entry.seq;
        let (mut next, ended) = self.without(grants, seq)?;
        self.check_removed(removed, &ended)?;
        for (index, change) in self.check_writing(&next, Brought::default(), entry.issued, seq, seq, retained)? {
            next.note_what_stood(self, index, &change);
            next.members[index].writing.push(change);
        }
        if ended.iter().any(|id| self.may_refuse(id)) {
            next.keep_laws_of(self, seq);
        }
        if self.is_v1() && !ended.is_empty() {
            next.before.entry(seq).or_default().of_ended = true;
        }
        Ok(next)
    }

    /// The grants by which these members are in.
    fn grants_of(&self, members: &[String]) -> Result<Vec<(String, String, u64)>> {
        for id in members {
            let m = self
                .latest_member(id)
                .filter(|m| m.revoked_seq.is_none())
                .ok_or_else(|| malformed("member.remove of a member that isn't current"))?;
            require(m.home == HomeStatus::NotHome, HOME_STAYS)?;
        }
        let me = self.account().as_str();
        let law = self.standing_law();
        let theirs = law.grants.iter().filter(|g| members.contains(&g.id));
        Ok(theirs.map(|g| (me.to_owned(), g.id.clone(), g.since)).collect())
    }

    /// Whom ending `member` ends: itself, whoever came in under its grants, and so on.
    pub(crate) fn ended_with(&self, member: &str) -> Result<Vec<String>> {
        let grants = self.grants_of(&[member.to_owned()])?;
        Ok(self.without(grants, self.seq() + 1)?.1)
    }

    /// Whether a key is in no more: no member, in no rule of the law, and holding no grant.
    fn holds_nothing(&self, id: &str) -> bool {
        let owned = self.constitution.owned.iter().map(|(id, law)| (id.as_str(), &law.0));
        self.latest_member(id).is_none_or(|m| m.revoked_seq.is_some())
            && !ruled_by(self.law_in_force(), id)
            && !std::iter::once((self.account().as_str(), self.law_in_force()))
                .chain(owned)
                .flat_map(|(account, law)| law.grants.iter().filter(move |g| !self.has_ended(account, g)))
                .any(|g| {
                    g.holder.keys().iter().any(|key| key == id)
                        || self.speakers(&g.holder).is_some_and(|keys| keys.contains(id))
                })
    }

    /// Whether a member is named anywhere but as the holder of its own grant: in a rule or another
    /// grant, of the library or an account it owns. A grant that has ended names nobody, and one that is
    /// only past its date still does. Its own grant counts too once it is more than membership: held with
    /// others, by a rule, or for acts beside `member` and those that limit its records.
    pub(super) fn named_beside(&self, id: &str) -> bool {
        let me = self.account().as_str();
        let owned = self.constitution.owned.iter().map(|(id, law)| (id.as_str(), &law.0));
        std::iter::once((me, self.law_in_force())).chain(owned).any(|(account, law)| {
            ruled_by(law, id)
                || law.grants.iter().filter(|g| !self.has_ended(account, g)).any(|g| {
                    let own = account == me
                        && g.id == id
                        && matches!(&g.holder, Validator::Key(key) if key == id)
                        && g.acts.iter().all(|act| act == "member" || parse_record_act(act).is_some());
                    !own && g.holder.keys().iter().any(|key| key == id)
                })
        })
    }

    /// Members ended by signers the law lets do that without a change of law (`member.remove`), or
    /// that let them in ([`State::check_own_end`]).
    /// `removed` names all of them, so nobody ends unsaid. A change that waits stands: it may
    /// end the same member, and can't bring one back.
    pub(super) fn end_members(
        &self,
        entry: &Entry,
        statement: &colophon_law::model::Statement,
        removed: &[String],
    ) -> Result<Self> {
        require(
            statement.what == colophon_law::model::What::Act(super::MEMBER_REMOVE.into()),
            "expected the act that ends members",
        )?;
        require(!removed.is_empty(), "member.remove says whom it ends")?;
        let mut next = self.end_grants(entry, self.grants_of(removed)?, removed, None)?;
        next.constitution
            .put_out
            .extend(removed.iter().map(|id| (id.clone(), entry.seq)));
        Ok(next)
    }

    /// A joint act or a departure: `told` is what its signers signed.
    pub(super) fn apply_together(
        &self,
        entry: &Entry,
        told: &Signable,
        mut fields: Obj,
        asked: Asked,
    ) -> std::result::Result<Self, Outcome> {
        require(self.is_v1(), "only a 1.0 library holds this statement")?;
        require(fields.array("keys")?.is_empty(), "this act brings in no keys")?;
        let proofs: BTreeMap<String, Value> = serde_json::from_value(fields.value("evidence")?)
            .map_err(|_| malformed("expected law evidence by signer ID"))?;
        let leaves = matches!(told, Signable::Leave(_));
        let removed = removed_members(fields.opt_value("removed")?, leaves)?;
        let retained = fields.opt_value("retained")?;
        require(retained.is_none() || leaves, "only an end of access retains writing")?;
        fields.finish_closed()?;

        let directory = if leaves {
            Cow::Owned(self.leaving_directory()?)
        } else {
            Cow::Borrowed(self.signer_directory())
        };
        let keys = self.verify_votes(
            entry,
            leaves.then_some(entry.issued),
            &told.bytes(),
            &directory,
            &proofs,
            &self.prepared,
        )?;
        let world = self.world();
        let held_here = |accounts: Vec<&String>| {
            require(
                accounts.into_iter().all(|account| self.holds_law_of(account)),
                "the statement names an account whose law is not in this history",
            )
        };
        match told {
            Signable::Leave(s) => {
                held_here(s.seen.iter().map(|(a, _)| a).chain([&s.target]).collect())?;
                // The grants that ended are already out of `world`.
                let given = world.law(&s.target).and_then(|law| grant(law, &s.grant));
                if !ruled_leave(&world, &[], evidence::DOMAIN, &keys, s)
                    || !given.is_some_and(|g| self.may_give_up(&keys, &g.holder))
                {
                    return Err(bad_signature("only all who hold a grant end it this way").into());
                }
                let grant = (s.target.clone(), s.grant.clone(), s.since);
                let mut next = self.end_grants(entry, vec![grant], &removed, retained)?;
                // Who goes with its last grant is out, as whoever it ended with it.
                let out: Vec<String> =
                    removed.into_iter().chain(keys.into_iter().filter(|id| next.holds_nothing(id))).collect();
                next.constitution.put_out.extend(out.into_iter().map(|id| (id, entry.seq)));
                Ok(next)
            }
            Signable::Joint(s) => {
                held_here(
                    s.seen.iter().map(|(a, _)| a).chain(s.parts.iter().map(|(a, _)| a)).collect(),
                )?;
                require(
                    s.parts.iter().all(|(_, act)| super::ordinary(act)),
                    "use the operation of that name",
                )?;
                require(
                    s.parts.iter().all(|(account, act)| world.everyday(account, act))
                        || entry.env.value["revision"].as_u64() == Some(self.law_revision()),
                    "law revision does not match",
                )?;
                permitted(self.answer_joint(&keys, s, asked), "a part of the joint act is not permitted")?;
                Ok(self.clone())
            }
            _ => Err(malformed("expected a joint act or a departure").into()),
        }
    }
}
