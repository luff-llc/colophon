//! A member may keep reading after its permission to write or propose has ended.
//! Each loss closes one interval with the exact headers the owner approved.

use super::{carries_member, state::WriteChange, Access, Carried, Entry, Law, LawsBefore, Obj, State};
use crate::v05::{
    encoding::is_digest, malformed, records::KeptSet, require, write::records::MAX_KEPT_DIGESTS,
    Result,
};
use crate::v05::member_link::MemberLink;
use colophon_law::modules::grants::{record_act, RecordAct};
use colophon_law::rules::Answer;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// What a `retained` row is about, in the order rows about one namespace have.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Writing {
    /// The permission to write.
    Write,
    /// The permission to suggest.
    Propose,
    /// Not a permission: that what the member writes or suggests counts as from one of the
    /// owner's devices.
    Owner,
}
impl Writing {
    /// Its name in a row.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Propose => "propose",
            Self::Owner => "owner",
        }
    }
    /// The one a row names.
    pub fn named(level: &str) -> Option<Self> {
        [Self::Write, Self::Propose, Self::Owner].into_iter().find(|w| w.as_str() == level)
    }
    fn of(need: Access) -> Self {
        if need == Access::Propose { Self::Propose } else { Self::Write }
    }
}

/// Member, namespace and what of its writing there.
pub type Scope = (String, String, Writing);

/// What an entry brings, beside its law, that decides who keeps writing, and as whom.
#[derive(Clone, Copy, Default)]
pub(crate) struct Brought<'a> {
    /// Whether it is a change of law, which closes what ran out before it. Ending one grant says
    /// nothing of others.
    pub law: bool,
    pub links: &'a [Value],
    pub access: &'a [(String, i64)],
}

/// Later than any date a record may have.
const LAST_MS: i64 = crate::v05::write::DATE_RANGE_MS.1;

/// The most chain heads one lost permission names, as for a removed member (§9.5).
pub const MAX_RETAINED_HEADS: usize = 16;

/// What a closed permission says of one record written before it closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retained {
    /// Named by the entry. With a seq, it stays only if the law before that entry allowed it.
    Kept(Option<u64>),
    Lost,
    /// A header between a named head and this record is not held yet.
    Unavailable,
    /// Written before the permission ran out by itself. No entry has closed it since, so a
    /// later one still may. With a seq, as for [`Self::Kept`].
    InTime(Option<u64>),
    /// The permission stayed, and a change of its rules may have kept this record: a header
    /// between a named head and it is not held yet. Where the law in force says no, that is why.
    MaybeKept,
}

/// What a change of law does to one writing permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Turn {
    /// Taken away, or in a 1.0 library run out by itself at `until`: the entry says what is kept.
    Closes { until: Option<i64> },
    /// Given, where it was not in force before.
    Opens,
    /// It had run out by itself at `until`, with no entry to say so. The change gives it back
    /// (`again`) or, in a library founded before 1.0, leaves less than it was.
    RanOut { until: i64, again: bool },
    /// It stays, given by a rule, and the change of law names what is kept of what was written
    /// before. Whoever may only end a grant can't: it would keep what the rules had refused.
    Stays,
}

/// What a waiting change does, once it is in force, to writing it says nothing of.
#[derive(Debug, Default)]
pub(crate) struct Unsaid {
    /// The permissions it closes with nothing kept.
    pub closed: Vec<Scope>,
    /// The permissions that stay, but ran out by a date the change sets, and the last moment of
    /// each: what was written later is lost.
    pub ran_out: Vec<(Scope, i64)>,
}

/// The namespace and digest of the newest record of one chain.
pub(crate) type ChainHead = (String, String);

/// Those of these changes in which the permission stays.
fn scopes_that_stay(changes: BTreeMap<Scope, (usize, Turn)>) -> Vec<Scope> {
    changes.into_iter().filter_map(|(scope, (_, turn))| (turn == Turn::Stays).then_some(scope)).collect()
}

/// Sorted, distinct digests.
fn digests_in(values: Vec<Value>) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::with_capacity(values.len());
    for value in values {
        let Value::String(digest) = value else {
            return Err(malformed("expected a retained digest"));
        };
        require(
            is_digest(&digest) && out.last().is_none_or(|last| last < &digest),
            "retained digests must be sorted and distinct SHA-256 digests",
        )?;
        out.push(digest);
    }
    Ok(out)
}

/// The permissions these rows are about.
fn scopes_of(rows: &[Value]) -> BTreeSet<Scope> {
    let text = |row: &Value, name: &str| row[name].as_str().map(str::to_owned);
    rows.iter()
        .filter_map(|row| {
            let level = Writing::named(row["level"].as_str()?)?;
            Some((text(row, "member")?, text(row, "namespace")?, level))
        })
        .collect()
}

/// Whether a `retained` row is about this permission.
fn row_is(row: &Value, member: &str, namespace: &str, level: Writing) -> bool {
    row["member"] == member
        && row["namespace"] == namespace
        && row["level"] == level.as_str()
}

impl State {
    /// Whether the permission a `retained` row is about closed after entry `signed`.
    fn closed_since(&self, row: &Value, signed: u64) -> bool {
        self.members.iter().filter(|m| row["member"] == m.request.member_id()).any(|m| {
            m.revoked_seq.is_some_and(|seq| seq > signed)
                || m.writing.iter().any(|c| {
                    c.seq > signed
                        && c.closes()
                        && row_is(row, &m.request.member_id(), &c.namespace, c.level)
                })
        })
    }

    /// The rows of a waiting change about writing that is still open.
    fn still_to_close(&self, proposal: &str, rows: Vec<Value>) -> Result<Vec<Value>> {
        let signed = self.waiting_proposal(proposal)?.seq;
        Ok(rows.into_iter().filter(|row| !self.closed_since(row, signed)).collect())
    }

    /// The permissions that need an approved snapshot, in signed row order.
    pub(crate) fn writing_lost(
        &self,
        law: &Law,
        founded: &BTreeMap<String, Law>,
        brought: Brought<'_>,
        at_ms: i64,
    ) -> Vec<Scope> {
        self.writing_lost_in(&self.preview_law(law, founded), brought, at_ms)
    }

    pub(super) fn writing_lost_in(&self, next: &Self, brought: Brought<'_>, at_ms: i64) -> Vec<Scope> {
        self.writing_changes(next, brought, at_ms, &BTreeSet::new())
            .into_iter()
            .filter_map(|(scope, (_, turn))| matches!(turn, Turn::Closes { .. }).then_some(scope))
            .collect()
    }

    /// Compare effective permissions across all accounts the key runs. Terms are an
    /// independent ceiling. Widening them has its own history at the cited sequence.
    /// `named` are the permissions the entry has a row for.
    fn writing_changes(
        &self,
        next: &Self,
        brought: Brought<'_>,
        at_ms: i64,
        named: &BTreeSet<Scope>,
    ) -> BTreeMap<Scope, (usize, Turn)> {
        let mut changes = BTreeMap::new();
        let next_law = next.standing_law();
        for (index, scope, need) in self.permissions() {
            let (id, ns, _) = &scope;
            // A member whose grant ends uses the separate removal rule.
            if !carries_member(&next_law, id) {
                continue;
            }
            if self.is_v1() && need == Access::Propose && self.stops_being_an_owners(next, brought, id) {
                changes.insert((id.clone(), ns.clone(), Writing::Owner), (index, Turn::Closes { until: None }));
            }
            let renewed = brought.access.iter().any(|(member, end)| member == id && at_ms <= *end);
            let before = self.law_lets_write(id, ns, need, at_ms) && !self.is_over(index, at_ms);
            let after = next.law_lets_write(id, ns, need, at_ms) && (renewed || !self.is_over(index, at_ms));
            let ran_out = || self.ran_out_at(index, ns, need, at_ms);
            let turn = match (before, after) {
                (true, true) => {
                    (self.is_v1() && brought.law && named.contains(&scope) && next.writes_by_a_rule(id, ns, need, at_ms)).then_some(Turn::Stays)
                }
                (true, false) => Some(Turn::Closes { until: None }),
                (false, true) => {
                    Some(ran_out().map_or(Turn::Opens, |until| Turn::RanOut { until, again: true }))
                }
                (false, false) if self.is_v1() => ran_out().filter(|_| brought.law).map(|until| Turn::Closes { until: Some(until) }),
                // The law in force later says the same of what was written in time.
                (false, false) => ran_out()
                    .filter(|until| !next.law_lets_write(id, ns, need, *until))
                    .map(|until| Turn::RanOut { until, again: false }),
            };
            if let Some(turn) = turn {
                changes.insert(scope, (index, turn));
            }
        }
        changes
    }

    /// Whether a member that stays is one of the owner's devices no longer: the key that linked it
    /// left the law, or a link the change brings says it is someone else's.
    fn stops_being_an_owners(&self, next: &Self, brought: Brought<'_>, id: &str) -> bool {
        let link = brought
            .links
            .iter()
            .filter_map(|proof| MemberLink::parse(proof).ok())
            .rfind(|link| link.member == id);
        self.member_is_controller_at(id, self.seq())
            && !next.links_an_owners(id, link.as_ref().map(|link| (&link.person, link.controller.as_str())))
    }

    /// A member given a later end writes again where the end of its terms had closed that.
    pub(super) fn open_writing(&mut self, index: usize, entry: &Entry) {
        let id = self.members[index].request.member_id();
        for (_, (_, namespace, level), need) in self.permissions().into_iter().filter(|(at, ..)| *at == index) {
            let last = self.members[index].writing.iter().rev().find(|c| !c.stays && c.namespace == namespace && c.level == level);
            if last.is_some_and(WriteChange::closes) && self.law_lets_write(&id, &namespace, need, entry.issued) {
                self.members[index].writing.push(WriteChange {
                    seq: entry.seq,
                    issued_ms: entry.issued,
                    namespace,
                    level,
                    digests: None,
                    heads: Vec::new(),
                    until_ms: None,
                    stays: false,
                    asks: false,
                });
            }
        }
    }

    /// Whether the member's own terms ended before `at_ms`. A library founded before 1.0 does not
    /// ask here.
    fn is_over(&self, index: usize, at_ms: i64) -> bool {
        self.is_v1() && self.members[index].expires_ms.is_some_and(|end| at_ms > end)
    }

    /// Every writing permission in the terms of the members still in, homes aside: the member's
    /// place, the permission and the access it takes.
    fn permissions(&self) -> Vec<(usize, Scope, Access)> {
        let mut out = Vec::new();
        for (index, member) in self.members.iter().enumerate() {
            if member.revoked_seq.is_some() || member.home != super::state::HomeStatus::NotHome {
                continue;
            }
            let id = member.request.member_id();
            for entry in member.terms.records().unwrap_or_default() {
                for need in [Access::Write, Access::Propose] {
                    if entry.access >= need {
                        let scope = (id.clone(), entry.namespace.clone(), Writing::of(need));
                        out.push((index, scope, need));
                    }
                }
            }
        }
        out
    }

    /// What the waiting change `id` does to writing it says nothing of, judged as its enactment
    /// will be ([`State::check_writing`]). `law` and `effects` are the change's own
    /// ([`State::proposed_law`]).
    pub(crate) fn unsaid(
        &self,
        id: &str,
        law: &Law,
        effects: &Carried,
        now_ms: i64,
    ) -> Result<Unsaid> {
        let entry = self.waiting_proposal(id)?;
        let mut next = self.preview_law(law, &effects.accounts);
        next.keep_ended(self, entry.seq);
        let access = effects.later_ends();
        let brought = Brought { law: true, links: &effects.links, access: &access };
        let rows = self.still_to_close(id, effects.retained.clone())?;
        let changes = self.writing_changes(&next, brought, entry.issued, &scopes_of(&rows));
        let mut rows = rows.iter().peekable();
        let mut out = Unsaid::default();
        for (scope, (index, turn)) in &changes {
            if *turn == Turn::Stays {
                let (id, ns, level) = scope;
                rows.next_if(|row| row_is(row, id, ns, *level));
            }
            if !matches!(turn, Turn::Closes { .. }) {
                continue;
            }
            if self.closes_unsaid(*index, scope, entry.seq, rows.peek().copied()) {
                out.closed.push(scope.clone());
            } else {
                rows.next();
            }
        }
        for (index, scope, need) in self.permissions() {
            let (member, ns, _) = &scope;
            if changes.contains_key(&scope) || next.law_lets_write(member, ns, need, now_ms) {
                continue;
            }
            let until = next
                .ran_out_at(index, ns, need, now_ms)
                .filter(|until| self.law_lets_write(member, ns, need, until + 1));
            if let Some(until) = until {
                out.ran_out.push((scope, until));
            }
        }
        Ok(out)
    }

    /// Whether an entry closes a permission with nothing kept, for whoever signed it at `signed`
    /// could not name it: it was given later, or is lost only because a grant ended later. `row`
    /// is the next one the entry has.
    fn closes_unsaid(&self, index: usize, scope: &Scope, signed: u64, row: Option<&Value>) -> bool {
        let (id, ns, level) = scope;
        self.gained_since(index, ns, *level, signed)
            || (self.ended_since(signed) && !row.is_some_and(|row| row_is(row, id, ns, *level)))
    }

    /// The members a law would let do more, or for longer, within the terms they have.
    pub(crate) fn members_let_up(&self, law: &Law) -> Vec<String> {
        let (now, then) = (self.standing_law(), law);
        let end = |law: &Law, id: &str| {
            colophon_law::modules::grants::member_grant(law, id)
                .map(|g| g.expires.unwrap_or(u64::MAX))
        };
        let next = self.preview_law(law, &BTreeMap::new());
        let current = self.members.iter().filter(|m| m.revoked_seq.is_none());
        current
            .filter(|m| {
                let id = m.request.member_id();
                let longer = end(&now, &id).zip(end(then, &id)).is_some_and(|(a, b)| a < b);
                longer
                    || m.terms.records().unwrap_or_default().iter().any(|entry| {
                        [Access::Read, Access::Propose, Access::Write].into_iter().any(|need| {
                            let allows = |state: &Self| {
                                entry.access >= need
                                    && carries_member(&state.standing_law(), &id)
                                    && state.law_allows_records_at(&id, &entry.namespace, need, 0)
                            };
                            allows(&next) && !allows(self)
                        })
                    })
            })
            .map(|m| m.request.member_id())
            .collect()
    }

    fn law_lets_write(&self, id: &str, ns: &str, need: Access, at_ms: i64) -> bool {
        self.member_has_law_grant_at(id, false, at_ms)
            && self.could_write(id, ns, need, at_ms)
    }

    /// Whether the law gives a member this permission only where a rule says yes.
    fn writes_by_a_rule(&self, id: &str, ns: &str, need: Access, at_ms: i64) -> bool {
        let by_keys = |keys: &[String], act: &str| match self.permits_by_keys(keys, act, at_ms) {
            true => Answer::Yes,
            false => Answer::No,
        };
        self.could_write(id, ns, need, at_ms) && self.records_answer(id, ns, need, by_keys) != Answer::Yes
    }

    /// Whether the laws before the entry that makes this change might refuse something it keeps.
    fn may_be_refused(&self, index: usize, change: &WriteChange) -> bool {
        let Some(member) = self.members.get(index).filter(|_| change.asks) else { return false };
        let id = member.request.member_id();
        let need = if change.level == Writing::Write { Access::Write } else { Access::Propose };
        match change.until_ms {
            Some(until) => self.writes_by_a_rule(&id, &change.namespace, need, until),
            None => self.may_refuse(&id),
        }
    }

    /// Whether the law may refuse some of what a member writes by its terms: at some date, or
    /// where a rule says no.
    pub(super) fn may_refuse(&self, id: &str) -> bool {
        self.is_v1()
            && self.permissions().iter().filter(|(_, (member, ..), _)| member == id).any(|(_, (_, ns, _), need)| {
                let by_keys = |keys: &[String], act: &str| match self.permits_by_keys(keys, act, LAST_MS) {
                    true => Answer::Yes,
                    false => Answer::No,
                };
                !self.member_granted_at(id, false, LAST_MS) || self.records_answer(id, ns, *need, by_keys) != Answer::Yes
            })
    }

    /// Note what stood before the entry that makes this change of what `index` writes, if the law
    /// is asked about what it keeps.
    pub(super) fn note_what_stood(&mut self, before: &Self, index: usize, change: &WriteChange) {
        if !change.asks {
            return;
        }
        self.before.entry(change.seq).or_default();
        if before.may_be_refused(index, change) {
            self.keep_laws_of(before, change.seq);
        }
    }

    /// Keep the laws of `before` with the entry that keeps only what they allowed.
    pub(super) fn keep_laws_of(&mut self, before: &Self, seq: u64) {
        self.before.entry(seq).or_default().laws.get_or_insert_with(|| {
            let was = &before.constitution;
            LawsBefore { law: was.law.clone(), owned: was.owned.clone(), left: was.left.clone() }
        });
    }

    /// The seqs of the entries that keep only what the law before them allowed.
    pub(crate) fn asks_before(&self) -> impl Iterator<Item = u64> + '_ {
        self.before.keys().copied()
    }

    /// This state under the laws before entry `seq`, with the members it ended. None where they
    /// could refuse nothing the entry keeps.
    pub(crate) fn as_before(&self, seq: u64) -> Option<Self> {
        let was = self.before.get(&seq)?.laws.as_ref()?;
        let mut out = self.clone();
        out.before.clear();
        out.constitution.law = was.law.clone();
        out.constitution.owned = was.owned.clone();
        out.constitution.left = was.left.clone();
        out.members.retain(|m| m.revoked_seq.is_none_or(|out| out >= seq));
        for member in &mut out.members {
            member.revoked_seq = None;
        }
        Some(out)
    }

    /// The entry before which the law is asked about a record, for one that is kept only if it
    /// allowed it then: of several, the first. `said` is what [`Self::retained_write`] answered,
    /// and `revoked` the entry that ended its writer.
    pub(crate) fn asked_before(&self, revoked: Option<u64>, said: Option<Retained>) -> Option<u64> {
        let in_time = match said {
            Some(Retained::Kept(asks)) => return asks,
            Some(Retained::Lost | Retained::Unavailable) => return None,
            Some(Retained::InTime(asks)) => asks,
            None | Some(Retained::MaybeKept) => None,
        };
        let Some(out) = revoked else { return in_time };
        self.before.get(&out).filter(|was| was.of_ended).map(|_| in_time.unwrap_or(out))
    }

    /// The permissions that stay under `next` and that it gives by a rule, where what is asked is
    /// not what was asked before: records accepted so far may be refused under it.
    pub(crate) fn writing_asked_anew(&self, next: &Self, at_ms: i64) -> Vec<Scope> {
        if !self.is_v1() {
            return Vec::new();
        }
        let ruled = self
            .permissions()
            .into_iter()
            .filter(|(_, (id, ns, _), need)| next.writes_by_a_rule(id, ns, *need, at_ms))
            .map(|(_, scope, _)| scope)
            .collect();
        let named = scopes_that_stay(self.writing_changes(next, Brought { law: true, ..Brought::default() }, at_ms, &ruled));
        let (before, after) = (self.world(), next.world());
        named
            .into_iter()
            .filter(|(_, ns, level)| {
                let act = if *level == Writing::Write { RecordAct::Write } else { RecordAct::Propose };
                let act = record_act(ns, act);
                let me = self.account().as_str();
                super::asking::ways(&before, me, &act) != super::asking::ways(&after, me, &act)
                    || before.accounts.iter().any(|(id, law)| id != me && after.accounts.get(id) != Some(law))
            })
            .collect()
    }

    /// The last moment the law in force let a member write, for a permission that only the end
    /// of a grant took away: not one an entry closed, and not one the law never gave.
    fn ran_out_at(&self, index: usize, ns: &str, need: Access, at_ms: i64) -> Option<i64> {
        let member = &self.members[index];
        let last = member
            .writing
            .iter()
            .rev()
            .find(|c| !c.stays && c.namespace == ns && c.level == Writing::of(need));
        if last.is_some_and(WriteChange::closes) {
            return None;
        }
        let id = member.request.member_id();
        let world = self.world();
        let ends: BTreeSet<u64> =
            world.accounts.values().flat_map(|law| &law.grants).filter_map(|g| g.expires).collect();
        // A grant is live through the whole of its last second.
        let ends = ends
            .into_iter()
            .filter_map(|end| i64::try_from(end).ok()?.checked_mul(1000)?.checked_add(999));
        let mut ends: Vec<i64> = ends.chain(member.expires_ms.filter(|_| self.is_v1())).collect();
        ends.sort_unstable();
        ends.into_iter()
            .rev()
            .find(|until| *until < at_ms && !self.is_over(index, *until) && self.law_lets_write(&id, ns, need, *until))
    }

    /// Whether a home takes what member `id` writes in `ns` under this law. What it wrote before
    /// its time there ran out may still arrive later.
    pub(crate) fn may_store(&self, id: &str, ns: &str, need: Access, at_ms: i64) -> bool {
        self.could_write(id, ns, need, at_ms)
            || self
                .members
                .iter()
                .rposition(|m| m.request.member_id() == id)
                .is_some_and(|index| self.ran_out_at(index, ns, need, at_ms).is_some())
    }

    /// Whether the member's terms came to allow this writing after entry `signed`. That it is
    /// an owner's device comes with a change of law, which nothing that waits outlasts.
    fn gained_since(&self, index: usize, ns: &str, level: Writing, signed: u64) -> bool {
        let need = if level == Writing::Write { Access::Write } else { Access::Propose };
        self.members[index].record_entry_at(ns, signed).is_none_or(|entry| entry.access < need)
    }

    pub(super) fn check_writing(
        &self,
        next: &Self,
        brought: Brought<'_>,
        at_ms: i64,
        seq: u64,
        signed: u64,
        retained: Option<Value>,
    ) -> Result<Vec<(usize, WriteChange)>> {
        let mut items = match retained {
            None => Vec::new(),
            Some(Value::Array(rows)) if !rows.is_empty() => rows,
            _ => return Err(malformed("expected a nonempty retained list")),
        };
        // What closed while the change waited is settled: its own entry said what is kept.
        items.retain(|row| !self.closed_since(row, signed));
        let mut remaining = MAX_KEPT_DIGESTS;
        let mut changes = Vec::new();
        let named = scopes_of(items.as_slice());
        let mut items = items.into_iter().peekable();
        for (scope, (index, turn)) in self.writing_changes(next, brought, at_ms, &named) {
            let mut until_ms = None;
            let (digests, heads) = if turn == Turn::Opens {
                (None, Vec::new())
            } else if let Turn::RanOut { until, again } = turn {
                until_ms = Some(until);
                ((!again).then(Vec::new), Vec::new())
            } else if turn != Turn::Stays && self.closes_unsaid(index, &scope, signed, items.peek()) {
                (Some(Vec::new()), Vec::new())
            } else {
                if let Turn::Closes { until } = turn {
                    until_ms = until;
                }
                let (id, namespace, level) = &scope;
                let item = items
                    .next()
                    .ok_or_else(|| malformed("missing retained permission"))?;
                let mut row = Obj::new(item, "retained[]")?;
                require(
                    row.key_id("member")? == *id
                        && row.string("namespace")? == *namespace
                        && row.string("level")? == level.as_str(),
                    "retained must name exactly the lost permissions in order",
                )?;
                let values = row.array("digests")?;
                // Libraries founded before 1.0 listed every record.
                let heads = if self.is_v1() { row.array("heads")? } else { Vec::new() };
                row.finish_closed()?;
                require(heads.len() <= MAX_RETAINED_HEADS, "too many retained heads")?;
                require(values.len() <= remaining, "too many retained digests")?;
                remaining -= values.len();
                (Some(digests_in(values)?), digests_in(heads)?)
            };
            let asks = match turn {
                Turn::RanOut { again, .. } => again,
                Turn::Closes { .. } => !brought.law,
                _ => false,
            };
            let (_, namespace, level) = scope;
            changes.push((
                index,
                WriteChange {
                    seq,
                    issued_ms: at_ms,
                    namespace,
                    level,
                    digests,
                    heads,
                    until_ms,
                    stays: turn == Turn::Stays,
                    asks: self.is_v1() && asks,
                },
            ));
        }
        require(items.next().is_none(), "unexpected retained permission")?;
        Ok(changes)
    }

    /// What the entries after the one a record cites say of it. One that changed the rules of a
    /// permission that stayed can only keep it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn retained_write<'a>(
        &self,
        id: &str,
        ns: &str,
        proposal: bool,
        seq: u64,
        created_ms: i64,
        digest: &str,
        reached: impl Fn(usize) -> Option<&'a KeptSet>,
    ) -> Option<Retained> {
        let mut maybe = false;
        match self.interval(id, ns, proposal, seq, created_ms, digest, reached, &mut maybe) {
            None if maybe => Some(Retained::MaybeKept),
            Some(Retained::Lost) if maybe => Some(Retained::Unavailable),
            said => said,
        }
    }

    /// The first boundary after a record's cited sequence decides its interval. A
    /// reopening follows a denied interval. Only a still-open interval uses today's law.
    /// `maybe` is set where a change that kept the permission may reach back to the record.
    #[allow(clippy::too_many_arguments)]
    fn interval<'a>(
        &self,
        id: &str,
        ns: &str,
        proposal: bool,
        seq: u64,
        created_ms: i64,
        digest: &str,
        reached: impl Fn(usize) -> Option<&'a KeptSet>,
        maybe: &mut bool,
    ) -> Option<Retained> {
        let member = self.members.iter().find(|m| m.request.member_id() == id)?;
        let level = if proposal { Writing::Propose } else { Writing::Write };
        let need = if proposal { Access::Propose } else { Access::Write };
        let mut closed = false;
        let mut in_time = None;
        for (index, change) in member.writing.iter().enumerate() {
            if change.namespace != ns || change.level != level {
                continue;
            }
            if change.stays {
                let written = change.seq > seq && !closed && created_ms <= change.issued_ms;
                if written && member.record_entry_at(ns, seq).is_some_and(|entry| entry.access >= need) {
                    let set = reached(index);
                    if change.names(digest) || set.is_some_and(|set| set.digests.contains(digest)) {
                        return Some(Retained::Kept(None));
                    }
                    *maybe |= !change.heads.is_empty() && set.is_none_or(|set| set.incomplete);
                }
                continue;
            }
            if change.seq > seq {
                // It ran out by itself, so no list was signed: what was written in time stands
                // until an entry closes the permission, which then says what it keeps.
                let open = !self.is_v1() || change.digests.is_none();
                if open && change.until_ms.is_some_and(|until| !closed && created_ms <= until) {
                    in_time.get_or_insert(change.asks.then_some(change.seq));
                    continue;
                }
                if in_time.is_some() && change.digests.is_none() {
                    continue;
                }
                // Only the verifier can create a close, and only after checking
                // membership AND the old law at issue time. A prior reopen is
                // required after any denial. Also require the original terms at
                // the cited sequence and an exact signed header no later than
                // the checked grant. Revocation has its own additional kept set.
                let allowed = !closed
                    && created_ms <= change.until_ms.unwrap_or(change.issued_ms)
                    && member
                        .record_entry_at(ns, seq)
                        .is_some_and(|entry| entry.access >= need);
                let kept = Retained::Kept(change.asks.then(|| in_time.flatten().unwrap_or(change.seq)));
                return Some(match (allowed, reached(index)) {
                    (false, _) => Retained::Lost,
                    _ if change.names(digest) => kept,
                    (_, Some(set)) if set.digests.contains(digest) => kept,
                    (_, Some(set)) if set.incomplete => Retained::Unavailable,
                    _ => Retained::Lost,
                });
            }
            closed = change.digests.is_some();
        }
        if let Some(asks) = in_time {
            let permitted = member.record_entry_at(ns, seq).is_some_and(|e| e.access >= need);
            return Some(if permitted { Retained::InTime(asks) } else { Retained::Lost });
        }
        closed.then_some(Retained::Lost)
    }

    /// Whether a record counts as from one of the owner's devices: its author was one at the entry
    /// it cites, and the entry after which it was one no longer keeps the record as that.
    pub(crate) fn as_an_owners<'a>(
        &self,
        id: &str,
        ns: &str,
        seq: u64,
        digest: &str,
        reached: impl Fn(usize) -> Option<&'a KeptSet>,
    ) -> bool {
        self.member_is_controller_at(id, seq)
            && self.owners_close(id, ns, seq).is_none_or(|(index, c)| {
                c.digests.iter().flatten().any(|d| d == digest)
                    || reached(index).is_some_and(|set| set.digests.contains(digest))
            })
    }

    /// Whether no entry has decided yet what stays an owner's device's of what it wrote at `seq`.
    pub(crate) fn still_an_owners(&self, id: &str, ns: &str, seq: u64) -> bool {
        self.member_is_controller_at(id, seq) && self.owners_close(id, ns, seq).is_none()
    }

    /// The first entry after `seq` that closed what a member wrote as an owner's device.
    fn owners_close(&self, id: &str, ns: &str, seq: u64) -> Option<(usize, &WriteChange)> {
        let member = self.members.iter().find(|m| m.request.member_id() == id)?;
        let closes = |c: &WriteChange| c.seq > seq && c.namespace == ns && c.level == Writing::Owner;
        member.writing.iter().enumerate().find(|(_, c)| closes(c))
    }

    /// Whether a permission is one the member has at that time.
    pub(crate) fn may_still_write(&self, (id, ns, level): &Scope, at_ms: i64) -> bool {
        let need = match level {
            Writing::Write => Access::Write,
            Writing::Propose => Access::Propose,
            Writing::Owner => return false,
        };
        let over = self.members.iter().position(|m| m.request.member_id() == *id).is_none_or(|at| self.is_over(at, at_ms));
        !over && self.law_lets_write(id, ns, need, at_ms)
    }

    /// Whether a `retained` row is about a permission the member has under this law.
    pub(crate) fn row_stays(&self, row: &Value, at_ms: i64) -> bool {
        scopes_of(std::slice::from_ref(row)).iter().any(|scope| self.may_still_write(scope, at_ms))
    }

    /// Every permission an entry closed or put other rules on, naming chain heads: the member, its place in the member's
    /// history, and the heads with their namespace.
    pub(crate) fn retained_heads(&self) -> Vec<(String, usize, Vec<ChainHead>)> {
        let mut out = Vec::new();
        for member in &self.members {
            for (index, change) in member.writing.iter().enumerate() {
                if !change.heads.is_empty() {
                    let heads =
                        change.heads.iter().map(|d| (change.namespace.clone(), d.clone())).collect();
                    out.push((member.request.member_id(), index, heads));
                }
            }
        }
        out
    }
}
