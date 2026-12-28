//! Records held here whose writer is out, which the entry that ended it didn't keep, and which no home is known to have.
//! What a device wrote and never sent under an earlier key of its own is the usual case (`unsent.rs`).
//!
//! **They don't leave this device unasked** (`Engine::waits_for_its_person`). That is the guard, and it doesn't turn on
//! any clock.
//!
//! **Nor do their clocks count here**, so that nothing waits for them. If they counted, this device alone would take a
//! record far above the rest for one within the bound ([`crate::v05::records::Reach`]). Whatever it wrote next would lie
//! above that one, and nobody else would count it until they had the old records too.
//!
//! In a library with a home, "nobody else has them" is what the homes list. Until a device has read that list, and for a
//! record that reached it by a shared folder and no home yet, it counts less than others do. That ends with the listing. In a
//! library without a home nothing would end it, so there everything counts, and what a device writes in that time can be
//! measured from such a record.
//!
//! **What this device wrote on top of one stays here too** once there is a home, for good. It could have no effect there,
//! until the others' clocks had caught up: then it would come up over all that was written since, and nobody would have said
//! yes to that. So it has no effect here either and is in the list the person picks from ([`super::UnsentChanges`]). What the
//! device writes from then on goes, and doesn't name it as the one before ([`Account::own_tips`]). One a home has already can't be held any more
//! (`Notices::held_back` says so).
use super::{Account, Changes};
use crate::v05::live::ClockKey;
use crate::v05::records::{Judged, Outcome};
use crate::v05::Reason;
use crate::v05::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Records by section and place in the order of clocks, with their paths.
pub(crate) type Left = BTreeMap<String, BTreeMap<ClockKey, String>>;

impl Account {
    /// Whether the record at `path` is of a writer who is out, and not one that its end kept. It says nothing of homes.
    pub(crate) fn left_by_one_out(&self, path: &str, bytes: &[u8]) -> bool {
        self.judged_exact(path, bytes).is_some_and(|j| self.is_left(j))
    }

    fn is_left(&self, j: &Judged) -> bool {
        // One that the end of its writer kept has reserved its place.
        !j.reserved
            && j.author.as_ref().is_some_and(|author| {
                author != self.me.id() && self.d.auth.member(author).is_some_and(|m| m.revoked_seq.is_some())
            })
    }

    /// Those records, by section and place, with their paths. `at_a_home`: whether a home is known to have a path.
    pub(crate) fn left_behind_by_others(&self, at_a_home: &dyn Fn(&str) -> bool) -> Left {
        let mut out = Left::new();
        for j in self.d.judgement.records.iter().filter(|j| self.is_left(j) && !at_a_home(&j.path)) {
            if let (Some(author), Some(ns), Some(id)) = (&j.author, &j.namespace, &j.id) {
                out.entry(ns.clone()).or_default().insert((j.clock, author.clone(), id.clone()), j.path.clone());
            }
        }
        out
    }

    /// The paths of the records whose clocks don't count here now: all of `left_behind_by_others`, and those of this
    /// device that stayed so far.
    pub(crate) fn uncounted_now(&self, at_a_home: &dyn Fn(&str) -> bool) -> BTreeSet<String> {
        if !self.d.auth.state().is_v1() {
            return BTreeSet::new();
        }
        let left = self.left_behind_by_others(at_a_home).into_values().flat_map(BTreeMap::into_values);
        let mine = format!("ops/{}/", self.me.id());
        let stayed = self.uncounted.iter().filter(|path| path.starts_with(&mine) && !at_a_home(path));
        let mut out: BTreeSet<String> = left.chain(stayed.cloned()).collect();
        // Where the saved state is gone, the records still say which ones were stepped over.
        for (ns, left) in self.left_behind_by_others(at_a_home) {
            let lowest = left.keys().next().map_or(0, |key| key.0);
            let (aside, own) = self.stepped_over(&ns);
            let stay = own.into_iter().filter(|(digest, j)| aside.contains(digest) && j.clock > lowest && !at_a_home(&j.path));
            out.extend(stay.map(|(_, j)| j.path.clone()));
        }
        out
    }

    /// The records of this device in `ns` by digest, and which of them were stepped over: what it wrote next has the same
    /// one before it, though it is later, and a lower clock. What goes on from such a one falls with it.
    fn stepped_over(&self, ns: &str) -> (BTreeSet<&str>, BTreeMap<&str, &Judged>) {
        let mine = self.d.judgement.records.iter().filter(|j| {
            j.author.as_deref() == Some(self.me.id())
                && j.namespace.as_deref() == Some(ns)
                && !j.live
                && !matches!(j.outcome, Outcome::Invalid(_))
        });
        let own: BTreeMap<&str, &Judged> = mine.filter_map(|j| Some((j.digest.as_deref()?, &**j))).collect();
        let mut after: BTreeMap<Option<&str>, Vec<(&str, &Judged)>> = BTreeMap::new();
        for (digest, j) in &own {
            after.entry(j.previous.as_deref()).or_default().push((digest, j));
        }
        let over = |a: &Judged, b: &Judged| b.clock < a.clock && b.created_ms >= a.created_ms;
        let mut next: Vec<&str> = own.iter().filter(|(_, j)| self.uncounted.contains(&j.path)).map(|(digest, _)| *digest).collect();
        for beside in after.values().filter(|beside| beside.len() > 1) {
            next.extend(beside.iter().filter(|(_, a)| beside.iter().any(|(_, b)| over(a, b))).map(|(digest, _)| *digest));
        }
        let mut aside = BTreeSet::new();
        while let Some(digest) = next.pop() {
            if aside.insert(digest) {
                next.extend(after.get(&Some(digest)).into_iter().flatten().map(|(digest, _)| *digest));
            }
        }
        (aside, own)
    }

    /// The ends of this device's chain in `ns`: what its next record there names as the one before, if it is one. A record
    /// that stays here is none, nor one that was stepped over: only what was written after it goes on.
    pub(super) fn own_tips(&self, ns: &str) -> Vec<String> {
        let tips = self.d.windex.tips.get(&(self.me.id().to_owned(), ns.to_owned())).map_or(&[][..], Vec::as_slice);
        let mine = format!("ops/{}/{ns}/", self.me.id());
        if tips.len() < 2 && !self.uncounted.iter().any(|path| path.starts_with(&mine)) {
            return tips.to_vec();
        }
        let (aside, own) = self.stepped_over(ns);
        let goes_on = || own.iter().filter(|(digest, _)| !aside.contains(*digest));
        let named: BTreeSet<&str> = goes_on().filter_map(|(_, j)| j.previous.as_deref()).collect();
        goes_on().filter(|(digest, _)| !named.contains(*digest)).map(|(digest, _)| (*digest).to_owned()).collect()
    }

    /// The records of this device that lie too far above the rest to have effect, or stay here because they did.
    pub(crate) fn too_far_ahead(&self) -> impl Iterator<Item = &Judged> {
        let mine = |j: &&Judged| j.author.as_deref() == Some(self.me.id()) && too_far(j);
        self.d.judgement.records.iter().map(|j| &**j).filter(mine)
    }

    /// Whether the record at `path` is one of those.
    pub(crate) fn is_too_far_ahead(&self, path: &str, bytes: &[u8]) -> bool {
        self.judged_exact(path, bytes).is_some_and(|j| j.author.as_deref() == Some(self.me.id()) && too_far(j))
    }

    /// Judge without the clocks of the records at these paths. What that changed, unless they are the same as before.
    pub(crate) fn leave_uncounted(&mut self, paths: BTreeSet<String>) -> Result<Option<Changes>> {
        if paths == *self.uncounted {
            return Ok(None);
        }
        let before = std::mem::replace(&mut self.uncounted, Arc::new(paths));
        self.rebuild_in_place().map(Some).inspect_err(|_| self.uncounted = before)
    }

    /// The paths of the records whose clocks don't count here.
    pub(crate) fn uncounted(&self) -> &BTreeSet<String> {
        &self.uncounted
    }
}

fn too_far(j: &Judged) -> bool {
    j.outcome == Outcome::Refused(Reason::ClockJump.as_str())
}
