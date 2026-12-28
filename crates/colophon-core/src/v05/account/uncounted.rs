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
//! measured from such a record. It goes to the next home alone and waits there: it has its effect, here too, once the person
//! picked the old change or the clocks there have caught up. What the device writes from then on doesn't wait with it
//! (`Notices::held_back` tells the person).
use super::{Account, Changes};
use crate::v05::live::{AtHome, ClockKey, DurableIndex};
use crate::v05::records::{Judged, Outcome, Reach};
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

    /// The fewest of `left` that something this device wrote is measured from.
    pub(crate) fn rests_on(&self, left: &Left) -> BTreeSet<String> {
        let me = self.me.id();
        let mut out = BTreeSet::new();
        for (ns, left) in left {
            let clocks = self.d.judgement.records.iter().filter(|j| {
                j.namespace.as_ref() == Some(ns) && (j.reach != Reach::None || self.uncounted.contains(&j.path))
            });
            let clocks = clocks.filter_map(|j| Some((j.clock, j.author.clone()?, j.id.clone()?))).collect();
            let live = self.d.live.heads.iter().filter(|head| head.author == me && head.namespace == *ns);
            let home = AtHome {
                lacks: left.keys().cloned().collect(),
                live: live.map(|head| (head.generation, head.author.clone(), head.id.clone())).collect(),
                ..AtHome::default()
            };
            let needed = DurableIndex::of_clocks(ns, clocks).built_on(ns, me, &home);
            out.extend(needed.iter().filter_map(|key| left.get(key).cloned()));
        }
        out
    }

    /// The paths of the records whose clocks don't count here now: all of `left_behind_by_others`. What this device wrote
    /// on top of one has no effect here either, as it has none for the others, and what it writes next doesn't wait with it.
    pub(crate) fn uncounted_now(&self, may_go: &dyn Fn(&str) -> bool) -> BTreeSet<String> {
        if !self.d.auth.state().is_v1() {
            return BTreeSet::new();
        }
        self.left_behind_by_others(may_go).into_values().flat_map(BTreeMap::into_values).collect()
    }

    /// How many records of this device in `ns` lie too far above the rest to have effect.
    pub(crate) fn too_far_ahead(&self, ns: &str) -> u64 {
        let me = self.me.id();
        let far = |j: &&Arc<Judged>| {
            j.author.as_deref() == Some(me)
                && j.namespace.as_deref() == Some(ns)
                && j.outcome == Outcome::Refused(Reason::ClockJump.as_str())
        };
        self.d.judgement.records.iter().filter(far).count() as u64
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
