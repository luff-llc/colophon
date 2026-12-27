//! Records held here that nobody else can have, and whose clocks therefore count for nothing here either: a member that
//! is out wrote them, the entry that ended it kept none of them, and no home has them. What a device wrote and never
//! sent under an earlier key of its own is the usual case (`unsent.rs`).
//!
//! If they counted, this device alone would take a record far above the rest for one within the bound on clocks
//! ([`crate::v05::records::Reach`]). Whatever it wrote next would lie above that one, and nobody else would count it
//! until they had the old records too. So this device would have to hand those in, and nobody asked its person.
//!
//! In a library with a home, "nobody else" is what the homes list. Until a device has read that list, and for a record that
//! reached it by a shared folder and no home yet, it counts less than others do. That ends with the listing, or once the
//! device whose record rests on such a one has handed both in. In a library without a home nothing would end it, so there
//! everything counts.
use super::{Account, Changes};
use crate::v05::live::{AtHome, ClockKey, DurableIndex};
use crate::v05::records::Reach;
use crate::v05::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

impl Account {
    /// The paths of the records whose clocks don't count here now. `at_a_home`: whether a home is known to have a path.
    ///
    /// A record that something this device wrote before is measured from still counts: that was signed while its writer
    /// was in, and would have no effect without it.
    pub(crate) fn uncounted_now(&self, at_a_home: &dyn Fn(&str) -> bool) -> BTreeSet<String> {
        let auth = &self.d.auth;
        let me = self.me.id();
        let mut out = BTreeSet::new();
        if !auth.state().is_v1() {
            return out;
        }
        let mut sections: BTreeMap<&str, BTreeMap<ClockKey, &str>> = BTreeMap::new();
        for j in &self.d.judgement.records {
            let (Some(author), Some(ns), Some(id)) = (&j.author, &j.namespace, &j.id) else { continue };
            // One that the end of its writer kept has reserved its place.
            if !j.reserved
                && author != me
                && auth.member(author).is_some_and(|m| m.revoked_seq.is_some())
                && !at_a_home(&j.path)
            {
                sections.entry(ns).or_default().insert((j.clock, author.clone(), id.clone()), &j.path);
            }
        }
        for (ns, mut left) in sections {
            let clocks = self.d.judgement.records.iter().filter(|j| {
                j.namespace.as_deref() == Some(ns) && (j.reach != Reach::None || self.uncounted.contains(&j.path))
            });
            let clocks = clocks.filter_map(|j| Some((j.clock, j.author.clone()?, j.id.clone()?))).collect();
            let live = self.d.live.heads.iter().filter(|head| head.author == me && head.namespace == ns);
            let home = AtHome {
                lacks: left.keys().cloned().collect(),
                live: live.map(|head| (head.generation, head.author.clone(), head.id.clone())).collect(),
                ..AtHome::default()
            };
            for key in DurableIndex::of_clocks(ns, clocks).built_on(ns, me, &home) {
                left.remove(&key);
            }
            out.extend(left.into_values().map(str::to_owned));
        }
        out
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
