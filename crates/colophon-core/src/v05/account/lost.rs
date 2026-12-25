//! Changes of the library that came second (§8.6). Two devices of an owner can each change the library on one
//! tip. One entry stands. The other did not happen, whatever its device showed meanwhile, and a namespace key it
//! made is no key of the library. Both are kept, and the host is told.
//!
//! Where the one that lost ended someone's reading and they read on, what was written since for that section
//! stays on the device until the person ends it again, or answers that they may stay.
use super::{Account, Identity};
use crate::v05::history::home::verify_branch;
use crate::v05::history::{parse_entry, Entry, Objects, State};
use crate::v05::records::{OperationHeader, Outcome};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

/// One change that did not happen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostChange {
    /// Its entry digest.
    pub id: String,
    /// What it was, as the library's story names it.
    pub event: String,
    /// The same in words, with names.
    pub text: String,
}

/// What came of changes held here that lost to another device's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameSecond {
    /// The changes that did not happen and the person has not answered, oldest first. New namespace keys and
    /// their shares alone are left out, since they are made again unasked.
    pub changes: Vec<LostChange>,
    /// The members and keys whose reading these changes ended, and who read on.
    pub still_in: Vec<String>,
    /// How many records written since are held here for the sections those read. No session on these files sends
    /// them until the person ends that reading again or answers ([`Account::answer_came_second`]). An account doesn't
    /// know what its homes have; [`crate::v05::engine::Engine::notices`] leaves that out.
    pub held: u64,
    /// How many records this member wrote under a change that came second and that the library can't take. No
    /// other device reads them, and this one doesn't show them.
    pub waiting: u64,
}

/// A verified history from the entry both hold to one that lost.
#[derive(Debug)]
struct Lost {
    first: u64,
    /// Oldest first.
    changes: Vec<Entry>,
    /// Who read which section before it and not after.
    ended: BTreeSet<(String, String)>,
}
/// What no session on these files sends a home, whoever wrote it: a record cites a seq, and only its author knows
/// which entry was meant.
#[derive(Debug, Default)]
pub(crate) struct HeldRecords {
    /// Each section someone reads on in, with the seq from which.
    sections: BTreeMap<String, u64>,
    /// Those who read on. What they write themselves is no secret from them, and a removal made again may name it.
    still_in: BTreeSet<String>,
}
impl HeldRecords {
    /// Whether anything of `namespace` is held.
    pub(crate) fn section(&self, namespace: &str) -> bool {
        self.sections.contains_key(namespace)
    }

    /// Whether the record in `bytes` is held.
    pub(crate) fn holds(&self, bytes: &[u8]) -> bool {
        !self.sections.is_empty()
            && OperationHeader::parse(bytes).is_ok_and(|(h, _)| {
                self.sections.get(&h.namespace).is_some_and(|first| h.authority >= *first)
                    && !self.still_in.contains(&h.author)
            })
    }
}

/// The histories that lost, by their last entry: `None` for one that does not verify. Entries never change.
#[derive(Debug, Default)]
pub(super) struct LostCache(Mutex<BTreeMap<String, Option<Arc<Lost>>>>);

impl Account {
    /// The entries held that are not on the branch that stands, by digest.
    fn lost_entries(&self) -> BTreeMap<String, Entry> {
        let branch = &self.d.verdict.branch;
        if self.objects.entries.len() <= branch.len() {
            return BTreeMap::new();
        }
        let stands: BTreeSet<&String> = branch.iter().collect();
        let held = self.objects.entries.iter().filter_map(|bytes| parse_entry(bytes).ok());
        let mut beside: Vec<Entry> = held.filter(|e| !stands.contains(&e.env.digest)).collect();
        beside.sort_by_key(|e| e.seq);
        let mut lost = BTreeMap::new();
        for e in beside {
            let Some(previous) = &e.previous else { continue };
            // One past the branch only waits, unless it goes on from one that lost.
            if (e.seq <= branch.len() as u64 && stands.contains(previous)) || lost.contains_key(previous) {
                lost.insert(e.env.digest.clone(), e);
            }
        }
        lost
    }

    /// Whether an entry at `seq` is held that is not the one that stands.
    pub(crate) fn lost_entry_at(&self, seq: u64) -> bool {
        let branch = &self.d.verdict.branch;
        self.objects.entries.len() > branch.len()
            && self.objects.entries.iter().any(|bytes| {
                parse_entry(bytes).is_ok_and(|e| e.seq == seq && !branch.contains(&e.env.digest))
            })
    }

    /// The histories that lost, each to the last entry of it that verifies. An envelope only claims its signers, and
    /// anyone who can add a file or an answer can claim.
    fn lost_histories(&self) -> Vec<Arc<Lost>> {
        let lost = self.lost_entries();
        let mut latest: Vec<&Entry> = lost.values().collect();
        latest.sort_by(|a, b| (b.seq, &b.env.digest).cmp(&(a.seq, &a.env.digest)));
        let mut told: BTreeSet<&String> = BTreeSet::new();
        let mut out = Vec::new();
        for tip in latest {
            if told.contains(&tip.env.digest) {
                continue;
            }
            let mut chain = vec![tip];
            while let Some(before) = chain.last().and_then(|e| lost.get(e.previous.as_ref()?)) {
                chain.push(before);
            }
            if let Some(history) = self.lost_history(&chain) {
                told.extend(chain.iter().map(|e| &e.env.digest));
                out.push(history);
            }
        }
        out
    }

    /// `chain` is latest first.
    fn lost_history(&self, chain: &[&Entry]) -> Option<Arc<Lost>> {
        let (tip, first) = (chain.first()?, chain.last()?);
        let mut cache = self.lost.0.lock().unwrap_or_else(PoisonError::into_inner);
        let found = cache.entry(tip.env.digest.clone()).or_insert_with(|| {
            // The heads held speak for the history that stands.
            let objects = Objects { heads: Vec::new(), ..self.objects.clone() };
            let state = |digest: &String| {
                verify_branch(&objects, &self.persisted, digest, self.now_ms)
                    .ok()
                    .filter(|state| state.history().last() == Some(digest))
            };
            let after = state(&tip.env.digest)?;
            let before = state(first.previous.as_ref()?)?;
            let after = readers(&after, self.now_ms);
            Some(Arc::new(Lost {
                first: first.seq,
                changes: chain.iter().rev().map(|e| (*e).clone()).collect(),
                ended: readers(&before, self.now_ms).into_iter().filter(|r| !after.contains(r)).collect(),
            }))
        });
        found.clone()
    }

    /// The person was shown the changes that came second with these IDs, and lets who they would have ended stay.
    /// The host keeps the IDs and gives all of them each time it opens the library.
    pub fn answer_came_second(&mut self, changes: impl IntoIterator<Item = String>) {
        self.answered = changes.into_iter().collect();
    }

    fn unanswered<'a>(&self, history: &'a Lost) -> Vec<&'a Entry> {
        let shares = |e: &Entry| {
            let v = &e.env.value;
            v["kind"] == "rekey" || (v["kind"] == "renew" && v["expires"].is_null())
        };
        history.changes.iter().filter(|e| !shares(e) && !self.answered.contains(&e.env.digest)).collect()
    }

    /// Whose ended reading goes on, and in which section, with the seq from which records are held.
    fn read_on(&self, histories: &[Arc<Lost>]) -> Vec<(String, String, u64)> {
        let mut out = Vec::new();
        let mut now = None;
        for h in histories.iter().filter(|h| !h.ended.is_empty() && !self.unanswered(h).is_empty()) {
            let state = self.d.auth.state();
            let now = now.get_or_insert_with(|| readers(state, self.now_ms));
            // Ended again since, and let in anew, is not reading on.
            let ended_since = |id: &str| {
                let mut records = state.members().iter().filter(|m| m.request.member_id() == id);
                records.any(|m| m.revoked_seq.is_some_and(|at| at >= h.first))
            };
            let on = h.ended.iter().filter(|r| now.contains(r) && !ended_since(&r.0));
            out.extend(on.map(|(id, ns)| (id.clone(), ns.clone(), h.first)));
        }
        out
    }

    /// What is held for the person's answer.
    pub(crate) fn held_records(&self) -> HeldRecords {
        held_records(self.read_on(&self.lost_histories()))
    }

    /// The paths of the admitted records that are held.
    pub(crate) fn held_paths(&self) -> Vec<&str> {
        let held = self.held_records();
        let judged = self.d.judgement.records.iter().zip(&self.records);
        let admitted = judged.filter(|(j, _)| !j.live && matches!(j.outcome, Outcome::Admitted));
        admitted.filter(|(_, r)| held.holds(&r.bytes)).map(|(_, r)| r.path.as_str()).collect()
    }

    /// What the host tells the person of changes that came second. `None` when there is nothing to tell.
    pub(super) fn came_second(&self) -> Option<CameSecond> {
        let histories = self.lost_histories();
        let first = histories.iter().map(|h| h.first).min()?;
        let mut changes: Vec<&Entry> = histories.iter().flat_map(|h| self.unanswered(h)).collect();
        changes.sort_by_key(|e| e.seq);
        changes.dedup_by(|a, b| a.env.digest == b.env.digest);
        let still_in = held_records(self.read_on(&histories)).still_in.into_iter().collect();
        let mut out = CameSecond { still_in, held: self.held_paths().len() as u64, ..CameSecond::default() };
        out.changes = changes
            .into_iter()
            .map(|e| {
                let (event, text) = self.entry_line(&e.env.value);
                LostChange { id: e.env.digest.clone(), event: event.into(), text }
            })
            .collect();
        let Identity::Member(me) = &self.me else { return Some(out).filter(|o| !o.changes.is_empty()) };
        for (j, r) in self.d.judgement.records.iter().zip(&self.records) {
            if j.author.as_ref() != Some(me) || j.live {
                continue;
            }
            match j.outcome {
                // A key number the history that stands doesn't know, what another key of that number sealed, a seq
                // it has not come to, or access only the lost change gave.
                Outcome::Refused("wrongEpoch" | "invalidPayload" | "notGranted") | Outcome::Held("authorityBehind") => {
                    let cites = OperationHeader::parse(&r.bytes).is_ok_and(|(h, _)| h.authority >= first);
                    out.waiting += u64::from(cites);
                }
                _ => {}
            }
        }
        (!out.changes.is_empty() || out.waiting > 0).then_some(out)
    }
}

fn held_records(read_on: Vec<(String, String, u64)>) -> HeldRecords {
    let mut out = HeldRecords::default();
    for (id, ns, first) in read_on {
        out.still_in.insert(id);
        let at = out.sections.entry(ns).or_insert(first);
        *at = first.min(*at);
    }
    out
}

/// Every key and member that reads, with each section it reads. The keys of the library read all of them.
fn readers(state: &State, at_ms: i64) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for ns in state.namespaces() {
        let members = state.members().iter().filter(|m| state.member_reads_at(m, ns, at_ms));
        let ids = members.map(|m| m.request.member_id()).chain(state.signer_directory().keys().cloned());
        out.extend(ids.filter(|id| !state.suspended(id, at_ms)).map(|id| (id, ns.clone())));
    }
    out
}
