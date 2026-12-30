//! Changes of the library that came second (§8.6). Two devices of an owner can each change the library on one
//! tip. One entry stands. The other did not happen, whatever its device showed meanwhile, and a namespace key it
//! made is no key of the library. Both are kept, and the host is told.
//!
//! The same goes for a change made while the home that decides could not be reached, once it comes there too late
//! for it to take (§13.1 Clock), and for what goes on from it ([`LostChange::too_late`]).
//!
//! Where the one that lost ended someone's reading and they read on, what was written since for that section
//! stays on the device until the person ends it again, or answers that they may stay.
//!
//! What this member wrote that the library can't take is written again when the person asks
//! ([`Account::begin_write_again`]).
use super::action::PendingAction;
use super::unlock::EpochAgreement;
use super::{Account, Identity};
use crate::v05::history::home::verify_branch;
use crate::v05::history::late::{late_by_heads, out_of_time, Late};
use crate::v05::history::{parse_entry, Entry, Objects, State};
use crate::v05::records::{EpochKeys, OperationHeader, Outcome, RecordAuthority};
use crate::v05::{suggest, Failure, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

/// One change of the library a host tells the person of: it did not happen, or it did although a home refused it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostChange {
    /// Its entry digest.
    pub id: String,
    /// What it was, as the library's story names it.
    pub event: String,
    /// The same in words, with names.
    pub text: String,
    /// It was made while the library's home could not be reached and came there too late for it to take, or goes on
    /// from one that did. Else another device changed the library first.
    #[serde(default)]
    pub too_late: bool,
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
    /// How many of those are left to write again ([`Account::begin_write_again`]), at the most: 0 when none can be
    /// now. Not among them are files, what names one, what the library refuses, and a section where someone reads
    /// on that a change would have ended.
    #[serde(default)]
    pub again: u64,
}

/// A verified history from the entry both hold to one that lost.
#[derive(Debug)]
struct Lost {
    first: u64,
    /// Oldest first.
    changes: Vec<Entry>,
    /// Who read which section before it and not after.
    ended: BTreeSet<(String, String)>,
    /// The keys it gave.
    authority: Option<RecordAuthority>,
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
    /// Hold for each of these who read on, in a section, what cites the seq or a later one.
    fn hold(&mut self, read_on: impl IntoIterator<Item = (String, String, u64)>) {
        for (id, ns, first) in read_on {
            self.still_in.insert(id);
            let at = self.sections.entry(ns).or_insert(first);
            *at = first.min(*at);
        }
    }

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

/// The histories that lost, by their last entry. Entries never change. One that does not verify is tried again once
/// something else is held, or [`TRY_AGAIN_MS`] later: what it needs can come after it, and a clock can be put right.
#[derive(Debug, Default)]
pub(super) struct LostCache(Mutex<BTreeMap<String, std::result::Result<Arc<Lost>, Tried>>>);

/// How much was held when a history did not verify, and when that was.
#[derive(Debug)]
struct Tried {
    held: (usize, usize),
    at_ms: i64,
}
const TRY_AGAIN_MS: u64 = 60_000;

impl Tried {
    fn stands(&self, held: (usize, usize), now_ms: i64) -> bool {
        self.held == held && now_ms.abs_diff(self.at_ms) < TRY_AGAIN_MS
    }
}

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
            let second = e.seq <= branch.len() as u64 || self.persisted.is_late(&e.env.digest);
            if (second && stands.contains(previous)) || lost.contains_key(previous) {
                lost.insert(e.env.digest.clone(), e);
            }
        }
        lost
    }

    /// Hold an entry of this device as one the home could no longer take, or as any other again.
    /// Nothing changes where it is so already.
    pub(crate) fn note_late(&mut self, digest: &str, late: bool) -> Result<Option<super::Changes>> {
        if self.persisted.is_late(digest) == late {
            return Ok(None);
        }
        let persisted = self.persisted.with_late(digest, late);
        let d = self.candidate(&self.objects, &self.records, &persisted, self.now_ms)?;
        let (objects, records) = (self.objects.clone(), self.records.clone());
        Ok(Some(self.commit(d, objects, records, persisted, self.now_ms)))
    }

    /// Whether `home` stands by the entry `digest`, which this device holds as too late: one of its signed `heads`
    /// covers the entry in the history as it is with that entry and what else the home served.
    pub(crate) fn stands_by_late(&self, home: &str, digest: &str, served: &[Vec<u8>], heads: &[Vec<u8>]) -> Result<bool> {
        let mut objects = self.objects.clone();
        super::union(&mut objects, &Objects { entries: served.to_vec(), ..Objects::default() });
        let persisted = self.persisted.with_late(digest, false);
        let d = self.candidate(&objects, &self.records, &persisted, self.now_ms)?;
        let state = d.auth.state();
        let Some(at) = state.history().iter().position(|d| d == digest) else { return Ok(false) };
        let homes = state.current_home_keys(self.now_ms);
        let ctx = || crate::v05::heads::HeadContext {
            account: d.auth.account(),
            history: state.history(),
            homes: &homes,
            now_ms: self.now_ms,
        };
        Ok(heads.iter().filter_map(|h| persisted.check_head(h, ctx()).ok()).any(|h| h.by() == home && h.seq() > at as u64))
    }

    /// The seq up to which `home` signs, by one of its heads, that it holds this library's history.
    pub(crate) fn signed_up_to(&self, home: &str, head: &[u8]) -> Option<u64> {
        let state = self.d.auth.state();
        let ctx = crate::v05::heads::HeadContext {
            account: self.d.auth.account(),
            history: state.history(),
            homes: &state.current_home_keys(self.now_ms),
            now_ms: self.now_ms,
        };
        self.persisted.check_head(head, ctx).ok().filter(|h| h.by() == home).map(|h| h.seq())
    }

    /// The entries that this device holds as too late for the home.
    pub(crate) fn late_entries(&self) -> Vec<String> {
        self.persisted.late_entries().cloned().collect()
    }

    /// The entries that one of these signed `heads` proves came too late ([`late_by_heads`]) and that this device doesn't
    /// hold as that yet. Not among them is what the home may have had: a copy of the home from before it signs as well,
    /// and then it is the home that lost something. `beside` says that the heads were read from the files. No engine leaves
    /// one there that stops short of what it takes the home to have had, so where another key made the change, that key's
    /// own device has taken it back.
    pub(crate) fn proven_late(&self, heads: &[Vec<u8>], beside: bool) -> Vec<String> {
        let mut own: Option<BTreeSet<String>> = None;
        let mut had = |late: &Late| {
            let sure = self.had_up_to(&late.home);
            let supposed = self.persisted.supposed();
            let own = own.get_or_insert_with(|| self.entries_signed_here(true));
            let up_to = if beside && !own.contains(&late.digest) { sure } else { sure.max(supposed) };
            late.seq <= up_to && self.d.verdict.branch.contains(&late.digest)
        };
        let late = late_by_heads(&self.objects, &self.persisted, heads, self.now_ms);
        late.into_iter().filter(|l| !self.persisted.is_late(&l.digest) && !had(l)).map(|l| l.digest).collect()
    }

    /// Up to where `home`, which decides, had the history for sure: what it said here, or what its word beside the files covers.
    fn had_up_to(&self, home: &str) -> u64 {
        let marked = self.persisted.head_mark(home).map_or(0, |(seq, _)| seq);
        marked.max(self.persisted.recorded().unwrap_or(0))
    }

    /// The entries held that this identity made or co-signed, or else all the others.
    fn entries_signed_here(&self, here: bool) -> BTreeSet<String> {
        let me = match &self.me {
            Identity::Controller(id) | Identity::Member(id) => id,
        };
        let entries = self.objects.entries.iter().filter_map(|bytes| parse_entry(bytes).ok());
        entries.filter(|e| e.env.signer_ids().contains(me) == here).map(|e| e.env.digest).collect()
    }

    /// The entries held as too late that one of these `heads`, by the home that decides, covers after all.
    pub(crate) fn had_after_all(&self, heads: &[Vec<u8>]) -> Vec<String> {
        if heads.is_empty() || !self.persisted.has_late() {
            return Vec::new();
        }
        let homes = self.authority_exchange_homes();
        let had = |digest: &String| {
            heads.iter().any(|head| {
                let by = crate::v05::heads::head_by(head).filter(|by| super::decides(&homes, by));
                by.is_some_and(|by| self.stands_by_late(&by, digest, &[], std::slice::from_ref(head)).unwrap_or(false))
            })
        };
        self.late_entries().into_iter().filter(had).collect()
    }

    /// Whether a head that covers `digest`, issued at `issued`, proves that an entry held as too late is that, and one
    /// issued at `known` doesn't.
    pub(crate) fn proves_more(&self, digest: &str, issued: i64, known: i64) -> bool {
        self.persisted.has_late()
            && self.objects.entries.iter().filter_map(|bytes| parse_entry(bytes).ok()).any(|e| {
                self.persisted.is_late(&e.env.digest)
                    && e.previous.as_deref() == Some(digest)
                    && out_of_time(&e, issued)
                    && !out_of_time(&e, known)
            })
    }

    /// Whether `head` is one that `home`, a home of this library now, signed for it. What it covers is not looked at.
    pub(crate) fn signed_by(&self, home: &str, head: &[u8]) -> bool {
        let state = self.d.auth.state();
        let mut homes = state.current_home_keys(self.now_ms);
        homes.retain(|(id, _)| id == home);
        crate::v05::heads::signed_by_one_of(head, state.account(), &homes)
    }

    /// Whether anything is held as too late.
    pub(crate) fn has_late(&self) -> bool {
        self.persisted.has_late()
    }

    /// Whether `digest` is held as too late.
    pub(crate) fn holds_late(&self, digest: &str) -> bool {
        self.persisted.is_late(digest)
    }

    /// The home that decides may have the history up to `seq`.
    pub(crate) fn note_recorded(&mut self, seq: u64) {
        self.persisted.note_recorded(seq);
    }

    /// These files were opened without a saved state: the home that decides may have had more of them than it says now.
    /// It had what its furthest head among `heads` covers, which every engine keeps beside the files. What another key made
    /// came here from that home, or from a device that takes it back itself, so the home is supposed to have had it. Only
    /// what this identity made or co-signed since then may never have been there. (What the home gave a receipt for is
    /// never proven late.)
    pub(crate) fn begin_recorded(&mut self, heads: &[Vec<u8>]) {
        if self.persisted.recorded().is_some() {
            return;
        }
        let homes = self.authority_exchange_homes();
        let covered = heads.iter().filter_map(|head| {
            crate::v05::heads::head_by(head).filter(|by| super::decides(&homes, by) && self.signed_by(by, head))?;
            Some(crate::v05::history::late::claims(head)?.0)
        });
        let up_to = |had: BTreeSet<String>| self.d.verdict.branch.iter().rposition(|d| had.contains(d)).map_or(0, |at| at as u64 + 1);
        let (sure, supposed) = (up_to(covered.collect()), up_to(self.entries_signed_here(false)));
        self.persisted.note_recorded(sure);
        self.persisted.suppose(supposed);
    }

    /// Whether `home` may have had more of the history held here than up to `seq`, by what this device knows.
    pub(crate) fn had_beyond(&self, home: &str, seq: u64) -> bool {
        seq < self.head().0.min(self.had_up_to(home).max(self.persisted.supposed()))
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
        let held = (self.objects.entries.len(), self.objects.pending.len());
        match cache.get(&tip.env.digest) {
            Some(Ok(history)) => return Some(history.clone()),
            Some(Err(tried)) if tried.stands(held, self.now_ms) => return None,
            _ => {}
        }
        let verify = || {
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
                authority: RecordAuthority::from_objects(&branch_to(&objects, &tip.env.digest), self.now_ms).ok(),
            }))
        };
        let found = verify();
        let kept = found.clone().ok_or(Tried { held, at_ms: self.now_ms });
        cache.insert(tip.env.digest.clone(), kept);
        found
    }

    /// The entry `digest` as the person is told of it.
    pub(crate) fn change_told(&self, digest: &str) -> Option<LostChange> {
        let mut held = self.objects.entries.iter().filter_map(|bytes| parse_entry(bytes).ok());
        held.find(|e| e.env.digest == digest).map(|e| self.told(&e))
    }

    /// The entry `digest` and all that follow it, oldest first, as the person is told of them.
    pub(super) fn side_told(&self, digest: &str) -> Vec<LostChange> {
        let held: Vec<_> = self.objects.entries.iter().filter_map(|bytes| parse_entry(bytes).ok()).collect();
        let after = crate::v05::history::descendants(&held.iter().collect::<Vec<_>>(), digest);
        let mut side: Vec<_> = held.iter().filter(|e| after.contains(&e.env.digest)).collect();
        side.sort_by_key(|e| e.seq);
        side.into_iter().map(|e| self.told(e)).collect()
    }

    fn told(&self, e: &Entry) -> LostChange {
        let (event, text) = self.entry_line(&e.env.value);
        let too_late = self.persisted.came_late(&self.objects, &e.env.digest);
        LostChange { id: e.env.digest.clone(), event: event.into(), text, too_late }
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

    /// Hold also what was written, after the history that a home is at, for a section that someone reads `there` and no more
    /// here.
    pub(crate) fn hold_for_those_still_in(&self, there: &State, held: &mut HeldRecords) {
        let first = there.history().len() as u64 + 1;
        let now = readers(self.d.auth.state(), self.now_ms);
        let on = readers(there, self.now_ms).into_iter().filter(|r| !now.contains(r));
        held.hold(on.map(|(id, ns)| (id, ns, first)));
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
        if histories.is_empty() {
            return None;
        }
        let mut changes: Vec<&Entry> = histories.iter().flat_map(|h| self.unanswered(h)).collect();
        changes.sort_by_key(|e| e.seq);
        changes.dedup_by(|a, b| a.env.digest == b.env.digest);
        let still_in = held_records(self.read_on(&histories)).still_in.into_iter().collect();
        let mut out = CameSecond { still_in, held: self.held_paths().len() as u64, ..CameSecond::default() };
        out.changes = changes.into_iter().map(|e| self.told(e)).collect();
        let waiting = self.waiting_records(&histories, false);
        let (done, again) = self.to_write_again(&waiting, &histories);
        out.waiting = (waiting.len() - done) as u64;
        // Made only to see that it can be, and dropped unsigned: it changes nothing here, and nobody is given it.
        out.again = self.next_again(again, [0; 32]).map_or(0, |(_, left)| left as u64);
        (!out.changes.is_empty() || out.waiting > 0).then_some(out)
    }

    /// The records of this member that the library can't take since a change came second, oldest first. `unread`: with
    /// those it can't say it of yet, before the key that stands is opened.
    fn waiting_records(&self, histories: &[Arc<Lost>], unread: bool) -> Vec<OperationHeader> {
        let (Identity::Member(me), Some(first)) = (&self.me, histories.iter().map(|h| h.first).min()) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (j, r) in self.d.judgement.records.iter().zip(&self.records) {
            if j.author.as_ref() != Some(me) || j.live {
                continue;
            }
            // A key number the history that stands doesn't know, what another key of that number sealed, a seq
            // it has not come to, or access only the lost change gave.
            let shut = matches!(
                j.outcome,
                Outcome::Refused("wrongEpoch" | "invalidPayload" | "notGranted") | Outcome::Held("authorityBehind")
            ) || (unread && j.outcome == Outcome::Held("unavailable"));
            if !shut {
                continue;
            }
            if let Ok((header, _)) = OperationHeader::parse(&r.bytes) {
                if header.authority >= first {
                    out.push(header);
                }
            }
        }
        out.sort_by_key(|w| w.clock);
        out
    }

    /// What `w` says, where a key held here opens it, and which: 0 is one of the history that stands.
    fn open_waiting(&self, w: &OperationHeader) -> Option<(Value, usize)> {
        let keys = [&self.d.keys].into_iter().chain(self.lost_keys.iter().map(|(_, keys)| keys)).enumerate();
        let mut keys = keys.filter_map(|(at, k)| Some((at, k.get(&w.account, &w.namespace, w.epoch)?)));
        keys.find_map(|(at, k)| Some((k.open(w, self.d.auth.state().is_v1()).ok()?, at)))
    }

    /// Whether what `w` says was written again and refused: this member has it twice, and one is sealed with a key of
    /// the history that stands.
    fn refused_again(&self, w: &OperationHeader, operation: &Value, renamed: &BTreeMap<String, String>) -> bool {
        let (mut times, mut stands) = (0, false);
        for (j, r) in self.d.judgement.records.iter().zip(&self.records) {
            let same = j.outcome != Outcome::Admitted
                && !j.live
                && j.author.as_ref() == Some(&w.author)
                && j.namespace.as_ref() == Some(&w.namespace)
                && j.created_ms == w.created.1
                && j.level == Some(w.level);
            let Some((header, _)) = same.then(|| OperationHeader::parse(&r.bytes).ok()).flatten() else { continue };
            let Some((mut said, key)) = self.open_waiting(&header) else { continue };
            rename(&mut said["payload"], renamed);
            if said["kind"] == operation["kind"] && said["payload"] == operation["payload"] {
                times += 1;
                stands |= key == 0;
            }
        }
        times > 1 && stands
    }

    /// The keys that lost and may have sealed one of `waiting`, by the history that made them.
    fn lost_shares<'a>(&self, waiting: &[OperationHeader], histories: &'a [Arc<Lost>]) -> Vec<(&'a RecordAuthority, EpochAgreement)> {
        let Identity::Member(me) = &self.me else { return Vec::new() };
        let mut out: Vec<(&RecordAuthority, EpochAgreement)> = Vec::new();
        let shut: Vec<_> = waiting.iter().filter(|w| self.open_waiting(w).is_none()).collect();
        for auth in histories.iter().filter_map(|h| h.authority.as_ref()) {
            for w in &shut {
                let (ns, epoch) = (&w.namespace, w.epoch);
                for request in auth.epoch_seal_requests(ns, epoch, me) {
                    let step = EpochAgreement {
                        namespace: ns.clone(),
                        epoch,
                        recipient: me.clone(),
                        recipient_point: request.recipient,
                        peer: request.enc,
                    };
                    let tried = self.bad_shares.contains(&(ns.clone(), epoch, step.peer.clone()))
                        || self.lost_keys.iter().any(|(had, _)| *had == step);
                    if !tried && !out.iter().any(|(_, had)| *had == step) {
                        out.push((auth, step));
                    }
                }
            }
        }
        out
    }

    /// The shares of keys that lost, for what waits.
    pub(super) fn lost_agreements(&self) -> Vec<EpochAgreement> {
        let histories = self.lost_histories();
        let shares = self.lost_shares(&self.waiting_records(&histories, true), &histories);
        shares.into_iter().map(|(_, step)| step).collect()
    }

    /// Open the share `step` names with the host's answer.
    pub(super) fn open_lost(&mut self, step: &EpochAgreement, shared: &crate::v05::vault::EcdhOutput) -> Result<bool> {
        let histories = self.lost_histories();
        let shares = self.lost_shares(&self.waiting_records(&histories, true), &histories);
        let auth = shares.iter().find(|(_, had)| had == step).map(|(auth, _)| *auth);
        let key = auth.and_then(|auth| auth.open_epoch(&step.namespace, step.epoch, &step.recipient, shared).ok());
        let Some(key) = key else { return Ok(false) };
        let mut keys = EpochKeys::new();
        keys.insert(key)?;
        self.lost_keys.push((step.clone(), keys));
        Ok(true)
    }

    /// How many of `waiting` need nothing more, and what of the rest is left to write again, as it goes by now: what
    /// it names that was written again has another ID.
    fn to_write_again<'b>(
        &self,
        waiting: &'b [OperationHeader],
        histories: &[Arc<Lost>],
    ) -> (usize, Vec<(&'b OperationHeader, Value)>) {
        let sections = held_records(self.read_on(histories));
        let (mut done, mut out) = (0, Vec::new());
        let mut taken: BTreeSet<&str> = BTreeSet::new();
        let mut renamed: BTreeMap<String, String> = BTreeMap::new();
        // What was written again can come second too, and says the same under another key or seq. Two that say the
        // same under one key and seq are two. Two made under different ones in the same millisecond count as one.
        let mut said: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut times: BTreeMap<(String, u64, usize), usize> = BTreeMap::new();
        // Files are sealed with the key that lost too, and what names one goes with it.
        let mut left: BTreeSet<String> = BTreeSet::new();
        for w in waiting {
            let Some((mut operation, key)) = self.open_waiting(w) else {
                left.insert(w.id.clone());
                continue;
            };
            rename(&mut operation["payload"], &renamed);
            let says = format!("{} {:?} {} {} {}", w.namespace, w.level, w.created.1, operation["kind"], operation["payload"]);
            let nth = times.entry((says.clone(), w.authority, key)).or_default();
            let same = said.entry(says).or_default();
            *nth += 1;
            if let Some(id) = same.get(*nth - 1) {
                renamed.extend(ids(&w.id, &operation).into_iter().zip(ids(id, &operation)));
                done += 1;
                continue;
            }
            // What was written again carries the date of the first.
            let again = self.d.judgement.records.iter().find(|j| {
                j.outcome == Outcome::Admitted
                    && j.author.as_ref() == Some(&w.author)
                    && j.namespace.as_ref() == Some(&w.namespace)
                    && j.created_ms == w.created.1
                    && !j.live
                    && j.level == Some(w.level)
                    && !taken.contains(j.path.as_str())
                    && j.plaintext.as_ref().is_some_and(|p| p["kind"] == operation["kind"] && p["payload"] == operation["payload"])
            });
            if let Some((j, new)) = again.and_then(|j| Some((j, j.id.as_ref()?))) {
                taken.insert(&j.path);
                renamed.extend(ids(&w.id, &operation).into_iter().zip(ids(new, &operation)));
                same.push(new.clone());
                done += 1;
                continue;
            }
            same.push(w.id.clone());
            let file = names_a_file(&operation);
            if !(file || sections.section(&w.namespace) || names(&operation, &left) || self.refused_again(w, &operation, &renamed)) {
                out.push((w, operation));
                continue;
            }
            left.extend(ids(&w.id, &operation));
            if file {
                each_string(&mut operation["payload"], &mut |s| {
                    // A digest: the file's own, or a part's.
                    if s.len() >= 32 {
                        left.insert(s.clone());
                    }
                });
            }
        }
        (done, out)
    }

    /// The first of `again` that this member may write now, and how many are left with it. What the library would
    /// refuse is passed over, and what names it. An error is what kept the first of the others from being tried.
    fn next_again(&self, again: Vec<(&OperationHeader, Value)>, seed: [u8; 32]) -> Result<(Option<PendingAction>, usize)> {
        if !again.is_empty() {
            self.require_writable()?;
        }
        let (mut passed, mut failed) = (BTreeSet::new(), None);
        for (at, (w, operation)) in again.iter().enumerate() {
            if !names(operation, &passed) {
                let (kind, payload) = (operation["kind"].as_str().unwrap_or_default(), operation["payload"].clone());
                match self.prepare_record(&w.namespace, kind, payload, w.level, Some(w.created.1), seed) {
                    Ok(Ok(action)) => return Ok((Some(action), again.len() - at)),
                    // Not this member's to write any more, or not as the records stand: it stays, and is still counted.
                    Ok(Err(_)) | Err(Failure::Refused(_) | Failure::Rule(_) | Failure::Malformed(_)) => {}
                    Err(e) => failed = failed.or(Some(e)),
                }
            }
            passed.extend(ids(&w.id, operation));
        }
        failed.map_or(Ok((None, 0)), Err)
    }

    /// Write again the oldest thing this member wrote that the library can't take since a change came second, as it was
    /// and with its date. `None` when there is nothing, or none of it is this member's to write any more. Only when the
    /// person asks. Call it again after each, while fewer wait than before.
    pub fn begin_write_again(&self, seed: [u8; 32]) -> Result<Option<PendingAction>> {
        let histories = self.lost_histories();
        let waiting = self.waiting_records(&histories, false);
        Ok(self.next_again(self.to_write_again(&waiting, &histories).1, seed)?.0)
    }
}

/// Whether this publishes or marks a file, alone or in a batch.
fn names_a_file(operation: &Value) -> bool {
    let of = |v: &Value| v["kind"].as_str().is_some_and(|k| k.starts_with("colophon.blob"));
    of(operation) || operation["payload"]["children"].as_array().is_some_and(|all| all.iter().any(of))
}

/// The IDs others may name `operation` by: its own, and those the records of a suggestion take effect under.
pub(super) fn ids(id: &str, operation: &Value) -> Vec<String> {
    let made = operation["payload"]["children"].as_array().filter(|_| operation["kind"] == suggest::KIND);
    let made = (0..made.map_or(0, Vec::len)).map(|at| suggest::child_id(id, at));
    std::iter::once(id.to_owned()).chain(made).collect()
}

/// Whether `operation` names one of `ids`.
pub(super) fn names(operation: &Value, ids: &BTreeSet<String>) -> bool {
    match operation {
        Value::String(s) => ids.contains(s),
        Value::Array(items) => items.iter().any(|v| names(v, ids)),
        Value::Object(fields) => fields.values().any(|v| names(v, ids)),
        _ => false,
    }
}

/// Every string that is an old ID becomes the new one. An ID is a digest, so no other text is one.
pub(super) fn rename(payload: &mut Value, renamed: &BTreeMap<String, String>) {
    each_string(payload, &mut |s| {
        if let Some(new) = renamed.get(s.as_str()) {
            s.clone_from(new);
        }
    });
}

fn each_string(value: &mut Value, f: &mut impl FnMut(&mut String)) {
    match value {
        Value::String(s) => f(s),
        Value::Array(items) => items.iter_mut().for_each(|v| each_string(v, f)),
        Value::Object(fields) => fields.values_mut().for_each(|v| each_string(v, f)),
        _ => {}
    }
}

/// The entries up to `tip`, and no head.
fn branch_to(objects: &Objects, tip: &str) -> Objects {
    let held = objects.entries.iter().filter_map(|bytes| parse_entry(bytes).ok().map(|e| (e.env.digest.clone(), (e, bytes))));
    let held: BTreeMap<String, (Entry, &Vec<u8>)> = held.collect();
    let (mut entries, mut at) = (Vec::new(), Some(tip.to_string()));
    while let Some((entry, bytes)) = at.and_then(|digest| held.get(&digest)) {
        entries.push((*bytes).clone());
        at = entry.previous.clone();
    }
    Objects { entries, pending: objects.pending.clone(), heads: Vec::new(), libraries: objects.libraries.clone() }
}

fn held_records(read_on: Vec<(String, String, u64)>) -> HeldRecords {
    let mut out = HeldRecords::default();
    out.hold(read_on);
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

#[cfg(test)]
mod tests {
    use super::Tried;

    #[test]
    fn a_history_that_did_not_verify_is_tried_again() {
        let tried = Tried { held: (4, 1), at_ms: 1_000_000 };
        assert!(tried.stands((4, 1), 1_000_000) && tried.stands((4, 1), 1_059_999));
        assert!(!tried.stands((5, 1), 1_000_000) && !tried.stands((4, 2), 1_000_000));
        assert!(!tried.stands((4, 1), 1_060_000) && !tried.stands((4, 1), 0));
    }
}
