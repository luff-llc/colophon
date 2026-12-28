//! What the signed heads of the home that decides say of a change that came there too late (§13.1 Clock, §17.5).
//!
//! A home takes an entry only within [`WINDOW`] of its date. So a head that this home signed later than that, and that
//! stops at the entry before, proves two things at once: the home did not have the entry then, and it will not take it
//! any more. No refusal proves either: it is not signed, and says nothing of which entry was refused.
//!
//! A head of that home that covers the entry says the opposite, and weighs more: then the home had it, and one that
//! signs a shorter history later went back. So does its receipt for the entry, or for one that goes on from it. (A home
//! that saw an entry in time and could not read it yet takes it later than that. It doesn't call such an entry late, so
//! nobody asks it for this proof.)
use super::home::{verify_branch, WINDOW};
use super::{parse_entry, verify_history, CombinedLibrary, Entry, Objects, Persisted, State, Verdict};
use crate::v05::encoding::{bounds, parse_date};
use crate::v05::heads::{verify_head, HeadContext};
use crate::v05::signature::RawEnvelope;

/// An entry that a head proves came too late: its place, its body digest, and the home that signed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Late {
    pub seq: u64,
    pub digest: String,
    pub home: String,
}

/// The entries of `objects` that one of `heads` proves came too late, and that no head here says the home had. Only the
/// first of a chain is named: what goes on from it falls with it.
pub(crate) fn late_by_heads(objects: &Objects, persisted: &Persisted, heads: &[Vec<u8>], now_ms: i64) -> Vec<Late> {
    if heads.is_empty() {
        return Vec::new();
    }
    let entries: Vec<Entry> = objects.entries.iter().filter_map(|bytes| parse_entry(bytes).ok()).collect();
    let mut out: Vec<Late> = Vec::new();
    for head in heads {
        // Read before it is checked, since most heads cover all there is and checking one reads the history again.
        let Some((covers, issued)) = claims(head) else { continue };
        let late: Vec<&Entry> = entries
            .iter()
            .filter(|e| e.previous.as_deref() == Some(&covers) && out_of_time(e, issued))
            .collect();
        if late.is_empty() {
            continue;
        }
        // The heads held speak for the history that stands.
        let before = Objects { heads: Vec::new(), ..objects.clone() };
        let Ok(state) = verify_branch(&before, persisted, &covers, now_ms) else { continue };
        let Some(by) = signed_by_home(head, &state, issued, now_ms) else { continue };
        if !decides(&state, &state.current_home_keys(issued), &by) || state.combined_into.is_some() {
            continue;
        }
        for e in late {
            let said = || heads.iter().chain(&objects.heads);
            if !out.iter().any(|l| l.digest == e.env.digest)
                && !said().any(|h| covers_entry(h, e, &by, &entries, &before, now_ms))
                && !recorded_by(e, &by, &state, issued, &entries, objects)
            {
                out.push(Late { seq: e.seq, digest: e.env.digest.clone(), home: by.clone() });
            }
        }
    }
    out
}

/// Who signed `head`, a home of this library as of `state` when it did. A membership that has ended since changes nothing
/// in what it said.
fn signed_by_home(head: &[u8], state: &State, issued: i64, now_ms: i64) -> Option<String> {
    let homes = state.current_home_keys(issued);
    let ctx = HeadContext { account: state.account(), history: state.history(), homes: &homes, now_ms };
    Some(verify_head(head, ctx).ok()?.by().to_owned())
}

/// Whether `head` is by `home` and covers `e`: that home had it.
fn covers_entry(head: &[u8], e: &Entry, home: &str, entries: &[Entry], before: &Objects, now_ms: i64) -> bool {
    let Some((covers, issued)) = claims(head) else { return false };
    goes_on_from(&covers, e, entries)
        && verify_branch(before, &Persisted::default(), &covers, now_ms)
            .is_ok_and(|state| signed_by_home(head, &state, issued, now_ms).as_deref() == Some(home))
}

/// Whether `home` signed a receipt for `e` or for an entry that goes on from it.
fn recorded_by(e: &Entry, home: &str, until: &State, issued: i64, entries: &[Entry], objects: &Objects) -> bool {
    let homes = until.current_home_keys(issued);
    let Some((_, key)) = homes.iter().find(|(id, _)| id == home) else { return false };
    let carried = entries.iter().filter_map(Entry::carried);
    carried.chain(objects.pending.iter().cloned()).any(|receipt| {
        let Ok(env) = RawEnvelope::parse_bounded(&receipt, bounds::RECEIPT_BODY, bounds::RECEIPT_ENVELOPE, true) else {
            return false;
        };
        env.value["protocol"] == "colophon/receipt/5"
            && env.value["account"] == until.account().as_str()
            && env.value["by"] == home
            && env.value["object"].as_str().is_some_and(|object| goes_on_from(object, e, entries))
            && env.verify(key).is_ok()
    })
}

/// Whether the entry `digest` is `e` or goes on from it.
fn goes_on_from(digest: &str, e: &Entry, entries: &[Entry]) -> bool {
    let mut at = entries.iter().find(|x| x.env.digest == digest);
    // Each step goes to a lower seq, so this ends.
    while let Some(x) = at.filter(|x| x.seq > e.seq) {
        at = entries.iter().find(|y| y.seq < x.seq && Some(&y.env.digest) == x.previous.as_ref());
    }
    at.is_some_and(|x| x.env.digest == e.env.digest)
}

/// Whether a head issued at `issued` came after the last time a home takes `e`.
pub(crate) fn out_of_time(e: &Entry, issued: i64) -> bool {
    has_a_time(e) && e.issued.saturating_add(WINDOW) < issued
}

/// [`verify_history`] for whoever reads a device's own files and nothing else: a change that the device took back,
/// because the head it keeps beside the history proves that it came too late, does not stand here either. This is no
/// rule of the format: a reader of a history alone judges it by [`verify_history`].
pub fn verify_device_history(objects: &Objects, now_ms: i64) -> Verdict {
    verify_history(objects, &proven(objects, &objects.heads, now_ms), now_ms)
}

/// `objects` without the entries that `heads` prove came too late, and what goes on from them.
pub(crate) fn without_late(objects: Objects, heads: &[Vec<u8>], now_ms: i64) -> Objects {
    proven(&objects, heads, now_ms).without_late(&objects).into_owned()
}

fn proven(objects: &Objects, heads: &[Vec<u8>], now_ms: i64) -> Persisted {
    let mut persisted = Persisted::default();
    let late = late_by_heads(objects, &persisted, heads, now_ms);
    persisted.late.extend(late.into_iter().map(|late| late.digest));
    persisted
}

/// Whether a home looks at the date of `e` when it takes it. It doesn't for an enactment, which nobody dates freely, nor
/// for what combines a library with another, which has to survive an interruption (with what follows it, see the
/// caller); and what a home records itself carries the date it has there.
fn has_a_time(e: &Entry) -> bool {
    e.env.primary.is_some() && !(e.is_v1() && e.is_enactment()) && e.kind != CombinedLibrary::KIND
}

/// Whether `home` is the one whose answer settles what the library took: its first home, or its only one.
fn decides(state: &State, homes: &[(String, Vec<u8>)], home: &str) -> bool {
    let first = if state.is_v1() { state.main_home() } else { state.keyring().policy.primary_home().map(str::to_owned) };
    match first.filter(|first| homes.iter().any(|(id, _)| id == first)) {
        Some(first) => first == home,
        None => homes.len() == 1 && homes[0].0 == home,
    }
}

/// The entry a head says it covers, and its date. Not verified.
pub(crate) fn claims(head: &[u8]) -> Option<(String, i64)> {
    let env = RawEnvelope::parse(head, bounds::HEAD_BODY, false).ok()?;
    let covers = env.value["authority"]["digest"].as_str()?.to_owned();
    Some((covers, parse_date(env.value["issued"].as_str()?)?))
}
