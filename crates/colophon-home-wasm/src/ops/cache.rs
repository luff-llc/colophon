//! The decoded state a host names by `stateRef`, kept in this module's memory between calls.
//!
//! Without it every request carried the slot's whole state (8 MB at 124 history entries) and the
//! module decoded it, parsed the checkpoint and verified the history again, for a record read or
//! write that changes none of it. A host that sends `stateRef` sends the state bytes only when
//! this instance does not hold them: with `state` the bytes are decoded and kept under the ref;
//! without it the kept value is used, or the call fails with [`UNKNOWN`] and the host sends the
//! state again. A ref names exactly one state: the host gives a changed state a new ref.
//!
//! What is derived from the state and the clock is kept with it only where a later clock gives
//! the same answer (the core's own rule for resuming an unchanged checkpoint, `resume_point`):
//! a verdict with no stop, no conflict and nothing held for a later time, read again at a clock
//! no earlier than the one it was made at. Anything else is computed afresh on every call.

use std::cell::RefCell;
use std::rc::Rc;

use colophon_core::v05::history::{verify_history, Objects, Persisted, State, Verdict};
use colophon_core::v05::encoding::{bounds, digest};
use colophon_core::v05::records::RecordAuthority;
use colophon_core::v05::signature::RawEnvelope;
use serde_json::{json, Value};

use super::{decode, view, Loaded, View, R};

/// The error a call gets when it names a state this instance does not hold.
pub(super) const UNKNOWN: &str = "unknown stateRef";

/// Base64 state bytes kept at most (the most recent state is always kept, whatever its size).
/// The relay drops an instance whose memory passes 128 MiB; a kept 8 MB state costs about four
/// times its size once decoded and verified.
const BUDGET: usize = 24 * 1024 * 1024;

struct Entry {
    key: String,
    loaded: Rc<Loaded>,
    size: usize,
    view: Option<(i64, Rc<View>)>,
    authority: Option<(i64, Rc<RecordAuthority>)>,
}

thread_local! {
    /// Least recently used first.
    static KEPT: RefCell<Vec<Entry>> = const { RefCell::new(Vec::new()) };
}

/// The state a request names: decoded from `state`, or kept under `stateRef`.
pub(super) fn load(req: &Value) -> R<Rc<Loaded>> {
    let text = req.get("state").and_then(Value::as_str);
    let Some(key) = req.get("stateRef").and_then(Value::as_str) else {
        return Ok(Rc::new(decode(text.ok_or("missing state")?)?));
    };
    KEPT.with(|kept| {
        let mut kept = kept.borrow_mut();
        let entry = match text {
            Some(text) => {
                kept.retain(|e| e.key != key);
                Entry {
                    key: key.to_string(),
                    loaded: Rc::new(decode(text)?),
                    size: text.len(),
                    view: None,
                    authority: None,
                }
            }
            None => {
                let at = kept.iter().position(|e| e.key == key).ok_or(UNKNOWN)?;
                kept.remove(at)
            }
        };
        let loaded = entry.loaded.clone();
        kept.push(entry);
        let mut total: usize = kept.iter().map(|e| e.size).sum();
        while total > BUDGET && kept.len() > 1 {
            total -= kept.remove(0).size;
        }
        Ok(loaded)
    })
}

/// Whether a verdict over these objects, made at one clock, is the verdict at any later clock:
/// nothing stopped, conflicting or held for a later time, and nothing the clock alone changes,
/// that is no provisional activation (it becomes final, or is displaced by a veto, as time
/// passes) and no pending object (a transition or veto whose window runs on the clock).
fn settled(v: &Verdict, state: Option<&State>, objects: Option<&Objects>) -> bool {
    v.stop.is_none()
        && v.stopped.is_none()
        && v.held_until.is_none()
        && v.conflicts.is_empty()
        && state.is_some_and(|s| s.activations().iter().all(|a| a.final_))
        && objects.is_none_or(|o| o.pending.is_empty())
}

/// Run `f` on the kept entry of exactly this loaded state, if it is kept.
fn with_entry<T>(l: &Rc<Loaded>, f: impl FnOnce(&mut Entry) -> T) -> Option<T> {
    KEPT.with(|kept| {
        let mut kept = kept.borrow_mut();
        kept.iter_mut().find(|e| Rc::ptr_eq(&e.loaded, l)).map(f)
    })
}

/// [`view`] of a loaded state's home at `now_ms`, reused while it is settled.
pub(super) fn view_of(l: &Rc<Loaded>, now_ms: i64) -> R<Rc<View>> {
    let h = l.home.as_ref().ok_or("no home state")?;
    let reuse = with_entry(l, |e| {
        e.view
            .as_ref()
            .filter(|(at, _)| now_ms >= *at)
            .map(|(_, v)| v.clone())
    })
    .flatten();
    if let Some(v) = reuse {
        return Ok(v);
    }
    let v = Rc::new(view(h, now_ms)?);
    let keep = settled(&v.verdict, Some(&v.state), v.persisted.objects())
        && v.persisted.stop_floor().is_none()
        && v.persisted.stopped().is_none();
    if keep {
        with_entry(l, |e| e.view = Some((now_ms, v.clone())));
    }
    Ok(v)
}

/// Who may write records, by a replay of the held entries from genesis at `now_ms`
/// ([`RecordAuthority::from_objects`]), reused while that replay's verdict is settled.
pub(super) fn authority_of(l: &Rc<Loaded>, v: &View, now_ms: i64) -> R<Rc<RecordAuthority>> {
    let reuse = with_entry(l, |e| {
        e.authority
            .as_ref()
            .filter(|(at, _)| now_ms >= *at)
            .map(|(_, a)| a.clone())
    })
    .flatten();
    if let Some(a) = reuse {
        return Ok(a);
    }
    let objects = v.held();
    let ra = Rc::new(RecordAuthority::from_objects(&objects, now_ms).map_err(|e| e.to_string())?);
    // Only a replay that is kept is checked again for being settled; a state that is not kept
    // (no `stateRef`) pays for one replay, as before.
    if with_entry(l, |_| ()).is_some()
        && {
            let replay = verify_history(&objects, &Persisted::default(), now_ms);
            settled(&replay, replay.state.as_ref(), Some(&objects))
        }
    {
        with_entry(l, |e| e.authority = Some((now_ms, ra.clone())));
    }
    Ok(ra)
}

/// What decides whether a recording entry is due, for a settled view: the verified branch, the
/// held entries' count, the pending objects, and each head's signer and the branch point it names
/// (not its `issued` or signature: a home re-signing its head over the same branch changes no
/// due entry). `None` when the view is not settled, or not kept.
pub(super) fn due_key(l: &Rc<Loaded>, now_ms: i64) -> Option<String> {
    with_entry(l, |_| ())?;
    let v = view_of(l, now_ms).ok()?;
    if v.stopped || v.fork.is_some() || !settled(&v.verdict, Some(&v.state), v.persisted.objects()) {
        return None;
    }
    let objects = v.persisted.objects()?;
    let mut heads: Vec<(String, u64, String)> = objects
        .heads
        .iter()
        .map(|h| {
            let raw = RawEnvelope::parse(h, bounds::HEAD_BODY, false).ok()?;
            let a = raw.value.get("authority")?;
            Some((
                raw.value.get("by")?.as_str()?.to_string(),
                a["seq"].as_u64()?,
                a["digest"].as_str()?.to_string(),
            ))
        })
        .collect::<Option<_>>()?;
    heads.sort();
    let mut pending: Vec<String> = objects.pending.iter().map(|p| digest(p)).collect();
    pending.sort();
    let key = json!({
        "home": l.slot.home, "branch": v.verdict.branch, "entries": objects.entries.len(),
        "pending": pending, "heads": heads,
    });
    Some(digest(key.to_string().as_bytes()))
}

thread_local! {
    /// `record_due` answers that recorded and noted nothing: key, from when, until when, answer.
    static DUE: RefCell<Vec<(String, i64, i64, Value)>> = const { RefCell::new(Vec::new()) };
}
const DUE_KEPT: usize = 4096;

/// A kept "nothing is due" answer for these inputs, at a clock it holds for.
pub(super) fn due_answer(key: &str, now_ms: i64) -> Option<Value> {
    DUE.with(|d| {
        d.borrow()
            .iter()
            .rev()
            .find(|(k, from, until, _)| k == key && now_ms >= *from && now_ms < *until)
            .map(|(_, _, _, a)| a.clone())
    })
}

/// Keep a "nothing is due" answer from `now_ms` until `wake_ms` (what `next_due_ms` gave).
pub(super) fn keep_due(key: String, now_ms: i64, wake_ms: i64, answer: &Value) {
    DUE.with(|d| {
        let mut d = d.borrow_mut();
        d.retain(|(k, ..)| *k != key);
        d.push((key, now_ms, wake_ms, answer.clone()));
        if d.len() > DUE_KEPT {
            d.remove(0);
        }
    });
}
