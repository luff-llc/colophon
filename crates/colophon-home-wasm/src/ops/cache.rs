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

use colophon_core::v05::history::{verify_history, Persisted, Verdict};
use colophon_core::v05::records::RecordAuthority;
use serde_json::Value;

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

/// Whether a verdict made at one clock is the verdict at any later clock.
fn settled(v: &Verdict) -> bool {
    v.stop.is_none() && v.stopped.is_none() && v.held_until.is_none() && v.conflicts.is_empty()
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
    let keep = settled(&v.verdict)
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
        && settled(&verify_history(&objects, &Persisted::default(), now_ms))
    {
        with_entry(l, |e| e.authority = Some((now_ms, ra.clone())));
    }
    Ok(ra)
}
