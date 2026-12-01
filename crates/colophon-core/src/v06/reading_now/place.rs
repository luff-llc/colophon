//! This device's place, whose it is, and what is known to be written of it.
//!
//! The one rule of the reading-now machine about places is kept here, by construction: **a place
//! this device reached is never dropped or overwritten while it is unwritten.** The place and its
//! provenance are private to [`Keeper`]. The machine can read them; it can change them only
//! through the methods below, and every method that could lose a place (replacing it with
//! another device's, mirroring the holder, leaving the role or the passive writer's part,
//! closing) asks for it to be written first. The write deadline is derived from the place and is
//! never stored on its own, so it cannot be cleared: it ends only when the place is written, or
//! when the reader moves on from it by reading.
use super::anchor::Anchor;
use super::types::Effect;
use std::collections::VecDeque;

/// How long after a failed write the place is asked to be written again.
pub(super) const WRITE_RETRY_MS: u64 = 30_000;
/// At most this many writes are remembered while their result is not known.
const MAX_PENDING: usize = 8;

/// What a method that may ask for a write needs: the clock, whether this member may write
/// records as far as the machine knows, and where effects go.
pub(super) struct Ctx<'a> {
    pub now: u64,
    pub may_write: bool,
    pub out: &'a mut Vec<Effect>,
}

/// This device's place.
#[derive(Clone, Debug)]
pub(super) struct Keeper {
    local: Option<Anchor>,
    /// `local` is a place this device reached by its own reading (reported with `update`, or
    /// kept from its last run), not one it received from the cell or mirrors from the holder.
    own: bool,
    /// Since when this device has had a place of its own that is not written, for the write
    /// interval: reading on does not push the deadline back.
    reached_at: u64,
    /// The last place known to be written: the record's place at start, then each place whose
    /// write the application reported done.
    written: Option<Anchor>,
    /// Writes asked for whose result is not known yet, oldest first.
    pending: VecDeque<(u64, Anchor)>,
    /// After a failed write: when to ask again.
    retry_at: Option<u64>,
    next_write: u64,
    interval_ms: u64,
    /// This device was the passive writer of its place when it was last told.
    writer: bool,
}

impl Keeper {
    /// The place at start: the anchor kept from the last run and the place the record holds. A
    /// kept place is one this device reached and may never have written, so it is unwritten
    /// unless the record holds the same place. With only the record's anchor, that is where this
    /// device is, and it is written.
    pub fn restore(kept: Option<Anchor>, recorded: Option<Anchor>, interval_ms: u64) -> Self {
        let own = kept
            .as_ref()
            .is_some_and(|k| recorded.as_ref().is_none_or(|r| !r.same_place(k)));
        Self {
            local: kept.or_else(|| recorded.clone()),
            own,
            reached_at: 0,
            written: recorded,
            pending: VecDeque::new(),
            retry_at: None,
            next_write: 1,
            interval_ms,
            writer: false,
        }
    }

    // --- Reading it -------------------------------------------------------------------------

    /// The place.
    pub fn anchor(&self) -> Option<&Anchor> {
        self.local.as_ref()
    }
    /// The place is this device's own, and neither written nor being written.
    pub fn unwritten(&self) -> bool {
        self.own
            && self.local.as_ref().is_some_and(|l| {
                self.written.as_ref().is_none_or(|w| !w.same_place(l))
                    && !self.pending.iter().any(|(_, p)| p.same_place(l))
            })
    }
    /// When the place must be asked to be written at the latest, if it is unwritten: the write
    /// interval after it was reached, or the retry after a failed write.
    pub fn due(&self) -> Option<u64> {
        self.unwritten()
            .then(|| self.retry_at.unwrap_or_else(|| self.reached_at.saturating_add(self.interval_ms)))
    }

    // --- Changing it ------------------------------------------------------------------------

    /// The reader moved to `anchor` by reading here. The place before it was left by the reader,
    /// not lost; the same place reported again stays whose it was.
    pub fn reached(&mut self, anchor: Anchor, now: u64) {
        if self.local.as_ref().is_some_and(|l| l.same_place(&anchor)) {
            self.local = Some(anchor);
            return;
        }
        // The interval runs from the first page that left the written place behind: a reader
        // who keeps turning pages is still written every interval.
        if !self.unwritten() {
            self.reached_at = now;
        }
        self.local = Some(anchor);
        self.own = true;
        self.retry_at = None;
    }
    /// The application shows the holder's page: the place becomes the cell's. This device's own
    /// place, if unwritten, is written first.
    pub fn mirrored(&mut self, anchor: Anchor, ctx: Ctx<'_>) {
        self.put_anothers(anchor, ctx);
    }
    /// This device opens at a place it received (a pass, a take, a state that came unasked). Its
    /// own place, if unwritten, is written first.
    pub fn received(&mut self, anchor: Anchor, ctx: Ctx<'_>) {
        self.put_anothers(anchor, ctx);
    }
    fn put_anothers(&mut self, anchor: Anchor, ctx: Ctx<'_>) {
        if self.local.as_ref().is_some_and(|l| l.same_place(&anchor)) {
            // The same place: only whether it is being read changes. Whose it is does not.
            self.local = Some(anchor);
            return;
        }
        self.keep(ctx);
        self.local = Some(anchor);
        self.own = false;
        self.retry_at = None;
    }
    /// The same place, being read or not.
    pub fn set_reading(&mut self, reading: bool) {
        if let Some(l) = self.local.take() {
            self.local = Some(l.with_reading(reading));
        }
    }

    // --- The rule ---------------------------------------------------------------------------

    /// Ask for the place to be written if it is this device's own and unwritten. Called before
    /// anything that could lose it, at every stop, and when its deadline passes.
    pub fn keep(&mut self, ctx: Ctx<'_>) {
        if !ctx.may_write || !self.unwritten() {
            return;
        }
        let Some(anchor) = self.local.clone() else {
            return;
        };
        let write = self.next_write;
        self.next_write = self.next_write.saturating_add(1);
        self.pending.push_back((write, anchor.clone()));
        while self.pending.len() > MAX_PENDING {
            self.pending.pop_front();
        }
        self.retry_at = None;
        ctx.out.push(Effect::WritePosition { write, anchor });
    }
    /// This device is, or is no longer, the passive writer of its place. Leaving that part is a
    /// stop: the place is written first.
    pub fn set_writer(&mut self, writer: bool, ctx: Ctx<'_>) {
        if self.writer && !writer {
            self.keep(ctx);
        }
        self.writer = writer;
    }
    /// The deadline passed.
    pub fn tick(&mut self, ctx: Ctx<'_>) {
        if self.due().is_some_and(|d| ctx.now >= d) {
            self.keep(ctx);
        }
    }
    /// The application reports how a write ended. Only a write that was done makes its place
    /// the written one; a failed one leaves the place unwritten and is asked for again after
    /// [`WRITE_RETRY_MS`], or at the next stop.
    pub fn acknowledged(&mut self, write: u64, done: bool, now: u64) {
        let Some(i) = self.pending.iter().position(|(w, _)| *w == write) else {
            return;
        };
        let Some((_, anchor)) = self.pending.remove(i) else {
            return;
        };
        if done {
            self.written = Some(anchor);
        } else if self.local.as_ref().is_some_and(|l| l.same_place(&anchor)) {
            self.retry_at = Some(now.saturating_add(WRITE_RETRY_MS));
        }
    }
}
