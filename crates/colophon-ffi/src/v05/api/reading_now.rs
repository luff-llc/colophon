//! The `reading.books/reading-now` cell (`docs/reading-now-cell.md`, sessions §S13): the core's
//! sans-IO `ReadingNow` machine behind a handle, and the codec helpers an application needs to
//! show values and to write a place as a `position` record.
//!
//! * `ReadingNowCore`: the role and policy logic a reading application needs on top of a
//!   `SessionEndpoint`, bound exactly as `NowPlayingCore` is. The adapter passes the endpoint's
//!   view and events in, and carries the machine's commands out to the same cell host that drives
//!   the endpoint. Every call returns a `ReadingNowStep`: the effects in the order the adapter
//!   carries them out. The endpoint's view is the record the now-playing machine takes
//!   (`NowPlayingCellView`), and so is the handoff policy: both cells sit on one endpoint.
//! * `reading_now_decode_anchor`, `reading_now_decode_presence`: strict decoding for display.
//! * `reading_now_seed_anchor`, `reading_now_position_fields`: the conversions between a place and
//!   the `position` record of `reading.books`, so that no kit repeats them.
//!
//! The machine holds no endpoint, no signer and no engine, and never calls the host. Errors carry
//! no payload. Nothing here implements `Debug`.
use super::fault::AccountError;
use super::now_playing::{NowPlayingCellView, NowPlayingCoreHandoffPolicy};
use super::types::*;
use super::{guard, Cell};
use colophon_core::v06::reading_now as rn;
use colophon_core::v06::session::{Event, Policy};
use serde_json::Value;

/// The largest anchor or presence argument copied in (anything over 8,192 bytes is refused by the
/// codec as `tooLarge`; a far larger argument is refused before it is copied).
const MAX_VALUE_ARG: usize = 1 << 16;

cenum! {
    /// What a `ReadingNowEffect` asks of the adapter.
    pub enum ReadingNowEffectKind { Cell, StepBack, WritePosition, Resolved, RequestRefused, PassFailed, OtherState, AvailabilityChanged, StateChanged, CloseCell }
}
cenum! {
    /// What a request for the role means: `Continue` (the person opened the book: open where the
    /// account is; what a request means when the application does not say) or `Here` (the person
    /// is reading at this device's reported place: keep it).
    pub enum ReadingNowIntent { Continue, Here }
}
record! { js = "ReadingNowOptions";
    /// How the machine is set up. `label` is this device's name for the others; `stream_live`
    /// the carrier's state at construction. Absent durations take the defaults; a publish
    /// interval below 500 ms or a write interval below 300,000 ms is refused.
    pub struct ReadingNowCoreOptions {
        pub label: String,
        pub handoff_policy: NowPlayingCoreHandoffPolicy,
        pub stream_live: bool,
        pub request_timeout_ms: Option<u64>,
        pub publish_interval_ms: Option<u64>,
        pub write_interval_ms: Option<u64>,
    }
}
record! { js = "ReadingNowPlace";
    /// This device's place (`update`): the book, the fraction read in millionths, the page and
    /// the application's locator when it has them, and whether the book is open and being read.
    pub struct ReadingNowCorePlace {
        pub book: String,
        pub progress: u64,
        pub page: Option<u64>,
        pub locator: Option<String>,
        pub reading: bool,
    }
}
record! {
    /// One effect, in order. `json` is the whole effect (tagged by `effect`). The other fields
    /// repeat what an adapter needs without parsing it: for `Cell`, `command_id` (for
    /// `command_result`), `command` (its name) and `command_json` (exactly what
    /// `SessionEndpoint.command` takes), `member` (the target of a pass or decline) and `bytes`
    /// (a publish or presence payload, a pass snapshot, a take state); for `WritePosition`,
    /// `write` (its ID, for `position_written`), `bytes` (the anchor) and `position_json` (the
    /// fields of the `position` operation that records it; the adapter adds the book's `id`);
    /// for `Resolved`, `request`; for
    /// `PassFailed`, `member` (the asker); for `OtherState`, `member` and `bytes` (the anchor).
    pub struct ReadingNowEffect {
        pub kind: ReadingNowEffectKind,
        pub json: String,
        pub command_id: Option<u64>,
        pub command: Option<String>,
        pub command_json: Option<String>,
        pub member: Option<String>,
        pub bytes: Vec<u8>,
        pub request: Option<u64>,
        pub write: Option<u64>,
        pub position_json: Option<String>,
    }
}
record! {
    /// What one call produced: `effects` in order; `request`, the ID `request_reading` gave;
    /// `next_deadline`, when to call `tick` next (monotonic ms), if ever.
    pub struct ReadingNowStep {
        pub effects: Vec<ReadingNowEffect>,
        pub request: Option<u64>,
        pub next_deadline: Option<u64>,
    }
}
record! { js = "ReadingNowAnchor";
    /// A decoded anchor, for display.
    pub struct ReadingNowCoreAnchor {
        pub book: String,
        pub locator: Option<String>,
        pub page: Option<u64>,
        pub progress: u64,
        pub reading: bool,
    }
}
record! {
    /// A decoded presence value, for display.
    pub struct ReadingNowPresence {
        pub label: String,
        pub reading: bool,
    }
}

/// Another call is running on this machine: the adapter runs one serialised loop.
fn busy() -> AccountError {
    AccountError::Reentered {
        code: "readingNow:busy".into(),
        detail: "another call on this reading-now machine is running: run one serialised loop".into(),
    }
}
fn coding(e: rn::CodingError) -> AccountError {
    AccountError::Malformed {
        code: format!("readingNow:{}", e.code()),
        detail: format!("not a reading-now value: {}", e.code()),
    }
}
fn anchor_in(b: &[u8]) -> R<rn::Anchor> {
    bytes_ok(b, MAX_VALUE_ARG, "a reading-now anchor")?;
    rn::Anchor::decode(b).map_err(coding)
}
fn anchor_out(a: &rn::Anchor) -> ReadingNowCoreAnchor {
    ReadingNowCoreAnchor {
        book: a.book().to_owned(),
        locator: a.locator().map(str::to_owned),
        page: a.page(),
        progress: a.progress(),
        reading: a.reading(),
    }
}
fn place_in(p: ReadingNowCorePlace) -> rn::Place {
    rn::Place {
        book: p.book,
        progress: p.progress,
        page: p.page,
        locator: p.locator,
        reading: p.reading,
    }
}
fn view_in(v: NowPlayingCellView) -> rn::CellView {
    rn::CellView {
        holder: v.holder,
        is_holder: v.is_holder,
        gated: v.gated,
        entitled: v.entitled,
        can_write: v.can_write,
    }
}
fn policy_in(p: NowPlayingCoreHandoffPolicy) -> rn::HandoffPolicy {
    match p {
        NowPlayingCoreHandoffPolicy::Automatic => rn::HandoffPolicy::Automatic,
        NowPlayingCoreHandoffPolicy::Never => rn::HandoffPolicy::Never,
    }
}
fn intent_in(i: ReadingNowIntent) -> rn::Intent {
    match i {
        ReadingNowIntent::Continue => rn::Intent::Continue,
        ReadingNowIntent::Here => rn::Intent::Here,
    }
}
fn effect_out(e: rn::Effect) -> R<ReadingNowEffect> {
    use rn::{CellCommand as C, Effect as E};
    let mut o = ReadingNowEffect {
        kind: ReadingNowEffectKind::StateChanged,
        json: json_out!(&e)?,
        command_id: None,
        command: None,
        command_json: None,
        member: None,
        bytes: Vec::new(),
        request: None,
        write: None,
        position_json: None,
    };
    match e {
        E::Cell { id, command } => {
            o.kind = ReadingNowEffectKind::Cell;
            o.command_id = Some(id);
            o.command = Some(command.name().into());
            o.command_json = Some(json_out!(&command.to_core())?);
            match command {
                C::Take { state } => o.bytes = state.map(|s| s.0).unwrap_or_default(),
                C::Pass { to, snapshot } => {
                    o.member = Some(to);
                    o.bytes = snapshot.0;
                }
                C::Decline { to } | C::Ping { to } => o.member = Some(to),
                C::Publish { payload, .. } | C::Presence { payload } => o.bytes = payload.0,
                C::Ask | C::Leave => {}
            }
        }
        E::StepBack { .. } => o.kind = ReadingNowEffectKind::StepBack,
        E::WritePosition { write, anchor } => {
            o.kind = ReadingNowEffectKind::WritePosition;
            o.write = Some(write);
            o.position_json = Some(json_out!(&anchor.position_fields())?);
            o.bytes = anchor.encode();
        }
        E::Resolved { request, .. } => {
            o.kind = ReadingNowEffectKind::Resolved;
            o.request = Some(request);
        }
        E::RequestRefused { .. } => o.kind = ReadingNowEffectKind::RequestRefused,
        E::PassFailed { to, .. } => {
            o.kind = ReadingNowEffectKind::PassFailed;
            o.member = Some(to.id);
        }
        E::OtherState { anchor, from } => {
            o.kind = ReadingNowEffectKind::OtherState;
            o.member = Some(from.id);
            o.bytes = anchor.map(|a| a.encode()).unwrap_or_default();
        }
        E::AvailabilityChanged { .. } => o.kind = ReadingNowEffectKind::AvailabilityChanged,
        E::StateChanged => o.kind = ReadingNowEffectKind::StateChanged,
        E::CloseCell => o.kind = ReadingNowEffectKind::CloseCell,
    }
    Ok(o)
}

/// One device's reading-now machine. Calls never interleave: a call made while another runs (on
/// any thread, or from inside one) is refused with `readingNow:busy` (or `reentered`) and changes
/// nothing; the adapter runs one serialised loop. It holds no endpoint: the adapter delivers the
/// endpoint's view (`cell_view`) and events (`cell_event`) after each endpoint step, and submits
/// each `Cell` effect's `command_json` to the cell host.
#[cfg_attr(feature = "native05", derive(uniffi::Object))]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub struct ReadingNowCore {
    s: Cell<rn::ReadingNow>,
}
impl ReadingNowCore {
    fn new_inner(
        member: String,
        policy_json: String,
        options: ReadingNowCoreOptions,
        restored_anchor: Option<Vec<u8>>,
        recorded_anchor: Option<Vec<u8>>,
        id_seed: Vec<u8>,
    ) -> R<Self> {
        let mut id_seed = id_seed;
        let r = guard(|| {
            let policy: Policy = strict!(Policy, &policy_json, "the cell policy")?;
            let restored = restored_anchor.as_deref().map(anchor_in).transpose()?;
            let recorded = recorded_anchor.as_deref().map(anchor_in).transpose()?;
            let seed = fixed::<16>(&id_seed, "the id seed")?;
            let o = rn::Options {
                label: options.label,
                handoff_policy: policy_in(options.handoff_policy),
                restored_anchor: restored,
                recorded_anchor: recorded,
                stream_live: options.stream_live,
                request_timeout_ms: options.request_timeout_ms,
                publish_interval_ms: options.publish_interval_ms,
                write_interval_ms: options.write_interval_ms,
            };
            let m = rn::ReadingNow::new(&member, &policy, o, seed).map_err(|e| AccountError::Malformed {
                code: match e {
                    rn::OptionsError::Policy => "readingNow:policy",
                    rn::OptionsError::Interval => "readingNow:interval",
                    _ => "readingNow:options",
                }
                .into(),
                detail: e.to_string(),
            })?;
            Ok(Self { s: Cell::new(m) })
        });
        wipe(&mut id_seed);
        r
    }
    /// Run `f` on the machine and package what it returned.
    fn step(&self, f: impl FnOnce(&mut rn::ReadingNow) -> R<(Option<u64>, Vec<rn::Effect>)>) -> R<ReadingNowStep> {
        guard(|| {
            let mut m = self.s.lock_now(busy)?;
            let (request, effects) = f(&mut m)?;
            let effects = effects.into_iter().map(effect_out).collect::<R<Vec<_>>>()?;
            Ok(ReadingNowStep {
                effects,
                request,
                next_deadline: m.next_deadline(),
            })
        })
    }
    fn plain(&self, f: impl FnOnce(&mut rn::ReadingNow) -> Vec<rn::Effect>) -> R<ReadingNowStep> {
        self.step(|m| Ok((None, f(m))))
    }
}
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl ReadingNowCore {
    /// The cell has been joined: the endpoint's view after the join, the persisted claim the
    /// endpoint was made from (the same `persisted_json`), and the endpoint's state bytes.
    pub fn opened(
        &self,
        view: NowPlayingCellView,
        persisted_json: Option<String>,
        cell_state: Option<Vec<u8>>,
        now_ms: u64,
    ) -> Result<ReadingNowStep, AccountError> {
        let persisted = guard(|| super::sessions::persisted_in(persisted_json))?;
        if let Some(s) = &cell_state {
            bytes_ok(s, MAX_VALUE_ARG, "the cell state")?;
        }
        let cell = rn::CellOpened {
            view: view_in(view),
            persisted,
            state: cell_state,
        };
        self.plain(|m| m.opened(cell, now_ms))
    }
    /// The cell could not be opened: `not_entitled` for `denied:notGranted`, else `detail`.
    pub fn open_failed(
        &self,
        not_entitled: bool,
        detail: String,
        now_ms: u64,
    ) -> Result<ReadingNowStep, AccountError> {
        let why = if not_entitled {
            rn::OpenFailure::NotEntitled
        } else {
            rn::OpenFailure::CouldNotJoin(detail.chars().take(512).collect())
        };
        self.plain(|m| m.open_failed(why, now_ms))
    }
    /// The endpoint's view after a step (deliver it before that step's events).
    pub fn cell_view(&self, view: NowPlayingCellView, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        let v = view_in(view);
        self.plain(|m| m.cell_view(v, now_ms))
    }
    /// One event of an endpoint step, as its `event_json`, in order.
    pub fn cell_event(&self, event_json: String, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        let ev: Event = guard(|| strict!(Event, &event_json, "the session event"))?;
        self.plain(|m| m.cell_event(ev, now_ms))
    }
    /// The cell host failed (`superseded`, `store`, `rebuild`, …).
    pub fn cell_failed(&self, reason: String, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        let reason: String = reason.chars().take(128).collect();
        self.plain(|m| m.cell_failed(&reason, now_ms))
    }
    /// A `Cell` effect's command finished: `failure` is the cell host's error code, or none.
    pub fn command_result(
        &self,
        command_id: u64,
        failure: Option<String>,
        now_ms: u64,
    ) -> Result<ReadingNowStep, AccountError> {
        let failure: Option<String> = failure.map(|f| f.chars().take(128).collect());
        self.plain(|m| m.command_result(command_id, failure.as_deref(), now_ms))
    }
    /// The carrier is live or not.
    pub fn stream(&self, live: bool, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        self.plain(|m| m.stream(live, now_ms))
    }
    /// This device's place changed. A value outside the anchor's format is `readingNow:<code>`
    /// and changes nothing.
    pub fn update(&self, place: ReadingNowCorePlace, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        let p = place_in(place);
        self.step(|m| m.update(&p, now_ms).map(|e| (None, e)).map_err(coding))
    }
    /// The person navigated here. The step's `request` is the request's ID; its outcome is a
    /// `Resolved` effect, in this step or a later one. Without an ID (the counter is spent) the
    /// outcome is this step's `RequestRefused` effect.
    pub fn request_reading(&self, intent: ReadingNowIntent, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        self.step(|m| {
            let (id, e) = m.request_reading(intent_in(intent), now_ms);
            Ok((id, e))
        })
    }
    /// Stop waiting: one request, or every one.
    pub fn cancel_request(&self, request: Option<u64>, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        self.plain(|m| m.cancel_request(request, now_ms))
    }
    /// The application leaves the foreground: a place this device reached and has not written
    /// is written now (a `WritePosition` effect).
    pub fn flush(&self, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        self.plain(|m| m.flush(now_ms))
    }
    /// How the write a `WritePosition` effect asked for ended. Report every one: only a write
    /// that was `done` makes its place the written one; a failed one is asked for again while
    /// the device is still at that place (after 30 s, or at the next stop).
    pub fn position_written(&self, write: u64, done: bool, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        self.plain(|m| m.position_written(write, done, now_ms))
    }
    /// A timer expiry (at `next_deadline`, or any time: only what is due runs).
    pub fn tick(&self, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        self.plain(|m| m.tick(now_ms))
    }
    /// Release the role and leave (closes after the `leave` command's `command_result`).
    pub fn leave(&self, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        self.plain(|m| m.leave(now_ms))
    }
    /// Stop at once, as a process that ends would.
    pub fn close(&self, now_ms: u64) -> Result<ReadingNowStep, AccountError> {
        self.plain(|m| m.close(now_ms))
    }
    /// What this device does with an ask, from now on.
    pub fn set_handoff_policy(&self, policy: NowPlayingCoreHandoffPolicy) -> Result<(), AccountError> {
        guard(|| {
            self.s.lock_now(busy)?.set_handoff_policy(policy_in(policy));
            Ok(())
        })
    }
    /// The state the application shows, as JSON.
    pub fn state_json(&self) -> Result<String, AccountError> {
        guard(|| json_out!(&self.s.lock_now(busy)?.state()))
    }
    /// This device's anchor as canonical bytes (keep it; pass it back as `restored_anchor`), and
    /// the state to join the endpoint with.
    pub fn local_anchor(&self) -> Result<Option<Vec<u8>>, AccountError> {
        guard(|| Ok(self.s.lock_now(busy)?.join_state()))
    }
    /// Whether this device is the account's reader.
    pub fn is_holder(&self) -> Result<bool, AccountError> {
        guard(|| Ok(self.s.lock_now(busy)?.state().is_holder))
    }
    /// Whether this device writes passive `position` records for `book` now.
    pub fn writes_passive_position(&self, book: String) -> Result<bool, AccountError> {
        guard(|| Ok(self.s.lock_now(busy)?.writes_passive_position(&book)))
    }
    /// When to call `tick` next (monotonic ms), if ever.
    pub fn next_deadline(&self) -> Result<Option<u64>, AccountError> {
        guard(|| Ok(self.s.lock_now(busy)?.next_deadline()))
    }
    /// Whether the cell may be opened again (after a failure or a failed open).
    pub fn can_retry(&self) -> Result<bool, AccountError> {
        guard(|| Ok(self.s.lock_now(busy)?.can_retry()))
    }
    /// Whether the machine is closed.
    pub fn closed(&self) -> Result<bool, AccountError> {
        guard(|| Ok(self.s.lock_now(busy)?.closed()))
    }
}
#[cfg(feature = "native05")]
#[uniffi::export]
impl ReadingNowCore {
    /// A machine for `member` under `policy_json` (the cell policy the endpoint uses), with
    /// `options`, the anchor the application kept from its last run (`restored_anchor`), the
    /// anchor seeded from the book's record (`recorded_anchor`, `reading_now_seed_anchor`), both
    /// canonical bytes, and `id_seed` (16 random bytes, new on every process start; wiped). A
    /// kept place the record does not hold is taken as unwritten. A policy that is not the
    /// cell's declared one (`fold` `latest`, `take` `free`) is `readingNow:policy`; an interval
    /// below the cell's cadence is `readingNow:interval`; a label that breaks the text rule is
    /// `readingNow:options`; an anchor that is not canonical is `readingNow:<code>`.
    #[uniffi::constructor]
    pub fn new(
        member: String,
        policy_json: String,
        options: ReadingNowCoreOptions,
        restored_anchor: Option<Vec<u8>>,
        recorded_anchor: Option<Vec<u8>>,
        id_seed: Vec<u8>,
    ) -> Result<std::sync::Arc<Self>, AccountError> {
        Self::new_inner(member, policy_json, options, restored_anchor, recorded_anchor, id_seed).map(std::sync::Arc::new)
    }
}
#[cfg(feature = "web05")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl ReadingNowCore {
    /// A machine (see the native constructor).
    #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
    pub fn new(
        member: String,
        policy_json: String,
        options: ReadingNowCoreOptions,
        restored_anchor: Option<Vec<u8>>,
        recorded_anchor: Option<Vec<u8>>,
        id_seed: Vec<u8>,
    ) -> Result<ReadingNowCore, AccountError> {
        Self::new_inner(member, policy_json, options, restored_anchor, recorded_anchor, id_seed)
    }
}

/// Read an anchor from exactly its canonical bytes, for display: `readingNow:<code>` with the
/// first failing check otherwise.
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub fn reading_now_decode_anchor(bytes: Vec<u8>) -> Result<ReadingNowCoreAnchor, AccountError> {
    guard(|| Ok(anchor_out(&anchor_in(&bytes)?)))
}

/// Read a presence value from exactly its canonical bytes, for display.
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub fn reading_now_decode_presence(bytes: Vec<u8>) -> Result<ReadingNowPresence, AccountError> {
    guard(|| {
        bytes_ok(&bytes, MAX_VALUE_ARG, "a reading-now presence value")?;
        let p = rn::Presence::decode(&bytes).map_err(coding)?;
        Ok(ReadingNowPresence {
            label: p.label().to_owned(),
            reading: p.reading(),
        })
    })
}

/// The anchor a device seeds from a book's record, as canonical bytes (`restored_anchor`): the
/// record's `fraction` and `page`, and its place extension (`extensions.readingNow` of
/// `book(id)`, as JSON) when it has one. The locator is kept only when the extension's progress
/// and page are the record's own.
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub fn reading_now_seed_anchor(
    book: String,
    fraction: f64,
    page: Option<u64>,
    place_json: Option<String>,
    reading: bool,
) -> Result<Vec<u8>, AccountError> {
    guard(|| {
        let place: Option<Value> = match &place_json {
            Some(j) => {
                bytes_ok(j.as_bytes(), MAX_VALUE_ARG, "the place extension")?;
                // An extension that is not JSON says nothing of the place.
                serde_json::from_str(j).ok()
            }
            None => None,
        };
        let a = rn::Anchor::from_record(&book, fraction, page, place.as_ref(), reading).map_err(coding)?;
        Ok(a.encode())
    })
}

/// The fields of the `position` operation that records the anchor `bytes`, as JSON (`fraction`,
/// `page` and the `readingNow` extension); the caller adds the book's `id`.
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub fn reading_now_position_fields(bytes: Vec<u8>) -> Result<String, AccountError> {
    guard(|| json_out!(&anchor_in(&bytes)?.position_fields()))
}
