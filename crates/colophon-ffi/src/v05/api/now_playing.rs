//! The `listening.podcasts/now-playing` cell (sessions §S12, `docs/now-playing-core.md`): the
//! core's sans-IO `NowPlaying` machine behind a handle, and the codec helpers an application
//! needs to show values.
//!
//! * `NowPlayingCore`: the role and policy logic a player needs on top of a `SessionEndpoint`.
//!   The adapter passes the endpoint's view and events in, and carries the machine's commands out
//!   to the same cell host that drives the endpoint, so every order the endpoint enforces
//!   (`Persist` before what reveals it, the stale-account check, the queue) stays the endpoint's.
//!   Every call returns a `NowPlayingStep`: the effects in the order the adapter carries them out.
//! * `now_playing_decode_anchor`, `now_playing_decode_presence`, `now_playing_projection`: strict
//!   decoding for display and the §S12 translation. Applications never build anchors: the machine
//!   does, from `update`.
//!
//! The machine holds no endpoint, no signer and no engine, and never calls the host. Errors carry
//! no payload. Nothing here implements `Debug`.
use super::fault::AccountError;
use super::types::*;
use super::{guard, Cell};
use colophon_core::v06::session::{Event, Policy};
use colophon_listening::now_playing as np;
use serde_json::Value;

/// The largest anchor or presence argument copied in (anything over 8,192 bytes is refused by the
/// codec as `tooLarge`; a far larger argument is refused before it is copied).
const MAX_VALUE_ARG: usize = 1 << 16;

cenum! { js = "NowPlayingHandoffPolicy";
    /// What the holder does with an ask. Both answer at once; 0.6 has no policy that asks.
    pub enum NowPlayingCoreHandoffPolicy { Automatic, Never }
}
cenum! {
    /// What a `NowPlayingEffect` asks of the adapter.
    pub enum NowPlayingEffectKind { Cell, PausePlayer, ReadPosition, Resolved, RequestRefused, PassFailed, OtherState, AvailabilityChanged, StateChanged, CloseCell }
}
record! { js = "NowPlayingOptions";
    /// How the machine is set up (`docs/now-playing-core.md` §2). `label` is this device's
    /// name for the others; `position_provider` whether the adapter can read the player;
    /// `stream_live` the carrier's state at construction. Absent durations take the defaults.
    pub struct NowPlayingCoreOptions {
        pub label: String,
        pub handoff_policy: NowPlayingCoreHandoffPolicy,
        pub position_provider: bool,
        pub stream_live: bool,
        pub maximum_projection_ms: Option<u64>,
        pub republish_ms: Option<u64>,
        pub request_timeout_ms: Option<u64>,
        pub position_timeout_ms: Option<u64>,
        pub ping_ms: Option<u64>,
    }
}
record! { js = "NowPlayingPlayback";
    /// This device's playback (`update`) or the player's reading (`position_read`).
    pub struct NowPlayingCorePlayback {
        pub episode: String,
        pub show: String,
        pub position_ms: u64,
        pub rate_permille: u64,
        pub playing: bool,
    }
}
record! {
    /// The endpoint's view after a step: `holder`, `is_holder`, `gated`, `entitled` and
    /// `can_write`, as the `SessionEndpoint` getters of the same names return them.
    pub struct NowPlayingCellView {
        pub holder: Option<String>,
        pub is_holder: bool,
        pub gated: bool,
        pub entitled: bool,
        pub can_write: bool,
    }
}
record! {
    /// One effect, in order. `json` is the whole effect (tagged by `effect`, as
    /// `docs/now-playing-core.md` §3 lists them). The other fields repeat what an adapter needs
    /// without parsing it: for `Cell`, `command_id` (for `command_result`), `command` (its name)
    /// and `command_json` (exactly what `SessionEndpoint.command` takes), `member` (the target of
    /// a pass, decline or ping) and `bytes` (a publish or presence payload, a pass snapshot, a
    /// take state); for `ReadPosition`, `read` and `deadline_ms`; for `Resolved`, `request`; for
    /// `PassFailed`, `member` (the asker); for `OtherState`, `member` and `bytes` (the anchor).
    pub struct NowPlayingEffect {
        pub kind: NowPlayingEffectKind,
        pub json: String,
        pub command_id: Option<u64>,
        pub command: Option<String>,
        pub command_json: Option<String>,
        pub member: Option<String>,
        pub bytes: Vec<u8>,
        pub request: Option<u64>,
        pub read: Option<u64>,
        pub deadline_ms: Option<u64>,
    }
}
record! {
    /// What one call produced: `effects` in order; `request`, the ID `request_playback` gave;
    /// `next_deadline`, when to call `tick` next (monotonic ms), if ever.
    pub struct NowPlayingStep {
        pub effects: Vec<NowPlayingEffect>,
        pub request: Option<u64>,
        pub next_deadline: Option<u64>,
    }
}
record! { js = "NowPlayingAnchor";
    /// A decoded anchor (§S12), for display.
    pub struct NowPlayingCoreAnchor {
        pub at: u64,
        pub episode: String,
        pub playing: bool,
        pub position_ms: u64,
        pub rate_permille: u64,
        pub show: String,
    }
}
record! {
    /// A decoded presence value (§S12), for display.
    pub struct NowPlayingPresence {
        pub label: String,
        pub playing: bool,
    }
}
record! { js = "NowPlayingProjection";
    /// §S12's translation of an anchor to this clock.
    pub struct NowPlayingCoreProjection {
        pub position_ms: u64,
        pub age_ms: i64,
        pub elapsed_ms: u64,
        pub capped: bool,
        pub error_bound_ms: u64,
    }
}

/// Another call is running on this machine: the adapter runs one serialised loop.
fn busy() -> AccountError {
    AccountError::Reentered {
        code: "nowPlaying:busy".into(),
        detail: "another call on this now-playing machine is running: run one serialised loop"
            .into(),
    }
}
fn coding(e: np::CodingError) -> AccountError {
    AccountError::Malformed {
        code: format!("nowPlaying:{}", e.code()),
        detail: format!("not a now-playing value: {}", e.code()),
    }
}
fn anchor_in(b: &[u8]) -> R<np::Anchor> {
    bytes_ok(b, MAX_VALUE_ARG, "a now-playing anchor")?;
    np::Anchor::decode(b).map_err(coding)
}
fn playback_in(p: NowPlayingCorePlayback) -> np::Playback {
    np::Playback {
        episode: p.episode,
        show: p.show,
        position_ms: p.position_ms,
        rate_permille: p.rate_permille,
        playing: p.playing,
    }
}
fn view_in(v: NowPlayingCellView) -> np::CellView {
    np::CellView {
        holder: v.holder,
        is_holder: v.is_holder,
        gated: v.gated,
        entitled: v.entitled,
        can_write: v.can_write,
    }
}
fn policy_in(p: NowPlayingCoreHandoffPolicy) -> np::HandoffPolicy {
    match p {
        NowPlayingCoreHandoffPolicy::Automatic => np::HandoffPolicy::Automatic,
        NowPlayingCoreHandoffPolicy::Never => np::HandoffPolicy::Never,
    }
}
fn effect_out(e: np::Effect) -> R<NowPlayingEffect> {
    use np::{CellCommand as C, Effect as E};
    let mut o = NowPlayingEffect {
        kind: NowPlayingEffectKind::StateChanged,
        json: json_out!(&e)?,
        command_id: None,
        command: None,
        command_json: None,
        member: None,
        bytes: Vec::new(),
        request: None,
        read: None,
        deadline_ms: None,
    };
    match e {
        E::Cell { id, command } => {
            o.kind = NowPlayingEffectKind::Cell;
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
        E::PausePlayer { .. } => o.kind = NowPlayingEffectKind::PausePlayer,
        E::ReadPosition { read, deadline_ms } => {
            o.kind = NowPlayingEffectKind::ReadPosition;
            o.read = Some(read);
            o.deadline_ms = Some(deadline_ms);
        }
        E::Resolved { request, .. } => {
            o.kind = NowPlayingEffectKind::Resolved;
            o.request = Some(request);
        }
        E::RequestRefused { .. } => o.kind = NowPlayingEffectKind::RequestRefused,
        E::PassFailed { to, .. } => {
            o.kind = NowPlayingEffectKind::PassFailed;
            o.member = Some(to.id);
        }
        E::OtherState { anchor, from } => {
            o.kind = NowPlayingEffectKind::OtherState;
            o.member = Some(from.id);
            o.bytes = anchor.map(|a| a.encode()).unwrap_or_default();
        }
        E::AvailabilityChanged { .. } => o.kind = NowPlayingEffectKind::AvailabilityChanged,
        E::StateChanged => o.kind = NowPlayingEffectKind::StateChanged,
        E::CloseCell => o.kind = NowPlayingEffectKind::CloseCell,
    }
    Ok(o)
}

/// One device's now-playing machine. Calls never interleave: a call made while another runs (on
/// any thread, or from inside one) is refused with `nowPlaying:busy` (or `reentered`) and changes
/// nothing; the adapter runs one serialised loop. It holds no
/// endpoint: the adapter delivers the endpoint's view (`cell_view`) and events (`cell_event`)
/// after each endpoint step, and submits each `Cell` effect's `command_json` to the cell host.
#[cfg_attr(feature = "native05", derive(uniffi::Object))]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub struct NowPlayingCore {
    s: Cell<np::NowPlaying>,
}
impl NowPlayingCore {
    fn new_inner(
        member: String,
        policy_json: String,
        options: NowPlayingCoreOptions,
        restored_anchor: Option<Vec<u8>>,
        id_seed: Vec<u8>,
    ) -> R<Self> {
        let mut id_seed = id_seed;
        let r = guard(|| {
            let policy: Policy = strict!(Policy, &policy_json, "the cell policy")?;
            let restored = restored_anchor.as_deref().map(anchor_in).transpose()?;
            let seed = fixed::<16>(&id_seed, "the id seed")?;
            let o = np::Options {
                label: options.label,
                handoff_policy: policy_in(options.handoff_policy),
                restored_anchor: restored,
                position_provider: options.position_provider,
                stream_live: options.stream_live,
                maximum_projection_ms: options.maximum_projection_ms,
                republish_ms: options.republish_ms,
                request_timeout_ms: options.request_timeout_ms,
                position_timeout_ms: options.position_timeout_ms,
                ping_ms: options.ping_ms,
            };
            let m = np::NowPlaying::new(&member, &policy, o, seed).map_err(|e| {
                AccountError::Malformed {
                    code: "nowPlaying:options".into(),
                    detail: e.to_string(),
                }
            })?;
            Ok(Self { s: Cell::new(m) })
        });
        wipe(&mut id_seed);
        r
    }
    /// Run `f` on the machine and package what it returned.
    fn step(
        &self,
        f: impl FnOnce(&mut np::NowPlaying) -> R<(Option<u64>, Vec<np::Effect>)>,
    ) -> R<NowPlayingStep> {
        guard(|| {
            let mut m = self.s.lock_now(busy)?;
            let (request, effects) = f(&mut m)?;
            let effects = effects.into_iter().map(effect_out).collect::<R<Vec<_>>>()?;
            Ok(NowPlayingStep {
                effects,
                request,
                next_deadline: m.next_deadline(),
            })
        })
    }
    fn plain(&self, f: impl FnOnce(&mut np::NowPlaying) -> Vec<np::Effect>) -> R<NowPlayingStep> {
        self.step(|m| Ok((None, f(m))))
    }
}
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl NowPlayingCore {
    /// The cell has been joined: the endpoint's view after the join, the persisted claim the
    /// endpoint was made from (the same `persisted_json`), and the endpoint's state bytes.
    pub fn opened(
        &self,
        view: NowPlayingCellView,
        persisted_json: Option<String>,
        cell_state: Option<Vec<u8>>,
        now_ms: u64,
    ) -> Result<NowPlayingStep, AccountError> {
        let persisted = guard(|| super::sessions::persisted_in(persisted_json))?;
        if let Some(s) = &cell_state {
            bytes_ok(s, MAX_VALUE_ARG, "the cell state")?;
        }
        let cell = np::CellOpened {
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
    ) -> Result<NowPlayingStep, AccountError> {
        let why = if not_entitled {
            np::OpenFailure::NotEntitled
        } else {
            np::OpenFailure::CouldNotJoin(detail.chars().take(512).collect())
        };
        self.plain(|m| m.open_failed(why, now_ms))
    }
    /// The endpoint's view after a step (deliver it before that step's events).
    pub fn cell_view(
        &self,
        view: NowPlayingCellView,
        now_ms: u64,
    ) -> Result<NowPlayingStep, AccountError> {
        let v = view_in(view);
        self.plain(|m| m.cell_view(v, now_ms))
    }
    /// One event of an endpoint step, as its `event_json`, in order.
    pub fn cell_event(
        &self,
        event_json: String,
        now_ms: u64,
    ) -> Result<NowPlayingStep, AccountError> {
        let ev: Event = guard(|| strict!(Event, &event_json, "the session event"))?;
        self.plain(|m| m.cell_event(ev, now_ms))
    }
    /// The cell host failed (`superseded`, `store`, `rebuild`, …).
    pub fn cell_failed(&self, reason: String, now_ms: u64) -> Result<NowPlayingStep, AccountError> {
        let reason: String = reason.chars().take(128).collect();
        self.plain(|m| m.cell_failed(&reason, now_ms))
    }
    /// A `Cell` effect's command finished: `failure` is the cell host's error code, or none.
    pub fn command_result(
        &self,
        command_id: u64,
        failure: Option<String>,
        now_ms: u64,
    ) -> Result<NowPlayingStep, AccountError> {
        let failure: Option<String> = failure.map(|f| f.chars().take(128).collect());
        self.plain(|m| m.command_result(command_id, failure.as_deref(), now_ms))
    }
    /// The carrier is live or not.
    pub fn stream(&self, live: bool, now_ms: u64) -> Result<NowPlayingStep, AccountError> {
        self.plain(|m| m.stream(live, now_ms))
    }
    /// This device's playback changed. A value outside the anchor's format is
    /// `nowPlaying:<code>` and changes nothing.
    pub fn update(
        &self,
        playback: NowPlayingCorePlayback,
        now_ms: u64,
    ) -> Result<NowPlayingStep, AccountError> {
        let p = playback_in(playback);
        self.step(|m| m.update(&p, now_ms).map(|e| (None, e)).map_err(coding))
    }
    /// The user pressed Play here. The step's `request` is the request's ID; its outcome is a
    /// `Resolved` effect, in this step or a later one. Without an ID (the counter is spent) the
    /// outcome is this step's `RequestRefused` effect.
    pub fn request_playback(&self, now_ms: u64) -> Result<NowPlayingStep, AccountError> {
        self.step(|m| {
            let (id, e) = m.request_playback(now_ms);
            Ok((id, e))
        })
    }
    /// Stop waiting: one request, or every one.
    pub fn cancel_request(
        &self,
        request: Option<u64>,
        now_ms: u64,
    ) -> Result<NowPlayingStep, AccountError> {
        self.plain(|m| m.cancel_request(request, now_ms))
    }
    /// The player's reading for the `ReadPosition` effect `read`.
    pub fn position_read(
        &self,
        read: u64,
        playback: NowPlayingCorePlayback,
        now_ms: u64,
    ) -> Result<NowPlayingStep, AccountError> {
        let p = playback_in(playback);
        self.plain(|m| m.position_read(read, np::Reading::Player(p), now_ms))
    }
    /// The player has nothing loaded, for the `ReadPosition` effect `read`.
    pub fn position_nothing_loaded(
        &self,
        read: u64,
        now_ms: u64,
    ) -> Result<NowPlayingStep, AccountError> {
        self.plain(|m| m.position_read(read, np::Reading::NothingLoaded, now_ms))
    }
    /// The position provider failed, for the `ReadPosition` effect `read`.
    pub fn position_failed(&self, read: u64, now_ms: u64) -> Result<NowPlayingStep, AccountError> {
        self.plain(|m| m.position_read(read, np::Reading::Failed, now_ms))
    }
    /// A timer expiry (at `next_deadline`, or any time: only what is due runs).
    pub fn tick(&self, now_ms: u64) -> Result<NowPlayingStep, AccountError> {
        self.plain(|m| m.tick(now_ms))
    }
    /// The host resumed after a freeze or sleep: offsets are measured again.
    pub fn resumed(&self, now_ms: u64) -> Result<NowPlayingStep, AccountError> {
        self.plain(|m| m.resumed(now_ms))
    }
    /// Release the role and leave (closes after the `leave` command's `command_result`).
    pub fn leave(&self, now_ms: u64) -> Result<NowPlayingStep, AccountError> {
        self.plain(|m| m.leave(now_ms))
    }
    /// Stop at once, as a process that ends would.
    pub fn close(&self, now_ms: u64) -> Result<NowPlayingStep, AccountError> {
        self.plain(|m| m.close(now_ms))
    }
    /// What this device does with an ask, from now on.
    pub fn set_handoff_policy(
        &self,
        policy: NowPlayingCoreHandoffPolicy,
    ) -> Result<(), AccountError> {
        guard(|| {
            self.s.lock_now(busy)?.set_handoff_policy(policy_in(policy));
            Ok(())
        })
    }
    /// Whether the adapter can read the player, from now on.
    pub fn set_position_provider(&self, present: bool) -> Result<(), AccountError> {
        guard(|| {
            self.s.lock_now(busy)?.set_position_provider(present);
            Ok(())
        })
    }
    /// The state the application shows, as JSON (`docs/now-playing-core.md` §4).
    pub fn state_json(&self) -> Result<String, AccountError> {
        guard(|| json_out!(&self.s.lock_now(busy)?.state()))
    }
    /// This device's anchor as canonical bytes (keep it; pass it back as `restored_anchor`), and
    /// the state to join the endpoint with.
    pub fn local_anchor(&self) -> Result<Option<Vec<u8>>, AccountError> {
        guard(|| Ok(self.s.lock_now(busy)?.join_state()))
    }
    /// Whether this device is the account's player.
    pub fn is_holder(&self) -> Result<bool, AccountError> {
        guard(|| Ok(self.s.lock_now(busy)?.state().is_holder))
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
impl NowPlayingCore {
    /// A machine for `member` under `policy_json` (the cell policy the endpoint uses), with
    /// `options`, the anchor the application kept (`restored_anchor`, canonical bytes) and
    /// `id_seed` (16 random bytes, new on every process start; wiped). A label that breaks the
    /// text rule is `nowPlaying:options`; a kept anchor that is not canonical is
    /// `nowPlaying:<code>`.
    #[uniffi::constructor]
    pub fn new(
        member: String,
        policy_json: String,
        options: NowPlayingCoreOptions,
        restored_anchor: Option<Vec<u8>>,
        id_seed: Vec<u8>,
    ) -> Result<std::sync::Arc<Self>, AccountError> {
        Self::new_inner(member, policy_json, options, restored_anchor, id_seed)
            .map(std::sync::Arc::new)
    }
}
#[cfg(feature = "web05")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl NowPlayingCore {
    /// A machine (see the native constructor).
    #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
    pub fn new(
        member: String,
        policy_json: String,
        options: NowPlayingCoreOptions,
        restored_anchor: Option<Vec<u8>>,
        id_seed: Vec<u8>,
    ) -> Result<NowPlayingCore, AccountError> {
        Self::new_inner(member, policy_json, options, restored_anchor, id_seed)
    }
}

/// Read an anchor from exactly its canonical bytes, for display: `nowPlaying:<code>` with the
/// first failing check of §S12 otherwise.
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub fn now_playing_decode_anchor(bytes: Vec<u8>) -> Result<NowPlayingCoreAnchor, AccountError> {
    guard(|| {
        let a = anchor_in(&bytes)?;
        Ok(NowPlayingCoreAnchor {
            at: a.at(),
            episode: a.episode().to_owned(),
            playing: a.playing(),
            position_ms: a.position_ms(),
            rate_permille: a.rate_permille(),
            show: a.show().to_owned(),
        })
    })
}

/// Read a presence value from exactly its canonical bytes, for display.
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub fn now_playing_decode_presence(bytes: Vec<u8>) -> Result<NowPlayingPresence, AccountError> {
    guard(|| {
        bytes_ok(&bytes, MAX_VALUE_ARG, "a now-playing presence value")?;
        let p = np::Presence::decode(&bytes).map_err(coding)?;
        Ok(NowPlayingPresence {
            label: p.label().to_owned(),
            playing: p.playing(),
        })
    })
}

/// §S12's translation of the anchor `bytes` to this clock: `now_ms`, the offset to its
/// publisher, that offset's error bound, the time since its sample, and the longest projection.
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub fn now_playing_projection(
    bytes: Vec<u8>,
    now_ms: i64,
    offset_ms: i64,
    error_ms: i64,
    sample_age_ms: i64,
    maximum_projection_ms: i64,
) -> Result<NowPlayingCoreProjection, AccountError> {
    guard(|| {
        let a = anchor_in(&bytes)?;
        let p = a.projected(
            now_ms,
            np::ClockOffset {
                offset_ms,
                error_ms,
                sample_age_ms,
            },
            maximum_projection_ms,
        );
        Ok(NowPlayingCoreProjection {
            position_ms: p.position_ms,
            age_ms: p.age_ms,
            elapsed_ms: p.elapsed_ms,
            capped: p.capped,
            error_bound_ms: p.error_bound_ms,
        })
    })
}
