//! The `listening.podcasts/now-playing` cell (`spec/colophon-0.6-sessions.md` §S12), written
//! once for every platform.
//!
//! * [`Anchor`] and [`Presence`]: the cell's values and their strict canonical coding, with the
//!   ordered verdicts of [`CodingError`].
//! * [`Anchor::projected`]: the translation to this member's clock, in exact integers, with the
//!   clamps, the cap, saturation and the drift term of the error bound; re-stamping.
//! * [`NowPlaying`]: a sans-IO state machine that owns the role and policy logic a player needs
//!   on top of the session endpoint. The adapter delivers the endpoint's view and events, the
//!   application's calls, the player's readings and the clock; it carries out the effects in
//!   order. The contract is `docs/now-playing-core.md`.
//!
//! The vector file `conformance/0.6-sessions/now-playing-anchor.json` holds the coding and the
//! translation; `tests/v06_now_playing_vectors.rs` replays all of it.

mod anchor;
pub(crate) mod json;
mod machine;
mod projection;
mod types;

pub use anchor::{valid_text, Anchor, CodingError, Presence, ANCHOR_FIELDS, PRESENCE_FIELDS};
pub use machine::{
    NowPlaying, MAX_TRACKED_MEMBERS, MAX_WAITING_REQUESTS, NO_STOPPED_ANCHOR, PUBLISH_UNCONFIRMED,
};
pub use projection::{default_maximum_projection_ms, ClockOffset, Projection};
pub use types::{
    Availability, CellCommand, CellOpened, CellView, Effect, Fallback, HandoffPolicy, Member,
    OpenFailure, Options, OptionsError, Outcome, PauseReason, Playback, PositionSource, Reading,
    Start, StartSource, State, Unavailable,
};

/// The largest integer an anchor holds and the largest translation result: 2^53 − 1.
pub const MAXIMUM_INTEGER: u64 = (1 << 53) - 1;
/// The largest encoded anchor or presence value: the cell's `maxPayload` (§S12 uses the default
/// policy, and no policy may declare more than 8,192).
pub const MAXIMUM_BYTES: usize = 8_192;
/// The cell's namespace.
pub const NAMESPACE: &str = "listening.podcasts";
/// The cell's name.
pub const CELL: &str = "now-playing";
