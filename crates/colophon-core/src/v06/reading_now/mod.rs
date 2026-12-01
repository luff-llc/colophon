//! The `reading.books/reading-now` cell (`docs/reading-now-cell.md`), written once for every
//! platform: the second workload on the session endpoint, beside `now_playing`.
//!
//! * [`Anchor`] and [`Presence`]: the cell's values and their strict canonical coding, with the
//!   ordered verdicts of [`CodingError`] (the now-playing cell's, unchanged).
//! * [`Anchor::position_fields`] and [`Anchor::from_record`]: the conversions between a place and
//!   the `position` record of `reading.books`, so that a locator is never used with a fraction
//!   it does not belong to.
//! * [`ReadingNow`]: a sans-IO state machine that owns the role and policy logic a reading
//!   application needs on top of the session endpoint. The adapter delivers the endpoint's view
//!   and events, the application's calls and the clock; it carries out the effects in order.
//!
//! The vector file `conformance/0.6-sessions/reading-now-anchor.json` holds the coding and the
//! record conversions; `tests/v06_reading_now_vectors.rs` replays all of it.

mod anchor;
mod machine;
mod place;
mod types;

pub use anchor::{Anchor, Presence, ANCHOR_FIELDS, PRESENCE_FIELDS};
pub use machine::{
    ReadingNow, MAX_TRACKED_MEMBERS, MAX_WAITING_REQUESTS, NO_STOPPED_ANCHOR, PUBLISH_UNCONFIRMED,
};
pub use types::{
    Effect, Intent, Options, OptionsError, Outcome, Place, Start, StartSource, State, StepBackReason,
};

pub use crate::v06::now_playing::{
    valid_text, Availability, CellCommand, CellOpened, CellView, CodingError, HandoffPolicy, Member,
    OpenFailure, Unavailable,
};

/// The largest integer an anchor holds (a page): 2^53 − 1.
pub const MAXIMUM_INTEGER: u64 = (1 << 53) - 1;
/// The largest progress: the whole book, in millionths.
pub const MAXIMUM_PROGRESS: u64 = 1_000_000;
/// The least time between two published anchors of one book while reading, and its default.
pub const MINIMUM_PUBLISH_INTERVAL_MS: u64 = 500;
/// The least write interval, and its default: five minutes.
pub const MINIMUM_WRITE_INTERVAL_MS: u64 = 300_000;
/// The largest encoded anchor or presence value: the cell's `maxPayload`.
pub const MAXIMUM_BYTES: usize = 8_192;
/// The cell's namespace.
pub const NAMESPACE: &str = "reading.books";
/// The cell's name.
pub const CELL: &str = "reading-now";
/// The extension property of a `position` operation that carries the place it records.
pub const PLACE_EXTENSION: &str = "readingNow";
