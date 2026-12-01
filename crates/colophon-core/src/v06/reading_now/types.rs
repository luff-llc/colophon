//! What goes into [`super::ReadingNow`] and what comes out of it. The cell-facing types
//! (commands, the endpoint's view, availability, members) are the now-playing machine's own:
//! both machines sit on the same session endpoint.
use super::anchor::Anchor;
use crate::v06::now_playing::{Availability, CellCommand, HandoffPolicy, Member, PauseReason, Unavailable};
use crate::v06::session::MemberId;
use serde::Serialize;

/// Why this device steps back: the reasons a player pauses for, since the role is lost the same
/// ways.
pub type StepBackReason = PauseReason;

/// How the machine is set up. The defaults suit a reading application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// This device's name for the other devices ("Kitchen iPad"), sent as its presence. It must
    /// satisfy the anchor's text rule.
    pub label: String,
    /// What this device does with an ask (changeable later).
    pub handoff_policy: HandoffPolicy,
    /// The anchor the application kept from its last run (`local_anchor`), as it is now: not
    /// `reading` unless the book is open. It is a place this device reached and may never have
    /// written (the last run may have ended before the write interval), so it is taken as
    /// unwritten unless `recorded_anchor` names the same place.
    pub restored_anchor: Option<Anchor>,
    /// The place the book's durable record holds now ([`Anchor::from_record`]). It is what is
    /// known to be written; with no kept anchor it is also where this device starts.
    pub recorded_anchor: Option<Anchor>,
    /// Whether the carrier (the home stream) is live at construction.
    pub stream_live: bool,
    /// How long a request waits for the holder; default `holderTimeoutMs` + 2 × `askTimeoutMs`.
    pub request_timeout_ms: Option<u64>,
    /// The least time between two published anchors of one book while reading; default and
    /// least 500, at most 60,000. The last place reported in between is published when it has
    /// passed. A value below 500 is refused.
    pub publish_interval_ms: Option<u64>,
    /// The longest a moved place stays unwritten while this device writes passive positions;
    /// default and least 300,000 (five minutes). A value below it is refused.
    pub write_interval_ms: Option<u64>,
}
impl Options {
    /// Default options for a device called `label`.
    pub fn new(label: &str) -> Self {
        Self {
            label: label.to_owned(),
            handoff_policy: HandoffPolicy::Automatic,
            restored_anchor: None,
            recorded_anchor: None,
            stream_live: true,
            request_timeout_ms: None,
            publish_interval_ms: None,
            write_interval_ms: None,
        }
    }
}

/// Why a machine could not be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptionsError {
    /// The member ID is empty.
    Member,
    /// The label breaks the text rule.
    Label,
    /// The endpoint's policy is not the cell's declared one (`fold` `latest`, `take` `free`).
    Policy,
    /// An interval below the cell's cadence (publishing every 500 ms, writing every five
    /// minutes): an application may slow the cadences, not quicken them.
    Interval,
}
impl std::fmt::Display for OptionsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            OptionsError::Member => "the member ID is empty",
            OptionsError::Label => "the label breaks the reading-now text rule",
            OptionsError::Policy => "the policy is not the one reading-now declares (fold latest, take free)",
            OptionsError::Interval => "an interval is below the cell's cadence (publish 500 ms, write 300,000 ms)",
        })
    }
}
impl std::error::Error for OptionsError {}

/// What the application reports about its reading (`update`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    /// The book's ID.
    pub book: String,
    /// The fraction read, in millionths.
    pub progress: u64,
    /// The page, if the application has pages.
    pub page: Option<u64>,
    /// The application's locator, if it has one.
    pub locator: Option<String>,
    /// Whether the book is open and being read.
    pub reading: bool,
}

/// What a request for the role means.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Intent {
    /// The person opened the book: continue where the account is.
    #[default]
    Continue,
    /// The person is reading at this device's reported place: on gaining the role this device
    /// keeps that place, and a different received place is offered as [`Effect::OtherState`].
    Here,
}

/// Where a start came from.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum StartSource {
    /// The holder passed the role: its stopped place, exact.
    Passed {
        /// The passer.
        from: MemberId,
    },
    /// This device took (nobody held, or the holder had lapsed), from the last anchor it knew.
    Taken {
        /// The holder it followed, if any.
        #[serde(skip_serializing_if = "Option::is_none")]
        from: Option<MemberId>,
    },
    /// This device already held the role.
    Held,
    /// This device's own reported place, kept on gaining the role ([`Intent::Here`]).
    Here,
    /// Handoff was unavailable: this device's best knowledge.
    Local,
}

/// Where to open the book, and what that rests on.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Start {
    /// Where it came from.
    pub source: StartSource,
    /// The place.
    pub anchor: Anchor,
    /// The member that published it, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<MemberId>,
    /// The place is this device's own kept or record-seeded anchor, not one received from the
    /// cell, and this device was not holding: it may be up to one write interval old. Present it
    /// as the last known place.
    pub last_known: bool,
}

/// How a request ended.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Outcome {
    /// This device holds the role: open at `start` (none: show what the person chose and report
    /// it with `update`). The machine has already published `reading: true` there.
    Read {
        /// Where to open.
        #[serde(skip_serializing_if = "Option::is_none")]
        start: Option<Start>,
    },
    /// Handoff is unavailable: read here anyway, from `start` when one is known.
    ReadLocally {
        /// Why handoff is unavailable.
        reason: Unavailable,
        /// Where to open.
        #[serde(skip_serializing_if = "Option::is_none")]
        start: Option<Start>,
    },
    /// The holder declined.
    Declined {
        /// The holder.
        by: Member,
    },
    /// The request was cancelled.
    Cancelled,
}

/// What the application can show. [`Effect::StateChanged`] says it changed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    /// Whether handoff works.
    pub availability: Availability,
    /// Who holds the cell (none: nobody).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder: Option<Member>,
    /// This device is the account's reader. False from the moment a pass begins.
    pub is_holder: bool,
    /// This device holds the role but may not act as holder yet (§S6).
    pub gated: bool,
    /// The holder has not been heard from for `holderTimeoutMs`.
    pub holder_lapsed: bool,
    /// The cell's latest anchor: what a follower mirrors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_anchor: Option<Anchor>,
    /// This device's own place as last reported. Keep it (its canonical bytes) to restore after
    /// a restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_anchor: Option<Anchor>,
    /// A request waits for the holder or for a pass to settle.
    pub requesting: bool,
    /// Whether this device writes passive `position` records for the book of its own place: the
    /// holder, a device that could hold but cannot reach the others, or any writer when the
    /// cell's anchor names another book.
    pub writes_passive_position: bool,
}

/// One effect for the adapter, in order.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "effect", rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)]
pub enum Effect {
    /// Submit this command to the cell host now, after every earlier one, and report how it
    /// ended with `command_result(id, …)`.
    Cell {
        /// The command's ID (for `command_result`).
        id: u64,
        /// The command.
        command: CellCommand,
    },
    /// This device is no longer the reader: stop passive `position` writes for the cell's book
    /// and stop presenting this device as the one reading. The book need not close.
    StepBack {
        /// Why.
        reason: StepBackReason,
    },
    /// Write this place durably now, as one `position` operation with
    /// [`Anchor::position_fields`]. The machine asks at a stop (stepping back, closing the
    /// book, `flush`, closing), at most every write interval while this device is the passive
    /// writer, and whenever a place this device reached would otherwise be dropped or replaced
    /// unwritten; never per page turn. Until the cell has been opened the machine assumes this
    /// member may write records: a write the account refuses is not an error. The place counts
    /// as written only once `position_written` says the write was done.
    WritePosition {
        /// The write's ID: report how it ended with `position_written(write, done, …)`.
        write: u64,
        /// The place.
        anchor: Anchor,
    },
    /// A request ended.
    Resolved {
        /// The request's ID.
        request: u64,
        /// How.
        outcome: Outcome,
    },
    /// The request just made could not be given an ID (the request counter is spent) and is
    /// answered at once: answer the caller of that `request_reading` call.
    RequestRefused {
        /// How it ended.
        outcome: Outcome,
    },
    /// An ask was not passed: the core refused the pass, the stopped anchor's publish failed
    /// (the ask was declined), or no stopped anchor could be formed (`noStoppedAnchor`; the ask
    /// was declined). This device still holds the role.
    PassFailed {
        /// The asker.
        to: Member,
        /// The core's reason, the cell host's error code, or `noStoppedAnchor`.
        reason: String,
    },
    /// Another device's place this device did not open at (a displaced holder's last anchor, a
    /// pass that came after this device took, or the place received while this device kept its
    /// own): offer it, never apply it silently.
    OtherState {
        /// Its anchor, when it is one.
        #[serde(skip_serializing_if = "Option::is_none")]
        anchor: Option<Anchor>,
        /// Whose it was.
        from: Member,
    },
    /// Handoff became available or unavailable.
    AvailabilityChanged {
        /// The new availability.
        availability: Availability,
    },
    /// [`super::ReadingNow::state`] changed.
    StateChanged,
    /// Close the cell host (after every earlier effect) and stop the machine's timer: the
    /// machine accepts no further input.
    CloseCell,
}
