//! What goes into [`super::NowPlaying`] and what comes out of it.
use super::anchor::Anchor;
use super::projection::Projection;
use colophon_core::v06::session::{Bytes, Command, Id, MemberId, Persisted};
use serde::Serialize;

/// What the holder does when another device asks for the role. Both answer at once: nothing in
/// 0.6 holds an ask open (§S12 "The role"), so there is no policy that asks the person.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HandoffPolicy {
    /// Pass at once: pause, read the player, publish the stopped anchor, pass it.
    #[default]
    Automatic,
    /// Decline every ask at once.
    Never,
}

/// How the machine is set up. The defaults suit a podcast player.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// This device's name for the other devices ("Kitchen iPad"), sent as its presence. It must
    /// satisfy the §S12 text rule.
    pub label: String,
    /// What this device does with an ask (changeable later).
    pub handoff_policy: HandoffPolicy,
    /// The anchor the application kept from its last run (§S12: a device SHOULD keep its last
    /// anchor), as it is now: paused unless audio is in fact playing.
    pub restored_anchor: Option<Anchor>,
    /// Whether the adapter can read the player (a position provider). Without one the machine
    /// never asks for a reading and uses the last update.
    pub position_provider: bool,
    /// Whether the carrier (the home stream) is live at construction.
    pub stream_live: bool,
    /// The longest projection (§S12 `limit`); default 60,000 + `holderTimeoutMs`.
    pub maximum_projection_ms: Option<u64>,
    /// How often a playing holder publishes; default 30,000, kept within 1,000 … 59,000 (§S12
    /// requires at most 60 s).
    pub republish_ms: Option<u64>,
    /// How long a request waits for the holder; default `holderTimeoutMs` + 2 × `askTimeoutMs`.
    pub request_timeout_ms: Option<u64>,
    /// How long the player is given at a handover; default a quarter of `askTimeoutMs`, at most
    /// 250 ms.
    pub position_timeout_ms: Option<u64>,
    /// How often a follower measures its clock offset to the holder; default 30,000, at least
    /// 1,000.
    pub ping_ms: Option<u64>,
}
impl Options {
    /// Default options for a device called `label`.
    pub fn new(label: &str) -> Self {
        Self {
            label: label.to_owned(),
            handoff_policy: HandoffPolicy::Automatic,
            restored_anchor: None,
            position_provider: false,
            stream_live: true,
            maximum_projection_ms: None,
            republish_ms: None,
            request_timeout_ms: None,
            position_timeout_ms: None,
            ping_ms: None,
        }
    }
}

/// Why a machine could not be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptionsError {
    /// The member ID is empty.
    Member,
    /// The label breaks the §S12 text rule.
    Label,
}
impl std::fmt::Display for OptionsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            OptionsError::Member => "the member ID is empty",
            OptionsError::Label => "the label breaks the now-playing text rule",
        })
    }
}
impl std::error::Error for OptionsError {}

/// What the application reports about its playback (`update`), or what the player read says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Playback {
    /// The episode's ID.
    pub episode: String,
    /// The show's ID.
    pub show: String,
    /// The position, ms.
    pub position_ms: u64,
    /// The rate in thousandths (1,000 is normal speed).
    pub rate_permille: u64,
    /// Whether audio is playing.
    pub playing: bool,
}

/// What the adapter learned when it read the player for a [`Effect::ReadPosition`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reading {
    /// The player's state.
    Player(Playback),
    /// Nothing is loaded.
    NothingLoaded,
    /// The provider failed (threw, rejected).
    Failed,
}

/// The cell as the endpoint sees it after a step: what the adapter reads from the endpoint
/// (`holder`, `is_holder`, `gated`, `entitled`, `can_write`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CellView {
    /// The holder this member sees (none: no holder).
    pub holder: Option<MemberId>,
    /// This member acts as holder (gated or not).
    pub is_holder: bool,
    /// This member is a holder waiting out `askTimeoutMs` (§S6).
    pub gated: bool,
    /// This member holds a `records` entry for the namespace.
    pub entitled: bool,
    /// This member may hold and submit (`write`).
    pub can_write: bool,
}

/// The cell has been joined: its view, the claim the host had persisted when it made the
/// endpoint (the same one it passed to the endpoint), and the cell's state after the join.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CellOpened {
    /// The view after the join.
    pub view: CellView,
    /// The persisted claim the endpoint was made from.
    pub persisted: Option<Persisted>,
    /// The cell's state bytes after the join (the endpoint's `view.state`), if any.
    pub state: Option<Vec<u8>>,
}

/// Why the cell could not be opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenFailure {
    /// The member has no `records` entry for the namespace.
    NotEntitled,
    /// Anything else (the store, the delegation, the join), described for logs.
    CouldNotJoin(String),
}

/// Why handoff is not available. Local playback is never blocked by any of these.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Unavailable {
    /// The cell has not been joined yet.
    Starting,
    /// The carrier is not live: other devices cannot be reached now.
    StreamDown,
    /// No `records` entry for the namespace.
    NotEntitled,
    /// Read access only: this device can follow but not hold.
    ReadOnly,
    /// The cell could not be joined.
    CouldNotJoin {
        /// What failed, for logs.
        detail: String,
    },
    /// The cell stopped acting (`superseded`, `store`, `rebuild`, or the cell host's reason).
    CellFailed {
        /// Why.
        reason: String,
    },
    /// The application closed or left.
    Closed,
    /// The holder did not answer within the request deadline.
    NoAnswer,
    /// Too many requests are waiting already (`MAX_WAITING_REQUESTS`).
    TooManyRequests,
    /// The machine's request counter is spent (it never reuses an ID).
    Exhausted,
}

/// Whether handoff is available.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Availability {
    /// Handoff works.
    Available,
    /// Handoff does not work now.
    Unavailable {
        /// Why.
        reason: Unavailable,
    },
}

/// A member as the application may show it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    /// The member ID.
    pub id: MemberId,
    /// Its presence label, when it sent one (this device's own label for itself).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The member is this device.
    pub is_this_device: bool,
}

/// Where a start came from.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum StartSource {
    /// The holder passed the role: its stopped position, exact.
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
    /// Handoff was unavailable: this device's best knowledge.
    Local,
}

/// Where to start playback, and what that rests on.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Start {
    /// Where it came from.
    pub source: StartSource,
    /// The anchor as received, on its publisher's clock.
    pub anchor: Anchor,
    /// The member whose clock `anchor.at` is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<MemberId>,
    /// The translation to this clock; none when no offset to the publisher was measured (then
    /// `position_ms` is the anchor's own).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projection: Option<Projection>,
    /// The position to start from now.
    pub position_ms: u64,
}

/// How a playback request ended.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Outcome {
    /// This device holds the role: start at `start` (none: play what the user chose and report
    /// it with `update`). The machine has already published `playing: true` there.
    Play {
        /// Where to start.
        #[serde(skip_serializing_if = "Option::is_none")]
        start: Option<Start>,
    },
    /// Handoff is unavailable: play here anyway, from `start` when one is known.
    PlayLocally {
        /// Why handoff is unavailable.
        reason: Unavailable,
        /// Where to start.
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

/// Why this device must pause.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PauseReason {
    /// It passed the role to `to`, which starts from the exact stopped position.
    Passed {
        /// The new holder.
        to: Member,
    },
    /// Another device holds the role now.
    Displaced {
        /// The new holder, when known.
        #[serde(skip_serializing_if = "Option::is_none")]
        by: Option<Member>,
    },
    /// Another instance of this application holds the cell's store.
    Superseded,
    /// The cell failed.
    Failed {
        /// Why.
        reason: String,
    },
    /// The application closed or left while this device held the role.
    Ended,
}

/// Why the player's reading was not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Fallback {
    /// The adapter has no position provider.
    NoProvider,
    /// The provider did not answer by the deadline.
    TimedOut,
    /// Nothing is loaded.
    NothingLoaded,
    /// The reading broke the anchor's rules, or the provider failed.
    InvalidReading,
}

/// Where the position of the last stopped anchor came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PositionSource {
    /// The player, read after the pause.
    Player,
    /// The last update, projected to the moment of the pause.
    LastUpdate {
        /// Why the player was not used.
        fallback: Fallback,
    },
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
    /// This device is the account's player. False from the moment a pass begins.
    pub is_holder: bool,
    /// This device holds the role but may not act as holder yet (§S6).
    pub gated: bool,
    /// The holder has not been heard from for `holderTimeoutMs`.
    pub holder_lapsed: bool,
    /// The cell's latest anchor, on the clock of the member that published it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_anchor: Option<Anchor>,
    /// This device's own playback as last reported, on this device's clock. Keep it (its
    /// canonical bytes) to restore after a restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_anchor: Option<Anchor>,
    /// A request waits for the holder or for a pass to settle.
    pub requesting: bool,
    /// Where the last stopped anchor's position came from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_stop: Option<PositionSource>,
    /// Whether this device writes passive `episode.position` progress (§S12: the holder, or a
    /// device that cannot reach the others).
    pub writes_passive_progress: bool,
}

/// A command for the cell's endpoint, carried out in order through the platform's cell host.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "command", rename_all = "camelCase")]
pub enum CellCommand {
    /// Ask the holder for the role.
    Ask,
    /// Take when §S5 allows, with this state (the last known anchor re-stamped on this clock).
    Take {
        /// The state.
        state: Option<Bytes>,
    },
    /// Pass the role with the stopped anchor.
    Pass {
        /// The asker.
        to: MemberId,
        /// The stopped anchor's bytes.
        snapshot: Bytes,
    },
    /// Decline an ask.
    Decline {
        /// The asker.
        to: MemberId,
    },
    /// Publish an anchor (holder).
    Publish {
        /// A fresh message id.
        id: Id,
        /// The anchor's canonical bytes.
        payload: Bytes,
    },
    /// Publish this device's presence.
    Presence {
        /// The presence value's canonical bytes.
        payload: Bytes,
    },
    /// Measure the clock offset to a member.
    Ping {
        /// The member.
        to: MemberId,
    },
    /// Release the role (a holder) and leave the session.
    Leave,
}
impl CellCommand {
    /// The core endpoint command it is.
    pub fn to_core(&self) -> Command {
        match self {
            CellCommand::Ask => Command::Ask,
            CellCommand::Take { state } => Command::Take {
                state: state.clone(),
            },
            CellCommand::Pass { to, snapshot } => Command::Pass {
                to: to.clone(),
                snapshot: snapshot.clone(),
            },
            CellCommand::Decline { to } => Command::Decline { to: to.clone() },
            CellCommand::Publish { id, payload } => Command::Publish {
                id: *id,
                payload: payload.clone(),
            },
            CellCommand::Presence { payload } => Command::Presence {
                payload: payload.clone(),
            },
            CellCommand::Ping { to } => Command::Ping { to: to.clone() },
            CellCommand::Leave => Command::Leave,
        }
    }
    /// The command's name (`ask`, `take`, …), as the core's JSON tags it.
    pub fn name(&self) -> &'static str {
        match self {
            CellCommand::Ask => "ask",
            CellCommand::Take { .. } => "take",
            CellCommand::Pass { .. } => "pass",
            CellCommand::Decline { .. } => "decline",
            CellCommand::Publish { .. } => "publish",
            CellCommand::Presence { .. } => "presence",
            CellCommand::Ping { .. } => "ping",
            CellCommand::Leave => "leave",
        }
    }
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
    /// Pause the player now, before carrying out any later effect.
    PausePlayer {
        /// Why.
        reason: PauseReason,
    },
    /// Read the player (after the pause just delivered) and report it with
    /// `position_read(read, …)`; a reading not reported by `deadline_ms` is not waited for.
    ReadPosition {
        /// The reading's ID.
        read: u64,
        /// The monotonic clock by which it is due.
        deadline_ms: u64,
    },
    /// A playback request ended.
    Resolved {
        /// The request's ID.
        request: u64,
        /// How.
        outcome: Outcome,
    },
    /// The request just made could not be given an ID (the request counter is spent) and is
    /// answered at once: answer the caller of that `request_playback` call.
    RequestRefused {
        /// How it ended.
        outcome: Outcome,
    },
    /// An ask was not passed: the core refused the pass, the stopped anchor's publish failed
    /// (the ask was declined), or no stopped anchor could be formed (`noStoppedAnchor`; the ask
    /// was declined). This device still holds the role, paused if a pause was given; the player is
    /// not resumed (a `request_playback` plays it again). After a failure of this device's own,
    /// further asks are declined at once, without a pause, until an `update`, a provider change,
    /// or `holderTimeoutMs`.
    PassFailed {
        /// The asker.
        to: Member,
        /// The core's reason, the cell host's error code, or `noStoppedAnchor`.
        reason: String,
    },
    /// Another device's state this device did not start from (a displaced holder's last anchor,
    /// or a pass that came after this device took; §S5, G11).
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
    /// [`super::NowPlaying::state`] changed.
    StateChanged,
    /// Close the cell host (after every earlier effect) and stop the machine's timer: the
    /// machine accepts no further input.
    CloseCell,
}
