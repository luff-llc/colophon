//! The launch machine: from what the device holds to an open library, or a reason it can't open.
use super::reasons::{Fault, HomeRefusal, Reason};
use serde::{Deserialize, Serialize};

/// The records in the app's storage, as the host's inspection found them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RecordsOnDevice {
    /// Any library records are present.
    pub present: bool,
    /// The library they belong to, when they name one.
    pub library: Option<String>,
    /// They can be read, but the library's first record doesn't verify, so they name none.
    pub damaged: bool,
}

/// The device's note for this app, from the keychain: which library it opens and how.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceNote {
    /// The library the device belongs to.
    pub library: String,
    /// The member key the note was written for, when it names one.
    pub member: Option<String>,
    /// The library has a home.
    pub has_home: bool,
    /// The device is switching to `library` from this earlier library (a bring-in in progress).
    pub joining_kept_from: Option<String>,
    /// The device signs with a passkey stored for the library, not an owner key.
    pub owner_passkey: bool,
}

/// What the host gathers before a launch. No network, no engine: keychain and a file listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceFacts {
    /// The app's records.
    pub records: RecordsOnDevice,
    /// The device note, when there is one.
    pub note: Option<DeviceNote>,
    /// The key ID of the device's member key, when the keychain holds one.
    pub member_key: Option<String>,
    /// The keychain holds the device's owner key.
    pub has_owner_key: bool,
    /// A test library is being made (debug builds); it has a home and an end.
    pub test_library: bool,
    /// The records are a library this device's own keys made, with no note yet: a first open that
    /// stopped between writing the records and the note.
    pub unfinished_library: bool,
    /// Other LUFF apps on this device and the libraries they are in, where each app holds its own
    /// key (Android). Empty where the apps share the device's key (Apple).
    pub other_apps: OtherApps,
    /// The platform can look for the person's passkey without showing a sheet (Apple). Without
    /// it (Android) a first open asks rather than risk splitting someone's library (Mike, 5 Dec).
    #[serde(default = "yes")]
    pub quiet_passkey_check: bool,
}

fn yes() -> bool {
    true
}

impl Default for DeviceFacts {
    fn default() -> Self {
        Self {
            records: RecordsOnDevice::default(),
            note: None,
            member_key: None,
            has_owner_key: false,
            test_library: false,
            unfinished_library: false,
            other_apps: OtherApps::default(),
            quiet_passkey_check: true,
        }
    }
}

/// Other apps on this device, where each app has its own member key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OtherApps {
    /// The libraries other apps here are in, one entry per library.
    pub in_libraries: Vec<AppsInLibrary>,
    /// Apps installed here that didn't answer, so the device can't tell which library they use.
    pub not_answering: Vec<String>,
}

/// One library other apps on this device are in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppsInLibrary {
    /// The library.
    pub library: String,
    /// The apps in it.
    pub apps: Vec<String>,
}

impl DeviceFacts {
    /// The note is another app's here: it names a library other apps are in, not a stale key.
    fn note_is_other_apps(&self) -> bool {
        self.note.as_ref().is_some_and(|n| {
            self.other_apps
                .in_libraries
                .iter()
                .any(|l| l.library == n.library)
        })
    }

    /// Where this app goes when it has no note of its own and other apps here are in libraries:
    /// one library needs this app's passkey, several are a choice, unanswered apps wait. Without a
    /// quiet passkey check, a first open with nothing here asks.
    fn elsewhere(&self) -> Option<DeviceState> {
        let libs = &self.other_apps.in_libraries;
        match libs.as_slice() {
            [] if self.other_apps.not_answering.is_empty() => {
                (!self.quiet_passkey_check).then_some(DeviceState::FirstOpen)
            }
            [] => Some(DeviceState::AppsNotAnswering {
                apps: self.other_apps.not_answering.clone(),
            }),
            [one] => Some(DeviceState::NeedsPasskey {
                library: one.library.clone(),
                apps: one.apps.clone(),
            }),
            many => Some(DeviceState::ChooseLibrary {
                choices: many.to_vec(),
            }),
        }
    }

    /// The note names this device's current member key (or no key at all).
    fn current_note(&self) -> Option<&DeviceNote> {
        let note = self.note.as_ref()?;
        let key = self.member_key.as_ref()?;
        match &note.member {
            Some(member) if member != key => None,
            _ => Some(note),
        }
    }
}

/// What this device decided about a pair of libraries, read from the library's device-scoped records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PairChoice {
    /// Not Now: the app stays on its earlier library.
    NotNow,
    /// Keep Them Separate.
    Separate,
    /// Bring the records in.
    BringIn,
}

/// The device-scoped decision records for one pair, from the library. Never an app file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Decisions {
    /// The person's choice, once made.
    pub choice: Option<PairChoice>,
    /// The person confirmed Bring In and the copy started.
    pub bringing: bool,
    /// The copy finished and the device switched to the kept library.
    pub brought_in: bool,
    /// Which library the app works on (Keep Them Separate takes a side); none: the default for the step.
    pub working: Option<LibrarySide>,
    /// The verified head of the earlier library's close, written once the close reached where its other devices read
    /// it. A frozen earlier library without it has a close left to publish.
    pub closed: Option<String>,
}

/// One library of a pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LibrarySide {
    /// The library the app's records came from.
    Earlier,
    /// The library the device belongs to.
    Kept,
}

/// The phase the engine reached when it couldn't hand over a usable library.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OpenPhase {
    /// Usable.
    Ready,
    /// The device asked to join and waits for approval.
    WaitingForApproval,
    /// Content of a newer format, or a verified stop.
    UpdateRequired,
    /// Keys couldn't be used.
    KeysUnavailable,
    /// Anything else the engine reported.
    Other,
}

/// How the launch's short sync went.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SyncResult {
    /// The pass reached the home and finished.
    pub finished: bool,
    /// The pass outlasted its allowance and goes on behind the open library.
    pub behind: bool,
    /// The home refused this device's changes.
    pub refused: Option<HomeRefusal>,
    /// The home answered that the device isn't authorised.
    pub unauthorized: bool,
    /// The pass ended, and the library let this device in but the device still lacks the library's keys.
    pub keys_owed: bool,
}

/// The verified history removes this device, or ends its access.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Removal {
    /// When, from the verified history, when known.
    pub since_ms: Option<u64>,
}

/// What the engine opened, as the host reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenedLibrary {
    /// The library the engine opened.
    pub library: String,
    /// The member the engine opened as.
    pub member: Option<String>,
    /// The engine has content the app can read.
    pub usable: bool,
    /// The engine's phase.
    pub phase: OpenPhase,
    /// The verified history removed this member, at this time when known.
    pub removed: Option<Removal>,
    /// The library was combined into another.
    pub combined_into: bool,
    /// A test library's signed end.
    pub test_ends_ms: Option<u64>,
    /// The short sync at launch.
    pub sync: SyncResult,
    /// Other apps registered with this library on this device.
    pub other_apps: Vec<String>,
    /// This app never opened this library on this device before.
    pub first_open_here: bool,
}

/// How the person arrived at an open library: the one sheet or line that moment earns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Arrival {
    /// The usual open.
    Returning,
    /// The app made this library just now.
    Created,
    /// The person's passkey opened a library this device didn't hold.
    WelcomedBack,
    /// The first open in this app of a library other apps on the device already use.
    #[serde(rename_all = "camelCase")]
    SharedWithOtherApps {
        /// Those apps.
        apps: Vec<String>,
    },
}

/// How a passkey attempt ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum PasskeyOutcome {
    /// It opened a library: the host reports it as [`DeviceEvent::Opened`] next.
    Opened,
    /// No passkey was offered on this device.
    NoPasskey,
    /// The person cancelled a sheet.
    Cancelled,
    /// The passkey's library couldn't be reached.
    NotReached,
    /// The passkey isn't a library's.
    NotForLibrary,
    /// The passkey is another library's.
    ForAnotherLibrary,
}

/// A thing the host does for the machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Effect {
    /// Offer the system passkey sheet once, quietly; report [`DeviceEvent::PasskeyDone`].
    TryQuietPasskey,
    /// Make a new library on this device, writing its records and the device note as one step;
    /// report [`DeviceEvent::Created`].
    #[serde(rename_all = "camelCase")]
    MakeLibrary {
        /// Give it the app's default home (test libraries).
        with_home: bool,
    },
    /// Open the engine for `library` and, when `sync_briefly_ms` is set, run one sync pass waiting
    /// at most that long (`sync_first_ms` where the app's copy can't be read yet: it opens nothing
    /// before the home was heard); report [`DeviceEvent::Opened`], `WaitingForApproval` or `Failed`.
    #[serde(rename_all = "camelCase")]
    OpenLibrary {
        /// The library.
        library: String,
        /// How the device signs owner steps.
        owner: Owner,
        /// The short sync's allowance.
        sync_briefly_ms: Option<u64>,
        /// The allowance where the app's own copy doesn't have this device's key yet.
        sync_first_ms: Option<u64>,
        /// The app's storage is the kept library's, switching from this earlier one.
        switching_from: Option<String>,
    },
    /// Write the device note for the unfinished library the device's own keys made; report
    /// [`DeviceEvent::Created`] once it is open.
    #[serde(rename_all = "camelCase")]
    FinishNote {
        /// The library.
        library: String,
    },
    /// The note names a key the device no longer holds: remove the note, keep the records.
    DiscardStaleNote,
    /// The app holds another library's records: open both for the journey (`journey_step`).
    #[serde(rename_all = "camelCase")]
    ArriveAtPair {
        /// The library the app's records belong to.
        earlier: String,
        /// The library the device belongs to.
        kept: String,
    },
    /// Keep this device's join request at its library's home while it waits.
    AskAtHome,
    /// Note on the device that this app uses `library`.
    #[serde(rename_all = "camelCase")]
    RegisterApp {
        /// The library.
        library: String,
    },
    /// Accept the library's existing history as read on a first open here.
    AcceptHistory,
    /// Declare the shared catalog (this device holds the owner key).
    DeclareCatalog,
    /// Drop the opened library from memory.
    Lock,
    /// Run the machine again on this trigger with [`DeviceEvent::Wake`]; replaces any earlier wake.
    #[serde(rename_all = "camelCase")]
    Wake {
        /// When.
        trigger: Trigger,
    },
    /// Gather the device's facts again and answer with [`DeviceEvent::Launch`].
    GatherFacts,
    /// Log an SDK bug.
    #[serde(rename_all = "camelCase")]
    LogBug {
        /// The error's type name.
        type_name: String,
    },
}

/// How the device signs owner steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Owner {
    /// A passkey stored for the library.
    Passkey,
    /// The device's owner key.
    OwnerKey,
    /// None here.
    None,
}

/// When the scheduler runs a job again. Never a fixed period.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Trigger {
    /// At a known time (a retry, a safety period's end), or on the network coming back, whichever is first.
    #[serde(rename_all = "camelCase")]
    AtOrNetwork {
        /// The time.
        at_ms: u64,
    },
    /// The next return to the foreground.
    Foreground,
    /// The library's home reports a change, or the next return to the foreground.
    HomeEventOrForeground,
}

/// What the app shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum DeviceState {
    /// Reading what is on the device: the app's own launch, never a spinner.
    Starting,
    /// A passkey sheet is up.
    SigningIn,
    /// The library is open.
    #[serde(rename_all = "camelCase")]
    Open {
        /// The library.
        library: String,
        /// How the person got here.
        arrival: Arrival,
    },
    /// The app holds a library's records and the device has no key for it.
    FoundRecords,
    /// The app holds another library's records: the journey's screens.
    #[serde(rename_all = "camelCase")]
    OtherLibrary {
        /// The library the app's records belong to.
        earlier: String,
        /// The library the device belongs to.
        kept: String,
    },
    /// The device asked to be let in and waits.
    #[serde(rename_all = "camelCase")]
    WaitingForDevice {
        /// The last check couldn't reach the home: the code stays up and the check runs again.
        cannot_reach_home: bool,
    },
    /// The device was removed from the library.
    #[serde(rename_all = "camelCase")]
    Removed {
        /// When, when known.
        since_ms: Option<u64>,
        /// What it held can still be read.
        can_still_read: bool,
    },
    /// Nothing is on the device and the platform can't look for a passkey quietly: the person
    /// starts a new library, signs in with a passkey or asks a device.
    FirstOpen,
    /// Other apps here are in `library` and this app isn't yet: its passkey lets it in (or a
    /// device lets it in, or the person starts a separate library).
    #[serde(rename_all = "camelCase")]
    NeedsPasskey {
        /// The library.
        library: String,
        /// The apps here that are in it.
        apps: Vec<String>,
    },
    /// Other apps here are in different libraries: the person picks one, or starts a separate one.
    #[serde(rename_all = "camelCase")]
    ChooseLibrary {
        /// The libraries and their apps.
        choices: Vec<AppsInLibrary>,
    },
    /// Apps here didn't answer, so nothing is made yet; the person can start a separate library.
    #[serde(rename_all = "camelCase")]
    AppsNotAnswering {
        /// Those apps.
        apps: Vec<String>,
    },
    /// The library can't open: the reason says why and the way on.
    #[serde(rename_all = "camelCase")]
    CannotOpen {
        /// Why.
        reason: Reason,
    },
}

impl DeviceState {
    /// A state the flow rests in (shown until something happens), not one it passes through.
    fn is_resting(&self) -> bool {
        !matches!(self, DeviceState::Starting | DeviceState::SigningIn)
    }
}

/// What happened, as the host reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum DeviceEvent {
    /// The app wants its library (first `ready()`, Try Again, or a relaunch the machine asked for).
    #[serde(rename_all = "camelCase")]
    Launch {
        /// What the device holds.
        facts: DeviceFacts,
    },
    /// The quiet passkey attempt ended.
    #[serde(rename_all = "camelCase")]
    PasskeyDone {
        /// How.
        outcome: PasskeyOutcome,
    },
    /// [`Effect::MakeLibrary`] finished: the new library is open.
    #[serde(rename_all = "camelCase")]
    Created {
        /// Its ID.
        library: String,
    },
    /// [`Effect::OpenLibrary`] opened the engine.
    #[serde(rename_all = "camelCase")]
    Opened {
        /// What it opened.
        opened: OpenedLibrary,
    },
    /// [`Effect::OpenLibrary`] found the device's join request still waiting.
    WaitingForApproval,
    /// An effect failed.
    #[serde(rename_all = "camelCase")]
    Failed {
        /// The host's classification.
        fault: Fault,
    },
    /// The launch's sync pass that went on behind the open library ended.
    #[serde(rename_all = "camelCase")]
    LaunchSyncFinished {
        /// How it went.
        sync: SyncResult,
        /// The history it brought removes this device.
        removed: Option<Removal>,
    },
    /// A trigger from [`Effect::Wake`] fired.
    Wake,
    /// The app came to the foreground.
    Foreground,
    /// The person chose one of [`DeviceState::ChooseLibrary`]'s libraries.
    #[serde(rename_all = "camelCase")]
    ChoseLibrary {
        /// The library.
        library: String,
    },
    /// The person chose a separate library of this app's own.
    StartSeparate,
}

/// One answer: the machine to keep, what to show, and what to do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Step {
    /// Pass this back with the next event.
    pub machine: Device,
    /// What the app shows.
    pub state: DeviceState,
    /// A reason shown over the state (a pill when quiet, else a card), or none.
    pub notice: Option<Reason>,
    /// What the host does, in order.
    pub effects: Vec<Effect>,
}

/// What started a try behind found records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum BehindFound {
    /// A timer or the network: maybe nobody is there, and the device is locked.
    Wake,
    /// The person came back to the app: they hear what is wrong with the device.
    Return,
}

/// The launch machine. Hosts keep it as an opaque value between events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    state: DeviceState,
    notice: Option<Reason>,
    /// The facts of the launch in progress.
    facts: Option<DeviceFacts>,
    /// The state the launch started from, for a cancel that returns there.
    before: Option<DeviceState>,
    quiet_passkey_tried: bool,
    /// The open in progress came from a passkey.
    #[serde(default)]
    by_passkey: bool,
    /// The records found are of the library the device's note names, and wait for its home to say that
    /// this device is in: the launch tries again when that may have changed.
    #[serde(default)]
    found_wait_for_home: bool,
    /// The library let this device in and can't open yet: its keys come from its home, or from another device through it.
    #[serde(default)]
    keys_owed: bool,
    /// The machine tries again behind found records: nobody asked for it, so they stay in front of the person.
    #[serde(default)]
    behind_found: Option<BehindFound>,
    retry_delay_s: u64,
}

impl Default for Device {
    fn default() -> Self {
        Self {
            state: DeviceState::Starting,
            notice: None,
            facts: None,
            before: None,
            quiet_passkey_tried: false,
            by_passkey: false,
            found_wait_for_home: false,
            keys_owed: false,
            behind_found: None,
            retry_delay_s: FIRST_RETRY_S,
        }
    }
}

/// How long a launch waits for the home before it opens from the device's copy.
pub const LAUNCH_SYNC_ALLOWANCE_MS: u64 = 2_000;
/// How long it waits where that copy opens nothing yet, as one from before the device got its key.
pub const FIRST_SYNC_ALLOWANCE_MS: u64 = 10_000;
const FIRST_RETRY_S: u64 = 30;
const LONGEST_RETRY_S: u64 = 300;

impl Device {
    /// The state shown now.
    pub fn state(&self) -> &DeviceState {
        &self.state
    }

    /// Takes one event and returns what to show and do.
    pub fn step(&mut self, event: DeviceEvent, now_ms: u64) -> Step {
        let mut effects = Vec::new();
        // The try behind found records is over with its answer; a failure looks at it itself.
        if !matches!(
            event,
            DeviceEvent::Launch { .. } | DeviceEvent::Failed { .. }
        ) {
            self.behind_found = None;
        }
        match event {
            DeviceEvent::Launch { facts } => self.launch(facts, &mut effects),
            DeviceEvent::PasskeyDone { outcome } => self.passkey_done(outcome, &mut effects),
            DeviceEvent::Created { library } => {
                // A new library is made with this device's owner key: it declares the shared catalog.
                effects.push(Effect::RegisterApp {
                    library: library.clone(),
                });
                effects.push(Effect::DeclareCatalog);
                self.open(library, Arrival::Created);
            }
            DeviceEvent::Opened { opened } => self.opened(opened, now_ms, &mut effects),
            DeviceEvent::WaitingForApproval => {
                // This launch is over: the next one goes on from here, not from what came before it.
                self.before = None;
                // The library a join left in place is no found records: the device goes back to it if the
                // join stops.
                let found = self.facts.as_ref().is_some_and(|f| {
                    let kept = f.current_note().and_then(|n| n.joining_kept_from.as_ref());
                    f.records.present && (kept.is_none() || kept != f.records.library.as_ref())
                });
                if found {
                    self.found_records(None, &mut effects);
                } else {
                    self.state = DeviceState::WaitingForDevice {
                        cannot_reach_home: false,
                    };
                    effects.push(Effect::AskAtHome);
                    effects.push(Effect::Wake {
                        trigger: Trigger::HomeEventOrForeground,
                    });
                }
            }
            DeviceEvent::Failed { fault } => self.failed(fault, now_ms, &mut effects),
            DeviceEvent::LaunchSyncFinished { sync, removed } => {
                self.sync_finished(sync, removed, &mut effects)
            }
            DeviceEvent::Wake => {
                if matches!(
                    self.state,
                    DeviceState::CannotOpen {
                        reason: Reason::Offline { .. }
                            | Reason::HomeBusy { .. }
                            | Reason::HomeShowsLess { .. }
                    }
                ) || matches!(self.state, DeviceState::WaitingForDevice { .. })
                    || self.found_waits()
                    || self.waits_for_keys()
                {
                    self.relaunch(BehindFound::Wake, &mut effects);
                }
            }
            DeviceEvent::ChoseLibrary { library } => {
                if let DeviceState::ChooseLibrary { choices } = &self.state {
                    if let Some(c) = choices.iter().find(|c| c.library == library) {
                        self.notice = None;
                        self.state = DeviceState::NeedsPasskey {
                            library: c.library.clone(),
                            apps: c.apps.clone(),
                        };
                    }
                }
            }
            DeviceEvent::StartSeparate => {
                if matches!(
                    self.state,
                    DeviceState::FirstOpen
                        | DeviceState::NeedsPasskey { .. }
                        | DeviceState::ChooseLibrary { .. }
                        | DeviceState::AppsNotAnswering { .. }
                ) {
                    self.notice = None;
                    self.state = DeviceState::Starting;
                    effects.push(Effect::MakeLibrary { with_home: false });
                }
            }
            DeviceEvent::Foreground => {
                // Coming back tries again where something outside the app may have changed: the
                // network, a lock, free space.
                let again = match &self.state {
                    DeviceState::CannotOpen { reason } => matches!(
                        reason,
                        Reason::Offline { .. }
                            | Reason::HomeBusy { .. }
                            | Reason::HomeShowsLess { .. }
                            | Reason::KeysUnavailable
                            | Reason::DeviceFull
                            | Reason::StorageUnavailable
                    ),
                    DeviceState::WaitingForDevice { .. } | DeviceState::AppsNotAnswering { .. } => {
                        true
                    }
                    _ => self.found_waits(),
                } || self.waits_for_keys();
                if again {
                    self.relaunch(BehindFound::Return, &mut effects);
                }
            }
        }
        Step {
            machine: self.clone(),
            state: self.state.clone(),
            notice: self.notice.clone(),
            effects,
        }
    }

    /// The app's own copy of its library opens nothing for this device yet. Its home may say otherwise later:
    /// asked again at a return to the app, and by itself where `unanswered_at_ms` says it didn't answer now.
    fn found_records(&mut self, unanswered_at_ms: Option<u64>, effects: &mut Vec<Effect>) {
        self.state = DeviceState::FoundRecords;
        self.found_wait_for_home = self.facts.as_ref().is_some_and(|f| {
            f.current_note()
                .is_some_and(|n| n.has_home && f.records.library.as_ref() == Some(&n.library))
        });
        if self.found_wait_for_home {
            let trigger = match unanswered_at_ms {
                Some(now_ms) => Trigger::AtOrNetwork {
                    at_ms: self.next_retry(now_ms),
                },
                None => Trigger::HomeEventOrForeground,
            };
            effects.push(Effect::Wake { trigger });
        }
    }

    /// When to try again, each time twice as far off.
    fn next_retry(&mut self, now_ms: u64) -> u64 {
        let at = now_ms + self.retry_delay_s * 1_000;
        self.retry_delay_s = (self.retry_delay_s * 2).min(LONGEST_RETRY_S);
        at
    }

    fn found_waits(&self) -> bool {
        self.found_wait_for_home && self.state == DeviceState::FoundRecords
    }

    fn waits_for_keys(&self) -> bool {
        self.keys_owed
            && self.state
                == DeviceState::CannotOpen {
                    reason: Reason::LibraryChanged,
                }
    }

    /// Asks the host for fresh facts; it answers with [`DeviceEvent::Launch`]. The screen stays as
    /// it is until the launch says otherwise.
    fn relaunch(&mut self, by: BehindFound, effects: &mut Vec<Effect>) {
        self.behind_found = self.found_waits().then_some(by);
        self.before = Some(self.state.clone());
        self.facts = None;
        effects.push(Effect::GatherFacts);
    }

    fn launch(&mut self, facts: DeviceFacts, effects: &mut Vec<Effect>) {
        // It goes on only with the open that such a try ends in: one that rests anywhere else is over, and so is one
        // that a launch nobody asked the facts for comes after.
        let behind_found = self.behind_found.take().filter(|_| self.facts.is_none());
        if self.before.is_none() {
            self.before = Some(self.state.clone());
        }
        self.notice = None;
        self.state = DeviceState::Starting;
        self.found_wait_for_home = false;
        let current = facts.current_note().cloned();

        if facts.records.present && facts.records.damaged {
            // Nothing opens them, and they may hold changes no home has: the person decides.
            let home_has_it = current.as_ref().is_some_and(|note| note.has_home);
            self.cannot_open(Reason::CopyDamaged { home_has_it });
            self.facts = Some(facts);
            return;
        }
        if facts.records.present {
            if let (Some(note), Some(records)) = (&current, &facts.records.library) {
                if records != &note.library {
                    if note.joining_kept_from.as_deref() == Some(records.as_str()) {
                        // The app's storage moved to the kept library mid-switch: open it there.
                        effects.push(open_effect(note, &facts, Some(records.clone())));
                    } else {
                        let (earlier, kept) = (records.clone(), note.library.clone());
                        effects.push(Effect::ArriveAtPair {
                            earlier: earlier.clone(),
                            kept: kept.clone(),
                        });
                        self.state = DeviceState::OtherLibrary { earlier, kept };
                    }
                    self.facts = Some(facts);
                    return;
                }
            }
            if current.is_none() && facts.unfinished_library {
                if let Some(library) = facts.records.library.clone() {
                    effects.push(Effect::FinishNote { library });
                    self.facts = Some(facts);
                    return;
                }
            }
            let matches = current
                .as_ref()
                .is_some_and(|note| facts.records.library.as_ref() == Some(&note.library));
            if !matches {
                self.state = DeviceState::FoundRecords;
                self.facts = Some(facts);
                return;
            }
        }

        match &current {
            None => {
                // A stale note names a key the device no longer holds; the records stay. A note
                // another app here wrote for its own key isn't stale.
                if facts.note.is_some() && !facts.note_is_other_apps() {
                    effects.push(Effect::DiscardStaleNote);
                }
                let elsewhere = facts.elsewhere();
                if let Some(waiting @ DeviceState::AppsNotAnswering { .. }) = &elsewhere {
                    // Never a second library behind the person's back while another app may hold one.
                    self.state = waiting.clone();
                    self.before = None;
                    effects.push(Effect::Wake {
                        trigger: Trigger::Foreground,
                    });
                } else if !self.quiet_passkey_tried
                    && !facts.test_library
                    && facts.quiet_passkey_check
                {
                    self.quiet_passkey_tried = true;
                    self.state = DeviceState::SigningIn;
                    effects.push(Effect::TryQuietPasskey);
                } else if let Some(state) = elsewhere.filter(|_| !facts.test_library) {
                    self.state = state;
                    self.before = None;
                } else {
                    effects.push(Effect::MakeLibrary {
                        with_home: facts.test_library,
                    });
                }
            }
            Some(note) => {
                let mut open = open_effect(note, &facts, None);
                if let Effect::OpenLibrary {
                    sync_first_ms,
                    sync_briefly_ms,
                    ..
                } = &mut open
                {
                    // The person has the found records in front of them: no longer than any other launch.
                    if behind_found.is_some() {
                        *sync_first_ms = *sync_briefly_ms;
                    }
                }
                self.behind_found = behind_found;
                effects.push(open);
            }
        }
        self.facts = Some(facts);
    }

    fn passkey_done(&mut self, outcome: PasskeyOutcome, effects: &mut Vec<Effect>) {
        let with_home = self.facts.as_ref().is_some_and(|f| f.test_library);
        // A sheet closed or never offered needs no words over a screen that already asks.
        let quiet_outcome = matches!(
            outcome,
            PasskeyOutcome::NoPasskey | PasskeyOutcome::Cancelled
        );
        let notice = match outcome {
            PasskeyOutcome::Opened => {
                self.by_passkey = true;
                self.state = DeviceState::Starting;
                return;
            }
            PasskeyOutcome::NoPasskey => None,
            PasskeyOutcome::Cancelled => Some(Reason::PasskeyCancelledMadeLibrary),
            PasskeyOutcome::NotReached => Some(Reason::PasskeyLibraryNotReached),
            PasskeyOutcome::NotForLibrary => Some(Reason::PasskeyNotForLibrary),
            PasskeyOutcome::ForAnotherLibrary => Some(Reason::PasskeyForAnotherLibrary),
        };
        // Where other apps here are in a library, the person decides: the passkey's outcome is a
        // notice over that choice, never a second library made quietly.
        if let Some(state) = self
            .facts
            .as_ref()
            .filter(|f| !f.test_library)
            .and_then(DeviceFacts::elsewhere)
        {
            self.state = state;
            self.notice = notice.filter(|_| !quiet_outcome);
            self.before = None;
            return;
        }
        // Otherwise the first open always ends in an open library: whatever happened after the
        // sheet, the app makes its own and says why.
        self.state = DeviceState::Starting;
        self.notice = notice;
        effects.push(Effect::MakeLibrary { with_home });
    }

    fn opened(&mut self, opened: OpenedLibrary, now_ms: u64, effects: &mut Vec<Effect>) {
        let facts = self.facts.clone().unwrap_or_default();
        let note = facts.current_note().cloned();
        let expected = note
            .as_ref()
            .map(|n| n.library.clone())
            .unwrap_or_else(|| opened.library.clone());

        if opened.combined_into && opened.library == expected && !opened.usable {
            self.open(opened.library, Arrival::Returning);
            return;
        }
        if let Some(Removal { since_ms }) = opened.removed {
            effects.push(Effect::Lock);
            self.state = DeviceState::Removed {
                since_ms,
                can_still_read: opened.usable,
            };
            self.notice = None;
            return;
        }
        let member_ok = opened.member == facts.member_key || facts.member_key.is_none();
        if !(member_ok && opened.library == expected && opened.usable) {
            if opened.phase == OpenPhase::WaitingForApproval && facts.records.present {
                // The home said nothing yet: ask again without waiting for the person.
                let unanswered = !opened.sync.finished
                    && !opened.sync.unauthorized
                    && opened.sync.refused.is_none();
                // This launch is over: one that the host starts itself is a launch like the first.
                self.before = None;
                self.found_records(unanswered.then_some(now_ms), effects);
                return;
            }
            // Its home wasn't heard to the end, and what the device lacks can be there: it is asked again. A sync that
            // ended for a device that is owed nothing, as one whose access ran out, brings nothing the next time.
            let sync = &opened.sync;
            let unanswered = sync.keys_owed
                && !sync.finished
                && !sync.unauthorized
                && sync.refused.is_none();
            if opened.phase == OpenPhase::Other
                && member_ok
                && opened.library == expected
                && (sync.behind || unanswered)
            {
                self.failed(Fault::Offline, now_ms, effects);
                return;
            }
            let reason = match opened.phase {
                OpenPhase::UpdateRequired => Reason::UpdateRequired,
                OpenPhase::KeysUnavailable => Reason::KeysUnavailable,
                OpenPhase::WaitingForApproval | OpenPhase::Ready | OpenPhase::Other => {
                    Reason::LibraryChanged
                }
            };
            self.keys_owed = sync.keys_owed;
            self.cannot_open(reason);
            // Another device hands the keys on, and nothing tells this one when: it looks again, less and less often.
            if self.waits_for_keys() {
                let at_ms = self.next_retry(now_ms);
                effects.push(Effect::Wake { trigger: Trigger::AtOrNetwork { at_ms } });
            }
            return;
        }
        if let Some(ends) = opened.test_ends_ms {
            if ends <= now_ms {
                effects.push(Effect::Lock);
                self.cannot_open(Reason::TestLibraryEnded { ended_ms: ends });
                return;
            }
        }
        effects.push(Effect::RegisterApp {
            library: opened.library.clone(),
        });
        let arrival = if std::mem::take(&mut self.by_passkey) {
            Arrival::WelcomedBack
        } else if opened.first_open_here && !opened.other_apps.is_empty() {
            Arrival::SharedWithOtherApps {
                apps: opened.other_apps.clone(),
            }
        } else {
            Arrival::Returning
        };
        if opened.first_open_here {
            effects.push(Effect::AcceptHistory);
        }
        if note.as_ref().is_some_and(|n| !n.owner_passkey) && facts.has_owner_key {
            effects.push(Effect::DeclareCatalog);
        }
        // A library with no home has nothing to sync: it never reads as Not Syncing.
        self.notice = if note.as_ref().is_some_and(|n| n.has_home) {
            sync_notice(&opened.sync)
        } else {
            None
        };
        self.open(opened.library, arrival);
    }

    fn open(&mut self, library: String, arrival: Arrival) {
        self.state = DeviceState::Open { library, arrival };
        self.before = None;
        self.retry_delay_s = FIRST_RETRY_S;
    }

    fn cannot_open(&mut self, reason: Reason) {
        self.notice = None;
        self.state = DeviceState::CannotOpen { reason };
        self.before = None;
    }

    fn failed(&mut self, fault: Fault, now_ms: u64, effects: &mut Vec<Effect>) {
        // Without a launch under way, what the screen shows now is what came before.
        let before = self.before.take().or_else(|| Some(self.state.clone()));
        let behind_found = self.behind_found.take();
        if fault == Fault::PasskeyCancelled {
            // A cancel on a resting screen leaves it as it was; during a launch the machine makes a
            // library (handled in `passkey_done`), so a cancel here returns to where it started.
            self.state = before
                .filter(DeviceState::is_resting)
                .unwrap_or(DeviceState::Starting);
            return;
        }
        if let Fault::Removed {
            since_ms,
            can_still_read,
        } = fault
        {
            effects.push(Effect::Lock);
            self.state = DeviceState::Removed {
                since_ms,
                can_still_read,
            };
            return;
        }
        if let Fault::Unexpected { type_name } = &fault {
            effects.push(Effect::LogBug {
                type_name: type_name.clone(),
            });
        }
        if let DeviceState::Open { .. } = self.state {
            // An open library stays open: a failure behind it is a notice.
            self.notice = Some(fault.reason(None));
            return;
        }
        let of_the_device = matches!(
            fault,
            Fault::KeysUnavailable | Fault::DeviceFull | Fault::StorageUnavailable
        );
        if behind_found.is_some() && (fault.waits_for_network() || of_the_device) {
            // Nobody asked for this try: what is on the screen stays, and it tries again. A device that can't be read with
            // the person there is no locked one: that is said over it, as it may last. The facts may be missing here.
            if behind_found == Some(BehindFound::Return) && of_the_device {
                self.notice = Some(fault.reason(None));
            }
            let at = self.next_retry(now_ms);
            effects.push(Effect::Wake {
                trigger: Trigger::AtOrNetwork { at_ms: at },
            });
            self.state = DeviceState::FoundRecords;
            self.found_wait_for_home = true;
            return;
        }
        if fault.waits_for_network() && matches!(before, Some(DeviceState::WaitingForDevice { .. }))
        {
            // Still waiting: the code stays on screen, its line says the home can't be reached.
            let at = self.next_retry(now_ms);
            effects.push(Effect::Wake {
                trigger: Trigger::AtOrNetwork { at_ms: at },
            });
            self.state = DeviceState::WaitingForDevice {
                cannot_reach_home: true,
            };
            return;
        }
        if fault.waits_for_network() {
            let at = self.next_retry(now_ms);
            effects.push(Effect::Wake {
                trigger: Trigger::AtOrNetwork { at_ms: at },
            });
            self.cannot_open(fault.reason(Some(at)));
            return;
        }
        self.cannot_open(fault.reason(None));
    }

    fn sync_finished(
        &mut self,
        sync: SyncResult,
        removed: Option<Removal>,
        effects: &mut Vec<Effect>,
    ) {
        let DeviceState::Open { .. } = self.state else {
            return;
        };
        if let Some(Removal { since_ms }) = removed {
            effects.push(Effect::Lock);
            self.state = DeviceState::Removed {
                since_ms,
                can_still_read: true,
            };
            self.notice = None;
            return;
        }
        self.notice = sync_notice(&SyncResult {
            behind: false,
            ..sync
        });
    }
}

/// The notice an open library carries after its launch sync.
fn sync_notice(sync: &SyncResult) -> Option<Reason> {
    if let Some(refusal) = sync.refused {
        return Some(Reason::HomeRefusedChanges { refusal });
    }
    if sync.unauthorized {
        return Some(Reason::HomeRefusedChanges {
            refusal: HomeRefusal::Unnamed,
        });
    }
    if sync.behind || !sync.finished {
        return Some(Reason::NotSyncing);
    }
    None
}

fn open_effect(note: &DeviceNote, facts: &DeviceFacts, switching_from: Option<String>) -> Effect {
    let owner = if note.owner_passkey {
        Owner::Passkey
    } else if facts.has_owner_key {
        Owner::OwnerKey
    } else {
        Owner::None
    };
    Effect::OpenLibrary {
        library: note.library.clone(),
        owner,
        sync_briefly_ms: note.has_home.then_some(LAUNCH_SYNC_ALLOWANCE_MS),
        sync_first_ms: note.has_home.then_some(FIRST_SYNC_ALLOWANCE_MS),
        switching_from,
    }
}
