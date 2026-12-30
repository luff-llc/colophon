//! The closed list of reasons a library can't do what was asked, and the faults hosts report.
use serde::{Deserialize, Serialize};

/// What still works while a reason holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StillWorks {
    /// Everything: reading and writing on this device (a pill, never a card).
    Everything,
    /// What this device holds can be read; nothing new is written or sent.
    ReadingOnDevice,
    /// The library can't be used on this device until the way on is taken.
    Nothing,
}

/// The way on: what the person, or the library by itself, does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum WayOn {
    /// Nothing to do: the library tries again by itself (at `retry_at_ms` when known).
    #[serde(rename_all = "camelCase")]
    WaitsByItself {
        /// When the next try is, when one is scheduled.
        retry_at_ms: Option<u64>,
    },
    /// Try Again.
    TryAgain,
    /// Update the app.
    Update,
    /// Unlock the device (keys come back with the first unlock).
    UnlockDevice,
    /// Free space on the device.
    FreeSpace,
    /// Free space on, or renew, the library's home.
    SeeHome,
    /// Leave this library here; its records stay aside on the device.
    LeaveLibrary,
    /// Set the copy here aside, and get the library from its home again.
    GetFreshCopy,
    /// Open the other library from Use a Library You Already Have.
    UseExistingLibrary,
    /// Ask a device or person that holds a key of the library.
    AskKeyHolder,
    /// Nothing can or need be done: the reason only says what happened.
    Nothing,
}

/// Why a home refused this device's changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HomeRefusal {
    /// The home is full.
    Full,
    /// The library's paid access at the home ended.
    AccessEnded,
    /// The home needs access the library hasn't given it.
    NeedsAccess,
    /// The home refused for a reason it didn't name.
    Unnamed,
}

impl HomeRefusal {
    /// The one table from a home's refusal code (`refused:overQuota`, with or without the prefix)
    /// to what the person is told. `None`: not a refusal of the device's changes (a retry, a
    /// conflict, a code the engine handles itself). A full home is terminal: never retried quietly.
    pub fn from_code(code: &str) -> Option<HomeRefusal> {
        Some(match code.trim_start_matches("refused:") {
            "overQuota" | "historyQuota" => HomeRefusal::Full,
            // Paid access that ended, or a slot the home closed.
            "lapsed" | "subscriptionLapsed" | "closed" => HomeRefusal::AccessEnded,
            // Never paid for, or never given: access to add, not access that ended.
            "notSubscribed" | "noEntitlement" | "notProvisioned" | "boundElsewhere"
            | "notGranted" | "outOfScope" => HomeRefusal::NeedsAccess,
            _ => return None,
        })
    }
}

/// Every reason the library flow reports. Closed: a new reason is a new case here, with its
/// Concordance entry, and every platform's words for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "code")]
pub enum Reason {
    /// The library's home doesn't answer.
    #[serde(rename_all = "camelCase")]
    Offline {
        /// When the next try is.
        retry_at_ms: Option<u64>,
    },
    /// The home asked to be tried again later.
    #[serde(rename_all = "camelCase")]
    HomeBusy {
        /// When the next try is.
        retry_at_ms: Option<u64>,
    },
    /// The home shows less of the library's history than this device knows it had. Nothing of it is taken.
    #[serde(rename_all = "camelCase")]
    HomeShowsLess {
        /// When the next try is.
        retry_at_ms: Option<u64>,
    },
    /// The library is open, but changes aren't reaching its home yet. Shown as a pill.
    NotSyncing,
    /// The home refused this device's changes.
    #[serde(rename_all = "camelCase")]
    HomeRefusedChanges {
        /// What the home said.
        refusal: HomeRefusal,
    },
    /// A newer version of an app changed the library.
    UpdateRequired,
    /// The library has changes this app has not been able to read for a while. Nothing is lost and
    /// what is here still works; the newer changes don't arrive, and a newer version usually helps.
    #[serde(rename_all = "camelCase")]
    CannotFollow {
        /// Since when.
        since_ms: i64,
    },
    /// The library is open on this device, but this app may no longer use its own part of it.
    #[serde(rename_all = "camelCase")]
    AppAccessEnded {
        /// When, from the verified history, when known.
        since_ms: Option<i64>,
        /// Someone took it away; otherwise it ran out.
        removed: bool,
    },
    /// This device's keys can't be used right now.
    KeysUnavailable,
    /// The device is full.
    DeviceFull,
    /// The device's storage didn't answer.
    StorageUnavailable,
    /// The home no longer has the library.
    HomeGone,
    /// This device's copy of the library isn't what it was: its first record can be read, but doesn't verify. The library
    /// itself, at its home and on other devices, isn't touched.
    #[serde(rename_all = "camelCase")]
    CopyDamaged {
        /// This device knows the library's home and has a key for it, so it can get a fresh copy.
        home_has_it: bool,
    },
    /// A test library reached its end.
    #[serde(rename_all = "camelCase")]
    TestLibraryEnded {
        /// When it ended.
        ended_ms: u64,
    },
    /// This device was removed from the library, or its access ended.
    #[serde(rename_all = "camelCase")]
    Removed {
        /// When, from the verified history, when known.
        since_ms: Option<u64>,
        /// What it held can still be read.
        can_still_read: bool,
    },
    /// The library on this device changed while it was opening.
    LibraryChanged,
    /// No passkey was used, so the app made a new library here.
    PasskeyCancelledMadeLibrary,
    /// The passkey's library couldn't be reached, so the app made a new library here.
    PasskeyLibraryNotReached,
    /// The passkey isn't one of a library's.
    PasskeyNotForLibrary,
    /// The passkey belongs to a different library than the one asked for.
    PasskeyForAnotherLibrary,
    /// The earlier library's home doesn't answer, during a bring-in.
    EarlierHomeUnreachable,
    /// The kept library's home doesn't answer, during a bring-in.
    KeptHomeUnreachable,
    /// A bring-in stopped before it finished; nothing was lost.
    BringInStopped,
    /// The library's rules refused a write (access removed or the kind not allowed).
    WriteRefused,
    /// A write made for what the person saw found the library changed since: shown, never dropped.
    ChangedSinceSeen,
    /// A write was made for a library this device no longer has open; it was not applied.
    ForAnotherLibrary,
    /// A write the app built is malformed. A bug in the app, logged.
    InvalidChange,
    /// Too many writes wait on this device; new ones wait until earlier ones are applied.
    TooManyWaiting,
    /// An error the SDK has no reason for. A bug in the SDK, logged with `type_name`.
    #[serde(rename_all = "camelCase")]
    Unexpected {
        /// The host's name for the error's type, for the log only.
        type_name: String,
    },
}

impl Reason {
    /// What still works while this reason holds.
    pub fn still_works(&self) -> StillWorks {
        use Reason::*;
        match self {
            NotSyncing
            | HomeRefusedChanges { .. }
            | PasskeyCancelledMadeLibrary
            | PasskeyLibraryNotReached
            | PasskeyNotForLibrary
            | PasskeyForAnotherLibrary
            | EarlierHomeUnreachable
            | KeptHomeUnreachable
            | BringInStopped
            | WriteRefused
            | ChangedSinceSeen
            | ForAnotherLibrary
            | InvalidChange
            | CannotFollow { .. } => StillWorks::Everything,
            // What it may no longer use, it may not show either.
            AppAccessEnded { .. } => StillWorks::Nothing,
            TooManyWaiting => StillWorks::ReadingOnDevice,
            UpdateRequired | HomeGone | TestLibraryEnded { .. } => StillWorks::ReadingOnDevice,
            Removed { can_still_read, .. } => {
                if *can_still_read {
                    StillWorks::ReadingOnDevice
                } else {
                    StillWorks::Nothing
                }
            }
            Offline { .. }
            | HomeBusy { .. }
            | HomeShowsLess { .. }
            | KeysUnavailable
            | DeviceFull
            | StorageUnavailable
            | LibraryChanged
            | CopyDamaged { .. }
            | Unexpected { .. } => StillWorks::Nothing,
        }
    }

    /// The way on.
    pub fn way_on(&self) -> WayOn {
        use Reason::*;
        match self {
            Offline { retry_at_ms }
            | HomeBusy { retry_at_ms }
            | HomeShowsLess { retry_at_ms } => WayOn::WaitsByItself {
                retry_at_ms: *retry_at_ms,
            },
            NotSyncing | EarlierHomeUnreachable | KeptHomeUnreachable => {
                WayOn::WaitsByItself { retry_at_ms: None }
            }
            HomeRefusedChanges { refusal } => match refusal {
                HomeRefusal::Full | HomeRefusal::AccessEnded | HomeRefusal::NeedsAccess => {
                    WayOn::SeeHome
                }
                HomeRefusal::Unnamed => WayOn::TryAgain,
            },
            UpdateRequired | CannotFollow { .. } => WayOn::Update,
            KeysUnavailable => WayOn::UnlockDevice,
            DeviceFull => WayOn::FreeSpace,
            HomeGone | TestLibraryEnded { .. } | CopyDamaged { home_has_it: false } => {
                WayOn::LeaveLibrary
            }
            CopyDamaged { home_has_it: true } => WayOn::GetFreshCopy,
            Removed { .. } | AppAccessEnded { .. } | WriteRefused => WayOn::AskKeyHolder,
            TooManyWaiting => WayOn::WaitsByItself { retry_at_ms: None },
            ForAnotherLibrary => WayOn::Nothing,
            ChangedSinceSeen | InvalidChange => WayOn::TryAgain,
            PasskeyCancelledMadeLibrary
            | PasskeyLibraryNotReached
            | PasskeyNotForLibrary
            | PasskeyForAnotherLibrary => WayOn::UseExistingLibrary,
            StorageUnavailable | LibraryChanged | BringInStopped | Unexpected { .. } => {
                WayOn::TryAgain
            }
        }
    }

    /// A pill over the open library rather than a card or a screen.
    pub fn is_quiet(&self) -> bool {
        matches!(self, Reason::NotSyncing)
    }

    /// An SDK bug: the host logs it with its type name.
    pub fn is_sdk_bug(&self) -> bool {
        matches!(self, Reason::Unexpected { .. })
    }

    /// A bug in the SDK or the app: the host logs it.
    pub fn is_bug(&self) -> bool {
        matches!(self, Reason::Unexpected { .. } | Reason::InvalidChange)
    }

    /// What every platform shows for this reason, so no platform keeps its own table.
    pub fn info(&self) -> ReasonInfo {
        ReasonInfo {
            still_works: self.still_works(),
            way_on: self.way_on(),
            quiet: self.is_quiet(),
            bug: self.is_bug(),
        }
    }
}

/// What still works, the way on, and how loud a reason is: `Reason::info`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReasonInfo {
    /// What still works.
    pub still_works: StillWorks,
    /// The way on.
    pub way_on: WayOn,
    /// A pill, not a card.
    pub quiet: bool,
    /// A bug the host logs.
    pub bug: bool,
}

/// What went wrong, as the host classifies its own platform error. Every host maps each error
/// type it knows to one of these; anything else is `Unexpected`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Fault {
    /// No network, or the home didn't answer in time.
    Offline,
    /// The home answered 429 or 503, or said it is unavailable.
    #[serde(rename_all = "camelCase")]
    HomeBusy {
        /// The home's own retry time, when it gave one.
        retry_at_ms: Option<u64>,
    },
    /// The home answered with less of the history than this device knows it had.
    HomeShowsLess,
    /// The home answered 404 or 410 for the library.
    HomeGone,
    /// Authenticated content of a newer format.
    NewerFormat,
    /// Keychain or hardware keys can't be used now.
    KeysUnavailable,
    /// The disk is full.
    DeviceFull,
    /// Storage didn't answer for another reason.
    StorageUnavailable,
    /// The verified history removes this device or ends its access.
    #[serde(rename_all = "camelCase")]
    Removed {
        /// When, when known.
        since_ms: Option<u64>,
        /// What it held can still be read.
        can_still_read: bool,
    },
    /// The person dismissed a passkey sheet.
    PasskeyCancelled,
    /// The library changed under the operation (another app or device moved it).
    LibraryChanged,
    /// The home refused the device's changes.
    #[serde(rename_all = "camelCase")]
    HomeRefused {
        /// What it said.
        refusal: HomeRefusal,
    },
    /// An error the host has no fault for.
    #[serde(rename_all = "camelCase")]
    Unexpected {
        /// The error's type name, for the log.
        type_name: String,
    },
}

impl Fault {
    /// The fault waits for the network or the home by itself (offline, busy, or behind) rather than for the person.
    pub fn waits_for_network(&self) -> bool {
        matches!(
            self,
            Fault::Offline | Fault::HomeBusy { .. } | Fault::HomeShowsLess
        )
    }

    /// The reason a launch that met this fault shows. `retry_at_ms` is the next scheduled try.
    pub fn reason(&self, retry_at_ms: Option<u64>) -> Reason {
        match self {
            Fault::Offline => Reason::Offline { retry_at_ms },
            Fault::HomeBusy { retry_at_ms: home } => Reason::HomeBusy {
                retry_at_ms: home.or(retry_at_ms),
            },
            Fault::HomeShowsLess => Reason::HomeShowsLess { retry_at_ms },
            Fault::HomeGone => Reason::HomeGone,
            Fault::NewerFormat => Reason::UpdateRequired,
            Fault::KeysUnavailable => Reason::KeysUnavailable,
            Fault::DeviceFull => Reason::DeviceFull,
            Fault::StorageUnavailable => Reason::StorageUnavailable,
            Fault::Removed {
                since_ms,
                can_still_read,
            } => Reason::Removed {
                since_ms: *since_ms,
                can_still_read: *can_still_read,
            },
            Fault::LibraryChanged => Reason::LibraryChanged,
            Fault::HomeRefused { refusal } => Reason::HomeRefusedChanges { refusal: *refusal },
            // A cancel only reaches a reason when nothing else could happen; the launch machine
            // makes a library instead.
            Fault::PasskeyCancelled => Reason::PasskeyCancelledMadeLibrary,
            Fault::Unexpected { type_name } => Reason::Unexpected {
                type_name: type_name.clone(),
            },
        }
    }
}
