//! The words for each reason, said once for every platform: a title, a line that says what still
//! works and what to do, and the way on's button. The host gives the names it knows and any time
//! already written for its own calendar and language settings; the core has neither.
use super::reasons::{HomeRefusal, Reason, StillWorks, WayOn};
use serde::{Deserialize, Serialize};

/// Where the app was installed from: where an update is found, and where the device's space is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Platform {
    /// iPhone, iPad and Mac.
    Apple,
    /// Android.
    Android,
    /// A browser.
    #[default]
    Web,
}

/// Who and where the words are for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Place {
    /// The app's name, as the person knows it.
    pub app: String,
    /// What the person calls the device: "phone", "iPhone", "browser".
    pub device: String,
    /// Where it runs.
    #[serde(default)]
    pub platform: Platform,
    /// The next try, mid-sentence ("at 09:14", "tomorrow"), when the reason has one.
    #[serde(default)]
    pub when: Option<String>,
    /// The day it happened, mid-sentence ("on 12 Dec 2026", "yesterday"), when the reason has one.
    #[serde(default)]
    pub day: Option<String>,
}

/// A reason as a person reads it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReasonWords {
    /// What happened.
    pub title: String,
    /// What still works, and what to do.
    pub line: String,
    /// The way on's button. None when the library goes on by itself, or nothing can be done here.
    pub action: Option<String>,
}

impl Reason {
    /// The words for this reason at `place`.
    pub fn words(&self, place: &Place) -> ReasonWords {
        let info = self.info();
        let this = format!("this {}", place.device);
        let still = match info.still_works {
            StillWorks::Everything => format!("Everything on {this} still works."),
            StillWorks::ReadingOnDevice => {
                format!("What is on {this} can still be read; nothing new is saved or sent.")
            }
            StillWorks::Nothing => "Nothing here was changed.".into(),
        };
        let (mut way, action) = way_on(info.way_on, place, &this);
        if *self == (Reason::CopyDamaged { home_has_it: false }) {
            way = format!(
                "{} knows no home to get a fresh copy from. Without another device that has your library, it can’t be opened again on {this}. {way}",
                place.app
            );
        }
        if matches!(self, Reason::HomeShowsLess { .. }) {
            way = format!(
                "The home is missing changes your library already had, so {} doesn’t open the older one. Another device that has your library can bring it up to date. {way}",
                place.app
            );
        }
        ReasonWords {
            title: self.title(place, &this),
            line: if way.is_empty() {
                still
            } else {
                format!("{still} {way}")
            },
            action,
        }
    }

    fn title(&self, place: &Place, this: &str) -> String {
        let app = &place.app;
        // "This phone ended yesterday", or without a day the plain sentence.
        let on = |text: &str, plain: &str| match &place.day {
            Some(day) => format!("{text} {day}"),
            None => plain.to_owned(),
        };
        match self {
            Reason::Offline { .. } => "Can’t reach your library’s home".into(),
            Reason::HomeBusy { .. } => "Your library’s home is busy".into(),
            Reason::HomeShowsLess { .. } => {
                "Your library’s home shows an older version of it".into()
            }
            Reason::NotSyncing => "Not syncing".into(),
            Reason::HomeRefusedChanges { refusal } => match refusal {
                HomeRefusal::Full => "Your library’s home is full",
                HomeRefusal::AccessEnded => "Your home’s access ended",
                HomeRefusal::NeedsAccess => "Your home needs access to keep this",
                HomeRefusal::Unnamed => "Your library’s home didn’t take the latest changes",
            }
            .into(),
            Reason::UpdateRequired => format!("Update {app} to open your library"),
            Reason::CannotFollow { .. } => {
                format!("{app} can’t read the newest changes to your library")
            }
            Reason::AppAccessEnded { removed: true, .. } => {
                let plain = format!("{app}’s access to your library was removed");
                on(&plain, &plain)
            }
            Reason::AppAccessEnded { .. } => on(
                &format!("{app}’s access to your library ended"),
                &format!("{app}’s access to your library has ended"),
            ),
            Reason::KeysUnavailable => format!("{app} can’t use {this}’s keys right now"),
            Reason::DeviceFull => format!("This {} is full", place.device),
            Reason::StorageUnavailable => format!("{app} couldn’t read its storage"),
            Reason::HomeGone => "Your library’s home no longer has it".into(),
            Reason::CopyDamaged { .. } => format!("The copy of your library on {this} is damaged"),
            Reason::TestLibraryEnded { .. } => {
                on("This test library ended", "This test library has ended")
            }
            Reason::Removed { .. } => {
                let plain = format!("This {} was removed from your library", place.device);
                on(&plain, &plain)
            }
            Reason::LibraryChanged => "Your library changed while this was open".into(),
            Reason::PasskeyCancelledMadeLibrary => {
                format!("No passkey was used, so {app} made a new library")
            }
            Reason::PasskeyLibraryNotReached => {
                "Your passkey’s library couldn’t be reached".into()
            }
            Reason::PasskeyNotForLibrary => "That passkey doesn’t open a library".into(),
            Reason::PasskeyForAnotherLibrary => "That passkey opens another library".into(),
            Reason::EarlierHomeUnreachable => {
                format!("Can’t reach the home of the library {this} had")
            }
            Reason::KeptHomeUnreachable => {
                "Can’t reach the home of the library you’re bringing this into".into()
            }
            Reason::BringInStopped => "Bringing your library in stopped".into(),
            Reason::WriteRefused => "Your library didn’t accept that change".into(),
            Reason::ChangedSinceSeen => "This changed since you looked at it".into(),
            Reason::ForAnotherLibrary => "That change was for another library".into(),
            Reason::InvalidChange => format!("{app} couldn’t save that change"),
            Reason::TooManyWaiting => "Too many changes are waiting to be sent".into(),
            Reason::Unexpected { .. } => "That didn’t finish".into(),
        }
    }
}

fn way_on(way: WayOn, place: &Place, this: &str) -> (String, Option<String>) {
    let app = &place.app;
    let button = |text: &str| Some(text.to_owned());
    match way {
        WayOn::WaitsByItself { .. } => (
            match &place.when {
                Some(when) => format!("{app} tries again by itself {when}."),
                None => format!("{app} tries again by itself."),
            },
            None,
        ),
        WayOn::TryAgain => ("Try again.".into(), button("Try Again")),
        WayOn::Update => match place.platform {
            Platform::Apple => (
                format!("Update {app} from the App Store."),
                Some(format!("Update {app}")),
            ),
            Platform::Android => (
                format!("Update {app} from the Play Store."),
                Some(format!("Update {app}")),
            ),
            Platform::Web => (format!("Reload {app} to update it."), button("Reload")),
        },
        WayOn::UnlockDevice => (
            format!("Unlock {this}, then try again."),
            button("Try Again"),
        ),
        WayOn::FreeSpace => (
            match place.platform {
                Platform::Apple => format!(
                    "Free up space in Settings > General > {} Storage, then try again.",
                    place.device
                ),
                Platform::Android => {
                    "Free up space in Settings > Storage, then try again.".to_owned()
                }
                Platform::Web => format!("Free up space on {this}, then try again."),
            },
            button("Try Again"),
        ),
        WayOn::SeeHome => (
            "See your home in Settings > Library.".into(),
            button("See Home"),
        ),
        WayOn::LeaveLibrary => (
            format!(
                "Leave this library to start fresh: what is on {this} is kept aside, not deleted."
            ),
            button("Leave This Library"),
        ),
        WayOn::GetFreshCopy => (
            "Your library at its home and on your other devices isn’t touched. Get a fresh copy: this one is kept aside, not deleted.".into(),
            button("Get a Fresh Copy"),
        ),
        WayOn::UseExistingLibrary => (
            "To open your other library, choose Use a Library You Already Have in Settings > Library."
                .into(),
            button("Use a Library You Already Have"),
        ),
        WayOn::AskKeyHolder => (
            "Ask someone with a key to your library, such as the device that made it.".into(),
            None,
        ),
        WayOn::Nothing => (String::new(), None),
    }
}
