//! The device's decisions as records in the library (`library.devices`), never app files.
//!
//! A device reads only records it authored itself: another member can write a record with this
//! device's ID in it, but not with this device's signature, so the author check is the guard.
use super::launch::{Decisions, LibrarySide, PairChoice};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The catalog namespace (`kinds/library.devices.kinds.json`).
pub const NAMESPACE: &str = crate::catalog::DEVICE_DECISIONS.namespace;

/// A folded record of `library.devices`, as the host's view returns it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRecord {
    /// The record ID.
    pub id: String,
    /// The member that signed it.
    pub author: String,
    /// Its fields.
    #[serde(default)]
    pub fields: Value,
}

/// A record to write: kind, ID and fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceWrite {
    /// The kind (`pair` or `nudge`).
    pub kind: String,
    /// The record ID.
    pub id: String,
    /// The fields.
    pub fields: Value,
}

/// The passkey nudge as recorded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Nudge {
    /// Times shown.
    pub count: u64,
    /// The last time it showed.
    pub last_ms: Option<u64>,
}

fn pair_id(member: &str, earlier: &str, kept: &str) -> String {
    format!("pair:{member}:{earlier}:{kept}")
}

fn nudge_id(member: &str) -> String {
    format!("nudge:{member}")
}

fn choice_text(choice: PairChoice) -> &'static str {
    match choice {
        PairChoice::NotNow => "notNow",
        PairChoice::Separate => "separate",
        PairChoice::BringIn => "bringIn",
    }
}

fn choice_of(text: &str) -> Option<PairChoice> {
    match text {
        "notNow" => Some(PairChoice::NotNow),
        "separate" => Some(PairChoice::Separate),
        "bringIn" => Some(PairChoice::BringIn),
        _ => None,
    }
}

/// The record that holds `decisions` for the pair `earlier` to `kept` on this device (`member`).
pub fn pair_write(member: &str, earlier: &str, kept: &str, decisions: &Decisions) -> DeviceWrite {
    let mut fields = json!({
        "earlier": earlier,
        "bringing": decisions.bringing,
        "broughtIn": decisions.brought_in,
    });
    if let Some(side) = decisions.working {
        fields["working"] = json!(match side {
            LibrarySide::Earlier => "earlier",
            LibrarySide::Kept => "kept",
        });
    }
    if let Some(choice) = decisions.choice {
        fields["choice"] = json!(choice_text(choice));
    }
    if let Some(closed) = &decisions.closed {
        fields["closed"] = json!(closed);
    }
    DeviceWrite {
        kind: "pair".into(),
        id: pair_id(member, earlier, kept),
        fields,
    }
}

/// The record that holds the passkey nudge for this device.
pub fn nudge_write(member: &str, nudge: &Nudge) -> DeviceWrite {
    let mut fields = json!({ "count": nudge.count });
    if let Some(last) = nudge.last_ms {
        fields["lastMs"] = json!(last);
    }
    DeviceWrite {
        kind: "nudge".into(),
        id: nudge_id(member),
        fields,
    }
}

fn own<'a>(records: &'a [DeviceRecord], member: &str, id: &str) -> Option<&'a DeviceRecord> {
    records.iter().find(|r| r.id == id && r.author == member)
}

/// This device's decisions for the pair `earlier` to `kept`, from records it authored. None recorded: defaults.
pub fn decisions(records: &[DeviceRecord], member: &str, earlier: &str, kept: &str) -> Decisions {
    let Some(record) = own(records, member, &pair_id(member, earlier, kept)) else {
        return Decisions::default();
    };
    let f = &record.fields;
    if f["earlier"].as_str() != Some(earlier) {
        return Decisions::default();
    }
    Decisions {
        choice: f["choice"].as_str().and_then(choice_of),
        bringing: f["bringing"].as_bool().unwrap_or(false),
        brought_in: f["broughtIn"].as_bool().unwrap_or(false),
        working: match f["working"].as_str() {
            Some("earlier") => Some(LibrarySide::Earlier),
            Some("kept") => Some(LibrarySide::Kept),
            _ => None,
        },
        closed: f["closed"].as_str().map(str::to_owned),
    }
}

/// This device's passkey nudge, from the record it authored.
pub fn nudge(records: &[DeviceRecord], member: &str) -> Nudge {
    own(records, member, &nudge_id(member))
        .map(|r| Nudge {
            count: r.fields["count"].as_u64().unwrap_or(0),
            last_ms: r.fields["lastMs"].as_u64(),
        })
        .unwrap_or_default()
}
