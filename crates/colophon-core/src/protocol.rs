//! Slot names used by replaceable live records.
use crate::records::digest;

/// HKDF salt for expanding explicit host entropy.
pub const ENTROPY: &[u8] = b"colophon/entropy/3";
/// HKDF salt for deriving a recovery identity.
pub const RECOVERY: &[u8] = b"colophon/recovery/3";

/// The hash of an episode ID used as the playback slot name.
pub fn live_slot_name(episode_id: &str) -> String {
    digest(episode_id.as_bytes())
}

/// Passive `listening.podcasts` `position` samples may use replaceable live state.
pub fn live_slot(namespace: &str, kind: &str, payload: &serde_json::Value) -> Option<String> {
    if namespace != "listening.podcasts" || kind != "position" {
        return None;
    }
    if payload.get("seek") == Some(&serde_json::Value::Bool(true)) {
        return None;
    }
    if payload
        .as_object()?
        .keys()
        .any(|k| !["id", "show", "seconds", "duration", "seek", "expect"].contains(&k.as_str()))
    {
        return None;
    }
    let id = payload.get("id")?.as_str()?;
    if id.is_empty() || id.len() > 256 {
        return None;
    }
    Some(live_slot_name(id))
}
