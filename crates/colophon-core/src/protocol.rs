//! Slot names used by replaceable live records.
use crate::records::digest;

/// HKDF salt for expanding explicit host entropy.
pub const ENTROPY: &[u8] = b"colophon/entropy/3";
/// HKDF salt for deriving a recovery identity.
pub const RECOVERY: &[u8] = b"colophon/recovery/3";

/// Hash an object ID into a replaceable live slot name.
pub fn live_slot_name(object_id: &str) -> String {
    digest(object_id.as_bytes())
}
