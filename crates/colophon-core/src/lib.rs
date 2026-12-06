//! Pure Colophon protocol evaluation. Hosts own storage, time, entropy and private keys.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate self as colophon_core;
#[cfg(test)]
#[path = "../tests/v05_engine_support/mod.rs"]
mod support;
#[cfg(test)]
#[path = "../../colophon-home-wasm/tests/support_relay/mod.rs"]
mod support_relay;
#[cfg(test)]
#[path = "../tests/v05_stopped_support/mod.rs"]
mod v05_stopped_support;

pub mod blobs;
pub mod crypto;
pub mod domain;
pub mod domains;
pub mod engine;
pub mod gateway;
pub mod hpke;
pub mod imports;
pub mod keys;
pub mod model;
pub mod protocol;
pub mod v05;
pub mod v06;
pub mod verification;

/// Shared byte encoding and hashing for keys, blobs, and domain records.
pub mod records {
    use crate::Result;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};

    /// Standard padded base64 for wire byte strings.
    pub mod bytes {
        use super::*;
        /// Encode bytes as standard padded base64.
        pub fn serialize<S: serde::Serializer>(v: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
            s.serialize_str(&STANDARD.encode(v))
        }
        /// Decode a standard padded base64 wire string.
        pub fn deserialize<'de, D: serde::Deserializer<'de>>(
            d: D,
        ) -> std::result::Result<Vec<u8>, D::Error> {
            STANDARD
                .decode(String::deserialize(d)?)
                .map_err(serde::de::Error::custom)
        }
    }
    /// Sorted object keys at every depth, UTF-8, unescaped slashes. Verification never calls this.
    pub fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
        let mut value = serde_json::to_value(value)?;
        value.sort_all_objects();
        Ok(serde_json::to_vec(&value)?)
    }
    /// Lowercase SHA-256 hex digest.
    pub fn digest(value: &[u8]) -> String {
        hex(&Sha256::digest(value))
    }
    pub(crate) fn hex(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            output.push(DIGITS[(byte >> 4) as usize] as char);
            output.push(DIGITS[(byte & 15) as usize] as char);
        }
        output
    }
    /// First 128 bits of SHA-256, in lowercase hex.
    pub fn id(value: &[u8]) -> String {
        hex(&Sha256::digest(value)[..16])
    }
}

/// A protocol or cryptographic validation failure. Messages contain no private key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}
impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Self(value.to_string())
    }
}
/// Fallible protocol result.
pub type Result<T> = std::result::Result<T, Error>;
pub(crate) fn ensure(ok: bool, reason: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error(reason.into()))
    }
}
