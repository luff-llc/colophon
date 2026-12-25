//! WebAssembly transport for the pure core. Every private-key operation is a Uint8Array host step.
#![deny(missing_docs)]
#![deny(unsafe_code)]
mod device;
pub use device::*;
mod server_calls;
pub use server_calls::*;
mod shared_data;
pub use shared_data::*;
mod tiers;
pub use tiers::*;
/// The 0.5 exports, sharing their sources with the native crate.
pub mod v05;

use wasm_bindgen::prelude::*;

/// Check registration RP binding and extract descriptor JSON without attestation trust.
#[wasm_bindgen]
pub fn parse_registration(attestation_object: &[u8], rp: &str) -> Result<String, JsValue> {
    let descriptor = colophon_core::keys::registration::parse(attestation_object, rp)
        .map_err(|error| JsValue::from_str(&error.to_string()))?;
    Ok(serde_json::json!(descriptor).to_string())
}
