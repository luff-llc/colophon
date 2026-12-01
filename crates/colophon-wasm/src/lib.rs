//! WebAssembly transport for the pure core. Every private-key operation is a Uint8Array host step.
#![deny(missing_docs)]
#![deny(unsafe_code)]
/// The 0.5 exports, sharing their sources with the native crate.
pub mod v05;

#[cfg(feature = "legacy")]
mod legacy;
#[cfg(feature = "legacy")]
pub use legacy::*;
