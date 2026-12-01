//! Native transport for the public Colophon core API. No storage, clock, or entropy source.
//! Host calls always happen outside the session mutex. Prepared actions are optimistic:
//! a changed session rejects their commit, so a suspended signer cannot overwrite newer authority.
pub mod v05;
uniffi::setup_scaffolding!();

#[cfg(feature = "legacy")]
include!("legacy.rs");
