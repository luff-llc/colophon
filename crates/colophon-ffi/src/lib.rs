//! Native transport for the public Colophon account and real-time APIs.

pub mod v05;

#[cfg(all(feature = "native05", target_vendor = "apple"))]
mod apple_seed;

uniffi::setup_scaffolding!();
