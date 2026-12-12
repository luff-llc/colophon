//! The account constitution in Rust.
//!
//! The Lean model in galley `docs/constitution/` is the specification. This crate is one
//! implementation of it, tested answer for answer against the vectors that model generates
//! (`conformance/`). Where they disagree, the model is settled first and this crate follows.

pub mod evidence;
pub mod exact;
pub mod file;
pub mod model;
pub mod show;
pub mod store;
#[cfg(all(target_arch = "wasm32", feature = "wasm-api"))]
pub mod wasm;

pub use model::*;
