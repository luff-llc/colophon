//! The account constitution in Rust.
//!
//! The Lean model in galley `docs/constitution/` is the specification. This crate is one
//! implementation of it, tested answer for answer against the vectors that model generates
//! (`conformance/`). Where they disagree, the model is settled first and this crate follows.

pub mod admission;
pub mod evidence;
pub mod exact;
pub mod file;
pub mod leaving;
pub mod model;
pub mod modules;
pub mod rules;
pub mod sealing;
pub mod show;
pub mod signed;
pub mod store;
#[cfg(target_arch = "wasm32")]
pub mod wasm;

pub use model::*;
