//! First-run detection and join recovery (docs/first-run.md, Appendix A).
//! Adapters supply observations and acknowledge effects in order.
mod types;

pub use types::*;

mod machine;
pub use machine::{FirstRun, Outcome};
