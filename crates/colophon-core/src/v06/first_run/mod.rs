//! First-run detection and join recovery (docs/first-run.md, Appendix A).
//! Drive [`FirstRun::transition`] with adapter answers. Completed fact sets and
//! session reports can also be dispatched directly. Each A.3 outcome identifies
//! the deciding row. A write must report its result before dependent work starts.

mod machine;
mod types;

pub use machine::{disposition, FirstRun, Outcome, QueueOutcome};
pub use types::*;
