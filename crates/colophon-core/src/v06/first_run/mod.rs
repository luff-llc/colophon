//! First-run detection and join recovery (docs/first-run.md, Appendix A).
//!
//! Give [`FirstRun::transition`] what the person and the platform do. Each step returns
//! the effects to carry out, in order, and at most one of them reports a result: hand
//! that result to [`FirstRun::answer`] under the step's [`Outcome::operation`]. A result
//! under any other ID is not used, so a late or repeated answer releases nothing.
//!
//! Make each machine with 16 random bytes of its own ([`FirstRun::new`]). They are part
//! of every operation ID it issues, so the IDs of two machines never meet: when the host
//! replaces a machine, a result still on its way to the old one is foreign to the new
//! one. The machine draws nothing itself and stays pure.
//!
//! Every effect that signs, publishes, asks a Home or writes a record names the account,
//! session and request it is for. Carry it out for exactly those.
//!
//! An adapter answers or abandons every operation. A launch or a return to the
//! foreground waits for the one outstanding, so an operation that will never report
//! (it timed out, its sheet was torn down, its state was lost) is answered with
//! [`Event::Abandoned`]. Abandoned is no information; failed is information. A result
//! that says an effect failed is evidence, and the tables act on it. An abandoned
//! operation releases nothing and proves nothing: a library that is attached stays
//! attached, and where the outcome cannot be known the machine reads the facts again.
//! No operation survives the process. After a restart the host makes a new machine,
//! which knows nothing of the old one and starts from the facts on disk.
//!
//! When the person chooses a library from the cloud folder, the history that was
//! verified there is the one to use: the attempt that follows starts from the history
//! whose head [`FirstRun::verified_head`] reports, not from one fetched afresh.
//! Each A.3 outcome identifies the deciding row.

mod machine;
mod types;

pub use machine::{disposition, FirstRun, Outcome, QueueOutcome};
pub use types::*;
