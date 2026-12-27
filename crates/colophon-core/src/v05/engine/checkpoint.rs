//! The header of the engine's saved state (0.3 §7.1, 0.5 §17.2): a sealed, device-local cache of what the
//! verifier would otherwise recompute. It holds no state the verifier takes on trust:
//!
//! * the **index** of the authority side: each authority entry, pending object, receipt and head read, with the
//!   digest of its bytes, so a path that vanished is reported. Records are named by the memo chunks
//!   ([`super::snapshot`]), which carry the digest of each record's exact bytes;
//! * the **live witnesses** (0.3 §7.1): per live slot the highest generation seen and its
//!   body digest, so a rolled-back slot is recognised after a restart;
//! * the namespace revisions at the time, which a resumed open compares with the revisions it
//!   derives, as evidence that a resume and a cold open agree;
//! * per home, the exchange cursors.
//!
//! The header is sealed ([`super::seal`]) under the host's device-held key and bound to the account, the identity
//! and the namespace scope; each part beside it is sealed under its own name too. Anything else means a cold open.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The checkpoint format.
pub const FORMAT: u32 = 9;

/// One path the engine had read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    /// The path.
    pub path: String,
    /// The provider's content version, when it has one.
    pub version: Option<String>,
    /// SHA-256 of the exact bytes, hex.
    pub sha256: String,
}

/// The checkpoint body, before sealing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Body {
    /// [`FORMAT`].
    pub format: u32,
    /// The verified head `(seq, digest)` when it was made.
    pub head: (u64, String),
    /// Every immutable path read.
    pub index: Vec<IndexEntry>,
    /// The namespace revisions at the time.
    pub revisions: BTreeMap<String, u64>,
    /// Per live path `(generation, body digest)`.
    pub live_witness: BTreeMap<String, (u64, String)>,
    /// Per home, its cursors and remembered remote set.
    #[serde(default)]
    pub exchange: BTreeMap<String, super::exchange::SavedHome>,
    /// Present when intake must be retried after its verification dependencies change.
    /// The value counts the pending envelopes held at this checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intake_pending_count: Option<usize>,
    /// Per namespace, what its saved fold stands for: the operation paths held and the fold's length. A fold part
    /// answers before the load only when the listing names exactly these paths and the part is that long.
    #[serde(default)]
    pub covered: BTreeMap<String, Cover>,
    /// The records held whose clocks didn't count here: the folds were made without them.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub uncounted: BTreeSet<String>,
    /// What an earlier key of this device left, and the person picked to be written again: it may go to a home.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub picked: BTreeSet<String>,
    /// Every sealed part of this saved state, by name: its seal's tag (hex), which names one sealing exactly.
    #[serde(default)]
    pub parts: BTreeMap<String, String>,
}

/// What a namespace's saved fold was made over.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cover {
    /// SHA-256 (hex) over the namespace's operation paths held, in order, each followed by a newline.
    pub ops: String,
    /// The fold's length (operations folded) when it was saved.
    pub fold_len: usize,
}
