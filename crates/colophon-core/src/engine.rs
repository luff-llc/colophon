//! Device-local incremental projections and bounded replay checkpoints.
use crate::{
    domain::State,
    model::{OperationView, Records},
    Error, Result,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Why a previously verified record could not be read for an integrity audit.
#[derive(Debug)]
pub enum AuditReadError {
    /// The source declined to attempt the read. Retry the audit later.
    Suspended,
    /// The source cannot return the stored bytes.
    Unreadable(Error),
}

/// Host-owned immutable storage. Reads must return one coherent record or an error.
/// A listing is supplied separately at open/refresh; the core never enumerates storage itself.
pub trait RecordSource {
    /// Fetch the exact stored envelope, including its original body bytes.
    fn read(&self, path: &str) -> Result<Vec<u8>>;
    /// Read for an integrity audit. Only an explicit suspension is safe to retry.
    fn read_for_audit(&self, path: &str) -> std::result::Result<Vec<u8>, AuditReadError> {
        self.read(path).map_err(AuditReadError::Unreadable)
    }
    /// Provider content-version token (etag, inode/mtime version, etc.). A changed token
    /// invalidates cached verification even when bytes happen to be identical. None means
    /// the provider has no version contract; hosts must audit immutable records explicitly.
    fn content_version(&self, _path: &str) -> Result<Option<String>> {
        Ok(None)
    }
    /// Lazy blob fetch. Override to distinguish missing hydration from inaccessible storage.
    fn read_blob(&self, path: &str) -> Result<crate::blobs::BlobRead> {
        self.read(path).map(crate::blobs::BlobRead::Available)
    }
}
impl RecordSource for Records {
    fn read_blob(&self, path: &str) -> Result<crate::blobs::BlobRead> {
        Ok(self.get(path).cloned().map_or(
            crate::blobs::BlobRead::Missing,
            crate::blobs::BlobRead::Available,
        ))
    }
    fn read(&self, path: &str) -> Result<Vec<u8>> {
        self.get(path)
            .cloned()
            .ok_or_else(|| Error(format!("Missing record: {path}")))
    }
}
impl<T: RecordSource + ?Sized> RecordSource for Arc<T> {
    fn read_for_audit(&self, path: &str) -> std::result::Result<Vec<u8>, AuditReadError> {
        (**self).read_for_audit(path)
    }
    fn content_version(&self, path: &str) -> Result<Option<String>> {
        (**self).content_version(path)
    }
    fn read_blob(&self, path: &str) -> Result<crate::blobs::BlobRead> {
        (**self).read_blob(path)
    }
    fn read(&self, path: &str) -> Result<Vec<u8>> {
        (**self).read(path)
    }
}

/// Automatic checkpoint policy; zero cadence disables automatic snapshots.
#[derive(Clone, Debug)]
pub struct CheckpointPolicy {
    /// Snapshot after this many admitted operations.
    pub every: usize,
    /// Maximum in-memory snapshots retained per namespace.
    pub retain: usize,
}
impl Default for CheckpointPolicy {
    fn default() -> Self {
        Self {
            every: 10_000,
            retain: 4,
        }
    }
}
#[derive(Clone)]
pub(crate) struct Snapshot {
    pub position: usize,
    pub digest: [u8; 32],
    pub state: State,
}
#[derive(Clone)]
pub(crate) struct Namespace {
    pub state: State,
    pub order: Vec<String>,
    pub hashes: Vec<[u8; 32]>,
    pub clock: u64,
    pub checkpoints: Vec<Snapshot>,
    pub applied: u64,
}
impl Namespace {
    pub fn new(
        ns: &str,
        kinds: Option<&Arc<crate::v05::kinds::Kinds>>,
        modules: &crate::domain::ModuleRegistry,
    ) -> Self {
        Self {
            state: State::new(ns, kinds, modules),
            order: Vec::new(),
            hashes: vec![[0; 32]],
            clock: 0,
            checkpoints: Vec::new(),
            applied: 0,
        }
    }
    pub fn append(
        &mut self,
        digest: &str,
        op: &OperationView,
        context: Option<crate::domain::AuthorContext>,
        kind: crate::v05::kinds::FoldContext<'_>,
        policy: &CheckpointPolicy,
    ) {
        self.state.apply_with_context(op, context.as_ref(), kind);
        self.applied += 1;
        self.clock = self.clock.max(op.clock);
        self.order.push(digest.into());
        self.hashes
            .push(roll(self.hashes.last().copied().unwrap_or([0; 32]), digest));
        self.state
            .bind_admitted_prefix(*self.hashes.last().expect("prefix"));
        if policy.every > 0 && policy.retain > 0 && self.order.len() % policy.every == 0 {
            self.checkpoints.push(self.snapshot());
            if self.checkpoints.len() > policy.retain {
                self.checkpoints.remove(0);
            }
        }
    }
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            position: self.order.len(),
            digest: self.hashes.last().copied().unwrap_or([0; 32]),
            state: self.state.clone(),
        }
    }
    pub fn query(&self, name: &str, args: &serde_json::Value) -> Result<serde_json::Value> {
        self.state.query(name, args)
    }
}
pub(crate) fn prefix_hashes(digests: &[String]) -> Vec<[u8; 32]> {
    let mut hashes = vec![[0; 32]];
    for digest in digests {
        hashes.push(roll(hashes.last().copied().unwrap_or([0; 32]), digest));
    }
    hashes
}
pub(crate) fn roll(previous: [u8; 32], digest: &str) -> [u8; 32] {
    // Operation digests are verified SHA-256 lowercase hex; hash their raw 32 bytes.
    let mut raw = [0u8; 32];
    for (i, pair) in digest.as_bytes().chunks_exact(2).take(32).enumerate() {
        let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        raw[i] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    let mut h = Sha256::new();
    h.update(previous);
    h.update(raw);
    h.finalize().into()
}
