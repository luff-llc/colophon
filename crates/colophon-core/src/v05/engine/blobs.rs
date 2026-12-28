//! Blobs (0.3 §7.2 with 0.5 §11.8's substitutions): signed encrypted manifests binding
//! content-addressed ciphertext chunks, written through the ordinary `colophon.blobPublish` and
//! `colophon.blobReference` operations, read through current grant checks and the account's
//! epoch keys. The chunk crypto is 0.4's `blobs` module, unchanged: AES-256-GCM under the
//! namespace epoch key, with the account (64 hex, 0.5's "library"), namespace, epoch, upload and
//! index as the authenticated data, so a chunk opens only under its own account, namespace and
//! epoch.
//!
//! Required versus optional retention is the manifest's `required` hint (a synchronized
//! eager-download hint): [`Engine::required_blob_fetches`] lists the chunks a device should
//! fetch.
//!
//! **Removing unused files.** A chunk may leave this device only if the device has loaded all it
//! holds, nothing it knows uses the file, and every current home said in its latest pass that it
//! holds the chunk. Any doubt means it stays. The host asks for a pass that checks
//! ([`Engine::exchange_check_unused`]), then calls [`Engine::removable_blob_chunks`] under its
//! store's exclusive lock. Homes keep their copies.
use super::paths::{self, Kind};
use super::{Engine, RecordSource};
use crate::blobs::{BlobManifest, BlobRead, BlobVerifier, BlobWriter};
use crate::model::{Denial, Outcome};
use crate::v05::account::{refusal, HeldBack, Unsent, UnsentChanges, UnsentStep};
use crate::v05::{malformed, require, Result};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

/// How much of a blob this device holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobAvailability {
    /// Every chunk is present locally (not yet authenticated: reading does that).
    Complete,
    /// Some chunks are present.
    Partial {
        /// Chunks present.
        present: usize,
        /// Chunks in the manifest.
        total: usize,
    },
    /// No chunk is present.
    Missing,
    /// The grant or the key does not allow reading it now; the detail.
    Inaccessible(String),
}

fn denial(reason: String, detail: String) -> Denial {
    Denial { reason, detail }
}

impl<S: RecordSource> Engine<S> {
    /// Start a streaming upload after the current namespace write check. The returned writer
    /// holds the epoch key it needs until it is dropped; never keep it.
    pub fn begin_blob(
        &self,
        namespace: &str,
        media_type: String,
        seed: [u8; 32],
    ) -> Result<Outcome<BlobWriter>> {
        self.check_ready()?;
        self.account.refuse_if_stopped()?;
        if let Some(d) = self.account.write_denial(namespace) {
            return Ok(Outcome::failure(d));
        }
        let auth = self.account.record_authority();
        let epoch = auth
            .epoch_at(namespace, auth.authority_seq())
            .ok_or_else(|| malformed("the namespace has no epoch yet"))?;
        let Some(key) = self
            .account
            .epoch_keys()
            .get(auth.account(), namespace, epoch)
        else {
            return Ok(Outcome::failure(denial(
                "notReadable".into(),
                "Namespace blob key is unavailable".into(),
            )));
        };
        Ok(Outcome::success(
            BlobWriter::new(
                key.expose().to_vec(),
                auth.account().as_str().chars().take(32).collect(),
                namespace.to_string(),
                epoch,
                media_type,
                seed,
            )
            .map_err(|e| malformed(e.to_string()))?,
        ))
    }

    /// The sealed chunks of a file this library already names and has no bytes of here, made again from
    /// the same bytes: `(path, ciphertext)` to store.
    pub fn restore_blob(&self, namespace: &str, manifest: &BlobManifest, data: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
        self.check_ready()?;
        let auth = self.account.record_authority();
        let key = self.account.epoch_keys().get(auth.account(), namespace, manifest.epoch)
            .ok_or_else(|| crate::v05::Failure::Unavailable("Namespace blob key is unavailable".into()))?;
        BlobWriter::again(
            key.expose().to_vec(), auth.account().as_str().chars().take(32).collect(), namespace.into(), manifest, data,
        ).map_err(|e| malformed(e.to_string()))
    }

    pub(super) fn check_import_blob(&self, namespace: &str, manifest: &BlobManifest) -> Result<()> {
        manifest
            .validate()
            .map_err(|error| malformed(error.to_string()))?;
        let account = self.account.id();
        let key = self
            .account
            .epoch_keys()
            .get(account, namespace, manifest.epoch)
            .ok_or_else(|| malformed("the import blob needs a destination epoch key"))?;
        let library = account.projection_id();
        let mut verifier = BlobVerifier::default();
        for (index, chunk) in manifest.chunks.iter().enumerate() {
            let BlobRead::Available(ciphertext) = self
                .source
                .read_blob(&chunk.path)
                .map_err(|error| crate::v05::Failure::Unavailable(error.0))?
            else {
                return Err(crate::v05::Failure::Unavailable(
                    "store the destination's encrypted chunks before publishing the blob".into(),
                ));
            };
            let plaintext = zeroize::Zeroizing::new(
                crate::blobs::open_chunk(
                    key.expose(),
                    library,
                    namespace,
                    manifest,
                    index,
                    &ciphertext,
                )
                .map_err(|error| malformed(error.to_string()))?,
            );
            verifier.update(&plaintext);
        }
        verifier
            .finish(&manifest.descriptor)
            .map_err(|error| malformed(error.to_string()))
    }

    /// What an earlier key of this device wrote and the library never took ([`UnsentChanges`]). Only after a pass in
    /// which a home gave everything it holds: a record that only didn't arrive yet looks the same. `apart_files`: the
    /// paths of the file chunks held in the folder the records of `of.apart` are from.
    pub fn unsent_changes(&mut self, of: Unsent<'_>, apart_files: &BTreeSet<String>) -> Result<UnsentChanges> {
        self.check_ready()?;
        // Also where the app stopped after such a write and before it saved.
        let again = self.account.written_again(of, &|path| self.exchange.at_a_home(path))?;
        self.note_picked(again);
        let mut found = self.account.unsent_changes(of, &|_, manifest| {
            for chunk in manifest.chunks.iter().filter(|chunk| !apart_files.contains(&chunk.path)) {
                let read = self.source.read_blob(&chunk.path);
                if !matches!(read.map_err(|e| crate::v05::Failure::Unavailable(e.0))?, BlobRead::Available(_)) {
                    return Ok(Some(refusal("fileMissing", chunk.path.clone())));
                }
            }
            Ok(None)
        }, &|path| self.exchange.at_a_home(path))?;
        if self.exchange.a_home_answered() {
            found.waiting = self.account.waits_on_let_in(of, &|path| self.exchange.at_a_home(path));
        }
        let holds = self.held_back();
        for change in &mut found.changes {
            let one = |held: &HeldBack| held.namespace == change.namespace && held.waits_for.iter().any(|(_, id)| *id == change.id);
            change.holds_back = holds.iter().any(one);
        }
        Ok(found)
    }

    /// Write again the oldest of `picked` that is left and still fits. Only when the person asks: `picked` has the ID
    /// of each change they picked, with the mark of what they were shown it goes over
    /// ([`crate::v05::account::NewerWrite::mark`]). Call it again after each, with the new ID noted, until there is no next. The chunks of a picked file from another folder
    /// are copied to this one first.
    pub fn begin_unsent(
        &self,
        of: Unsent<'_>,
        picked: &BTreeMap<String, Option<String>>,
        seed: [u8; 32],
    ) -> Result<UnsentStep> {
        self.check_ready()?;
        let whole = |namespace: &str, manifest: &BlobManifest| match self.check_import_blob(namespace, manifest) {
            Ok(()) => Ok(None),
            Err(crate::v05::Failure::Unavailable(why) | crate::v05::Failure::Malformed(why)) => {
                Ok(Some(refusal("fileMissing", why)))
            }
            Err(other) => Err(other),
        };
        self.account.begin_unsent(of, &whole, &|path| self.exchange.at_a_home(path), picked, seed)
    }

    /// Which of `picked` [`Self::begin_unsent`] passes over as things stand, and why. Asked after the last one was written.
    pub fn unsent_refused(
        &self,
        of: Unsent<'_>,
        picked: &BTreeMap<String, Option<String>>,
    ) -> Result<Vec<(String, crate::v05::account::UnsentRefusal)>> {
        // What is prepared on the way is dropped here, unsigned.
        Ok(self.begin_unsent(of, picked, [0; 32])?.refused)
    }

    /// The signed manifest, through the same current grant check as every namespace query.
    pub fn blob_manifest(&self, namespace: &str, digest: &str) -> Result<Outcome<BlobManifest>> {
        match self.query(namespace, "blob", json!({"digest": digest}))? {
            Outcome::Success { value, .. } => {
                // A domain query answers `{"value": …}`; the common ones may answer bare.
                let value = value.get("value").cloned().unwrap_or(value);
                if value["manifest"].is_null() {
                    return Ok(Outcome::failure(denial(
                        "unavailable".into(),
                        "Blob manifest is missing".into(),
                    )));
                }
                let m: BlobManifest = crate::v05::encoding::from_signed(&value["manifest"])
                    .map_err(|e| malformed(e.to_string()))?;
                m.validate().map_err(|e| malformed(e.to_string()))?;
                Ok(Outcome::success(m))
            }
            Outcome::Failure { reason, detail, .. } => Ok(Outcome::failure(denial(reason, detail))),
        }
    }

    /// Authenticate one chunk the host fetched, against the current grant and the epoch key of
    /// the manifest's epoch: the content address, the AEAD tag and the chunk's plaintext
    /// identity (0.3 §7.2).
    pub fn open_blob_chunk(
        &self,
        namespace: &str,
        digest: &str,
        index: usize,
        ciphertext: &[u8],
    ) -> Result<Outcome<Vec<u8>>> {
        let manifest = match self.blob_manifest(namespace, digest)? {
            Outcome::Success { value, .. } => value,
            Outcome::Failure { reason, detail, .. } => {
                return Ok(Outcome::failure(denial(reason, detail)))
            }
        };
        let account = self.account.id().clone();
        let Some(key) = self
            .account
            .epoch_keys()
            .get(&account, namespace, manifest.epoch)
        else {
            return Ok(Outcome::failure(denial(
                "notReadable".into(),
                "Historical blob key is unavailable".into(),
            )));
        };
        let bytes = crate::blobs::open_chunk(
            key.expose(),
            &account.as_str().chars().take(32).collect::<String>(),
            namespace,
            &manifest,
            index,
            ciphertext,
        )
        .map_err(|e| malformed(e.to_string()))?;
        Ok(Outcome::success(bytes))
    }

    /// Seal one chunk of a published file again from its plaintext, for a device that has the
    /// content but not (all of) its chunks: `(path, ciphertext)` to store, exactly as the
    /// manifest names them. Bytes that are not that chunk are refused.
    pub fn reseal_blob_chunk(
        &self,
        namespace: &str,
        digest: &str,
        index: usize,
        plaintext: &[u8],
    ) -> Result<Outcome<(String, Vec<u8>)>> {
        let manifest = match self.blob_manifest(namespace, digest)? {
            Outcome::Success { value, .. } => value,
            Outcome::Failure { reason, detail, .. } => {
                return Ok(Outcome::failure(denial(reason, detail)))
            }
        };
        let account = self.account.id();
        let Some(key) = self
            .account
            .epoch_keys()
            .get(account, namespace, manifest.epoch)
        else {
            return Ok(Outcome::failure(denial(
                "notReadable".into(),
                "Historical blob key is unavailable".into(),
            )));
        };
        Ok(Outcome::success(
            crate::blobs::reseal_chunk(
                key.expose(),
                account.projection_id(),
                namespace,
                &manifest,
                index,
                plaintext,
            )
            .map_err(|e| malformed(e.to_string()))?,
        ))
    }

    /// Read and authenticate one chunk through the source: missing, inaccessible and invalid
    /// bytes stay distinct from available content, never an empty success.
    pub fn blob_chunk(&self, namespace: &str, digest: &str, index: usize) -> Result<BlobRead> {
        self.check_ready()?;
        let manifest = match self.blob_manifest(namespace, digest)? {
            Outcome::Success { value, .. } => value,
            Outcome::Failure { reason, detail, .. } => {
                return Ok(if reason == "unavailable" {
                    BlobRead::Missing
                } else {
                    BlobRead::Inaccessible(detail)
                })
            }
        };
        let chunk = manifest
            .chunks
            .get(index)
            .ok_or_else(|| malformed("invalid blob chunk index"))?;
        match self
            .source
            .read_blob(&chunk.path)
            .map_err(|e| crate::v05::Failure::Unavailable(e.0))?
        {
            BlobRead::Available(bytes) => {
                match self.open_blob_chunk(namespace, digest, index, &bytes) {
                    Ok(Outcome::Success { value, .. }) => Ok(BlobRead::Available(value)),
                    Ok(Outcome::Failure { detail, .. }) => Ok(BlobRead::Inaccessible(detail)),
                    Err(e) => Ok(BlobRead::Invalid(e.code())),
                }
            }
            other => Ok(other),
        }
    }

    /// Read the whole blob through the source, chunk by chunk, and mark it verified only when
    /// the complete descriptor (digest and size) matches. Returns the plaintext.
    pub fn read_blob(&self, namespace: &str, digest: &str) -> Result<BlobRead> {
        self.check_ready()?;
        let manifest = match self.blob_manifest(namespace, digest)? {
            Outcome::Success { value, .. } => value,
            Outcome::Failure { reason, detail, .. } => {
                return Ok(if reason == "unavailable" {
                    BlobRead::Missing
                } else {
                    BlobRead::Inaccessible(detail)
                })
            }
        };
        require(
            manifest.descriptor.size <= 1 << 30,
            "a blob read is bounded; stream it chunk by chunk",
        )?;
        let mut verifier = BlobVerifier::default();
        let mut out = Vec::new();
        for i in 0..manifest.chunks.len() {
            match self.blob_chunk(namespace, digest, i)? {
                BlobRead::Available(b) => {
                    verifier.update(&b);
                    out.extend_from_slice(&b);
                }
                other => return Ok(other),
            }
        }
        match verifier.finish(&manifest.descriptor) {
            Ok(()) => Ok(BlobRead::Available(out)),
            Err(e) => Ok(BlobRead::Invalid(e.to_string())),
        }
    }

    /// How much of the blob is held locally (chunk presence only).
    pub fn blob_availability(&self, namespace: &str, digest: &str) -> Result<BlobAvailability> {
        self.check_ready()?;
        let manifest = match self.blob_manifest(namespace, digest)? {
            Outcome::Success { value, .. } => value,
            Outcome::Failure { reason, detail, .. } => {
                return Ok(if reason == "unavailable" {
                    BlobAvailability::Missing
                } else {
                    BlobAvailability::Inaccessible(detail)
                })
            }
        };
        let mut present = 0;
        for c in &manifest.chunks {
            if matches!(
                self.source
                    .read_blob(&c.path)
                    .map_err(|e| crate::v05::Failure::Unavailable(e.0))?,
                BlobRead::Available(_)
            ) {
                present += 1;
            }
        }
        let total = manifest.chunks.len();
        Ok(match present {
            p if p == total => BlobAvailability::Complete,
            0 => BlobAvailability::Missing,
            p => BlobAvailability::Partial { present: p, total },
        })
    }

    /// The chunks nothing this device knows uses, each with the namespace, file and index that
    /// name it. Empty while any local read is incomplete.
    pub(super) fn unused_chunks(&self) -> BTreeMap<String, (String, String, usize)> {
        let (mut unused, mut kept) = (BTreeMap::new(), BTreeSet::new());
        if self.check_final_sync_reads().is_err() {
            return unused;
        }
        for ns in self.account.record_authority().namespaces() {
            if !super::in_scope(&self.options, ns) {
                continue;
            }
            let used = self.account.files_in_use(ns);
            for (digest, manifest) in self.account.published_files(ns) {
                let free = used.as_ref().is_some_and(|used| !used.contains(digest));
                for (index, chunk) in manifest.chunks.iter().enumerate() {
                    if free {
                        unused.insert(chunk.path.clone(), (ns.to_string(), digest.clone(), index));
                    } else {
                        kept.insert(chunk.path.clone());
                    }
                }
            }
        }
        unused.retain(|path, _| !kept.contains(path));
        unused
    }

    /// The chunks the host may delete now: the final answer, not a list to check further.
    ///
    /// Call it while holding the store's exclusive lock, after finishing any batch a crash left
    /// half written; `held` is every path the store lists under that lock. Delete the paths
    /// returned before letting the lock go. Nothing is read from the source, so the call cannot
    /// wait for that lock.
    ///
    /// The answer is empty when the store holds a record this engine has not loaded (another
    /// app wrote one) or lacks one it has: refresh, run another checking pass and ask again.
    pub fn removable_blob_chunks(&mut self, held: &[String], now_ms: i64) -> Result<Vec<String>> {
        self.check_ready()?;
        self.account.refuse_if_stopped()?;
        self.advance(now_ms)?;
        let counted = |path: &&String| match paths::classify(path) {
            Some(Kind::Op { namespace, .. }) => super::in_scope(&self.options, &namespace),
            Some(Kind::Authority(_)) => true,
            _ => false,
        };
        let stored: BTreeSet<&String> = held.iter().filter(counted).collect();
        let loaded: BTreeSet<&String> = self.ix.have.keys().filter(counted).collect();
        if stored != loaded {
            return Ok(Vec::new());
        }
        let confirmed = self.confirmed_chunks();
        let unused = self.unused_chunks();
        let held: BTreeSet<&String> = held.iter().collect();
        Ok(unused
            .into_keys()
            .filter(|path| confirmed.contains(path) && held.contains(path))
            .collect())
    }

    /// The chunk paths of every blob marked `required` that this device does not hold: what a
    /// device should fetch from a home once the manifest is admitted (0.3 §7.2). A file nothing
    /// uses any more is not fetched.
    pub fn required_blob_fetches(&self, namespace: &str) -> Result<Vec<String>> {
        self.check_ready()?;
        let mut missing = Vec::new();
        // Worked out only when a required file without a reference lacks a chunk.
        let mut in_use: Option<Option<BTreeSet<String>>> = None;
        let mut after: Option<String> = None;
        loop {
            let args = match &after {
                Some(a) => json!({"required": true, "limit": 1000, "after": a}),
                None => json!({"required": true, "limit": 1000}),
            };
            let page = match self.query(namespace, "blobs", args)? {
                Outcome::Success { value, .. } => value.get("value").cloned().unwrap_or(value),
                Outcome::Failure { .. } => return Ok(missing),
            };
            let items = page["blobs"].as_array().cloned().unwrap_or_default();
            for it in &items {
                let Some(d) = it["digest"].as_str() else {
                    continue;
                };
                if let Outcome::Success { value: m, .. } = self.blob_manifest(namespace, d)? {
                    let before = missing.len();
                    for c in &m.chunks {
                        if !matches!(
                            self.source
                                .read_blob(&c.path)
                                .map_err(|e| crate::v05::Failure::Unavailable(e.0))?,
                            BlobRead::Available(_)
                        ) {
                            missing.push(c.path.clone());
                        }
                    }
                    if missing.len() > before && it["references"] == 0 {
                        let used =
                            in_use.get_or_insert_with(|| self.account.files_in_use(namespace));
                        if used.as_ref().is_some_and(|used| !used.contains(d)) {
                            missing.truncate(before);
                        }
                    }
                }
            }
            match page["next"].as_str() {
                Some(n) if !items.is_empty() => after = Some(n.to_string()),
                _ => break,
            }
        }
        missing.sort();
        missing.dedup();
        Ok(missing)
    }
}
