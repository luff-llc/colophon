//! The 0.5 export surface, written once. `colophon-ffi` (UniFFI) and `colophon-wasm`
//! (wasm-bindgen) both compile this directory: the wasm crate includes it by `#[path]`, so the two
//! surfaces cannot drift. The only platform differences are the attributes switched by the
//! `native05` and `web05` features, the host callback type, and how an error is shown. The
//! contract is `docs/bindings-05.md`; the list of exported names is `surface-names.txt`.
//!
//! Everything that crosses is typed: records and C-like enums (`types.rs`), bytes as bytes. Only
//! open-ended protocol or domain content (terms, policy documents, record payloads, view and
//! query results) is UTF-8 JSON, as in 0.4. Objects stay in Rust; handles are opaque.
//!
//! What never crosses in either direction: seed bytes, epoch key bytes, a PRF output or a raw
//! ECDH result read back, a prepared action's state, a verified state supplied by the host.
//!
//! The 0.6 home stream (`stream.rs`), sessions (`sessions.rs`) and the now-playing machine
//! (`now_playing.rs`) are part of this surface. The
//! conformance surface lives in a separate, unpublished crate (`colophon-conformance`) that no
//! shipped artifact depends on.
#![allow(missing_docs, clippy::too_many_arguments)]

#[cfg(all(feature = "native05", feature = "web05"))]
compile_error!(
    "the `native05` (UniFFI) and `web05` (wasm-bindgen) features are two builds of one surface and \
     cannot be on together: build each crate with its own feature (`--all-features` is not \
     supported; use `--features native05` for colophon-ffi and the default for colophon-wasm)"
);

#[macro_use]
mod types;
mod action;
mod convert;
mod create;
mod device;
mod engine;
mod fault;
mod gateway;
mod join;
mod offer;
mod pairing;
mod session;
#[macro_use]
mod sessions;
mod now_playing;
mod stream;
mod tools;
mod verify;
mod websocket;

pub use action::AccountAction;
pub use create::{
    account_check_library_expiry, account_controller_json, account_default_policy,
    account_new_key_statement, account_proven_key_json, AccountCreation,
};
pub use device::{
    device_decisions, device_home_refusal, device_journey_step, device_pair_write,
    device_reason_info, device_reason_words, device_step,
};
pub use engine::{AccountBlobWriter, AccountEngine, AccountLiveWrite};
#[cfg(feature = "native05")]
pub use engine::{CloseAsideSessionHost, CombineSessionHost};
pub use fault::{AccountError, REFUSAL_REASONS};
pub use gateway::*;
pub use join::*;
pub use now_playing::*;
pub use offer::ChangeOffer;
pub use pairing::{AccountPairing, PairingFailureLimiter, PairingTransferKey};
pub use sessions::{
    session_clock_sample, session_default_policy, session_validate_policy, SessionAccountView,
    SessionEndpoint,
};
pub use stream::{stream_default_config, stream_redact_url, HomeStream};
pub use tools::*;
pub use types::*;
pub use verify::*;
pub use websocket::*;
#[cfg(feature = "web05")]
pub(crate) use {convert::authority_objects, session::target_of};

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The record source the host supplies: synchronous and read-only. It must not call back into
/// the engine that is reading it (that fails with `Reentered`). The engine reads only paths it
/// was told about by a listing or that it wrote itself. Content versions arrive with the
/// listing, in one batch, not through a callback per path.
#[cfg(feature = "native05")]
#[uniffi::export(callback_interface)]
pub trait HostSource: Send + Sync {
    /// The exact stored bytes at `path`. An error means the path cannot be read now; its
    /// message reaches the caller as `Host`. An `Unavailable` with code `storageSuspended`
    /// means the host's app is being suspended and nothing was read: the call fails with the same error, and the
    /// audit takes it for no damage.
    fn read(&self, path: String) -> Result<Vec<u8>, AccountError>;
    /// The exact stored bytes at each of `paths`, one answer per path in the same order: the engine names every path
    /// it reads next (an open's records, a refresh's new ones, an audit's batch) so the host can read them under one
    /// lock and one look at its storage. A path that cannot be read now answers with its `error`; an error for the
    /// whole call fails every path (`storageSuspended` as in `read`).
    fn read_many(&self, paths: Vec<String>) -> Result<Vec<HostRead>, AccountError>;
    /// A blob chunk's stored bytes: an empty vector means not held here (missing); an error
    /// means inaccessible.
    fn read_blob(&self, path: String) -> Result<Vec<u8>, AccountError>;
}
#[cfg(not(feature = "native05"))]
pub trait HostSource {
    fn read(&self, path: String) -> Result<Vec<u8>, AccountError>;
    fn read_many(&self, paths: Vec<String>) -> Result<Vec<HostRead>, AccountError>;
    fn read_blob(&self, path: String) -> Result<Vec<u8>, AccountError>;
}

/// The versions a listing carried, shared between the engine's source and its wrapper.
pub(crate) type Versions = Arc<Mutex<HashMap<String, String>>>;
/// The first failure a host callback reported during the current call.
pub(crate) type HostFault = Arc<Mutex<Option<AccountError>>>;

/// When the thread that holds an object's lock entered the host callback it is in now: 0 when it
/// is in none, else milliseconds since the first callback plus one. A waiter measures **one
/// callback**, not its own wait: a holder that keeps making progress through many short
/// callbacks is never refused.
pub(crate) type InCallback = Arc<AtomicU64>;

/// A monotonic millisecond clock, plus one. `wasm32-unknown-unknown` has no `Instant`, and has
/// no second thread either, so there the stamp is a constant and no timed wait exists.
#[cfg(not(target_arch = "wasm32"))]
fn clock_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    EPOCH
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
        + 1
}
#[cfg(target_arch = "wasm32")]
fn clock_ms() -> u64 {
    1
}

/// The engine's view of the host's source.
pub(crate) struct Source {
    host: Box<dyn HostSource>,
    versions: Versions,
    fault: HostFault,
    busy: InCallback,
}
/// Marks the engine as inside a host callback for as long as it lives.
struct InHost<'a>(&'a InCallback);
impl<'a> InHost<'a> {
    fn enter(b: &'a InCallback) -> Self {
        b.store(clock_ms(), Ordering::SeqCst);
        Self(b)
    }
}
impl Drop for InHost<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::SeqCst);
    }
}
impl Source {
    pub(crate) fn new(
        host: Box<dyn HostSource>,
        versions: Versions,
        fault: HostFault,
        busy: InCallback,
    ) -> Self {
        Self {
            host,
            versions,
            fault,
            busy,
        }
    }
    fn note(&self, e: &AccountError) {
        if let Ok(mut f) = self.fault.lock() {
            if f.is_none() {
                *f = Some(match e.is_storage_suspended() {
                    true => AccountError::storage_suspended(),
                    false => AccountError::host(e.detail_text()),
                });
            }
        }
    }
    /// The host's answers for `paths`, or its refusal of the whole call.
    #[allow(clippy::useless_conversion)] // a `Block` is a `Vec<u8>` in the web build
    fn answers(&self, paths: &[String]) -> Result<Vec<colophon_core::Result<Vec<u8>>>, AccountError> {
        let _in = InHost::enter(&self.busy);
        Ok(self
            .host
            .read_many(paths.to_vec())?
            .into_iter()
            .map(|a| match a.error {
                None => Ok(a.bytes.into()),
                Some(detail) => {
                    let e = AccountError::host(detail);
                    self.note(&e);
                    Err(colophon_core::Error(e.detail_text()))
                }
            })
            .collect())
    }
}
impl colophon_core::engine::RecordSource for Source {
    fn read(&self, path: &str) -> colophon_core::Result<Vec<u8>> {
        let _in = InHost::enter(&self.busy);
        self.host.read(path.to_string()).map_err(|e| {
            self.note(&e);
            colophon_core::Error(e.detail_text())
        })
    }
    fn read_unlisted(&self, path: &str) -> colophon_core::Result<Option<Vec<u8>>> {
        let _in = InHost::enter(&self.busy);
        match self.host.read(path.to_string()) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.is_storage_suspended() => {
                self.note(&e);
                Err(colophon_core::Error(e.detail_text()))
            }
            // A host doesn't say whether it isn't there or can't be read.
            Err(_) => Ok(None),
        }
    }
    fn read_many(&self, paths: &[String]) -> Vec<colophon_core::Result<Vec<u8>>> {
        self.answers(paths).unwrap_or_else(|e| {
            self.note(&e);
            paths.iter().map(|_| Err(colophon_core::Error(e.detail_text()))).collect()
        })
    }
    fn read_for_audit(
        &self,
        paths: &[String],
    ) -> Result<Vec<colophon_core::Result<Vec<u8>>>, colophon_core::engine::Suspended> {
        match self.answers(paths) {
            Err(e) if e.is_storage_suspended() => Err(colophon_core::engine::Suspended),
            Err(e) => {
                self.note(&e);
                Ok(paths.iter().map(|_| Err(colophon_core::Error(e.detail_text()))).collect())
            }
            Ok(answers) => Ok(answers),
        }
    }
    fn content_version(&self, path: &str) -> colophon_core::Result<Option<String>> {
        Ok(self
            .versions
            .lock()
            .ok()
            .and_then(|v| v.get(path).cloned())
            .filter(|v| !v.is_empty()))
    }
    fn read_blob(&self, path: &str) -> colophon_core::Result<colophon_core::blobs::BlobRead> {
        let _in = InHost::enter(&self.busy);
        match self.host.read_blob(path.to_string()) {
            Ok(b) if b.is_empty() => Ok(colophon_core::blobs::BlobRead::Missing),
            Ok(b) => Ok(colophon_core::blobs::BlobRead::Available(b)),
            Err(e) => {
                self.note(&e);
                Ok(colophon_core::blobs::BlobRead::Inaccessible(
                    e.detail_text(),
                ))
            }
        }
    }
}

static NEXT_THREAD: AtomicU64 = AtomicU64::new(1);
thread_local! {
    static THREAD: u64 = NEXT_THREAD.fetch_add(1, Ordering::Relaxed);
}

/// How long ONE host callback may run while another thread waits for its object before that
/// thread fails (milliseconds). A callback is synchronous and may be slow, so this only bites a
/// single callback that itself runs past the limit, typically one that waits for the thread that
/// is waiting: a deadlock the host wrote.
static CALLBACK_WAIT_MS: AtomicU64 = AtomicU64::new(30_000);
/// Test support: how long (ms) a call waits for an object whose holder is inside a host
/// callback. The default is 30,000.
#[doc(hidden)]
pub fn set_callback_wait_ms(ms: u64) {
    CALLBACK_WAIT_MS.store(ms, Ordering::SeqCst);
}

/// A lock that waits for calls from other threads (as 0.4's does) and fails with `Reentered`
/// when the thread that holds it asks again (a host callback calling into the object that is
/// calling it), and when the holder's current callback has itself run for longer than
/// [`set_callback_wait_ms`] while this call waited (a callback that waits for the thread that
/// waits). On `wasm32` there is no second thread and no timed wait.
pub(crate) struct Cell<T> {
    m: Mutex<T>,
    owner: AtomicU64,
    busy: Option<InCallback>,
}
pub(crate) struct Held<'a, T> {
    g: std::sync::MutexGuard<'a, T>,
    flag: &'a AtomicU64,
}
impl<T> std::ops::Deref for Held<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.g
    }
}
impl<T> std::ops::DerefMut for Held<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.g
    }
}
impl<T> Drop for Held<'_, T> {
    fn drop(&mut self) {
        self.flag.store(0, Ordering::Release);
    }
}
impl<T> Cell<T> {
    pub(crate) fn new(v: T) -> Self {
        Self {
            m: Mutex::new(v),
            owner: AtomicU64::new(0),
            busy: None,
        }
    }
    /// A cell whose holder is known to be inside a host callback while `busy` is set.
    pub(crate) fn watched(v: T, busy: InCallback) -> Self {
        Self {
            m: Mutex::new(v),
            owner: AtomicU64::new(0),
            busy: Some(busy),
        }
    }
    /// The lock if it is free now: a call from the thread that holds it is `Reentered`
    /// (`reentered`), and a call while another thread holds it is refused with `busy()` instead
    /// of waiting, so two calls never interleave and none is queued behind another.
    pub(crate) fn lock_now(
        &self,
        busy: impl FnOnce() -> AccountError,
    ) -> Result<Held<'_, T>, AccountError> {
        use std::sync::TryLockError;
        let me = THREAD.with(|t| *t);
        if self.owner.load(Ordering::Acquire) == me {
            return Err(AccountError::reentered());
        }
        let g = match self.m.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(_)) => {
                return Err(AccountError::internal(
                    "an earlier call panicked; discard this object and open a new one",
                ))
            }
            Err(TryLockError::WouldBlock) => return Err(busy()),
        };
        self.owner.store(me, Ordering::Release);
        Ok(Held {
            g,
            flag: &self.owner,
        })
    }
    pub(crate) fn lock(&self) -> Result<Held<'_, T>, AccountError> {
        use std::sync::TryLockError;
        let me = THREAD.with(|t| *t);
        if self.owner.load(Ordering::Acquire) == me {
            return Err(AccountError::reentered());
        }
        let poisoned = || {
            AccountError::internal(
                "an earlier call panicked; discard this object and open a new one",
            )
        };
        let g = match (&self.busy, self.m.try_lock()) {
            (_, Ok(g)) => g,
            (_, Err(TryLockError::Poisoned(_))) => return Err(poisoned()),
            (None, Err(TryLockError::WouldBlock)) => self.m.lock().map_err(|_| poisoned())?,
            #[cfg(target_arch = "wasm32")]
            (Some(_), Err(TryLockError::WouldBlock)) => self.m.lock().map_err(|_| poisoned())?,
            #[cfg(not(target_arch = "wasm32"))]
            (Some(busy), Err(TryLockError::WouldBlock)) => loop {
                std::thread::sleep(std::time::Duration::from_millis(1));
                match self.m.try_lock() {
                    Ok(g) => break g,
                    Err(TryLockError::Poisoned(_)) => return Err(poisoned()),
                    Err(TryLockError::WouldBlock) => {}
                }
                let since = busy.load(Ordering::SeqCst);
                if since != 0
                    && clock_ms().saturating_sub(since) >= CALLBACK_WAIT_MS.load(Ordering::Relaxed)
                {
                    return Err(AccountError::Reentered {
                        code: "reentered".into(),
                        detail: "one host callback of this object's holder has run longer than \
                                 the wait allows: a callback must not call the engine and must \
                                 not wait for a thread that does"
                            .into(),
                    });
                }
            },
        };
        self.owner.store(me, Ordering::Release);
        Ok(Held {
            g,
            flag: &self.owner,
        })
    }
}
/// Run a call so that no panic crosses the boundary. On a target without unwinding (wasm32) a
/// panic aborts the instance instead; the contract says so.
pub(crate) fn guard<T>(f: impl FnOnce() -> Result<T, AccountError>) -> Result<T, AccountError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => Err(AccountError::internal(
            "an internal error; the object may be unusable",
        )),
    }
}

fn modules() -> colophon_core::domain::ModuleRegistry {
    colophon_core::domain::ModuleRegistry::default()
        .with(&colophon_saved::ReadingSaved)
        .with(&colophon_listening::ListeningPodcasts)
        .with(&colophon_notes::Notes)
        .with(&colophon_books::ReadingBooks)
}
