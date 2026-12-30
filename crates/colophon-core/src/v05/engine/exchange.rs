//! Exchange with a home (§13, §14; 0.3 §8.4 incorporated by §11.8), as sans-IO values.
//!
//! The host runs the transport. The engine builds the next [`Request`] for a home
//! ([`Engine::exchange_next`]) and consumes the [`Response`] ([`Engine::exchange_answer`]); a
//! request is named by an opaque ticket the engine issued, so the host cannot hand back a
//! request the engine did not make. A pass goes in the order the spec asks: the head, the
//! authority history (pulled, then pushed), pending objects (pulled; ours submitted), the change
//! feed with the scoped cursor, blob chunks pushed before records, immutable records pulled and
//! pushed, live slots by conditional replacement, then the chunks of required blobs and, when the
//! host asked, whether the home holds the unused ones.
//!
//! **A home is untrusted.** Every object it serves goes to the account, which verifies it, and
//! to nothing else: an entry is taken only if the history verifier accepts it; a head only if
//! it verifies against the held history and the per-home marks (a head behind its home's mark is
//! `refused:rollback`; one with a different digest at a held seq is `refused:fork`); a record only
//! if its bytes hash to the digest the home listed *and* the account admits it; a live slot only
//! if `v05::live` makes it a head above its witness; a blob chunk only if its name is the
//! SHA-256 of its bytes. Cursors move only on verified progress: the authority cursor is the
//! account's own verified seq, never the home's claim; the pending and change cursors advance
//! only when the home's numbers are strictly increasing. What a home does that cannot be
//! followed is reported as a [`Fault`], never followed.
//!
//! **Credentials.** A home uses `Authorization: Colophon <call>` (§13.4, §14). The engine asks
//! for a call for requests that need one, including reads challenged by the home. The host uses
//! [`Engine::exchange_begin_call`] to prepare the call, signs it with its own keys, and passes it
//! to [`Engine::exchange_provide_call`].
use crate::blobs::BlobRead;
use super::offer::{HomeHolds, OfferEnd, RefusedChange};
use super::{paths, Engine, Have, RecordSource};
use crate::v05::account::intake::{receipt, Intake};
use crate::v05::account::{decides, Changes, HeldBack, HeldRecords, Identity, Incoming};
use crate::v05::calls::{home_record_writes, member_allows_home_write, HOME_WRITE};
use crate::v05::encoding::{canonical, encode_base64url};
use crate::v05::history::late::claims;
use crate::v05::history::{entry_format_version, parse_entry, Claim, Objects, Principal};
use crate::v05::live::{AtHome, ClockKey};
use crate::v05::readers::{self, Asks, Listed};
use crate::v05::records::{HeldRecord, OperationHeader};
use crate::v05::{malformed, require, Failure, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub mod only;

/// The most bytes of a response body the engine reads.
pub const MAX_BODY: usize = 128 * 1024 * 1024;
/// Change-feed pages read in one pass; the rest waits for the next pass (reported as `More`).
pub const MAX_CHANGE_PAGES: u32 = 64;
/// Change-feed entries read in one pass.
pub const MAX_CHANGE_ENTRIES: usize = 50_000;
/// Pending-feed pages read in one pass (§14 bounds a complete listing at 10,368 objects: 163
/// pages of 64); the rest waits for the next pass (reported as `More`).
pub const MAX_PENDING_PAGES: u32 = 163;
/// Pending-feed objects read in one pass.
pub const MAX_PENDING_ENTRIES: usize = MAX_PENDING_PAGES as usize * PAGE;
/// Record pulls queued in one pass (the rest waits for the next pass, reported as `More`).
pub const MAX_PULLS_PER_PASS: usize = MAX_CHANGE_ENTRIES;
/// Live-slot pulls queued in one pass.
pub const MAX_LIVE_PULLS_PER_PASS: usize = 16_384;
/// Digests of junk a home served that the engine remembers.
pub const MAX_JUNK: usize = 4_096;
/// Unused chunks one pass asks a home about (16 MiB of files): one signed request each.
pub const MAX_CHECKED_CHUNKS: usize = 256;
const MAX_CHANGE_CURSOR_BYTES: usize = 256;
/// Entries, objects or receipts per authority and pending page (§14).
pub const PAGE: usize = 64;

/// HTTP method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// GET.
    Get,
    /// POST.
    Post,
    /// PUT.
    Put,
}
/// A request for the host to send. Its `Debug` redacts the `Authorization` header.
#[derive(Clone)]
pub struct Request {
    /// The ticket to answer with.
    pub ticket: u64,
    /// The home whose pass it belongs to (answer it with this home).
    pub home: String,
    /// The method.
    pub method: Method,
    /// The full URL. It is at `home`'s base, except for a `GET …/head` of another home of the
    /// account (public, carrying no credential), fetched when `headQuorum` is above 1 because a
    /// call needs that many homes' fresh heads: the host sends it to the home its URL names.
    pub url: String,
    /// Headers, including `Authorization` when a request carries a call.
    pub headers: Vec<(String, String)>,
    /// The body (empty for a GET).
    pub body: Vec<u8>,
}
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                let shown = if k.eq_ignore_ascii_case("authorization") {
                    "<redacted>"
                } else {
                    v.as_str()
                };
                (k.as_str(), shown)
            })
            .collect();
        f.debug_struct("Request")
            .field("ticket", &self.ticket)
            .field("home", &self.home)
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &headers)
            .field("body", &self.body.len())
            .finish()
    }
}

/// What the host got back.
#[derive(Clone, Debug)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The headers.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

/// What the engine reports a home did that it did not follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The home's head is behind its mark, or its history stops before ours (`refused:rollback`).
    Rollback {
        /// The home.
        home: String,
    },
    /// The home's head names a different digest at a held seq (`refused:fork`).
    Fork {
        /// The home.
        home: String,
    },
    /// An object the home served did not verify; the code.
    BadObject {
        /// The home.
        home: String,
        /// The result code.
        code: String,
    },
    /// The home served another account's genesis in this account's slot.
    ForeignAccount {
        /// The home.
        home: String,
    },
    /// A page that moved nothing: the home is withholding, replaying or stuck, or it serves an entry this version
    /// can't read.
    NoProgress {
        /// The home.
        home: String,
        /// Which feed.
        feed: String,
        /// `newerFormat` when keys of this library signed the next entry of the history the home serves and this
        /// version refused it: an update may read it. `None` when the home gave nothing to go on.
        code: Option<String>,
    },
    /// A listed record's bytes do not hash to the digest the home listed, or a blob chunk's
    /// name is not the hash of its bytes.
    Mismatch {
        /// The home.
        home: String,
        /// The path.
        path: String,
    },
    /// The home refused what we sent.
    Refused {
        /// The home.
        home: String,
        /// What was refused.
        what: String,
        /// The code.
        code: String,
    },
    /// A home cannot yet read an authority upload; the verified local entry waits for another pass.
    AuthorityDeferred {
        /// The home that refused the upload.
        home: String,
        /// The warning for the person running the sync.
        detail: String,
    },
    /// An immutable path holds different bytes on the home (412): reported, never overwritten.
    Conflict {
        /// The home.
        home: String,
        /// The path.
        path: String,
    },
    /// A live replacement lost a race (412 on `If-Match`): the engine keeps its newer head and
    /// the host lists again.
    Race {
        /// The home.
        home: String,
        /// The path.
        path: String,
    },
    /// The home wants a call (401/403).
    Unauthorized {
        /// The home.
        home: String,
        /// `colophon.home.read` or `colophon.home.write`.
        purpose: String,
        /// The audience: the home's base.
        audience: String,
    },
    /// A non-primary home sent us to the primary (421).
    Redirect {
        /// The home.
        home: String,
        /// The primary's endpoints, as sent.
        endpoints: Vec<String>,
    },
    /// The home's answer was not in the shape §14 gives.
    Malformed {
        /// The home.
        home: String,
        /// What.
        why: String,
    },
    /// The home's cursor was no longer honoured (410): the engine lists again.
    CursorReset {
        /// The home.
        home: String,
    },
    /// A feed has more than this pass reads: the rest is for the next pass.
    More {
        /// The home.
        home: String,
        /// Which feed.
        feed: String,
    },
    /// The home's head names an entry it does not serve (§13.3): it is ahead of what it gives.
    HeadAhead {
        /// The home.
        home: String,
    },
    /// Another status the engine does not follow.
    Status {
        /// The home.
        home: String,
        /// The status.
        status: u16,
    },
}

/// What one answer produced.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// Bytes for the host to store, verified: `(path, bytes)`.
    pub store: Vec<(String, Vec<u8>)>,
    /// What the account changed.
    pub changes: Changes,
    /// Faults of the home, never followed.
    pub faults: Vec<Fault>,
}

/// The next step of a pass.
#[derive(Clone, Debug)]
pub enum Step {
    /// Send this and answer it.
    Request(Request),
    /// A request is outstanding: answer it first.
    Waiting,
    /// The next request needs a fresh `Authorization: Colophon` call (§12.4: a call is never
    /// reused). Build one for exactly this and give it to [`Engine::exchange_provide_call`].
    NeedCall(CallNeed),
    /// The pass is complete.
    Done,
}

/// What one request needs a call for: everything the host signs. The request is built by the
/// engine and is already fixed when it asks, so a call made from these fields is exactly the
/// call the home checks (§14): audience `audience`, purpose `purpose`, and `args` exactly
/// [`crate::v05::calls::home_call_args`]`(method, path, body_sha256)`.
/// [`Engine::exchange_begin_call`] builds it. A call given for this ticket cannot be attached
/// to another request, home or purpose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallNeed {
    /// The ticket the call is bound to.
    pub ticket: u64,
    /// The home.
    pub home: String,
    /// The audience: the home's base.
    pub audience: String,
    /// `colophon.home.read` or `colophon.home.write`.
    pub purpose: String,
    /// The request's method.
    pub method: Method,
    /// The request's URL: `audience` followed by `path`.
    pub url: String,
    /// The path and query relative to the home's base, exactly as the request will send it.
    pub path: String,
    /// The lowercase hex SHA-256 of the request's body (of the empty string when none).
    pub body_sha256: String,
}
impl Method {
    /// The method's name, upper case.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tag {
    Head,
    RefreshHead,
    /// The head once the home refused an entry as too late: what that head stops at is what it refused.
    HeadAfterLate,
    /// The head of another home of the account (`peer`, at its `base`): a call needs fresh heads
    /// from `headQuorum` homes (§12.3 step 4), fetched before anything that needs a call.
    PeerHead {
        peer: String,
        base: String,
    },
    PullAuthority,
    /// The home's side of a split: its entries from one both sides hold ([`Split`]).
    PullSplit,
    PushAuthority {
        last: u64,
    },
    PullPending,
    PushPending {
        digests: Vec<String>,
        /// SHA-256 hex of the receipts among them (remembered as sent to this home).
        receipts: Vec<String>,
    },
    Changes,
    /// Who follows the library, as this home noted it (`crate::v05::readers`).
    Readers,
    PullRecord {
        path: String,
        sha: String,
    },
    /// `POST /records/batch` for these `(path, listed SHA-256)`, in the body's order.
    PullBatch {
        items: Vec<(String, String)>,
    },
    PutRecord {
        path: String,
        sha: String,
    },
    PutBlob {
        path: String,
    },
    PullBlob {
        path: String,
    },
    /// Whether the home holds this chunk, which nothing here uses.
    CheckBlob {
        path: String,
    },
    PullLive {
        path: String,
        sha: String,
    },
    PutLive {
        path: String,
        sha: String,
        generation: u64,
    },
    GenesisCheck {
        sha: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Head,
    PullAuthority,
    PushAuthority,
    Pending,
    Changes,
    Readers,
    PushBlobs,
    Records,
    Live,
    LivePush,
    PullBlobs,
    Done,
}

/// How often a home is asked who follows the library.
const READERS_EVERY_MS: i64 = 600_000;
/// How soon it is asked again while its list lacks a member let in lately. Each time doubles it.
const READERS_AGAIN_MS: i64 = 60_000;

type Queued = (Tag, Method, String, Vec<u8>, Vec<(String, String)>);

/// What the engine keeps per home.
#[derive(Debug)]
struct Home {
    phase: Phase,
    queue: VecDeque<Queued>,
    /// Start of the current head fetch, measured on the exchange clock.
    heads_requested_ms: i64,
    /// Try one refresh for a queued call, even if fetching the heads was slow itself.
    refreshed_for_call: bool,
    /// The home's own pending cursor (0 to start).
    pending_after: u64,
    /// The change feed's opaque cursor, bound to the namespace scope.
    changes_cursor: Option<String>,
    // Restart these feeds at their next phase boundary after an intake dependency changes.
    retry_changes: bool,
    retry_pending: bool,
    /// What the home holds: path to SHA-256 hex.
    remote: BTreeMap<String, String>,
    /// Blob chunks the home answered it does not hold, when last asked.
    lacks: BTreeSet<String>,
    /// The highest seq the home is known to hold verified.
    acked: u64,
    advertised_version: Option<String>,
    deferred_authority: Option<DeferredAuthority>,
    authority_refused: bool,
    /// The home took another history of the library in this pass (409). What stands isn't known here until the
    /// next, so nothing citing an entry the home has not acknowledged goes before that.
    authority_conflict: bool,
    /// Whether this pass asked for the history though the home's head covers nothing new.
    asked_past_head: bool,
    /// The home said it is busy (429, or 503 with `Retry-After`): not before this time (the
    /// engine's clock, ms), jittered. Kept across passes; [`Engine::exchange_retry_at`] hands it
    /// to the host, which schedules the next pass with this home for then.
    busy_until: Option<i64>,
    /// The request being answered.
    inflight: Option<(u64, Tag)>,
    /// Cursor resets this pass.
    stalls: u8,
    /// A foreign library, a rollback or a refusal: the rest of the pass is skipped.
    halted: bool,
    /// Learned from a challenge: reads from this home need a call each.
    require_read: bool,
    /// A request waiting for its call, and the call given for it.
    awaiting: Option<(u64, Queued)>,
    provided: Option<(u64, String)>,
    /// This pass's head, when it names an entry the account does not hold yet: judged again once
    /// the authority pull is complete (§13.3: the history is fetched further if needed).
    ahead: Option<Vec<u8>>,
    /// This pass's look at the side of a split the home holds.
    split: Option<Split>,
    /// The seq and digest of the history entry this pass's latest head covers, when the account accepted it.
    accepted_head: Option<(u64, String)>,
    /// Up to where the head kept beside the files says that this home has the history, as read or written in this pass.
    kept_seq: u64,
    /// The request in flight, and whether it carried a call (for the 401 retry).
    last_item: Option<Queued>,
    carried_call: bool,
    /// This pass's change-feed bounds.
    pass_pages: u32,
    pass_entries: usize,
    pass_seen: BTreeSet<(String, String)>,
    seen_cursors: BTreeSet<String>,
    /// This pass's pending-feed bounds, and the objects waiting for their merge.
    pend_pages: u32,
    pend_entries: usize,
    /// Receipts (by SHA-256 hex) already submitted to this home.
    sent_receipts: BTreeSet<String>,
    /// Records by others that this device sends the home because its own are measured from them. Nobody sent those as a
    /// change, so they don't count as sent ([`State::at_a_home`]).
    built_on: BTreeSet<String>,
    /// Writers of whose records without effect the home takes no more until then ([`AccountEngine::spares`]).
    full: BTreeMap<String, i64>,
    /// While there is one, only the records it lists go to this home. Never saved.
    only: Option<only::Only>,
    /// Faults found while planning, reported with the next answer.
    notes: Vec<Fault>,
    genesis_asked: BTreeSet<String>,
    /// Digests of same-body genesis envelopes the home lists; one body is one object.
    twins: BTreeSet<String>,
    /// Digests of bytes this home served that were no record (bounded).
    junk: BTreeSet<String>,
    /// Slot values this home served this pass, verified: path to `(generation, sha)`.
    verified_live: BTreeMap<String, (u64, String)>,
    /// Per slot, the highest generation this home is known to have held.
    home_live: BTreeMap<String, u64>,
    /// Pulled records waiting to be judged in one batch.
    pulled: Vec<(String, Vec<u8>)>,
    /// Whether the home serves batch reads: unknown until one is answered; `Some(false)` for the
    /// rest of the session once it answered one with a 4xx other than 429 (a 0.5 home answers
    /// 405 or 404).
    batch: Option<bool>,
    /// The host asked that the next pass check the unused chunks.
    check_unused: bool,
    /// Unused chunks this home said, in its latest pass, that it holds. Never saved.
    confirmed: BTreeSet<String>,
    /// Something went wrong since the latest pass began: `confirmed` counts for nothing.
    faulted: bool,
    /// A batch failed for a reason that may pass (5xx, a malformed answer): the rest of this pass reads singly.
    batch_off_pass: bool,
    /// The home said in [`readers::HEADER`] that it keeps readers: it is told what this app reads.
    keeps_readers: bool,
    /// What it said there that it reads: 0 for a home that answered without it, none before it answered.
    reads: Option<u32>,
    /// Its list, and when it was last asked for.
    readers: Option<Listed>,
    readers_asked_ms: Option<i64>,
    /// How often it was asked again since for a member its list lacks.
    readers_again: u32,
    /// Whose records it listed as new in this pass: they have called, whatever its last list said.
    wrote: BTreeSet<String>,
    /// When it was last asked for that alone.
    readers_wrote_ms: Option<i64>,
    /// When it gave that list, by this engine's clock.
    readers_at_ms: Option<i64>,
    /// Where this engine got no further though the home has more.
    cannot_follow: Option<Stopped>,
}
impl Home {
    /// The time it asked to be left alone until, while that is ahead. One further ahead than any
    /// home can ask for is from before a clock correction, and counts no more.
    fn busy_at(&self, now: i64) -> Option<i64> {
        self.busy_until
            .filter(|at| (1..=BUSY_LONGEST_MS).contains(&at.saturating_sub(now)))
    }
}
impl Default for Home {
    fn default() -> Self {
        Self {
            phase: Phase::Head,
            queue: VecDeque::new(),
            heads_requested_ms: 0,
            refreshed_for_call: false,
            pending_after: 0,
            changes_cursor: None,
            retry_changes: false,
            retry_pending: false,
            remote: BTreeMap::new(),
            lacks: BTreeSet::new(),
            acked: 0,
            advertised_version: None,
            deferred_authority: None,
            authority_refused: false,
            authority_conflict: false,
            asked_past_head: false,
            busy_until: None,
            inflight: None,
            stalls: 0,
            halted: false,
            require_read: false,
            awaiting: None,
            provided: None,
            ahead: None,
            split: None,
            accepted_head: None,
            kept_seq: 0,
            last_item: None,
            carried_call: false,
            pass_pages: 0,
            pass_entries: 0,
            pass_seen: BTreeSet::new(),
            seen_cursors: BTreeSet::new(),
            pend_pages: 0,
            pend_entries: 0,
            sent_receipts: BTreeSet::new(),
            built_on: BTreeSet::new(),
            full: BTreeMap::new(),
            only: None,
            notes: Vec::new(),
            genesis_asked: BTreeSet::new(),
            twins: BTreeSet::new(),
            junk: BTreeSet::new(),
            verified_live: BTreeMap::new(),
            home_live: BTreeMap::new(),
            pulled: Vec::new(),
            batch: None,
            batch_off_pass: false,
            check_unused: false,
            confirmed: BTreeSet::new(),
            faulted: false,
            keeps_readers: false,
            reads: None,
            readers: None,
            readers_asked_ms: None,
            readers_again: 0,
            wrote: BTreeSet::new(),
            readers_wrote_ms: None,
            readers_at_ms: None,
            cannot_follow: None,
        }
    }
}

/// Two devices changed the library on one tip, and the home's head stands on the other entry than ours.
/// Its entries are read from the last one both hold and judged together with the head, which decides.
#[derive(Debug)]
struct Split {
    /// The home's head, as served.
    head: Vec<u8>,
    /// The entries are read from after this seq.
    after: u64,
    /// The home's entries after it, in order.
    entries: Vec<Vec<u8>>,
}
/// The most entries read of a home's side of a split.
const MAX_SPLIT_ENTRIES: usize = 4_096;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct DeferredAuthority {
    seq: u64,
    digest: String,
    refused_at: i64,
    retry_at: i64,
    delay_seconds: i64,
    required_version: Option<String>,
}

impl DeferredAuthority {
    fn waiting(&self, now: i64) -> bool {
        // A clock correction makes the saved deadline incomparable to the current clock.
        now >= self.refused_at && now < self.retry_at
    }
}

/// The part of a home's memory a checkpoint keeps: the cursors and the remembered remote set
/// (0.3 §8.4: "persist the cursor and the remembered remote set"). A cursor the home no longer
/// honours is answered 410 and the engine lists again from the start.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SavedHome {
    /// The home's pending cursor.
    pub pending_after: u64,
    /// The change feed's cursor, bound to the checkpoint's namespace scope.
    pub changes_cursor: Option<String>,
    /// What the home held: path to SHA-256 hex.
    pub remote: BTreeMap<String, String>,
    /// The highest seq the home acknowledged.
    pub acked: u64,
    /// Per live slot, the highest generation the home is known to have held.
    #[serde(default)]
    pub home_live: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    advertised_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deferred_authority: Option<DeferredAuthority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cannot_follow: Option<Stopped>,
    /// Kept so that an app opened without its home still knows whom a change would leave behind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    readers: Option<Listed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    readers_at_ms: Option<i64>,
    /// What the home said it reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reads: Option<u32>,
    /// Records by others that this device sends it because its own are measured from them.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    built_on: BTreeSet<String>,
}

impl State {
    /// Keep entries to send to the home that records them.
    pub(super) fn wait_for_recording(&mut self, entries: Vec<(u64, Vec<u8>)>) {
        self.unrecorded = entries.into();
    }
    pub(crate) fn export(&self) -> BTreeMap<String, SavedHome> {
        self.homes
            .iter()
            .map(|(k, h)| {
                (
                    k.clone(),
                    SavedHome {
                        pending_after: if h.retry_pending { 0 } else { h.pending_after },
                        changes_cursor: if h.retry_changes {
                            None
                        } else {
                            h.changes_cursor.clone()
                        },
                        remote: if h.retry_changes {
                            BTreeMap::new()
                        } else {
                            h.remote.clone()
                        },
                        acked: h.acked,
                        home_live: h.home_live.clone(),
                        advertised_version: h.advertised_version.clone(),
                        deferred_authority: h.deferred_authority.clone(),
                        cannot_follow: h.cannot_follow,
                        readers: h.readers.clone(),
                        readers_at_ms: h.readers_at_ms,
                        reads: h.reads,
                        built_on: h.built_on.clone(),
                    },
                )
            })
            .collect()
    }
    pub(super) fn has_skipped_intake(&self) -> bool {
        self.intake_skipped
    }
    /// What this app says of itself to `home` ([`readers::HEADER`]), once that home said it listens.
    pub(super) fn says_to(&self, home: &str) -> Option<String> {
        let listens = self.homes.get(home)?.reads.is_some_and(|reads| reads > 0);
        listens.then(|| readers::header_value(&self.app.0, &self.app.1))
    }
    /// The highest seq `home` is known to hold of the verified history (0 when unknown).
    pub(crate) fn acked(&self, home: &str) -> u64 {
        self.homes.get(home).map_or(0, |h| h.acked)
    }
    pub(crate) fn import(&mut self, saved: BTreeMap<String, SavedHome>, verified_seq: u64) {
        for (k, h) in saved.into_iter().take(16) {
            let e = self.homes.entry(k).or_default();
            e.pending_after = h.pending_after;
            e.changes_cursor = h
                .changes_cursor
                .filter(|c| c.len() <= MAX_CHANGE_CURSOR_BYTES);
            e.remote = h.remote.into_iter().take(super::MAX_LISTING).collect();
            e.acked = h.acked.min(verified_seq);
            e.home_live = h.home_live.into_iter().take(super::MAX_LISTING).collect();
            e.advertised_version = h.advertised_version;
            e.deferred_authority = h.deferred_authority;
            e.cannot_follow = h.cannot_follow;
            e.readers = h.readers;
            e.readers_at_ms = h.readers_at_ms;
            e.reads = h.reads;
            e.built_on = h.built_on.into_iter().take(super::MAX_LISTING).collect();
        }
    }
}

/// Untrusted recordings for one disputed sequence. The ordinary history
/// verifier checks each candidate against its own predecessor.
#[derive(Default, Debug)]
struct Recordings {
    seq: u64,
    bodies: BTreeMap<String, Vec<u8>>,
}

/// The engine's exchange memory.
#[derive(Default, Debug)]
pub struct State {
    homes: BTreeMap<String, Home>,
    next_ticket: u64,
    /// The history it was last settled under which records' clocks count; none when a home listed more since.
    counted_at: Option<u64>,
    /// Paths of records an earlier key of this device left, which the person picked to be written again.
    pub(super) picked: BTreeSet<String>,
    /// The earlier keys of this device, once the host said which they are ([`Engine::keep_unsent_of`]). Never saved.
    earlier_keys: Option<BTreeSet<String>>,
    intake_skipped: bool,
    recordings: Recordings,
    /// Entries signed here that count once the home has recorded them, the next one first, by
    /// their seq. Local memory only: nothing holds them if the program ends before that.
    unrecorded: VecDeque<(u64, Vec<u8>)>,
    /// Homes that have receipted an object: object digest to home IDs. Local memory only.
    receipted: BTreeMap<String, BTreeSet<String>>,
    /// The app this engine runs in, as homes are told it: its name and version.
    app: (String, String),
    /// The other keys this program holds here ([`Engine::set_own_keys`]).
    own_keys: BTreeSet<String>,
    /// No other program opens this copy of the library ([`Engine::set_only_program`]).
    only_program: bool,
}

/// A home's part of [`CannotFollow`]: the entry held, and the first and last pass that ended there.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stopped {
    held: u64,
    since_ms: i64,
    last_ms: i64,
    /// The home served an entry there that this version can't read, signed by the library's keys.
    #[serde(default)]
    unreadable: bool,
    /// A pass of this engine ended there, rather than one of the engine that saved this.
    #[serde(skip)]
    seen: bool,
}

/// How a pull of a home's history ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pull {
    /// With all the home has.
    Reached,
    /// Short of that, for a reason that says nothing about this version.
    Stalled,
    /// At an entry this version can't read, which keys of the library signed.
    Unreadable,
}

/// This engine got no further than the entry it holds: a home has more, and this version is too old for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CannotFollow {
    /// The home.
    pub home: String,
    /// The last entry it holds.
    pub held: u64,
    /// Since when, on the engine's clock.
    pub since_ms: i64,
}
impl State {
    /// Whether a home is known to have the file at `path`, from whoever wrote it.
    pub(super) fn at_a_home(&self, path: &str) -> bool {
        !self.homes.values().any(|h| h.built_on.contains(path)) && self.homes.values().any(|h| h.remote.contains_key(path))
    }
    /// Whether a home ever said what it holds.
    pub(super) fn a_home_answered(&self) -> bool {
        self.homes.values().any(|h| h.changes_cursor.is_some())
    }
}

/// The section of the record at `path`, and where it stands in the order of clocks.
fn clock_key(path: &str) -> Option<(String, ClockKey)> {
    match paths::classify(path)? {
        paths::Kind::Op { author, namespace, clock, id } => Some((namespace, (clock, author, id))),
        _ => None,
    }
}

/// The operation ID of the record at `path`.
fn id_of(path: &str) -> Option<String> {
    clock_key(path).map(|(_, (_, _, id))| id)
}

/// The path of the record that stands there.
fn clock_path(ns: &str, (clock, author, id): &ClockKey) -> String {
    format!("ops/{author}/{ns}/{clock:012}-{id}.json")
}

/// Whether a home may still record this entry: at most 300 s after it was issued.
fn recordable(entry: &[u8], now_ms: i64) -> bool {
    parse_entry(entry).is_ok_and(|e| now_ms <= e.issued.saturating_add(300_000))
}

/// The history entry a home's head says it covers, not verified here.
fn claimed_head(head: &[u8]) -> Option<(u64, String)> {
    let v = serde_json::from_slice::<Value>(head).ok()?;
    let body = crate::v05::encoding::decode_base64(v.get("body")?.as_str()?, 4_096).ok()?;
    let body = serde_json::from_slice::<Value>(&body).ok()?;
    let authority = &body["authority"];
    Some((
        authority["seq"].as_u64()?,
        authority["digest"].as_str()?.to_owned(),
    ))
}

fn is_public(tag: &Tag) -> bool {
    matches!(
        tag,
        Tag::Head
            | Tag::RefreshHead
            | Tag::HeadAfterLate
            | Tag::PeerHead { .. }
            | Tag::PushAuthority { .. }
            | Tag::PushPending { .. }
    )
}
fn purpose_of(method: Method) -> String {
    crate::v05::calls::home_call_purpose(method.as_str()).into()
}
fn base_of(endpoint: &str) -> String {
    endpoint.trim_end_matches('/').to_string()
}
fn q(v: &str) -> String {
    v.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn body_json(r: &Response) -> std::result::Result<Value, String> {
    if r.body.len() > MAX_BODY {
        return Err("the body exceeds its bound".into());
    }
    crate::v05::encoding::strict_parse(&r.body).map_err(|e| e.code())
}
fn envelopes(v: &Value, max: usize) -> std::result::Result<Vec<Vec<u8>>, String> {
    if v.is_null() {
        return Ok(Vec::new());
    }
    let list = v.as_array().ok_or("not an array")?;
    if list.len() > max {
        return Err("too many objects in a page".into());
    }
    list.iter()
        .map(|e| canonical(e).map_err(|x| x.code()))
        .collect()
}
fn json_post() -> Vec<(String, String)> {
    vec![("Content-Type".into(), "application/json".into())]
}

impl<S: RecordSource> Engine<S> {
    /// The homes this account names and their endpoints, as the verified state has them.
    pub fn exchange_homes(&self) -> Vec<crate::v05::account::HomeInfo> {
        self.account.authority_exchange_homes()
    }

    /// Give the engine the call the host built for the request `NeedCall` named. It is bound to
    /// that ticket, consumed by it, and attached to nothing else (§12.4: calls are not reused).
    pub fn exchange_provide_call(&mut self, home: &str, ticket: u64, call: &[u8]) -> Result<()> {
        // A call is not attached to anything once the account is stopped (§1 "A stop").
        self.account.refuse_call_if_stopped()?;
        require(call.len() <= 16_384, "a call is small")?;
        let h = self.home_mut(home);
        require(
            h.awaiting.as_ref().is_some_and(|(t, _)| *t == ticket),
            "no request of this home is waiting for a call under this ticket",
        )?;
        h.provided = Some((ticket, encode_base64url(call)));
        Ok(())
    }

    /// Prepare the call for the request a `NeedCall` named (`ticket`), signed by this session's
    /// own `key`: everything in it is read from the request the engine built (audience, purpose,
    /// method, path and body digest), so it cannot be bound to anything else. The host signs its
    /// one step, gets the envelope from [`Engine::finish_write`] (`artifact`; the signer's own
    /// judgement by the home's rule) and gives it to [`Engine::exchange_provide_call`].
    pub fn exchange_begin_call(
        &self,
        home: &str,
        ticket: u64,
        key: &[u8],
        request_id: [u8; 32],
    ) -> Result<crate::v05::account::PendingAction> {
        self.check_ready()?;
        self.account.refuse_call_if_stopped()?;
        let h = self
            .exchange
            .homes
            .get(home)
            .ok_or_else(|| malformed("no pass with this home"))?;
        let item = match &h.awaiting {
            Some((t, item)) if *t == ticket => item,
            _ => {
                return Err(malformed(
                    "no request of this home is waiting for a call under this ticket",
                ))
            }
        };
        let endpoint = self
            .account
            .homes()
            .into_iter()
            .find(|i| i.id == home)
            .and_then(|i| i.endpoints.first().map(|e| base_of(e)))
            .ok_or_else(|| malformed("the home names no endpoint"))?;
        let acked = h.acked;
        if matches!(item.0, Tag::PullBatch { .. }) {
            // Judged path by path as the home will (`check_home_batch_as_signer`).
            return self.account.begin_home_batch_call(
                key,
                &[],
                &endpoint,
                &item.3,
                (acked > 0).then_some(acked),
                request_id,
            );
        }
        let call = crate::v05::account::HomeCall {
            audience: endpoint,
            method: item.1.as_str().to_string(),
            path: item.2.clone(),
            body_sha256: super::hex(&super::sha(&item.3)),
            as_of: (acked > 0).then_some(acked),
        };
        self.account.begin_home_call(key, &call, request_id)
    }

    /// Prepare the call for a request the host makes itself, outside a pass, to the home at
    /// `audience` (its base URL): `method`, `path` (empty for the base itself) and exactly `body`,
    /// signed by this session's own `key`. The purpose is the one the home takes for that request,
    /// `asOf` an entry the home is known to hold, and [`Engine::finish_write`] judges the call by
    /// the home's own rule, so registering this key's own notice route needs no service grant.
    pub fn begin_home_call(
        &self,
        audience: &str,
        method: &str,
        path: &str,
        body: &[u8],
        key: &[u8],
        request_id: [u8; 32],
    ) -> Result<crate::v05::account::PendingAction> {
        self.check_ready()?;
        self.account.refuse_call_if_stopped()?;
        let audience = base_of(audience);
        let acked = self
            .account
            .homes()
            .into_iter()
            .find(|i| i.endpoints.iter().any(|e| base_of(e) == audience))
            .and_then(|i| self.exchange.homes.get(&i.id))
            .map_or(0, |h| h.acked);
        let call = crate::v05::account::HomeCall {
            audience,
            method: method.to_string(),
            path: path.to_string(),
            body_sha256: super::hex(&super::sha(body)),
            as_of: (acked > 0).then_some(acked),
        };
        self.account.begin_home_call(key, &call, request_id)
    }

    /// The next request of a pass with `home`, a request that needs its own call, whether one is
    /// outstanding, or that the pass is done. A pass is strictly ordered: authority before
    /// records before live state before blobs. After `Done` the next call starts a new pass.
    pub fn exchange_next(&mut self, home: &str) -> Result<Step> {
        self.check_ready()?;
        // A stopped reader runs no exchange pass (§1 "A stop"): it accepts no head and asks no call.
        self.account.refuse_call_if_stopped()?;
        let info = self
            .exchange_homes()
            .into_iter()
            .find(|h| h.id == home)
            .ok_or_else(|| malformed("not a home of this account"))?;
        let endpoint = info
            .endpoints
            .first()
            .map(|e| base_of(e))
            .ok_or_else(|| malformed("the home names no endpoint"))?;
        let now = self.account.now_ms();
        loop {
            let h = self.exchange.homes.entry(home.to_string()).or_default();
            if h.inflight.is_some() {
                return Ok(Step::Waiting);
            }
            // It asked for time, so it is asked nothing before then, whichever pass this is.
            if h.busy_at(now).is_some() {
                h.awaiting = None;
                h.provided = None;
                h.halted = true;
            }
            if let Some((ticket, item)) = h.awaiting.take() {
                if h.provided.as_ref().is_some_and(|(t, _)| *t == ticket) {
                    let (_, call) = h.provided.take().unwrap_or_default();
                    return Ok(Step::Request(self.make_request(
                        home,
                        &endpoint,
                        ticket,
                        item,
                        Some(call),
                    )));
                }
                let need = CallNeed {
                    ticket,
                    home: home.to_string(),
                    audience: endpoint.clone(),
                    purpose: crate::v05::calls::home_purposes(item.1.as_str(), &item.2)[0].into(),
                    method: item.1,
                    url: format!("{endpoint}{}", item.2),
                    path: item.2.clone(),
                    body_sha256: super::hex(&super::sha(&item.3)),
                };
                h.awaiting = Some((ticket, item));
                return Ok(Step::NeedCall(need));
            }
            if h.halted {
                h.queue.clear();
                h.phase = Phase::Done;
            }
            if let Some(item) = h.queue.pop_front() {
                // Batch reads and non-public writes always carry a call. Single reads can
                // start without one until challenged.
                let needs = matches!(item.0, Tag::PullBatch { .. })
                    || (!is_public(&item.0) && (item.1 != Method::Get || h.require_read));
                if needs
                    && !std::mem::take(&mut h.refreshed_for_call)
                    && !self.account.is_combined_frozen()
                    && self.account.now_ms().saturating_sub(h.heads_requested_ms)
                        >= (self.account.policy().head_max_age as i64) * 500
                {
                    // Leave the feeds and their queued work in place. Refresh before signing
                    // with time to spare for clock skew and for fetching the other heads.
                    h.queue.push_front(item);
                    let mut queued = std::mem::take(&mut h.queue);
                    self.plan_heads(home, Tag::RefreshHead);
                    let h = self.home_mut(home);
                    h.queue.append(&mut queued);
                    h.refreshed_for_call = true;
                    continue;
                }
                let ticket = self.exchange.next_ticket;
                self.exchange.next_ticket += 1;
                if needs {
                    let h = self.home_mut(home);
                    h.awaiting = Some((ticket, item));
                    continue;
                }
                return Ok(Step::Request(
                    self.make_request(home, &endpoint, ticket, item, None),
                ));
            }
            // The queue is empty: plan the next phase, or finish.
            let phase = h.phase;
            if phase == Phase::Done {
                h.phase = Phase::Head;
                h.halted = false;
                h.stalls = 0;
                h.verified_live.clear();
                return Ok(Step::Done);
            }
            if phase == Phase::Head {
                // A frozen pass can end without a response. Its planning
                // warnings must not be attached to a later upload.
                h.notes.clear();
                h.confirmed.clear();
                h.faulted = false;
                h.ahead = None;
                h.split = None;
                h.accepted_head = None;
                // Another engine may have written that file since, or a write of this one been lost.
                h.kept_seq = 0;
                h.refreshed_for_call = false;
                h.authority_refused = false;
                h.authority_conflict = false;
                h.asked_past_head = false;
                h.pass_pages = 0;
                h.pass_entries = 0;
                h.pass_seen.clear();
                h.seen_cursors.clear();
                h.pend_pages = 0;
                h.pend_entries = 0;
                h.genesis_asked.clear();
                h.verified_live.clear();
                h.batch_off_pass = false;
            }
            h.phase = match phase {
                Phase::Head if self.account.is_combined_frozen() => Phase::PushAuthority,
                Phase::Head => Phase::PullAuthority,
                Phase::PullAuthority => Phase::PushAuthority,
                Phase::PushAuthority if self.account.is_combined_frozen() => Phase::Done,
                Phase::PushAuthority => Phase::Pending,
                Phase::Pending if self.account.only_recovers() => Phase::Done,
                Phase::Pending => Phase::Changes,
                Phase::Changes => Phase::Readers,
                Phase::Readers => Phase::PushBlobs,
                Phase::PushBlobs => Phase::Records,
                Phase::Records => Phase::Live,
                Phase::Live => Phase::LivePush,
                Phase::LivePush => Phase::PullBlobs,
                Phase::PullBlobs | Phase::Done => Phase::Done,
            };
            self.plan(home, &endpoint, phase)?;
        }
    }

    /// Abandon the pass with `home`: the request in flight (if any) is forgotten, the queue is
    /// emptied, what was pulled and verified is judged and taken, and the next
    /// [`Engine::exchange_next`] starts a new pass. The engine stays consistent: nothing
    /// unverified is held, no cursor moves past an object that was not taken, and a late answer
    /// to the forgotten request is refused as not outstanding.
    pub fn exchange_abort(&mut self, home: &str) -> Result<Report> {
        self.check_ready()?;
        let mut report = Report::default();
        {
            let h = self.home_mut(home);
            h.inflight = None;
            h.awaiting = None;
            h.provided = None;
            h.last_item = None;
            h.carried_call = false;
            h.queue.clear();
            h.phase = Phase::Head;
            h.refreshed_for_call = false;
            h.ahead = None;
            h.split = None;
            h.halted = false;
            h.stalls = 0;
            h.verified_live.clear();
            h.faulted = true;
        }
        self.flush_pulled(home, &mut report)?;
        self.store_unsaved_branch(&mut report);
        Ok(report)
    }

    /// Whether this pass read what `home` says is its history: the account accepted a head of the
    /// home in this pass, and what that head covers is on the branch it holds now. Ask before the
    /// next pass starts.
    pub fn exchange_history_read(&self, home: &str) -> bool {
        let branch = self.account.branch_digests();
        self.exchange.homes.get(home).is_some_and(|h| {
            h.accepted_head.as_ref().is_some_and(|(seq, digest)| {
                branch.get(seq.saturating_sub(1) as usize) == Some(digest)
            })
        })
    }

    fn make_request(
        &mut self,
        home: &str,
        endpoint: &str,
        ticket: u64,
        item: Queued,
        call: Option<String>,
    ) -> Request {
        let (tag, method, path, body, mut headers) = item.clone();
        self.note_asked(home, &tag);
        let endpoint = match &tag {
            Tag::PeerHead { base, .. } => base.clone(),
            _ => endpoint.to_string(),
        };
        if let Some(c) = &call {
            headers.push(("Authorization".into(), format!("Colophon {c}")));
        }
        // Said only to the home it is for, and only once that home said it listens: a browser may
        // send no header an older home doesn't allow.
        if !matches!(tag, Tag::PeerHead { .. }) && self.home_mut(home).keeps_readers {
            let (app, version) = &self.exchange.app;
            headers.push((readers::HEADER.into(), readers::header_value(app, version)));
        }
        let h = self.home_mut(home);
        h.carried_call = call.is_some();
        h.last_item = Some(item);
        h.inflight = Some((ticket, tag));
        Request {
            ticket,
            home: home.to_string(),
            method,
            url: format!("{endpoint}{path}"),
            headers,
            body,
        }
    }

    fn enqueue(
        &mut self,
        home: &str,
        tag: Tag,
        method: Method,
        path: String,
        body: Vec<u8>,
        headers: Vec<(String, String)>,
    ) {
        if !self.may_queue(home, &tag) {
            return;
        }
        self.exchange
            .homes
            .entry(home.to_string())
            .or_default()
            .queue
            .push_back((tag, method, path, body, headers));
    }
    fn home_mut(&mut self, home: &str) -> &mut Home {
        self.exchange.homes.entry(home.to_string()).or_default()
    }

    fn plan_heads(&mut self, home: &str, tag: Tag) {
        self.home_mut(home).heads_requested_ms = self.account.now_ms();
        self.enqueue(home, tag, Method::Get, "/head".into(), vec![], vec![]);
        // With headQuorum above 1 a call needs the other homes' public heads too.
        if self.account.policy().head_quorum > 1 {
            for peer in self.account.homes() {
                if peer.id == home {
                    continue;
                }
                if let Some(base) = peer.endpoints.first().map(|e| base_of(e)) {
                    self.enqueue(
                        home,
                        Tag::PeerHead {
                            peer: peer.id,
                            base,
                        },
                        Method::Get,
                        "/head".into(),
                        vec![],
                        vec![],
                    );
                }
            }
        }
    }

    /// Queue the requests of `phase`.
    fn plan(&mut self, home: &str, endpoint: &str, phase: Phase) -> Result<()> {
        match phase {
            // A frozen source can only upload its committed close. Its old home can
            // acknowledge authority but its heads are no longer current for this library.
            Phase::Head if self.account.is_combined_frozen() => {}
            Phase::Head => self.plan_heads(home, Tag::Head),
            Phase::PullAuthority => {
                let after = self.account.head().0;
                // The home's accepted head covers nothing beyond what we hold: there is nothing
                // to pull, and the push needs no call (a device ahead of a home pushes to it
                // even where reading the history needs a call it cannot build yet).
                if self
                    .home_mut(home)
                    .accepted_head
                    .as_ref()
                    .is_some_and(|(seq, _)| *seq <= after)
                {
                    self.note_following(home, Pull::Reached);
                    return Ok(());
                }
                self.enqueue(
                    home,
                    Tag::PullAuthority,
                    Method::Get,
                    format!("/authority?after={after}&limit={PAGE}"),
                    vec![],
                    vec![],
                );
            }
            Phase::PushAuthority => self.plan_push_authority(home)?,
            Phase::Pending => {
                let h = self.home_mut(home);
                if std::mem::take(&mut h.retry_pending) {
                    h.pending_after = 0;
                }
                let after = h.pending_after;
                self.enqueue(
                    home,
                    Tag::PullPending,
                    Method::Get,
                    format!("/pending?after={after}&limit={PAGE}"),
                    vec![],
                    vec![],
                );
                self.plan_push_pending(home)?;
            }
            Phase::Changes => {
                let h = self.home_mut(home);
                if std::mem::take(&mut h.retry_changes) {
                    h.changes_cursor = None;
                    h.remote.clear();
                }
                let cursor = h.changes_cursor.clone();
                let p = self.changes_path(cursor.as_deref());
                self.enqueue(home, Tag::Changes, Method::Get, p, vec![], vec![]);
            }
            Phase::Readers => self.plan_readers(home),
            Phase::PushBlobs => self.plan_push(home, endpoint, true)?,
            Phase::Records => {
                self.plan_pull_records(home);
                self.plan_push(home, endpoint, false)?;
            }
            Phase::Live => self.plan_live(home),
            Phase::LivePush => self.plan_live_push(home, endpoint),
            Phase::PullBlobs => {
                self.plan_pull_blobs(home)?;
                self.plan_check_unused(home);
            }
            Phase::Done => {}
        }
        Ok(())
    }

    fn changes_path(&self, cursor: Option<&str>) -> String {
        let mut p = String::from("/changes?limit=500");
        if let Some(c) = cursor {
            p.push_str(&format!("&after={}", q(c)));
        }
        let mut ns = self.options.namespaces.clone();
        ns.sort();
        ns.dedup();
        for n in ns {
            p.push_str(&format!("&namespace={}", q(&n)));
        }
        p
    }

    /// Ask the home who follows the library, and only as one of the library's keys or devices: once
    /// in [`READERS_EVERY_MS`], and sooner while its list lacks a member let in that lately, who
    /// would otherwise be named as left behind after it was here. That member may never call, so
    /// each time the wait doubles from [`READERS_AGAIN_MS`]. Once the home lists a record by it, it has
    /// called: the home is asked at once then, though not twice within that time.
    fn plan_readers(&mut self, home: &str) {
        let now = self.account.now_ms();
        if !self.home_mut(home).keeps_readers || !readers::may_list(&self.account) {
            return;
        }
        let lacks = self.lacks_a_newcomer(home, now - READERS_EVERY_MS);
        let h = self.home_mut(home);
        if !lacks {
            h.readers_again = 0;
        }
        let sooner = READERS_AGAIN_MS.saturating_mul(1 << h.readers_again.min(8));
        let wait = if lacks { sooner.min(READERS_EVERY_MS) } else { READERS_EVERY_MS };
        let within = |asked: Option<i64>, wait: i64| asked.is_some_and(|at| now >= at && now - at < wait);
        let wrote = std::mem::take(&mut h.wrote);
        let listed = h.readers.as_ref().map(|l| &l.readers[..]).unwrap_or_default();
        let called = wrote.iter().any(|id| !listed.iter().any(|r| r.signer.strip_prefix("member:") == Some(id)));
        if within(h.readers_asked_ms, wait) {
            if !lacks || !called || within(h.readers_wrote_ms, READERS_AGAIN_MS) {
                return;
            }
            h.readers_wrote_ms = Some(now);
        } else {
            h.readers_again += u32::from(lacks && h.readers_asked_ms.is_some());
        }
        h.readers_asked_ms = Some(now);
        self.enqueue(
            home,
            Tag::Readers,
            Method::Get,
            "/readers".into(),
            vec![],
            vec![],
        );
    }

    /// Whether the home's list lacks a member let in after `since_ms`.
    fn lacks_a_newcomer(&self, home: &str, since_ms: i64) -> bool {
        let Some(h) = self.exchange.homes.get(home) else {
            return false;
        };
        let listed = h.readers.as_ref().map(|l| &l.readers[..]).unwrap_or_default();
        readers::unlisted_since(&self.account, listed, since_ms)
    }

    /// The home's list. It is advice for people, so an answer that isn't one changes nothing.
    fn on_readers(&mut self, home: &str, r: &Response) {
        if r.status != 200 || r.body.len() > 1 << 18 {
            return;
        }
        if let Ok(mut listed) = serde_json::from_slice::<Listed>(&r.body) {
            listed.readers.truncate(readers::MAX_READERS);
            let now = self.account.now_ms();
            let h = self.home_mut(home);
            (h.readers, h.readers_at_ms) = (Some(listed), Some(now));
        }
    }

    /// Name the app this engine runs in, for homes that keep readers. Kept as a home gives it back,
    /// so this app knows its own row.
    pub fn set_app(&mut self, app: &str, version: &str) {
        self.exchange.app = (readers::clean(app), readers::clean(version));
    }

    /// Name the other keys of the library that this same program holds here and calls with: they read what it reads.
    /// Never a key another device or another app may use too.
    pub fn set_own_keys(&mut self, ids: impl IntoIterator<Item = String>) {
        self.exchange.own_keys = ids.into_iter().collect();
    }

    /// Say that no other program opens this copy of the library: it is in a folder of this program alone. Never where apps
    /// share a device's library, since one of them can be older than this one.
    pub fn set_only_program(&mut self, only: bool) {
        self.exchange.only_program = only;
    }

    /// What the homes noted of who follows the library, one row per key and app (its newest), and
    /// since when the home that began last has kept them. None when no home has said.
    pub fn listed_readers(&self) -> Option<Listed> {
        let now = self.account.now_ms();
        let mut out: Option<Listed> = None;
        for listed in self.account.homes().iter().filter_map(|h| self.list_of(&h.id)) {
            let all = out.get_or_insert_with(|| Listed {
                since: listed.since,
                readers: Vec::new(),
            });
            all.since = all.since.max(listed.since);
            for row in &listed.readers {
                match all
                    .readers
                    .iter_mut()
                    .find(|r| r.signer == row.signer && r.app == row.app)
                {
                    // One dated ahead of this device's clock never hides one that isn't.
                    Some(r) if (readers::noted_at(r, now).is_some(), r.at) >= (readers::noted_at(row, now).is_some(), row.at) => {}
                    Some(r) => *r = row.clone(),
                    None => all.readers.push(row.clone()),
                }
            }
        }
        out
    }

    fn list_of(&self, home: &str) -> Option<&Listed> {
        self.exchange.homes.get(home)?.readers.as_ref()
    }

    /// Everyone in the library a home has noted, and how each one stands ([`readers::readers`]).
    pub fn readers(&self) -> Vec<readers::Reader> {
        let listed = self.listed_readers().unwrap_or_default();
        readers::readers(&self.account, &listed.readers)
    }

    /// Whom `action` would leave behind: who reads the library now and couldn't read what this
    /// writes ([`readers::left_behind`]), or wouldn't show it ([`readers::GROUPS`]). Empty for almost every action. A host asks this before it
    /// finishes what a person started, shows them, and calls `PendingAction::leave_behind` when the
    /// person goes ahead. Without that [`Engine::finish_write`] refuses for whoever was here lately
    /// ([`readers::any_in_use`]), so it is no substitute for asking. What a host writes by itself,
    /// it leaves out instead.
    ///
    /// A change that only takes (someone's access or a key ends, new keys after that) is held up by
    /// no member: this names only the homes that say they can't read it, so that a person may go
    /// ahead without them, and nobody at all where the engine makes the change unasked.
    pub fn left_behind(
        &self,
        action: &crate::v05::account::PendingAction,
    ) -> Vec<readers::LeftBehind> {
        // Once a library names the one it went into, all that is left to write is its close.
        if self.account.combined_into().is_some() {
            return Vec::new();
        }
        let Some(section) = action.first_group_in.as_deref() else {
            return self.left_by(&action.asks());
        };
        // An answer to suggestions is a record and never an entry of the history too.
        let mut left = self.left_by(&Asks { need: readers::GROUPS, ..Asks::default() });
        left.retain(|l| self.account.may_miss_groups(section, &l.id, l.last_ms.is_some()));
        left.iter_mut().for_each(|l| l.follows = true);
        left
    }

    fn left_by(&self, asks: &Asks) -> Vec<readers::LeftBehind> {
        if asks.need == 0 || self.account.combined_into().is_some() || (asks.takes && asks.unasked) {
            return Vec::new();
        }
        if asks.takes {
            let homes = self.homes_by(asks);
            return homes.map(|h| readers::LeftBehind::home(h.id, h.label)).collect();
        }
        let listed = self.listed_readers().unwrap_or_default();
        let mut left = readers::left_behind(&self.account, &listed.readers, &self.exchange.app.0, asks.need);
        left.retain(|l| !asks.ends.contains(&l.id));
        left
    }

    /// The current homes that can't read what `action` writes, by their last answers: each has to be
    /// updated first. [`Engine::finish_write`] refuses the action until then, and no choice of a
    /// person's passes that, since a home that refuses one entry takes nothing that comes after
    /// it. A home that never answered isn't named, nor is one the action removes.
    ///
    /// A home only says so itself, so it can't keep anyone in: for a change that only takes this
    /// is empty, and [`Engine::left_behind`] names the home instead.
    pub fn homes_behind(
        &self,
        action: &crate::v05::account::PendingAction,
    ) -> Vec<crate::v05::account::HomeInfo> {
        self.homes_in_the_way(&action.asks())
    }

    fn homes_in_the_way(&self, asks: &Asks) -> Vec<crate::v05::account::HomeInfo> {
        if asks.takes {
            return Vec::new();
        }
        self.homes_by(asks).collect()
    }

    fn homes_by<'a>(&'a self, asks: &'a Asks) -> impl Iterator<Item = crate::v05::account::HomeInfo> + 'a {
        let asked = asks.need > 0 && self.account.combined_into().is_none();
        let homes = asked.then(|| self.account.homes()).into_iter().flatten();
        homes.filter(|home| !asks.ends.contains(&home.id)).filter(|home| {
            self.exchange.homes.get(&home.id).is_some_and(|h| {
                h.reads
                    .is_some_and(|says| !readers::home_reads(&self.account, says, h.acked, asks.need))
            })
        })
    }

    /// [`Engine::homes_behind`] and [`Engine::left_behind`] of a change of law before anyone signs it.
    pub fn law_leaves_behind(
        &self,
        evidence: &crate::v05::account::LawEvidence,
    ) -> Result<(Vec<crate::v05::account::HomeInfo>, Vec<readers::LeftBehind>)> {
        let asks = self.account.law_change_asks(evidence)?;
        Ok((self.homes_in_the_way(&asks), self.left_by(&asks)))
    }

    /// What a home or a device that meets this library now has to read ([`readers::library_needs`]).
    pub fn library_needs(&self) -> u32 {
        readers::library_needs(&self.account)
    }

    /// Whether every version in use by the library's members reads the packed storage format, so a
    /// host may write it ([`readers::devices_read`]). False without a home, until each home has
    /// said, while one said it longer than [`readers::LIST_FRESH_MS`] ago, and while a current
    /// member is on no list.
    pub fn may_pack(&self) -> bool {
        self.lists_are_fresh()
            && self
                .listed_readers()
                .is_some_and(|l| readers::devices_read(&self.account, &l, readers::PACKS))
    }

    /// Whether every app on the library is known to read what asks for `level`, so that a record older ones wouldn't show
    /// may be written ([`crate::domain::DomainModule::read_since`]). As [`Engine::may_pack`], with two differences. This
    /// app reads what this build does, under each key it holds ([`Engine::set_own_keys`]), whatever its last call said
    /// before it was updated. And where no other key is a member, a home that has kept readers since the library was made has
    /// met every app there is, so a new library has its queue from the first day. Without a home nobody can say who else
    /// opens the library: then only a host that knows ([`Engine::set_only_program`]) makes this true, and only for its own keys.
    pub fn every_app_reads(&self, level: u32) -> bool {
        self.why_not_every_app_reads(level).is_none()
    }

    /// Why [`Engine::every_app_reads`] is false, or none where it is true.
    pub fn why_not_every_app_reads(&self, level: u32) -> Option<readers::Unread> {
        if level > readers::READS {
            return Some(readers::Unread::TooOld);
        }
        let me = self.account.identity().id();
        let own = |id: &str| id == me || self.exchange.own_keys.contains(id);
        let known = |m: &crate::v05::account::MemberInfo| own(&m.member.id);
        if self.account.homes().is_empty() {
            let alone = self.exchange.only_program && readers::only(&self.account, known);
            return (!alone).then_some(readers::Unread::NoHome);
        }
        if !self.lists_are_fresh() {
            return Some(readers::Unread::NoList);
        }
        let app = &self.exchange.app.0;
        let mut listed = self.listed_readers();
        for row in listed.iter_mut().flat_map(|l| &mut l.readers) {
            // An app without a name can't be told from another one. Two installs of one app don't share a device's key.
            if !app.is_empty() && row.app == *app && row.signer.split_once(':').is_some_and(|(_, id)| own(id)) {
                row.reads = readers::READS;
            }
        }
        let read = listed.is_some_and(|l| readers::apps_read(&self.account, &l, level, known));
        (!read).then_some(readers::Unread::TooOld)
    }

    /// Whether every home's list is held and no older than [`readers::LIST_FRESH_MS`].
    fn lists_are_fresh(&self) -> bool {
        let now = self.account.now_ms();
        let fresh = |home: &str| {
            let at = self.exchange.homes.get(home).filter(|h| h.readers.is_some()).and_then(|h| h.readers_at_ms);
            at.is_some_and(|at| (0..readers::LIST_FRESH_MS).contains(&now.saturating_sub(at)))
        };
        self.account.homes().iter().all(|h| fresh(&h.id))
    }

    /// Whether, and since when, this version is too old for what a home has of the library's
    /// history. Only what shows that counts: the home serves, as the next entry, one that keys of
    /// this library signed and this version can't read, or its list has an app that reads more and
    /// got past the place this one stands at. A home that serves nothing, or something broken, for
    /// however long, is a home with a fault. After [`readers::STUCK_MS`] a host says so, and that
    /// a newer version of the app helps.
    pub fn cannot_follow(&self) -> Option<CannotFollow> {
        let held = self.account.head().0;
        let stopped = self.account.stop_seq().is_some();
        self.exchange
            .homes
            .iter()
            .filter_map(|(home, h)| h.cannot_follow.map(|s| (home, s)))
            // One pass that ended early before the app was closed says nothing days later: it
            // counts again once a pass ends there again (a stopped account runs no more passes).
            .filter(|(home, s)| {
                let known = s.last_ms.saturating_sub(s.since_ms) >= readers::STUCK_MS;
                let too_old = s.unreadable || stopped || self.newer_reader_past(home, held);
                too_old && s.held == held && (s.seen || stopped || known)
            })
            .map(|(home, s)| CannotFollow {
                home: home.clone(),
                held,
                since_ms: s.since_ms,
            })
            .min_by_key(|c| c.since_ms)
    }

    /// Whether `home` lists an app that reads more than this version and has read past entry `held`.
    fn newer_reader_past(&self, home: &str, held: u64) -> bool {
        let rows = self.list_of(home).map(|l| &l.readers[..]).unwrap_or_default();
        rows.iter().any(|r| r.reads > readers::READS && r.seq > held)
    }

    /// The authority pull with `home` ended without reaching what it has, or reached it.
    fn note_following(&mut self, home: &str, pull: Pull) {
        let (held, now) = (self.account.head().0, self.account.now_ms());
        let h = self.home_mut(home);
        let unreadable = pull == Pull::Unreadable;
        h.cannot_follow = match h.cannot_follow {
            _ if pull == Pull::Reached => None,
            Some(s) if s.held == held && s.since_ms <= now => Some(Stopped {
                last_ms: now,
                seen: true,
                unreadable: unreadable || s.unreadable,
                ..s
            }),
            _ => Some(Stopped {
                held,
                since_ms: now,
                last_ms: now,
                seen: true,
                unreadable,
            }),
        };
    }

    fn plan_push_authority(&mut self, home: &str) -> Result<()> {
        if self.sends_only(home) {
            return Ok(());
        }
        let acked = self.home_mut(home).acked;
        let verified = self.account.head().0;
        let now = self.account.now_ms();
        let branch = self.account.branch_digests().to_vec();
        let h = self.home_mut(home);
        if h.deferred_authority.as_ref().is_some_and(|deferred| {
            acked >= deferred.seq
                || crate::v05::encoding::nth(&branch, deferred.seq) != Some(&deferred.digest)
        }) {
            h.deferred_authority = None;
        }
        if let Some(deferred) = &h.deferred_authority {
            if deferred.waiting(now) {
                let version = deferred.required_version.clone();
                let fault = self.authority_deferred_fault(home, version.as_deref());
                self.home_mut(home).notes.push(fault);
                return Ok(());
            }
        }
        if acked >= verified {
            return self.plan_recording(home);
        }
        let mut by_digest: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for e in &self.account.objects().entries {
            if let Ok(env) = crate::v05::history::envelope::AuthEnvelope::parse(
                e,
                crate::v05::encoding::bounds::AUTHORITY_BODY,
                crate::v05::encoding::bounds::AUTHORITY_BODY.saturating_mul(2),
                false,
            ) {
                by_digest.entry(env.digest).or_insert_with(|| e.clone());
            }
        }
        let mut seq = acked + 1;
        while seq <= verified {
            let mut envelopes = Vec::new();
            let from = seq;
            while seq <= verified && envelopes.len() < PAGE {
                let Some(b) = branch
                    .get((seq - 1) as usize)
                    .and_then(|d| by_digest.get(d))
                else {
                    break;
                };
                envelopes.push(b);
                seq += 1;
            }
            if envelopes.is_empty() {
                break;
            }
            let body = self.authority_body(from, &envelopes)?;
            self.enqueue(
                home,
                Tag::PushAuthority { last: seq - 1 },
                Method::Post,
                "/authority".into(),
                body,
                json_post(),
            );
        }
        Ok(())
    }

    /// Send the home that records them the next of the entries that wait for that, once it has the
    /// history they follow.
    fn plan_recording(&mut self, home: &str) -> Result<()> {
        let now = self.account.now_ms();
        let next = self.account.head().0 + 1;
        // Another entry took its place, or no home may record it any more.
        if self.exchange.unrecorded.front().is_some_and(|(seq, bytes)| *seq != next || !recordable(bytes, now)) {
            self.exchange.unrecorded.clear();
            let fault = Fault::Refused { home: home.into(), what: format!("authority entry {next}"), code: "unavailable".into() };
            self.home_mut(home).notes.push(fault);
        }
        if self.account.recording_home().as_deref() != Some(home) {
            return Ok(());
        }
        let Some((seq, bytes)) = self.exchange.unrecorded.front() else { return Ok(()) };
        let (last, body) = (*seq, self.authority_body(*seq, &[bytes])?);
        self.enqueue(home, Tag::PushAuthority { last }, Method::Post, "/authority".into(), body, json_post());
        Ok(())
    }

    /// The change made here, by its entry's digest, that still waits for the library's home to
    /// record it. Until then it has not happened, and it never will once the home has refused it
    /// or 300 s have passed.
    pub fn awaits_recording(&self) -> Option<String> {
        let (_, last) = self.exchange.unrecorded.back()?;
        recordable(last, self.account.now_ms()).then(|| parse_entry(last).ok())?.map(|e| e.env.digest)
    }

    /// The entries that wait for the library's home to record them, oldest first.
    pub fn recording_changes(&self) -> Vec<RefusedChange> {
        let digest = |bytes: &[u8]| parse_entry(bytes).ok().map(|e| e.env.digest);
        let waiting = self.exchange.unrecorded.iter();
        waiting.filter_map(|(seq, bytes)| Some(RefusedChange { seq: *seq, digest: digest(bytes)? })).collect()
    }

    /// The upload of the next entry that waits for the library's home to record it, for an engine
    /// that is opened for one change and never syncs. Give the answer to [`Engine::recorded`], and
    /// ask again until there is none.
    pub fn recording_request(&self) -> Result<Option<Request>> {
        self.check_ready()?;
        let Some((_, bytes)) = self.exchange.unrecorded.front() else { return Ok(None) };
        let home = self.account.recording_home();
        let request = self.uploads(&[bytes], |id| home.as_deref() == Some(id))?.pop();
        request.map(Some).ok_or_else(|| Failure::Unavailable("the library has no home that can record this change".into()))
    }

    /// Take in what the home answered to [`Engine::recording_request`], or `None` where the answer
    /// was lost. Only an entry it recorded has happened, and is stored with the home's receipt.
    /// Otherwise none of those that wait is kept here. A home whose answer was lost may still have
    /// it, so the host remembers what was dropped ([`Engine::refused_stands`]).
    pub fn recorded(&mut self, answer: Option<&Response>) -> Result<OfferEnd> {
        self.check_ready()?;
        let dropped = self.recording_changes();
        let waiting = std::mem::take(&mut self.exchange.unrecorded);
        let (Some(home), Some((_, first))) = (self.account.recording_home(), waiting.front()) else {
            return Ok(OfferEnd::Refused { code: "unavailable".into(), keep: Vec::new(), dropped });
        };
        let mut keep = Vec::new();
        let code = match answer {
            None => "noAnswer".into(),
            Some(r) if r.status == 200 => {
                let said = body_json(r).unwrap_or_default();
                let mut objects =
                    Objects { pending: receipt_envelopes(&said["receipts"]).unwrap_or_default(), ..Default::default() };
                // Without a receipt that names it, taking the entry in would only make the next change wait for one.
                if !crate::v05::history::home::authority_receipts([first], &objects.pending).is_empty() {
                    objects.entries.push(first.clone());
                }
                objects.heads.extend(canonical(&said["head"]).ok().filter(|_| !said["head"].is_null()));
                let mut report = Report::default();
                self.merge_objects(objects, &mut report, &home)?;
                let promoted = std::mem::take(&mut report.store);
                self.store_taken(std::slice::from_ref(first), &mut report);
                report.store.extend(promoted);
                if dropped.first().is_some_and(|d| self.account.branch_digests().contains(&d.digest)) {
                    self.exchange.unrecorded = waiting.into_iter().skip(1).collect();
                    return Ok(OfferEnd::Keep(report.store));
                }
                // The home's word is held here now, so it is stored too.
                keep = report.store;
                "unavailable".into()
            }
            Some(r) if r.status == 409 => "fork".into(),
            Some(r) => super::offer::result_of(r).unwrap_or_else(|| "unavailable".into()),
        };
        Ok(OfferEnd::Refused { code, keep, dropped })
    }

    fn authority_body(&self, from: u64, envelopes: &[&Vec<u8>]) -> Result<Vec<u8>> {
        let values = |list: Vec<&Vec<u8>>| {
            list.into_iter()
                .map(|bytes| serde_json::from_slice::<Value>(bytes))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| malformed(e.to_string()))
        };
        let mut receipts = crate::v05::history::home::authority_receipts(
            envelopes.iter().copied(),
            &self.account.objects().pending,
        );
        receipts.truncate(PAGE);
        canonical(&json!({"from": from, "entries": values(envelopes.to_vec())?, "receipts": values(receipts)?}))
    }

    /// How much of the library's history each home is known to hold, for [`Engine::offer_from`].
    pub fn homes_hold(&self) -> Vec<HomeHolds> {
        let known = |home: String| {
            let seq = self.exchange.acked(&home);
            (seq > 0).then_some(HomeHolds { home, seq })
        };
        self.exchange_homes().into_iter().filter_map(|home| known(home.id)).collect()
    }

    /// Up to where `home` signed, in its answer to an upload, that it holds the history this engine has. An answer without
    /// such a head only says so: a host that never forgets what a home had notes no more than this.
    pub fn signed_up_to(&self, home: &str, answer: &Response) -> Option<u64> {
        let head = body_json(answer).ok().filter(|_| answer.status == 200)?;
        self.account.signed_up_to(home, &canonical(&head["head"]).ok()?)
    }

    /// The upload, to each home, of an entry this account signed ahead
    /// ([`crate::v05::account::Account::sign_ahead`]) and has not taken in. A home has it when it
    /// answers 200. These belong to no pass: their answers are not given to the engine.
    pub fn send_ahead(&self, action: &crate::v05::account::PendingAction) -> Result<Vec<Request>> {
        self.check_ready()?;
        self.uploads(&action.signed_entries().iter().map(|(_, bytes)| bytes).collect::<Vec<_>>(), |_| true)
    }

    /// As [`Self::send_ahead`], for new entries the account took in and the host has not stored, oldest
    /// first: to each home that has all before them ([`Engine::offer`]).
    pub(super) fn offers(&self, entries: &[&Vec<u8>], known: &[HomeHolds]) -> Result<Vec<Request>> {
        self.check_ready()?;
        let first = entries.first().ok_or_else(|| malformed("no entry to offer"))?;
        let before = parse_entry(first)?.seq.saturating_sub(1);
        self.uploads(entries, |home| {
            self.exchange.homes.get(home).is_some_and(|h| h.acked == before)
                || known.iter().any(|h| h.home == home && h.seq == before)
        })
    }

    fn uploads(&self, entries: &[&Vec<u8>], to: impl Fn(&str) -> bool) -> Result<Vec<Request>> {
        let first = entries.first().ok_or_else(|| malformed("the entry is not signed yet"))?;
        let body = self.authority_body(parse_entry(first)?.seq, entries)?;
        // The library's first home decides, so it is asked first.
        let mut homes = self.exchange_homes();
        homes.sort_by_key(|home| !home.primary);
        homes
            .into_iter()
            .filter(|home| to(&home.id))
            .map(|home| {
                let endpoint = home.endpoints.first().ok_or_else(|| malformed("the home names no endpoint"))?;
                Ok(Request {
                    ticket: 0,
                    url: format!("{}/authority", base_of(endpoint)),
                    home: home.id,
                    method: Method::Post,
                    headers: json_post(),
                    body: body.clone(),
                })
            })
            .collect()
    }

    /// What `home` is owed (§14 `POST /pending`, §17.5 "Submitting"): the transitions and vetoes
    /// this account holds that it has not receipted, while they can still be receipted (300 s
    /// after their `issued`), and the receipts other homes made of them.
    fn plan_push_pending(&mut self, home: &str) -> Result<()> {
        use crate::v05::encoding::bounds;
        let now = self.account.now_ms();
        // Only what is still pending: a transition with a recording entry on the branch is
        // history now, and its home needs no submission.
        let mut open: BTreeSet<String> = BTreeSet::new();
        for t in self.account.pending() {
            open.insert(t.digest.clone());
            open.extend(t.vetoes.iter().cloned());
        }
        let sent = self.home_mut(home).sent_receipts.clone();
        let mut todo: Vec<(String, Vec<u8>, bool)> = Vec::new();
        let mut receipts: Vec<(String, Vec<u8>, String)> = Vec::new();
        for p in &self.account.objects().pending {
            let Ok(env) = crate::v05::history::envelope::AuthEnvelope::parse(
                p,
                bounds::TRANSITION_ENVELOPE,
                bounds::TRANSITION_ENVELOPE,
                true,
            ) else {
                continue;
            };
            match env.value.get("protocol").and_then(Value::as_str) {
                Some("colophon/transition/5" | "colophon/veto/5") => {
                    if !open.contains(&env.digest) {
                        continue;
                    }
                    // A home refuses what it first sees 300 s after its `issued`.
                    let issued = env
                        .value
                        .get("issued")
                        .and_then(Value::as_str)
                        .and_then(crate::v05::encoding::parse_date);
                    if issued.is_none_or(|i| now > i.saturating_add(300_000)) {
                        continue;
                    }
                    if self.receipted_by(&env.digest).iter().any(|h| h == home) {
                        continue;
                    }
                    todo.push((env.digest, p.clone(), false));
                }
                Some("colophon/receipt/5") => {
                    let sha = super::hex(&super::sha(p));
                    if sent.contains(&sha) {
                        continue;
                    }
                    // Another home’s receipt of a pending object.
                    let Some((object, by, _)) = self.receipt_fields(p) else {
                        continue;
                    };
                    if by == home || !open.contains(&object) || self.receipt_of(p).is_none() {
                        continue;
                    }
                    receipts.push((object, p.clone(), sha));
                }
                _ => {}
            }
        }
        let mut items: Vec<(String, Vec<u8>, Option<String>)> =
            todo.into_iter().map(|(d, b, _)| (d, b, None)).collect();
        items.extend(receipts.into_iter().map(|(d, b, s)| (d, b, Some(s))));
        for chunk in items.chunks(16) {
            let objs: Vec<Value> = chunk
                .iter()
                .filter_map(|(_, b, _)| serde_json::from_slice(b).ok())
                .collect();
            let body = canonical(&json!({"objects": objs}))?;
            self.enqueue(
                home,
                Tag::PushPending {
                    digests: chunk.iter().map(|(d, _, _)| d.clone()).collect(),
                    receipts: chunk.iter().filter_map(|(_, _, s)| s.clone()).collect(),
                },
                Method::Post,
                "/pending".into(),
                body,
                json_post(),
            );
        }
        Ok(())
    }

    /// Homes whose receipt of `object` the account holds and verifies (a current home's own
    /// signature on exactly that object, inside its window), plus those whose answer the engine
    /// verified itself: what §17.5 asks the host to show.
    pub fn receipted_by(&self, object: &str) -> Vec<String> {
        let mut out: BTreeSet<String> = self
            .exchange
            .receipted
            .get(object)
            .cloned()
            .unwrap_or_default();
        for p in &self.account.objects().pending {
            if let Some((o, by)) = self.receipt_of(p) {
                if o == object {
                    out.insert(by);
                }
            }
        }
        out.into_iter().collect()
    }

    /// Immutable paths the engine knows locally (listed or written) of a kind, sorted.
    fn local_paths(&self, blobs: bool) -> Vec<String> {
        self.ix
            .listing
            .iter()
            .chain(self.ix.have.keys())
            .filter(|p| match paths::classify(p) {
                Some(paths::Kind::Blob(_)) => blobs,
                Some(paths::Kind::Op { namespace, .. }) => {
                    !blobs && super::in_scope(&self.options, &namespace)
                }
                Some(paths::Kind::History) => !blobs,
                _ => false,
            })
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Whether this session's standing and grants cover a PUT at the home's resolved endpoint.
    fn can_push_path(&self, endpoint: &str, http_path: &str) -> bool {
        // Its homes take no more records once the library is closing.
        if self.account.is_closing() {
            return false;
        }
        let identity = self.account.identity();
        let claim = match identity {
            Identity::Member(_) => Claim::Member,
            Identity::Controller(_) => Claim::CallSigner {
                suspended_ok: false,
            },
        };
        let state = self.account.record_authority().state();
        match state.current_principal(identity.id(), claim, self.account.now_ms()) {
            Ok(Principal::Member(m)) => {
                let writes = http_path
                    .strip_prefix("/records/")
                    .and_then(home_record_writes)
                    .unwrap_or_default();
                let v1 = state.is_v1();
                member_allows_home_write(identity.id(), &m.terms, endpoint, &writes, v1, |ns, need| {
                    state.may_store(identity.id(), ns, need, self.account.now_ms())
                })
            }
            Ok(Principal::Controller(c)) => {
                state.controller_allows_call(c, endpoint, HOME_WRITE, self.account.now_ms())
                    && !self.account.only_recovers()
            }
            _ => false,
        }
    }

    /// Reread immutable local bytes under the same limit as ingestion. A provider
    /// changing its answer during exchange cannot authorize a final sync.
    fn exchange_record(&mut self, path: &str) -> Option<(Vec<u8>, [u8; 32])> {
        let cap = match paths::classify(path)? {
            paths::Kind::Op { .. } => super::MAX_RECORD,
            _ => super::MAX_OBJECT,
        };
        let bytes = super::read_source(&self.source, &mut self.stats, path, cap).ok()?;
        let digest = super::sha(&bytes);
        if self.ix.have.get(path).is_some_and(|h| h.sha != digest) {
            self.stats.skipped_reads += 1;
            return None;
        }
        Some((bytes, digest))
    }

    fn plan_push(&mut self, home: &str, endpoint: &str, blobs: bool) -> Result<()> {
        if self.sends_only(home) {
            return if blobs { Ok(()) } else { self.plan_only(home, endpoint) };
        }
        let remote = self.home_mut(home).remote.clone();
        let prefix = if blobs {
            None
        } else {
            self.refused_authority_prefix(home)
        };
        // What waits for the person's answer to a change that came second.
        let held = self.held_records(home);
        let chunks = if blobs && !self.home_mut(home).authority_conflict {
            self.admitted_chunk_paths(&held)?
        } else {
            BTreeSet::new()
        };
        let mut paths = self.local_paths(blobs);
        paths.retain(|p| !remote.contains_key(p));
        let mut of_others = if blobs { BTreeMap::new() } else { self.by_others(endpoint, &mut paths) };
        let push = |engine: &mut Self, p: String| engine.plan_push_path(home, endpoint, p, blobs, (prefix.as_ref(), &held, &chunks));
        let stays: Vec<String> = paths.into_iter().filter_map(|p| (!push(self, p.clone())).then_some(p)).collect();
        self.note_at_home(home, endpoint, &mut of_others, &stays);
        // Where one can't go now, a lower one within the bound may do.
        let mut again = true;
        let mut asked = false;
        while std::mem::take(&mut again) {
            for (ns, key) in self.built_on(&of_others) {
                let p = clock_path(&ns, &key);
                let goes = push(self, p.clone());
                if goes {
                    // Noted before it is sent: the app may stop before it hears that the home has it.
                    self.home_mut(home).built_on.insert(p);
                }
                if let Some(section) = of_others.get_mut(&ns) {
                    section.lacks.remove(&key);
                    if !goes {
                        section.stays.insert(key);
                        again = true;
                    }
                }
            }
            // One of those that wait for their person stayed here: so does every other, and need not be tried.
            if again && !std::mem::replace(&mut asked, true) {
                for (ns, left) in self.account.left_behind_by_others(&|path| self.may_go(path)) {
                    if let Some(section) = of_others.get_mut(&ns) {
                        section.lacks.retain(|key| !left.contains_key(key));
                        section.stays.extend(left.into_keys());
                    }
                }
            }
        }
        Ok(())
    }

    /// Send one file the home lacks, unless something keeps it here: then false.
    fn plan_push_path(
        &mut self,
        home: &str,
        endpoint: &str,
        p: String,
        blobs: bool,
        (prefix, held, chunks): (Option<&crate::v05::history::State>, &HeldRecords, &BTreeSet<String>),
    ) -> bool {
        let http_path = format!("/records/{p}");
        if !self.can_push_path(endpoint, &http_path) {
            return false;
        }
        let (bytes, digest) = if blobs {
            match self.source.read_blob(&p) {
                Ok(crate::blobs::BlobRead::Available(b)) if b.len() <= super::MAX_RECORD => {
                    (b, None)
                }
                _ => return false,
            }
        } else {
            let Some((bytes, digest)) = self.exchange_record(&p) else {
                return false;
            };
            (bytes, Some(digest))
        };
        // Only what the engine judged a valid object of this account is sent: an admitted
        // or held record (not junk), evidence whose signature verifies, a chunk an
        // admitted manifest names. A same-body twin that does not verify is never pushed.
        let ok = if blobs {
            chunks.contains(&p)
        } else if matches!(paths::classify(&p), Some(paths::Kind::History)) {
            self.history_is_valid(&p, &bytes)
        } else {
            self.account
                .verdict_of(&p, &bytes)
                .is_some_and(|c| !super::is_not_a_record(&c))
        };
        if !ok
            || (!blobs
                && (self.record_waits_for_authority(home, &bytes, prefix)
                    || held.holds(&bytes)
                    || self.waits_for_its_person(endpoint, &p, &bytes)
                    || self.spares(home, &p, &bytes)))
        {
            return false;
        }
        let tag = match digest {
            Some(sha) => Tag::PutRecord {
                path: p.clone(),
                sha: super::hex(&sha),
            },
            None => Tag::PutBlob { path: p.clone() },
        };
        self.enqueue(
            home,
            tag,
            Method::Put,
            http_path,
            bytes,
            vec![
                ("If-None-Match".into(), "*".into()),
                ("Content-Type".into(), "application/octet-stream".into()),
            ],
        );
        true
    }

    /// Settle anew which records' clocks don't count here ([`Account::uncounted_now`]). A session that hands in all it
    /// holds, others' records too, counts everything. So does every device of a library without a home: its files travel
    /// by a shared folder or not at all, so whoever else is there holds the same ones and has to judge them alike.
    pub(super) fn settle_uncounted(&mut self, changes: &mut Changes) -> Result<()> {
        let homes = self.exchange_homes();
        let uncounted = if homes.is_empty() || homes.iter().flat_map(|home| &home.endpoints).any(|at| self.hands_in_all(at)) {
            BTreeSet::new()
        } else {
            self.account.uncounted_now(&|path| self.may_go(path))
        };
        self.exchange.counted_at = Some(self.account.head().0);
        if let Some(changed) = self.account.leave_uncounted(uncounted)? {
            super::absorb(changes, changed);
        }
        Ok(())
    }

    /// Whether this session hands in every signed record a home at `endpoint` lacks: a key of the library's, a member whose
    /// terms say so, and any in a library from before 1.0.
    fn hands_in_all(&self, endpoint: &str) -> bool {
        let auth = self.account.record_authority();
        let Identity::Member(me) = self.account.identity() else {
            return true;
        };
        !auth.state().is_v1() || auth.member(me).is_some_and(|m| m.terms.allows(endpoint, HOME_WRITE))
    }

    /// Whether this record stays here until the person picks it: its writer is out, its end didn't keep it, and no home
    /// has it. It is what an earlier key of this device never sent, or came from someone else by a shared folder. This
    /// holds whatever the clocks say.
    ///
    /// A session that hands in all it holds still sends what came from someone else: that is how a library that lived in
    /// a shared folder reaches its first home whole. What this device's own earlier keys left stays there too
    /// ([`Engine::keep_unsent_of`]), and so does everyone's until the host has said which those are.
    fn waits_for_its_person(&self, endpoint: &str, path: &str, bytes: &[u8]) -> bool {
        let own = || match (&self.exchange.earlier_keys, clock_key(path)) {
            (Some(own), Some((_, (_, author, _)))) => own.contains(&author),
            _ => true,
        };
        (!self.hands_in_all(endpoint) || own())
            && self.account.left_by_one_out(path, bytes)
            && !self.may_go(path)
    }

    /// The host says which member IDs were earlier keys of this device, none included. A session that hands in every record
    /// a home lacks, as one of a key of the library's does, sends nothing that those left unsent unless the person picks
    /// it. Until this is called, and where the host can't tell, it sends no such record of anyone who is out.
    pub fn keep_unsent_of(&mut self, earlier: impl IntoIterator<Item = String>) {
        self.exchange.earlier_keys = Some(earlier.into_iter().collect());
    }

    /// Whether a home listed the very file held at `path`, or the person picked it.
    fn may_go(&self, path: &str) -> bool {
        let mut listed = self.exchange.homes.values().filter_map(|h| h.remote.get(path)).peekable();
        self.exchange.picked.contains(path)
            || listed.peek().is_some()
                && self.ix.have.get(path).map(|have| super::hex(&have.sha)).is_some_and(|held| listed.any(|sha| *sha == held))
    }

    /// Where something this device wrote has no effect at a home without some of them.
    pub(super) fn held_back(&self) -> Vec<HeldBack> {
        let homes = self.exchange_homes();
        if homes.is_empty() || homes.iter().flat_map(|home| &home.endpoints).any(|at| self.hands_in_all(at)) {
            return Vec::new();
        }
        let mut out: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for path in self.account.rests_on(&self.account.left_behind_by_others(&|path| self.may_go(path))) {
            if let Some((ns, (_, author, id))) = clock_key(&path) {
                out.entry(ns).or_default().push((author, id));
            }
        }
        let one = |(namespace, waits_for): (String, Vec<_>)| HeldBack {
            changes: self.account.too_far_ahead(&namespace),
            namespace,
            waits_for,
        };
        out.into_iter().map(one).collect()
    }

    /// The person picked the changes whose records are at `paths`, and they are written again.
    pub(super) fn note_picked(&mut self, paths: impl IntoIterator<Item = String>) {
        let before = self.exchange.picked.len();
        self.exchange.picked.extend(paths);
        if self.exchange.picked.len() > before {
            self.exchange.counted_at = None;
        }
    }

    /// Take the records that others signed out of `lacking`, the paths that a home of a 1.0 library lacks, where this
    /// device needn't hand them in: their writers do that, or never do. What a device wrote and never sent under a key
    /// that is out waits for its person.
    fn by_others(&self, endpoint: &str, lacking: &mut Vec<String>) -> BTreeMap<String, AtHome> {
        let mut out: BTreeMap<String, AtHome> = BTreeMap::new();
        if self.hands_in_all(endpoint) {
            return out;
        }
        let me = self.account.identity().id();
        lacking.retain(|path| match clock_key(path) {
            Some((ns, key)) if key.1 != me => {
                out.entry(ns).or_default().lacks.insert(key);
                false
            }
            _ => true,
        });
        out
    }

    /// Note in `sections` what else tells how the clocks stand at a home. `stays`: this device's own records that don't go
    /// in this pass.
    fn note_at_home(&self, home: &str, endpoint: &str, sections: &mut BTreeMap<String, AtHome>, stays: &[String]) {
        if sections.is_empty() {
            return;
        }
        let me = self.account.identity().id();
        for (ns, key) in stays.iter().filter_map(|path| clock_key(path)) {
            if let Some(section) = sections.get_mut(&ns) {
                section.stays.insert(key);
            }
        }
        let h = &self.exchange.homes[home];
        let here = |path: &String| self.ix.have.contains_key(path) || self.ix.listing.contains(path);
        // What was read and not kept has no clock that counts, and neither has what a stranger signed.
        let to_read = |(path, sha): &(&String, &String)| !here(path) && !h.junk.contains(*sha) && self.account.knows_record_author(path);
        for (ns, key) in h.remote.iter().filter(to_read).filter_map(|(path, _)| clock_key(path)) {
            if let Some(section) = sections.get_mut(&ns) {
                section.unread.insert(key);
            }
        }
        let goes = |path: &str| h.home_live.contains_key(path) || self.can_push_path(endpoint, &format!("/records/{path}"));
        for head in self.account.live_heads().iter().filter(|head| head.author == me && goes(&head.path)) {
            if let Some(section) = sections.get_mut(&head.namespace) {
                section.live.insert((head.generation, head.author.clone(), head.id.clone()));
            }
        }
    }

    /// The records in `sections` that this device hands in although others signed them: the fewest that its own there are
    /// measured from.
    fn built_on(&self, sections: &BTreeMap<String, AtHome>) -> Vec<(String, ClockKey)> {
        let me = self.account.identity().id();
        let keys = |(ns, section): (&String, &AtHome)| {
            let ns = ns.clone();
            self.account.built_on(&ns, me, section).into_iter().map(move |key| (ns.clone(), key))
        };
        sections.iter().flat_map(keys).collect()
    }

    /// Whether the home said that it takes no more today of what this record is: one by a writer who may
    /// not write there now, or that has no effect. The rest goes on.
    fn spares(&self, home: &str, path: &str, bytes: &[u8]) -> bool {
        let Some(paths::Kind::Op { author, .. }) = paths::classify(path) else {
            return false;
        };
        let now = self.account.now_ms();
        let may = || OperationHeader::parse(bytes).is_ok_and(|(h, _)| self.account.record_authority().writer_may_now(&h, now));
        self.exchange.homes.get(home).and_then(|h| h.full.get(&author)).is_some_and(|until| now < *until)
            && !(may() && self.account.verdict_of(path, bytes).as_deref() == Some("admitted"))
    }

    /// The home takes no more of a writer's records without effect for now: note it, and leave out those that wait.
    fn on_full(&mut self, home: &str, path: &str, r: &Response) {
        let Some(paths::Kind::Op { author, .. }) = paths::classify(path) else {
            return;
        };
        let until = self.account.now_ms().saturating_add(seconds_named(r, DAY_S).unwrap_or(0).max(60) * 1_000);
        let h = self.home_mut(home);
        h.full.insert(author, until);
        let queue = std::mem::take(&mut h.queue);
        let left = queue.into_iter().filter(|(tag, _, _, body, _)| match tag {
            Tag::PutRecord { path, .. } => !self.spares(home, path, body),
            _ => true,
        }).collect();
        self.home_mut(home).queue = left;
    }

    fn refused_authority_prefix(&self, home: &str) -> Option<crate::v05::history::State> {
        let h = &self.exchange.homes[home];
        let auth = self.account.record_authority();
        if auth.state().adopted()
            && h.acked < auth.authority_seq()
            && (h.authority_refused || h.deferred_authority.is_some())
        {
            self.account.authority_prefix(h.acked)
        } else {
            None
        }
    }

    /// What isn't sent to `home` for who could read it there: what waits for the person's answer to a change that came
    /// second, and what was written under a change that this home doesn't have. Whatever the reason, whoever that change
    /// removed is still in there, and it may never happen.
    fn held_records(&self, home: &str) -> HeldRecords {
        let mut held = self.account.held_records();
        let acked = self.exchange.homes[home].acked;
        if acked < self.account.head().0 {
            if let Some(there) = self.account.authority_prefix(acked) {
                self.account.hold_for_those_still_in(&there, &mut held);
            }
        }
        held
    }

    fn record_waits_for_authority(
        &self,
        home: &str,
        bytes: &[u8],
        prefix: Option<&crate::v05::history::State>,
    ) -> bool {
        let h = &self.exchange.homes[home];
        (h.authority_refused || h.deferred_authority.is_some())
            && OperationHeader::parse(bytes).is_ok_and(|(header, _)| {
                let auth = self.account.record_authority();
                (h.authority_conflict && header.authority > h.acked)
                    || auth.needs_authority(&header, self.account.epoch_keys(), h.acked, prefix)
            })
    }

    /// Evidence under `history/` is a signed live-stamped header of a member: path, account and
    /// signature are checked here (one signature).
    fn history_is_valid(&self, path: &str, bytes: &[u8]) -> bool {
        let Ok((h, _)) = crate::v05::records::OperationHeader::parse(bytes) else {
            return false;
        };
        if h.live.is_none()
            || &h.account != self.account.id()
            || path
                != format!(
                    "history/{}/{}/{:012}-{}.json",
                    h.author, h.namespace, h.clock, h.id
                )
        {
            return false;
        }
        let Some(m) = self.account.record_authority().member(&h.author) else {
            return false;
        };
        crate::v05::signature::RawEnvelope::parse(
            bytes,
            crate::v05::encoding::bounds::OPERATION_HEADER_BODY,
            false,
        )
        .and_then(|e| crate::v05::records::OperationHeader::verify(&e, &m.request.signing))
        .is_ok()
    }

    /// The chunk paths the admitted blob manifests of the open namespaces name.
    fn admitted_chunk_paths(&self, held: &HeldRecords) -> Result<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        for ns in self.account.record_authority().namespaces().to_vec() {
            if !super::in_scope(&self.options, &ns) || !self.account.is_namespace_open(&ns) || held.section(&ns) {
                continue;
            }
            let mut after = String::new();
            while let crate::model::Outcome::Success { value, .. } =
                self.query(&ns, "blobs", json!({"limit": 1000, "after": after}))?
            {
                let page = value.get("value").cloned().unwrap_or(value);
                let rows = page["blobs"].as_array().cloned().unwrap_or_default();
                for r in &rows {
                    if let Some(d) = r["digest"].as_str() {
                        if let crate::model::Outcome::Success { value: m, .. } =
                            self.blob_manifest(&ns, d)?
                        {
                            out.extend(m.chunks.iter().map(|c| c.path.clone()));
                        }
                    }
                }
                match page["next"].as_str() {
                    Some(n) if !rows.is_empty() => after = n.to_string(),
                    _ => break,
                }
            }
        }
        Ok(out)
    }

    fn plan_pull_records(&mut self, home: &str) {
        let (remote, junk) = {
            let h = self.home_mut(home);
            (h.remote.clone(), h.junk.clone())
        };
        let mut wanted: Vec<(String, String)> = Vec::new();
        for (p, sha) in remote {
            let want = matches!(
                paths::classify(&p),
                Some(paths::Kind::Op { namespace, .. }) if super::in_scope(&self.options, &namespace)
            );
            // Absent here, or present with other bytes than the home lists (0.3 §8.4 step 3:
            // a difference is pulled, judged and reported); never what this home already
            // served as junk.
            let differs = self
                .ix
                .have
                .get(&p)
                .is_none_or(|h| super::hex(&h.sha) != sha)
                || self.repull.contains(&p);
            if want && differs && !junk.contains(&sha) {
                if wanted.len() >= MAX_PULLS_PER_PASS {
                    self.home_mut(home).notes.push(Fault::More {
                        home: home.into(),
                        feed: "records".into(),
                    });
                    break;
                }
                wanted.push((p, sha));
            }
        }
        self.queue_pulls(home, wanted, false);
    }

    /// Queue the pulls of `wanted`: in batches when the home is worth batching for (reads there
    /// need a call each, so a batch of N records saves N - 1 calls and round trips) and is not
    /// known to refuse them, singly otherwise. A lone record is always read singly. `front`
    /// queues them ahead of what is queued (a truncated batch's rest, a fallback).
    fn queue_pulls(&mut self, home: &str, wanted: Vec<(String, String)>, front: bool) {
        let h = self.home_mut(home);
        let batching = h.require_read && h.batch != Some(false) && !h.batch_off_pass;
        let mut items: Vec<Queued> = Vec::new();
        let single = |(path, sha): (String, String)| -> Queued {
            let url = format!("/records/{path}");
            (
                Tag::PullRecord { path, sha },
                Method::Get,
                url,
                vec![],
                vec![],
            )
        };
        if batching && wanted.len() >= 2 {
            for chunk in super::batch::split(wanted) {
                if chunk.len() == 1 {
                    items.extend(chunk.into_iter().map(single));
                    continue;
                }
                let paths: Vec<String> = chunk.iter().map(|(p, _)| p.clone()).collect();
                items.push((
                    Tag::PullBatch { items: chunk },
                    Method::Post,
                    super::batch::BATCH_PATH.into(),
                    super::batch::body(&paths),
                    json_post(),
                ));
            }
        } else {
            items.extend(wanted.into_iter().map(single));
        }
        if front {
            for it in items.into_iter().rev() {
                h.queue.push_front(it);
            }
        } else {
            h.queue.extend(items);
        }
    }

    /// Turn every batch still queued for `home` into single reads (the home refused batches).
    fn unbatch_queue(&mut self, home: &str) {
        let h = self.home_mut(home);
        let queue = std::mem::take(&mut h.queue);
        for it in queue {
            match it.0 {
                Tag::PullBatch { items } => {
                    for (path, sha) in items {
                        let url = format!("/records/{path}");
                        h.queue.push_back((
                            Tag::PullRecord { path, sha },
                            Method::Get,
                            url,
                            vec![],
                            vec![],
                        ));
                    }
                }
                _ => h.queue.push_back(it),
            }
        }
    }

    /// Pull the slots the home lists that differ from ours. Nothing is written here: a value
    /// goes to a slot only after the home's current one was pulled and verified
    /// ([`Engine::plan_live_push`]).
    fn plan_live(&mut self, home: &str) {
        let remote = self.home_mut(home).remote.clone();
        let mut queued = 0usize;
        for (p, sha) in &remote {
            if let Some(paths::Kind::Live { namespace, author, .. }) = paths::classify(p) {
                if !super::in_scope(&self.options, &namespace) {
                    continue;
                }
                // The slot of someone removed says nothing any more: their last position was kept
                // as a record.
                let gone = self.account.record_authority().member(&author);
                if gone.is_some_and(|m| m.revoked_seq.is_some()) {
                    continue;
                }
                let ours = self.ix.live_have.get(p).map(|h| super::hex(&h.sha));
                if ours.as_deref() != Some(sha.as_str()) {
                    if queued >= MAX_LIVE_PULLS_PER_PASS {
                        self.home_mut(home).notes.push(Fault::More {
                            home: home.into(),
                            feed: "live".into(),
                        });
                        break;
                    }
                    queued += 1;
                    self.enqueue(
                        home,
                        Tag::PullLive {
                            path: p.clone(),
                            sha: sha.clone(),
                        },
                        Method::Get,
                        format!("/records/{p}"),
                        vec![],
                        vec![],
                    );
                }
            }
        }
    }

    /// Replace the home's slot values with our heads, only where that is safe (0.3 §8.2): the
    /// home's current value was pulled and verified in this pass and our head's generation is
    /// strictly higher; `If-Match` carries the digest of the value verified. A slot the home
    /// does not hold is created. An older head never replaces a newer value.
    fn plan_live_push(&mut self, home: &str, endpoint: &str) {
        let (remote, verified) = {
            let h = self.home_mut(home);
            (h.remote.clone(), h.verified_live.clone())
        };
        let Identity::Member(me) = self.account.identity() else {
            return;
        };
        let mine: Vec<(String, Vec<u8>, u64)> = self
            .account
            .live_heads()
            .iter()
            .filter(|h| &h.author == me)
            .map(|h| (h.path.clone(), h.bytes.clone(), h.generation))
            .collect();
        let prefix = self.refused_authority_prefix(home);
        let held = self.held_records(home);
        for (p, bytes, generation) in mine {
            let http_path = format!("/records/{p}");
            if !self.can_push_path(endpoint, &http_path)
                || self.record_waits_for_authority(home, &bytes, prefix.as_ref())
                || held.holds(&bytes)
            {
                continue;
            }
            let sha = super::hex(&super::sha(&bytes));
            let cond = match remote.get(&p) {
                Some(r) if *r == sha => continue,
                Some(r) => match verified.get(&p) {
                    Some((g, vsha)) if vsha == r && generation > *g => {
                        ("If-Match".to_string(), format!("\"{r}\""))
                    }
                    _ => continue,
                },
                None => ("If-None-Match".to_string(), "*".to_string()),
            };
            self.enqueue(
                home,
                Tag::PutLive {
                    path: p.clone(),
                    sha,
                    generation,
                },
                Method::Put,
                http_path,
                bytes,
                vec![
                    cond,
                    ("Content-Type".into(), "application/octet-stream".into()),
                ],
            );
        }
    }

    fn plan_pull_blobs(&mut self, home: &str) -> Result<()> {
        let remote = self.home_mut(home).remote.clone();
        let mut namespaces: Vec<String> = self.account.record_authority().namespaces().to_vec();
        namespaces.retain(|n| super::in_scope(&self.options, n));
        let mut seen = BTreeSet::new();
        for ns in namespaces {
            if !self.account.is_namespace_open(&ns) {
                continue;
            }
            for p in self.required_blob_fetches(&ns)? {
                if seen.insert(p.clone()) && self.home_may_hold(&remote, &p) {
                    self.enqueue(
                        home,
                        Tag::PullBlob { path: p.clone() },
                        Method::Get,
                        format!("/records/{p}"),
                        vec![],
                        vec![],
                    );
                }
            }
        }
        Ok(())
    }

    /// Ask that the next pass with `home` check which of the chunks nothing uses it holds, at
    /// most [`MAX_CHECKED_CHUNKS`]. Once such a pass is done without a fault with every home, the host
    /// calls [`Engine::removable_blob_chunks`]; it goes round again until that answers with nothing.
    pub fn exchange_check_unused(&mut self, home: &str) -> Result<()> {
        self.check_ready()?;
        self.account.refuse_call_if_stopped()?;
        self.home_mut(home).check_unused = true;
        Ok(())
    }

    /// Each chunk is asked for by name, so that the answer is of this pass and a feed read for
    /// some namespaces only, which lists no chunk, does not matter. The condition spares the
    /// bytes: 304 says the home holds them.
    fn plan_check_unused(&mut self, home: &str) {
        if !std::mem::take(&mut self.home_mut(home).check_unused) {
            return;
        }
        let unused = self.unused_chunks();
        // A manifest's paths are its publisher's word. Only a chunk that opens with that manifest is
        // its own: one that belongs to a file elsewhere does not, and stays.
        let own = |(path, (ns, digest, index)): (String, (String, String, usize))| {
            let opens = self.ix.listing.contains(&path)
                && matches!(self.blob_chunk(&ns, &digest, index), Ok(BlobRead::Available(_)));
            opens.then_some(path)
        };
        for path in unused.into_iter().filter_map(own).take(MAX_CHECKED_CHUNKS).collect::<Vec<_>>() {
            let name = path.strip_prefix("blobs/").unwrap_or_default();
            let condition = ("If-None-Match".into(), format!("\"{name}\""));
            let url = format!("/records/{path}");
            self.enqueue(
                home,
                Tag::CheckBlob { path },
                Method::Get,
                url,
                vec![],
                vec![condition],
            );
        }
    }

    fn on_check_blob(&mut self, home: &str, path: &str, r: &Response, report: &mut Report) {
        let name = path.strip_prefix("blobs/").unwrap_or_default();
        match r.status {
            304 => {}
            200 if super::hex(&super::sha(&r.body)) == name => {}
            200 => {
                report.faults.push(Fault::Mismatch {
                    home: home.into(),
                    path: path.into(),
                });
                return self.forget_listing(home, path);
            }
            // It lost the chunk or never had it: the next pass uploads it.
            404 => return self.forget_listing(home, path),
            status => {
                return report.faults.push(Fault::Status {
                    home: home.into(),
                    status,
                })
            }
        }
        self.home_mut(home).confirmed.insert(path.to_string());
    }

    /// The chunks every home of the account holds, each by its own word in a pass that was recent
    /// and finished without a fault, and after which every record it listed is loaded here: a
    /// device that let a chunk go can't give it to a home that lacks it. A home that expired, was
    /// removed or is being removed counts for nothing.
    pub(super) fn confirmed_chunks(&self) -> BTreeSet<&String> {
        let now = self.account.now_ms();
        let fresh = (self.account.policy().head_max_age as i64).saturating_mul(1_000);
        let current = self.account.homes();
        let said = current.iter().filter(|info| info.status == "home").map(|info| {
            let h = self.exchange.homes.get(&info.id).filter(|h| {
                h.phase == Phase::Head
                    && h.inflight.is_none()
                    && !h.faulted
                    && h.accepted_head.is_some()
                    && (0..=fresh).contains(&now.saturating_sub(h.heads_requested_ms))
                    && h.remote.keys().all(|p| {
                        !matches!(paths::classify(p), Some(paths::Kind::Op { .. }))
                            || self.ix.have.contains_key(p)
                    })
            });
            h.map(|h| h.confirmed.iter().collect::<BTreeSet<_>>()).unwrap_or_default()
        });
        said.reduce(|a, b| &a & &b).unwrap_or_default()
    }

    /// Queue the pulls of the chunks of one blob this device does not hold and the home lists
    /// (an optional blob is fetched lazily, on first read: 0.3 §7.2). The next
    /// [`Engine::exchange_next`] sends them. Returns how many were queued.
    pub fn exchange_want_blob(
        &mut self,
        home: &str,
        namespace: &str,
        digest: &str,
    ) -> Result<usize> {
        self.check_ready()?;
        self.account.refuse_call_if_stopped()?;
        let manifest = match self.blob_manifest(namespace, digest)? {
            crate::model::Outcome::Success { value, .. } => value,
            crate::model::Outcome::Failure { detail, .. } => {
                return Err(crate::v05::Failure::Unavailable(detail))
            }
        };
        let remote = self.home_mut(home).remote.clone();
        let mut n = 0;
        for c in &manifest.chunks {
            let held = matches!(
                self.source.read_blob(&c.path),
                Ok(crate::blobs::BlobRead::Available(_))
            );
            if held {
                continue;
            }
            let may_hold = self.home_may_hold(&remote, &c.path);
            let lacks = &mut self.home_mut(home).lacks;
            if !may_hold {
                lacks.insert(c.path.clone());
            } else {
                // Only an answer to this request counts.
                lacks.remove(&c.path);
                self.enqueue(
                    home,
                    Tag::PullBlob {
                        path: c.path.clone(),
                    },
                    Method::Get,
                    format!("/records/{}", c.path),
                    vec![],
                    vec![],
                );
                n += 1;
            }
        }
        Ok(n)
    }

    /// Whether `home` answered, since [`Engine::exchange_want_blob`] asked it, that it does not hold a
    /// chunk of this blob that is not here either.
    pub fn exchange_lacks_blob(&self, home: &str, namespace: &str, digest: &str) -> Result<bool> {
        let crate::model::Outcome::Success { value, .. } = self.blob_manifest(namespace, digest)? else {
            return Ok(false);
        };
        let lacks = self.exchange.homes.get(home).map(|h| &h.lacks);
        Ok(value.chunks.iter().any(|c| lacks.is_some_and(|lacks| lacks.contains(&c.path))
            && !matches!(self.source.read_blob(&c.path), Ok(crate::blobs::BlobRead::Available(_)))))
    }

    // -----------------------------------------------------------------------------------------

    /// Consume the answer to the request with `ticket`. Everything the home sent is verified
    /// before it changes anything; faults are returned, never followed.
    pub fn exchange_answer(
        &mut self,
        home: &str,
        ticket: u64,
        response: Response,
    ) -> Result<Report> {
        let answered = self.exchange_answer_inner(home, ticket, response);
        if answered.as_ref().map_or(true, |r| !r.faults.is_empty()) {
            if let Some(h) = self.exchange.homes.get_mut(home) {
                h.faulted = true;
            }
        }
        let mut report = answered?;
        self.store_unsaved_branch(&mut report);
        // Once all the home says it has is known, and once the history says who is out.
        let listing = self.exchange.homes.get(home).is_some_and(|h| h.queue.iter().any(|(tag, ..)| matches!(tag, Tag::Changes)));
        if self.exchange.counted_at != Some(self.account.head().0) && !listing {
            self.settle_uncounted(&mut report.changes)?;
        }
        Ok(report)
    }

    /// Entries on the verified branch that this engine holds but never stored: one taken later
    /// than it arrived (held for its time, such as a recording of a transition that comes due
    /// just after the pull, and taken by `advance`) has no store of its own. Stored here under
    /// its seq, so the history on the device's medium never falls behind what the engine
    /// verified, and a relaunch does not take a recorded transition for a pending one.
    fn store_unsaved_branch(&mut self, report: &mut Report) {
        let branch = self.account.branch_digests();
        let Some(last) = branch.len().checked_sub(1) else {
            return;
        };
        // Where an entry lost to another, a path says only that some entry of its seq is stored.
        let some_lost = self.account.objects().entries.len() > branch.len();
        if !some_lost
            && self
                .ix
                .have
                .contains_key(&format!("authority/{:08}.json", last + 1))
        {
            return;
        }
        let held: BTreeMap<String, Vec<u8>> = self
            .account
            .objects()
            .entries
            .iter()
            .filter_map(|e| {
                crate::v05::history::envelope::AuthEnvelope::parse(
                    e,
                    crate::v05::encoding::bounds::AUTHORITY_BODY,
                    crate::v05::encoding::bounds::AUTHORITY_BODY.saturating_mul(2),
                    false,
                )
                .ok()
                .map(|env| (env.digest, e.clone()))
            })
            .collect();
        let missing: Vec<(String, Vec<u8>)> = branch
            .iter()
            .enumerate()
            .filter_map(|(i, d)| {
                if !some_lost && self.ix.have.contains_key(&format!("authority/{:08}.json", i + 1)) {
                    return None;
                }
                let bytes = held.get(d)?;
                let path = self.entry_path(i as u64 + 1, d, bytes);
                (!self.ix.have.contains_key(&path)).then(|| (path, bytes.clone()))
            })
            .collect();
        for (path, bytes) in missing {
            self.ix.have.insert(
                path.clone(),
                Have {
                    sha: super::sha(&bytes),
                    version: None,
                },
            );
            self.ix.listing.insert(path.clone());
            report.store.push((path, bytes));
        }
    }

    fn exchange_answer_inner(
        &mut self,
        home: &str,
        ticket: u64,
        response: Response,
    ) -> Result<Report> {
        self.check_ready()?;
        // An answer to a request made before the account stopped is discarded, its ticket with it:
        // nothing it carries is merged (§1 "A stop"). `exchange_abort` stays allowed.
        if self.account.stop_seq().is_some() {
            if let Some(h) = self.exchange.homes.get_mut(home) {
                if h.inflight.as_ref().is_some_and(|(t, _)| *t == ticket) {
                    h.inflight = None;
                    h.last_item = None;
                }
            }
            self.account.refuse_call_if_stopped()?;
        }
        let tag = {
            let h = self
                .exchange
                .homes
                .get_mut(home)
                .ok_or_else(|| malformed("no pass with this home"))?;
            match h.inflight.take() {
                Some((t, tag)) if t == ticket => tag,
                other => {
                    h.inflight = other;
                    return Err(malformed("not the request outstanding for this home"));
                }
            }
        };
        self.note_answered(home, &tag, &response);
        let mut report = Report::default();
        let pulls = matches!(tag, Tag::PullRecord { .. } | Tag::PullBatch { .. });
        // A 401/403 can challenge a single read. Retry that read with a fresh call.
        if let Tag::PeerHead { peer, .. } = &tag {
            self.home_mut(home).last_item = None;
            self.on_peer_head(peer, &response, &mut report)?;
            return Ok(report);
        }
        // A busy home (429, or 503 with `Retry-After`) is asked nothing more this pass, whatever
        // the request was: a batch is not split into single reads against it. What was pulled is
        // kept, and the host is handed the time to try again (`exchange_retry_at`).
        // A head the home says it cannot sign yet (a 503 for `/head` that names a result, as at a
        // fork) does not end the pass: it goes on to the history, which is how a device learns
        // why. Any other body, as a proxy's page, is no such word: that home is busy.
        let full = full_for_its_writer(&tag, &response);
        let busy = if matches!(tag, Tag::Head | Tag::RefreshHead)
            && response.status == 503
            && names_a_result(&response.body)
        {
            None
        } else if full {
            // Only what one writer writes without effect has no more room today (`on_full`). The rest goes on.
            None
        } else {
            busy_delay_ms(&response)
        };
        if let Some(delay) = busy {
            let now = self.account.now_ms();
            let jitter = self.busy_jitter(home, ticket, delay);
            let h = self.home_mut(home);
            h.busy_until = Some(now.saturating_add(delay).saturating_add(jitter));
            h.last_item = None;
            report.faults.push(Fault::Status {
                home: home.into(),
                status: response.status,
            });
            self.halt(home);
            if pulls {
                self.flush_pulled(home, &mut report)?;
            }
            return Ok(report);
        }
        // Who follows is asked beside the pass: only a missing call is answered, and no refusal of
        // it ends the pass.
        if tag == Tag::Readers {
            let h = self.home_mut(home);
            let item = h.last_item.take();
            if response.status == 401 && !h.carried_call {
                h.require_read = true;
                h.queue.extend(item);
            } else {
                self.on_readers(home, &response);
            }
            return Ok(report);
        }
        // A batch carried its own call: its refusal is the batch's (`on_batch`), never a reason
        // to ask for a call or to end the pass.
        if matches!(response.status, 401 | 403)
            && !matches!(tag, Tag::PullBatch { .. } | Tag::PushAuthority { .. })
        {
            let item = self.home_mut(home).last_item.take();
            let carried = self.home_mut(home).carried_call;
            // 401 asks for a call (§14: "a request that needs a call and carries none is answered 401").
            // A named 403 refuses an individual PUT, including one that carried a call.
            // For other requests, preserve the read challenge and signed-call handling.
            if response.status == 403
                && (!carried || item.as_ref().is_some_and(|i| i.1 == Method::Put))
            {
                if let Some(code) = refusal_result(&response.body) {
                    report.faults.push(Fault::Refused {
                        home: home.into(),
                        what: item
                            .as_ref()
                            .map(|i| format!("{} {}", i.1.as_str(), i.2))
                            .unwrap_or_default(),
                        code,
                    });
                    return Ok(report);
                }
            }
            if let (Some(item), false, false) = (item.as_ref(), carried, is_public(&tag)) {
                if item.1 == Method::Get {
                    let h = self.home_mut(home);
                    h.require_read = true;
                    h.queue.push_front(item.clone());
                    return Ok(report);
                }
            }
            // A home signs no head over the close of a library and then answers a member nothing but the
            // history, so the head of this pass can hide the close. Ask once, unless the home said to wait.
            let hides = matches!(tag, Tag::PullPending | Tag::Changes)
                && response.status == 403
                && carried
                && header(&response, "Retry-After").is_none();
            if hides && !std::mem::replace(&mut self.home_mut(home).asked_past_head, true) {
                let h = self.home_mut(home);
                h.queue.clear();
                h.accepted_head = None;
                h.phase = Phase::PushAuthority;
                self.plan(home, "", Phase::PullAuthority)?;
                return Ok(report);
            }
            let method = item.map_or(Method::Get, |i| i.1);
            let audience = self
                .account
                .homes()
                .into_iter()
                .find(|h| h.id == home)
                .and_then(|h| h.endpoints.first().map(|e| base_of(e)))
                .unwrap_or_default();
            report.faults.push(Fault::Unauthorized {
                home: home.into(),
                purpose: purpose_of(method),
                audience,
            });
            self.halt(home);
            if pulls {
                self.flush_pulled(home, &mut report)?;
            }
            return Ok(report);
        }
        match tag {
            Tag::Head | Tag::RefreshHead => {
                let refresh = tag == Tag::RefreshHead;
                // The authority pull can still catch up to a later head between its pages.
                let authority_pull_pending = self.home_mut(home).phase == Phase::PushAuthority;
                self.on_head(
                    home,
                    &response,
                    refresh && !authority_pull_pending,
                    &mut report,
                )?;
                if refresh && !report.faults.is_empty() {
                    self.halt(home);
                }
            }
            Tag::HeadAfterLate => {
                self.on_head(home, &response, false, &mut report)?;
                if response.status == 200 {
                    self.set_late_aside(home, response.body, &mut report)?;
                }
            }
            Tag::PeerHead { .. } | Tag::Readers => {}
            Tag::PullAuthority => self.on_pull_authority(home, &response, &mut report)?,
            Tag::PullSplit => self.on_pull_split(home, &response, &mut report)?,
            Tag::PushAuthority { last } => {
                self.on_push_authority(home, last, &response, &mut report)?
            }
            Tag::PullPending => self.on_pull_pending(home, &response, &mut report)?,
            Tag::PushPending { digests, receipts } => {
                self.on_push_pending(home, &digests, &receipts, &response, &mut report)?
            }
            Tag::Changes => self.on_changes(home, &response, &mut report)?,
            Tag::PullRecord { path, sha } => {
                self.on_pull_record(home, &path, &sha, &response, &mut report)?
            }
            Tag::PullBatch { items } => self.on_batch(home, items, &response, &mut report)?,
            Tag::PutRecord { path, sha } => {
                if full {
                    self.on_full(home, &path, &response);
                }
                self.on_put(home, &path, &sha, false, &response, &mut report)
            }
            Tag::PutBlob { path } => self.on_put(home, &path, "", false, &response, &mut report),
            Tag::PullBlob { path } => self.on_pull_blob(home, &path, &response, &mut report),
            Tag::CheckBlob { path } => self.on_check_blob(home, &path, &response, &mut report),
            Tag::PullLive { path, sha } => {
                self.on_pull_live(home, &path, &sha, &response, &mut report)?
            }
            Tag::PutLive {
                path,
                sha,
                generation,
            } => {
                if matches!(response.status, 200 | 201) {
                    let g = self
                        .home_mut(home)
                        .home_live
                        .entry(path.clone())
                        .or_default();
                    *g = (*g).max(generation);
                }
                self.on_put(home, &path, &sha, true, &response, &mut report)
            }
            Tag::GenesisCheck { sha } => self.on_genesis(home, &sha, &response, &mut report)?,
        }
        report
            .faults
            .extend(std::mem::take(&mut self.home_mut(home).notes));
        // What the pulls of this pass fetched and verified is judged and taken on its own
        // merits once the last queued pull has been answered, whether that answer was a record,
        // a 404, junk or a wrong digest: one bad answer costs only itself (0.3 §8.4 step 3).
        if pulls
            && !self
                .home_mut(home)
                .queue
                .iter()
                .any(|q| matches!(q.0, Tag::PullRecord { .. } | Tag::PullBatch { .. }))
        {
            self.flush_pulled(home, &mut report)?;
        }
        Ok(report)
    }

    /// Up to a quarter of `delay`, at most a minute, from this device's identity, the home, the
    /// time and the ticket: devices a home turned away together come back spread out.
    fn busy_jitter(&self, home: &str, ticket: u64, delay: i64) -> i64 {
        let me = match self.account.me() {
            crate::v05::account::Standing::Controller(c) => c.id,
            crate::v05::account::Standing::Member(m) => m.member.id,
            crate::v05::account::Standing::Unknown(id) => id,
        };
        let seed = format!(
            "colophon/busy-jitter\n{me}\n{home}\n{}\n{ticket}",
            self.account.now_ms()
        );
        let d = super::sha(seed.as_bytes());
        let x = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
        let bound = u64::try_from((delay / 4).clamp(0, BUSY_JITTER_CAP_MS)).unwrap_or(0);
        i64::try_from(x % bound.saturating_add(1)).unwrap_or(0)
    }

    fn halt(&mut self, home: &str) {
        let h = self.home_mut(home);
        h.halted = true;
        h.faulted = true;
        h.queue.clear();
    }

    fn merge_objects(&mut self, objects: Objects, report: &mut Report, home: &str) -> Result<()> {
        if objects.entries.is_empty() && objects.pending.is_empty() && objects.heads.is_empty() {
            return Ok(());
        }
        // The home that called an entry late has it after all once it signs a head over it. Another home's
        // word changes nothing: the one that decides refused it, and the library went on without it.
        let mut heads = objects.heads.clone();
        heads.extend(self.home_mut(home).ahead.clone());
        let late = if heads.is_empty() { Vec::new() } else { self.account.late_entries() };
        let asked = !late.is_empty() && decides(&self.exchange_homes(), home);
        for digest in late.into_iter().filter(|_| asked) {
            if !self.account.stands_by_late(home, &digest, &objects.entries, &heads)? {
                continue;
            }
            if let Some(changes) = self.account.note_late(&digest, false)? {
                super::absorb(&mut report.changes, changes);
            }
        }
        let now = self.account.now_ms();
        let claimed = match objects.heads.as_slice() {
            [head] => claimed_head(head),
            _ => None,
        };
        let head = claimed.as_ref().and_then(|_| objects.heads.first().cloned());
        let faults_before = report.faults.len();
        let served: BTreeSet<String> =
            objects.entries.iter().filter_map(|bytes| Some(parse_entry(bytes).ok()?.env.digest)).collect();
        let mut pending = objects.pending.clone();
        // Store dependencies first so an interrupted host write can be reopened safely.
        pending.sort_by_key(|bytes| receipt(bytes).is_ok());
        let pending_before = self.account.objects().pending.len();
        let (c, intake) = self.account.merge_intake(
            Incoming {
                objects,
                records: Vec::new(),
            },
            now,
            false,
        )?;
        let pending_grew = pending_before != self.account.objects().pending.len();
        // Only what came to stand: a home can serve anything, and a later place is not this entry's.
        let stands = (!served.is_empty()).then(|| self.account.branch_digests().iter().rposition(|digest| served.contains(digest)));
        let stands = stands.flatten();
        if let Some(at) = stands.filter(|_| decides(&self.exchange_homes(), home)) {
            self.account.note_recorded(at as u64 + 1);
        }
        self.note_intake(&intake, &c, pending_grew);
        self.note_receipts(&pending);
        self.store_pending(&pending, report);
        self.store_promoted(intake, report);
        for (_, code) in &c.heads.refused {
            // A head that names an entry we do not hold yet is `unavailable`, not wrong: the
            // pass pulls the history first, and a head that is ahead of it waits for the next.
            if code == "unavailable" {
                continue;
            }
            // The entry that closes a library ends its homes' own standing, so no head over it can
            // be checked: whoever just read that entry has all there is to read.
            if self.account.is_combined_frozen() && !code.contains("rollback") && !code.contains("fork") {
                continue;
            }
            report.faults.push(if code.contains("rollback") {
                Fault::Rollback { home: home.into() }
            } else if code.contains("fork") {
                Fault::Fork { home: home.into() }
            } else {
                Fault::BadObject {
                    home: home.into(),
                    code: code.clone(),
                }
            });
        }
        if c.foreign > 0 {
            report
                .faults
                .push(Fault::ForeignAccount { home: home.into() });
        }
        // Also the head a home answers an upload with says how far it holds our history.
        if report.faults.len() == faults_before
            && c.heads.accepted.iter().any(|h| h == home)
            && claimed.is_some()
        {
            self.home_mut(home).accepted_head = claimed;
            if let Some(head) = head.filter(|_| decides(&self.exchange_homes(), home)) {
                self.keep_furthest(home, head, report);
            }
        }
        super::absorb(&mut report.changes, c);
        Ok(())
    }

    fn note_intake(&mut self, intake: &Intake, changes: &Changes, pending_grew: bool) {
        self.exchange.intake_skipped |= intake.skipped;
        let authority_changed =
            changes.authority.seq.0 != changes.authority.seq.1 || changes.authority.reorganized;
        if self.exchange.intake_skipped && (authority_changed || pending_grew) {
            self.retry_intake();
        }
    }

    fn retry_intake(&mut self) {
        for h in self.exchange.homes.values_mut() {
            h.retry_pending = true;
            h.retry_changes = true;
        }
        self.exchange.intake_skipped = false;
    }

    pub(super) fn resume_intake(&mut self, dependencies_changed: bool) {
        // The waiting queue was in memory. Reuse the normal retry trigger for its lost items.
        if dependencies_changed {
            self.retry_intake();
        } else {
            self.exchange.intake_skipped = true;
        }
    }

    // Source merges have no stores to return. Index matching source bytes now and relist
    // for any home objects that became verifiable during the source merge.
    pub(super) fn note_local_intake(&mut self, intake: Intake, changes: &Changes) {
        self.note_intake(&intake, changes, !changes.pending.added.is_empty());
        for (path, bytes) in promoted_files(intake) {
            let digest = super::sha(&bytes);
            if self.ix.have.get(&path).is_some_and(|h| h.sha == digest) {
                continue;
            }
            if self.ix.listing.contains(&path)
                && self
                    .exchange_record(&path)
                    .is_some_and(|(_, sha)| sha == digest)
            {
                let version = self.version_of(&path);
                self.ix.unread.remove(&path);
                self.ix.have.insert(
                    path,
                    Have {
                        sha: digest,
                        version,
                    },
                );
            } else {
                self.retry_intake();
            }
        }
    }

    /// Store those of `entries` that the verifier took (on its branch).
    fn store_taken(&mut self, entries: &[Vec<u8>], report: &mut Report) {
        let branch = self.account.branch_digests().to_vec();
        for e in entries {
            let Ok(env) = crate::v05::history::envelope::AuthEnvelope::parse(
                e,
                crate::v05::encoding::bounds::AUTHORITY_BODY,
                crate::v05::encoding::bounds::AUTHORITY_BODY.saturating_mul(2),
                false,
            ) else {
                continue;
            };
            if let Some(i) = branch.iter().position(|d| *d == env.digest) {
                let path = self.entry_path(i as u64 + 1, &env.digest, e);
                if !self.ix.have.contains_key(&path) {
                    self.ix.have.insert(path.clone(), Have { sha: super::sha(e), version: None });
                    self.ix.listing.insert(path.clone());
                    report.store.push((path, e.clone()));
                }
            }
        }
    }

    fn store_promoted(&mut self, intake: Intake, report: &mut Report) {
        self.note_receipts(&intake.receipts);
        for (path, bytes) in promoted_files(intake) {
            if !matches!(paths::classify(&path), Some(paths::Kind::Op { .. }))
                || self
                    .account
                    .verdict_of(&path, &bytes)
                    .is_some_and(|c| !super::is_not_a_record(&c))
            {
                self.store_intake_file(path, bytes, report);
            }
        }
    }

    fn store_pending(&mut self, pending: &[Vec<u8>], report: &mut Report) {
        for bytes in pending {
            if self.account.objects().pending.binary_search(bytes).is_ok() {
                if let Some(path) = verified_pending_path(bytes) {
                    self.store_intake_file(path, bytes.clone(), report);
                }
            }
        }
    }

    fn store_intake_file(&mut self, path: String, bytes: Vec<u8>, report: &mut Report) {
        if !self.ix.have.contains_key(&path) {
            self.ix.have.insert(
                path.clone(),
                Have {
                    sha: super::sha(&bytes),
                    version: None,
                },
            );
            self.ix.listing.insert(path.clone());
            self.ix.unread.remove(&path);
            self.repull.remove(&path);
            report.store.push((path, bytes));
        }
    }

    fn on_head(
        &mut self,
        home: &str,
        r: &Response,
        authority_already_pulled: bool,
        report: &mut Report,
    ) -> Result<()> {
        if matches!(r.status, 200 | 404) {
            let says = header(r, readers::HEADER).map(|v| readers::parse_header(v).0);
            let h = self.home_mut(home);
            h.keeps_readers = says.is_some();
            h.reads = Some(says.unwrap_or(0));
            let version = header(r, "Colophon-Version")
                .filter(|v| v.len() <= 64)
                .and_then(|v| semver::Version::parse(v).ok());
            let h = self.home_mut(home);
            if let Some(deferred) = &mut h.deferred_authority {
                let baseline = h
                    .advertised_version
                    .as_deref()
                    .and_then(|v| semver::Version::parse(v).ok());
                if let Some(newer) =
                    version.filter(|v| baseline.is_some_and(|old| v.cmp_precedence(&old).is_gt()))
                {
                    // Keep the higher version across refusals during a rolling upgrade.
                    h.advertised_version = Some(newer.to_string());
                    deferred.delay_seconds = 0;
                    deferred.retry_at = i64::MIN;
                }
            } else {
                h.advertised_version = version.map(|v| v.to_string());
            }
        }
        match r.status {
            404 => {}
            200 => {
                if r.body.len() > crate::v05::encoding::bounds::HEAD_BODY * 2 {
                    report.faults.push(Fault::Malformed {
                        home: home.into(),
                        why: "an oversized head".into(),
                    });
                    self.halt(home);
                    return Ok(());
                }
                // A mid-pass head ahead of us requires a new pass to pull authority before
                // we send any more calls. The initial head can use this pass's authority pull.
                self.judge_head(home, r.body.clone(), authority_already_pulled, report)?;
            }
            s => report.faults.push(Fault::Status {
                home: home.into(),
                status: s,
            }),
        }
        Ok(())
    }

    /// Another home's head, fetched for a call's quorum: taken if the account accepts it, and
    /// otherwise reported against that home (never ending this home's pass). A head ahead of the
    /// held history is kept as held and judged again by the next verification.
    fn on_peer_head(&mut self, peer: &str, r: &Response, report: &mut Report) -> Result<()> {
        match r.status {
            200 if r.body.len() <= crate::v05::encoding::bounds::HEAD_BODY * 2 => {
                let o = Objects {
                    heads: vec![r.body.clone()],
                    ..Default::default()
                };
                // The peer's own pass says what this device read from it.
                let own = self.home_mut(peer).accepted_head.take();
                self.merge_objects(o, report, peer)?;
                self.home_mut(peer).accepted_head = own;
            }
            200 => report.faults.push(Fault::Malformed {
                home: peer.into(),
                why: "an oversized head".into(),
            }),
            404 => {}
            s => report.faults.push(Fault::Status {
                home: peer.into(),
                status: s,
            }),
        }
        Ok(())
    }

    /// Judge the home's head. The head is fetched first in a pass, so that a call can be built
    /// for what follows (§12.3 step 4 needs fresh heads); a head that names an entry the account
    /// does not hold yet is not wrong (§13.3: the verifier fetches further), and is judged again
    /// once the authority pull is complete (`last`). Only then is it `HeadAhead`.
    fn judge_head(
        &mut self,
        home: &str,
        body: Vec<u8>,
        last: bool,
        report: &mut Report,
    ) -> Result<()> {
        let claimed = claimed_head(&body);
        let before = report.faults.len();
        let refused_before = report.changes.heads.refused.len();
        let accepted_before = report.changes.heads.accepted.len();
        let o = Objects {
            heads: vec![body.clone()],
            ..Default::default()
        };
        self.merge_objects(o, report, home)?;
        let ahead = report.changes.heads.refused
            [refused_before.min(report.changes.heads.refused.len())..]
            .iter()
            .any(|(_, c)| c == "unavailable");
        if ahead {
            if last {
                // The head names an entry the pass could not fetch: it is ahead of what the home
                // serves (§13.3: not wrong, but not to be hidden).
                report.faults.push(Fault::HeadAhead { home: home.into() });
            } else {
                let h = self.home_mut(home);
                h.ahead = Some(body.clone());
                h.accepted_head = None;
            }
        }
        if report.faults.len() == before {
            // A head the verifier accepted says how far the home holds our history; it bounds
            // what we push and is evidence of nothing else.
            let accepted = report.changes.heads.accepted
                [accepted_before.min(report.changes.heads.accepted.len())..]
                .iter()
                .any(|h| h == home);
            if let (Some((s, _)), true) = (claimed, accepted) {
                let verified = self.account.head().0;
                let h = self.home_mut(home);
                h.acked = h.acked.max(s.min(verified));
            }
        } else if report.faults[before..] == [Fault::Fork { home: home.into() }]
            && self.home_mut(home).split.is_none()
        {
            // The home may hold the entry that stands where we hold one that lost: ask before
            // calling it a fork.
            report.faults.truncate(before);
            self.read_split(home, body);
        } else if !report.faults[before..]
            .iter()
            .all(|f| matches!(f, Fault::HeadAhead { .. }))
        {
            self.halt(home);
        }
        Ok(())
    }

    /// Read the home's side of a split before anything else of this pass: `head` stands on it.
    fn read_split(&mut self, home: &str, head: Vec<u8>) {
        let h = self.home_mut(home);
        h.queue.clear();
        h.split = Some(Split {
            head,
            after: h.acked,
            entries: Vec::new(),
        });
        self.plan_pull_split(home);
    }

    fn plan_pull_split(&mut self, home: &str) {
        let Some(split) = &self.home_mut(home).split else {
            return;
        };
        let after = split.after + split.entries.len() as u64;
        self.enqueue(
            home,
            Tag::PullSplit,
            Method::Get,
            format!("/authority?after={after}&limit={PAGE}"),
            vec![],
            vec![],
        );
    }

    /// The home's side of a split. Once all of it is read, the history verifier chooses with the
    /// home's head beside it (§8.6); what it doesn't choose stays a fork.
    fn on_pull_split(&mut self, home: &str, r: &Response, report: &mut Report) -> Result<()> {
        let fork = Fault::Fork { home: home.into() };
        let page = (r.status == 200)
            .then(|| body_json(r).ok())
            .flatten()
            .and_then(|v| Some((authority_entries(&v).ok()?, v["more"].as_bool().unwrap_or(false))));
        let Some((page, more)) = page else {
            report.faults.push(fork);
            self.halt(home);
            return Ok(());
        };
        let Some(mut split) = self.home_mut(home).split.take() else {
            return Ok(());
        };
        let branch = self.account.branch_digests();
        if split.entries.is_empty() {
            let joins = page.first().and_then(|e| parse_entry(e).ok()).is_some_and(|e| {
                e.seq == split.after + 1
                    && (e.seq == 1 || branch.get(split.after as usize - 1) == e.previous.as_ref())
            });
            if !joins && !page.is_empty() && split.after > 0 {
                // It split earlier than what the home was known to hold.
                split.after = split.after.saturating_sub(PAGE as u64);
                self.home_mut(home).split = Some(split);
                self.plan_pull_split(home);
                return Ok(());
            }
        }
        let none_new = page.is_empty();
        split.entries.extend(page);
        if more && !none_new && split.entries.len() < MAX_SPLIT_ENTRIES {
            self.home_mut(home).split = Some(split);
            self.plan_pull_split(home);
            return Ok(());
        }
        let was = branch.to_vec();
        let entries = split.entries;
        self.home_mut(home).split = Some(Split {
            head: Vec::new(),
            after: split.after,
            entries: Vec::new(),
        });
        self.merge_objects(
            Objects {
                entries: entries.clone(),
                heads: vec![split.head.clone()],
                ..Default::default()
            },
            report,
            home,
        )?;
        let now = self.account.branch_digests().to_vec();
        if now.iter().zip(&was).all(|(a, b)| a == b) {
            // Ours stands, or nothing could be chosen: `merge_objects` said so of the head.
            if !report.faults.contains(&fork) {
                report.faults.push(fork);
            }
            self.halt(home);
            return Ok(());
        }
        // Ours stays where it is, and what stands is kept beside it with the head that decided, so
        // nothing is lost however the save ends and whoever opens these files comes to the same.
        for e in &entries {
            let Ok(entry) = parse_entry(e) else { continue };
            let i = usize::try_from(entry.seq).unwrap_or(usize::MAX);
            if i == 0 || now.get(i - 1) != Some(&entry.env.digest) || was.get(i - 1) == now.get(i - 1) {
                continue;
            }
            let path = self.entry_path(entry.seq, &entry.env.digest, e);
            self.store_intake_file(path, e.clone(), report);
        }
        self.keep_head(home, split.head.clone(), report);
        self.judge_head(home, split.head, true, report)
    }

    /// Store the head that decided between two entries, for whoever opens these files alone.
    fn keep_head(&mut self, home: &str, head: Vec<u8>, report: &mut Report) {
        let path = format!("{}/{home}.json", paths::HEADS);
        self.ix.listing.insert(path.clone());
        let have = Have { sha: super::sha(&head), version: None };
        self.ix.have.insert(path.clone(), have);
        report.store.retain(|(stored, _)| stored != &path);
        report.store.push((path, head));
    }

    /// The head file at `path` as it is now, whichever engine wrote it last, also one that came since the files were
    /// listed. `None` where there is none, and an error where it is there and can't be read now.
    fn head_beside(&self, path: &str) -> crate::Result<Option<Vec<u8>>> {
        match self.ix.listing.contains(path) {
            true => self.source.read(path).map(Some),
            false => self.source.read_unlisted(path),
        }
    }

    /// Keep this `head` of the home that decides if it says more than the one beside the files: that the home has more of
    /// the history, or, of a change that came too late, that it doesn't have it. So another engine on these files knows
    /// what the home had, though it was told to this one, and a write that was lost is made up for.
    fn keep_furthest(&mut self, home: &str, head: Vec<u8>, report: &mut Report) {
        let Some((seq, digest)) = claimed_head(&head) else { return };
        // It had more, for all this device knows, so this is no word on how far it came: whoever opens the files next would
        // take it for that.
        if self.account.had_beyond(home, seq) {
            return;
        }
        if self.home_mut(home).kept_seq >= seq && !self.account.has_late() {
            return;
        }
        let path = format!("{}/{home}.json", paths::HEADS);
        let stored = report.store.iter().find(|(stored, _)| stored == &path).map(|(_, bytes)| bytes.clone());
        let kept = match stored {
            Some(stored) => Some(stored),
            None => match self.head_beside(&path) {
                Ok(kept) => kept,
                // It is there and can't be read now: the next pass looks again.
                Err(_) => return,
            },
        };
        // What this home didn't sign says nothing, whatever it claims.
        let known = kept.as_deref().filter(|kept| self.account.signed_by(home, kept)).and_then(|kept| {
            let (seq, digest) = claimed_head(kept)?;
            Some((seq, digest, claims(kept)?.1))
        });
        if let Some((known_seq, known_digest, known_issued)) = known {
            let beside = usize::try_from(known_seq).ok().and_then(|n| self.account.branch_digests().get(n.checked_sub(1)?));
            // It speaks of entries that lost, which nobody needs to hear any more, unless the home had them after all.
            let lost = beside.is_some_and(|d| *d != known_digest) && !self.account.holds_late(&known_digest);
            let issued = claims(&head).map_or(0, |(_, issued)| issued);
            let more = known_digest == digest && self.account.proves_more(&digest, issued, known_issued);
            if seq <= known_seq && !lost && !more {
                self.home_mut(home).kept_seq = known_seq;
                return;
            }
        }
        self.home_mut(home).kept_seq = seq;
        self.keep_head(home, head, report);
    }

    // Each home may serve only its own displaced recording. Advancing
    // over a missing signed claim would prevent the signer from asking
    // the next home for proof. Admit the prefix and keep that slot open.
    fn complete_recordings(&mut self, page: &mut Objects) -> Result<Option<Fault>> {
        use crate::v05::heads::{verify_head_ahead, HeadContext};

        let held = self.account.head().0;
        let mut slots = BTreeMap::new();
        let mut present = BTreeSet::new();
        for (i, bytes) in page.entries.iter().enumerate() {
            let Ok(e) = parse_entry(bytes) else { continue };
            if e.seq <= held {
                continue;
            }
            // A signed entry may displace a recording (§8.6). Check its slot
            // even on a page containing no recording, but never stage it.
            let slot = slots.entry(e.seq).or_insert_with(BTreeMap::new);
            if e.env.primary.is_none() && matches!(e.kind.as_str(), "activate" | "vetoed" | "final")
            {
                slot.insert(e.env.digest.clone(), i);
            }
            present.insert(e.env.digest);
        }
        if slots.is_empty() {
            return Ok(None);
        }
        let st = self.account.record_authority().state();
        let now_ms = self.account.now_ms();
        let homes = st.current_home_keys(now_ms);
        let ctx = HeadContext {
            account: st.account(),
            history: st.history(),
            homes: &homes,
            now_ms,
        };
        let heads: Vec<_> = self
            .account
            .objects()
            .heads
            .iter()
            .filter_map(|bytes| verify_head_ahead(bytes, ctx).ok())
            .filter(|h| slots.contains_key(&h.seq()))
            .collect();
        let staged = &mut self.exchange.recordings;
        // Claims are by sequence. A fork page can have several predecessors
        // there. Restore all claimed candidates and let history check ancestry.
        for (digest, bytes) in &staged.bodies {
            if heads
                .iter()
                .any(|h| h.seq() == staged.seq && h.digest() == digest)
                && present.insert(digest.clone())
            {
                page.entries.push(bytes.clone());
            }
        }
        let missing: BTreeMap<_, _> = heads
            .iter()
            .filter(|h| !present.contains(h.digest()))
            .map(|h| (h.seq(), h.by()))
            .collect();
        let Some((&first, _)) = missing.first_key_value() else {
            return Ok(None);
        };
        let Some(seq) = self
            .account
            .first_unresolved(page, missing.keys().copied())?
        else {
            return Ok(None);
        };
        if staged.seq != seq {
            staged.seq = seq;
            staged.bodies.clear();
        }
        let home = missing[&seq].to_owned();
        let claims: BTreeSet<_> = heads
            .iter()
            .filter(|h| h.seq() == seq)
            .map(|h| h.digest())
            .collect();
        let fault = if claims.len() > PAGE {
            Fault::NoProgress {
                home,
                feed: "authority recording limit".into(),
                code: None,
            }
        } else {
            staged.bodies.retain(|d, _| claims.contains(d.as_str()));
            for (digest, &i) in &slots[&seq] {
                if claims.contains(digest.as_str()) {
                    staged
                        .bodies
                        .entry(digest.clone())
                        .or_insert_with(|| page.entries[i].clone());
                }
            }
            Fault::HeadAhead { home }
        };
        page.entries
            .retain(|b| parse_entry(b).is_ok_and(|e| e.seq < seq));
        // Keep gathering the first unresolved recording, even if truncation
        // removed the activation needed to admit an earlier resolved slot.
        if seq > first
            && self
                .account
                .first_unresolved(page, missing.range(..seq).map(|(&s, _)| s))?
                .is_some()
        {
            page.entries
                .retain(|b| parse_entry(b).is_ok_and(|e| e.seq < first));
        }
        Ok(Some(fault))
    }

    fn on_pull_authority(&mut self, home: &str, r: &Response, report: &mut Report) -> Result<()> {
        let bad = |this: &mut Self, report: &mut Report, f: Fault| {
            report.faults.push(f);
            this.halt(home);
        };
        // A home that holds nothing of this account yet (not appointed: a first upload is still
        // to come, §13.1) serves no history (404): there is nothing to pull, and the push follows.
        if r.status == 404 && self.home_mut(home).acked == 0 {
            return Ok(());
        }
        if r.status != 200 {
            bad(
                self,
                report,
                Fault::Status {
                    home: home.into(),
                    status: r.status,
                },
            );
            return Ok(());
        }
        let v = match body_json(r) {
            Ok(v) => v,
            Err(why) => {
                bad(
                    self,
                    report,
                    Fault::Malformed {
                        home: home.into(),
                        why,
                    },
                );
                return Ok(());
            }
        };
        let (entries, receipts) = match (authority_entries(&v), receipt_envelopes(&v["receipts"])) {
            (Ok(e), Ok(r)) => (e, r),
            (Err(why), _) | (_, Err(why)) => {
                bad(
                    self,
                    report,
                    Fault::Malformed {
                        home: home.into(),
                        why,
                    },
                );
                return Ok(());
            }
        };
        // The home went on from another entry than our last one, so its history split from ours.
        let (tip, digest) = self.account.head();
        let splits = entries.first().and_then(|e| parse_entry(e).ok()).is_some_and(|e| {
            e.seq == tip + 1 && e.previous.is_some_and(|previous| previous != digest)
        });
        let h = self.home_mut(home);
        if splits && h.split.is_none() {
            if let Some(head) = h.ahead.take() {
                self.read_split(home, head);
                return Ok(());
            }
        }
        let mut page = Objects {
            entries,
            pending: receipts,
            ..Default::default()
        };
        let missing = self.complete_recordings(&mut page)?;
        let before = self.account.head();
        let held_before = self.account.objects().entries.len();
        let entries = page.entries.clone();
        let none_new = entries.is_empty();
        let stores_before = report.store.len();
        self.merge_objects(page, report, home)?;
        let promoted = report.store.split_off(stores_before);
        let after = self.account.head();
        let staged = &mut self.exchange.recordings;
        if !staged.bodies.is_empty() && staged.seq <= after.0 {
            staged.bodies.clear();
        }
        self.store_taken(&entries, report);
        report.store.extend(promoted);
        if let Some(fault) = missing {
            // End this pass before writes or another page. Other homes can
            // still supply the missing proof at the same verified cursor.
            self.note_following(home, Pull::Stalled);
            bad(self, report, fault);
            return Ok(());
        }
        let moved = after.0 > before.0;
        let more = v["more"].as_bool().unwrap_or(false);
        let served_unreadable = self.account.serves_unreadable(&entries);
        let unreadable = !moved && served_unreadable;
        if unreadable
            || (!none_new || more) && !moved && self.account.objects().entries.len() == held_before
        {
            self.note_following(home, if unreadable { Pull::Unreadable } else { Pull::Stalled });
            bad(
                self,
                report,
                Fault::NoProgress {
                    home: home.into(),
                    feed: "authority".into(),
                    code: unreadable.then(|| "newerFormat".into()),
                },
            );
            return Ok(());
        }
        if !more {
            let mut stopped = false;
            if let Some(head) = self.home_mut(home).ahead.take() {
                let before = report.faults.len();
                self.judge_head(home, head, true, report)?;
                stopped = report.faults[before..]
                    .iter()
                    .any(|f| matches!(f, Fault::HeadAhead { .. }));
            }
            self.note_following(home, match stopped {
                true if served_unreadable => Pull::Unreadable,
                true => Pull::Stalled,
                false => Pull::Reached,
            });
        }
        if more {
            if moved {
                // The cursor is our verified seq, never the home's claim.
                self.enqueue(
                    home,
                    Tag::PullAuthority,
                    Method::Get,
                    format!("/authority?after={}&limit={PAGE}", after.0),
                    vec![],
                    vec![],
                );
            } else {
                self.note_following(home, Pull::Stalled);
                bad(
                    self,
                    report,
                    Fault::NoProgress {
                        home: home.into(),
                        feed: "authority".into(),
                        code: None,
                    },
                );
            }
        }
        Ok(())
    }

    fn on_push_authority(
        &mut self,
        home: &str,
        last: u64,
        r: &Response,
        report: &mut Report,
    ) -> Result<()> {
        if matches!(r.status, 403 | 409 | 422)
            && self.exchange.unrecorded.front().is_some_and(|(seq, _)| *seq == last)
        {
            self.exchange.unrecorded.clear();
        }
        if r.status != 200 {
            let h = self.home_mut(home);
            // Every later authority batch needs this batch. Record uploads are checked separately
            // against the acknowledged prefix, so they can still run.
            h.queue
                .retain(|(tag, ..)| !matches!(tag, Tag::PushAuthority { .. }));
            h.authority_refused = true;
            h.authority_conflict = r.status == 409;
        }
        match r.status {
            200 => {
                if let Ok(v) = body_json(r) {
                    let mut o = Objects::default();
                    if let Ok(rs) = receipt_envelopes(&v["receipts"]) {
                        o.pending = rs;
                    }
                    // It has recorded this one, so it is taken in like any the home had.
                    let recorded = self.exchange.unrecorded.front().is_some_and(|(seq, _)| *seq == last);
                    if recorded {
                        o.entries.extend(self.exchange.unrecorded.pop_front().map(|(_, bytes)| bytes));
                    }
                    // A closed source has no current home keys. An upload of its
                    // verified freeze still receives the normal authority acknowledgement.
                    if !self.account.is_combined_frozen() && !v["head"].is_null() {
                        if let Ok(h) = canonical(&v["head"]) {
                            o.heads.push(h);
                        }
                    }
                    self.merge_objects(o, report, home)?;
                }
                // A home's acknowledgement of a batch acknowledges every entry in it (§11.8).
                let verified = self.account.head().0;
                let h = self.home_mut(home);
                h.acked = h.acked.max(last.min(verified));
                if h.deferred_authority
                    .as_ref()
                    .is_some_and(|d| h.acked >= d.seq)
                {
                    h.deferred_authority = None;
                }
                let last_batch = !h.queue.iter().any(|(tag, ..)| matches!(tag, Tag::PushAuthority { .. }));
                if last_batch && !self.exchange.unrecorded.is_empty() {
                    self.plan_push_authority(home)?;
                }
            }
            409 => {
                if let Ok(v) = body_json(r) {
                    if let Ok(h) = canonical(&v) {
                        self.merge_objects(
                            Objects {
                                heads: vec![h],
                                ..Default::default()
                            },
                            report,
                            home,
                        )?;
                    }
                }
                report.faults.push(Fault::Conflict {
                    home: home.into(),
                    path: "authority".into(),
                });
            }
            421 => {
                let endpoints = body_json(r)
                    .ok()
                    .and_then(|v| v.get("endpoints").or(v.get("primary")).cloned())
                    .and_then(|v| v.as_array().cloned())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                report.faults.push(Fault::Redirect {
                    home: home.into(),
                    endpoints,
                });
            }
            403 | 422 => {
                let code = body_json(r)
                    .ok()
                    .and_then(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .or_else(|| v["result"].as_str().map(str::to_string))
                    })
                    .unwrap_or_else(|| "refused".into());
                if r.status == 422 && code == "newerFormat" {
                    self.defer_authority(home, r, report);
                    return Ok(());
                }
                let late = code == "refused:late";
                // Of a late one the home may have taken those before it, so only its own word says which it is.
                let entry = self.refused_authority(home, r).filter(|(_, named)| *named || !late).map(|(entry, _)| entry);
                if late {
                    // It took what it could before the one it refused, and says neither which that is nor how far it came.
                    self.enqueue(home, Tag::HeadAfterLate, Method::Get, "/head".into(), vec![], vec![]);
                }
                report.faults.push(Fault::Refused {
                    home: home.into(),
                    what: entry.map_or_else(
                        || "authority".into(),
                        |entry| format!("authority entry {} ({})", entry.seq, entry.kind),
                    ),
                    code,
                });
            }
            s => {
                report.faults.push(Fault::Status {
                    home: home.into(),
                    status: s,
                });
            }
        }
        if r.status != 200 {
            self.home_mut(home).deferred_authority = None;
        }
        Ok(())
    }

    /// A home takes an entry only within a time after its date (§13.1 Clock), so one that was made
    /// here while the library's first home could not be reached and came to it later is taken by
    /// nobody, and nor is anything that goes on from it. Once that home's signed `head` proves it, it
    /// did not happen: the library goes on from the entry before it, and the person is told as of a
    /// change that came second. The head stays with the files, so whoever opens them sees the same.
    fn set_late_aside(&mut self, home: &str, head: Vec<u8>, report: &mut Report) -> Result<()> {
        if crate::v05::heads::head_by(&head).as_deref() != Some(home) {
            return Ok(());
        }
        // Another engine on these files may have heard since that the home has it. While that can't be read, this waits.
        let Ok(beside) = self.head_beside(&format!("{}/{home}.json", paths::HEADS)) else { return Ok(()) };
        let mut heads = vec![head.clone()];
        heads.extend(beside);
        let mut late = self.account.proven_late(&heads, false);
        late.extend(self.account.proven_late(&heads[1..], true));
        for digest in &late {
            self.take_back(digest, &mut report.changes)?;
        }
        if !late.is_empty() {
            self.keep_furthest(home, head, report);
        }
        Ok(())
    }

    /// What the heads read from the files say of changes that came too late: another engine on these files took one back,
    /// or heard that the home has it after all.
    pub(super) fn heed_heads(&mut self, heads: &[Vec<u8>], total: &mut Changes) -> Result<()> {
        for digest in self.account.had_after_all(heads) {
            if let Some(changes) = self.account.note_late(&digest, false)? {
                self.note_intake(&Intake::default(), &changes, false);
                super::absorb(total, changes);
            }
        }
        for digest in self.account.proven_late(heads, true) {
            self.take_back(&digest, total)?;
        }
        Ok(())
    }

    /// Hold the entry `digest` as one that came too late.
    pub(super) fn take_back(&mut self, digest: &str, total: &mut Changes) -> Result<()> {
        if let Some(changes) = self.account.note_late(digest, true)? {
            self.note_intake(&Intake::default(), &changes, false);
            super::absorb(total, changes);
        }
        Ok(())
    }

    fn refused_authority(
        &mut self,
        home: &str,
        r: &Response,
    ) -> Option<(crate::v05::history::Entry, bool)> {
        let (_, _, _, body, _) = self.home_mut(home).last_item.as_ref()?;
        let body: Value = serde_json::from_slice(body).ok()?;
        let entries = body.get("entries")?.as_array()?;
        let from = body.get("from")?.as_u64()?;
        let offset = header(r, "Colophon-Refused-Seq")
            .and_then(|seq| seq.parse::<u64>().ok()?.checked_sub(from))
            .filter(|offset| *offset < entries.len() as u64);
        let entry = entries.get(offset.unwrap_or(0) as usize)?;
        Some((parse_entry(&canonical(entry).ok()?).ok()?, offset.is_some()))
    }

    fn defer_authority(&mut self, home: &str, r: &Response, report: &mut Report) {
        let now = self.account.now_ms();
        let verified = self.account.head().0;
        let refused = self.refused_authority(home, r);
        // This device read the entry, so a home that can't is behind the release that added it.
        let version = refused.as_ref().and_then(|(entry, _)| {
            entry_format_version(&entry.kind).or(entry.is_v1().then_some("0.8.0"))
        });
        let h = self.home_mut(home);
        if let Some((entry, acknowledged_prefix)) = refused {
            if acknowledged_prefix {
                h.acked = h.acked.max(entry.seq.saturating_sub(1).min(verified));
            }
            let previous = h
                .deferred_authority
                .as_ref()
                .filter(|d| d.digest == entry.env.digest)
                .map_or(0, |d| d.delay_seconds);
            let delay_seconds = previous.saturating_mul(2).clamp(5, 3600);
            // Cool the refused authority upload. Reads and independent writes still run.
            let retry_after = retry_after_s(r).unwrap_or(0);
            h.deferred_authority = Some(DeferredAuthority {
                seq: entry.seq,
                digest: entry.env.digest,
                refused_at: now,
                retry_at: now.saturating_add(delay_seconds.max(retry_after) * 1000),
                delay_seconds,
                required_version: version.map(str::to_owned),
            });
        }
        report
            .faults
            .push(self.authority_deferred_fault(home, version));
    }

    fn authority_deferred_fault(&self, home: &str, version: Option<&str>) -> Fault {
        let release = version.map_or_else(
            || "a newer Colophon".into(),
            |v| format!("Colophon {v} or later"),
        );
        let endpoint = self
            .account
            .homes()
            .into_iter()
            .find(|h| h.id == home)
            .and_then(|h| h.endpoints.into_iter().next())
            .unwrap_or_else(|| home.to_string());
        let origin = endpoint
            .find("://")
            .and_then(|i| endpoint[i + 3..].find('/').map(|n| &endpoint[..i + 3 + n]))
            .unwrap_or(&endpoint);
        Fault::AuthorityDeferred {
            home: home.into(),
            detail: format!("Home {origin} needs {release} to read the refused entry. This device will retry the upload."),
        }
    }

    /// A receipt counts when this account's current home signed it for exactly that object and
    /// its `received` lies in the object's window (§13.5: not before `issued`, at most 300 s
    /// after). Anything else is not a receipt of it.
    fn receipt_of(&self, e: &[u8]) -> Option<(String, String)> {
        let (object, by, received) = self.receipt_fields(e)?;
        // The object's `issued`: from the transition or veto the account holds.
        let issued = self.account.objects().pending.iter().find_map(|p| {
            let env = crate::v05::history::envelope::AuthEnvelope::parse(
                p,
                crate::v05::encoding::bounds::TRANSITION_ENVELOPE,
                crate::v05::encoding::bounds::TRANSITION_ENVELOPE,
                true,
            )
            .ok()?;
            (env.digest == object)
                .then(|| {
                    env.value
                        .get("issued")
                        .and_then(Value::as_str)
                        .and_then(crate::v05::encoding::parse_date)
                })
                .flatten()
        })?;
        (received >= issued && received <= issued.saturating_add(300_000)).then_some((object, by))
    }

    /// `(object, by, received)` of a receipt of this account that a current home signed.
    fn receipt_fields(&self, e: &[u8]) -> Option<(String, String, i64)> {
        let receipt = receipt(e).ok()?;
        if receipt.account != self.account.id().as_str() {
            return None;
        }
        let key = self
            .account
            .record_authority()
            .state()
            .current_homes()
            .iter()
            .find(|m| m.request.member_id() == receipt.by)
            .map(|m| &m.request.signing)?;
        receipt.raw.verify(key).ok()?;
        Some((receipt.object, receipt.by, receipt.received))
    }

    fn note_receipts(&mut self, receipts: &[Vec<u8>]) {
        for e in receipts {
            if self.account.objects().pending.binary_search(e).is_err() {
                continue;
            }
            if let Some((object, by)) = self.receipt_of(e) {
                self.exchange
                    .receipted
                    .entry(object)
                    .or_default()
                    .insert(by);
            }
        }
    }

    /// A verified transition or a receipt goes to intake first. A veto needs its
    /// transition to have been processed before its veto signatures are checked.
    fn pending_standing(&self, b: &[u8]) -> Option<bool> {
        let env = crate::v05::history::envelope::AuthEnvelope::parse(
            b,
            crate::v05::encoding::bounds::TRANSITION_ENVELOPE,
            crate::v05::encoding::bounds::TRANSITION_ENVELOPE,
            true,
        )
        .ok()?;
        if env.value.get("account").and_then(Value::as_str) != Some(self.account.id().as_str()) {
            return None;
        }
        let state = self.account.record_authority().state();
        match env.value.get("protocol").and_then(Value::as_str)? {
            "colophon/transition/5" => crate::v05::history::check_pending_transition(state, b)
                .is_ok()
                .then_some(false),
            "colophon/receipt/5" => receipt(b).ok().map(|_| false),
            "colophon/veto/5" => Some(true),
            _ => None,
        }
    }

    /// Whether the held history verifies this ordinary veto of a held transition.
    fn veto_verifies(&self, b: &[u8]) -> bool {
        use crate::v05::encoding::bounds;
        let state = self.account.record_authority().state();
        let pending = &self.account.objects().pending;
        let Ok(v) = crate::v05::history::envelope::AuthEnvelope::parse(
            b,
            bounds::VETO_BODY,
            bounds::VETO_ENVELOPE,
            true,
        ) else {
            return false;
        };
        let Some(target) = v.value.get("transition").and_then(Value::as_str) else {
            return false;
        };
        for t in pending {
            let Ok(te) = crate::v05::history::envelope::AuthEnvelope::parse(
                t,
                bounds::TRANSITION_ENVELOPE,
                bounds::TRANSITION_ENVELOPE,
                true,
            ) else {
                continue;
            };
            if te.digest != target
                || te.value.get("protocol").and_then(Value::as_str) != Some("colophon/transition/5")
            {
                continue;
            }
            let issued = te
                .value
                .get("issued")
                .and_then(Value::as_str)
                .and_then(crate::v05::encoding::parse_date)
                .unwrap_or(0);
            if crate::v05::write::authority::choose_receipts(
                state, pending, &te.digest, issued, None,
            )
            .is_ok_and(|r| crate::v05::history::check_pending_veto(state, t, &r, b).is_ok())
            {
                return true;
            }
        }
        false
    }

    /// Screen one page of pending objects and hand the host the ones admitted.
    /// A veto can be checked after its transition and the transition's receipts.
    fn take_pending(
        &mut self,
        objects: Vec<Vec<u8>>,
        home: &str,
        report: &mut Report,
    ) -> Result<()> {
        let mut first: Vec<Vec<u8>> = Vec::new();
        let mut vetoes: Vec<Vec<u8>> = Vec::new();
        for b in objects {
            match self.pending_standing(&b) {
                Some(false) => first.push(b),
                Some(true) => vetoes.push(b),
                None => {}
            }
        }
        self.merge_objects(
            Objects {
                pending: first,
                ..Default::default()
            },
            report,
            home,
        )?;
        let late: Vec<Vec<u8>> = vetoes
            .into_iter()
            .filter(|b| self.veto_verifies(b))
            .collect();
        self.merge_objects(
            Objects {
                pending: late,
                ..Default::default()
            },
            report,
            home,
        )?;
        Ok(())
    }

    fn on_pull_pending(&mut self, home: &str, r: &Response, report: &mut Report) -> Result<()> {
        if r.status != 200 {
            report.faults.push(Fault::Status {
                home: home.into(),
                status: r.status,
            });
            return Ok(());
        }
        let v = match body_json(r) {
            Ok(v) => v,
            Err(why) => {
                report.faults.push(Fault::Malformed {
                    home: home.into(),
                    why,
                });
                return Ok(());
            }
        };
        let Some(list) = v["objects"].as_array().filter(|l| l.len() <= PAGE) else {
            report.faults.push(Fault::Malformed {
                home: home.into(),
                why: "no objects page".into(),
            });
            return Ok(());
        };
        let after = self.home_mut(home).pending_after;
        let mut last = after;
        let mut fresh: Vec<Vec<u8>> = Vec::new();
        let mut entries = 0usize;
        let mut stop = false;
        for it in list {
            let (Some(seq), Some(env)) = (it["seq"].as_u64(), it.get("envelope")) else {
                report.faults.push(Fault::Malformed {
                    home: home.into(),
                    why: "an object without seq or envelope".into(),
                });
                stop = true;
                break;
            };
            if seq <= last {
                // Cursors are the home's own increasing integers and never reused.
                report.faults.push(Fault::NoProgress {
                    home: home.into(),
                    feed: "pending".into(),
                    code: None,
                });
                stop = true;
                break;
            }
            last = seq;
            entries += 1;
            if let Ok(b) = canonical(env) {
                fresh.push(b);
            }
        }
        let (pages, total) = {
            let h = self.home_mut(home);
            h.pend_pages += 1;
            h.pend_entries += entries;
            (h.pend_pages, h.pend_entries)
        };
        let more = v["more"].as_bool().unwrap_or(false);
        let capped = pages >= MAX_PENDING_PAGES || total >= MAX_PENDING_ENTRIES;
        // The objects of this page are verified and held first (a page that fails to merge
        // leaves the cursor where it was), and only then does the cursor move past them: a
        // cursor never passes an object the engine has not taken.
        self.take_pending(fresh, home, report)?;
        if last > after {
            self.home_mut(home).pending_after = last;
        }
        if more && !stop {
            if last == after {
                report.faults.push(Fault::NoProgress {
                    home: home.into(),
                    feed: "pending".into(),
                    code: None,
                });
            } else if capped {
                report.faults.push(Fault::More {
                    home: home.into(),
                    feed: "pending".into(),
                });
            } else {
                self.enqueue(
                    home,
                    Tag::PullPending,
                    Method::Get,
                    format!("/pending?after={last}&limit={PAGE}"),
                    vec![],
                    vec![],
                );
            }
        }
        Ok(())
    }

    fn on_push_pending(
        &mut self,
        home: &str,
        digests: &[String],
        receipts: &[String],
        r: &Response,
        report: &mut Report,
    ) -> Result<()> {
        if matches!(r.status, 200 | 422) {
            // A receipt the home took, or refused for good, is not sent to it again.
            let h = self.home_mut(home);
            if h.sent_receipts.len() < 16_384 {
                h.sent_receipts.extend(receipts.iter().cloned());
            }
        }
        match r.status {
            200 => {
                if let Ok(v) = body_json(r) {
                    if let Ok(rs) = receipt_envelopes(&v["receipts"]) {
                        self.merge_objects(
                            Objects {
                                pending: rs,
                                ..Default::default()
                            },
                            report,
                            home,
                        )?;
                    }
                }
            }
            422 => {
                let code = body_json(r)
                    .ok()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "refused".into());
                report.faults.push(Fault::Refused {
                    home: home.into(),
                    what: digests.join(","),
                    code,
                });
            }
            s => report.faults.push(Fault::Status {
                home: home.into(),
                status: s,
            }),
        }
        Ok(())
    }

    fn on_changes(&mut self, home: &str, r: &Response, report: &mut Report) -> Result<()> {
        if r.status == 410 {
            let h = self.home_mut(home);
            h.changes_cursor = None;
            h.remote.clear();
            h.pass_seen.clear();
            h.seen_cursors.clear();
            h.stalls += 1;
            let again = h.stalls <= 1;
            report.faults.push(Fault::CursorReset { home: home.into() });
            if again {
                let p = self.changes_path(None);
                self.enqueue(home, Tag::Changes, Method::Get, p, vec![], vec![]);
            }
            return Ok(());
        }
        if r.status != 200 {
            report.faults.push(Fault::Status {
                home: home.into(),
                status: r.status,
            });
            return Ok(());
        }
        let v = match body_json(r) {
            Ok(v) => v,
            Err(why) => {
                report.faults.push(Fault::Malformed {
                    home: home.into(),
                    why,
                });
                return Ok(());
            }
        };
        if v["cursor"]
            .as_str()
            .is_some_and(|c| c.len() > MAX_CHANGE_CURSOR_BYTES)
        {
            report.faults.push(Fault::Malformed {
                home: home.into(),
                why: "the change cursor exceeds its bound".into(),
            });
            return Ok(());
        }
        let Some(entries) = v["entries"].as_array().filter(|e| e.len() <= 1_000) else {
            report.faults.push(Fault::Malformed {
                home: home.into(),
                why: "no entries page".into(),
            });
            return Ok(());
        };
        let ours = self
            .ix
            .have
            .get("authority/00000001.json")
            .map(|h| super::hex(&h.sha));
        let mut fresh = 0usize;
        let mut ask: Vec<String> = Vec::new();
        let mut overflow = false;
        {
            let options = &self.options;
            let h = self.exchange.homes.entry(home.to_string()).or_default();
            h.pass_pages += 1;
            for e in entries {
                let (Some(p), Some(sha)) = (e["path"].as_str(), e["sha256"].as_str()) else {
                    if e["deleted"] != true {
                        report.faults.push(Fault::Malformed {
                            home: home.into(),
                            why: "an entry without path or digest".into(),
                        });
                    }
                    continue;
                };
                let Some(kind) = paths::classify(p) else {
                    continue;
                };
                // A record or slot of a namespace this replica does not read is never pulled
                // or compared with: it is not remembered.
                if let paths::Kind::Op { namespace, .. } | paths::Kind::Live { namespace, .. } =
                    &kind
                {
                    if !super::in_scope(options, namespace) {
                        continue;
                    }
                }
                if !crate::v05::encoding::is_lower_hex(sha, 64) {
                    continue;
                }
                // An entry repeated as it was is not news, whatever cursor carries it.
                if h.pass_seen.contains(&(p.to_string(), sha.to_string())) {
                    continue;
                }
                // The remembered set is full: this entry cannot be remembered, so the cursor
                // must not move past it. Reported, never skipped silently.
                if h.remote.len() >= super::MAX_LISTING && !h.remote.contains_key(p) {
                    overflow = true;
                    continue;
                }
                h.pass_seen.insert((p.to_string(), sha.to_string()));
                fresh += 1;
                h.pass_entries += 1;
                h.remote.insert(p.to_string(), sha.to_string());
                if let paths::Kind::Op { author, .. } = &kind {
                    if !self.ix.have.contains_key(p) {
                        h.wrote.insert(author.clone());
                    }
                }
                // 0.3 §8.4 step 2: a genesis under another envelope is checked once; if it is
                // the same body it is the same object, and never asked about again.
                if p == "authority/00000001.json"
                    && ours.as_deref() != Some(sha)
                    && !h.twins.contains(sha)
                    && h.genesis_asked.insert(sha.to_string())
                {
                    ask.push(sha.to_string());
                }
            }
        }
        if overflow {
            report.faults.push(Fault::More {
                home: home.into(),
                feed: "remote".into(),
            });
        }
        for sha in ask {
            self.enqueue(
                home,
                Tag::GenesisCheck { sha },
                Method::Get,
                "/records/authority/00000001.json".into(),
                vec![],
                vec![],
            );
        }
        let cursor = v["cursor"].as_str().map(str::to_string);
        let more = v["more"].as_bool().unwrap_or(false);
        // A cursor must strictly advance: one seen before this pass, or the one we sent, is a
        // replay.
        let h = self.home_mut(home);
        let repeated = cursor.as_ref().is_some_and(|c| {
            Some(c) == h.changes_cursor.as_ref() && more || h.seen_cursors.contains(c)
        });
        if let Some(c) = &cursor {
            h.seen_cursors.insert(c.clone());
        }
        if more && (fresh == 0 || repeated) {
            report.faults.push(Fault::NoProgress {
                home: home.into(),
                feed: "changes".into(),
                code: None,
            });
            self.halt(home);
            return Ok(());
        }
        if overflow {
            // Not past what could not be remembered: the next pass reads this page again.
            return Ok(());
        }
        if cursor.is_some() {
            h.changes_cursor = cursor.clone();
        }
        let full = h.pass_pages >= MAX_CHANGE_PAGES || h.pass_entries >= MAX_CHANGE_ENTRIES;
        if fresh > 0 {
            self.exchange.counted_at = None;
        }
        if more {
            if full {
                report.faults.push(Fault::More {
                    home: home.into(),
                    feed: "changes".into(),
                });
            } else {
                let p = self.changes_path(cursor.as_deref());
                self.enqueue(home, Tag::Changes, Method::Get, p, vec![], vec![]);
            }
        }
        Ok(())
    }

    fn on_genesis(
        &mut self,
        home: &str,
        sha: &str,
        r: &Response,
        report: &mut Report,
    ) -> Result<()> {
        let theirs = crate::v05::history::envelope::AuthEnvelope::parse(
            &r.body,
            crate::v05::encoding::bounds::AUTHORITY_BODY,
            crate::v05::encoding::bounds::AUTHORITY_BODY.saturating_mul(2),
            false,
        )
        .ok()
        .map(|e| e.digest);
        let ours = self.account.branch_digests().first().cloned();
        if r.status == 200 && theirs.is_some() && theirs == ours {
            // The same body under another envelope is the same object (§2.2): not news. It
            // changes nothing and queues nothing.
            let h = self.home_mut(home);
            if h.twins.len() < MAX_JUNK {
                h.twins.insert(sha.to_string());
            }
        } else {
            report
                .faults
                .push(Fault::ForeignAccount { home: home.into() });
            self.halt(home);
        }
        Ok(())
    }

    fn on_pull_record(
        &mut self,
        home: &str,
        path: &str,
        sha: &str,
        r: &Response,
        report: &mut Report,
    ) -> Result<()> {
        if r.status != 200 {
            report.faults.push(Fault::Status {
                home: home.into(),
                status: r.status,
            });
            return Ok(());
        }
        self.take_record(home, path, sha, &r.body, report)
    }

    /// The bytes a home served for the record `path` it listed with `sha`, by a single GET or as
    /// a found batch item: judged here, the same way for both.
    fn take_record(
        &mut self,
        home: &str,
        path: &str,
        sha: &str,
        body: &[u8],
        report: &mut Report,
    ) -> Result<()> {
        if super::hex(&super::sha(body)) != sha || body.len() > super::MAX_RECORD {
            report.faults.push(Fault::Mismatch {
                home: home.into(),
                path: path.into(),
            });
            self.forget_listing(home, path);
            return Ok(());
        }
        // Judge before it is held: what is no record is dropped, its digest remembered so it
        // is not fetched again, and it never enters the account.
        if !self.account.would_hold(path, body) {
            let h = self.home_mut(home);
            if h.junk.len() < MAX_JUNK {
                h.junk.insert(sha.to_string());
            }
            report.faults.push(Fault::BadObject {
                home: home.into(),
                code: "notARecord".into(),
            });
            self.forget_listing(home, path);
            return Ok(());
        }
        // Early records go straight to bounded intake, bypassing the held-record batch.
        if !self.account.knows_record_author(path) {
            self.exchange.intake_skipped |= self.account.wait_for_author(HeldRecord {
                path: path.into(),
                bytes: body.to_vec(),
            });
            return Ok(());
        }
        // A difference from what is held at the path is reported (0.3 §8.4 step 3): another
        // body is a conflict (we keep ours); the same body under another envelope is one object.
        if self.ix.have.contains_key(path) {
            // Unavailable is not junk. Leave the index and remote digest intact
            // so the next pass retries without overwriting a local operation.
            let local = self.exchange_record(path).and_then(|(bytes, _)| {
                let Some(verdict) = self.account.verdict_of(path, &bytes) else {
                    self.stats.skipped_reads += 1;
                    return None;
                };
                Some((bytes, verdict))
            });
            let Some((held, verdict)) = local else {
                report.faults.push(Fault::More {
                    home: home.into(),
                    feed: "records".into(),
                });
                return Ok(());
            };
            let body_of = |b: &[u8]| {
                crate::v05::records::OperationHeader::parse(b)
                    .ok()
                    .map(|(h, _)| h.digest())
            };
            if !super::is_not_a_record(&verdict) {
                if body_of(body) != body_of(&held) {
                    report.faults.push(Fault::Conflict {
                        home: home.into(),
                        path: path.into(),
                    });
                }
                // Settled: a twin of a record we hold (another envelope of its body, or another
                // body at its path) is reported once and not fetched again every pass.
                let h = self.home_mut(home);
                if h.junk.len() < MAX_JUNK {
                    h.junk.insert(sha.to_string());
                }
                return Ok(());
            }
            // The local bytes are no record: the home's replace them.
            self.ix.have.remove(path);
        }
        // Held for the batch; `exchange_answer` judges the batch when it is full and when the
        // last queued pull has been answered, whatever that answer was.
        let batch = self.options.batch;
        let h = self.home_mut(home);
        h.pulled.push((path.to_string(), body.to_vec()));
        if h.pulled.len() >= batch {
            self.flush_pulled(home, report)?;
        }
        Ok(())
    }

    /// The answer to a batch read of `items`. A well-formed 200 is split into items and each
    /// found item is judged as a single GET's answer is ([`Engine::take_record`]); an item the
    /// home could not fit (413) is read singly, and a truncated answer's rest is asked for with
    /// a fresh call. Anything else fails the batch as a whole, nothing of it is used, and its
    /// records are read singly in this same pass: a home that does not serve batches (any 4xx
    /// but 429) is not asked again this session; one that failed for a reason that may pass
    /// (5xx, a malformed answer) is not asked again this pass. A batch never fails a pass, but a
    /// busy home (429, or 503 with `Retry-After`) ends it before this: nothing is read singly.
    fn on_batch(
        &mut self,
        home: &str,
        items: Vec<(String, String)>,
        r: &Response,
        report: &mut Report,
    ) -> Result<()> {
        if r.status == 200 {
            let requested: Vec<String> = items.iter().map(|(p, _)| p.clone()).collect();
            match super::batch::parse(&requested, &r.body) {
                Ok(answer) => {
                    self.home_mut(home).batch = Some(true);
                    let returned = answer.items.len();
                    let mut singly: Vec<(String, String)> = Vec::new();
                    for (item, (path, sha)) in answer.items.into_iter().zip(items.iter()) {
                        match item {
                            // The item's own etag is the hash of its bytes (checked when the
                            // answer was read); the bytes must also be what the change feed
                            // listed, as for a single GET.
                            super::batch::Item::Found { bytes } => {
                                self.take_record(home, path, sha, &bytes, report)?;
                            }
                            super::batch::Item::Absent => report.faults.push(Fault::Status {
                                home: home.into(),
                                status: 404,
                            }),
                            super::batch::Item::Unavailable => report.faults.push(Fault::Status {
                                home: home.into(),
                                status: 503,
                            }),
                            super::batch::Item::TooLarge => {
                                singly.push((path.clone(), sha.clone()))
                            }
                        }
                    }
                    let rest: Vec<(String, String)> = items.into_iter().skip(returned).collect();
                    if answer.truncated && !rest.is_empty() {
                        self.queue_pulls(home, rest, true);
                    }
                    for (path, sha) in singly.into_iter().rev() {
                        let url = format!("/records/{path}");
                        self.home_mut(home).queue.push_front((
                            Tag::PullRecord { path, sha },
                            Method::Get,
                            url,
                            vec![],
                            vec![],
                        ));
                    }
                }
                Err(why) => {
                    report.faults.push(Fault::Malformed {
                        home: home.into(),
                        why,
                    });
                    self.home_mut(home).batch_off_pass = true;
                    self.unbatch_queue(home);
                    self.queue_pulls(home, items, true);
                }
            }
            return Ok(());
        }
        let unsupported = (400..500).contains(&r.status) && r.status != 429;
        {
            let h = self.home_mut(home);
            if unsupported {
                h.batch = Some(false);
            } else {
                h.batch_off_pass = true;
            }
        }
        if !unsupported {
            report.faults.push(Fault::Status {
                home: home.into(),
                status: r.status,
            });
        }
        self.unbatch_queue(home);
        self.queue_pulls(home, items, true);
        Ok(())
    }

    /// When `home` may be asked again, when it answered a request of a pass busy (429, or 503
    /// with `Retry-After`) and that time is still ahead: the engine's clock, in ms. The home's
    /// `Retry-After` ([`retry_after_s`]; 5 s when it names no whole seconds), plus up to a quarter
    /// more (at most a minute) so devices told the same do not return together. The pass that met
    /// it was ended there. One begun before this time asks nothing and is done at once, which is no
    /// sync: a host looks here first, and runs the next pass with this home at this time.
    pub fn exchange_retry_at(&self, home: &str) -> Option<i64> {
        let now = self.account.now_ms();
        self.exchange
            .homes
            .get(home)
            .and_then(|h| h.busy_at(now))
    }

    /// The host's clock was set back and the engine's never is, so a busy home's time could not come
    /// for as long as that took. It is dropped: the host keeps to its own clock for the wait.
    pub(super) fn forget_busy(&mut self) {
        for h in self.exchange.homes.values_mut() {
            h.busy_until = None;
        }
    }

    /// Whether `home` serves batch record reads, as far as this session has learned: `None`
    /// until one was answered, `Some(false)` once the home refused one as unsupported.
    pub fn exchange_batch_support(&self, home: &str) -> Option<bool> {
        self.exchange.homes.get(home).and_then(|h| h.batch)
    }

    /// Judge the pulled records in one batch (one merge, not one per record) and hand the host
    /// the ones the account holds as records.
    fn flush_pulled(&mut self, home: &str, report: &mut Report) -> Result<()> {
        let pulled = std::mem::take(&mut self.home_mut(home).pulled);
        if pulled.is_empty() {
            return Ok(());
        }
        let now = self.account.now_ms();
        let (c, intake) = self.account.merge_intake(
            Incoming {
                objects: Objects::default(),
                records: pulled
                    .iter()
                    .map(|(p, b)| HeldRecord {
                        path: p.clone(),
                        bytes: b.clone(),
                    })
                    .collect(),
            },
            now,
            false,
        )?;
        self.note_intake(&intake, &c, false);
        self.store_promoted(intake, report);
        super::absorb(&mut report.changes, c);
        for (path, bytes) in pulled {
            match self.account.verdict_of(&path, &bytes) {
                Some(code) if !super::is_not_a_record(&code) => {
                    self.repull.remove(&path);
                    self.ix.have.insert(
                        path.clone(),
                        Have {
                            sha: super::sha(&bytes),
                            version: None,
                        },
                    );
                    self.ix.listing.insert(path.clone());
                    report.store.push((path, bytes));
                }
                None if !self.account.knows_record_author(&path) => {}
                _ => {
                    report.faults.push(Fault::BadObject {
                        home: home.into(),
                        code: "notARecord".into(),
                    });
                    let h = self.home_mut(home);
                    if h.junk.len() < MAX_JUNK {
                        h.junk.insert(super::hex(&super::sha(&bytes)));
                    }
                }
            }
        }
        Ok(())
    }

    /// What a home listed for `path` did not hold up: forget it and the cursor that carried it,
    /// so the next pass lists the home again from the start instead of trusting its listing.
    fn forget_listing(&mut self, home: &str, path: &str) {
        let h = self.home_mut(home);
        h.remote.remove(path);
        h.changes_cursor = None;
    }

    fn on_put(
        &mut self,
        home: &str,
        path: &str,
        sha: &str,
        live: bool,
        r: &Response,
        report: &mut Report,
    ) {
        match r.status {
            200 | 201 => {
                let digest = if sha.is_empty() {
                    // A blob chunk's name is its digest.
                    path.strip_prefix("blobs/").unwrap_or_default().to_string()
                } else {
                    sha.to_string()
                };
                self.home_mut(home).remote.insert(path.to_string(), digest);
            }
            412 if live => report.faults.push(Fault::Race {
                home: home.into(),
                path: path.into(),
            }),
            412 => report.faults.push(Fault::Conflict {
                home: home.into(),
                path: path.into(),
            }),
            428 => report.faults.push(Fault::Refused {
                home: home.into(),
                what: path.into(),
                code: "a live slot needs a condition".into(),
            }),
            s => report.faults.push(Fault::Status {
                home: home.into(),
                status: s,
            }),
        }
    }

    /// Whether to ask `home` for the blob chunk `path`: when its change feed listed it, or when
    /// the feed is read for some namespaces only, which by 0.3 §8.4 never lists blob chunks (they
    /// name no namespace): a verified manifest names the chunk, and the chunk's name is the hash
    /// of its bytes, so it is asked for directly and a 404 is only "not there yet".
    fn home_may_hold(&self, remote: &BTreeMap<String, String>, path: &str) -> bool {
        remote.contains_key(path) || !self.options.namespaces.is_empty()
    }

    fn on_pull_blob(&mut self, home: &str, path: &str, r: &Response, report: &mut Report) {
        let name = path.strip_prefix("blobs/").unwrap_or_default();
        if r.status == 404 {
            let scoped = !self.options.namespaces.is_empty();
            let h = self.home_mut(home);
            h.lacks.insert(path.into());
            if scoped {
                // A namespace-scoped feed lists no chunk, so all that spoke for this one is that it
                // was sent there once. Whoever still has it sends it again.
                h.remote.remove(path);
            }
            if !h.remote.contains_key(path) {
                // Asked for directly: not there yet.
                return;
            }
        }
        if r.status != 200 {
            report.faults.push(Fault::Status {
                home: home.into(),
                status: r.status,
            });
            return;
        }
        // A chunk's name MUST be the SHA-256 of its bytes (0.3 §8.2, §8.4 step 5).
        if r.body.len() > 65_552 || super::hex(&super::sha(&r.body)) != name {
            report.faults.push(Fault::Mismatch {
                home: home.into(),
                path: path.into(),
            });
            self.forget_listing(home, path);
            return;
        }
        self.ix.listing.insert(path.to_string());
        report.store.push((path.to_string(), r.body.clone()));
    }

    fn on_pull_live(
        &mut self,
        home: &str,
        path: &str,
        sha: &str,
        r: &Response,
        report: &mut Report,
    ) -> Result<()> {
        if r.status != 200 {
            report.faults.push(Fault::Status {
                home: home.into(),
                status: r.status,
            });
            return Ok(());
        }
        if r.body.len() > super::MAX_RECORD {
            report.faults.push(Fault::Mismatch {
                home: home.into(),
                path: path.into(),
            });
            return Ok(());
        }
        // A slot is replaced in place, so a list read in parts can name the value before this one.
        // What the home holds now is judged by itself below, and is what a newer head replaces.
        let served = super::hex(&super::sha(&r.body));
        if served != sha {
            self.home_mut(home).remote.insert(path.to_string(), served.clone());
        }
        let sha = served.as_str();
        let cand = HeldRecord {
            path: path.to_string(),
            bytes: r.body.clone(),
        };
        // Verify before anything else: the value is a valid live record of this account, or it
        // is not a value to compare with.
        let verdict = self.account.preview_live(cand.clone(), false)?;
        // A value this library refuses its writer is no fault of the home, and no position.
        // So is one that turns on a rule this version cannot run: it is held alone.
        if matches!(
            verdict,
            crate::v05::live::LiveVerdict::Refused(_)
                | crate::v05::live::LiveVerdict::Quarantined("newerFormat")
        ) {
            return Ok(());
        }
        let valid = matches!(
            verdict,
            crate::v05::live::LiveVerdict::Current
                | crate::v05::live::LiveVerdict::Superseded
                | crate::v05::live::LiveVerdict::Retained
        );
        if !valid {
            report.faults.push(Fault::BadObject {
                home: home.into(),
                code: "notALiveValue".into(),
            });
            return Ok(());
        }
        let generation = crate::v05::records::OperationHeader::parse(&r.body)
            .map(|(h, _)| h.clock)
            .unwrap_or(0);
        let seen = {
            let h = self.home_mut(home);
            let seen = h.home_live.get(path).copied().unwrap_or(0);
            h.verified_live
                .insert(path.to_string(), (generation, sha.to_string()));
            let e = h.home_live.entry(path.to_string()).or_default();
            *e = (*e).max(generation);
            seen
        };
        // A home that serves a value lower than one it held before has gone back (a rollback of
        // *that home*). A home merely behind our own head (it has not seen our newer sample yet)
        // is not that: the value is verified and our head replaces it.
        if generation < seen {
            report.faults.push(Fault::Rollback { home: home.into() });
            return Ok(());
        }
        let below_witness = self
            .live_witness
            .get(path)
            .is_some_and(|(g, _)| generation < *g);
        if below_witness {
            return Ok(());
        }
        let c = self.apply_live(vec![cand])?;
        super::absorb(&mut report.changes, c);
        if self
            .account
            .live_heads()
            .iter()
            .any(|h| h.path == path && h.bytes == r.body)
        {
            // Only a verified current head is handed to the host to store over the slot.
            report.store.push((path.to_string(), r.body.clone()));
        }
        Ok(())
    }
}

/// The path of a pending object, or `None` for what the engine does not store.
pub fn verified_pending_path(env: &[u8]) -> Option<String> {
    use crate::v05::encoding::bounds;
    if let Some(path) = checked_receipt_path(env) {
        return Some(path);
    }
    let pending = crate::v05::history::envelope::AuthEnvelope::parse(
        env,
        bounds::TRANSITION_ENVELOPE,
        bounds::TRANSITION_ENVELOPE,
        true,
    )
    .ok()?;
    let veto = match pending.value["protocol"].as_str()? {
        "colophon/transition/5" => false,
        "colophon/veto/5" => true,
        _ => return None,
    };
    Some(paths::pending_path(veto, &pending.digest))
}

/// A signed head can name a recording displaced while this page was in flight.
/// Judge the competing bytes with the same history verifier. Only its chosen
/// branch advances the cursor or gets stored at numbered paths.
fn authority_entries(page: &Value) -> std::result::Result<Vec<Vec<u8>>, String> {
    let mut entries = envelopes(&page["entries"], PAGE)?;
    if !page["displaced"].is_null() {
        let mut digests = BTreeSet::new();
        let mut positions = BTreeSet::new();
        for e in entries.iter().filter_map(|b| parse_entry(b).ok()) {
            digests.insert(e.env.digest);
            positions.insert((e.seq, e.previous));
        }
        for bytes in envelopes(&page["displaced"], PAGE)? {
            let e = parse_entry(&bytes).map_err(|_| "invalid displaced recording")?;
            if e.env.primary.is_some()
                || !matches!(e.kind.as_str(), "activate" | "vetoed" | "final")
                || !positions.contains(&(e.seq, e.previous))
                || !digests.insert(e.env.digest)
            {
                return Err("duplicate or unrelated displaced recording".into());
            }
            entries.push(bytes);
        }
    }
    Ok(entries)
}

fn receipt_envelopes(value: &Value) -> std::result::Result<Vec<Vec<u8>>, String> {
    let mut items = envelopes(value, PAGE * 8)?;
    items.retain(|bytes| receipt(bytes).is_ok());
    Ok(items)
}

pub(super) fn checked_receipt_path(bytes: &[u8]) -> Option<String> {
    let r = receipt(bytes).ok()?;
    Some(paths::receipt_path(&r.object, &r.by))
}

fn promoted_files(intake: Intake) -> impl Iterator<Item = (String, Vec<u8>)> {
    intake.records.into_iter().map(|r| (r.path, r.bytes)).chain(
        intake
            .receipts
            .into_iter()
            .filter_map(|bytes| Some((checked_receipt_path(&bytes)?, bytes))),
    )
}

/// The `refused:<reason>` result of a home's answer body, when it is one the §1 grammar allows (a
/// lower-case letter, then letters and digits, at most 48), from a JSON object of at most 64 KiB.
/// Nothing else of the body is read.
fn refusal_result(body: &[u8]) -> Option<String> {
    if body.len() > 64 * 1024 {
        return None;
    }
    let v: Value = serde_json::from_slice(body).ok()?;
    let r = v.as_object()?.get("result")?.as_str()?;
    let reason = r.strip_prefix("refused:")?;
    let mut chars = reason.chars();
    let first = chars.next()?;
    (reason.len() <= 48 && first.is_ascii_lowercase() && chars.all(|c| c.is_ascii_alphanumeric()))
        .then(|| r.to_string())
}

fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    response
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

/// A busy home that names no whole seconds is left alone this long.
const BUSY_DEFAULT_S: i64 = 5;
/// The longest any `Retry-After` is honoured, whichever answer carries it.
pub const RETRY_AFTER_CAP_S: i64 = 3_600;
const DAY_S: i64 = 86_400;
const BUSY_JITTER_CAP_MS: i64 = 60_000;
/// The longest a busy home is left alone: the cap, and the most that is added to it.
pub const BUSY_LONGEST_MS: i64 = RETRY_AFTER_CAP_S * 1_000 + BUSY_JITTER_CAP_MS;

/// The `Retry-After` of any answer in whole seconds, from 1 to an hour, or `None` when it has none
/// or one that isn't whole seconds (a date).
pub fn retry_after_s(response: &Response) -> Option<i64> {
    seconds_named(response, RETRY_AFTER_CAP_S)
}

/// The same with a cap of its own. A home that is full for a writer says so until the day is over (`on_full`): nothing
/// else waits for that, so it is taken at its word for a day.
fn seconds_named(response: &Response, cap: i64) -> Option<i64> {
    header(response, "Retry-After")
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .map(|v| v.parse::<i64>().unwrap_or(cap).clamp(1, cap))
}

/// Whether this answer holds back only what one writer writes without effect ([`writer_is_full`]). Only a writer's record can
/// be answered so: to a part of the history or anything else it is the word of a busy home.
fn full_for_its_writer(tag: &Tag, response: &Response) -> bool {
    matches!(tag, Tag::PutRecord { path, .. } if matches!(paths::classify(path), Some(paths::Kind::Op { .. })))
        && writer_is_full(response)
}

/// Whether the answer to a record says that the home takes no more today of what its writer writes without effect. That is
/// no busy home: it takes every other record.
pub fn writer_is_full(response: &Response) -> bool {
    response.status == 429 && refusal_result(&response.body).as_deref() == Some("refused:overQuota")
}

/// How long a busy answer asks the device to wait, in ms: a 429, or a 503 with a `Retry-After`. Any
/// other answer is not busy; a bare 503 stays a single request's fault.
fn busy_delay_ms(response: &Response) -> Option<i64> {
    let busy = response.status == 429
        || response.status == 503 && header(response, "Retry-After").is_some();
    busy.then(|| retry_after_s(response).unwrap_or(BUSY_DEFAULT_S) * 1_000)
}

/// Whether an error answer's body carries a result (`{"result":"unavailable"}`).
fn names_a_result(body: &[u8]) -> bool {
    body.len() <= 64 * 1024
        && serde_json::from_slice::<Value>(body)
            .is_ok_and(|v| v.get("result").is_some_and(Value::is_string))
}

#[cfg(test)]
#[path = "stays_tests.rs"]
mod stays_tests;

#[cfg(test)]
mod intake_tests {
    use super::*;

    #[test]
    fn a_retry_after_is_capped_and_a_backward_clock_can_retry() {
        let response = |value: &str| Response {
            status: 422,
            headers: vec![("Retry-After".into(), value.into())],
            body: Vec::new(),
        };
        assert_eq!(retry_after_s(&response("172800")), Some(3_600));
        assert_eq!(
            retry_after_s(&response("999999999999999999999")),
            Some(3_600)
        );
        assert_eq!(retry_after_s(&response("120")), Some(120));
        assert_eq!(retry_after_s(&response("0")), Some(1));
        assert_eq!(retry_after_s(&response("-1")), None);
        let deferred = DeferredAuthority {
            seq: 3,
            digest: String::new(),
            refused_at: 100,
            retry_at: 200,
            delay_seconds: 5,
            required_version: None,
        };
        assert!(!deferred.waiting(99));
        assert!(deferred.waiting(100));
        assert!(deferred.waiting(199));
        assert!(!deferred.waiting(200));
    }

    #[test]
    fn only_a_writers_record_is_refused_for_a_full_writer() {
        let says = |status: u16, code: &str| Response {
            status,
            headers: vec![("Retry-After".into(), "60".into())],
            body: format!(r#"{{"result":"{code}"}}"#).into_bytes(),
        };
        let id = "a".repeat(32);
        let put = |path: String| Tag::PutRecord { path, sha: String::new() };
        let record = put(format!("ops/{id}/notes/000000000001-{id}.json"));
        assert!(full_for_its_writer(&record, &says(429, "refused:overQuota")));
        // Any other word, and the same word to anything else, is a busy home's.
        assert!(!full_for_its_writer(&record, &says(429, "refused:window")));
        assert!(!full_for_its_writer(&record, &says(503, "refused:overQuota")));
        for other in [put("authority/00000001.json".into()), put(format!("heads/{id}.json")), Tag::Head, Tag::Changes,
            Tag::PutBlob { path: format!("blobs/{id}") }] {
            assert!(!full_for_its_writer(&other, &says(429, "refused:overQuota")), "{other:?}");
        }
    }

    #[test]
    fn a_busy_answer_names_a_capped_wait() {
        let response = |status: u16, retry: Option<&str>| Response {
            status,
            headers: retry
                .map(|v| vec![("retry-after".into(), v.into())])
                .unwrap_or_default(),
            body: Vec::new(),
        };
        assert_eq!(busy_delay_ms(&response(503, Some("30"))), Some(30_000));
        assert_eq!(busy_delay_ms(&response(503, Some(" 0 "))), Some(1_000));
        assert_eq!(
            busy_delay_ms(&response(503, Some("172800"))),
            Some(3_600_000)
        );
        assert_eq!(
            busy_delay_ms(&response(503, Some("99999999999999999999999"))),
            Some(3_600_000)
        );
        assert_eq!(busy_delay_ms(&response(503, None)), None);
        assert_eq!(busy_delay_ms(&response(503, Some("-1"))), Some(5_000));
        assert_eq!(
            busy_delay_ms(&response(503, Some("Sun, 27 Dec 2026 12:00:00 GMT"))),
            Some(5_000)
        );
        assert_eq!(busy_delay_ms(&response(429, None)), Some(5_000));
        assert_eq!(busy_delay_ms(&response(429, Some("12"))), Some(12_000));
        assert_eq!(busy_delay_ms(&response(403, Some("12"))), None);
        assert_eq!(busy_delay_ms(&response(200, Some("12"))), None);
    }

    #[test]
    fn receipt_paths_require_canonical_identifiers() -> Result<()> {
        let account = "a".repeat(64);
        let object = "b".repeat(64);
        let home = "c".repeat(32);
        let envelope = |object: &str, by: &str| -> Result<Vec<u8>> {
            let body = canonical(&json!({
                "protocol": "colophon/receipt/5", "account": account,
                "object": object, "by": by, "received": "2026-12-05T12:00:00.000Z",
            }))?;
            canonical(&json!({
                "body": crate::v05::encoding::encode_base64(&body),
                "signature": crate::v05::encoding::encode_base64(&[0; 64]),
            }))
        };
        assert_eq!(
            checked_receipt_path(&envelope(&object, &home)?),
            Some(paths::receipt_path(&object, &home))
        );
        assert_eq!(
            checked_receipt_path(&envelope(&object.to_uppercase(), &home)?),
            None
        );
        assert_eq!(checked_receipt_path(&envelope(&object, &home[..31])?), None);
        Ok(())
    }

    #[test]
    fn resume_discards_only_oversized_change_cursors() {
        let mut exchange = State::default();
        let saved = |characters| SavedHome {
            pending_after: 9,
            changes_cursor: Some("é".repeat(characters)),
            ..Default::default()
        };
        exchange.import(
            BTreeMap::from([
                ("good".into(), saved(128)),
                ("oversized".into(), saved(129)),
            ]),
            0,
        );
        let after = exchange.export();
        assert_eq!(
            after["good"].changes_cursor.as_ref().map(String::len),
            Some(256)
        );
        assert_eq!(after["oversized"].changes_cursor, None);
        assert_eq!(after["oversized"].pending_after, 9);
    }
}
