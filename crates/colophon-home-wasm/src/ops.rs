//! The operations. Each is a function from a JSON request to a JSON response; the dispatcher
//! turns any error into `{"ok":false,"error":…}` and nothing here panics on input.
//!
//! **Storage follows state.** Every operation that changes the state returns `store`: the files
//! the host must hold afterwards that it may not hold yet (`{"path","bytes"}`; a `heads/` path
//! replaces the file there, every other path is written once). [`objects`] returns the whole set,
//! for the host to reconcile its files with its state at start-up. The host commits the state,
//! then stores, under one lock, so after any request everything the state holds is on disk, and
//! the head it signs is over entries already stored.
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use colophon_core::v05::account::{Account, Identity};
use colophon_core::v05::calls::{
    home_purposes, home_record_writes, verify_call_parsed, verify_home_batch_parsed,
    verify_home_request_parsed, AccountView, Call, CallConfig, CallSigner, HomeRequest, HomeWrite,
    ParsedCall,
};
use colophon_core::v05::descriptor::HistoryAccess;
use colophon_core::v05::encoding::{bounds, canonical, digest, is_digest, parse_date, strict_parse};
use colophon_core::v05::engine::paths::{self, Kind};
use colophon_core::v05::heads::HeadContext;
use colophon_core::v05::history::envelope::AuthEnvelope;
use colophon_core::v05::history::home::{
    admit, admit_first_recorded, admit_pending_batch_notices, admit_with_receipts,
    authority_receipts, proposal_notices, FirstUpload, HomeState, ReceiptToSign, Refusal,
};
use colophon_core::v05::history::{
    verify_history, Claim, HomeStatus, Objects, Persisted, Principal, State, Stop, Verdict,
};
use colophon_core::v05::home_stream::{
    self, check_session_frame, check_subscription, parse_route, stream_namespaces, FrameRefusal,
    RouteVerdict,
};
use colophon_core::v05::ids::{is_key_id, key_id, AccountId};
use colophon_core::v05::inbox::{self, Inbox, InboxRefusal, Meetings, Posted};
use colophon_core::v05::readers;
use colophon_core::v05::records::{OperationHeader, RecordAuthority};
use colophon_core::v05::replay::{
    retained, ReplayKey, ReplayState, ReplayStore, Reservation, RETENTION_MS,
};
use colophon_core::v05::signature::RawEnvelope;
use colophon_core::v05::terms::Access;
use colophon_core::v05::write::calls::{
    finish_head, finish_receipt, prepare_head,
    prepare_receipt, HeadSpec,
};
use colophon_core::v05::write::authority::VerifiedObjects;
use colophon_core::v05::write::{format_date, SignatureResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

use colophon_core::v05::Failure;

type R<T> = Result<T, String>;
use std::rc::Rc;

/// The version of the persisted slot state: 2 binds the slot to one account.
const STATE_VERSION: u32 = 2;
/// The largest request body this module reads (the host bounds a body before it reads it).
const MAX_REQUEST: usize = 24 * 1024 * 1024;
/// Entries a first upload may hold before this home is appointed in them (a bound on what an
/// unappointed home keeps for its one account).
const MAX_FIRST_UPLOAD: usize = 512;
/// Replay rows one principal may always hold, however many principals share the table.
const MIN_SHARE: usize = 64;
/// Replay rows of a slot when the host names no capacity.
const DEFAULT_REPLAY_ROWS: usize = 65_536;
const BATCH_BODY_BYTES: usize = 64 * 1024;
const BATCH_PATHS: usize = 256;

/// Run one request. The input is JSON, the output is JSON; nothing panics on bad input.
pub fn handle(input: &[u8]) -> Vec<u8> {
    let out = match run(input) {
        Ok(mut v) => {
            v["ok"] = json!(true);
            v
        }
        Err(e) => json!({"ok": false, "error": e}),
    };
    serde_json::to_vec(&out).unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"encode\"}".to_vec())
}

fn run(input: &[u8]) -> R<Value> {
    if input.len() > MAX_REQUEST {
        return Err("request too large".into());
    }
    let req: Value = serde_json::from_slice(input).map_err(|e| e.to_string())?;
    match str_of(&req, "op")? {
        "limits" => Ok(limits()),
        "identity" => identity(&req),
        "init" => init(&req),
        "status" => status(&req),
        "resume" => resume(&req),
        "lease" => lease(&req),
        "classify" => classify(&req),
        "validate_batch" => Ok(match batch_input(&req) {
            Ok(_) => json!({"allowed": true}),
            Err(response) => response,
        }),
        "access" => access(&req).map(|answer| with_kind(&req, answer)),
        "stream_standing" => stream_standing(&req),
        "session_frame" => session_frame(&req),
        "subscription" => subscription(&req),
        "route_change" => route_change(&req),
        "route_id" => route_id_op(&req),
        "principals_current" => principals_current(&req),
        "call_key" => call_key(&req),
        "replay_keep" => replay_keep(&req),
        "replay_recover" => replay_recover(&req),
        "post_authority" => post_authority(&req),
        "post_pending" => post_pending(&req),
        "admit_one" => admit_one(&req),
        "finish_receipt" => op_finish_receipt(&req),
        "head_request" => head_request(&req),
        "finish_head" => op_finish_head(&req),
        "authority_page" => authority_page(&req),
        "pending_page" => pending_page(&req),
        "pending_object" => pending_object(&req),
        "forward_objects" => forward_objects(&req),
        "forward_entries" => forward_entries(&req),
        "record_due" => record_due(&req),
        "check_record" => check_record(&req),
        "peer_answer" => peer_answer(&req),
        "objects" => objects(&req),
        "member_request" => member_request(&req),
        "provision_access" => provision_access(&req),
        "inbox" => inbox_op(&req),
        "note_reader" => note_reader(&req),
        "meeting" => meeting_op(&req),
        other => Err(format!("unknown op {other}")),
    }
}

// ---------------------------------------------------------------------------------------------
// Request helpers.

fn str_of<'a>(v: &'a Value, k: &str) -> R<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {k}"))
}
fn i64_of(v: &Value, k: &str) -> R<i64> {
    v.get(k)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("missing {k}"))
}
fn u64_of(v: &Value, k: &str) -> R<u64> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing {k}"))
}
fn bytes_of(v: &Value, k: &str) -> R<Vec<u8>> {
    B64.decode(str_of(v, k)?).map_err(|e| format!("{k}: {e}"))
}
fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

// ---------------------------------------------------------------------------------------------
// The persisted state: a version, the home's ID, the account the slot was provisioned for, the
// entries held before the home is appointed, and the core's own [`HomeState`] once it is.

#[derive(Clone, Serialize, Deserialize)]
struct Slot {
    v: u32,
    home: String,
    /// The one account this slot serves (§13.1 first upload: its genesis digest).
    account: String,
    /// Entries of a first upload held until the history appoints this home (§13.1).
    booting: Vec<String>,
    /// `HomeState::to_bytes`, base64, once appointed.
    home_state: Option<String>,
}
#[derive(Clone)]
struct Loaded {
    slot: Slot,
    home: Option<HomeState>,
}
impl Loaded {
    fn booting_objects(&self) -> R<Objects> {
        let mut objects = Objects::default();
        for encoded in &self.slot.booting {
            let bytes = B64.decode(encoded).map_err(|e| e.to_string())?;
            if protocol_of(&bytes).as_deref() == Some("colophon/receipt/5") {
                objects.pending.push(bytes);
            } else {
                objects.entries.push(bytes);
            }
        }
        Ok(objects)
    }
    fn dump(&self) -> R<String> {
        let mut slot = Slot {
            v: self.slot.v,
            home: self.slot.home.clone(),
            account: self.slot.account.clone(),
            booting: self.slot.booting.clone(),
            home_state: None,
        };
        if let Some(h) = &self.home {
            slot.home_state = Some(b64(&h.to_bytes().map_err(|e| e.to_string())?));
            slot.booting = Vec::new();
        }
        Ok(b64(&serde_json::to_vec(&slot).map_err(|e| e.to_string())?))
    }
}
/// The state a request names (`state`, or `stateRef` for one this instance keeps: [`cache`]).
fn load(req: &Value) -> R<Rc<Loaded>> {
    cache::load(req)
}
/// A state as the host stores it: base64 of the [`Slot`] JSON.
fn decode(text: &str) -> R<Loaded> {
    let raw = B64.decode(text).map_err(|e| format!("state: {e}"))?;
    let slot: Slot = serde_json::from_slice(&raw).map_err(|e| format!("state: {e}"))?;
    if slot.v != STATE_VERSION {
        return Err(format!("unknown state version {}", slot.v));
    }
    let home = match &slot.home_state {
        Some(s) => Some(
            HomeState::from_bytes(&B64.decode(s).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    Ok(Loaded { slot, home })
}
/// What the home holds as verifier input (its checkpoint's objects, which are never stale).
fn held(h: &HomeState) -> R<Objects> {
    Ok(h.persisted()
        .map_err(|e| e.to_string())?
        .objects()
        .cloned()
        .unwrap_or_default())
}

/// A new slot, provisioned by the operator for one account before anything is uploaded.
fn init(req: &Value) -> R<Value> {
    let home = str_of(req, "home")?;
    if !colophon_core::v05::ids::is_key_id(home) {
        return Err("home is not a member ID".into());
    }
    let account = AccountId::parse(str_of(req, "account")?).map_err(|e| e.to_string())?;
    let l = Loaded {
        slot: Slot {
            v: STATE_VERSION,
            home: home.to_string(),
            account: account.as_str().to_string(),
            booting: Vec::new(),
            home_state: None,
        },
        home: None,
    };
    Ok(json!({"state": l.dump()?}))
}

fn identity(req: &Value) -> R<Value> {
    let point = bytes_of(req, "signing")?;
    if !colophon_core::v05::descriptor::valid_point(&point) {
        return Err("not a valid P-256 point".into());
    }
    Ok(json!({"id": key_id(&point)}))
}

fn limits() -> Value {
    json!({
        "layouts": [2],
        "retentionMs": RETENTION_MS,
        "firstUploadEntries": MAX_FIRST_UPLOAD,
        "replayRows": DEFAULT_REPLAY_ROWS,
        // `access` takes a principal's replay rows as `signerLive` and `signerOldest` too.
        "replayCounts": true,
        // What this home reads itself, sent as `readers::HEADER` on every answer (it keeps readers).
        "reads": readers::READS,
        "authorityPage": 64, "pendingPage": 64, "pendingBatch": 16,
        "authorityBody": bounds::AUTHORITY_BODY,
        "transitionEnvelope": bounds::TRANSITION_ENVELOPE,
    })
}

// ---------------------------------------------------------------------------------------------
// The verified view of a home.

struct View {
    persisted: Persisted,
    /// The verified state; at an unresolved fork, the verified prefix before it.
    state: State,
    /// The seq of the unresolved fork the history stops at (§8.6 rule 3), if any.
    fork: Option<u64>,
    stopped: bool,
    /// The verdict the view was read from, its state moved to `state`.
    verdict: Verdict,
}
fn view(h: &HomeState, now_ms: i64) -> R<View> {
    let (persisted, mut v) = h.verified_history(now_ms).map_err(|e| e.to_string())?;
    let stopped = v.is_stopped();
    let fork = match &v.stop {
        None => None,
        Some(Stop::Fork { seq }) => Some(*seq),
        Some(_) if stopped => None,
        Some(_) => return Err(format!("history: {}", v.code())),
    };
    let state = v.state.take().ok_or("no verified history")?;
    Ok(View { persisted, state, fork, stopped, verdict: v })
}
impl View {
    /// The objects the home holds (its checkpoint's).
    fn held(&self) -> Objects {
        self.persisted.objects().cloned().unwrap_or_default()
    }
    /// The verdict over the held objects at `now_ms` (the view's own clock), as
    /// `verify_history(held, checkpoint, now_ms)` gives it, for a call's view of the account.
    /// Without a recorded stop the view was verified at `now_ms` from the same checkpoint, and
    /// the held objects are exactly the checkpoint's (so they add nothing to it and leave its
    /// resumption as it is): that verdict is this one, and the history is not verified again.
    fn held_verdict(&self, objects: &Objects, now_ms: i64) -> Verdict {
        if self.persisted.stop_floor().is_none() && self.persisted.stopped().is_none() {
            let mut v = self.verdict.clone();
            v.state = Some(self.state.clone());
            v
        } else {
            verify_history(objects, &self.persisted, now_ms)
        }
    }
}

fn status(req: &Value) -> R<Value> {
    let l = load(req)?;
    let now_ms = i64_of(req, "now")?;
    let Some(_) = &l.home else {
        return Ok(json!({"appointed": false, "held": l.slot.booting.len(),
                         "home": l.slot.home, "account": l.slot.account}));
    };
    let v = match cache::view_of(&l, now_ms) {
        Ok(v) => v,
        Err(e) => {
            return Ok(json!({"appointed": true, "home": l.slot.home,
                             "account": l.slot.account, "error": e}))
        }
    };
    let st = &v.state;
    let policy = &st.keyring().policy;
    // This home as the account's verified history names it (operator behaviour: an operator may
    // act on an account's own removal of its home, signed by its controllers and verified here):
    // "home", "revocationPending" (revoked by an activation not final yet, still current, §8.7),
    // "revoked", or "notHome".
    let standing = match st
        .members()
        .iter()
        .find(|m| m.request.member_id() == l.slot.home)
    {
        Some(_) if !st.member_granted_at(&l.slot.home, false, now_ms) => "revoked",
        Some(m) => match m.home {
            HomeStatus::Home => "home",
            HomeStatus::RevocationPending(_) => "revocationPending",
            HomeStatus::NotHome => "notHome",
        },
        None => "notHome",
    };
    let peers: Vec<Value> = st
        .current_homes()
        .iter()
        .filter(|m| m.request.member_id() != l.slot.home)
        .map(|m| json!({"id": m.request.member_id(), "endpoints": m.request.endpoints}))
        .collect();
    let copy_expiry = if !v.stopped && v.fork.is_none() { st.test_copy_expiry() } else { None };
    Ok(json!({
        "appointed": true,
        "home": l.slot.home,
        "account": st.account().as_str(),
        "seq": st.history().len(),
        "digest": st.history().last(),
        "history": if policy.history() == HistoryAccess::Public { "public" } else { "members" },
        "headMaxAge": policy.head_max_age(),
        "headQuorum": policy.head_quorum(),
        "lawWarnings": st.law_warning_codes(),
        "testCopyExpiry": copy_expiry,
        "testCopyClosed": copy_expiry.is_some() && st.is_closed_test_copy(),
        "testCopyExpired": copy_expiry.is_some_and(|expiry| u64::try_from(now_ms).is_ok_and(|now| now >= expiry)),
        "peers": peers,
        "standing": standing,
        "fork": v.fork,
        "stopped": v.stopped,
    }))
}

/// How long a home may serve after it last recorded that it would (a lease, `lease`): a host
/// writes `until` durably before it serves past the previous one, so a home killed at any
/// instant was serving at most until the last `until` it wrote.
const LEASE_MS: i64 = 30_000;
/// A lease is renewed once less than this is left of it.
const LEASE_RENEW_MS: i64 = 10_000;

/// The serving lease to record now: `{"until","renewAt"}`. The host writes `until` durably
/// before it serves past the previous `until` (at start-up before it listens, and whenever its
/// clock reaches `renewAt`), so it never serves beyond what it recorded.
fn lease(req: &Value) -> R<Value> {
    let now_ms = i64_of(req, "now")?;
    let until = now_ms.saturating_add(LEASE_MS);
    Ok(json!({"until": until, "renewAt": until - LEASE_RENEW_MS}))
}

/// A home started again (§13.1: a home persists its own serving intervals, and a home that was
/// not serving for any part of a transition's window may store an `activate` of a transition it
/// never saw). `alive` is the last lease the host recorded (`lease`): the home may have served
/// until then, never after. Uptime is never under-recorded, so whatever is uncertain counts as
/// serving, the direction that grants no exemption:
/// - no lease recorded: the open interval stays open (the home is taken to have been serving
///   throughout);
/// - a lease that reaches now or later (a restart inside it, or a clock that went backwards):
///   the open interval stays open;
/// - otherwise the open interval closes at the lease's end and a new one opens now.
fn resume(req: &Value) -> R<Value> {
    let mut l = (*load(req)?).clone();
    let now_ms = i64_of(req, "now")?;
    let alive = req.get("alive").and_then(Value::as_i64);
    let (Some(h), Some(alive)) = (l.home.take(), alive) else {
        return Ok(json!({"state": req["state"], "changed": false}));
    };
    let mut serving = h.serving().to_vec();
    let open = serving.last().is_some_and(|i| i.through_ms.is_none());
    if !open || alive >= now_ms {
        return Ok(json!({"state": req["state"], "changed": false}));
    }
    let last = serving.last_mut().ok_or("no serving interval")?;
    last.through_ms = Some(alive.max(last.from_ms));
    serving.push(colophon_core::v05::history::home::ServingInterval { from_ms: now_ms, through_ms: None });
    l.home = Some(h.with_serving(serving).map_err(|e| e.to_string())?);
    Ok(json!({"state": l.dump()?, "changed": true}))
}

// ---------------------------------------------------------------------------------------------
// Paths and who may do what (§13.4, §14). The host asks; it holds no rule.

/// The kind of a file in a home slot, by the engine's path grammar, or `null`: the host's
/// storage scan and log replay use it, so the slot's grammar is the module's.
fn classify(req: &Value) -> R<Value> {
    Ok(json!({"kind": kind_of(str_of(req, "path")?)}))
}
/// [`classify`]'s answer for one path.
fn kind_of(path: &str) -> Option<&'static str> {
    paths::classify(path).and_then(|k| match k {
        Kind::Authority(_) => Some("authority"),
        Kind::Pending => Some("pending"),
        Kind::Receipt => Some("receipt"),
        Kind::Head => Some("head"),
        Kind::Op { .. } => Some("op"),
        Kind::Live { .. } => Some("live"),
        Kind::History => Some("history"),
        Kind::Blob(_) => Some("blob"),
        Kind::Request => None,
    })
}

/// What a request reads or writes.
enum Class {
    /// `GET {base}`: the home's identity, always.
    Identity,
    /// Admitted by the module itself, with no other authorization (§14): `POST /authority`,
    /// `POST /pending`, and a head forwarded by `PUT records/heads/<id>.json`.
    Admit,
    /// The head: always public (§13.4).
    Head,
    /// History, transitions, vetoes and receipts (§13.4).
    History,
    /// Records, live values, blob chunks and the change feed.
    RecordsRead,
    /// `POST /records/batch`, with one call for the raw JSON body.
    BatchRead,
    /// `POST {base}/routes` or `DELETE {base}/routes/<route ID>`: notice-route upkeep by the
    /// route's owner.
    RouteWrite,
    /// Release an appointed test copy under its own amend rule.
    ReleaseCopy,
    /// `POST {base}/stream/ticket` (0.6 draft): a `colophon.home.stream` call mints a stream
    /// ticket for the principal that signed it.
    StreamTicket,
    /// Writes, with what they write.
    Write(Vec<HomeWrite>),
    /// `GET {base}/requests` or `POST {base}/requests/<member ID>/decline`: the inbox of join
    /// requests, and `GET {base}/readers`, for the library's own keys and devices only
    /// (`inbox::may_answer_requests`).
    InboxAnswer,
}

fn answer(status: u16) -> R<Value> {
    Ok(json!({"allowed": false, "status": status}))
}
fn not_allowed(allow: &str) -> R<Value> {
    Ok(json!({"allowed": false, "status": 405, "allow": allow}))
}

fn record_kind(path: &str) -> Option<Kind> {
    paths::classify(path).filter(|kind| !matches!(kind, Kind::Request))
}

/// Validate without slot state so the host can reject malformed batches before taking the lock.
fn batch_input(req: &Value) -> Result<(Vec<u8>, Vec<String>), Value> {
    let bad_request = |error: String| json!({"allowed": false, "status": 400, "error": error});
    let body = bytes_of(req, "batchBody").map_err(bad_request)?;
    if body.len() > BATCH_BODY_BYTES {
        return Err(json!({"allowed": false, "status": 413}));
    }
    let paths = batch_paths(&body).map_err(bad_request)?;
    Ok((body, paths))
}

fn batch_paths(body: &[u8]) -> R<Vec<String>> {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let parsed: Value = serde_json::from_slice(body).map_err(|_| "Invalid JSON")?;
    let invalid = "Expected 1–256 unique valid record paths";
    let paths = parsed["paths"].as_array().ok_or(invalid)?;
    if !(1..=BATCH_PATHS).contains(&paths.len()) {
        return Err(invalid.into());
    }
    let mut seen = BTreeSet::new();
    paths
        .iter()
        .map(|path| {
            let path = path.as_str().ok_or(invalid)?;
            if !seen.insert(path) || record_kind(path).is_none() {
                return Err(invalid.into());
            }
            Ok(path.to_string())
        })
        .collect()
}

/// The whole access decision for one request (§13.4, §14, §12.3, §12.4):
/// `{"allowed":true,"via":…,"kind":…,"reserve":…}` or `{"allowed":false,"status":…}` with a
/// `result` for 403 and 429. A home that is not appointed serves nothing it holds: everything
/// but its identity and the admission requests answers 404. Once appointed, the head is public,
/// the history follows `policy.history`, and records always need a call: a member's own key, or
/// what §13.4 and §14 allow. The replay table's share is per principal (a member or controller,
/// with every link key under it), so one caller over its share is refused alone.
fn access(req: &Value) -> R<Value> {
    let now_ms = i64_of(req, "now")?;
    let method = str_of(req, "method")?;
    let section = req.get("section").and_then(Value::as_str).unwrap_or("");
    let rest = req.get("rest").and_then(Value::as_str);
    let read = matches!(method, "GET" | "HEAD");
    let class = match (section, rest) {
        ("", None) => match method {
            "GET" => Class::Identity,
            _ => return not_allowed("GET"),
        },
        ("head", None) => match method {
            "GET" => Class::Head,
            _ => return not_allowed("GET"),
        },
        ("authority", None) | ("pending", None) => match method {
            "GET" => Class::History,
            "POST" => Class::Admit,
            _ => return not_allowed("GET, POST"),
        },
        ("pending", Some(d)) => match method {
            "GET" if d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()) => Class::History,
            "GET" => return answer(404),
            _ => return not_allowed("GET"),
        },
        ("changes", None) => match method {
            "GET" => Class::RecordsRead,
            _ => return not_allowed("GET"),
        },
        ("stream", None) => match method {
            "GET" => Class::RecordsRead,
            _ => return not_allowed("GET"),
        },
        ("release", None) => match method {
            "POST" if str_of(req, "path")?.strip_prefix("/release?generation=")
                .is_some_and(|g| colophon_core::v05::encoding::is_lower_hex(g, 32)) => Class::ReleaseCopy,
            "POST" => return answer(400),
            _ => return not_allowed("POST"),
        },
        // Who follows the library (`colophon_core::v05::readers`): for its keys and devices.
        ("readers", None) => match method {
            "GET" => Class::InboxAnswer,
            _ => return not_allowed("GET"),
        },
        ("routes", None) => match method {
            "GET" => Class::RecordsRead,
            "POST" => Class::RouteWrite,
            _ => return not_allowed("GET, POST"),
        },
        ("stream", Some("ticket")) => match method {
            "POST" => Class::StreamTicket,
            _ => return not_allowed("POST"),
        },
        // The inbox of join requests (`colophon_core::v05::inbox`): a device posts its own signed
        // request and reads its own answer openly; listing and declining take a call.
        ("requests", None) => match method {
            "POST" => Class::Admit,
            "GET" => Class::InboxAnswer,
            _ => return not_allowed("GET, POST"),
        },
        ("requests", Some(rest)) => match rest.strip_suffix("/decline") {
            Some(id) if is_key_id(id) => match method {
                "POST" => Class::InboxAnswer,
                _ => return not_allowed("POST"),
            },
            None if is_key_id(rest) => match method {
                "GET" => Class::Admit,
                _ => return not_allowed("GET"),
            },
            _ => return answer(404),
        },
        ("routes", Some(id)) if home_stream::is_route_id(id) => match method {
            "DELETE" => Class::RouteWrite,
            _ => return not_allowed("DELETE"),
        },
        ("records", Some("batch")) => match method {
            "POST" => Class::BatchRead,
            _ => return not_allowed("POST"),
        },
        ("records", Some(p)) => {
            let Some(kind) = record_kind(p) else {
                return Ok(json!({"allowed": false, "status": 400, "error": "Invalid record path"}));
            };
            match (read, method, kind) {
                (true, _, Kind::Head) => Class::Head,
                (true, _, Kind::Authority(_) | Kind::Pending | Kind::Receipt) => Class::History,
                (true, _, _) => Class::RecordsRead,
                (false, "PUT", Kind::Head) => Class::Admit,
                // What a write writes is the core's rule, the one a signer builds its call by.
                (
                    false,
                    "PUT",
                    Kind::Op { .. } | Kind::History | Kind::Live { .. } | Kind::Blob(_),
                ) => match home_record_writes(p) {
                    Some(writes) => Class::Write(writes),
                    None => return answer(400),
                },
                // History objects arrive by POST /authority and POST /pending.
                (false, _, _) => return not_allowed("GET"),
            }
        }
        _ => return answer(404),
    };
    let l = load(req)?;
    if matches!(class, Class::Identity | Class::Admit) {
        return Ok(json!({"allowed": true, "via": "open"}));
    }
    let Some(_) = l.home.as_ref() else {
        return answer(404);
    };
    let call_text = req.get("call").and_then(Value::as_str);
    let batch = if matches!(class, Class::BatchRead) {
        if str_of(req, "path")? != "/records/batch" {
            return answer(400);
        }
        if call_text.is_none() {
            return answer(401);
        }
        match batch_input(req) {
            Ok((body, paths)) => Some((digest(&body), paths)),
            Err(response) => return Ok(response),
        }
    } else {
        None
    };
    if matches!(class, Class::Head) {
        return Ok(json!({"allowed": true, "via": "public"}));
    }
    let v = cache::view_of(&l, now_ms)?;
    let public = v.state.keyring().policy.history() == HistoryAccess::Public;
    if matches!(class, Class::History) && public {
        return Ok(json!({"allowed": true, "via": "public"}));
    }
    if v.stopped {
        return Ok(json!({"allowed": false, "status": 503, "result": "unavailable"}));
    }
    let Some(call_text) = call_text else {
        return answer(401);
    };
    let call = B64.decode(call_text).map_err(|e| e.to_string())?;
    let refuse = |code: String| Ok(json!({"allowed": false, "status": 403, "result": code}));
    // Before any history work: a call that does not parse, or whose purpose does not fit the
    // method and path (the core's rule, checked again in `verify_home_request`: only a path that
    // serves the history takes `colophon.history.read`), is refused at once.
    let path = str_of(req, "path")?;
    let call = match ParsedCall::parse(&call) {
        Ok(c) if home_purposes(method, path).contains(&c.call().purpose.as_str()) => c,
        Ok(_) => return refuse("refused:outOfScope".into()),
        Err(f) => return refused_call(&f),
    };
    let base = str_of(req, "base")?.to_string();
    let objects = v.held();
    let verdict = v.held_verdict(&objects, now_ms);
    let account_view = AccountView::from_history_verifier(&verdict, &objects, now_ms)
        .map_err(|e| e.to_string())?;
    let existing = req.get("existing").filter(|e| !e.is_null()).map(|e| {
        (
            e["at"].as_i64().unwrap_or(0),
            e["digest"].as_str().unwrap_or_default().to_string(),
        )
    });
    let mut store = OneRow { existing };
    let audiences = [base.clone()];
    let origins = BTreeMap::new();
    let cfg = CallConfig {
        now_ms,
        audiences: &audiences,
        call_origins: &origins,
        controller_purposes: &[],
        home_endpoints: &audiences,
    };
    // The purpose fits the method, the call passes §12.3 (a write as §14 allows it, by what it
    // writes), and it is bound to the request it arrived on: `args` is exactly the method, the
    // path and query relative to the home's base as sent, and the SHA-256 of the body. One rule
    // in the core, the one a signer builds its call by; nothing is reserved for a refused call.
    let writes: &[HomeWrite] = match &class {
        Class::Write(writes) => writes,
        _ => &[],
    };
    let request = HomeRequest {
        method,
        path,
        body_sha256: match &batch {
            Some((digest, _)) => digest,
            None => str_of(req, "bodySha256")?,
        },
        writes,
    };
    // The one refusal that passes by itself: this home's own head is due, and with it the call can be judged.
    let head_due = v.fork.is_none()
        && call.call().account == account_view.account().as_str()
        && call.call().as_of.0 <= v.state.history().len() as u64
        && is_current_home(&v.state, &l.slot.home, now_ms)
        && account_view.lacks_only_head_of(&l.slot.home, now_ms);
    // A batch reaches no further than single-record reads: the call's conditions must hold for
    // each path as a single GET of it would carry them, or the whole batch is refused.
    let verified = match &batch {
        Some((_, paths)) => {
            verify_home_batch_parsed(call, &account_view, &cfg, &mut store, &request, paths)
        }
        None => verify_home_request_parsed(call, &account_view, &cfg, &mut store, &request),
    };
    let vc = match verified {
        Ok(vc) => vc,
        // The caller is told to come back, not refused. Any other `unavailable` stays a refusal: a
        // device told to wait ends its pass, and would never read in the history why it waits.
        Err(f) if f.code() == "unavailable" && head_due => {
            return Ok(json!({"allowed": false, "status": 503, "result": "unavailable", "retryAfter": 2}))
        }
        Err(f) => return refused_call(&f),
    };
    // The inbox answers only the library's own keys and devices, by its own key (no link).
    if matches!(class, Class::InboxAnswer)
        && !(!vc.call.has_links()
            && inbox::may_answer_requests(&v.state, &signer_text(&vc.call.signer), now_ms))
    {
        return refuse("refused:outOfScope".into());
    }
    // The replay table (§12.4): this principal's live rows, against its share of the table.
    let signer = signer_text(&vc.call.signer);
    let (live, oldest, drop) = signer_rows(req, now_ms);
    let capacity = req
        .get("replayRows")
        .and_then(Value::as_u64)
        .map_or(DEFAULT_REPLAY_ROWS, |n| n as usize);
    let principals = v.state.replay_principal_count(now_ms);
    let share = (capacity / principals.max(1)).max(MIN_SHARE);
    if live >= share {
        let wait_ms = oldest.map_or(60_000, |o| (o + RETENTION_MS + 1 - now_ms).max(1_000));
        return Ok(json!({"allowed": false, "status": 429, "result": "refused:window",
                         "retryAfter": (wait_ms + 999) / 1000, "drop": drop}));
    }
    let mut answer = json!({
        "allowed": true, "via": "call", "signer": signer, "drop": drop,
        "reserve": {"key": key_text(&vc.replay_key), "signer": signer, "at": now_ms,
                    "digest": vc.call.digest},
    });
    // How far the signer has read, for `note_reader`. A call through a link says how far its
    // sender has read, not the signer of the first link, so only a signer's own call is noted.
    // A call that follows nothing (the inbox, a stream's ticket, a release) is noted only when it says
    // what its app reads: beside the app's own row, a nameless one would look like an older app.
    // It comes back without `head` then; an open stream still counts for a row that is there.
    let says = req.get("reads").and_then(Value::as_str);
    let follows = !matches!(class, Class::InboxAnswer | Class::StreamTicket | Class::ReleaseCopy);
    if !vc.call.has_links() {
        let (reads, app, version) = readers::parse_header(says.unwrap_or_default());
        answer["reader"] = json!(readers::Row {
            signer: signer.clone(),
            app,
            version,
            reads,
            seq: vc.call.as_of.0,
            at: now_ms,
            behind_since: None,
        });
        if follows || says.is_some() {
            answer["head"] = json!(v.state.history().len());
        }
    }
    if let Some((_, paths)) = batch {
        // The verified home read also meets the call requirement for members-only history.
        answer["records"] = json!(paths
            .into_iter()
            .map(|path| json!({"path": path, "status": 200, "kind": kind_of(&path)}))
            .collect::<Vec<_>>());
    }
    if matches!(class, Class::StreamTicket) {
        // The ticket carries what the stream is re-checked by on every commit: the principal,
        // the session it was opened under, the narrowest expiry of the call's chain, and the
        // namespaces its terms hold `records` entries for (what it may subscribe and send to).
        let grant = account_view.stream_grant(&vc);
        let nonce = grant.map(|(_, nonce)| nonce);
        let standing = standing_of(&v.state, &signer, nonce, &base, now_ms);
        if standing.is_null() {
            return refuse("refused:outOfScope".into());
        }
        let expires = match (grant.and_then(|(e, _)| e), standing["expiresAt"].as_i64()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        answer["stream"] = json!({
            "principalId": signer,
            "expiresAt": expires,
            "sessionNonce": nonce,
            "namespaces": standing["namespaces"],
        });
    }
    Ok(answer)
}

/// The answer to a call that failed. One this home cannot judge says what it turns on.
fn refused_call(f: &Failure) -> R<Value> {
    let mut answer = json!({"allowed": false, "status": 403, "result": f.code()});
    if let Failure::NewerFormat(why) = f {
        answer["why"] = json!(why);
    }
    Ok(answer)
}

/// The principal's replay rows, as the host gives them: `(live, oldest, drop)`, how many are
/// retained at `now_ms`, the oldest `at` among those, and the keys of the rest, which the host
/// drops. Either `signerRows` (every row, `{"key","at"}`), or the two numbers the host counted
/// itself by [`retained`]: `signerLive` and `signerOldest` (null when none is live). A host that
/// counts drops the rows it found not retained whenever an answer carries `drop`.
fn signer_rows(req: &Value, now_ms: i64) -> (usize, Option<i64>, Vec<Value>) {
    if let Some(live) = req.get("signerLive").and_then(Value::as_u64) {
        let oldest = req.get("signerOldest").and_then(Value::as_i64);
        return (usize::try_from(live).unwrap_or(usize::MAX), oldest, Vec::new());
    }
    let mut live = 0usize;
    let mut oldest: Option<i64> = None;
    let mut drop = Vec::new();
    for row in req
        .get("signerRows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let at = row["at"].as_i64().unwrap_or(i64::MIN);
        if retained(at, now_ms) {
            live += 1;
            oldest = Some(oldest.map_or(at, |o| o.min(at)));
        } else {
            drop.push(row["key"].clone());
        }
    }
    (live, oldest, drop)
}

/// An allowed record request's answer with the record's `kind` ([`classify`]'s), so the host
/// serving the file need not ask for it again.
fn with_kind(req: &Value, mut answer: Value) -> Value {
    let rest = req.get("rest").and_then(Value::as_str);
    if answer["allowed"] == true && req.get("section").and_then(Value::as_str) == Some("records") {
        if let Some(kind) = rest.filter(|p| *p != "batch").and_then(kind_of) {
            answer["kind"] = json!(kind);
        }
    }
    answer
}

/// One stream principal's standing at the committed history (`null`: it may no longer stream):
/// a controller holding `approve` or `control`, or `sign` listing `base`, not suspended; or a
/// current member whose session number is still `session_nonce`, with its expiry and the
/// namespaces its terms hold `records` entries for (0.6 sessions §S1, §S9).
fn standing_of(state: &State, principal: &str, session_nonce: Option<u64>, base: &str, now: i64) -> Value {
    let Some((kind, id)) = principal.split_once(':') else {
        return Value::Null;
    };
    let claim = match kind {
        "controller" => Claim::CallSigner {
            suspended_ok: false,
        },
        "member" => Claim::Member,
        _ => return Value::Null,
    };
    match state.current_principal(id, claim, now) {
        Ok(Principal::Controller(c))
            if state.controller_allows_call(
                c,
                base,
                colophon_core::v05::calls::HOME_STREAM,
                now,
            ) =>
        {
            // Standing that an installed rule gives is asked again before long.
            let ends = state.controller_call_ends(id, colophon_core::v05::calls::HOME_STREAM, now);
            json!({"expiresAt": ends, "namespaces": []})
        }
        Ok(Principal::Member(m)) if session_nonce == Some(m.end_sessions.len() as u64) => {
            // What the law holds the member to, where that is less than its terms.
            let namespaces: Vec<String> = stream_namespaces(&m.terms)
                .into_iter()
                .map(|(ns, _)| ns)
                .filter(|ns| state.law_allows_records_at(id, ns, Access::Read, now))
                .collect();
            json!({"expiresAt": m.expires_ms, "namespaces": namespaces})
        }
        _ => Value::Null,
    }
}

/// Recheck streams against the committed branch without replaying their opening calls.
fn stream_standing(req: &Value) -> R<Value> {
    let l = load(req)?;
    let now = i64_of(req, "now")?;
    let base = str_of(req, "base")?;
    let subscribers = req["subscribers"].as_array().ok_or("missing subscribers")?;
    let Some(v) = l.home.as_ref().map(|_| cache::view_of(&l, now)).transpose()?
        .filter(|v| !v.stopped && v.fork.is_none())
    else {
        return Ok(json!({"standing": vec![Value::Null; subscribers.len()]}));
    };
    let standing: Vec<Value> = subscribers
        .iter()
        .map(|subscriber| {
            let principal = subscriber["principalId"].as_str().unwrap_or_default();
            standing_of(&v.state, principal, subscriber["sessionNonce"].as_u64(), base, now)
        })
        .collect();
    Ok(json!({"standing": standing}))
}

fn str_list(req: &Value, k: &str) -> R<Vec<String>> {
    req.get(k)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing {k}"))?
        .iter()
        .map(|v| v.as_str().map(str::to_string).ok_or_else(|| format!("{k}: not a string")))
        .collect()
}

/// A session frame sent on a stream (0.6 sessions §S3, §S9): `frame` is the session codec's
/// frame, one canonical JSON object, as the text that will be forwarded; `member` the
/// connection's authenticated member, `entitled` its namespaces from the last standing check.
/// The outer fields to route by, or a refusal code.
fn session_frame(req: &Value) -> R<Value> {
    let frame = str_of(req, "frame")?;
    let entitled = str_list(req, "entitled")?;
    match check_session_frame(frame.as_bytes(), str_of(req, "account")?, str_of(req, "member")?, &entitled) {
        Ok(o) => Ok(json!({"allowed": true, "namespace": o.namespace, "cell": o.cell,
                           "from": o.from, "to": o.to, "retain": o.retain})),
        Err(r) => Ok(json!({"allowed": false, "code": r.code(),
                            "error": match r { FrameRefusal::Malformed(why) => why, _ => "" }})),
    }
}

/// A subscription to `(namespace, cell)` on a stream: the same entitlement as a frame.
fn subscription(req: &Value) -> R<Value> {
    let entitled = str_list(req, "entitled")?;
    match check_subscription(str_of(req, "namespace")?, str_of(req, "cell")?, &entitled) {
        Ok(()) => Ok(json!({"allowed": true})),
        Err(r) => Ok(json!({"allowed": false, "code": r.code()})),
    }
}

/// A notice-route change by `principal`, after its call was verified. `key` is the slot's
/// secret route key (hex, [`home_stream::ROUTE_KEY_BYTES`] bytes, made by the host from its
/// randomness), `routes` the held routes as `{"id","by"}` (no addresses). `POST` registers or
/// replaces the principal's route for the body's kind and address, under the keyed ID the module
/// derives ([`home_stream::route_id`]); `DELETE` removes the route `id`. Ownership and the caps
/// follow [`home_stream::route_change`].
fn route_change(req: &Value) -> R<Value> {
    let key = hex_bytes(str_of(req, "key")?).ok_or("route_change: key is 32 bytes of hex")?;
    if key.len() != home_stream::ROUTE_KEY_BYTES {
        return Err("route_change: key is 32 bytes of hex".into());
    }
    let principal = str_of(req, "principal")?;
    let held: Vec<(String, String)> = req
        .get("routes")
        .and_then(Value::as_array)
        .ok_or("missing routes")?
        .iter()
        .map(|r| (r["id"].as_str().unwrap_or_default().to_string(), r["by"].as_str().unwrap_or_default().to_string()))
        .collect();
    let (id, route, deleting) = match str_of(req, "method")? {
        "POST" => match parse_route(&bytes_of(req, "body")?) {
            Ok(r) => (home_stream::route_id(&key, principal, &r.kind, &r.address), Some(r), false),
            Err(error) => return Ok(json!({"allowed": false, "status": 400, "error": error})),
        },
        "DELETE" => (str_of(req, "id")?.to_string(), None, true),
        _ => return Err("route_change: method is POST or DELETE".into()),
    };
    let owner = held.iter().find(|(i, _)| i == &id).map(|(_, by)| by.as_str());
    let mine = held.iter().filter(|(_, by)| by == principal).count();
    let verdict = home_stream::route_change(owner, principal, mine, held.len(), deleting);
    Ok(match verdict {
        RouteVerdict::Allow { created } => json!({"allowed": true, "created": created, "id": id,
            "route": route.map(|r| json!({"kind": r.kind, "address": r.address, "reaches": r.reaches}))}),
        RouteVerdict::NotOwner => json!({"allowed": false, "status": 403, "result": "refused:notGranted"}),
        RouteVerdict::Absent => json!({"allowed": false, "status": 404}),
        RouteVerdict::PrincipalFull | RouteVerdict::SlotFull => {
            json!({"allowed": false, "status": 507, "result": "refused:overQuota"})
        }
    })
}

/// The keyed ID of a held route (`key`, `principal`, `kind`, `address`): how a host re-keys
/// routes it held under an older ID scheme.
fn route_id_op(req: &Value) -> R<Value> {
    let key = hex_bytes(str_of(req, "key")?).filter(|k| k.len() == home_stream::ROUTE_KEY_BYTES)
        .ok_or("route_id: key is 32 bytes of hex")?;
    Ok(json!({"id": home_stream::route_id(&key, str_of(req, "principal")?, str_of(req, "kind")?, str_of(req, "address")?)}))
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Which of `principals` (`controller:<ID>` or `member:<ID>`) are still principals of the
/// account at the committed history: a descriptor key present and final (suspended or not),
/// or a current member. A home that cannot tell (no verified history, stopped, at a fork)
/// answers true for all, so nothing is dropped on a guess.
fn principals_current(req: &Value) -> R<Value> {
    let now = i64_of(req, "now")?;
    let principals = str_list(req, "principals")?;
    let l = load(req)?;
    let Some(v) = l
        .home
        .as_ref()
        .map(|_| cache::view_of(&l, now))
        .transpose()?
        .filter(|v| !v.stopped && v.fork.is_none())
    else {
        return Ok(json!({"current": vec![true; principals.len()]}));
    };
    let current: Vec<bool> = principals
        .iter()
        .map(|p| match p.split_once(':') {
            Some(("controller", id)) => v
                .state
                .current_principal(id, Claim::CallSigner { suspended_ok: true }, now)
                .is_ok(),
            Some(("member", id)) => v.state.current_principal(id, Claim::Member, now).is_ok(),
            _ => false,
        })
        .collect();
    Ok(json!({"current": current}))
}

fn signer_text(s: &CallSigner) -> String {
    match s {
        CallSigner::Member(id) => format!("member:{id}"),
        CallSigner::Controller(id) => format!("controller:{id}"),
    }
}

/// The replay store of one request: the host looked up the row for this call's key.
struct OneRow {
    existing: Option<(i64, String)>,
}
impl ReplayStore for OneRow {
    fn lookup(&self, _key: &ReplayKey, now_ms: i64) -> Option<ReplayState> {
        self.existing
            .as_ref()
            .filter(|(at, _)| retained(*at, now_ms))
            .map(|(_, d)| ReplayState::Completed {
                digest: d.clone(),
                result: "ok".into(),
                effect: None,
            })
    }
    fn reserve(&mut self, key: &ReplayKey, digest: &str, now_ms: i64) -> Reservation {
        if let Some(s) = self.lookup(key, now_ms) {
            return if s.digest() == digest {
                Reservation::Replay
            } else {
                Reservation::Conflict
            };
        }
        Reservation::Reserved
    }
    fn complete(
        &mut self,
        _: &ReplayKey,
        _: &str,
        _: Option<colophon_core::v05::replay::EffectRecord>,
    ) -> Result<(), colophon_core::v05::replay::ReplayError> {
        Ok(())
    }
    fn abandon(&mut self, _: &ReplayKey) -> Result<(), colophon_core::v05::replay::ReplayError> {
        Ok(())
    }
    fn recover(
        &mut self,
        _: &ReplayKey,
        _: Option<colophon_core::v05::replay::EffectRecord>,
    ) -> Result<ReplayState, colophon_core::v05::replay::ReplayError> {
        Err(colophon_core::v05::replay::ReplayError::Missing)
    }
}

/// The replay key of a call, text form, and the principal it names, for the host's table
/// (parse only: nothing is judged; [`access`] verifies).
fn call_key(req: &Value) -> R<Value> {
    let bytes = bytes_of(req, "call")?;
    let Ok(call) = Call::parse(&bytes) else {
        return Ok(json!({"parsed": false}));
    };
    // Nothing is looked up for a caller that does not hold the key it names (0.5.7): the call
    // must prove possession, and a controller acts with its own key. Otherwise the host's work,
    // and so its timing, would depend on the named controller's recent calls.
    let bound = match &call.signer {
        CallSigner::Controller(id) => *id == colophon_core::v05::ids::key_id(&call.key),
        CallSigner::Member(_) => true,
    };
    if !bound || call.verify_possession().is_err() {
        return Ok(json!({"parsed": false}));
    }
    let k = call.replay_key();
    Ok(json!({
        "parsed": true,
        "hasBodyDigest": call.args.get("body").and_then(Value::as_str).is_some_and(is_digest),
        "key": key_text(&k),
        "signer": signer_text(&call.signer),
        "digest": call.digest,
        "purpose": call.purpose,
    }))
}

/// Which replay rows are still kept (§12.4: while `now − reservedAt ≤ 7,260 s`), for the host's
/// compaction: `rows` are `{"key","at"}`; the answer lists the keys to keep.
fn replay_keep(req: &Value) -> R<Value> {
    let now_ms = i64_of(req, "now")?;
    let keep: Vec<Value> = req
        .get("rows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| r["at"].as_i64().is_some_and(|at| retained(at, now_ms)))
        .map(|r| r["key"].clone())
        .collect();
    Ok(json!({"keep": keep}))
}

/// §12.4 crash recovery: a reservation left pending is resolved from its effect's record, never
/// by running the effect again: `completed` when the effect is there (`present`), otherwise
/// `abandoned`. The reservation itself stays, so the call is refused as a replay either way.
fn replay_recover(req: &Value) -> R<Value> {
    let states: Vec<Value> = req
        .get("rows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|r| {
            let state = if r["present"].as_bool() == Some(true) {
                "completed"
            } else {
                "abandoned"
            };
            json!({"key": r["key"], "state": state})
        })
        .collect();
    Ok(json!({"states": states}))
}

/// The replay key as one text, the host's table key.
fn key_text(k: &ReplayKey) -> String {
    [
        k.account.as_str(),
        k.audience.as_str(),
        k.acting_key.as_str(),
        k.purpose.as_str(),
        k.request_id.as_str(),
    ]
    .join("\n")
}

// ---------------------------------------------------------------------------------------------
// The files a state occupies.

fn entry_seq(bytes: &[u8]) -> R<u64> {
    let env = AuthEnvelope::parse(
        bytes,
        bounds::AUTHORITY_BODY,
        bounds::AUTHORITY_BODY * 2,
        false,
    )
    .map_err(|e| e.to_string())?;
    env.value
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| "entry without seq".into())
}
fn entry_path(seq: u64) -> String {
    format!("authority/{seq:08}.json")
}

/// The head this home serves for each home it holds heads of: the newest `issued` (§14 `GET
/// {base}/head` is "the latest head"; a peer's head is served the same way).
fn served_heads(objects: &Objects) -> BTreeMap<String, Vec<u8>> {
    let mut best: BTreeMap<String, (i64, Vec<u8>)> = BTreeMap::new();
    for h in &objects.heads {
        let Ok(raw) = RawEnvelope::parse(h, bounds::HEAD_BODY, false) else {
            continue;
        };
        let (Some(by), Some(issued)) = (
            raw.value.get("by").and_then(Value::as_str),
            raw.value
                .get("issued")
                .and_then(Value::as_str)
                .and_then(parse_date),
        ) else {
            continue;
        };
        let path = format!("heads/{by}.json");
        if best
            .get(&path)
            .is_none_or(|(i, b)| (issued, h) > (*i, b))
        {
            best.insert(path, (issued, h.clone()));
        }
    }
    best.into_iter().map(|(p, (_, b))| (p, b)).collect()
}

/// Every file a held object set occupies: entries, pending objects and the served heads.
fn files_of(objects: &Objects, now_ms: i64) -> R<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    // `authority/<seq>.json` holds the entry the home's branch has at that seq. When the home
    // holds more than one candidate at a seq (§8.6), the verdict says which one stands; at an
    // unresolved fork the candidates from the fork on have no file (they are served from the
    // state, `authority_page`).
    let mut by_seq: BTreeMap<u64, Vec<(String, &Vec<u8>)>> = BTreeMap::new();
    for e in &objects.entries {
        // Parsed once for its digest and its seq ([`entry_seq`] parses it the same way).
        let env = AuthEnvelope::parse(e, bounds::AUTHORITY_BODY, bounds::AUTHORITY_BODY * 2, false)
            .map_err(|e| e.to_string())?;
        let seq = env
            .value
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| "entry without seq".to_string())?;
        let d = env.digest;
        let at = by_seq.entry(seq).or_default();
        if !at.iter().any(|(x, _)| *x == d) {
            at.push((d, e));
        }
    }
    let branch: Option<Vec<String>> = (by_seq.values().any(|c| c.len() > 1)
        || objects
            .entries
            .iter()
            .any(|bytes| colophon_core::v05::history::law::recording_target(bytes).is_some()))
    .then(|| verify_history(objects, &Persisted::default(), now_ms).branch);
    for (seq, candidates) in by_seq {
        let chosen = match &branch {
            None => candidates.first().map(|(_, b)| *b),
            Some(br) => {
                let want = usize::try_from(seq - 1).ok().and_then(|i| br.get(i));
                candidates.iter().find(|(d, _)| Some(d) == want).map(|(_, b)| *b)
            }
        };
        if let Some(b) = chosen {
            out.insert(entry_path(seq), b.clone());
        }
    }
    for p in &objects.pending {
        let Ok(env) = AuthEnvelope::parse(
            p,
            bounds::TRANSITION_ENVELOPE,
            bounds::TRANSITION_ENVELOPE,
            false,
        ) else {
            continue;
        };
        let path = match env.value.get("protocol").and_then(Value::as_str) {
            Some("colophon/transition/5") => paths::pending_path(false, &env.digest),
            Some("colophon/veto/5") => paths::pending_path(true, &env.digest),
            Some("colophon/receipt/5") => {
                match (
                    env.value.get("object").and_then(Value::as_str),
                    env.value.get("by").and_then(Value::as_str),
                ) {
                    (Some(o), Some(by)) => paths::receipt_path(o, by),
                    _ => continue,
                }
            }
            _ => continue,
        };
        // The first stored envelope of an object stays (§14).
        out.entry(path).or_insert_with(|| p.clone());
    }
    out.extend(served_heads(objects));
    Ok(out)
}
/// The files as the host stores them. `replace`: the path holds what the state says now and its
/// bytes may change (a head; an entry when §8.6 changes which candidate stands at a seq); every
/// other path is written once.
fn file_list(files: BTreeMap<String, Vec<u8>>) -> Vec<Value> {
    files
        .into_iter()
        .map(|(p, b)| {
            let replace = p.starts_with("heads/") || p.starts_with("authority/");
            json!({"path": p, "bytes": b64(&b), "replace": replace})
        })
        .collect()
}
/// What `after` holds that `before` did not (a head path whose bytes changed included).
fn new_files(before: &Objects, after: &Objects, now_ms: i64) -> R<Vec<Value>> {
    let had = files_of(before, now_ms)?;
    Ok(file_list(
        files_of(after, now_ms)?
            .into_iter()
            .filter(|(p, b)| had.get(p) != Some(b))
            .collect(),
    ))
}
fn files_before(l: &Loaded) -> R<Objects> {
    match &l.home {
        Some(h) => held(h),
        None => l.booting_objects(),
    }
}

// ---------------------------------------------------------------------------------------------
// Admission.

fn refusal(r: &Refusal) -> Value {
    match r {
        Refusal::Conflict => json!({"outcome": "conflict"}),
        Refusal::PrimaryRequired(e) => json!({"outcome": "primary", "endpoints": e}),
        Refusal::UnreadableEntry { kind, version, why } => json!({
            "outcome": "refused", "result": r.code(),
            "unreadableKind": kind, "requiredVersion": version, "why": why,
        }),
        other => json!({"outcome": "refused", "result": other.code()}),
    }
}
fn signs(reqs: &[ReceiptToSign]) -> Vec<Value> {
    reqs.iter()
        .map(|r| json!({"object": r.object, "body": b64(&r.body)}))
        .collect()
}
fn protocol_of(bytes: &[u8]) -> Option<String> {
    let env = RawEnvelope::parse(bytes, bounds::AUTHORITY_BODY, false).ok()?;
    env.value
        .get("protocol")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn post_authority(req: &Value) -> R<Value> {
    let mut l = (*load(req)?).clone();
    let now_ms = i64_of(req, "now")?;
    let now = format_date(now_ms);
    let malformed = |why: &str| {
        Ok(json!({"outcome": "refused", "result": "malformed", "why": why,
                  "state": req.get("state").cloned().unwrap_or(Value::Null),
                  "store": [], "sign": [], "accepted": []}))
    };
    let body = bytes_of(req, "body")?;
    let Ok(v) = strict_parse(&body) else {
        return malformed("body is not strict JSON");
    };
    let (Some(from), Some(entries)) = (
        v.get("from").and_then(Value::as_u64),
        v.get("entries").and_then(Value::as_array),
    ) else {
        return malformed("from and entries are required");
    };
    let receipts = v.get("receipts").and_then(Value::as_array);
    let extra = v
        .as_object()
        .is_some_and(|o| o.keys().any(|k| !["from", "entries", "receipts"].contains(&k.as_str())));
    if extra || !(1..=64).contains(&entries.len()) || receipts.is_some_and(|r| r.len() > 64) {
        return malformed("1-64 entries, from, receipts only");
    }
    // `receipts` holds receipt envelopes only; anything else there is malformed, and nothing of
    // the request is admitted.
    let mut receipt_bytes = Vec::new();
    for r in receipts.into_iter().flatten() {
        match canonical(r) {
            Ok(b) if protocol_of(&b).as_deref() == Some("colophon/receipt/5") => {
                receipt_bytes.push(b)
            }
            _ => return malformed("receipts holds receipt envelopes only"),
        }
    }
    let before = files_before(&l)?;
    let had = l.home.clone();
    let mut sign: Vec<Value> = Vec::new();
    let mut notify = Vec::new();
    let mut accepted = Vec::new();
    let mut outcome = json!({"outcome": "ok"});
    let mut deferred: Option<Value> = None;
    let mut evidence = false;
    for (i, e) in entries.iter().enumerate() {
        let Ok(b) = canonical(e) else {
            outcome = json!({"outcome": "refused", "result": "malformed"});
            break;
        };
        let Ok(seq) = entry_seq(&b) else {
            outcome = json!({"outcome": "refused", "result": "malformed"});
            break;
        };
        if seq != from + i as u64 {
            outcome = json!({"outcome": "refused", "result": "malformed",
                             "why": "entries are not contiguous from `from`"});
            break;
        }
        let result: Result<(), Refusal> = match l.home.take() {
            Some(h) => {
                let later: Vec<Vec<u8>> =
                    entries[i + 1..].iter().filter_map(|e| canonical(e).ok()).collect();
                // Evidence for an earlier held entry can arrive with a later authority page.
                let h = if i == 0 && !receipt_bytes.is_empty() {
                    let recorded = held(&h)?;
                    authority_receipts(&recorded.entries, &receipt_bytes)
                        .into_iter()
                        .fold(h, |home, bytes| admit(&home, bytes, &now).state)
                } else {
                    h
                };
                let a = admit_with_receipts(&h, &b, &later, &receipt_bytes, &now);
                l.home = Some(a.state);
                sign.extend(signs(&a.receipts));
                notify.extend(a.notices);
                a.result
            }
            None => {
                let mut held = l.booting_objects()?;
                if held.entries.len() >= MAX_FIRST_UPLOAD && seq as usize > held.entries.len() {
                    Err(Refusal::Verification(
                        colophon_core::v05::Failure::Unavailable("first upload is too long".into()),
                    ))
                } else {
                    // Only proof for the incoming entry belongs to this boot prefix.
                    if let Some(receipt) = authority_receipts(std::iter::once(&b), &receipt_bytes)
                        .into_iter()
                        .next()
                    {
                        if !held.pending.contains(receipt) && held.pending.len() < MAX_FIRST_UPLOAD
                        {
                            held.pending.push(receipt.clone());
                        }
                    }
                    match admit_first_recorded(
                        &l.slot.home,
                        &l.slot.account,
                        &held.entries,
                        &held.pending,
                        &b,
                        &now,
                        &Default::default(),
                    ) {
                        Ok(FirstUpload::Held(entries)) => {
                            l.slot.booting = entries
                                .iter()
                                .chain(&held.pending)
                                .map(|e| b64(e))
                                .collect();
                            Ok(())
                        }
                        Ok(FirstUpload::Home(h)) => {
                            l.slot.booting.clear();
                            l.home = Some(*h);
                            Ok(())
                        }
                        Err(r) => Err(r),
                    }
                }
            }
        };
        match result {
            Ok(()) => accepted.push(seq),
            // A candidate stored as evidence (§13.1 candidate exchange) keeps its answer (409 or
            // `refused:fork`), and the rest of its branch in the request is still judged.
            Err(r) if l.home.as_ref().map(held).transpose()?.is_some_and(|o| o.entries.contains(&b)) => {
                deferred.get_or_insert_with(|| refusal(&r));
            }
            Err(r) => {
                outcome = refusal(&r);
                if matches!(r, Refusal::UnreadableEntry { .. }) {
                    outcome["refusedSeq"] = json!(seq);
                }
                break;
            }
        }
    }
    if outcome["outcome"] == "ok" {
        if let Some(d) = deferred.take() {
            outcome = d;
            evidence = true;
        }
    }
    // Receipts that came with the entries are admitted as `POST /pending` admits them, and
    // stored like any other object.
    if outcome["outcome"] == "ok" || evidence {
        for b in &receipt_bytes {
            if let Some(h) = l.home.take() {
                let a = admit(&h, b, &now);
                sign.extend(signs(&a.receipts));
                l.home = Some(a.state);
            }
        }
    }
    // A home that has just been appointed has no routes yet to tell anyone by.
    if let (Some(had), Some(h)) = (&had, &l.home) {
        notify.extend(proposal_notices(had, h, now_ms));
    }
    let after = files_before(&l)?;
    let stored = new_files(&before, &after, now_ms)?;
    let mut out = outcome;
    if out.get("unreadableKind").is_some() {
        out["nothingStored"] = json!(stored.is_empty());
    }
    out["state"] = json!(l.dump()?);
    out["store"] = json!(stored);
    out["sign"] = json!(sign);
    out["notify"] = json!(notify);
    out["accepted"] = json!(accepted);
    out["appointed"] = json!(l.home.is_some());
    Ok(out)
}

fn post_pending(req: &Value) -> R<Value> {
    let l = load(req)?;
    let now_ms = i64_of(req, "now")?;
    let now = format_date(now_ms);
    let unchanged = req.get("state").cloned().unwrap_or(Value::Null);
    // §14 422: one result per refused object, in request order (the shape the engine's own test
    // home answers; the engine reads it as the refusal's text).
    let refused_all = |code: &str| {
        Ok(json!({"outcome": "refused", "results": [code], "state": unchanged,
                  "store": [], "sign": []}))
    };
    let Some(h) = &l.home else {
        return refused_all("unavailable");
    };
    let body = bytes_of(req, "body")?;
    let parsed = strict_parse(&body)
        .ok()
        .filter(|v| v.as_object().is_some_and(|o| o.len() == 1))
        .and_then(|v| v.get("objects").and_then(Value::as_array).cloned());
    let Some(objects) = parsed.filter(|o| (1..=16).contains(&o.len())) else {
        return refused_all("malformed");
    };
    let mut objs = Vec::new();
    for o in &objects {
        match canonical(o) {
            Ok(b) => objs.push(b),
            Err(_) => return refused_all("malformed"),
        }
    }
    let before = held(h)?;
    let (next, results, receipts, mut notices) =
        admit_pending_batch_notices(h, &objs, &now).map_err(|e| e.to_string())?;
    // A receipt can be what first says when a change of law was recorded.
    notices.extend(proposal_notices(h, &next, now_ms));
    let after = held(&next)?;
    let refused: Vec<Value> = results
        .iter()
        .filter_map(|r| r.as_ref().err().map(|e| json!(e.code())))
        .collect();
    let l2 = Loaded {
        slot: Slot {
            v: STATE_VERSION,
            home: l.slot.home.clone(),
            account: l.slot.account.clone(),
            booting: vec![],
            home_state: None,
        },
        home: Some(next),
    };
    Ok(json!({
        "outcome": if refused.is_empty() { "ok" } else { "refused" },
        "results": refused,
        "state": l2.dump()?,
        "store": new_files(&before, &after, now_ms)?,
        "sign": signs(&receipts),
        "notify": notices,
    }))
}

/// One forwarded head (`PUT {base}/records/heads/<id>.json`): admitted by the core; the path
/// must name the head's own home, which must be another home than this one.
fn admit_one(req: &Value) -> R<Value> {
    let mut l = (*load(req)?).clone();
    let now_ms = i64_of(req, "now")?;
    let now = format_date(now_ms);
    let unchanged = req.get("state").cloned().unwrap_or(Value::Null);
    let Some(h) = l.home.take() else {
        return Ok(json!({"outcome": "refused", "result": "unavailable",
                         "state": unchanged, "store": []}));
    };
    let bytes = bytes_of(req, "bytes")?;
    let canon = match strict_parse(&bytes).and_then(|v| canonical(&v)) {
        Ok(c) => c,
        Err(_) => {
            return Ok(json!({"outcome": "refused", "result": "malformed",
                             "state": unchanged, "store": []}))
        }
    };
    if let Some(path) = req.get("path").and_then(Value::as_str) {
        let by = RawEnvelope::parse(&canon, bounds::HEAD_BODY, false)
            .ok()
            .and_then(|r| {
                (r.value.get("protocol").and_then(Value::as_str) == Some("colophon/head/5"))
                    .then(|| r.value.get("by").and_then(Value::as_str).map(str::to_string))
                    .flatten()
            });
        let ok = by
            .as_deref()
            .is_some_and(|b| path == format!("heads/{b}.json") && b != l.slot.home);
        if !ok {
            return Ok(json!({"outcome": "refused", "result": "malformed",
                             "why": "a head is stored under its own home, another than this one",
                             "state": unchanged, "store": []}));
        }
    }
    let before = held(&h)?;
    let a = admit(&h, &canon, &now);
    let after = held(&a.state)?;
    let mut out = match &a.result {
        Ok(()) => json!({"outcome": "ok"}),
        Err(r) => refusal(r),
    };
    out["store"] = json!(new_files(&before, &after, now_ms)?);
    out["sign"] = json!(signs(&a.receipts));
    l.home = Some(a.state);
    out["state"] = json!(l.dump()?);
    Ok(out)
}

fn op_finish_receipt(req: &Value) -> R<Value> {
    let mut l = (*load(req)?).clone();
    let now_ms = i64_of(req, "now")?;
    let now = format_date(now_ms);
    let h = l.home.take().ok_or("no home state")?;
    let object = str_of(req, "object")?.to_string();
    let sign = ReceiptToSign {
        object: object.clone(),
        body: bytes_of(req, "body")?,
    };
    let prepared = prepare_receipt(&sign).map_err(|e| e.to_string())?;
    let sig = SignatureResult {
        signature: bytes_of(req, "signature")?,
        assertion: None,
    };
    let before = held(&h)?;
    let (env, next) = finish_receipt(&h, &prepared, &sig, &now).map_err(|e| e.to_string())?;
    let after = held(&next)?;
    l.home = Some(next);
    Ok(json!({
        "state": l.dump()?,
        "envelope": b64(&env),
        "store": new_files(&before, &after, now_ms)?,
    }))
}

// ---------------------------------------------------------------------------------------------
// Heads (§13.2, §13.3).

/// This home's newest head in what it holds: `(seq, digest, issued ms)`.
fn own_latest_head(objects: &Objects, home: &str) -> Option<(u64, String, i64)> {
    objects
        .heads
        .iter()
        .filter_map(|h| {
            let raw = RawEnvelope::parse(h, bounds::HEAD_BODY, false).ok()?;
            let by = raw.value.get("by")?.as_str()?;
            let a = raw.value.get("authority")?;
            let issued = parse_date(raw.value.get("issued")?.as_str()?)?;
            if by != home {
                return None;
            }
            Some((a["seq"].as_u64()?, a["digest"].as_str()?.to_string(), issued))
        })
        .max_by_key(|(_, _, i)| *i)
}

/// Whether the verified state names this slot's home now, so that it may sign heads.
fn is_current_home(state: &State, home: &str, now_ms: i64) -> bool {
    state
        .current_homes()
        .iter()
        .any(|m| m.request.member_id() == home && m.expires_ms.is_none_or(|e| now_ms <= e))
}

/// Whether a head is due, and if so its body to sign, after the §13.3 guard, with the state that
/// records the drafted head. An answer with nothing to sign changes nothing and carries no
/// `state`: the host keeps the one it gave.
fn head_request(req: &Value) -> R<Value> {
    let kept = load(req)?;
    let now_ms = i64_of(req, "now")?;
    if kept.home.is_none() {
        return Ok(json!({"sign": null, "due": false, "why": "not appointed"}));
    }
    let v = cache::view_of(&kept, now_ms)?;
    let mut l = (*kept).clone();
    let Some(h) = l.home.take() else {
        return Ok(json!({"sign": null, "due": false, "why": "not appointed"}));
    };
    if v.stopped {
        return Ok(json!({"sign": null, "due": true, "why": "the home is stopped; update it"}));
    }
    if v.fork.is_some() {
        // §8.6 rule 3: until a `resolve` activates, the home's verified history is the prefix
        // before the fork; it signs no head (a head over the prefix would be behind its own),
        // and so has no head it may serve (§13.3: a due head it cannot produce fails the read).
        return Ok(json!({"sign": null, "due": true, "why": "the history stops at an unresolved fork"}));
    }
    let st = &v.state;
    let seq = st.history().len() as u64;
    let digest = st.history().last().cloned().ok_or("empty history")?;
    let is_home = is_current_home(st, &l.slot.home, now_ms);
    let half = (st.keyring().policy.head_max_age() as i64) * 500;
    let latest = v
        .persisted
        .objects()
        .and_then(|o| own_latest_head(o, &l.slot.home));
    let due = match &latest {
        None => true,
        Some((s, d, issued)) => (*s, d) != (seq, &digest) || now_ms.saturating_sub(*issued) >= half,
    };
    if !is_home || !due {
        // `wakeAt`: the earliest clock reading at which a head could be due over this same
        // state: half the head's maximum age after the latest one's `issued` (§13.3), or the
        // instant after this home's own appointment expires. Never, for a home that is not
        // current: it does not become one by the clock.
        let wake = match (is_home, &latest) {
            (true, Some((_, _, issued))) => {
                let expiry = st
                    .current_homes()
                    .iter()
                    .find(|m| m.request.member_id() == l.slot.home)
                    .and_then(|m| m.expires_ms)
                    .map_or(i64::MAX, |e| e.saturating_add(1));
                issued.saturating_add(half).min(expiry)
            }
            _ => i64::MAX,
        };
        let why = if is_home { "fresh" } else { "not a current home" };
        return Ok(json!({"sign": null, "due": false, "why": why, "wakeAt": wake.min(NEVER_MS)}));
    }
    // §13.3: heads have strictly increasing `issued`, and `issued` is the home's clock. A clock
    // that has not passed this home's latest head (an entry in the same millisecond, a clock
    // stepped back) gives no head yet: the head is due and cannot be produced, so the host fails
    // a read of it (retryable) until the clock moves. Never a later time than the clock.
    let issued = format_date(now_ms);
    let now = issued.clone();
    match h.guard_head(seq, &digest, &issued, &now) {
        Ok((next, _guard)) => {
            let account = st.account().clone();
            let body = canonical(&json!({
                "protocol": "colophon/head/5",
                "account": account.as_str(),
                "authority": {"seq": seq, "digest": digest},
                "issued": issued,
                "by": l.slot.home,
            }))
            .map_err(|e| e.to_string())?;
            l.home = Some(next);
            Ok(json!({
                "sign": {"body": b64(&body), "seq": seq, "digest": digest, "issued": issued},
                "due": true,
                "state": l.dump()?,
            }))
        }
        // The guard says no (an `issued` that would not increase, a second digest at a seq): not
        // an error; the home signs nothing, says why, and the head stays due.
        Err(e) => Ok(json!({"sign": null, "due": true, "why": e.to_string()})),
    }
}

fn op_finish_head(req: &Value) -> R<Value> {
    let mut l = (*load(req)?).clone();
    let now_ms = i64_of(req, "now")?;
    let h = l.home.take().ok_or("no home state")?;
    let (seq, digest, issued) = (
        u64_of(req, "seq")?,
        str_of(req, "digest")?.to_string(),
        str_of(req, "issued")?.to_string(),
    );
    let now = format_date(now_ms);
    // The guard again: a retry of the same head is allowed, and the token is the only way to
    // prepare a head for signing.
    let (h, guard) = h
        .guard_head(seq, &digest, &issued, &now)
        .map_err(|e| e.to_string())?;
    let v = view(&h, now_ms)?;
    let st = &v.state;
    let account = st.account().clone();
    let prepared = prepare_head(
        &HeadSpec {
            account: &account,
            seq,
            digest: &digest,
            issued: &issued,
            by: &l.slot.home,
        },
        &guard,
    )
    .map_err(|e| e.to_string())?;
    let homes: Vec<(String, Vec<u8>)> = st
        .current_homes()
        .iter()
        .filter(|m| m.expires_ms.is_none_or(|e| now_ms <= e))
        .map(|m| (m.request.member_id(), m.request.signing.clone()))
        .collect();
    let sig = SignatureResult {
        signature: bytes_of(req, "signature")?,
        assertion: None,
    };
    let env = finish_head(
        &prepared,
        &sig,
        HeadContext {
            account: &account,
            history: st.history(),
            homes: &homes,
            now_ms,
        },
    )
    .map_err(|e| e.to_string())?;
    let before = held(&h)?;
    let a = admit(&h, &env, &now);
    if let Err(r) = &a.result {
        return Err(format!("the home refused its own head: {}", r.code()));
    }
    let after = held(&a.state)?;
    l.home = Some(a.state);
    Ok(json!({
        "state": l.dump()?,
        "envelope": b64(&env),
        "store": new_files(&before, &after, now_ms)?,
    }))
}

// ---------------------------------------------------------------------------------------------
// Reads (§14): from the state itself, so a read never sees a state its files do not match.

fn page_receipts(entries: &[String], pending: &[Vec<u8>]) -> Vec<String> {
    let bytes: Vec<_> = entries.iter().filter_map(|e| B64.decode(e).ok()).collect();
    authority_receipts(&bytes, pending)
        .into_iter()
        .take(64)
        .map(|r| b64(r))
        .collect()
}

fn authority_page(req: &Value) -> R<Value> {
    let l = load(req)?;
    let now_ms = i64_of(req, "now")?;
    l.home.as_ref().ok_or("no home state")?;
    let after = u64_of(req, "after")?;
    let limit = u64_of(req, "limit")?.clamp(1, 64);
    let v = cache::view_of(&l, now_ms)?;
    let by_digest: BTreeMap<String, &Vec<u8>> = v
        .persisted
        .objects()
        .map(|o| {
            o.entries
                .iter()
                .filter_map(|e| {
                    AuthEnvelope::parse(e, bounds::AUTHORITY_BODY, bounds::AUTHORITY_BODY * 2, false)
                        .ok()
                        .map(|env| (env.digest, e))
                })
                .collect()
        })
        .unwrap_or_default();
    let history = v.state.history();
    let mut entries = Vec::new();
    for d in history.iter().skip(after.min(history.len() as u64) as usize) {
        if entries.len() as u64 >= limit {
            break;
        }
        let bytes = by_digest.get(d).ok_or("an entry on the branch is not held")?;
        entries.push(b64(bytes));
    }
    // The verified conflicts are in sequence, then digest order. Give readers the
    // displaced §8.6 rule 1 recordings for this page only. These unsigned bodies
    // are evidence, never extra steps in the history or its pagination.
    let through = after + entries.len() as u64;
    let displaced: Vec<_> = v.verdict.conflicts.iter()
        .filter(|(seq, winner, _)| {
            *seq > after && *seq <= through && history.get((*seq - 1) as usize) == Some(winner)
        })
        .flat_map(|(_, _, losers)| losers)
        .filter_map(|digest| {
            let bytes = by_digest.get(digest)?;
            let env = AuthEnvelope::parse(bytes, bounds::AUTHORITY_BODY, bounds::AUTHORITY_BODY * 2, false).ok()?;
            (env.primary.is_none() && matches!(env.value["kind"].as_str(), Some("activate" | "vetoed" | "final")))
                .then(|| b64(bytes))
        })
        .take(64)
        .collect();
    let mut more = through < history.len() as u64;
    // At an unresolved fork the home serves the fork (§8.6: every verifier holding the same
    // objects reaches the same verdict): after the verified prefix, every candidate it holds
    // from the fork's seq on, in seq then digest order, never splitting one seq across pages.
    if let Some(fork) = v.fork {
        let mut rest: Vec<(u64, String, &Vec<u8>)> = by_digest
            .iter()
            .filter_map(|(d, b)| entry_seq(b).ok().map(|s| (s, d.clone(), *b)))
            .filter(|(s, _, _)| *s >= fork && *s > after)
            .collect();
        rest.sort();
        if !more && !rest.is_empty() {
            let mut i = 0;
            while i < rest.len() {
                let seq = rest[i].0;
                let n = rest[i..].iter().take_while(|(s, _, _)| *s == seq).count();
                if !entries.is_empty() && entries.len() + n > limit as usize {
                    more = true;
                    break;
                }
                entries.extend(rest[i..i + n].iter().map(|(_, _, b)| b64(b)));
                i += n;
            }
        }
    }
    let receipts = v
        .persisted
        .objects()
        .map(|objects| page_receipts(&entries, &objects.pending))
        .unwrap_or_default();
    let mut page = json!({"entries": entries, "receipts": receipts, "more": more, "fork": v.fork});
    if !displaced.is_empty() {
        page["displaced"] = json!(displaced);
    }
    Ok(page)
}

fn pending_page(req: &Value) -> R<Value> {
    let l = load(req)?;
    let now_ms = i64_of(req, "now")?;
    let h = l.home.as_ref().ok_or("no home state")?;
    let page = h
        .pending_page(
            u64_of(req, "after")?,
            u64_of(req, "limit")?.clamp(1, 64) as usize,
            now_ms,
        )
        .map_err(|e| e.to_string())?;
    let objects: Vec<Value> = page
        .objects
        .iter()
        .map(|o| {
            json!({"seq": o.seq, "digest": o.digest, "kind": o.kind, "envelope": b64(&o.envelope)})
        })
        .collect();
    Ok(json!({"objects": objects, "more": page.more}))
}

fn pending_object(req: &Value) -> R<Value> {
    let l = load(req)?;
    let now_ms = i64_of(req, "now")?;
    let h = l.home.as_ref().ok_or("no home state")?;
    let d = h
        .pending_object(str_of(req, "digest")?, now_ms)
        .map_err(|e| e.to_string())?;
    Ok(match d {
        None => json!({"found": false}),
        Some(d) => json!({"found": true, "envelope": b64(&d.envelope),
                          "receipts": d.receipts.iter().map(|r| b64(r)).collect::<Vec<_>>()}),
    })
}

// ---------------------------------------------------------------------------------------------
// Forwarding (§13.1): what to send for one listed object, and what a peer's answer means.

/// What this home forwards for the object it lists at cursor `seq` (§13.1, §14 "Forwarding"),
/// in one `POST {peer}/pending`: the object, and for a transition or a veto every receipt of it
/// the home holds (at most 15). A veto that reaches a peer more than 300 s after its `issued` is
/// stored there only with an in-window receipt from another current home (§13.1); sent together,
/// the peer holds the receipt when it judges the veto. `{"objects": []}` when nothing is listed
/// at `seq` (recorded or expired: nothing left to forward).
fn forward_objects(req: &Value) -> R<Value> {
    let l = load(req)?;
    let now_ms = i64_of(req, "now")?;
    let h = l.home.as_ref().ok_or("no home state")?;
    let seq = u64_of(req, "seq")?;
    let page = h
        .pending_page(seq.saturating_sub(1), 1, now_ms)
        .map_err(|e| e.to_string())?;
    let Some(o) = page.objects.into_iter().find(|o| o.seq == seq) else {
        return Ok(json!({"objects": []}));
    };
    let mut out = vec![b64(&o.envelope)];
    if o.kind != "receipt" {
        if let Some(d) = h.pending_object(&o.digest, now_ms).map_err(|e| e.to_string())? {
            out.extend(d.receipts.iter().take(15).map(|r| b64(r)));
        }
    }
    Ok(json!({"objects": out}))
}

/// The entries this home forwards to the peer `peer` (§13.1): its history after the seq of the
/// latest head of that peer it holds, up to 64, as `{"from","entries"}` for one
/// `POST {peer}/authority`. A home that appended a recording entry (`activate`, `vetoed`,
/// `final`) the peer has not recorded thus gives it that entry, and the peer can then sign a head
/// over it: without this, a home whose head covers only an entry the peer does not hold leaves the
/// peer waiting for ever at `headQuorum` 2 (its `final` needs this home's head over the
/// activation).
///
/// Candidate exchange (§13.1): when the peer's latest head names an entry this home's branch does
/// not have at that seq, the homes are on different branches. This home then sends its branch
/// from the seq after the last entry both share, found by walking back from the peer's entry when
/// it holds it, else from the highest held head of the peer over an entry of this branch; at most
/// 64 entries, and never starting more than 63 before the peer's head, so the entry at the
/// peer's seq is always in the request. `"exchange": true` tells the host to put its own head
/// first, so the peer holds the head that covers the candidates (it stores them as evidence).
/// Nothing when the peer holds everything, or at a fork here.
fn forward_entries(req: &Value) -> R<Value> {
    let l = load(req)?;
    let now_ms = i64_of(req, "now")?;
    let peer = str_of(req, "peer")?;
    let none = json!({"from": 0, "entries": []});
    let Some(_) = l.home.as_ref() else {
        return Ok(none);
    };
    let v = cache::view_of(&l, now_ms)?;
    if v.fork.is_some() {
        return Ok(none);
    }
    let history = v.state.history();
    let Some(objects) = v.persisted.objects() else {
        return Ok(none);
    };
    let by_digest: BTreeMap<String, &Vec<u8>> = objects
        .entries
        .iter()
        .filter_map(|e| {
            AuthEnvelope::parse(e, bounds::AUTHORITY_BODY, bounds::AUTHORITY_BODY * 2, false)
                .ok()
                .map(|env| (env.digest, e))
        })
        .collect();
    // Each held entry's seq and `previous`, by digest.
    let links: BTreeMap<String, (u64, Option<String>)> = objects
        .entries
        .iter()
        .filter_map(|e| {
            let env = AuthEnvelope::parse(e, bounds::AUTHORITY_BODY, bounds::AUTHORITY_BODY * 2, false).ok()?;
            let seq = env.value.get("seq")?.as_u64()?;
            let prev = env.value.get("previous").and_then(Value::as_str).map(str::to_string);
            Some((env.digest, (seq, prev)))
        })
        .collect();
    let on_branch = |seq: u64, digest: &str| {
        usize::try_from(seq.saturating_sub(1))
            .ok()
            .and_then(|i| history.get(i))
            .is_some_and(|d| d == digest)
    };
    let mut from = 1u64;
    let mut exchange = false;
    if let Some((seq, digest, _)) = own_latest_head(objects, peer) {
        // The peer's entry, when held, gives the last shared seq by its `previous` links.
        let mut walked: Option<u64> = None;
        let mut at = digest.clone();
        for _ in 0..=64 {
            if let Some((s, prev)) = links.get(&at) {
                if on_branch(*s, &at) {
                    walked = Some(*s);
                    break;
                }
                match prev {
                    Some(p) => at = p.clone(),
                    None => break,
                }
            } else {
                break;
            }
        }
        if on_branch(seq, &digest) {
            from = seq + 1;
        } else if walked.is_some() || (seq as usize) <= history.len() {
            exchange = true;
            let shared = walked.unwrap_or_else(|| {
                objects
                    .heads
                    .iter()
                    .filter_map(|h| {
                        let raw = RawEnvelope::parse(h, bounds::HEAD_BODY, false).ok()?;
                        let a = raw.value.get("authority")?;
                        let (s, d) = (a["seq"].as_u64()?, a["digest"].as_str()?);
                        (raw.value.get("by")?.as_str()? == peer && s < seq && on_branch(s, d))
                            .then_some(s)
                    })
                    .max()
                    .unwrap_or(0)
            });
            from = (shared + 1).max(seq.saturating_sub(63)).max(1);
        } else {
            // A head beyond this home's history over an entry it does not hold: the peer is
            // ahead, on this branch or another; its entries come from the peer.
            return Ok(none);
        }
    }
    if from as usize > history.len() {
        return Ok(none);
    }
    let entries: Vec<String> = history
        .iter()
        .skip(from as usize - 1)
        .take(64)
        .filter_map(|d| by_digest.get(d).map(|b| b64(b)))
        .collect();
    let receipts = page_receipts(&entries, &objects.pending);
    Ok(json!({"from": from, "entries": entries, "receipts": receipts, "exchange": exchange}))
}

/// Whether a peer's answer to `POST {peer}/pending` with one object delivered it: a 200, or a
/// 422 whose result is a permanent refusal with a stated reason (a §8.5 failure of the object
/// itself, or `refused:late`). `unavailable`, `held`, `refused:early`, the admission caps
/// (which free up as objects are recorded), any other status and any result this home does not
/// know are transient: the object is offered again. Receipts in a 200 are returned for the
/// host to admit.
fn peer_answer(req: &Value) -> R<Value> {
    let status = u64_of(req, "status")?;
    let body = req
        .get("body")
        .and_then(Value::as_str)
        .map(|b| B64.decode(b).unwrap_or_default())
        .unwrap_or_default();
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if status == 200 {
        let receipts: Vec<Value> = v["receipts"].as_array().cloned().unwrap_or_default();
        return Ok(json!({"delivered": true, "receipts": receipts}));
    }
    if status != 422 {
        return Ok(json!({"delivered": false, "why": format!("status {status}")}));
    }
    let codes: Vec<String> = match &v {
        Value::Array(a) => a.iter().filter_map(|c| c.as_str().map(str::to_string)).collect(),
        Value::Object(o) => o
            .get("result")
            .and_then(Value::as_str)
            .map(|c| vec![c.to_string()])
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let permanent = |c: &str| {
        matches!(
            c,
            "malformed"
                | "badSignature"
                | "newerFormat"
                | "refused:late"
                | "refused:fork"
                | "refused:revoked"
                | "refused:expired"
                | "refused:outOfScope"
                | "refused:notGranted"
                | "refused:conflict"
        )
    };
    let delivered = !codes.is_empty() && codes.iter().all(|c| permanent(c));
    Ok(json!({"delivered": delivered, "why": codes.join(",")}))
}

// ---------------------------------------------------------------------------------------------
// Recording entries (§8.7): the determined `activate`, `vetoed` and `final`.

fn record_due(req: &Value) -> R<Value> {
    let kept = load(req)?;
    let now_ms = i64_of(req, "now")?;
    // Most calls find nothing due over the same inputs as the last one (a re-signed head
    // changes none of them): that answer is kept until the clock alone could change it.
    let due_key = cache::due_key(&kept, now_ms);
    if let Some(answer) = due_key.as_deref().and_then(|k| cache::due_answer(k, now_ms)) {
        return Ok(answer);
    }
    let mut l = (*kept).clone();
    let now = format_date(now_ms);
    let Some(mut h) = l.home.take() else {
        return Ok(json!({"entries": [], "store": [], "sign": []}));
    };
    let v = view(&h, now_ms)?;
    if v.stopped {
        return Ok(json!({"store": [], "sign": [],
            "result": "newerFormat", "note": "the home is stopped; update it", "settled": true}));
    }
    let objects = held(&h)?;
    let before = objects.clone();
    let mut note = Value::Null;
    let mut sign = Vec::new();
    let mut notify = Vec::new();
    let mut result = "ok".to_string();
    let mut recorded = 0usize;
    // Whether what is due at `now` could be determined: when it could not, the host signs no
    // head at `now` (§13.1: a home appends the recording entries that are due before it produces
    // a head; a head at `now` over a history missing one would leave the head over it unsignable
    // until the clock passes `now`, §13.3).
    let mut settled = true;
    // A veto can displace a provisional activation. Build that competing recording at the
    // activation's parent; appending it after the activation would hit replay's once-only
    // check. Admission still authenticates the veto against the home's latest state.
    for activation in v.state.activations().iter().filter(|a| !a.final_) {
        for veto in objects.pending.iter().filter_map(|b| {
            AuthEnvelope::parse(b, bounds::VETO_BODY, bounds::VETO_ENVELOPE, false).ok()
        }).filter(|e| e.value.get("protocol").and_then(Value::as_str) == Some("colophon/veto/5")
            && e.value.get("transition").and_then(Value::as_str) == Some(activation.transition.as_str())) {
            let prefix = Objects {
                entries: objects.entries.iter().filter(|e| entry_seq(e).is_ok_and(|s| s < activation.seq)).cloned().collect(),
                heads: Vec::new(),
                pending: objects.pending.clone(),
                libraries: objects.libraries.clone(),
            };
            let Ok(batch) = colophon_core::v05::write::authority::prepare_vetoed(&prefix, now_ms, &activation.transition, &veto.digest) else { continue };
            let Ok(done) = batch.finish(Vec::new()) else { continue };
            for (_, bytes) in done.entries {
                let a = admit(&h, &bytes, &now);
                if a.result.is_ok() {
                    h = a.state;
                    notify.extend(a.notices);
                    recorded += 1;
                }
            }
        }
    }
    let objects = held(&h)?;
    match Account::open_with_modules(
        objects.clone(),
        Vec::new(),
        None,
        Identity::Member(l.slot.home.clone()),
        now_ms,
        &colophon_core::domain::ModuleRegistry::default(),
    ) {
        Err(e) => {
            note = json!(e.to_string());
            settled = false;
        }
        Ok(mut account) => match account.record_due() {
            Err(e) => {
                note = json!(e.to_string());
                settled = false;
            }
            Ok(done) => {
                'all: for f in done {
                    for (_, bytes) in f.entries {
                        let a = admit(&h, &bytes, &now);
                        h = a.state;
                        sign.extend(signs(&a.receipts));
                        notify.extend(a.notices);
                        match a.result {
                            Ok(()) => recorded += 1,
                            Err(r) => {
                                result = r.code();
                                break 'all;
                            }
                        }
                    }
                }
            }
        },
    }
    // `wakeAt`: when this call recorded nothing and asks for nothing, the earliest clock reading
    // at which the same state could give something else (`VerifiedObjects::next_due_ms`, the
    // rules by which the clock alone makes an entry due). Until then, and while the state is
    // unchanged, the scheduler need not ask again. Null when no bound is given: ask next pass.
    let mut wake = Value::Null;
    if recorded == 0 && note.is_null() {
        let verified = VerifiedObjects::new(&objects, now_ms);
        note = waiting_over(&h, &objects, &verified, now_ms);
        if result == "ok" && sign.is_empty() && notify.is_empty() {
            wake = verified.next_due_ms().map_or(Value::Null, |t| json!(t.min(NEVER_MS)));
        }
    }
    // Nothing recorded and nothing refused: no admission ran that changed the state (only an
    // admitted entry or a refusal does), so the state is the one given and there is nothing new
    // to store. The answer carries no `state`: the host keeps the one it gave.
    if recorded == 0 && result == "ok" {
        let answer = json!({
            "store": [], "sign": sign, "notify": notify,
            "result": result, "note": note, "settled": settled, "wakeAt": wake,
        });
        if let (Some(key), Some(until)) = (due_key, wake.as_i64()) {
            if settled && note.is_null() && sign.is_empty() && notify.is_empty() && until > now_ms {
                cache::keep_due(key, now_ms, until, &answer);
            }
        }
        return Ok(answer);
    }
    let after = held(&h)?;
    l.home = Some(h);
    Ok(json!({
        "state": l.dump()?,
        "store": new_files(&before, &after, now_ms)?,
        "sign": sign,
        "notify": notify,
        "result": result,
        "note": note,
        "settled": settled,
        "wakeAt": wake,
    }))
}

/// A `wakeAt` that never comes: nothing waits on the clock. The largest time a JSON number
/// carries exactly in JavaScript (2^53 - 1 ms), so the host compares it like any other.
const NEVER_MS: i64 = 9_007_199_254_740_991;

/// [`waiting_over`], verifying the objects itself (for the tests).
#[cfg(test)]
fn waiting(h: &HomeState, objects: &Objects, now_ms: i64) -> Value {
    waiting_over(h, objects, &VerifiedObjects::new(objects, now_ms), now_ms)
}

/// Why nothing was recorded: what each held transition, veto and activation is waiting for.
///
/// Every entry is built over one verification of the held objects (`view` replays the home's
/// history once more for the provisional activations). A transition already recorded on the branch, and a veto of one, is not tried: nothing more
/// can be recorded of it, and `pending` keeps settled objects for ever, so trying them made
/// this note cost O(everything held × history) on every pass. At an unresolved fork there is
/// no verified head to say what is recorded, so every held object is tried as before.
/// `verified` is `objects` verified at `now_ms`, shared with the caller's other questions.
fn waiting_over(h: &HomeState, objects: &Objects, verified: &VerifiedObjects<'_>, now_ms: i64) -> Value {
    let settled = |transition: &str| verified.state().is_ok_and(|s| s.is_recorded(transition));
    let mut why: Vec<String> = objects
        .pending
        .iter()
        .filter_map(|p| {
            AuthEnvelope::parse(p, bounds::TRANSITION_ENVELOPE, bounds::TRANSITION_ENVELOPE, false)
                .ok()
        })
        .filter_map(|e| match e.value.get("protocol").and_then(Value::as_str) {
            Some("colophon/transition/5") if !settled(&e.digest) => {
                verified
                    .prepare_activate(&e.digest)
                    .err()
                    .map(|x| format!("activate {}: {x}", &e.digest[..8]))
            }
            Some("colophon/veto/5") => {
                let t = e
                    .value
                    .get("transition")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if settled(&t) {
                    return None;
                }
                verified
                    .prepare_vetoed(&t, &e.digest)
                    .err()
                    .map(|x| format!("vetoed {}: {x}", &e.digest[..8]))
            }
            _ => None,
        })
        .collect();
    if let Ok(v) = view(h, now_ms) {
        for a in v.state.activations().iter().filter(|a| !a.final_) {
            if let Err(e) = verified.prepare_final(a.seq) {
                why.push(format!("final {}: {e}", a.seq));
            }
        }
    }
    if why.is_empty() {
        Value::Null
    } else {
        json!(format!("waiting: {}", why.join("; ")))
    }
}

#[cfg(test)]
mod waiting_tests;
mod cache;
#[cfg(test)]
mod stream_tests;

// ---------------------------------------------------------------------------------------------
// Records, live values, blob chunks.

fn check_record(req: &Value) -> R<Value> {
    let l = load(req)?;
    let now_ms = i64_of(req, "now")?;
    let path = str_of(req, "path")?;
    let bytes = bytes_of(req, "bytes")?;
    let refuse = |code: &str| Ok(json!({"allowed": false, "code": code}));
    // A stopped home takes nothing (the checkpoint is read once, for this and for the held
    // entries). The kept view when there is one; a history the view refuses is read as before.
    let kept = match &l.home {
        Some(_) => cache::view_of(&l, now_ms).ok(),
        None => None,
    };
    let verified = match (&kept, l.home.as_ref()) {
        (None, Some(h)) => Some(h.verified_history(now_ms).map_err(|e| e.to_string())?),
        _ => None,
    };
    let stopped = match (&kept, &verified) {
        (Some(v), _) => v.stopped,
        (None, Some((_, v))) => v.is_stopped(),
        (None, None) => false,
    };
    if stopped {
        return refuse("unavailable");
    }
    let Some(kind) = paths::classify(path) else {
        return refuse("malformed");
    };
    match kind {
        Kind::Blob(name) => {
            if digest(&bytes) != name {
                return refuse("malformed");
            }
            Ok(json!({"allowed": true}))
        }
        Kind::Op { .. } | Kind::Live { .. } | Kind::History => {
            // Who may write is decided by a replay of the held entries from genesis, not by the
            // fold the checkpoint carries: that fold is local memory, which a verifier under other
            // rules (or one that kept an inconsistent copy) may have written. A kept state keeps
            // that replay's answer while it is settled (`cache::authority_of`).
            let ra = match (&kept, &verified) {
                (Some(v), _) => cache::authority_of(&l, v, now_ms)?,
                (None, Some((persisted, _))) => {
                    let objects = persisted.objects().cloned().unwrap_or_default();
                    Rc::new(
                        RecordAuthority::from_objects(&objects, now_ms)
                            .map_err(|e| e.to_string())?,
                    )
                }
                (None, None) => return Err("no home state".into()),
            };
            let Ok((header, env)) = OperationHeader::parse(&bytes) else {
                return refuse("malformed");
            };
            // A member of the verified history signed it, and the path says what the header says.
            let Some(m) = ra.member(&header.author) else {
                return refuse("notGranted");
            };
            if &header.account != ra.account() {
                return refuse("malformed");
            }
            let path_ok = match &kind {
                Kind::Live {
                    author,
                    namespace,
                    slot,
                } => {
                    header.live.as_ref().is_some_and(|s| &s.slot == slot)
                        && &header.author == author
                        && &header.namespace == namespace
                }
                Kind::History => {
                    header.live.is_some()
                        && path
                            == format!(
                                "history/{}/{}/{:012}-{}.json",
                                header.author, header.namespace, header.clock, header.id
                            )
                }
                _ => header.check_path(path).is_ok(),
            };
            if !path_ok {
                return refuse("malformed");
            }
            if OperationHeader::verify(&env, &m.request.signing).is_err() {
                return refuse("badSignature");
            }
            // The law at the record's own date, as whoever reads the record will judge it.
            let lawful = ra.law_on_record(&header);
            // In a 1.0 library later clocks are measured from this record whatever the law says of it
            // (`recordClocks` in `format.json`), so whoever may write there now hands it in, its writer
            // too (`access` judged who carries another's). `charged`: it counts toward the limits of what a home
            // takes in a day. `result`: what the law says of it all the same.
            if ra.state().is_v1() {
                let by = req.get("by").and_then(Value::as_str).unwrap_or_default();
                let (limited, id) = match by.split_once(':') {
                    Some(("member", id)) => (true, id),
                    Some(("controller", id)) => (!ra.keeps_the_library(id), id),
                    _ => return refuse("malformed"),
                };
                if matches!(kind, Kind::Op { .. }) {
                    let stores = id != header.author || ra.member_may_store(id, &header.namespace, now_ms);
                    if stores || matches!(lawful, Ok(true)) {
                        let mut answer = json!({"allowed": true, "author": header.author,
                            "charged": limited && !(ra.writer_may_now(&header, now_ms) && matches!(lawful, Ok(true)))});
                        match lawful {
                            Ok(true) => {}
                            Ok(false) => answer["result"] = json!("refused:notGranted"),
                            Err(f) => (answer["result"], answer["why"]) = (json!(f.code()), json!(f.detail())),
                        }
                        return Ok(answer);
                    }
                }
            }
            match lawful {
                Ok(true) => Ok(json!({"allowed": true})),
                Ok(false) => refuse("notGranted"),
                Err(f) => Ok(json!({"allowed": false, "code": f.code(), "why": f.detail()})),
            }
        }
        // History, heads and pending objects arrive by their own endpoints.
        _ => refuse("malformed"),
    }
}

// ---------------------------------------------------------------------------------------------
// Everything the home holds, for the host to serve and to reconcile its files with its state.

fn objects(req: &Value) -> R<Value> {
    let l = load(req)?;
    let now_ms = req.get("now").and_then(Value::as_i64).unwrap_or(i64::MAX / 2);
    Ok(json!({"files": file_list(files_of(&files_before(&l)?, now_ms)?)}))
}

// ---------------------------------------------------------------------------------------------
// Provisioning: the home's own member request (§9.1) for a new account, which the account uses
// to appoint this home. The relay calls this twice: first without `signature`, to get the body
// it signs with the home key (`sign`), then with the signature, to get the verified envelope.
// The same inputs give the same body both times; no state is involved. With `request` instead,
// it checks a stored request: a well-formed member request whose signature verifies under
// `signing` (this home's key) and that names exactly `account` and `endpoint`.

fn member_request(req: &Value) -> R<Value> {
    use colophon_core::v05::write::calls::{finish_request, prepare_request, RequestSpec};
    let account = AccountId::parse(str_of(req, "account")?).map_err(|e| e.to_string())?;
    let signing = bytes_of(req, "signing")?;
    let endpoint = str_of(req, "endpoint")?.to_string();
    if req.get("request").is_some() {
        let raw = bytes_of(req, "request")?;
        let parsed = colophon_core::v05::members::Request::parse(&raw, false)
            .map_err(|e| e.to_string())?;
        parsed.unknown.check().map_err(|e| e.to_string())?;
        if parsed.account.as_str() != account.as_str() {
            return Err("the request names another account".into());
        }
        if parsed.signing != signing {
            return Err("the request is not this home's".into());
        }
        if parsed.endpoints.as_deref() != Some(std::slice::from_ref(&endpoint)) {
            return Err("the request names another endpoint".into());
        }
        return Ok(json!({"verified": true}));
    }
    let agreement = bytes_of(req, "agreement")?;
    // A few seconds before the home's clock, so a device whose clock is a little behind does
    // not read the request as created in its future.
    let created = format_date(i64_of(req, "now")?.saturating_sub(5_000));
    let prepared = prepare_request(&RequestSpec {
        account: &account,
        signing: &signing,
        agreement: &agreement,
        label: "Home",
        kind: "server",
        terms: json!({"serves": ["home"]}),
        created: &created,
        custody: None,
        operator: None,
        endpoints: Some(vec![endpoint]),
    })
    .map_err(|e| e.to_string())?;
    let Some(signature) = req.get("signature").filter(|s| !s.is_null()) else {
        let step = prepared.step();
        return Ok(json!({"sign": {"body": b64(step.body()), "signer": step.signer()}}));
    };
    let sig = SignatureResult {
        signature: B64
            .decode(signature.as_str().ok_or("signature is not a string")?)
            .map_err(|e| format!("signature: {e}"))?,
        assertion: None,
    };
    let envelope = finish_request(&prepared, &sig).map_err(|e| e.to_string())?;
    Ok(json!({"request": b64(&envelope)}))
}

// ---------------------------------------------------------------------------------------------
// Provisioning by a grant from the operator's keyring (operator behaviour of the reference home,
// not protocol). A request to the door carries a call (§12.2) by a member of the operator
// account, one of this home's own slots; this op judges it over that slot's verified history
// with the core's `verify_call` (§12.3) and the replay row the host looked up (§12.4). It adds no
// rule: the bounds a grant carries are its terms (services audience and purpose, expiry, depth,
// conditions on `args`), judged by the core.

/// The purpose a provisioning call names: the reference home's own, not the spec's
/// `colophon.` prefix. The door's audience is unique to it, so no app purpose collides.
const PROVISION_PURPOSE: &str = "home.provision";
/// The window a grant's `perHour` counts its verified calls in (a rolling hour).
const PROVISION_HOUR_MS: i64 = 3_600_000;

/// `{"query":"audience","audience"}`: whether a configured audience is a §10.1 audience
/// (`{"valid"}`), for the host's start-up check. `{"query":"members","state"}`: the operator
/// slot's members as its verified history names them (`{"members":[{"id","label","revoked",
/// "expires"}]}`), for the operator's listing. Otherwise the decision for one request:
///
/// In: `state` (the operator slot), `call` (base64 envelope), `body` (base64: the request body,
/// already checked by the host to be exactly `{"account","base","slot"}`), `operator` (the
/// operator account ID), `audience`, `now`, `existing` (the replay row for the call's key, or
/// null), `signerRows` (the principal's rows, `{"key","at"}`), `replayRows` (the table's size),
/// `perHour` (the grant's budget of verified calls in a rolling hour).
///
/// Order, as §12.3 orders it: parse (`malformed`); possession (`badSignature`); then the cheap
/// refusals before any history work: the account (`refused:outOfScope`), the audience
/// (`refused:audience`), the purpose and `args` equal to the body (`refused:outOfScope`), a
/// controller as signer (`refused:outOfScope`), the member's `perHour` calls already in the last
/// hour of its durable rows (`429 refused:overQuota` with `retryAfter`), this home's own member as
/// signer (`refused:outOfScope`); then, with a verified
/// history (else `unavailable`), the full `verify_call` with no home endpoints and no controller
/// purposes. A refusal is `{"allowed":false,"status":403|503,"result"}`; the principal over its
/// share of the table `429 refused:window`. Allowed: the member, the acting key's ID and the
/// reservation, which the host writes durably before any effect. Nothing is reserved for a
/// refused call.
fn provision_access(req: &Value) -> R<Value> {
    match req.get("query").and_then(Value::as_str) {
        Some("audience") => {
            let a = str_of(req, "audience")?;
            return Ok(json!({"valid": colophon_core::v05::terms::valid_audience(a)}));
        }
        Some("members") => return provision_members(req),
        Some(other) => return Err(format!("unknown query {other}")),
        None => {}
    }
    let refuse = |code: String| Ok(json!({"allowed": false, "status": 403, "result": code}));
    let unavailable = || Ok(json!({"allowed": false, "status": 503, "result": "unavailable"}));
    let call_bytes = bytes_of(req, "call")?;
    let parsed = match ParsedCall::parse(&call_bytes) {
        Ok(c) => c,
        Err(f) => return refuse(f.code()),
    };
    let call = parsed.call();
    if let Err(f) = call.verify_possession() {
        return refuse(f.code());
    }
    if call.account != str_of(req, "operator")? {
        return refuse("refused:outOfScope".into());
    }
    let audience = str_of(req, "audience")?.to_string();
    if call.audience != audience {
        return refuse("refused:audience".into());
    }
    if call.purpose != PROVISION_PURPOSE {
        return refuse("refused:outOfScope".into());
    }
    let body: Value = match serde_json::from_slice(&bytes_of(req, "body")?) {
        Ok(v) => v,
        Err(_) => return refuse("malformed".into()),
    };
    let same = match (canonical(&call.args), canonical(&body)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if !same {
        return refuse("refused:outOfScope".into());
    }
    // A controller's key is for authority; delegation is a member grant, revocable alone.
    let CallSigner::Member(member) = &call.signer else {
        return refuse("refused:outOfScope".into());
    };
    let member = member.clone();
    // The grant's hourly budget (`perHour` verified calls, counted from the principal's durable
    // rows), before any history work: a call over it costs no history verification.
    let now_ms = i64_of(req, "now")?;
    let per_hour = usize::try_from(u64_of(req, "perHour")?).unwrap_or(usize::MAX);
    let mut recent: Vec<i64> = req
        .get("signerRows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|row| row["at"].as_i64())
        .filter(|at| *at <= now_ms && now_ms - at < PROVISION_HOUR_MS)
        .collect();
    if recent.len() >= per_hour {
        recent.sort_unstable();
        let wait_ms = recent
            .get(recent.len() - per_hour)
            .map_or(PROVISION_HOUR_MS, |at| at + PROVISION_HOUR_MS - now_ms);
        let retry_after = ((wait_ms + 999) / 1000).max(1);
        let over = json!({"allowed": false, "status": 429, "result": "refused:overQuota",
                          "retryAfter": retry_after});
        return Ok(over);
    }
    // No operator slot set up on this home (the host passes no state): nothing to verify over.
    if req.get("state").is_none_or(Value::is_null) && req.get("stateRef").is_none() {
        return unavailable();
    }
    let l = load(req)?;
    // This home serves the account as its home; it provisions nothing for itself.
    if member == l.slot.home {
        return refuse("refused:outOfScope".into());
    }
    if l.slot.account != str_of(req, "operator")? {
        return Err("the operator slot serves another account".into());
    }
    let Some(_) = l.home.as_ref() else {
        return unavailable();
    };
    let v = match cache::view_of(&l, now_ms) {
        Ok(v) => v,
        Err(_) => return unavailable(),
    };
    if v.stopped {
        return unavailable();
    }
    let objects = v.held();
    let verdict = v.held_verdict(&objects, now_ms);
    let Ok(account_view) = AccountView::from_history_verifier(&verdict, &objects, now_ms) else {
        return unavailable();
    };
    let existing = req.get("existing").filter(|e| !e.is_null()).map(|e| {
        (
            e["at"].as_i64().unwrap_or(0),
            e["digest"].as_str().unwrap_or_default().to_string(),
        )
    });
    let mut store = OneRow { existing };
    let audiences = [audience];
    let origins = BTreeMap::new();
    let cfg = CallConfig {
        now_ms,
        audiences: &audiences,
        call_origins: &origins,
        controller_purposes: &[],
        home_endpoints: &[],
    };
    let vc = match verify_call_parsed(parsed, &account_view, &cfg, &mut store) {
        Ok(vc) => vc,
        Err(f) if f.code() == "unavailable" => return unavailable(),
        Err(f) => return refuse(f.code()),
    };
    // The principal's share of the provisioning table, as for a slot's calls (§12.4).
    let signer = signer_text(&vc.call.signer);
    let mut live = 0usize;
    let mut oldest: Option<i64> = None;
    let mut drop = Vec::new();
    for row in req
        .get("signerRows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let at = row["at"].as_i64().unwrap_or(i64::MIN);
        if retained(at, now_ms) {
            live += 1;
            oldest = Some(oldest.map_or(at, |o| o.min(at)));
        } else {
            drop.push(row["key"].clone());
        }
    }
    let capacity = req
        .get("replayRows")
        .and_then(Value::as_u64)
        .map_or(DEFAULT_REPLAY_ROWS, |n| n as usize);
    let principals = v.state.replay_principal_count(now_ms);
    let share = (capacity / principals.max(1)).max(MIN_SHARE);
    if live >= share {
        let wait_ms = oldest.map_or(60_000, |o| (o + RETENTION_MS + 1 - now_ms).max(1_000));
        return Ok(json!({"allowed": false, "status": 429, "result": "refused:window",
                         "retryAfter": (wait_ms + 999) / 1000, "drop": drop}));
    }
    Ok(json!({
        "allowed": true, "member": member, "key": key_id(&vc.call.key), "drop": drop,
        "reserve": {"key": key_text(&vc.replay_key), "signer": signer, "at": now_ms,
                    "digest": vc.call.digest},
    }))
}

/// The operator slot's members, for the listing: ID, label, whether revoked, expiry (ms).
fn provision_members(req: &Value) -> R<Value> {
    let l = load(req)?;
    let now_ms = i64_of(req, "now")?;
    let Some(_) = l.home.as_ref() else {
        return Ok(json!({"members": []}));
    };
    let v = cache::view_of(&l, now_ms)?;
    let members: Vec<Value> = v
        .state
        .members()
        .iter()
        .map(|m| {
            json!({"id": m.request.member_id(), "label": m.request.label,
                   "revoked": !v.state.member_granted_at(&m.request.member_id(), false, now_ms), "expires": m.expires_ms})
        })
        .collect();
    Ok(json!({"members": members}))
}

// ---------------------------------------------------------------------------------------------
// The inbox of join requests and the meeting place (`colophon_core::v05::inbox`). The host keeps
// each as an opaque string beside the slot's state (`inbox`) or once per home (`meetings`), and
// stores the new value an answer carries before it answers. `access` has already judged who may
// list and decline; these ops add no rule of their own.

fn inbox_refused(r: &InboxRefusal) -> Value {
    let mut v = json!({"allowed": false, "status": r.status(), "result": r.code()});
    if let InboxRefusal::TooMany { retry_after_ms } = r {
        v["retryAfter"] = json!((retry_after_ms + 999) / 1000);
    }
    if let InboxRefusal::NotARequest(detail) | InboxRefusal::Malformed(detail) = r {
        v["error"] = json!(detail);
    }
    v
}

/// `{"action": "post"|"status"|"list"|"decline", "inbox", "now", …}`: `post` takes `body` (the
/// envelope, base64) for the slot's library and `caller` (the address the request counts against); `status` and `decline` take `id` (a member ID);
/// `list` returns the waiting requests and drops the requests of devices let in since (it
/// needs the slot's `state`). An answer that changed the inbox carries `inbox`.
fn inbox_op(req: &Value) -> R<Value> {
    let now = i64_of(req, "now")?;
    let mut held = Inbox::parse(req.get("inbox").and_then(Value::as_str)).map_err(|e| format!("{e:?}"))?;
    let mut changed = held.prune(now);
    let mut out = match str_of(req, "action")? {
        "post" => {
            let l = load(req)?;
            if l.home.is_none() {
                return answer(404);
            }
            let body = bytes_of(req, "body")?;
            match held.post(&l.slot.account, &body, str_of(req, "caller")?, now) {
                Ok(posted) => {
                    changed |= posted != Posted::Same;
                    let id = colophon_core::v05::members::Request::parse(&body, false)
                        .map(|r| r.member_id())
                        .map_err(|e| e.to_string())?;
                    changed |= held.said(&id, reads_of(req));
                    let entry = held.entry(&id, now).ok_or("the request was not kept")?;
                    json!({"allowed": true, "created": posted == Posted::New, "id": id, "status": entry.status()})
                }
                Err(r) => return Ok(inbox_refused(&r)),
            }
        }
        "status" => match held.entry(str_of(req, "id")?, now) {
            Some(e) => json!({"allowed": true, "status": e.status()}),
            None => return answer(404),
        },
        "decline" => match held.decline(str_of(req, "id")?, now) {
            Ok(e) => {
                changed = true;
                json!({"allowed": true, "status": e.status()})
            }
            Err(r) => return Ok(inbox_refused(&r)),
        },
        "list" => {
            let l = load(req)?;
            if let Some(v) = l.home.as_ref().map(|_| cache::view_of(&l, now)).transpose()? {
                changed |= held.forget(|e| inbox::is_let_in(&v.state, &e.id, now));
            }
            let requests: Vec<Value> = held
                .waiting(now)
                .map(|e| json!({"id": e.id, "request": e.request, "askedMs": e.asked_ms,
                                "postedMs": e.posted_ms, "endsMs": e.ends_ms, "reads": e.reads}))
                .collect();
            json!({"allowed": true, "requests": requests})
        }
        other => return Err(format!("inbox: unknown action {other}")),
    };
    if changed {
        out["inbox"] = json!(held.to_json());
    }
    Ok(out)
}

/// What a caller's `readers::HEADER` (`reads`) says it reads; none without one that reads.
fn reads_of(req: &Value) -> Option<u32> {
    let says = readers::parse_header(req.get("reads").and_then(Value::as_str)?).0;
    (says > 0).then_some(says)
}

/// `{"readers", "reader", "head"}`: the rows the host keeps, a call's own row and the head it was
/// judged at (both from `access`). Answers the rows after it, `{"readers"}`.
fn note_reader(req: &Value) -> R<Value> {
    let rows = |k: &str| req.get(k).cloned().unwrap_or_default();
    let mut kept: Vec<readers::Row> = serde_json::from_value(rows("readers")).unwrap_or_default();
    let row = serde_json::from_value(rows("reader")).map_err(|e| e.to_string())?;
    readers::note(&mut kept, row, u64_of(req, "head")?);
    Ok(json!({"readers": kept}))
}

/// `{"action": "open"|"read"|"answer"|"deliver"|"close", "meetings", "now", "id", …}`: `open`
/// takes `label` and `caller` (as for [`inbox_op`]); `answer` takes `account`, `home` and `from`; `deliver` takes `body` (a request
/// envelope, base64). An answer that changed the meeting place carries `meetings`.
fn meeting_op(req: &Value) -> R<Value> {
    let now = i64_of(req, "now")?;
    let mut held = Meetings::parse(req.get("meetings").and_then(Value::as_str)).map_err(|e| format!("{e:?}"))?;
    let mut changed = held.prune(now);
    let id = str_of(req, "id")?;
    if !inbox::is_meeting_id(id) {
        return answer(404);
    }
    let action = str_of(req, "action")?;
    let result = match action {
        "open" => held.open(id, str_of(req, "label")?, str_of(req, "caller")?, now).map(|m| m.view()),
        "read" => held.get(id, now).map(|m| m.view()).ok_or(InboxRefusal::NotFound),
        "answer" => held
            .answer(id, str_of(req, "account")?, str_of(req, "home")?, str_of(req, "from")?, now)
            .map(|m| m.view()),
        "deliver" => {
            let body = bytes_of(req, "body")?;
            match held.deliver(id, &body, now) {
                Ok(_) => {
                    held.said(id, reads_of(req));
                    held.get(id, now).map(|m| m.view()).ok_or(InboxRefusal::NotFound)
                }
                Err(e) => Err(e),
            }
        }
        "close" => {
            held.close(id);
            Ok(Value::Null)
        }
        other => return Err(format!("meeting: unknown action {other}")),
    };
    let mut out = match result {
        Ok(view) => {
            changed |= action != "read";
            json!({"allowed": true, "meeting": view})
        }
        Err(r) => inbox_refused(&r),
    };
    if changed {
        out["meetings"] = json!(held.to_json());
    }
    Ok(out)
}

