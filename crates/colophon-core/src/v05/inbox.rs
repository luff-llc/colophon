//! A home's inbox of devices and apps asking to join its library, and the short-code meeting place a new
//! device uses before it knows which library it asks for.
//!
//! Neither is protocol state. A device's request to join (a `colophon/request/5` envelope, signed
//! by the asking key, §9.1) used to travel only as a QR code or copied text. A home may also keep
//! it, so the library's devices see it appear and a "no" reaches the asking device. An app's
//! request is kept the same way (a browser asks as an app); an agent's or a server's is not:
//!
//! - **The inbox** (one per library slot): `POST {base}/requests` with the request's envelope
//!   (open: the envelope proves itself), `GET {base}/requests/<member ID>` for the asking device
//!   (open: only `waiting` or `declined` and dates), and, for the library's own keys only,
//!   `GET {base}/requests` (the waiting requests) and `POST {base}/requests/<member ID>/decline`.
//!   Those two carry a `colophon.home.read` call ([`super::calls::home_purposes`]); the inbox
//!   writes nothing in the library, and allowing a request stays an ordinary grant.
//! - **The meeting place** (one per home): a device that has no address yet shows a short code
//!   and opens a meeting under its hash; a device of the library types the code, answers with
//!   the library's address, and the new device then posts its signed request there and to the
//!   library's inbox.
//!
//! Everything here is pure: the host passes the stored value and the clock, and stores what an
//! operation returns. The inbox holds no secret: requests are public keys, a label the device
//! chose, the access it asks for and dates. Every entry ends with its request
//! ([`super::members::JOIN_REQUEST_LIFETIME_MS`] after `created`), declined or not, and the
//! store is capped in entries and bytes, and each caller in how often it posts.
//!
//! Anyone may post a request or open a meeting, so the host names each caller (its network
//! address), and room is shared between callers: when a store is full, a caller with less in it
//! than another takes the place of that one's oldest. One caller never keeps the others out.
use super::descriptor::Role;
use super::encoding::{decode_base64, encode_base64, is_lower_hex};
use super::history::{Claim, Principal, State};
use super::members::{MemberKind, Request};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The most requests an inbox keeps at once (waiting and declined, until each ends).
pub const INBOX_ENTRIES: usize = 32;
/// The largest request envelope an inbox or a meeting takes, in bytes.
pub const INBOX_REQUEST_BYTES: usize = 16 * 1024;
/// New requests an inbox takes from one caller in any hour; a repeat of one it holds is not
/// counted.
pub const INBOX_POSTS_PER_HOUR: usize = 30;
/// How long a full inbox keeps a request before one of a caller with as many may take its place.
pub const INBOX_KEPT_MS: i64 = 10 * 60 * 1000;
/// The most recent posts and openings remembered to count each caller's.
const REMEMBERED: usize = 1024;
/// How far in the home's future a request's `created` may be (a device whose clock runs ahead).
pub const INBOX_CLOCK_SKEW_MS: i64 = 10 * 60 * 1000;
const HOUR_MS: i64 = 60 * 60 * 1000;
const INBOX_VERSION: u32 = 1;

/// What is kept of a caller: enough to tell two apart, not its address.
fn caller_mark(caller: &str) -> String {
    let mut mark = super::encoding::digest(format!("colophon/caller/1\n{caller}").as_bytes());
    mark.truncate(16);
    mark
}

/// Whom a caller counts with when there is no room left: an IPv6 one, which a host names by its
/// /64, with its whole /48, and an IPv4 one with its /24. One customer can hold all of either.
fn crowd_mark(caller: &str) -> String {
    let crowd = match caller.strip_suffix("::/64") {
        Some(net) => net.rsplit_once(':'),
        None => caller.parse::<std::net::Ipv4Addr>().ok().and_then(|_| caller.rsplit_once('.')),
    };
    caller_mark(crowd.map_or(caller, |(net, _)| net))
}

/// One post or opening, to count a caller's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Taken {
    caller: String,
    at: i64,
}

/// How long until `caller` may take another (`None`: now), at `most` in `within_ms`.
fn wait_of(taken: &[Taken], caller: &str, most: usize, within_ms: i64, now_ms: i64) -> Option<i64> {
    let mine: Vec<i64> = taken.iter().filter(|t| t.caller == caller).map(|t| t.at).collect();
    let oldest = mine.iter().copied().min()?;
    (mine.len() >= most).then(|| (oldest + within_ms - now_ms).max(1_000))
}

fn remember(taken: &mut Vec<Taken>, caller: &str, now_ms: i64) {
    if taken.len() >= REMEMBERED {
        taken.remove(0);
    }
    taken.push(Taken {
        caller: caller.into(),
        at: now_ms,
    });
}

/// Which of the held things (each with its caller and when it came) makes room for one more of
/// `caller`'s: the oldest of the caller with the most, if that one still has as many as `caller`
/// after it. Between equals only one that came at or before `kept_until` goes.
fn makes_room<'a>(
    held: impl Iterator<Item = (&'a str, i64)>,
    caller: &str,
    kept_until: i64,
) -> Option<usize> {
    let held: Vec<(&str, i64)> = held.collect();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (by, _) in &held {
        *counts.entry(by).or_default() += 1;
    }
    let most = counts.values().copied().max()?;
    let mine = counts.get(caller).copied().unwrap_or(0);
    let (oldest, (_, at)) = held
        .iter()
        .enumerate()
        .filter(|(_, (by, _))| counts.get(by) == Some(&most))
        .min_by_key(|(_, (_, at))| *at)?;
    let more = most > mine.saturating_add(1);
    (more || *at <= kept_until).then_some(oldest)
}

/// Why the inbox or the meeting place refused. `status` is the HTTP status a host answers with,
/// `code` a stable word for programs; neither is for a person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboxRefusal {
    /// The body is larger than [`INBOX_REQUEST_BYTES`].
    TooLarge,
    /// Not a signed request to join (shape, signature, unknown content).
    NotARequest(String),
    /// A request to join another library than this one.
    OtherLibrary,
    /// An agent's or server's request: those are let in from their own line, not here. (Older
    /// homes answer it to an app's request as well.)
    NotADevice,
    /// The request's end has passed: the device asks again with a new one.
    Ended,
    /// The request says it was made later than the home's clock allows.
    FromTheFuture,
    /// The same device's request already held is newer than this one.
    Stale,
    /// The inbox holds [`INBOX_ENTRIES`] requests, or the meeting place is full.
    Full,
    /// Too many new requests this hour; try again after `retry_after_ms`.
    TooMany {
        /// Milliseconds until a post would be taken again.
        retry_after_ms: i64,
    },
    /// No such request or meeting (or it ended).
    NotFound,
    /// The meeting was answered already, or its code is taken.
    Taken,
    /// The meeting has no answer yet, or answers another library.
    NotAnswered,
    /// What was sent is not well formed.
    Malformed(String),
    /// The caller is not one of the library's keys or devices.
    NotAllowed,
}

impl InboxRefusal {
    /// The HTTP status a host answers with.
    pub fn status(&self) -> u16 {
        match self {
            Self::TooLarge => 413,
            Self::NotARequest(_) | Self::Malformed(_) => 400,
            Self::OtherLibrary | Self::NotADevice | Self::NotAllowed => 403,
            Self::Ended | Self::Stale | Self::Taken | Self::NotAnswered | Self::FromTheFuture => {
                409
            }
            Self::Full => 507,
            Self::TooMany { .. } => 429,
            Self::NotFound => 404,
        }
    }
    /// A stable word for programs.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "tooLarge",
            Self::NotARequest(_) => "notARequest",
            Self::OtherLibrary => "otherLibrary",
            Self::NotADevice => "notADevice",
            Self::Ended => "ended",
            Self::FromTheFuture => "fromTheFuture",
            Self::Stale => "stale",
            Self::Full => "full",
            Self::TooMany { .. } => "tooMany",
            Self::NotFound => "notFound",
            Self::Taken => "taken",
            Self::NotAnswered => "notAnswered",
            Self::Malformed(_) => "malformed",
            Self::NotAllowed => "notAllowed",
        }
    }
}

/// A request to join, checked as the inbox and the meeting place take it: a well-formed,
/// self-signed `colophon/request/5` for `account`, from a device or an app, made no later than the home's
/// clock allows and not yet ended.
pub fn check_join_request(account: &str, raw: &[u8], now_ms: i64) -> Result<Request, InboxRefusal> {
    if raw.len() > INBOX_REQUEST_BYTES {
        return Err(InboxRefusal::TooLarge);
    }
    let request =
        Request::parse(raw, false).map_err(|e| InboxRefusal::NotARequest(e.to_string()))?;
    request
        .unknown
        .check()
        .map_err(|e| InboxRefusal::NotARequest(e.to_string()))?;
    if request.account.as_str() != account {
        return Err(InboxRefusal::OtherLibrary);
    }
    let ends_ms = request.inbox_ends_ms().ok_or(InboxRefusal::NotADevice)?;
    if request.created_ms > now_ms.saturating_add(INBOX_CLOCK_SKEW_MS) {
        return Err(InboxRefusal::FromTheFuture);
    }
    if now_ms >= ends_ms {
        return Err(InboxRefusal::Ended);
    }
    Ok(request)
}

/// One request an inbox holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxEntry {
    /// The asking device's or app's member ID (its key ID).
    pub id: String,
    /// The request envelope, standard base64.
    pub request: String,
    /// The request's own `created`.
    pub asked_ms: i64,
    /// When the home first took it.
    pub posted_ms: i64,
    /// When it ends: `created` + the request lifetime. The entry goes then.
    pub ends_ms: i64,
    /// When one of the library's keys or devices answered "Don't Allow".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declined_ms: Option<i64>,
    /// What the app that posted it said it reads ([`super::readers::HEADER`]). The app's own
    /// word beside its signed request, to warn the person who lets it in and for nothing else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reads: Option<u32>,
    /// Whom its caller counts with ([`crowd_mark`]).
    #[serde(default)]
    crowd: String,
}

impl InboxEntry {
    /// The request envelope's bytes.
    pub fn request_bytes(&self) -> Vec<u8> {
        decode_base64(&self.request, INBOX_REQUEST_BYTES).unwrap_or_default()
    }
    /// What the asking device reads about its own request: `waiting` or `declined`, and dates.
    /// No label, terms or key: those are the library's to see.
    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({
            "state": if self.declined_ms.is_some() { "declined" } else { "waiting" },
            "askedMs": self.asked_ms,
            "endsMs": self.ends_ms,
            "declinedMs": self.declined_ms,
        })
    }
}

/// What a post did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posted {
    /// A request the inbox did not hold.
    New,
    /// The same bytes again: nothing changed (a "Don't Allow" stays).
    Same,
    /// The same device's newer request (Ask Again): it takes the old one's place, unanswered.
    Replaced,
}

/// One library's inbox, as a home stores it (JSON).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inbox {
    v: u32,
    entries: Vec<InboxEntry>,
    /// Each new request taken this hour.
    #[serde(default)]
    taken: Vec<Taken>,
}

impl Inbox {
    /// An inbox from what the host stored (`None`: an empty inbox).
    pub fn parse(stored: Option<&str>) -> Result<Self, InboxRefusal> {
        let Some(text) = stored.filter(|t| !t.is_empty()) else {
            return Ok(Self {
                v: INBOX_VERSION,
                ..Self::default()
            });
        };
        let inbox: Self = serde_json::from_str(text)
            .map_err(|e| InboxRefusal::Malformed(format!("inbox: {e}")))?;
        if inbox.v != INBOX_VERSION {
            return Err(InboxRefusal::Malformed(format!(
                "unknown inbox version {}",
                inbox.v
            )));
        }
        Ok(inbox)
    }
    /// The value to store.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
    /// Drop the requests that ended and the posts older than an hour. True when anything went.
    pub fn prune(&mut self, now_ms: i64) -> bool {
        let before = (self.entries.len(), self.taken.len());
        self.entries.retain(|e| e.ends_ms > now_ms);
        self.taken
            .retain(|t| t.at > now_ms.saturating_sub(HOUR_MS) && t.at <= now_ms);
        before != (self.entries.len(), self.taken.len())
    }
    /// Every request held, waiting or declined, oldest first.
    pub fn entries(&self) -> &[InboxEntry] {
        &self.entries
    }
    /// The requests still waiting for an answer at `now_ms`, oldest first.
    pub fn waiting(&self, now_ms: i64) -> impl Iterator<Item = &InboxEntry> {
        self.entries
            .iter()
            .filter(move |e| e.ends_ms > now_ms && e.declined_ms.is_none())
    }
    /// The asking device's request, while it has not ended.
    pub fn entry(&self, id: &str, now_ms: i64) -> Option<&InboxEntry> {
        self.entries
            .iter()
            .find(|e| e.id == id && e.ends_ms > now_ms)
    }

    /// Take a device's or an app's request to join `account` (the slot's library), posted by `caller` (its
    /// network address, as the host counts requests by). See [`check_join_request`].
    pub fn post(
        &mut self,
        account: &str,
        raw: &[u8],
        caller: &str,
        now_ms: i64,
    ) -> Result<Posted, InboxRefusal> {
        let request = check_join_request(account, raw, now_ms)?;
        self.prune(now_ms);
        let id = request.member_id();
        let encoded = encode_base64(raw);
        let ends_ms = request.inbox_ends_ms().unwrap_or(now_ms);
        let crowd = crowd_mark(caller);
        let caller = caller_mark(caller);
        let mut entry = InboxEntry {
            id: id.clone(),
            request: encoded,
            asked_ms: request.created_ms,
            posted_ms: now_ms,
            ends_ms,
            declined_ms: None,
            reads: None,
            crowd: crowd.clone(),
        };
        let held = self.entries.iter().position(|e| e.id == id);
        if let Some(i) = held {
            let old = &self.entries[i];
            if old.request == entry.request {
                return Ok(Posted::Same);
            }
            // Only a newer request of the same key replaces one: an old one sent again can never
            // take back a "Don't Allow".
            if request.created_ms <= old.asked_ms {
                return Err(InboxRefusal::Stale);
            }
            // Asking again keeps its place, and does not make it younger than the others.
            entry.posted_ms = old.posted_ms;
        }
        if let Some(retry_after_ms) =
            wait_of(&self.taken, &caller, INBOX_POSTS_PER_HOUR, HOUR_MS, now_ms)
        {
            return Err(InboxRefusal::TooMany { retry_after_ms });
        }
        if held.is_none() && self.entries.len() >= INBOX_ENTRIES {
            let came = self.entries.iter().map(|e| (e.crowd.as_str(), e.posted_ms));
            let gone = makes_room(came, &crowd, now_ms.saturating_sub(INBOX_KEPT_MS))
                .ok_or(InboxRefusal::Full)?;
            self.entries.remove(gone);
        }
        remember(&mut self.taken, &caller, now_ms);
        match held {
            Some(i) => {
                self.entries[i] = entry;
                Ok(Posted::Replaced)
            }
            None => {
                self.entries.push(entry);
                Ok(Posted::New)
            }
        }
    }

    /// What the app that posts the request of `id` says it reads. True when that is new.
    pub fn said(&mut self, id: &str, reads: Option<u32>) -> bool {
        let entry = self.entries.iter_mut().find(|e| e.id == id);
        entry.is_some_and(|e| std::mem::replace(&mut e.reads, reads) != reads)
    }

    /// "Don't Allow": the request stays until its end, so the asking device reads when it was
    /// declined. Declining again changes nothing.
    pub fn decline(&mut self, id: &str, now_ms: i64) -> Result<&InboxEntry, InboxRefusal> {
        self.prune(now_ms);
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(InboxRefusal::NotFound)?;
        if entry.declined_ms.is_none() {
            entry.declined_ms = Some(now_ms);
        }
        Ok(entry)
    }

    /// Forget the requests of devices that were let in (current members now), or that are no
    /// longer wanted. True when anything went.
    pub fn forget(&mut self, gone: impl Fn(&InboxEntry) -> bool) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| !gone(e));
        before != self.entries.len()
    }
}

/// Whether `signer` (`controller:<id>` or `member:<id>`, as a verified call names it) may list
/// the inbox and decline what it holds: a current key of the library that lets devices in (a
/// controller holding `approve` or `control`), or a current device of the library. An app or an
/// agent let in to read or write is neither.
pub fn may_answer_requests(state: &State, signer: &str, now_ms: i64) -> bool {
    let Some((kind, id)) = signer.split_once(':') else {
        return false;
    };
    match kind {
        "controller" => matches!(
            state.current_principal(
                id,
                Claim::Controller {
                    roles: &[Role::Approve, Role::Control],
                    suspended_ok: false
                },
                now_ms,
            ),
            Ok(Principal::Controller(_))
        ),
        "member" => matches!(
            state.current_principal(id, Claim::Member, now_ms),
            Ok(Principal::Member(m)) if matches!(m.request.kind, MemberKind::Device)
        ),
        _ => false,
    }
}

/// Whether `id` is a current member of the library (a device that was let in): its request
/// has nothing left to wait for.
pub fn is_let_in(state: &State, id: &str, now_ms: i64) -> bool {
    matches!(
        state.current_principal(id, Claim::Member, now_ms),
        Ok(Principal::Member(_))
    )
}

// ---------------------------------------------------------------------------------------------
// The meeting place.

/// How long a short code stays open.
pub const MEETING_LIFETIME_MS: i64 = 10 * 60 * 1000;
/// The most meetings a home keeps open at once.
pub const MEETINGS: usize = 1024;
/// Meetings one caller opens in any minute.
pub const MEETINGS_PER_MINUTE: usize = 20;
/// How long a full meeting place keeps a meeting before one of a caller with as many may take its
/// place.
pub const MEETING_KEPT_MS: i64 = 3 * 60 * 1000;
const MINUTE_MS: i64 = 60 * 1000;
const MEETING_VERSION: u32 = 1;
const MAX_LABEL: usize = 200;

/// Whether `id` names a meeting: the 64 lowercase hex of SHA-256 over
/// `colophon/meeting/1\n` and the code, so a home never stores a code itself.
pub fn is_meeting_id(id: &str) -> bool {
    is_lower_hex(id, 64)
}

/// The meeting ID of a short code as a person types it: letters and digits only, upper-cased,
/// `O` read as `0` and `I`/`L` as `1` (Crockford's base32); separators ignored. `None` for
/// fewer than 8 or more than 16 code characters.
pub fn meeting_id(code: &str) -> Option<String> {
    let mut clean = String::new();
    for c in code.chars() {
        let c = c.to_ascii_uppercase();
        let c = match c {
            'O' => '0',
            'I' | 'L' => '1',
            '-' | ' ' => continue,
            c if c.is_ascii_digit() || (c.is_ascii_uppercase() && c != 'U') => c,
            _ => return None,
        };
        clean.push(c);
    }
    if !(8..=16).contains(&clean.len()) {
        return None;
    }
    Some(super::encoding::digest(
        format!("colophon/meeting/1\n{clean}").as_bytes(),
    ))
}

/// The answer a device of the library gives: the library's address and its own name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeetingAnswer {
    /// The library ID.
    pub account: String,
    /// The library's place at its home (`https://…`).
    pub home: String,
    /// What the answering device calls itself ("Mike's iPad").
    pub from: String,
    /// When it answered.
    pub at_ms: i64,
}

/// One open meeting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Meeting {
    /// What the new device calls itself.
    pub label: String,
    /// When it opened.
    pub opened_ms: i64,
    /// When it closes.
    pub ends_ms: i64,
    /// The library's answer, once one came.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<MeetingAnswer>,
    /// The new device's request for the answered library, standard base64, once sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    /// What the app that sent it said it reads, as [`InboxEntry::reads`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reads: Option<u32>,
    /// Whom its caller counts with ([`crowd_mark`]).
    #[serde(default)]
    crowd: String,
}

impl Meeting {
    /// What a reader of the meeting sees.
    pub fn view(&self) -> serde_json::Value {
        serde_json::json!({
            "label": self.label, "openedMs": self.opened_ms, "endsMs": self.ends_ms,
            "answer": self.answer, "request": self.request, "reads": self.reads,
        })
    }
}

/// A home's meeting place, as it stores it (JSON).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meetings {
    v: u32,
    meetings: BTreeMap<String, Meeting>,
    #[serde(default)]
    taken: Vec<Taken>,
}

impl Meetings {
    /// The meeting place from what the host stored (`None`: empty).
    pub fn parse(stored: Option<&str>) -> Result<Self, InboxRefusal> {
        let Some(text) = stored.filter(|t| !t.is_empty()) else {
            return Ok(Self {
                v: MEETING_VERSION,
                ..Self::default()
            });
        };
        let m: Self = serde_json::from_str(text)
            .map_err(|e| InboxRefusal::Malformed(format!("meetings: {e}")))?;
        if m.v != MEETING_VERSION {
            return Err(InboxRefusal::Malformed(format!(
                "unknown meetings version {}",
                m.v
            )));
        }
        Ok(m)
    }
    /// The value to store.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
    /// Close the meetings that ended. True when anything went.
    pub fn prune(&mut self, now_ms: i64) -> bool {
        let before = (self.meetings.len(), self.taken.len());
        self.meetings.retain(|_, m| m.ends_ms > now_ms);
        self.taken
            .retain(|t| t.at > now_ms.saturating_sub(MINUTE_MS) && t.at <= now_ms);
        before != (self.meetings.len(), self.taken.len())
    }
    /// An open meeting.
    pub fn get(&self, id: &str, now_ms: i64) -> Option<&Meeting> {
        self.meetings.get(id).filter(|m| m.ends_ms > now_ms)
    }
    /// A new device opens a meeting under its code's ID; `caller` as for [`Inbox::post`].
    pub fn open(
        &mut self,
        id: &str,
        label: &str,
        caller: &str,
        now_ms: i64,
    ) -> Result<&Meeting, InboxRefusal> {
        if !is_meeting_id(id) {
            return Err(InboxRefusal::Malformed("not a meeting ID".into()));
        }
        let label = label.trim();
        if label.is_empty() || label.len() > MAX_LABEL || label.chars().any(char::is_control) {
            return Err(InboxRefusal::Malformed(
                "the label is 1–200 bytes of text".into(),
            ));
        }
        self.prune(now_ms);
        if self.meetings.contains_key(id) {
            return Err(InboxRefusal::Taken);
        }
        let crowd = crowd_mark(caller);
        let caller = caller_mark(caller);
        if let Some(retry_after_ms) =
            wait_of(&self.taken, &caller, MEETINGS_PER_MINUTE, MINUTE_MS, now_ms)
        {
            return Err(InboxRefusal::TooMany { retry_after_ms });
        }
        if self.meetings.len() >= MEETINGS {
            let came = self.meetings.values().map(|m| (m.crowd.as_str(), m.opened_ms));
            let gone = makes_room(came, &crowd, now_ms.saturating_sub(MEETING_KEPT_MS))
                .and_then(|i| self.meetings.keys().nth(i).cloned())
                .ok_or(InboxRefusal::Full)?;
            self.meetings.remove(&gone);
        }
        remember(&mut self.taken, &caller, now_ms);
        let meeting = Meeting {
            label: label.to_string(),
            opened_ms: now_ms,
            ends_ms: now_ms.saturating_add(MEETING_LIFETIME_MS),
            answer: None,
            request: None,
            reads: None,
            crowd,
        };
        Ok(self.meetings.entry(id.to_string()).or_insert(meeting))
    }
    /// A device of the library answers with the library's address. The first answer is the
    /// only one.
    pub fn answer(
        &mut self,
        id: &str,
        account: &str,
        home: &str,
        from: &str,
        now_ms: i64,
    ) -> Result<&Meeting, InboxRefusal> {
        if !is_lower_hex(account, 64) {
            return Err(InboxRefusal::Malformed("not a library ID".into()));
        }
        if !super::terms::valid_address(home) {
            return Err(InboxRefusal::Malformed(
                "the home is the https:// address of a home".into(),
            ));
        }
        let from = from.trim();
        if from.is_empty() || from.len() > MAX_LABEL || from.chars().any(char::is_control) {
            return Err(InboxRefusal::Malformed(
                "the name is 1–200 bytes of text".into(),
            ));
        }
        self.prune(now_ms);
        let meeting = self.meetings.get_mut(id).ok_or(InboxRefusal::NotFound)?;
        if meeting.answer.is_some() {
            return Err(InboxRefusal::Taken);
        }
        meeting.answer = Some(MeetingAnswer {
            account: account.to_string(),
            home: home.to_string(),
            from: from.to_string(),
            at_ms: now_ms,
        });
        Ok(meeting)
    }
    /// The new device sends its signed request for the answered library, once (the same bytes
    /// again change nothing).
    pub fn deliver(&mut self, id: &str, raw: &[u8], now_ms: i64) -> Result<&Meeting, InboxRefusal> {
        self.prune(now_ms);
        let meeting = self.meetings.get_mut(id).ok_or(InboxRefusal::NotFound)?;
        let account = meeting
            .answer
            .as_ref()
            .ok_or(InboxRefusal::NotAnswered)?
            .account
            .clone();
        check_join_request(&account, raw, now_ms).map_err(|e| match e {
            InboxRefusal::OtherLibrary => InboxRefusal::NotAnswered,
            e => e,
        })?;
        let encoded = encode_base64(raw);
        match &meeting.request {
            Some(held) if held == &encoded => {}
            Some(_) => return Err(InboxRefusal::Taken),
            None => meeting.request = Some(encoded),
        }
        Ok(meeting)
    }
    /// What the app that delivers the request says it reads.
    pub fn said(&mut self, id: &str, reads: Option<u32>) {
        if let Some(m) = self.meetings.get_mut(id) {
            m.reads = reads;
        }
    }
    /// The new device stops asking: its meeting closes. Closing one that is gone is fine.
    pub fn close(&mut self, id: &str) {
        self.meetings.remove(id);
    }
}

#[cfg(test)]
mod tests;
