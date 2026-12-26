//! A sans-IO WebSocket client (RFC 6455) for the home stream (`docs/colophon-0.6-stream.md`), so
//! the protocol is written once and a platform supplies only its sockets, TLS and threads
//! (`docs/hosts-06.md` §7.3).
//!
//! The host owns the TCP connection, TLS, its threads and the clock. It makes a [`WsClient`] for a
//! [`WsTarget`] with 32 bytes from its CSPRNG and the time; connects (TLS on the platform's own
//! stack); then feeds the machine what happened ([`WsClient::connected`], [`WsClient::received`]
//! with any chunk of bytes, [`WsClient::eof`], [`WsClient::written`],
//! [`WsClient::write_failed`], [`WsClient::tick`]) and what the application asks
//! ([`WsClient::send_text`], [`WsClient::close`]). Each call returns ordered [`WsEffect`]s: bytes
//! to write (each with an id), the upgrade's outcome, whole text messages, the end of the
//! connection, each send's single outcome, and when to drop the socket. [`WsClient::deadline`]
//! is when the host must call `tick` next.
//!
//! Every rule is here: the upgrade request and the strict reading of its answer (a refusal's
//! status, headers and capped body are handed back); masking every client frame; the strict frame
//! reader (reserved bits, opcodes, masking, control frames, shortest lengths, fragmentation,
//! UTF-8 across fragments, the message bound with close 1009); the close handshake with codes; and
//! every time limit as a deadline: the upgrade, idle, a write the peer does not take, a close
//! handshake, and the time one fragmented message may take. Nothing allocates more than a bound
//! set from [`WsConfig`]; nothing panics; no error or effect carries the URL, a ticket or a key.
use sha2::{Digest, Sha256};

/// The GUID of RFC 6455 §1.3.
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Per-read budget for control frames and empty unfragmented messages: a bound on the work one
/// read can cause.
const MAX_LIGHT_FRAMES_PER_READ: usize = 256;
/// The most empty fragments one message may have. Counted on the message, across reads, so the
/// verdict does not depend on how the peer's bytes were split.
const MAX_EMPTY_FRAGMENTS: usize = 256;
/// The largest control-frame payload (§5.5).
const MAX_CONTROL: usize = 125;
/// The longest line of a response head, its whole size, and its most header lines.
const MAX_LINE: usize = 8 * 1024;
const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
/// Write ids the machine gives its own frames (the request, pongs, closes) start here; sends
/// count up from 1. The host treats every id alike.
const CONTROL_IDS: u64 = 1 << 62;

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// The host's choices. `Default` gives the stream's values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsConfig {
    /// The largest message either way, in bytes (the stream's 20,480).
    pub max_message: usize,
    /// A refused upgrade's body is kept up to this many bytes (else it is handed back empty).
    pub max_refusal_body: usize,
    /// From [`WsClient::new`] until the upgrade is answered: resolving, connecting, TLS and the
    /// upgrade (the platform's name lookup has no timeout of its own; this one covers it).
    pub upgrade_ms: i64,
    /// An open connection that receives nothing for this long ends.
    pub idle_ms: i64,
    /// A write the host has not completed this long after it was handed out ends the connection
    /// (a half-open socket whose window stays full).
    pub write_ms: i64,
    /// How long a close handshake waits for the server before the socket is dropped.
    pub close_ms: i64,
    /// How long one fragmented message may take from its first fragment to its last (a server
    /// cannot hold one open by sending a byte at a time inside the idle timeout).
    pub message_ms: i64,
    /// The most writes handed out and not yet completed; a send past it is refused.
    pub max_pending_writes: usize,
}
impl Default for WsConfig {
    fn default() -> Self {
        Self {
            max_message: 20_480,
            max_refusal_body: 8 * 1024,
            upgrade_ms: 60_000,
            idle_ms: 120_000,
            write_ms: 30_000,
            close_ms: 5_000,
            message_ms: 30_000,
            max_pending_writes: 256,
        }
    }
}

/// Where a `ws`/`wss` URL points. [`WsTarget::parse`] refuses anything else; whether a plain `ws`
/// target may be connected to at all is the host's decision (a release host connects only to
/// `secure` ones).
#[derive(Clone, PartialEq, Eq)]
pub struct WsTarget {
    /// `wss` (true) or `ws`.
    pub secure: bool,
    /// The host as the URL names it, without brackets for an IPv6 literal.
    pub host: String,
    /// The port (the scheme's own when the URL names none).
    pub port: u16,
    /// The `Host` header: the host, and the port when it is not the scheme's own.
    pub host_header: String,
    /// The request target: path and query, exactly as in the URL.
    pub request_target: String,
}

/// Why a URL is not a WebSocket target. Names the rule, never the URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsUrlError(pub &'static str);

impl std::fmt::Debug for WsTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsTarget")
            .field("secure", &self.secure)
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl WsTarget {
    /// Parses `url` (`ws` or `wss`, a host, an optional port, a path and query; no user
    /// information, no fragment, only printable ASCII).
    pub fn parse(url: &str) -> Result<Self, WsUrlError> {
        if url.len() > 8 * 1024 || !url.bytes().all(|b| (0x21..0x7f).contains(&b)) {
            return Err(WsUrlError(
                "the URL holds characters a request line cannot carry",
            ));
        }
        let (secure, rest) = if let Some(r) = strip_prefix_ci(url, "wss://") {
            (true, r)
        } else if let Some(r) = strip_prefix_ci(url, "ws://") {
            (false, r)
        } else {
            return Err(WsUrlError("only ws and wss URLs are WebSocket targets"));
        };
        if rest.contains('#') {
            return Err(WsUrlError("the URL has a fragment"));
        }
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(split);
        if authority.contains('@') {
            return Err(WsUrlError("the URL has user information"));
        }
        let (host, port_text) = if let Some(after) = authority.strip_prefix('[') {
            let end = after
                .find(']')
                .ok_or(WsUrlError("the URL's IPv6 host is not closed"))?;
            let h = &after[..end];
            let p = &after[end + 1..];
            if !h
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
                || h.is_empty()
            {
                return Err(WsUrlError("the URL's IPv6 host is malformed"));
            }
            match p.strip_prefix(':') {
                Some(port) => (h, Some(port)),
                None if p.is_empty() => (h, None),
                None => return Err(WsUrlError("the URL's authority is malformed")),
            }
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        if host.is_empty() || host.len() > 253 {
            return Err(WsUrlError("the URL has no host"));
        }
        if !authority.starts_with('[')
            && !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(WsUrlError("the URL's host is not a host name or address"));
        }
        let default = if secure { 443 } else { 80 };
        let port = match port_text {
            None => default,
            Some(p) => {
                if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(WsUrlError("the URL's port is malformed"));
                }
                match p.parse::<u32>() {
                    Ok(v) if (1..=65_535).contains(&v) => v as u16,
                    _ => return Err(WsUrlError("the URL's port is out of range")),
                }
            }
        };
        let request_target = if tail.is_empty() {
            "/".to_string()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_string()
        };
        let bracketed = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let host_header = if port == default {
            bracketed
        } else {
            format!("{bracketed}:{port}")
        };
        Ok(Self {
            secure,
            host: host.to_ascii_lowercase(),
            port,
            host_header,
            request_target,
        })
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    {
        s.get(prefix.len()..)
    } else {
        None
    }
}

/// Why a connection ended without a close from the server. Carries no data from the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsFailure {
    /// The answer to the upgrade was not a valid WebSocket upgrade.
    Handshake(&'static str),
    /// The server broke the protocol; the client closed with this code.
    Protocol(u16, &'static str),
    /// The upgrade did not complete within [`WsConfig::upgrade_ms`].
    UpgradeTimeout,
    /// Nothing arrived for [`WsConfig::idle_ms`].
    Idle,
    /// A write was not completed within [`WsConfig::write_ms`].
    WriteTimeout,
    /// A fragmented message took longer than [`WsConfig::message_ms`] (closed with 1008).
    MessageTimeout,
    /// The host reported a failed write, or the connection ended without a close frame.
    Transport,
}
impl WsFailure {
    /// A short description (no data from the wire).
    pub fn describe(&self) -> String {
        match self {
            Self::Handshake(w) => format!("the upgrade failed: {w}"),
            Self::Protocol(c, w) => format!("the server broke the protocol ({c}): {w}"),
            Self::UpgradeTimeout => "the upgrade timed out".into(),
            Self::Idle => "the connection was idle too long".into(),
            Self::WriteTimeout => "a write was not taken in time".into(),
            Self::MessageTimeout => "a message took too long to arrive".into(),
            Self::Transport => "the connection failed".into(),
        }
    }
}

/// A refused upgrade: what the server answered instead of 101.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsRefusal {
    /// The HTTP status.
    pub status: u16,
    /// The headers, in order, names as sent.
    pub headers: Vec<(String, String)>,
    /// Up to [`WsConfig::max_refusal_body`] bytes; empty when larger, malformed or cut off.
    pub body: Vec<u8>,
}

/// What the host must do, or tell its listeners, in order.
#[derive(Clone, PartialEq, Eq)]
pub enum WsEffect {
    /// Write `bytes` to the connection, after every earlier `Write`, then report `written(id)`
    /// or `write_failed(id)`.
    Write {
        /// Names the write in `written` and `write_failed`.
        id: u64,
        /// The bytes, a whole frame or the upgrade request.
        bytes: Vec<u8>,
    },
    /// The upgrade succeeded.
    Opened,
    /// One whole text message.
    Message(String),
    /// The upgrade was refused.
    Refused(WsRefusal),
    /// The connection ended: the server's close code (`None`: it gave none, or there was no close
    /// frame) and, when it did not end by a close from the server, why.
    Ended {
        /// The server's close code, if it closed with one.
        code: Option<u16>,
        /// Why, when the server did not end it with a close frame.
        failure: Option<WsFailure>,
    },
    /// The one outcome of the send `id` (from [`WsClient::send_text`]): written to the connection
    /// or not (the connection ended first, or the write failed or timed out).
    Sent {
        /// The send's id.
        id: u64,
        /// Whether it was written to the connection.
        ok: bool,
    },
    /// Drop the connection now. Nothing more is to be written.
    CloseSocket,
}

impl std::fmt::Debug for WsEffect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Write { id, bytes } => f
                .debug_struct("Write")
                .field("id", id)
                .field("len", &bytes.len())
                .finish(),
            Self::Opened => f.write_str("Opened"),
            Self::Message(text) => f.debug_struct("Message").field("len", &text.len()).finish(),
            Self::Refused(r) => f
                .debug_struct("Refused")
                .field("status", &r.status)
                .finish(),
            Self::Ended { code, failure } => f
                .debug_struct("Ended")
                .field("code", code)
                .field("failure", failure)
                .finish(),
            Self::Sent { id, ok } => f
                .debug_struct("Sent")
                .field("id", id)
                .field("ok", ok)
                .finish(),
            Self::CloseSocket => f.write_str("CloseSocket"),
        }
    }
}

/// Why [`WsClient::send_text`] did not take a message (nothing was queued; it is loss).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsSendError {
    /// The connection is not open, or a close is under way.
    NotOpen,
    /// The message is larger than [`WsConfig::max_message`].
    TooLarge,
    /// [`WsConfig::max_pending_writes`] writes are outstanding.
    QueueFull,
}

/// Response headers as read: names as sent, values trimmed.
type Headers = Vec<(String, String)>;
/// A whole frame out of the reader: opcode, FIN, payload.
type Frame = (u8, bool, Vec<u8>);
/// A protocol violation: the close code and what was wrong.
type Violation = (u16, &'static str);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// The host is connecting; nothing written yet.
    Connecting,
    /// The request is out; reading the answer's head.
    Upgrading,
    /// Reading a refusal's body.
    RefusalBody,
    Open,
    /// A close frame of ours is out (the caller's close, a violation, or the answer to the
    /// server's); waiting for the server's close or the end, at most `close_ms`.
    Closing,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyMode {
    Length(usize),
    Chunked,
    ToEnd,
}

/// A write handed out and not yet completed.
struct Pending {
    id: u64,
    at: i64,
    /// A send's id is reported in `Sent`; the machine's own frames are not.
    send: bool,
    close: bool,
    pong: bool,
}

/// Why a header was not added to the upgrade request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsHeaderError(pub &'static str);

/// One client connection's protocol state. Not `Debug`: it holds the masking seed.
pub struct WsClient {
    config: WsConfig,
    phase: Phase,
    seed: [u8; 32],
    /// The masking keys still unused from the last block (`counter` numbers the blocks).
    masks: Vec<[u8; 4]>,
    counter: u64,
    accept: String,
    request: Vec<u8>,
    started: i64,
    /// The head of the answer, then (while reading a refusal) its body bytes.
    head: Vec<u8>,
    refusal: Option<(u16, Headers, BodyMode)>,
    /// Frame bytes received and not yet parsed.
    rx: Vec<u8>,
    /// The text message being assembled from fragments, and when its first fragment arrived.
    message: Option<(Vec<u8>, i64)>,
    last_rx: i64,
    pending: Vec<Pending>,
    next_send: u64,
    next_control: u64,
    /// A pong is out; a later ping's payload waits here (only the latest is answered).
    pong_waiting: Option<Vec<u8>>,
    close_sent: bool,
    close_at: i64,
    /// The server sent its close (ours is the answer), or we are closing after its violation:
    /// the socket is dropped as soon as our close frame is written.
    peer_closed: bool,
    failing: bool,
    /// Empty frames of the message being assembled.
    empty_fragments: usize,
    /// How far the head's line rules were checked, and the length of its current line.
    head_scanned: usize,
    head_line: usize,
    /// Whether the end was reported (or suppressed by the caller's close).
    reported: bool,
    /// The caller closed: no more reports, only send outcomes.
    quiet: bool,
}

impl WsClient {
    /// A client for `target`, opened at `now_ms`, with 32 bytes from the host's CSPRNG (the
    /// upgrade key and every masking key are derived from them: SHA-256 of the seed, a label and
    /// a counter).
    pub fn new(target: &WsTarget, seed: [u8; 32], now_ms: i64, config: WsConfig) -> Self {
        let key = {
            let mut h = Sha256::new();
            h.update(seed);
            h.update(b"colophon websocket key");
            let d = h.finalize();
            base64_encode(&d[..16])
        };
        let accept = base64_encode(&sha1(&[key.as_bytes(), GUID].concat()));
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            target.request_target, target.host_header, key
        )
        .into_bytes();
        Self {
            config,
            phase: Phase::Connecting,
            seed,
            masks: Vec::new(),
            counter: 0,
            accept,
            request,
            started: now_ms,
            head: Vec::new(),
            refusal: None,
            rx: Vec::new(),
            message: None,
            last_rx: now_ms,
            pending: Vec::new(),
            next_send: 1,
            next_control: CONTROL_IDS,
            pong_waiting: None,
            close_sent: false,
            close_at: 0,
            peer_closed: false,
            failing: false,
            empty_fragments: 0,
            head_scanned: 0,
            head_line: 0,
            reported: false,
            quiet: false,
        }
    }

    /// Adds a header to the upgrade request, before the host connects (the relay's device
    /// connection needs its `Authorization` and device headers). The name is an HTTP token and
    /// not one this machine writes itself (`Host`, `Upgrade`, `Connection`, `Sec-WebSocket-*`);
    /// the value has no control characters. Refused once the request is out.
    pub fn add_header(&mut self, name: &str, value: &str) -> Result<(), WsHeaderError> {
        if self.phase != Phase::Connecting {
            return Err(WsHeaderError("headers are added before the host connects"));
        }
        let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        if name.is_empty() || name.len() > 64 || !name.bytes().all(token) {
            return Err(WsHeaderError("a header name is an HTTP token"));
        }
        let lower = name.to_ascii_lowercase();
        if [
            "host",
            "upgrade",
            "connection",
            "content-length",
            "transfer-encoding",
        ]
        .contains(&lower.as_str())
            || lower.starts_with("sec-websocket-")
        {
            return Err(WsHeaderError(
                "the WebSocket client writes that header itself",
            ));
        }
        if value.len() > 4096 || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(WsHeaderError("a header value has no control characters"));
        }
        if self.request.len() + name.len() + value.len() > 16 * 1024 {
            return Err(WsHeaderError("the upgrade request is too large"));
        }
        // The request ends with the blank line: insert before it.
        let end = self.request.len() - 2;
        let line = format!(
            "{name}: {}\r\n",
            value.trim_matches(|c| c == ' ' || c == '\t')
        );
        self.request.splice(end..end, line.into_bytes());
        Ok(())
    }

    /// Whether the connection is open for sending.
    pub fn is_open(&self) -> bool {
        self.phase == Phase::Open
    }
    /// Whether the machine is finished (the socket is to be, or was, dropped).
    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// When the host must call [`WsClient::tick`] next (monotonic ms), if ever.
    pub fn deadline(&self) -> Option<i64> {
        let mut d: Option<i64> = None;
        let mut at = |t: i64| d = Some(d.map_or(t, |x| x.min(t)));
        match self.phase {
            Phase::Connecting | Phase::Upgrading | Phase::RefusalBody => {
                at(self.started.saturating_add(self.config.upgrade_ms))
            }
            Phase::Open => {
                at(self.last_rx.saturating_add(self.config.idle_ms));
                if let Some((_, t)) = &self.message {
                    at(t.saturating_add(self.config.message_ms));
                }
            }
            Phase::Closing => at(self.close_at.saturating_add(self.config.close_ms)),
            Phase::Done => {}
        }
        if self.phase != Phase::Done {
            if let Some(p) = self.pending.first() {
                at(p.at.saturating_add(self.config.write_ms));
            }
        }
        d
    }

    /// The host connected (TCP, and TLS for `wss`): the upgrade request is written.
    pub fn connected(&mut self, now_ms: i64) -> Vec<WsEffect> {
        let mut out = Vec::new();
        if self.phase != Phase::Connecting {
            return out;
        }
        self.phase = Phase::Upgrading;
        let bytes = std::mem::take(&mut self.request);
        self.write_control(bytes, now_ms, false, false, &mut out);
        out
    }

    /// Bytes arrived, any number, split anywhere.
    pub fn received(&mut self, bytes: &[u8], now_ms: i64) -> Vec<WsEffect> {
        let mut out = Vec::new();
        self.last_rx = now_ms;
        match self.phase {
            Phase::Upgrading => self.read_head(bytes, now_ms, &mut out),
            Phase::RefusalBody => self.read_body(bytes, false, &mut out),
            Phase::Closing if self.failing => {
                // After a violation nothing the server sends is read: it is discarded until the
                // connection ends or the close deadline passes.
            }
            Phase::Open | Phase::Closing => {
                // Whole frames are taken out at once, so what stays unparsed is less than one
                // frame (at most `max_message` + 14 bytes) plus the host's chunk.
                self.rx.extend_from_slice(bytes);
                self.read_frames(now_ms, &mut out);
            }
            Phase::Connecting | Phase::Done => {}
        }
        out
    }

    /// The connection ended from the other side (end of stream, or a read error).
    pub fn eof(&mut self, _now_ms: i64) -> Vec<WsEffect> {
        let mut out = Vec::new();
        match self.phase {
            Phase::RefusalBody => self.read_body(&[], true, &mut out),
            Phase::Done => {}
            Phase::Closing => self.finish(None, None, &mut out),
            _ => self.finish(None, Some(WsFailure::Transport), &mut out),
        }
        out
    }

    /// The write `id` was written whole to the connection.
    pub fn written(&mut self, id: u64, now_ms: i64) -> Vec<WsEffect> {
        let mut out = Vec::new();
        let Some(i) = self.pending.iter().position(|p| p.id == id) else {
            return out;
        };
        let p = self.pending.remove(i);
        if p.send {
            out.push(WsEffect::Sent { id, ok: true });
        }
        if p.pong {
            if let Some(payload) = self.pong_waiting.take() {
                if self.phase == Phase::Open {
                    let frame = self.frame(OP_PONG, &payload);
                    self.write_control(frame, now_ms, false, true, &mut out);
                }
            }
        }
        if p.close && self.phase == Phase::Closing && self.peer_closed {
            // Our answer to the server's close is out: nothing more is expected; drop the socket.
            // After the caller's close, or ours after a violation, the server's answer or the end of
            // the connection is awaited (at most `close_ms`): dropping a socket with unread data
            // would reset it and could lose the close frame just written.
            self.finish(None, None, &mut out);
        }
        out
    }

    /// The write `id` failed (in part or whole): the connection is over.
    pub fn write_failed(&mut self, id: u64, _now_ms: i64) -> Vec<WsEffect> {
        let mut out = Vec::new();
        if !self.pending.iter().any(|p| p.id == id) || self.phase == Phase::Done {
            return out;
        }
        self.finish(None, Some(WsFailure::Transport), &mut out);
        out
    }

    /// The time passed: enforces every deadline that fell due.
    pub fn tick(&mut self, now_ms: i64) -> Vec<WsEffect> {
        let mut out = Vec::new();
        if self.phase == Phase::Done {
            return out;
        }
        let write_due = self
            .pending
            .first()
            .map(|p| p.at.saturating_add(self.config.write_ms));
        if write_due.is_some_and(|d| now_ms >= d) {
            self.finish(None, Some(WsFailure::WriteTimeout), &mut out);
            return out;
        }
        let message_due = self
            .message
            .as_ref()
            .map(|(_, t)| t.saturating_add(self.config.message_ms));
        match self.phase {
            Phase::Connecting | Phase::Upgrading
                if now_ms >= self.started.saturating_add(self.config.upgrade_ms) =>
            {
                self.finish(None, Some(WsFailure::UpgradeTimeout), &mut out);
            }
            Phase::RefusalBody if now_ms >= self.started.saturating_add(self.config.upgrade_ms) => {
                // The status and headers stand; the body did not arrive in time.
                if let Some((status, headers, _)) = self.refusal.take() {
                    self.refused(
                        WsRefusal {
                            status,
                            headers,
                            body: Vec::new(),
                        },
                        &mut out,
                    );
                }
            }
            Phase::Open => {
                if message_due.is_some_and(|d| now_ms >= d) {
                    self.fail(1008, WsFailure::MessageTimeout, now_ms, &mut out);
                    return out;
                }
                if now_ms >= self.last_rx.saturating_add(self.config.idle_ms) {
                    self.finish(None, Some(WsFailure::Idle), &mut out);
                }
            }
            Phase::Closing if now_ms >= self.close_at.saturating_add(self.config.close_ms) => {
                self.finish(None, None, &mut out);
            }
            _ => {}
        }
        out
    }

    /// Sends one text message: returns its id and the `Write` to perform. Its outcome comes later
    /// as exactly one [`WsEffect::Sent`].
    pub fn send_text(
        &mut self,
        text: &str,
        now_ms: i64,
    ) -> Result<(u64, Vec<WsEffect>), WsSendError> {
        if self.phase != Phase::Open || self.close_sent {
            return Err(WsSendError::NotOpen);
        }
        if text.len() > self.config.max_message {
            return Err(WsSendError::TooLarge);
        }
        if self.pending.len() >= self.config.max_pending_writes {
            return Err(WsSendError::QueueFull);
        }
        let id = self.next_send;
        self.next_send = self.next_send.saturating_add(1);
        let bytes = self.frame(OP_TEXT, text.as_bytes());
        self.pending.push(Pending {
            id,
            at: now_ms,
            send: true,
            close: false,
            pong: false,
        });
        Ok((id, vec![WsEffect::Write { id, bytes }]))
    }

    /// The application closes with `code` (one a client may not send is sent as 1000). Nothing is
    /// reported afterwards except the outcomes of earlier sends; the socket is dropped when the
    /// server answers or after [`WsConfig::close_ms`].
    pub fn close(&mut self, code: u16, now_ms: i64) -> Vec<WsEffect> {
        let mut out = Vec::new();
        self.quiet = true;
        self.reported = true;
        match self.phase {
            Phase::Open => {
                let c = if is_valid_close_code(code) {
                    code
                } else {
                    1000
                };
                self.send_close(Some(c), now_ms, &mut out);
            }
            Phase::Closing | Phase::Done => {}
            _ => self.finish(None, None, &mut out),
        }
        out
    }

    // MARK: The upgrade

    fn read_head(&mut self, bytes: &[u8], now_ms: i64, out: &mut Vec<WsEffect>) {
        let before = self.head.len();
        self.head.extend_from_slice(bytes);
        // The end of the head: the first CRLF CRLF, searched from just before the new bytes.
        let from = before.saturating_sub(3);
        let end = self.head[from..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| from + p + 4);
        let limit = end.unwrap_or(self.head.len()).min(self.head.len());
        if let Err(w) = self.scan_lines(limit) {
            self.finish(None, Some(WsFailure::Handshake(w)), out);
            return;
        }
        let Some(end) = end else {
            if self.head.len() > MAX_HEAD {
                self.finish(
                    None,
                    Some(WsFailure::Handshake("the response head is too long")),
                    out,
                );
            }
            return;
        };
        if end > MAX_HEAD {
            self.finish(
                None,
                Some(WsFailure::Handshake("the response head is too long")),
                out,
            );
            return;
        }
        let rest = self.head.split_off(end);
        let head = std::mem::take(&mut self.head);
        let parsed = match parse_head(&head[..head.len() - 2]) {
            Ok(p) => p,
            Err(w) => {
                self.finish(None, Some(WsFailure::Handshake(w)), out);
                return;
            }
        };
        let (version, status, headers) = parsed;
        if status == 101 {
            if let Err(w) = self.check_upgrade(version, &headers) {
                self.finish(None, Some(WsFailure::Handshake(w)), out);
                return;
            }
            self.phase = Phase::Open;
            self.last_rx = now_ms;
            out.push(WsEffect::Opened);
            if !rest.is_empty() {
                self.rx.extend_from_slice(&rest);
                self.read_frames(now_ms, out);
            }
            return;
        }
        if (100..200).contains(&status) {
            self.finish(
                None,
                Some(WsFailure::Handshake("an interim answer to the upgrade")),
                out,
            );
            return;
        }
        let mode = body_mode(status, &headers, self.config.max_refusal_body);
        match mode {
            None => self.refused(
                WsRefusal {
                    status,
                    headers,
                    body: Vec::new(),
                },
                out,
            ),
            Some(mode) => {
                self.refusal = Some((status, headers, mode));
                self.phase = Phase::RefusalBody;
                self.read_body(&rest, false, out);
            }
        }
    }

    /// The line rules of a response head, checked incrementally up to `upto`: every line ends in
    /// CRLF (no bare CR or LF), holds no NUL, and is at most [`MAX_LINE`] bytes. A CR at the end
    /// of what has arrived is checked when the next byte does.
    fn scan_lines(&mut self, upto: usize) -> Result<(), &'static str> {
        let mut i = self.head_scanned;
        while i < upto {
            match self.head[i] {
                b'\r' => match self.head.get(i + 1) {
                    Some(b'\n') => {}
                    Some(_) => return Err("a response line does not end in CRLF"),
                    None => break,
                },
                b'\n' => {
                    if i == 0 || self.head[i - 1] != b'\r' {
                        return Err("a response line does not end in CRLF");
                    }
                    self.head_line = 0;
                    i += 1;
                    continue;
                }
                0 => return Err("a response line holds a NUL"),
                _ => {}
            }
            self.head_line += 1;
            if self.head_line > MAX_LINE {
                return Err("a response line is too long");
            }
            i += 1;
        }
        self.head_scanned = i;
        Ok(())
    }

    fn check_upgrade(
        &self,
        version: &'static str,
        headers: &[(String, String)],
    ) -> Result<(), &'static str> {
        if version != "HTTP/1.1" {
            return Err("the upgrade is not HTTP/1.1");
        }
        let all = |n: &str| {
            headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>()
        };
        let upgrade = all("Upgrade");
        if upgrade.len() != 1 || !upgrade[0].eq_ignore_ascii_case("websocket") {
            return Err("the answer does not upgrade to websocket");
        }
        if !all("Connection")
            .iter()
            .flat_map(|v| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        {
            return Err("the answer's Connection does not name upgrade");
        }
        let accept = all("Sec-WebSocket-Accept");
        if accept.len() != 1 || accept[0] != self.accept {
            return Err("the answer's Sec-WebSocket-Accept does not match the key");
        }
        if !all("Sec-WebSocket-Extensions").is_empty() {
            return Err("the answer names an extension none was offered");
        }
        if !all("Sec-WebSocket-Protocol").is_empty() {
            return Err("the answer names a subprotocol none was offered");
        }
        Ok(())
    }

    /// Reads a refusal's body; `end`: the connection ended.
    fn read_body(&mut self, bytes: &[u8], end: bool, out: &mut Vec<WsEffect>) {
        let Some((_, _, mode)) = &self.refusal else {
            return;
        };
        let mode = *mode;
        let cap = self.config.max_refusal_body;
        self.head.extend_from_slice(bytes);
        let body = match mode {
            BodyMode::Length(n) => {
                if self.head.len() >= n {
                    Some(self.head[..n].to_vec())
                } else if end {
                    Some(Vec::new())
                } else {
                    None
                }
            }
            BodyMode::ToEnd => {
                if self.head.len() > cap {
                    Some(Vec::new())
                } else if end {
                    Some(self.head.clone())
                } else {
                    None
                }
            }
            BodyMode::Chunked => match dechunk(&self.head, cap) {
                Chunked::Done(b) => Some(b),
                Chunked::Bad => Some(Vec::new()),
                Chunked::More if end || self.head.len() > cap + 4 * 1024 => Some(Vec::new()),
                Chunked::More => None,
            },
        };
        if let Some(body) = body {
            if let Some((status, headers, _)) = self.refusal.take() {
                self.refused(
                    WsRefusal {
                        status,
                        headers,
                        body,
                    },
                    out,
                );
            }
        }
    }

    fn refused(&mut self, r: WsRefusal, out: &mut Vec<WsEffect>) {
        if !self.reported {
            self.reported = true;
            out.push(WsEffect::Refused(r));
        }
        self.finish(None, None, out);
    }

    // MARK: Frames

    fn read_frames(&mut self, now_ms: i64, out: &mut Vec<WsEffect>) {
        let mut offset = 0;
        let mut light_frames = 0;
        while matches!(self.phase, Phase::Open | Phase::Closing) && !self.failing {
            match self.next_frame(&mut offset) {
                Ok(None) => break,
                Ok(Some((opcode, fin, payload))) => {
                    let fragment = opcode == OP_CONT || !fin;
                    if matches!(opcode, OP_TEXT | OP_BINARY) {
                        self.empty_fragments = 0;
                    }
                    if fragment && payload.is_empty() {
                        self.empty_fragments += 1;
                        if self.empty_fragments > MAX_EMPTY_FRAGMENTS {
                            self.fail(
                                1008,
                                WsFailure::Protocol(1008, "too many empty fragments"),
                                now_ms,
                                out,
                            );
                            break;
                        }
                    } else if opcode & 0x08 != 0 || payload.is_empty() {
                        light_frames += 1;
                        if light_frames > MAX_LIGHT_FRAMES_PER_READ {
                            self.fail(
                                1008,
                                WsFailure::Protocol(1008, "too many control or empty frames"),
                                now_ms,
                                out,
                            );
                            break;
                        }
                    }
                    self.on_frame(opcode, fin, payload, now_ms, out);
                }
                Err((code, why)) => {
                    self.fail(code, WsFailure::Protocol(code, why), now_ms, out);
                    break;
                }
            }
        }
        if self.failing || self.phase == Phase::Done {
            self.rx.clear();
        } else {
            self.rx.drain(..offset);
        }
    }

    /// One whole frame out of `rx`, or none yet. Every check that its header allows is made
    /// before its payload is awaited, so no claimed length is ever buffered towards.
    fn next_frame(&self, offset: &mut usize) -> Result<Option<Frame>, Violation> {
        let rx = &self.rx[*offset..];
        if rx.len() < 2 {
            return Ok(None);
        }
        let (b0, b1) = (rx[0], rx[1]);
        let fin = b0 & 0x80 != 0;
        if b0 & 0x70 != 0 {
            return Err((1002, "a reserved bit is set"));
        }
        let opcode = b0 & 0x0f;
        if !matches!(
            opcode,
            OP_CONT | OP_TEXT | OP_BINARY | OP_CLOSE | OP_PING | OP_PONG
        ) {
            return Err((1002, "an unknown opcode"));
        }
        if b1 & 0x80 != 0 {
            return Err((1002, "the server masked a frame"));
        }
        let control = opcode & 0x08 != 0;
        let (len, header) = match b1 & 0x7f {
            126 => {
                if rx.len() < 4 {
                    return Ok(None);
                }
                let l = u64::from(u16::from_be_bytes([rx[2], rx[3]]));
                if l < 126 {
                    return Err((1002, "a length is not in its shortest form"));
                }
                (l, 4)
            }
            127 => {
                if rx.len() < 10 {
                    return Ok(None);
                }
                let mut a = [0u8; 8];
                a.copy_from_slice(&rx[2..10]);
                let l = u64::from_be_bytes(a);
                if l >> 63 != 0 {
                    return Err((1002, "a length has its top bit set"));
                }
                if l <= 0xffff {
                    return Err((1002, "a length is not in its shortest form"));
                }
                (l, 10)
            }
            n => (u64::from(n), 2),
        };
        if control {
            if !fin {
                return Err((1002, "a control frame is fragmented"));
            }
            if len > MAX_CONTROL as u64 {
                return Err((1002, "a control frame is too long"));
            }
        } else {
            match opcode {
                OP_BINARY => return Err((1003, "a binary message")),
                OP_TEXT if self.message.is_some() => {
                    return Err((1002, "a new message inside a fragmented one"))
                }
                OP_CONT if self.message.is_none() => {
                    return Err((1002, "a continuation with no message"))
                }
                _ => {}
            }
            let have = self.message.as_ref().map_or(0, |(m, _)| m.len());
            if len > (self.config.max_message.saturating_sub(have)) as u64 {
                return Err((1009, "a message is too big"));
            }
        }
        // `len` is now at most `max_message` (or 125).
        let len = len as usize;
        if rx.len() < header + len {
            return Ok(None);
        }
        let payload = rx[header..header + len].to_vec();
        *offset += header + len;
        Ok(Some((opcode, fin, payload)))
    }

    fn on_frame(
        &mut self,
        opcode: u8,
        fin: bool,
        payload: Vec<u8>,
        now_ms: i64,
        out: &mut Vec<WsEffect>,
    ) {
        match opcode {
            OP_PING => {
                if self.phase != Phase::Open || self.close_sent {
                    return;
                }
                if self.pending.iter().any(|p| p.pong) {
                    self.pong_waiting = Some(payload);
                } else {
                    let frame = self.frame(OP_PONG, &payload);
                    self.write_control(frame, now_ms, false, true, out);
                }
            }
            OP_PONG => {}
            OP_CLOSE => {
                let code = match payload.len() {
                    0 => None,
                    1 => {
                        return self.fail(
                            1002,
                            WsFailure::Protocol(1002, "a close frame of one byte"),
                            now_ms,
                            out,
                        )
                    }
                    _ => {
                        let c = u16::from_be_bytes([payload[0], payload[1]]);
                        if !is_valid_close_code(c) {
                            return self.fail(
                                1002,
                                WsFailure::Protocol(1002, "a close code no peer may send"),
                                now_ms,
                                out,
                            );
                        }
                        if std::str::from_utf8(&payload[2..]).is_err() {
                            return self.fail(
                                1007,
                                WsFailure::Protocol(1007, "a close reason is not UTF-8"),
                                now_ms,
                                out,
                            );
                        }
                        Some(c)
                    }
                };
                if self.close_sent {
                    // The answer to our close: the handshake is complete.
                    self.finish(None, None, out);
                    return;
                }
                self.peer_closed = true;
                if !self.reported {
                    self.reported = true;
                    out.push(WsEffect::Ended {
                        code,
                        failure: None,
                    });
                }
                self.message = None;
                self.send_close(code, now_ms, out);
            }
            _ => {
                if self.phase != Phase::Open || self.close_sent {
                    // Data after our close frame is not acted on.
                    return;
                }
                // `next_frame` already refused a continuation with no message and a text frame inside
                // one, so a continuation here always extends the message in progress.
                let (mut buf, started) = match self.message.take() {
                    Some((m, t)) if opcode == OP_CONT => (m, t),
                    _ => (Vec::new(), now_ms),
                };
                buf.extend_from_slice(&payload);
                if !fin {
                    self.message = Some((buf, started));
                    return;
                }
                match String::from_utf8(buf) {
                    Ok(text) => {
                        if !self.quiet {
                            out.push(WsEffect::Message(text));
                        }
                    }
                    Err(_) => self.fail(
                        1007,
                        WsFailure::Protocol(1007, "a text message is not UTF-8"),
                        now_ms,
                        out,
                    ),
                }
            }
        }
    }

    // MARK: Ending

    /// The server broke the protocol: report the end (no code from the server), send our close
    /// with `code`, and drop the socket once it is written or after the close timeout.
    fn fail(&mut self, code: u16, why: WsFailure, now_ms: i64, out: &mut Vec<WsEffect>) {
        if !self.reported {
            self.reported = true;
            out.push(WsEffect::Ended {
                code: None,
                failure: Some(why),
            });
        }
        self.message = None;
        if self.close_sent || self.phase != Phase::Open {
            self.finish(None, None, out);
            return;
        }
        self.failing = true;
        self.send_close(Some(code), now_ms, out);
    }

    fn send_close(&mut self, code: Option<u16>, now_ms: i64, out: &mut Vec<WsEffect>) {
        if self.close_sent {
            return;
        }
        self.close_sent = true;
        self.close_at = now_ms;
        self.phase = Phase::Closing;
        let payload = code.map(|c| c.to_be_bytes().to_vec()).unwrap_or_default();
        let frame = self.frame(OP_CLOSE, &payload);
        self.write_control(frame, now_ms, true, false, out);
    }

    /// The connection is over: report the end if it was not, fail every outstanding send, and
    /// drop the socket.
    fn finish(&mut self, code: Option<u16>, failure: Option<WsFailure>, out: &mut Vec<WsEffect>) {
        if self.phase == Phase::Done {
            return;
        }
        self.phase = Phase::Done;
        if !self.reported {
            self.reported = true;
            out.push(WsEffect::Ended {
                code,
                failure: failure.or(Some(WsFailure::Transport)),
            });
        }
        for p in self.pending.drain(..) {
            if p.send {
                out.push(WsEffect::Sent {
                    id: p.id,
                    ok: false,
                });
            }
        }
        self.rx = Vec::new();
        self.head = Vec::new();
        self.message = None;
        self.pong_waiting = None;
        out.push(WsEffect::CloseSocket);
    }

    // MARK: Writing

    fn write_control(
        &mut self,
        bytes: Vec<u8>,
        now_ms: i64,
        close: bool,
        pong: bool,
        out: &mut Vec<WsEffect>,
    ) {
        let id = self.next_control;
        self.next_control = self.next_control.saturating_add(1);
        self.pending.push(Pending {
            id,
            at: now_ms,
            send: false,
            close,
            pong,
        });
        out.push(WsEffect::Write { id, bytes });
    }

    /// One client frame, FIN set, masked with the next key.
    fn frame(&mut self, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let n = payload.len();
        let mut f = Vec::with_capacity(n + 14);
        f.push(0x80 | opcode);
        if n <= 125 {
            f.push(0x80 | n as u8);
        } else if n <= 0xffff {
            f.push(0x80 | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            f.push(0x80 | 127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
        let mask = self.mask();
        f.extend_from_slice(&mask);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
        f
    }

    fn mask(&mut self) -> [u8; 4] {
        if self.masks.is_empty() {
            let mut h = Sha256::new();
            h.update(self.seed);
            h.update(b"colophon websocket mask");
            h.update(self.counter.to_be_bytes());
            self.counter = self.counter.wrapping_add(1);
            let d = h.finalize();
            for c in d.chunks_exact(4).rev() {
                self.masks.push([c[0], c[1], c[2], c[3]]);
            }
        }
        self.masks.pop().unwrap_or([0x5a, 0xa5, 0x3c, 0xc3])
    }
}

/// A close code a peer may send (§7.4.1 and the IANA registry: 1000–1003, 1007–1014, 3000–4999).
pub fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// The status line and headers of a head (without its final CRLF), strictly.
fn parse_head(head: &[u8]) -> Result<(&'static str, u16, Headers), &'static str> {
    let text: String = head.iter().map(|&b| b as char).collect();
    let mut lines = text.split("\r\n");
    let status = lines.next().ok_or("the status line is malformed")?;
    let version = if status.starts_with("HTTP/1.1 ") {
        "HTTP/1.1"
    } else if status.starts_with("HTTP/1.0 ") {
        "HTTP/1.0"
    } else {
        return Err("the status line is malformed");
    };
    let rest = &status[9..];
    let code = rest.get(..3).ok_or("the status line is malformed")?;
    // `HTTP/1.1 SP status SP reason`: the space after the status is required, the reason may be empty.
    if !code.bytes().all(|b| b.is_ascii_digit()) || rest.len() < 4 || rest.as_bytes()[3] != b' ' {
        return Err("the status line is malformed");
    }
    if rest
        .chars()
        .skip(4)
        .any(|c| (c as u32) < 0x20 && c != '\t' || c as u32 == 0x7f)
    {
        return Err("the status line is malformed");
    }
    let status = code
        .parse::<u16>()
        .map_err(|_| "the status line is malformed")?;
    let mut headers = Vec::new();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        if l.starts_with([' ', '\t']) {
            return Err("a folded header line");
        }
        let (name, value) = l.split_once(':').ok_or("a header line has no name")?;
        if name.is_empty() || !name.bytes().all(is_token) {
            return Err("a header name is not a token");
        }
        let value = value.trim_matches([' ', '\t']);
        if value
            .chars()
            .any(|c| (c as u32) < 0x20 && c != '\t' || c as u32 == 0x7f)
        {
            return Err("a header value holds a control character");
        }
        headers.push((name.to_string(), value.to_string()));
        if headers.len() > MAX_HEADERS {
            return Err("too many header lines");
        }
    }
    Ok((version, status, headers))
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// How a refusal's body is read: `None` when it is to be taken as empty at once (no body, a
/// length over the cap or malformed, both a length and a coding, an unknown coding).
fn body_mode(status: u16, headers: &[(String, String)], cap: usize) -> Option<BodyMode> {
    let all = |n: &str| {
        headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
    };
    let lengths = all("Content-Length");
    let coding = all("Transfer-Encoding");
    if !lengths.is_empty() && !coding.is_empty() {
        return None;
    }
    if !coding.is_empty() {
        return (coding.len() == 1 && coding[0].eq_ignore_ascii_case("chunked"))
            .then_some(BodyMode::Chunked);
    }
    if !lengths.is_empty() {
        let first = lengths[0];
        if lengths.iter().any(|l| *l != first)
            || first.is_empty()
            || first.len() > 9
            || !first.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let n: usize = first.parse().ok()?;
        return if n == 0 || n > cap {
            None
        } else {
            Some(BodyMode::Length(n))
        };
    }
    if status == 204 || status == 304 {
        return None;
    }
    Some(BodyMode::ToEnd)
}

enum Chunked {
    Done(Vec<u8>),
    More,
    Bad,
}

/// A chunked body out of `b`, if complete; at most `cap` bytes of data.
fn dechunk(b: &[u8], cap: usize) -> Chunked {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        let Some(eol) = b[at..].windows(2).position(|w| w == b"\r\n") else {
            return if b.len() - at > 64 {
                Chunked::Bad
            } else {
                Chunked::More
            };
        };
        let line = &b[at..at + eol];
        let size_text = line.split(|&c| c == b';').next().unwrap_or(&[]);
        let size_text: Vec<u8> = size_text
            .iter()
            .copied()
            .filter(|c| *c != b' ' && *c != b'\t')
            .collect();
        if size_text.is_empty()
            || size_text.len() > 6
            || !size_text.iter().all(u8::is_ascii_hexdigit)
        {
            return Chunked::Bad;
        }
        let n = usize::from_str_radix(std::str::from_utf8(&size_text).unwrap_or("x"), 16)
            .unwrap_or(usize::MAX);
        if n == usize::MAX {
            return Chunked::Bad;
        }
        at += eol + 2;
        if n == 0 {
            return Chunked::Done(out);
        }
        if out.len() + n > cap {
            return Chunked::Bad;
        }
        if b.len() < at + n + 2 {
            return Chunked::More;
        }
        out.extend_from_slice(&b[at..at + n]);
        if &b[at + n..at + n + 2] != b"\r\n" {
            return Chunked::Bad;
        }
        at += n + 2;
    }
}

fn base64_encode(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// SHA-1 (FIPS 180-4), for `Sec-WebSocket-Accept` only: it checks that the server read this
/// upgrade, and protects nothing.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

#[cfg(test)]
#[path = "ws_tests.rs"]
mod tests;
