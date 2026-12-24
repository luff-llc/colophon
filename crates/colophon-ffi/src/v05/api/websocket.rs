//! The stream's WebSocket client protocol (RFC 6455), the core's sans-IO `WsClient` behind a
//! handle (`docs/hosts-06.md` §7.3). A platform supplies the connection (TCP, and TLS on its own
//! stack), its threads and the clock; the handle decides everything about the protocol: the
//! upgrade request and the strict reading of its answer, masking, the frame rules, the close
//! handshake, and every time limit as a deadline. This file converts values and adds nothing.
//!
//! The URL carries the stream ticket: it is parsed here and never echoed in an error. The 32
//! random bytes a client is made with come from the host's CSPRNG; the upgrade key and the
//! masking keys are derived from them, and they never leave the handle. Nothing implements
//! `Debug`.
use super::fault::AccountError;
use super::types::*;
use super::{guard, Cell};
use colophon_core::v06::ws as cw;

/// The largest chunk of received bytes taken in one call.
const MAX_CHUNK: usize = 64 * 1024;

record! {
    /// Where a `ws`/`wss` URL points (`websocket_target`): what the host connects to (a release host
    /// connects only when `secure` is true). The client is made from the URL, not from this record.
    pub struct WebSocketTarget {
        pub secure: bool,
        pub host: String,
        pub port: u32,
        pub host_header: String,
        pub request_target: String,
    }
}
record! {
    /// A client's limits (`websocket_default_config` gives the stream's).
    pub struct WebSocketConfig {
        pub max_message: u32,
        pub max_refusal_body: u32,
        pub upgrade_ms: i64,
        pub idle_ms: i64,
        pub write_ms: i64,
        pub close_ms: i64,
        pub message_ms: i64,
        pub max_pending_writes: u32,
    }
}
cenum! {
    /// What an effect asks of the host, or tells it.
    pub enum WebSocketEffectKind { Write, Opened, Message, Refused, Ended, Sent, CloseSocket }
}
record! {
    /// One effect, in order. `Write`: `id` and `bytes` (write after every earlier one, then
    /// report `written` or `write_failed` with `id`). `Message`: `text`. `Refused`: `answer`
    /// (status, headers, body capped). `Ended`: `code` (the server's close code, or none) and
    /// `failure` (why, when the server did not close it). `Sent`: `id` and `ok`, the one outcome
    /// of that send. `CloseSocket`: drop the connection.
    pub struct WebSocketEffect {
        pub kind: WebSocketEffectKind,
        pub id: Option<u64>,
        pub bytes: Option<Vec<u8>>,
        pub text: Option<String>,
        pub answer: Option<HttpAnswer>,
        pub code: Option<u32>,
        pub failure: Option<String>,
        pub ok: bool,
    }
}

fn config_in(c: WebSocketConfig) -> R<cw::WsConfig> {
    let positive = [
        c.upgrade_ms,
        c.idle_ms,
        c.write_ms,
        c.close_ms,
        c.message_ms,
    ]
    .iter()
    .all(|v| *v > 0);
    if !positive
        || c.max_message == 0
        || c.max_message > 1 << 20
        || c.max_refusal_body > 1 << 20
        || c.max_pending_writes == 0
        || c.max_pending_writes > 4_096
    {
        return Err(AccountError::bound(
            "a WebSocket configuration has a limit out of range",
        ));
    }
    Ok(cw::WsConfig {
        max_message: c.max_message as usize,
        max_refusal_body: c.max_refusal_body as usize,
        upgrade_ms: c.upgrade_ms,
        idle_ms: c.idle_ms,
        write_ms: c.write_ms,
        close_ms: c.close_ms,
        message_ms: c.message_ms,
        max_pending_writes: c.max_pending_writes as usize,
    })
}

fn effect(kind: WebSocketEffectKind) -> WebSocketEffect {
    WebSocketEffect {
        kind,
        id: None,
        bytes: None,
        text: None,
        answer: None,
        code: None,
        failure: None,
        ok: false,
    }
}

fn effects_out(v: Vec<cw::WsEffect>) -> Vec<WebSocketEffect> {
    v.into_iter()
        .map(|e| match e {
            cw::WsEffect::Write { id, bytes } => WebSocketEffect {
                id: Some(id),
                bytes: Some(bytes),
                ..effect(WebSocketEffectKind::Write)
            },
            cw::WsEffect::Opened => effect(WebSocketEffectKind::Opened),
            cw::WsEffect::Message(text) => WebSocketEffect {
                text: Some(text),
                ..effect(WebSocketEffectKind::Message)
            },
            cw::WsEffect::Refused(r) => WebSocketEffect {
                answer: Some(HttpAnswer {
                    status: u32::from(r.status),
                    headers: r
                        .headers
                        .into_iter()
                        .map(|(name, value)| Header { name, value })
                        .collect(),
                    body: r.body,
                }),
                ..effect(WebSocketEffectKind::Refused)
            },
            cw::WsEffect::Ended { code, failure } => WebSocketEffect {
                code: code.map(u32::from),
                failure: failure.map(|f| f.describe()),
                ..effect(WebSocketEffectKind::Ended)
            },
            cw::WsEffect::Sent { id, ok } => WebSocketEffect {
                id: Some(id),
                ok,
                ..effect(WebSocketEffectKind::Sent)
            },
            cw::WsEffect::CloseSocket => effect(WebSocketEffectKind::CloseSocket),
        })
        .collect()
}

/// Parses a stream URL into a WebSocket target, or refuses it (the error names the rule, never
/// the URL).
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub fn websocket_target(url: String) -> Result<WebSocketTarget, AccountError> {
    guard(|| {
        let t = cw::WsTarget::parse(&url).map_err(|e| AccountError::bad(e.0))?;
        Ok(WebSocketTarget {
            secure: t.secure,
            host: t.host,
            port: u32::from(t.port),
            host_header: t.host_header,
            request_target: t.request_target,
        })
    })
}

/// The stream's WebSocket limits (core `WsConfig::default`).
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub fn websocket_default_config() -> WebSocketConfig {
    let c = cw::WsConfig::default();
    WebSocketConfig {
        max_message: c.max_message as u32,
        max_refusal_body: c.max_refusal_body as u32,
        upgrade_ms: c.upgrade_ms,
        idle_ms: c.idle_ms,
        write_ms: c.write_ms,
        close_ms: c.close_ms,
        message_ms: c.message_ms,
        max_pending_writes: c.max_pending_writes as u32,
    }
}

/// One client connection's protocol. Calls are serialized: a second thread waits for the first.
#[cfg_attr(feature = "native05", derive(uniffi::Object))]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub struct WebSocketClient {
    c: Cell<cw::WsClient>,
}

impl WebSocketClient {
    /// The client is made from the URL itself, never from a target the host could have changed: the `Host` and request
    /// target it sends are the parse of the same URL the host connects to (`websocket_target`).
    fn new_inner(url: String, random: Vec<u8>, now_ms: i64, config: WebSocketConfig) -> R<Self> {
        guard(|| {
            let seed: [u8; 32] = random.as_slice().try_into().map_err(|_| {
                AccountError::bound("a WebSocket client takes exactly 32 random bytes")
            })?;
            let target = cw::WsTarget::parse(&url).map_err(|e| AccountError::bad(e.0))?;
            Ok(Self {
                c: Cell::new(cw::WsClient::new(&target, seed, now_ms, config_in(config)?)),
            })
        })
    }
}

#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl WebSocketClient {
    /// Adds a header to the upgrade request, before `connected` (a relay's device connection
    /// signs in with headers). Names the client writes itself, and control characters, are refused.
    pub fn add_header(&self, name: String, value: String) -> Result<(), AccountError> {
        guard(|| {
            self.c
                .lock()?
                .add_header(&name, &value)
                .map_err(|e| AccountError::bad(e.0))
        })
    }
    /// The host connected (TCP, and TLS for a secure target): the upgrade request is written.
    pub fn connected(&self, now_ms: i64) -> Result<Vec<WebSocketEffect>, AccountError> {
        guard(|| Ok(effects_out(self.c.lock()?.connected(now_ms))))
    }
    /// Bytes arrived (any chunk, at most 64 KiB).
    pub fn received(
        &self,
        bytes: Vec<u8>,
        now_ms: i64,
    ) -> Result<Vec<WebSocketEffect>, AccountError> {
        guard(|| {
            bytes_ok(&bytes, MAX_CHUNK, "a received chunk")?;
            Ok(effects_out(self.c.lock()?.received(&bytes, now_ms)))
        })
    }
    /// The connection ended from the other side, or a read failed.
    pub fn eof(&self, now_ms: i64) -> Result<Vec<WebSocketEffect>, AccountError> {
        guard(|| Ok(effects_out(self.c.lock()?.eof(now_ms))))
    }
    /// The write `id` was written whole.
    pub fn written(&self, id: u64, now_ms: i64) -> Result<Vec<WebSocketEffect>, AccountError> {
        guard(|| Ok(effects_out(self.c.lock()?.written(id, now_ms))))
    }
    /// The write `id` failed.
    pub fn write_failed(&self, id: u64, now_ms: i64) -> Result<Vec<WebSocketEffect>, AccountError> {
        guard(|| Ok(effects_out(self.c.lock()?.write_failed(id, now_ms))))
    }
    /// Enforces every deadline due at `now_ms`.
    pub fn tick(&self, now_ms: i64) -> Result<Vec<WebSocketEffect>, AccountError> {
        guard(|| Ok(effects_out(self.c.lock()?.tick(now_ms))))
    }
    /// When to call `tick` next (monotonic ms), if ever.
    pub fn deadline(&self) -> Result<Option<i64>, AccountError> {
        guard(|| Ok(self.c.lock()?.deadline()))
    }
    /// Sends one text message: the effects start with its `Write`, whose `id` names the send; its
    /// outcome comes later as one `Sent`. Refused (an error, nothing queued) when the connection
    /// is not open, the message is larger than the limit, or too many writes are outstanding.
    pub fn send_text(
        &self,
        text: String,
        now_ms: i64,
    ) -> Result<Vec<WebSocketEffect>, AccountError> {
        guard(|| match self.c.lock()?.send_text(&text, now_ms) {
            Ok((_, e)) => Ok(effects_out(e)),
            Err(cw::WsSendError::NotOpen) => Err(AccountError::bad("the WebSocket is not open")),
            Err(cw::WsSendError::TooLarge) => Err(AccountError::bound(
                "the message is larger than the stream allows",
            )),
            Err(cw::WsSendError::QueueFull) => {
                Err(AccountError::bound("too many writes are outstanding"))
            }
        })
    }
    /// The application closes with `code` (one a client may not send is sent as 1000); nothing is
    /// reported afterwards but send outcomes. (Not `close`: the generated objects already have one.)
    pub fn send_close(&self, code: u32, now_ms: i64) -> Result<Vec<WebSocketEffect>, AccountError> {
        guard(|| {
            let c = u16::try_from(code).unwrap_or(1000);
            Ok(effects_out(self.c.lock()?.close(c, now_ms)))
        })
    }
}

#[cfg(feature = "native05")]
#[uniffi::export]
impl WebSocketClient {
    /// A client for the stream URL `url` (the host connects to `websocket_target(url)`), opened at `now_ms`,
    /// with 32 bytes from the host's CSPRNG.
    #[uniffi::constructor]
    pub fn new(
        url: String,
        random: Vec<u8>,
        now_ms: i64,
        config: WebSocketConfig,
    ) -> Result<std::sync::Arc<Self>, AccountError> {
        Self::new_inner(url, random, now_ms, config).map(std::sync::Arc::new)
    }
}
#[cfg(feature = "web05")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl WebSocketClient {
    /// A client for the stream URL `url`, opened at `now_ms`, with 32 random bytes.
    #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
    pub fn new(
        url: String,
        random: Vec<u8>,
        now_ms: i64,
        config: WebSocketConfig,
    ) -> Result<WebSocketClient, AccountError> {
        Self::new_inner(url, random, now_ms, config)
    }
}
