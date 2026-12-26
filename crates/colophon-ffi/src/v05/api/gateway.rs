//! The library gateway's device half for apps (`colophon_core::gateway`): what lets a chat app
//! reach the library through a relay (Ligature), with pairings the person approves on the device
//! and an end that never passes the device's own access. The `colophon` CLI runs the same core.
//!
//! The host opens the WebSocket (`connect_url`, `connect_headers`), passes every text frame to
//! `receive` and sends the frames it returns, calls `tick` about once a second, and answers each
//! tool call it is given (`GatewayStep.calls`) with `answer`, from its own session: the tools a
//! pairing reaches are the device's own reads, and suggestions when the pairing may propose. The
//! pairings and the device's relay identity live in a small store the host keeps
//! (`entries`, saved whole whenever a step says `store_changed`).
//!
//! Randomness comes in as 32 bytes per call. Nothing here does I/O or calls the host.
use super::fault::AccountError;
use super::types::*;
use super::{guard, Cell};
use colophon_core::gateway as gw;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeMap;

type R<T> = Result<T, AccountError>;

/// The largest store entry, frame or tool answer copied in.
const MAX_FRAME: usize = 4 << 20;

record! { js = "GatewayEntryRecord";
    /// One entry of the gateway's store: a name and its bytes (at most 8 KiB).
    pub struct GatewayEntry {
        pub name: String,
        pub bytes: Vec<u8>,
    }
}
record! {
    /// One header of the WebSocket upgrade.
    pub struct GatewayHeader {
        pub name: String,
        pub value: String,
    }
}
cenum! {
    /// What a `GatewayNotice` reports.
    pub enum GatewayNoticeKind { SelectionCode, PairingRequested, Used, CodeUnavailable, Access }
}
cenum! {
    /// Whether the relay serves chat apps for this library (`GatewayNotice.access`): covered (or a
    /// relay that does not charge, `Free`), or why not.
    pub enum GatewayAccessState { Covered, NotCovered, OtherKind, Unchecked, Unnamed, BadProof, Free }
}
record! {
    /// Something the host shows or logs: the relay's selection code (`code`); a chat app asking
    /// to pair (`name`, `client`, the site or app it returns to in `returns_to`, and the `code` the person matches); a pairing that called the
    /// library (`pairing`); the relay could not give a code yet (`CodeUnavailable`); the relay's
    /// word on paid access (`Access`: `access`, what pays in `by` — "app" or "home" —, until when
    /// in `until_ms`, the kinds of data paid for in `kinds`, and the origin to sign a membership
    /// proof for in `checker`).
    pub struct GatewayNotice {
        pub kind: GatewayNoticeKind,
        pub code: Option<String>,
        pub name: Option<String>,
        pub client: Option<String>,
        pub returns_to: Option<String>,
        pub pairing: Option<String>,
        pub access: Option<GatewayAccessState>,
        pub by: Option<String>,
        pub until_ms: Option<i64>,
        pub kinds: Vec<String>,
        pub checker: Option<String>,
    }
}
record! {
    /// A tool call for the host to answer with `answer(call, …)`: the JSON-RPC message (`body`),
    /// the pairing that made it with the name its chat app gave, whether that pairing may suggest
    /// changes, and the namespaces it may save in: there, what the person asked for in that chat is
    /// done at once (`agent_rule`, with their words and what was there before), and nothing else.
    pub struct GatewayToolCall {
        pub call: u64,
        pub pairing: String,
        pub name: String,
        pub propose: bool,
        pub save: Vec<String>,
        pub body: Vec<u8>,
    }
}
record! {
    /// What one frame produced: frames to send in order, notices, tool calls to answer, and
    /// whether the store changed (save `entries`).
    pub struct GatewayStep {
        pub frames: Vec<String>,
        pub notices: Vec<GatewayNotice>,
        pub calls: Vec<GatewayToolCall>,
        pub store_changed: bool,
    }
}

#[derive(Default)]
struct Store {
    entries: RefCell<BTreeMap<String, Vec<u8>>>,
    changed: RefCell<bool>,
}

impl gw::GatewayStore for Store {
    fn read(&self, name: &str) -> Option<Vec<u8>> {
        self.entries.borrow().get(name).cloned()
    }
    fn insert_new(&self, name: &str, bytes: &[u8]) -> gw::GatewayResult<bool> {
        let mut m = self.entries.borrow_mut();
        if m.contains_key(name) {
            return Ok(false);
        }
        m.insert(name.to_string(), bytes.to_vec());
        *self.changed.borrow_mut() = true;
        Ok(true)
    }
    fn replace(&self, name: &str, bytes: &[u8]) -> gw::GatewayResult<()> {
        self.entries
            .borrow_mut()
            .insert(name.to_string(), bytes.to_vec());
        *self.changed.borrow_mut() = true;
        Ok(())
    }
    fn remove(&self, name: &str) {
        if self.entries.borrow_mut().remove(name).is_some() {
            *self.changed.borrow_mut() = true;
        }
    }
    fn names(&self) -> Vec<String> {
        self.entries.borrow().keys().cloned().collect()
    }
}

impl Store {
    fn take_changed(&self) -> bool {
        std::mem::take(&mut *self.changed.borrow_mut())
    }
}

struct Inner {
    store: Store,
    identity: gw::Identity,
    device: gw::GatewayDevice,
}

fn gateway_error(e: gw::GatewayError) -> AccountError {
    match e.reason.as_str() {
        "usage" => AccountError::bad(e.detail),
        "transport" => AccountError::Unavailable {
            code: "gateway:transport".into(),
            detail: e.detail,
        },
        // Gateway refusals (`tooManyPairings`, `pairingNotFound`, `relayMismatch`,
        // `callNotFound`) are not protocol refusals (§19): they are `gateway:<reason>`.
        _ => AccountError::Malformed {
            code: format!("gateway:{}", e.reason),
            detail: e.detail,
        },
    }
}

fn busy() -> AccountError {
    AccountError::Reentered {
        code: "gateway:busy".into(),
        detail: "another call on this gateway is running: run one serialised loop".into(),
    }
}

fn seed(random: &[u8]) -> R<[u8; 32]> {
    fixed::<32>(random, "the random bytes")
}

fn notice(e: gw::GatewayEvent) -> GatewayNotice {
    let blank = |kind| GatewayNotice {
        kind,
        code: None,
        name: None,
        client: None,
        returns_to: None,
        pairing: None,
        access: None,
        by: None,
        until_ms: None,
        kinds: Vec::new(),
        checker: None,
    };
    match e {
        gw::GatewayEvent::SelectionCode(c) => GatewayNotice {
            code: Some(c),
            ..blank(GatewayNoticeKind::SelectionCode)
        },
        gw::GatewayEvent::PairingRequested { name, client, returns_to, code } => GatewayNotice {
            code: Some(code),
            name: Some(name),
            client: Some(client),
            returns_to: Some(returns_to),
            ..blank(GatewayNoticeKind::PairingRequested)
        },
        gw::GatewayEvent::Used { id } => GatewayNotice {
            pairing: Some(id),
            ..blank(GatewayNoticeKind::Used)
        },
        gw::GatewayEvent::CodeUnavailable => blank(GatewayNoticeKind::CodeUnavailable),
        gw::GatewayEvent::Access(a) => GatewayNotice {
            access: Some(match a.state {
                gw::AccessState::Covered => GatewayAccessState::Covered,
                gw::AccessState::NotCovered => GatewayAccessState::NotCovered,
                gw::AccessState::OtherKind => GatewayAccessState::OtherKind,
                gw::AccessState::Unchecked => GatewayAccessState::Unchecked,
                gw::AccessState::Unnamed => GatewayAccessState::Unnamed,
                gw::AccessState::BadProof => GatewayAccessState::BadProof,
                gw::AccessState::Free => GatewayAccessState::Free,
            }),
            by: a.by,
            until_ms: a.until,
            kinds: a.kinds,
            checker: a.checker,
            ..blank(GatewayNoticeKind::Access)
        },
    }
}

/// One device's gateway at one relay. Calls are serialised: a second thread is refused
/// (`gateway:busy`), never queued.
#[cfg_attr(feature = "native05", derive(uniffi::Object))]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub struct LibraryGateway {
    s: Cell<Inner>,
}

impl LibraryGateway {
    fn new_inner(
        origin: String,
        app: Option<String>,
        entries: Vec<GatewayEntry>,
        random: Vec<u8>,
    ) -> R<Self> {
        guard(|| {
            let origin = gw::relay_origin(&origin).map_err(gateway_error)?;
            if let Some(a) = &app {
                if a.is_empty()
                    || a.len() > 32
                    || !a
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                {
                    return Err(AccountError::bad(
                        "the app name is lower-case letters, digits and hyphens",
                    ));
                }
            }
            let store = Store::default();
            {
                let mut m = store.entries.borrow_mut();
                for e in entries {
                    bytes_ok(&e.bytes, 8192, "a gateway entry")?;
                    m.insert(e.name, e.bytes);
                }
            }
            let mut rng = gw::Drbg::new(seed(&random)?);
            let identity =
                gw::Identity::load_or_create(&store, &origin, &mut rng).map_err(gateway_error)?;
            let device = gw::GatewayDevice::new(&identity, app.as_deref());
            Ok(Self {
                s: Cell::new(Inner {
                    store,
                    identity,
                    device,
                }),
            })
        })
    }

    fn with<T>(&self, f: impl FnOnce(&mut Inner) -> R<T>) -> R<T> {
        guard(|| {
            let mut s = self.s.lock_now(busy)?;
            f(&mut s)
        })
    }
}

#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl LibraryGateway {
    /// The WebSocket URL to open.
    pub fn connect_url(&self) -> Result<String, AccountError> {
        self.with(|s| Ok(s.identity.connect_url()))
    }
    /// The headers to send with the upgrade. `platform` is the relay's label ("iOS", "macOS").
    pub fn connect_headers(&self, platform: String) -> Result<Vec<GatewayHeader>, AccountError> {
        self.with(|s| {
            Ok(s.identity
                .connect_headers(&platform)
                .into_iter()
                .map(|(name, value)| GatewayHeader { name, value })
                .collect())
        })
    }
    /// The tunnel's ID (shown to the person as where chat apps find this device).
    pub fn tunnel(&self) -> Result<String, AccountError> {
        self.with(|s| Ok(s.identity.tunnel()))
    }
    /// The socket opened: frames to send now.
    pub fn opened(&self, now_ms: i64) -> Result<Vec<String>, AccountError> {
        self.with(|s| Ok(s.device.opened(now_ms)))
    }
    /// Sets the proof of purchase the relay asks of chat apps (opaque here; for Apple apps a
    /// StoreKit transaction's JWS), kept and sent after every ready; None stops it. Returns the
    /// frame to send now when the socket is open.
    pub fn entitlement(&self, jws: Option<String>) -> Result<Vec<String>, AccountError> {
        self.with(|s| Ok(s.device.set_entitlement(jws)))
    }
    /// Ask the relay for a new selection code.
    pub fn ask_code(&self, now_ms: i64) -> Result<Vec<String>, AccountError> {
        self.with(|s| Ok(s.device.ask_code(now_ms)))
    }
    /// About once a second: frames to send. An error means the relay stopped answering: close and
    /// reconnect.
    pub fn tick(&self, now_ms: i64) -> Result<Vec<String>, AccountError> {
        self.with(|s| s.device.tick(now_ms).map_err(gateway_error))
    }
    /// The socket closed: waiting tool calls can no longer be answered.
    pub fn closed(&self) -> Result<(), AccountError> {
        self.with(|s| {
            s.device.closed();
            Ok(())
        })
    }
    /// One text frame from the relay.
    pub fn receive(
        &self,
        text: String,
        now_ms: i64,
        random: Vec<u8>,
    ) -> Result<GatewayStep, AccountError> {
        self.with(|s| {
            if text.len() > MAX_FRAME {
                return Err(AccountError::bound("a relay frame larger than 4 MiB"));
            }
            let out = s
                .device
                .receive(&text, now_ms, &s.store, &mut gw::Deferred, seed(&random)?);
            Ok(GatewayStep {
                frames: out.frames,
                notices: out.events.into_iter().map(notice).collect(),
                calls: out
                    .calls
                    .into_iter()
                    .map(|c| GatewayToolCall {
                        call: c.call,
                        pairing: c.from.id,
                        name: c.from.name,
                        propose: c.from.allowed.propose,
                        save: c.from.allowed.save,
                        body: c.body,
                    })
                    .collect(),
                store_changed: s.store.take_changed(),
            })
        })
    }
    /// The answer to a tool call (the JSON-RPC response, or none for a notification): the frame
    /// to send. A pairing that was removed or ended while the call waited is told so instead.
    pub fn answer(
        &self,
        call: u64,
        reply_json: Option<String>,
        now_ms: i64,
        random: Vec<u8>,
    ) -> Result<String, AccountError> {
        self.with(|s| {
            let reply = match reply_json {
                None => None,
                Some(j) => {
                    if j.len() > MAX_FRAME {
                        return Err(AccountError::bound("a tool answer larger than 4 MiB"));
                    }
                    Some(
                        serde_json::from_str::<Value>(&j)
                            .map_err(|_| AccountError::bad("the tool answer is not JSON"))?,
                    )
                }
            };
            s.device
                .answer(call, reply, now_ms, &s.store, seed(&random)?)
                .map_err(gateway_error)
        })
    }
    /// Pending and approved pairings, as JSON: `[{id, name, client, clientId, state, …}]`: `client`
    /// is what the relay says to the person, `clientId` the sign-in's client ID. A pending one
    /// has `code` (made here from the sign-in's details, never one that was sent), `returnsTo` (the site or
    /// app the sign-in returns to), `redirect`, `asks` and `wants` (the access and end asked for): show the
    /// name, `returnsTo` and what the person gives beside the code. An approved one has `propose`, `save`,
    /// `ends` and `lastUsed`.
    pub fn pairings_json(&self, now_ms: i64) -> Result<String, AccountError> {
        self.with(|s| Ok(Value::Array(gw::Pairings::new(&s.store).list(now_ms)).to_string()))
    }
    /// The person approves (with `propose`, the namespaces it may `save` in, and an end, never past the
    /// device's own) or denies the pending pairing showing `code`. Pass only namespaces the person
    /// was shown and this device writes. Save `entries` after.
    #[allow(clippy::too_many_arguments)]
    pub fn decide(
        &self,
        code: String,
        approve: bool,
        propose: bool,
        save: Vec<String>,
        ends_ms: i64,
        now_ms: i64,
    ) -> Result<String, AccountError> {
        self.with(|s| {
            gw::Pairings::new(&s.store)
                .decide(&code, approve, &gw::Allowed { propose, save }, ends_ms, now_ms)
                .map(|v| v.to_string())
                .map_err(gateway_error)
        })
    }
    /// Ends an approved pairing now. Save `entries` after.
    pub fn revoke(&self, id: String, now_ms: i64) -> Result<String, AccountError> {
        self.with(|s| {
            gw::Pairings::new(&s.store)
                .revoke(&id, now_ms)
                .map(|v| v.to_string())
                .map_err(gateway_error)
        })
    }
    /// Moves an approved pairing's end to `ends_ms` (never past the device's own access: the host
    /// passes the earlier of the two). Save `entries` after.
    pub fn extend(&self, id: String, ends_ms: i64, now_ms: i64) -> Result<String, AccountError> {
        self.with(|s| {
            gw::Pairings::new(&s.store)
                .extend(&id, ends_ms, now_ms)
                .map(|v| v.to_string())
                .map_err(gateway_error)
        })
    }
    /// The device's own access changed: ends every pairing later than `ends_ms`, or every one when
    /// none (the device lost access). Returns how many ended. Save `entries` after.
    pub fn clamp(&self, ends_ms: Option<i64>, now_ms: i64) -> Result<u32, AccountError> {
        self.with(|s| {
            gw::Pairings::new(&s.store)
                .clamp(ends_ms, now_ms)
                .map(|n| n as u32)
                .map_err(gateway_error)
        })
    }
    /// The whole store, to save.
    pub fn entries(&self) -> Result<Vec<GatewayEntry>, AccountError> {
        self.with(|s| {
            s.store.take_changed();
            Ok(s.store
                .entries
                .borrow()
                .iter()
                .map(|(name, bytes)| GatewayEntry {
                    name: name.clone(),
                    bytes: bytes.clone(),
                })
                .collect())
        })
    }
}

#[cfg(feature = "native05")]
#[uniffi::export]
impl LibraryGateway {
    /// A gateway at the relay `origin` (https, or http on this machine). `app` names the app on
    /// the relay's paths (`/taupe/mcp`); `entries` is the store the host saved (empty the first
    /// time: the identity is made then); `random` is 32 random bytes.
    #[uniffi::constructor]
    pub fn new(
        origin: String,
        app: Option<String>,
        entries: Vec<GatewayEntry>,
        random: Vec<u8>,
    ) -> Result<std::sync::Arc<Self>, AccountError> {
        Self::new_inner(origin, app, entries, random).map(std::sync::Arc::new)
    }
}
#[cfg(feature = "web05")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl LibraryGateway {
    /// A gateway (see the native constructor).
    #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
    pub fn new(
        origin: String,
        app: Option<String>,
        entries: Vec<GatewayEntry>,
        random: Vec<u8>,
    ) -> Result<LibraryGateway, AccountError> {
        Self::new_inner(origin, app, entries, random)
    }
}
