//! The library gateway's device half, without I/O: what a device (the `colophon` CLI, or an app
//! through the FFI) runs so chat apps reach the library through a relay (Ligature,
//! luff-mcp-relay `docs/device-contract.md`).
//!
//! The relay never checks who may read: it forwards requests, sealed to this device's X25519 key,
//! over a WebSocket the host opens. This module answers them. A chat app asks to pair
//! (`POST /api/v1/pairings`, proved with an HMAC over the relay's chat proof key); the person
//! approves the pairing on the device by its code, with an end that never passes the device's
//! own access; the chat app collects its key (`GET /api/v1/pairings/<id>`) and calls `/mcp` with
//! it. Every call is checked here against the pairing (live, not revoked, before its end) and
//! answered by the host's tools ([`GatewayTools`]), which serve only what the device's own key
//! may read.
//!
//! The host supplies the transport (it opens the socket, sends and receives text frames), the
//! clock, randomness (a 32-byte seed per call, stretched by [`Drbg`]) and a small key-value store
//! for the identity and pairings ([`GatewayStore`]): files in a member directory for the CLI, the
//! app's own protected storage for an app.
pub mod mcp;
pub mod sign_in;

use crate::v05::encoding::hex;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sign_in::SignIn;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// Where a chat app asks to pair, and collects its key.
pub const PAIRING_PATH: &str = "/api/v1/pairings";
const SEALED_INFO: &str = "marginalia-sealed-v1";
const PROOF_DOMAIN: &str = "marginalia-oauth-pairing-v1\n";
/// How long a pairing request waits for an answer, and how long a sealed request's nonce is kept.
pub const REQUEST_LIFETIME_MS: i64 = 10 * 60_000;
/// The scope every pairing asks for: reads.
pub const READ: &str = "library.read";
/// The scope a pairing gets when the person lets it suggest changes.
pub const PROPOSE: &str = "library.propose";
/// The identity's name in the store.
pub const IDENTITY: &str = "relay.json";
/// The scope a pairing gets when the person lets it save, in the sections they named.
pub const SAVE: &str = "library.save";
/// The most sections one pairing may save in.
pub const MAX_SAVE: usize = 16;
const MAX_ENTRY: usize = 8192;
const MAX_PENDING: usize = 3;
const PING_MS: i64 = 10_000;
const SILENT_MS: i64 = 45_000;
const CODE_RETRY_MS: i64 = 1_000;

/// A refusal or a fault: a stable reason and a sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayError {
    /// Stable, camel case (`tooManyPairings`, `relayMismatch`, `transport`).
    pub reason: String,
    /// A sentence for people.
    pub detail: String,
}

impl GatewayError {
    /// A refusal or fault with `reason` and `detail`.
    pub fn new(reason: &str, detail: impl Into<String>) -> Self {
        Self {
            reason: reason.to_string(),
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason, self.detail)
    }
}

impl std::error::Error for GatewayError {}

/// A gateway call's result.
pub type GatewayResult<T> = Result<T, GatewayError>;

/// The host's small store: named entries of at most 8 KiB.
pub trait GatewayStore {
    /// The entry's bytes, or None when it is missing or unreadable.
    fn read(&self, name: &str) -> Option<Vec<u8>>;
    /// Writes the entry only if it does not exist: true when written, false when it existed.
    fn insert_new(&self, name: &str, bytes: &[u8]) -> GatewayResult<bool>;
    /// Writes the entry whole, replacing any (atomically where the host can).
    fn replace(&self, name: &str, bytes: &[u8]) -> GatewayResult<()>;
    /// Removes the entry if present.
    fn remove(&self, name: &str);
    /// Every entry's name.
    fn names(&self) -> Vec<String>;
}

/// What the person lets a pairing do beside reading. Nothing by default, and never more than the
/// device itself may do.
///
/// To save is to have a change made at once that the person asked for. A library can't see what was
/// said in a chat app, only what that app reports, so this is trust in the app: it is given for
/// sections named one by one, and ends with the pairing. Everything the person did not ask for stays
/// a suggestion, whatever is given here (the crate `colophon-agent` draws that line).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allowed {
    /// It may suggest changes, which a person accepts.
    pub propose: bool,
    /// The sections (namespaces) it may save in.
    pub save: Vec<String>,
}

impl Allowed {
    /// May suggest, and save nowhere.
    pub fn suggesting() -> Self {
        Self {
            propose: true,
            save: Vec::new(),
        }
    }

    /// Whether it may save in `namespace`.
    pub fn saves(&self, namespace: &str) -> bool {
        self.save.iter().any(|n| n == namespace)
    }

    /// The stored form: `propose`, and `save` with its sections (none when absent or unreadable).
    fn of(v: &Value) -> Self {
        Self {
            propose: v["propose"] == true,
            save: v["save"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
        }
    }

    /// Refuses sections no person could have meant: too many, one with no proper name, or one the
    /// library keeps for itself (`library.purchases` and the like).
    fn checked(mut self) -> GatewayResult<Self> {
        self.save.sort();
        self.save.dedup();
        let named = |n: &str| {
            crate::v05::terms::valid_namespace(n)
                && n != "library"
                && !n.starts_with("library.")
                && n != "colophon"
                && !n.starts_with("colophon.")
        };
        if self.save.len() > MAX_SAVE || !self.save.iter().all(|n| named(n)) {
            return Err(GatewayError::new(
                "invalidSections",
                format!("a chat app may save in at most {MAX_SAVE} sections, each an app's own"),
            ));
        }
        Ok(self)
    }
}

/// The host's tools, as a chat app reaches them through `/mcp`: one JSON-RPC message in, its
/// answer out. Reads are always the device's own reads, never more.
pub trait GatewayTools {
    /// Answers one JSON-RPC message now, or says the host answers it later
    /// ([`GatewayDevice::answer`] with the call in [`GatewayOutput::calls`]). `from` is the live
    /// pairing that sent it.
    fn handle(&mut self, body: &[u8], from: &Paired) -> Handled;
}

/// A live pairing, as its key proved it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paired {
    /// The pairing's ID.
    pub id: String,
    /// The name the chat app gave when it asked, which the person saw.
    pub name: String,
    /// What the person lets it do.
    pub allowed: Allowed,
}

/// How the host's tools took a call.
pub enum Handled {
    /// The answer (None for a notification, which gets an empty 202).
    Now(Option<Value>),
    /// The host answers later, by the call's number.
    Later,
}

/// Tools that answer every call later: the host gets each call in [`GatewayOutput::calls`].
pub struct Deferred;

impl GatewayTools for Deferred {
    fn handle(&mut self, _: &[u8], _: &Paired) -> Handled {
        Handled::Later
    }
}

/// A call the host answers later with [`GatewayDevice::answer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayCall {
    /// The call's number on this device.
    pub call: u64,
    /// The pairing that made it, and what it may do.
    pub from: Paired,
    /// The JSON-RPC message.
    pub body: Vec<u8>,
}

/// A deterministic generator stretched from one host seed (HKDF-SHA256, a counter per block).
pub struct Drbg {
    key: zeroize::Zeroizing<[u8; 32]>,
    counter: u64,
}

impl Drbg {
    /// A generator from 32 random bytes the host drew.
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            key: zeroize::Zeroizing::new(seed),
            counter: 0,
        }
    }

    /// 32 fresh bytes.
    pub fn block(&mut self) -> [u8; 32] {
        self.counter += 1;
        let mut out = [0u8; 32];
        let info = [
            b"colophon-gateway-drbg".as_slice(),
            &self.counter.to_be_bytes(),
        ]
        .concat();
        // Expanding 32 bytes from a 32-byte PRK never fails.
        let _ =
            hkdf::Hkdf::<Sha256>::from_prk(self.key.as_ref()).map(|h| h.expand(&info, &mut out));
        out
    }

    fn uuid(&mut self) -> String {
        let mut b = self.block();
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        let h = hex(&b[..16]);
        format!(
            "{}-{}-{}-{}-{}",
            &h[..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }
}

fn sha256_hex(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes()))
}

/// A pairing ID as this module makes them: a lower-case UUID.
pub fn valid_id(id: &str) -> bool {
    id.len() == 36
        && id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase() || c == b'-')
}

/// Constant-time equality of two hex digests.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn format_date(ms: i64) -> String {
    crate::v05::write::format_date(ms)
}

// ---------------------------------------------------------------------------------------------
// The identity.

/// This device's identity at one relay: the tunnel secret (its hash names the tunnel and keys the
/// chat proof), the device ID the relay shows, and the X25519 key requests are sealed to.
pub struct Identity {
    /// The relay's origin.
    pub origin: String,
    /// The tunnel secret (a bearer token for the relay).
    pub secret: String,
    /// The device ID the relay shows.
    pub device: String,
    key: zeroize::Zeroizing<[u8; 32]>,
}

impl Identity {
    /// The stored identity, made on first use. Refused when the store belongs to another relay.
    pub fn load_or_create(
        store: &dyn GatewayStore,
        origin: &str,
        rng: &mut Drbg,
    ) -> GatewayResult<Self> {
        if read_json(store, IDENTITY).is_none() {
            let key = rng.block();
            let v = json!({"origin": origin, "secret": hex(&rng.block()), "device": rng.uuid(),
                           "key": URL_SAFE_NO_PAD.encode(key)});
            store.insert_new(IDENTITY, v.to_string().as_bytes())?;
        }
        let v = read_json(store, IDENTITY)
            .ok_or_else(|| GatewayError::new("local", "the relay identity is unreadable"))?;
        if v["origin"] != origin {
            return Err(GatewayError::new(
                "relayMismatch",
                "this device is already attached to another relay",
            ));
        }
        let key: [u8; 32] = URL_SAFE_NO_PAD
            .decode(v["key"].as_str().unwrap_or_default())
            .ok()
            .and_then(|k| k.try_into().ok())
            .ok_or_else(|| GatewayError::new("local", "the relay key is unreadable"))?;
        Ok(Self {
            origin: origin.to_string(),
            secret: v["secret"].as_str().unwrap_or_default().to_string(),
            device: v["device"].as_str().unwrap_or_default().to_string(),
            key: zeroize::Zeroizing::new(key),
        })
    }

    fn secret_hash(&self) -> Vec<u8> {
        Sha256::digest(self.secret.as_bytes()).to_vec()
    }

    /// The tunnel's ID: the first 16 bytes of the secret's hash, in hex.
    pub fn tunnel(&self) -> String {
        hex(&self.secret_hash()[..16])
    }

    /// The WebSocket URL the host connects to.
    pub fn connect_url(&self) -> String {
        let ws = self
            .origin
            .replacen("https://", "wss://", 1)
            .replacen("http://", "ws://", 1);
        format!("{ws}/v1/tunnels/{}/connect", self.tunnel())
    }

    /// The headers the host sends with the WebSocket upgrade. `platform` is the relay's label
    /// for the device ("iOS", "macOS", "server").
    pub fn connect_headers(&self, platform: &str) -> Vec<(String, String)> {
        vec![
            ("Authorization".into(), format!("Bearer {}", self.secret)),
            ("X-Marginalia-Device".into(), self.device.clone()),
            ("X-Marginalia-Platform".into(), platform.to_string()),
        ]
    }

    /// The key requests are sealed to.
    pub fn public_key(&self) -> [u8; 32] {
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*self.key)).to_bytes()
    }
}

/// The relay's origin: https, or http on this machine, with no path.
pub fn relay_origin(v: &str) -> GatewayResult<String> {
    let t = v.trim_end_matches('/');
    let (scheme, rest) = t
        .split_once("://")
        .ok_or_else(|| GatewayError::new("usage", "the relay is an https origin"))?;
    let loopback =
        rest.starts_with("127.0.0.1") || rest.starts_with("localhost") || rest.starts_with("[::1]");
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('@')
        || !(scheme == "https" || scheme == "http" && loopback)
    {
        return Err(GatewayError::new(
            "usage",
            "the relay is an https origin, with no path",
        ));
    }
    Ok(t.to_string())
}

/// Where a checker takes a membership proof, relative to its origin.
pub const MEMBERSHIP_PATH: &str = "/api/paid/v1/membership";

/// A membership proof's body, exactly: `{"library","tunnel"}` with sorted keys. The proof is a
/// call signed by a member key with purpose `colophon.membership`, audience the checker's origin,
/// and args `{"body": <SHA-256 of this body, hex>, "method": "POST", "path": MEMBERSHIP_PATH}`.
pub fn membership_body(library: &str, tunnel: &str) -> String {
    format!(
        r#"{{"library":{},"tunnel":{}}}"#,
        json!(library),
        json!(tunnel)
    )
}

/// The args a membership proof signs for `body`.
pub fn membership_args(body: &str) -> Value {
    json!({"body": sha256_hex(body), "method": "POST", "path": MEMBERSHIP_PATH})
}

/// The frame that hands the relay a membership proof (`authorization` is `Colophon <call>`).
pub fn membership_frame(authorization: &str, body: &str) -> String {
    json!({"type": "entitlement", "membership": {"headers": {"authorization": authorization}, "body": body}})
        .to_string()
}

fn read_json(store: &dyn GatewayStore, name: &str) -> Option<Value> {
    let bytes = store.read(name)?;
    if bytes.len() > MAX_ENTRY {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

// ---------------------------------------------------------------------------------------------
// Pairings.

/// The chat-app pairings, kept in the host's store: `request-<id>`, `decision-<id>`,
/// `key-<id>`, `revoked-<id>`, `used-<id>`.
pub struct Pairings<'s> {
    store: &'s dyn GatewayStore,
}

impl<'s> Pairings<'s> {
    /// The pairings kept in `store`.
    pub fn new(store: &'s dyn GatewayStore) -> Self {
        Self { store }
    }

    fn read(&self, name: &str) -> Option<Value> {
        read_json(self.store, name)
    }

    fn requests(&self) -> Vec<Value> {
        let mut out: Vec<Value> = self
            .store
            .names()
            .into_iter()
            .filter_map(|name| {
                let id = name.strip_prefix("request-")?;
                valid_id(id).then(|| self.read(&name)).flatten()
            })
            .collect();
        out.sort_by_key(|p| p["expires"].as_i64().unwrap_or(0));
        out
    }

    fn state(&self, p: &Value, now: i64) -> &'static str {
        let id = p["id"].as_str().unwrap_or_default();
        if self.read(&format!("revoked-{id}")).is_some() {
            return "revoked";
        }
        match self.read(&format!("decision-{id}")) {
            Some(d) if d["state"] == "denied" => "denied",
            Some(d) if d["state"] == "approved" => {
                if d["ends"].as_i64().is_some_and(|e| e <= now) {
                    "ended"
                } else {
                    "approved"
                }
            }
            _ if p["expires"].as_i64().unwrap_or(0) <= now => "expired",
            _ => "pending",
        }
    }

    /// Pending and approved pairings, oldest request first.
    pub fn list(&self, now: i64) -> Vec<Value> {
        self.requests()
            .into_iter()
            .filter_map(|p| {
                let state = self.state(&p, now);
                if state != "pending" && state != "approved" {
                    return None;
                }
                let id = p["id"].as_str().unwrap_or_default().to_string();
                let d = self.read(&format!("decision-{id}")).unwrap_or(Value::Null);
                let mut v =
                    json!({"id": id, "name": p["name"], "client": p["client"], "clientId": p["clientId"], "state": state});
                if state == "pending" {
                    v["code"] = p["code"].clone();
                    v["redirect"] = p["redirect"].clone();
                    v["returnsTo"] = json!(sign_in::returns_to(p["redirect"].as_str().unwrap_or_default()));
                    v["asks"] = p["scopes"].clone();
                    v["wants"] = p["wants"].clone();
                    v["expires"] = p["expires"]
                        .as_i64()
                        .map_or(Value::Null, |e| json!(format_date(e)));
                } else {
                    let allowed = Allowed::of(&d);
                    v["propose"] = json!(allowed.propose);
                    v["save"] = json!(allowed.save);
                    v["ends"] = d["ends"]
                        .as_i64()
                        .map_or(Value::Null, |e| json!(format_date(e)));
                    v["lastUsed"] = self.read(&format!("used-{id}")).unwrap_or(Value::Null);
                }
                Some(v)
            })
            .collect()
    }

    /// The oldest pending request, whole (with its code), if any.
    pub fn first_pending(&self, now: i64) -> Option<Value> {
        self.requests()
            .into_iter()
            .find(|p| self.state(p, now) == "pending")
    }

    /// A chat app asks to pair: it gets an ID, a secret to collect its key with, and the random value
    /// that makes the code the person matches ([`sign_in`]). At most three wait at once.
    pub fn request(&self, asked: &SignIn, now: i64, rng: &mut Drbg) -> GatewayResult<Value> {
        if !asked.scopes.iter().any(|s| s == READ) {
            return Err(GatewayError::new(
                "invalidScopes",
                "the pairing must ask for library.read",
            ));
        }
        let pending: Vec<Value> = self
            .requests()
            .into_iter()
            .filter(|p| self.state(p, now) == "pending")
            .collect();
        if pending.len() >= MAX_PENDING {
            return Err(GatewayError::new(
                "tooManyPairings",
                "approve or deny an existing request first",
            ));
        }
        let id = rng.uuid();
        let secret = hex(&rng.block());
        let (nonce, digest, code) = loop {
            let nonce = hex(&rng.block());
            let digest = asked.digest(&nonce)?;
            let code = sign_in::code(&digest);
            if !pending.iter().any(|p| p["code"] == code.as_str()) {
                break (nonce, digest, code);
            }
        };
        let expires = now + REQUEST_LIFETIME_MS;
        let p = json!({"id": id, "name": asked.name, "client": asked.note, "clientId": asked.client, "redirect": asked.redirect,
                       "scopes": asked.scopes, "wants": asked.ends, "digest": digest, "code": code,
                       "expires": expires, "secretHash": sha256_hex(&secret)});
        self.store
            .replace(&format!("request-{id}"), p.to_string().as_bytes())?;
        // No code: the relay makes it from the sign-in it keeps, or a mix-up would not show.
        Ok(
            json!({"id": id, "secret": secret, "nonce": nonce, "state": "pending", "scopes": [READ],
                  "expiresAt": format_date(expires)}),
        )
    }

    /// The person approves (letting it do what `allowed` says) or denies the pending pairing showing
    /// `code`. An approval ends at `ends` (the host keeps it within the device's own access).
    pub fn decide(
        &self,
        code: &str,
        approve: bool,
        allowed: &Allowed,
        ends: i64,
        now: i64,
    ) -> GatewayResult<Value> {
        let p = self
            .requests()
            .into_iter()
            .find(|p| p["code"] == code && self.state(p, now) == "pending")
            .ok_or_else(|| {
                GatewayError::new("pairingNotFound", "no pending pairing shows that code")
            })?;
        self.answer(&p, approve, allowed, ends)
    }

    /// Answers one request (as `first_pending` or `decide` found it), once.
    pub fn answer(
        &self,
        p: &Value,
        approve: bool,
        allowed: &Allowed,
        ends: i64,
    ) -> GatewayResult<Value> {
        let id = p["id"].as_str().unwrap_or_default();
        let state = if approve { "approved" } else { "denied" };
        let allowed = if approve {
            allowed.clone().checked()?
        } else {
            Allowed::default()
        };
        let decision = json!({"state": state, "propose": allowed.propose, "save": allowed.save, "ends": ends,
                              "digest": p["digest"]});
        if !self
            .store
            .insert_new(&format!("decision-{id}"), decision.to_string().as_bytes())?
        {
            return Err(GatewayError::new(
                "pairingNotFound",
                "this pairing was already answered",
            ));
        }
        let mut v = json!({"id": id, "name": p["name"], "state": state});
        if approve {
            v["propose"] = json!(allowed.propose);
            v["save"] = json!(allowed.save);
            v["ends"] = json!(format_date(ends));
        }
        Ok(v)
    }

    /// Ends an approved pairing now; its key stops working at once.
    pub fn revoke(&self, id: &str, now: i64) -> GatewayResult<Value> {
        let p = valid_id(id)
            .then(|| self.read(&format!("request-{id}")))
            .flatten()
            .filter(|p| self.state(p, now) == "approved")
            .ok_or_else(|| {
                GatewayError::new("pairingNotFound", "no approved pairing has that ID")
            })?;
        self.store.insert_new(&format!("revoked-{id}"), b"true")?;
        // The key keeps only its hash, with no scopes, so it reads nothing but a call with it can
        // still be told that the person removed it.
        match self.read(&format!("key-{id}")) {
            Some(key) => self.store.replace(
                &format!("key-{id}"),
                json!({"hash": key["hash"], "revoked": true})
                    .to_string()
                    .as_bytes(),
            )?,
            None => self.store.remove(&format!("key-{id}")),
        }
        Ok(json!({"id": id, "name": p["name"], "state": "revoked"}))
    }

    /// Moves an approved pairing's end to `ends` (the person keeps it for longer, or for less).
    /// The host keeps `ends` within the device's own access, as for an approval. Its key, if
    /// collected, ends with it.
    pub fn extend(&self, id: &str, ends: i64, now: i64) -> GatewayResult<Value> {
        let p = valid_id(id)
            .then(|| self.read(&format!("request-{id}")))
            .flatten()
            .filter(|p| self.state(p, now) == "approved")
            .ok_or_else(|| {
                GatewayError::new("pairingNotFound", "no approved pairing has that ID")
            })?;
        if ends <= now {
            return Err(GatewayError::new(
                "usage",
                "the new end must be later than now",
            ));
        }
        let mut d = self
            .read(&format!("decision-{id}"))
            .unwrap_or_else(|| json!({"state": "approved"}));
        d["ends"] = json!(ends);
        self.store
            .replace(&format!("decision-{id}"), d.to_string().as_bytes())?;
        if let Some(mut key) = self.read(&format!("key-{id}")) {
            key["ends"] = json!(ends);
            self.store
                .replace(&format!("key-{id}"), key.to_string().as_bytes())?;
        }
        Ok(json!({"id": id, "name": p["name"], "state": "approved", "ends": format_date(ends)}))
    }

    /// Ends every approved pairing whose end is later than `ends` at `ends` (the device's own
    /// access was shortened), and every one when `ends` is None and the device lost access.
    pub fn clamp(&self, ends: Option<i64>, now: i64) -> GatewayResult<usize> {
        let mut changed = 0;
        for p in self.requests() {
            if self.state(&p, now) != "approved" {
                continue;
            }
            let id = p["id"].as_str().unwrap_or_default();
            let d = self.read(&format!("decision-{id}")).unwrap_or(Value::Null);
            let later = match ends {
                None => true,
                Some(e) => d["ends"].as_i64().is_none_or(|x| x > e),
            };
            if later {
                self.revoke(id, now)?;
                changed += 1;
            }
        }
        Ok(changed)
    }

    fn collect(
        &self,
        id: &str,
        secret: &str,
        now: i64,
        rng: &mut Drbg,
    ) -> GatewayResult<Option<Value>> {
        let Some(p) = valid_id(id)
            .then(|| self.read(&format!("request-{id}")))
            .flatten()
        else {
            return Ok(None);
        };
        if !same(
            &sha256_hex(secret),
            p["secretHash"].as_str().unwrap_or_default(),
        ) {
            return Ok(None);
        }
        let public = json!({"id": id, "digest": p["digest"], "name": p["name"]});
        let with = |state: &str| {
            let mut v = public.clone();
            v["state"] = json!(state);
            v
        };
        let state = self.state(&p, now);
        if state != "approved" {
            return Ok(Some(with(state)));
        }
        let d = self.read(&format!("decision-{id}")).unwrap_or(Value::Null);
        // The approval is for the sign-in the person was shown, and no other.
        if !p["digest"].is_string() || d["digest"] != p["digest"] {
            return Ok(Some(with("denied")));
        }
        let allowed = Allowed::of(&d);
        let mut scopes = vec![READ];
        if allowed.propose {
            scopes.push(PROPOSE);
        }
        if !allowed.save.is_empty() {
            scopes.push(SAVE);
        }
        let token = format!("mrg_{}", hex(&rng.block()));
        let key = json!({"hash": sha256_hex(&token), "scopes": scopes, "save": allowed.save, "ends": d["ends"]});
        if !self
            .store
            .insert_new(&format!("key-{id}"), key.to_string().as_bytes())?
        {
            return Ok(Some(with("collected")));
        }
        if self.read(&format!("revoked-{id}")).is_some() {
            self.store.remove(&format!("key-{id}"));
            return Ok(Some(with("denied")));
        }
        let mut v = with("approved");
        v["token"] = json!(token);
        v["scopes"] = json!(scopes);
        if !allowed.save.is_empty() {
            v["save"] = json!(allowed.save);
        }
        v["mcp"] = json!("/mcp");
        Ok(Some(v))
    }

    /// Whether a pairing still stands: approved, not removed, and before its end. For a host that passes a
    /// call on and has to look again before it gives the answer.
    pub fn live(&self, id: &str, now: i64) -> bool {
        valid_id(id)
            && self.read(&format!("revoked-{id}")).is_none()
            && self.read(&format!("key-{id}")).is_some_and(|key| key["ends"].as_i64().is_some_and(|e| e > now))
    }

    /// The pairing a bearer token belongs to, while it is live.
    pub fn authorized(&self, token: &str, now: i64) -> Option<Paired> {
        let hash = sha256_hex(token);
        for name in self.store.names() {
            let Some(id) = name.strip_prefix("key-") else {
                continue;
            };
            if !valid_id(id) {
                continue;
            }
            let Some(key) = self.read(&name) else {
                continue;
            };
            if !same(&hash, key["hash"].as_str().unwrap_or_default()) {
                continue;
            }
            let live = self.live(id, now);
            let scopes: Vec<&str> = key["scopes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if live && scopes.contains(&READ) {
                let name = self.read(&format!("request-{id}"))?["name"]
                    .as_str()?
                    .to_string();
                let save = if scopes.contains(&SAVE) {
                    Allowed::of(&key).save
                } else {
                    Vec::new()
                };
                return Some(Paired {
                    id: id.to_string(),
                    name,
                    allowed: Allowed {
                        propose: scopes.contains(&PROPOSE),
                        save,
                    },
                });
            }
        }
        None
    }

    /// Why a bearer token no longer reads: `revoked` (the person removed it), or `ended` with the
    /// end it had (its time ran out). None for a token this device never gave.
    pub fn refusal(&self, token: &str, now: i64) -> Option<(&'static str, Option<i64>)> {
        let hash = sha256_hex(token);
        self.store.names().into_iter().find_map(|name| {
            let id = name.strip_prefix("key-").filter(|id| valid_id(id))?;
            let key = self.read(&name)?;
            if !same(&hash, key["hash"].as_str().unwrap_or_default()) {
                return None;
            }
            self.over(id, now)
        })
    }

    /// Why a pairing no longer stands, in the words of [`Self::refusal`]. None while it is live.
    fn over(&self, id: &str, now: i64) -> Option<(&'static str, Option<i64>)> {
        if self.live(id, now) {
            return None;
        }
        match self.read(&format!("key-{id}")) {
            Some(key) if self.read(&format!("revoked-{id}")).is_none() => Some(("ended", key["ends"].as_i64())),
            _ => Some(("revoked", None)),
        }
    }

    fn mark_used(&self, id: &str, now: i64) {
        let _ = self.store.replace(
            &format!("used-{id}"),
            json!(format_date(now)).to_string().as_bytes(),
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Sealed requests.

struct Sealer {
    secret: x25519_dalek::StaticSecret,
    public: [u8; 32],
    seen: HashMap<String, i64>,
}

impl Sealer {
    /// Open a sealed request: the inner request and the key to seal its reply with.
    fn open(&mut self, body_b64: &str, now: i64) -> Option<(Value, zeroize::Zeroizing<[u8; 32]>)> {
        let outer: Value = serde_json::from_slice(&STANDARD.decode(body_b64).ok()?).ok()?;
        if outer["v"] != 1 {
            return None;
        }
        let part = |k: &str| URL_SAFE_NO_PAD.decode(outer[k].as_str()?).ok();
        let (epk, iv, ct) = (part("epk")?, part("iv")?, part("ct")?);
        if epk.len() != 32 || iv.len() != 12 || ct.len() < 16 {
            return None;
        }
        let epk: [u8; 32] = epk.try_into().ok()?;
        let shared = self
            .secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(epk));
        let mut salt = epk.to_vec();
        salt.extend_from_slice(&self.public);
        let mut material = zeroize::Zeroizing::new([0u8; 64]);
        hkdf::Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
            .expand(SEALED_INFO.as_bytes(), material.as_mut())
            .ok()?;
        let aad = format!("{SEALED_INFO} request");
        let plain = Aes256Gcm::new_from_slice(&material[..32])
            .ok()?
            .decrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .ok()?;
        let inner: Value = serde_json::from_slice(&plain).ok()?;
        let fits = inner["method"].is_string()
            && inner["path"].as_str().is_some_and(|p| p.starts_with('/'))
            && inner["headers"]
                .as_object()
                .is_some_and(|h| h.values().all(Value::is_string))
            && inner["body"].is_string()
            && inner["queued"].is_boolean()
            && inner["ts"]
                .as_f64()
                .is_some_and(|t| (now as f64 / 1000.0 - t).abs() <= 300.0);
        if !fits {
            return None;
        }
        self.seen.retain(|_, until| *until > now);
        let nonce = format!("{}.{}", outer["epk"].as_str()?, outer["iv"].as_str()?);
        if self.seen.insert(nonce, now + REQUEST_LIFETIME_MS).is_some() {
            return None;
        }
        let mut reply_key = zeroize::Zeroizing::new([0u8; 32]);
        reply_key.copy_from_slice(&material[32..]);
        Some((inner, reply_key))
    }

    fn seal(reply: &Value, key: &[u8; 32], rng: &mut Drbg) -> Option<String> {
        let iv = rng.block();
        let iv = &iv[..12];
        let aad = format!("{SEALED_INFO} reply");
        let ct = Aes256Gcm::new_from_slice(key)
            .ok()?
            .encrypt(
                Nonce::from_slice(iv),
                Payload {
                    msg: reply.to_string().as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .ok()?;
        let outer =
            json!({"v": 1, "iv": URL_SAFE_NO_PAD.encode(iv), "ct": URL_SAFE_NO_PAD.encode(ct)});
        Some(STANDARD.encode(outer.to_string()))
    }
}

// ---------------------------------------------------------------------------------------------
// The device.

/// What happened while answering a frame, for the host to show or log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayEvent {
    /// The relay gave the selection code a chat app uses to find this device.
    SelectionCode(String),
    /// A chat app asks to pair; the person approves it on the device by `code`.
    PairingRequested {
        /// The name the chat app gave.
        name: String,
        /// What the relay says to the person beside the name.
        client: String,
        /// The site, or the app's own scheme, the sign-in returns to.
        returns_to: String,
        /// The code to match, made here from the sign-in's details.
        code: String,
    },
    /// An approved pairing called the library.
    Used {
        /// The pairing's ID.
        id: String,
    },
    /// The relay asked for a selection code and could not give one yet; the device asks again.
    CodeUnavailable,
    /// The relay's word on whether chat apps may reach this library through it (paid access).
    Access(ChatAccess),
}

/// Whether the relay serves chat apps for this library, as it said last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessState {
    /// Paid access covers what this app serves.
    Covered,
    /// Nothing pays for chat apps in this library.
    NotCovered,
    /// Paid access covers other kinds of data (`ChatAccess::kinds`), not this app's.
    OtherKind,
    /// The relay could not check paid access now; chat apps may be refused until it can.
    Unchecked,
    /// The device has not told the relay which library it opens.
    Unnamed,
    /// The relay could not read the proof the device sent.
    BadProof,
    /// The relay does not charge (a development relay).
    Free,
}

impl AccessState {
    /// The relay's code for the state (`covered`, `notCovered`, ...).
    pub fn parse(code: &str) -> Option<Self> {
        Some(match code {
            "covered" => Self::Covered,
            "notCovered" => Self::NotCovered,
            "otherKind" => Self::OtherKind,
            "unchecked" => Self::Unchecked,
            "unnamed" => Self::Unnamed,
            "badProof" => Self::BadProof,
            "free" => Self::Free,
            _ => return None,
        })
    }

    /// Whether chat apps may read now.
    pub fn serves(self) -> bool {
        matches!(self, Self::Covered | Self::Free)
    }
}

/// The relay's word on paid access (its `entitlement` frame).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatAccess {
    /// Covered, or why not.
    pub state: AccessState,
    /// What pays: `app` (a purchase) or `home` (a rented home).
    pub by: Option<String>,
    /// Until when it is paid (ms), when known.
    pub until: Option<i64>,
    /// The kinds of data paid for (`podcasts`, `books`, `saved`, `notes`); empty when none or unknown.
    pub kinds: Vec<String>,
    /// The origin a membership proof is signed for, when the relay asks for one.
    pub checker: Option<String>,
    /// The relay sends what a chat app's sign-in asks for, which the code is made from (`"signIn": 1`). One that
    /// doesn't say so may be too old for this device, and its sign-ins then stop.
    pub sign_in: bool,
}

impl ChatAccess {
    /// The relay's `entitlement` frame, read leniently: an unknown code is `Unchecked` unless
    /// the frame says `active`.
    pub fn from_frame(m: &Value) -> Self {
        let state =
            m["code"]
                .as_str()
                .and_then(AccessState::parse)
                .unwrap_or(if m["active"] == true {
                    AccessState::Covered
                } else {
                    AccessState::Unchecked
                });
        let text = |k: &str| {
            m[k].as_str()
                .filter(|v| !v.is_empty() && v.len() <= 256)
                .map(str::to_string)
        };
        Self {
            state,
            by: text("by").filter(|b| b == "app" || b == "home"),
            until: m["until"].as_i64(),
            kinds: m["kinds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|k| k.len() <= 32)
                .take(16)
                .map(str::to_string)
                .collect(),
            checker: text("checker")
                .filter(|c| relay_origin(c).is_ok_and(|o| o.starts_with("https://"))),
            sign_in: m["signIn"].as_u64().is_some_and(|v| v >= 1),
        }
    }
}

/// Frames to send (text, in order) and what happened.
#[derive(Debug, Default)]
pub struct GatewayOutput {
    /// Text frames to send, in order.
    pub frames: Vec<String>,
    /// What happened.
    pub events: Vec<GatewayEvent>,
    /// Calls the host answers later.
    pub calls: Vec<GatewayCall>,
}

/// The most calls waiting for the host's answer at once; more are refused (503).
const MAX_WAITING: usize = 64;

enum Routed {
    Reply(Value),
    Later { from: Paired, body: Vec<u8> },
}

struct Waiting {
    frame: i64,
    /// The pairing that asked.
    pairing: String,
    key: Option<zeroize::Zeroizing<[u8; 32]>>,
}

fn reply(status: u16, body: &Value) -> Value {
    json!({"status": status, "contentType": "application/json", "body": STANDARD.encode(body.to_string())})
}

fn empty(status: u16) -> Value {
    json!({"status": status, "contentType": "application/json", "body": ""})
}

/// Tells a chat app whether its time ran out or the person removed it (and when it ended).
fn over_reply((code, ends): (&str, Option<i64>)) -> Value {
    reply(
        401,
        &json!({"error": {"code": code, "message": "This connection no longer reads the library.",
                          "ends": ends}}),
    )
}

fn error_reply(status: u16, code: &str, message: &str) -> Value {
    reply(
        status,
        &json!({"error": {"code": code, "message": message}}),
    )
}

/// One connection's device half. Make a new one for each connection (the replay window is kept
/// across calls on one device, so a host may also keep it across reconnects).
pub struct GatewayDevice {
    sealer: Sealer,
    proof_key: Vec<u8>,
    app: Option<String>,
    last_ping: i64,
    last_pong: i64,
    code_asked: Option<i64>,
    waiting: HashMap<u64, Waiting>,
    next_call: u64,
    entitlement: Option<String>,
    open: bool,
}

impl GatewayDevice {
    /// `app` names the app on the relay's paths (`/<app>/mcp`); None for the CLI.
    pub fn new(identity: &Identity, app: Option<&str>) -> Self {
        let secret = x25519_dalek::StaticSecret::from(*identity.key);
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        Self {
            sealer: Sealer {
                secret,
                public,
                seen: HashMap::new(),
            },
            proof_key: identity.secret_hash(),
            app: app.map(str::to_string),
            last_ping: 0,
            last_pong: 0,
            code_asked: None,
            waiting: HashMap::new(),
            next_call: 0,
            entitlement: None,
            open: false,
        }
    }

    /// The tunnel is open: the frames that announce this device and ask for a selection code.
    pub fn opened(&mut self, now: i64) -> Vec<String> {
        self.last_ping = now;
        self.last_pong = now;
        self.code_asked = Some(now);
        let mut ready = json!({"type": "ready", "key": URL_SAFE_NO_PAD.encode(self.sealer.public)});
        if let Some(app) = &self.app {
            ready["app"] = json!(app);
        }
        self.open = true;
        let mut frames = vec![ready.to_string()];
        frames.extend(self.entitlement_frame());
        frames.push(json!({"type": "pairing-code"}).to_string());
        frames
    }

    /// Sets the proof of purchase the relay asks of chat apps (opaque to Colophon: for Apple apps
    /// a StoreKit transaction's JWS). It is kept and sent after every `ready`; None stops sending
    /// it. Returns the frame to send now when the tunnel is open.
    pub fn set_entitlement(&mut self, jws: Option<String>) -> Vec<String> {
        self.entitlement = jws.filter(|j| !j.is_empty());
        if self.open {
            self.entitlement_frame().into_iter().collect()
        } else {
            Vec::new()
        }
    }

    fn entitlement_frame(&self) -> Option<String> {
        self.entitlement
            .as_ref()
            .map(|jws| json!({"type": "entitlement", "jws": jws}).to_string())
    }

    /// Ask the relay for a new selection code.
    pub fn ask_code(&mut self, now: i64) -> Vec<String> {
        self.code_asked = Some(now);
        vec![json!({"type": "pairing-code"}).to_string()]
    }

    /// Call about once a second: keep-alive pings, a selection-code retry. An error means the
    /// relay stopped answering: close the socket and reconnect.
    pub fn tick(&mut self, now: i64) -> GatewayResult<Vec<String>> {
        if now - self.last_pong > SILENT_MS {
            return Err(GatewayError::new(
                "transport",
                "the relay stopped answering",
            ));
        }
        let mut out = Vec::new();
        if now - self.last_ping >= PING_MS {
            out.push(json!({"type": "ping"}).to_string());
            self.last_ping = now;
        }
        if self.code_asked.is_some_and(|t| now - t >= CODE_RETRY_MS) {
            out.push(json!({"type": "pairing-code"}).to_string());
            self.code_asked = Some(now);
        }
        Ok(out)
    }

    /// One text frame from the relay.
    pub fn receive(
        &mut self,
        text: &str,
        now: i64,
        store: &dyn GatewayStore,
        tools: &mut dyn GatewayTools,
        seed: [u8; 32],
    ) -> GatewayOutput {
        let mut out = GatewayOutput::default();
        let Ok(m) = serde_json::from_str::<Value>(text) else {
            return out;
        };
        match m["type"].as_str() {
            Some("ping") => out.frames.push(json!({"type": "pong"}).to_string()),
            Some("pong") => self.last_pong = now,
            Some("pairing-code") => {
                if let Some(c) = m["code"].as_str().filter(|c| (6..=7).contains(&c.len())) {
                    out.events.push(GatewayEvent::SelectionCode(c.to_string()));
                    self.code_asked = None;
                } else {
                    out.events.push(GatewayEvent::CodeUnavailable);
                }
            }
            // A device's own entitlement frames carry `jws` or `membership`; the relay's carry neither.
            Some("entitlement") if m.get("jws").is_none() && m.get("membership").is_none() => {
                out.events
                    .push(GatewayEvent::Access(ChatAccess::from_frame(&m)));
            }
            _ => {}
        }
        let (Some(id), Some(method), Some(path), Some(headers), Some(body)) = (
            m["id"].as_i64(),
            m["method"].as_str(),
            m["path"].as_str(),
            m["headers"].as_object(),
            m["body"].as_str(),
        ) else {
            return out;
        };
        let mut rng = Drbg::new(seed);
        let pairings = Pairings::new(store);
        let (routed, key) = if path == "/sealed" {
            if method != "POST" {
                (Routed::Reply(empty(400)), None)
            } else {
                match self.sealer.open(body, now) {
                    None => (Routed::Reply(empty(400)), None),
                    Some((inner, key)) => {
                        let routed = if inner["queued"] == true {
                            Routed::Reply(empty(405))
                        } else {
                            self.route(
                                &pairings,
                                tools,
                                inner["method"].as_str().unwrap_or_default(),
                                inner["path"].as_str().unwrap_or_default(),
                                inner["headers"].as_object().unwrap_or(&Map::new()),
                                inner["body"].as_str().unwrap_or_default(),
                                now,
                                &mut rng,
                                &mut out.events,
                            )
                        };
                        (routed, Some(key))
                    }
                }
            }
        } else {
            let routed = self.route(
                &pairings,
                tools,
                method,
                path,
                headers,
                body,
                now,
                &mut rng,
                &mut out.events,
            );
            (routed, None)
        };
        match routed {
            Routed::Reply(inner) => {
                out.frames
                    .push(Self::frame(id, inner, key.as_deref(), &mut rng))
            }
            Routed::Later { from, body } => {
                if self.waiting.len() >= MAX_WAITING {
                    let busy = error_reply(503, "busy", "Too many calls are waiting.");
                    out.frames
                        .push(Self::frame(id, busy, key.as_deref(), &mut rng));
                } else {
                    self.next_call += 1;
                    let call = self.next_call;
                    self.waiting.insert(call, Waiting { frame: id, pairing: from.id.clone(), key });
                    out.calls.push(GatewayCall { call, from, body });
                }
            }
        }
        out
    }

    /// The host's answer to a call it took later (None for a notification): the frame to send.
    /// Refused for a call this device does not hold (answered already, or from before a restart).
    /// The pairing is looked at again: one that was removed or ended while the call waited is told so,
    /// and never gets the answer.
    pub fn answer(
        &mut self,
        call: u64,
        answer: Option<Value>,
        now: i64,
        store: &dyn GatewayStore,
        seed: [u8; 32],
    ) -> GatewayResult<String> {
        let w = self
            .waiting
            .remove(&call)
            .ok_or_else(|| GatewayError::new("callNotFound", "no call waits with that number"))?;
        let inner = match (Pairings::new(store).over(&w.pairing, now), answer) {
            (Some(over), _) => over_reply(over),
            (None, Some(v)) => reply(200, &v),
            (None, None) => empty(202),
        };
        Ok(Self::frame(
            w.frame,
            inner,
            w.key.as_deref(),
            &mut Drbg::new(seed),
        ))
    }

    /// Drops every waiting call (the tunnel closed: their frames can no longer be answered).
    pub fn closed(&mut self) {
        self.open = false;
        self.waiting.clear();
    }

    /// The frame that answers relay request `id`: the reply itself, or sealed with `key`.
    fn frame(id: i64, inner: Value, key: Option<&[u8; 32]>, rng: &mut Drbg) -> String {
        let mut answer = match key {
            None => inner,
            Some(key) => match Sealer::seal(&inner, key, rng) {
                Some(b) => json!({"status": 200, "contentType": "application/json", "body": b}),
                None => empty(500),
            },
        };
        answer["id"] = json!(id);
        answer.to_string()
    }

    #[allow(clippy::too_many_arguments)]
    fn route(
        &mut self,
        pairings: &Pairings,
        tools: &mut dyn GatewayTools,
        method: &str,
        path: &str,
        headers: &Map<String, Value>,
        body: &str,
        now: i64,
        rng: &mut Drbg,
        events: &mut Vec<GatewayEvent>,
    ) -> Routed {
        let header = |n: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(n))
                .and_then(|(_, v)| v.as_str())
        };
        // An app's paths carry its name (`/taupe/mcp`); the CLI's are bare.
        let path = match &self.app {
            Some(app) => path
                .strip_prefix(&format!("/{app}"))
                .filter(|p| p.starts_with('/'))
                .unwrap_or(path),
            None => path,
        };
        let bytes = STANDARD.decode(body).unwrap_or_default();
        if method == "POST" && path == PAIRING_PATH {
            let proof = header("x-marginalia-chat-proof").unwrap_or_default();
            let good =
                <Hmac<Sha256> as Mac>::new_from_slice(&self.proof_key).is_ok_and(|mut mac| {
                    mac.update(PROOF_DOMAIN.as_bytes());
                    mac.update(&bytes);
                    proof.len() == 43
                        && URL_SAFE_NO_PAD
                            .decode(proof)
                            .is_ok_and(|p| mac.verify_slice(&p).is_ok())
                });
            if !good {
                return Routed::Reply(error_reply(
                    403,
                    "invalidProof",
                    "A valid relay chat proof is required.",
                ));
            }
            let Ok(b) = serde_json::from_slice::<Value>(&bytes) else {
                return Routed::Reply(error_reply(400, "invalidBody", "Invalid pairing body."));
            };
            let asked = match SignIn::read(&b) {
                Ok(asked) => asked,
                Err(e) => return Routed::Reply(error_reply(400, &e.reason, &e.detail)),
            };
            return Routed::Reply(match pairings.request(&asked, now, rng) {
                Ok(v) => {
                    let id = v["id"].as_str().unwrap_or_default();
                    let code = pairings.read(&format!("request-{id}")).and_then(|p| Some(p["code"].as_str()?.to_string()));
                    events.push(GatewayEvent::PairingRequested {
                        returns_to: asked.returns_to().to_string(),
                        name: asked.name,
                        client: asked.note,
                        code: code.unwrap_or_default(),
                    });
                    reply(200, &v)
                }
                Err(e) => error_reply(
                    if e.reason == "tooManyPairings" {
                        429
                    } else {
                        400
                    },
                    &e.reason,
                    &e.detail,
                ),
            });
        }
        if method == "GET" {
            if let Some(id) = path.strip_prefix(&format!("{PAIRING_PATH}/")) {
                if let Some(secret) = header("x-pairing-secret") {
                    if let Ok(Some(v)) = pairings.collect(id, secret, now, rng) {
                        return Routed::Reply(reply(200, &v));
                    }
                }
            }
        }
        if path == "/mcp" {
            let token = header("authorization")
                .and_then(|a| a.strip_prefix("Bearer "))
                .filter(|t| t.len() == 68 && t.starts_with("mrg_"));
            let Some(from) = token.and_then(|t| pairings.authorized(t, now)) else {
                // Say why, so the relay can tell the chat app whether its time ran out or the
                // person removed it (and when).
                return Routed::Reply(match token.and_then(|t| pairings.refusal(t, now)) {
                    Some(over) => over_reply(over),
                    None => error_reply(401, "unauthorized", "A valid agent key is required."),
                });
            };
            if method != "POST" {
                return Routed::Reply(error_reply(405, "methodNotAllowed", "MCP requires POST."));
            }
            pairings.mark_used(&from.id, now);
            events.push(GatewayEvent::Used {
                id: from.id.clone(),
            });
            return match tools.handle(&bytes, &from) {
                Handled::Now(Some(v)) => Routed::Reply(reply(200, &v)),
                Handled::Now(None) => Routed::Reply(empty(202)),
                Handled::Later => Routed::Later { from, body: bytes },
            };
        }
        Routed::Reply(error_reply(404, "notFound", "Unknown device path."))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Memory(RefCell<BTreeMap<String, Vec<u8>>>);

    impl GatewayStore for Memory {
        fn read(&self, name: &str) -> Option<Vec<u8>> {
            self.0.borrow().get(name).cloned()
        }
        fn insert_new(&self, name: &str, bytes: &[u8]) -> GatewayResult<bool> {
            let mut m = self.0.borrow_mut();
            if m.contains_key(name) {
                return Ok(false);
            }
            m.insert(name.into(), bytes.to_vec());
            Ok(true)
        }
        fn replace(&self, name: &str, bytes: &[u8]) -> GatewayResult<()> {
            self.0.borrow_mut().insert(name.into(), bytes.to_vec());
            Ok(())
        }
        fn remove(&self, name: &str) {
            self.0.borrow_mut().remove(name);
        }
        fn names(&self) -> Vec<String> {
            self.0.borrow().keys().cloned().collect()
        }
    }

    fn sign_in(name: &str, scopes: &[&str]) -> SignIn {
        SignIn::read(&json!({"name": name, "clientId": "chat.example", "redirect": "https://chat.example/cb",
                             "challenge": "A".repeat(43), "scopes": scopes})).unwrap()
    }

    /// The code the relay's page shows: made from the sign-in it keeps and the device's random value.
    fn code_of(asked: &SignIn, answer: &Value) -> String {
        sign_in::code(&asked.digest(answer["nonce"].as_str().unwrap()).unwrap())
    }

    #[test]
    fn two_sign_ins_that_were_mixed_up_show_two_codes() {
        let store = Memory::default();
        let mut rng = Drbg::new([5; 32]);
        let pairings = Pairings::new(&store);
        let mine = sign_in("Chat", &[READ]);
        let theirs = SignIn { redirect: "https://other.example/cb".into(), ..mine.clone() };
        let p = pairings.request(&theirs, 0, &mut rng).unwrap();
        let shown = pairings.list(1)[0].clone();
        assert_eq!(shown["returnsTo"], "other.example");
        assert_eq!(shown["code"], code_of(&theirs, &p).as_str());
        assert_ne!(shown["code"], code_of(&mine, &p).as_str());
        // The approval is kept against what was shown: a request changed after it gives nothing.
        pairings.decide(&code_of(&theirs, &p), true, &Allowed::default(), 9_000, 1).unwrap();
        let id = p["id"].as_str().unwrap();
        let name = format!("request-{id}");
        let mut kept = pairings.read(&name).unwrap();
        kept["digest"] = json!(mine.digest(p["nonce"].as_str().unwrap()).unwrap());
        store.replace(&name, kept.to_string().as_bytes()).unwrap();
        let got = pairings.collect(id, p["secret"].as_str().unwrap(), 2, &mut rng).unwrap().unwrap();
        assert_eq!((got["state"].as_str(), got.get("token")), (Some("denied"), None));
    }

    #[test]
    fn a_pairing_from_before_the_digest_keeps_working() {
        let store = Memory::default();
        let mut rng = Drbg::new([6; 32]);
        let pairings = Pairings::new(&store);
        let asked = sign_in("Chat", &[READ]);
        let p = pairings.request(&asked, 0, &mut rng).unwrap();
        let (id, secret) = (p["id"].as_str().unwrap(), p["secret"].as_str().unwrap());
        pairings.decide(&code_of(&asked, &p), true, &Allowed::default(), 9_000, 1).unwrap();
        let token = pairings.collect(id, secret, 2, &mut rng).unwrap().unwrap()["token"].as_str().unwrap().to_string();
        // As an earlier version left it: a random code, and no digest in the request or the decision.
        for name in [format!("request-{id}"), format!("decision-{id}")] {
            let mut kept = pairings.read(&name).unwrap();
            for gone in ["digest", "nonce", "redirect", "challenge"] {
                kept.as_object_mut().unwrap().remove(gone);
            }
            store.replace(&name, kept.to_string().as_bytes()).unwrap();
        }
        // The token is handed out once and then speaks for itself; the digest is asked for only then.
        assert_eq!(pairings.authorized(&token, 3).unwrap().id, id);
        assert_eq!(pairings.list(3)[0]["state"], "approved");
        let again = pairings.collect(id, secret, 3, &mut rng).unwrap().unwrap();
        assert!(again.get("token").is_none());
        assert!(pairings.authorized(&token, 4).is_some());
    }

    struct Echo(Vec<Allowed>);
    impl GatewayTools for Echo {
        fn handle(&mut self, body: &[u8], from: &Paired) -> Handled {
            self.0.push(from.allowed.clone());
            let Ok(v) = serde_json::from_slice::<Value>(body) else {
                return Handled::Now(None);
            };
            Handled::Now(Some(
                json!({"jsonrpc": "2.0", "id": v["id"], "result": {}}),
            ))
        }
    }

    fn frame(id: i64, method: &str, path: &str, headers: Value, body: &[u8]) -> String {
        json!({"id": id, "method": method, "path": path, "headers": headers,
               "body": STANDARD.encode(body)})
        .to_string()
    }

    fn proof(identity: &Identity, body: &[u8]) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&identity.secret_hash()).unwrap();
        mac.update(PROOF_DOMAIN.as_bytes());
        mac.update(body);
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    fn body_of(frame: &str) -> (u16, Value) {
        let v: Value = serde_json::from_str(frame).unwrap();
        let b = STANDARD.decode(v["body"].as_str().unwrap()).unwrap();
        (
            v["status"].as_u64().unwrap() as u16,
            serde_json::from_slice(&b).unwrap_or(Value::Null),
        )
    }

    #[test]
    fn the_entitlement_follows_every_ready_and_only_when_set() {
        let store = Memory::default();
        let mut rng = Drbg::new([3; 32]);
        let identity = Identity::load_or_create(&store, "https://relay.example", &mut rng).unwrap();
        let mut device = GatewayDevice::new(&identity, Some("taupe"));
        assert!(device.set_entitlement(Some("jws-1".into())).is_empty());
        let opened = device.opened(0);
        assert_eq!(opened.len(), 3);
        let sent: Value = serde_json::from_str(&opened[1]).unwrap();
        assert_eq!(sent, json!({"type": "entitlement", "jws": "jws-1"}));
        let now = device.set_entitlement(Some("jws-2".into()));
        assert_eq!(now.len(), 1);
        assert!(now[0].contains("jws-2"));
        device.closed();
        assert!(device.set_entitlement(None).is_empty());
        let again = device.opened(10);
        assert_eq!(again.len(), 2);
        assert!(again.iter().all(|f| !f.contains("entitlement")));
    }

    #[test]
    fn a_chat_app_pairs_reads_until_its_end_and_never_after_revoke() {
        let store = Memory::default();
        let mut rng = Drbg::new([7; 32]);
        let identity = Identity::load_or_create(&store, "https://relay.example", &mut rng).unwrap();
        let again = Identity::load_or_create(&store, "https://relay.example", &mut rng).unwrap();
        assert_eq!(identity.secret, again.secret);
        assert!(Identity::load_or_create(&store, "https://other.example", &mut rng).is_err());

        let mut device = GatewayDevice::new(&identity, Some("taupe"));
        let opened = device.opened(0);
        let ready: Value = serde_json::from_str(&opened[0]).unwrap();
        assert_eq!(ready["app"], "taupe");
        let mut tools = Echo(Vec::new());

        let asking = sign_in("Chat", &[READ]);
        let ask = json!({"name": "Chat", "clientId": "chat.example", "redirect": asking.redirect, "challenge": asking.challenge, "scopes": [READ]}).to_string();
        let bad = frame(
            1,
            "POST",
            "/taupe/api/v1/pairings",
            json!({}),
            ask.as_bytes(),
        );
        let out = device.receive(&bad, 1, &store, &mut tools, [1; 32]);
        assert_eq!(body_of(&out.frames[0]).0, 403);

        let good = frame(
            2,
            "POST",
            "/taupe/api/v1/pairings",
            json!({"X-Marginalia-Chat-Proof": proof(&identity, ask.as_bytes())}),
            ask.as_bytes(),
        );
        let out = device.receive(&good, 2, &store, &mut tools, [2; 32]);
        let (status, asked) = body_of(&out.frames[0]);
        assert_eq!(status, 200);
        assert!(asked.get("code").is_none(), "the relay makes the code itself");
        let code = code_of(&asking, &asked);
        assert!(
            matches!(&out.events[0], GatewayEvent::PairingRequested { code: c, .. } if *c == code)
        );

        let pairings = Pairings::new(&store);
        pairings.decide(&code, true, &Allowed::suggesting(), 5_000, 3).unwrap();
        let id = asked["id"].as_str().unwrap();
        let collect = frame(
            3,
            "GET",
            &format!("/taupe{PAIRING_PATH}/{id}"),
            json!({"x-pairing-secret": asked["secret"]}),
            b"",
        );
        let out = device.receive(&collect, 4, &store, &mut tools, [3; 32]);
        let (_, key) = body_of(&out.frames[0]);
        let token = key["token"].as_str().unwrap().to_string();
        assert_eq!(key["scopes"], json!([READ, PROPOSE]));
        // A second collect gets no key.
        let out = device.receive(&collect, 5, &store, &mut tools, [4; 32]);
        assert_eq!(body_of(&out.frames[0]).1["state"], "collected");

        let call = |n: i64| {
            frame(
                n,
                "POST",
                "/taupe/mcp",
                json!({"Authorization": format!("Bearer {token}")}),
                br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            )
        };
        let out = device.receive(&call(6), 6, &store, &mut tools, [5; 32]);
        assert_eq!(body_of(&out.frames[0]).0, 200);
        assert_eq!(tools.0, vec![Allowed::suggesting()]);
        let out = device.receive(&call(7), 5_000, &store, &mut tools, [6; 32]);
        assert_eq!(body_of(&out.frames[0]).0, 401, "ended");
        assert_eq!(tools.0.len(), 1);
    }

    #[test]
    fn the_relays_access_word_becomes_an_event_and_a_device_frame_does_not() {
        let store = Memory::default();
        let mut rng = Drbg::new([4; 32]);
        let identity = Identity::load_or_create(&store, "https://relay.example", &mut rng).unwrap();
        let mut device = GatewayDevice::new(&identity, Some("sepia"));
        let mut tools = Echo(Vec::new());
        let frame = json!({"type": "entitlement", "active": false, "code": "otherKind", "by": "app",
                           "until": 99, "kinds": ["podcasts"], "checker": "https://checker.example"});
        let out = device.receive(&frame.to_string(), 1, &store, &mut tools, [1; 32]);
        assert_eq!(
            out.events,
            vec![GatewayEvent::Access(ChatAccess {
                state: AccessState::OtherKind,
                by: Some("app".into()),
                until: Some(99),
                kinds: vec!["podcasts".into()],
                checker: Some("https://checker.example".into()),
                sign_in: false,
            })]
        );
        let newer = json!({"type": "entitlement", "active": true, "signIn": 1}).to_string();
        let out = device.receive(&newer, 1, &store, &mut tools, [3; 32]);
        assert!(matches!(&out.events[0], GatewayEvent::Access(a) if a.sign_in));
        let old = json!({"type": "entitlement", "active": true, "by": "home"}).to_string();
        let out = device.receive(&old, 1, &store, &mut tools, [2; 32]);
        assert!(
            matches!(&out.events[0], GatewayEvent::Access(a) if a.state == AccessState::Covered)
        );
        let mine = json!({"type": "entitlement", "jws": "x"}).to_string();
        assert!(device
            .receive(&mine, 1, &store, &mut tools, [3; 32])
            .events
            .is_empty());
        let none = json!({"type": "pairing-code", "reason": "still connecting"}).to_string();
        assert_eq!(
            device.receive(&none, 1, &store, &mut tools, [4; 32]).events,
            vec![GatewayEvent::CodeUnavailable]
        );
    }

    #[test]
    fn a_refused_key_says_whether_it_ended_or_was_removed_and_an_end_can_move() {
        let store = Memory::default();
        let mut rng = Drbg::new([13; 32]);
        let identity = Identity::load_or_create(&store, "https://relay.example", &mut rng).unwrap();
        let pairings = Pairings::new(&store);
        let mut tokens = Vec::new();
        for name in ["a", "b"] {
            let p = pairings
                .request(&sign_in(name, &[READ]), 0, &mut rng)
                .unwrap();
            pairings
                .decide(&code_of(&sign_in(name, &[READ]), &p), true, &Allowed::default(), 1_000, 0)
                .unwrap();
            let got = pairings
                .collect(
                    p["id"].as_str().unwrap(),
                    p["secret"].as_str().unwrap(),
                    1,
                    &mut rng,
                )
                .unwrap()
                .unwrap();
            tokens.push((
                p["id"].as_str().unwrap().to_string(),
                got["token"].as_str().unwrap().to_string(),
            ));
        }
        // Keeping "a" moves its end; its collected key follows.
        pairings.extend(&tokens[0].0, 5_000, 2).unwrap();
        assert!(pairings.authorized(&tokens[0].1, 2_000).is_some());
        assert!(
            pairings.extend(&tokens[0].0, 1, 2).is_err(),
            "an end in the past"
        );
        pairings.revoke(&tokens[1].0, 3).unwrap();
        assert_eq!(pairings.refusal(&tokens[1].1, 4), Some(("revoked", None)));
        assert_eq!(
            pairings.refusal(&tokens[0].1, 6_000),
            Some(("ended", Some(5_000)))
        );
        assert_eq!(pairings.refusal(&tokens[0].1, 4), None, "still live");
        assert!(pairings.live(&tokens[0].0, 4) && !pairings.live(&tokens[0].0, i64::MAX) && !pairings.live("../key", 4));

        let mut device = GatewayDevice::new(&identity, None);
        let call = frame(
            1,
            "POST",
            "/mcp",
            json!({"Authorization": format!("Bearer {}", tokens[0].1)}),
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        );
        let out = device.receive(&call, 6_000, &store, &mut Echo(Vec::new()), [5; 32]);
        let (status, body) = body_of(&out.frames[0]);
        assert_eq!(status, 401);
        assert_eq!(body["error"]["code"], "ended");
        assert_eq!(body["error"]["ends"], 5_000);
    }

    #[test]
    fn a_membership_body_is_canonical() {
        assert_eq!(
            membership_body("lib", "t1"),
            r#"{"library":"lib","tunnel":"t1"}"#
        );
        assert_eq!(membership_args("x")["path"], MEMBERSHIP_PATH);
    }

    #[test]
    fn a_pairing_saves_only_in_the_sections_the_person_named() {
        let store = Memory::default();
        let mut rng = Drbg::new([13; 32]);
        let pairings = Pairings::new(&store);
        let mut paired = |save: &[&str]| {
            let p = pairings
                .request(&sign_in("Chat", &[READ, SAVE]), 0, &mut rng)
                .unwrap();
            let allowed = Allowed {
                propose: false,
                save: save.iter().map(|s| s.to_string()).collect(),
            };
            let code = &code_of(&sign_in("Chat", &[READ, SAVE]), &p);
            pairings.decide(code, true, &allowed, 9_000, 0).map_err(|e| {
                pairings
                    .decide(code, false, &Allowed::default(), 0, 0)
                    .unwrap();
                e.reason
            })?;
            let (id, secret) = (p["id"].as_str().unwrap(), p["secret"].as_str().unwrap());
            Ok::<_, String>(pairings.collect(id, secret, 1, &mut rng).unwrap().unwrap())
        };
        let key = paired(&["kitchen", "garden", "kitchen"]).unwrap();
        assert_eq!(key["scopes"], json!([READ, SAVE]));
        assert_eq!(key["save"], json!(["garden", "kitchen"]));
        let live = pairings
            .authorized(key["token"].as_str().unwrap(), 2)
            .unwrap();
        assert!(live.allowed.saves("kitchen") && !live.allowed.saves("kitchens"));
        assert!(!live.allowed.propose);
        assert_eq!(pairings.list(2)[0]["save"], json!(["garden", "kitchen"]));
        assert!(pairings
            .authorized(key["token"].as_str().unwrap(), 9_000)
            .is_none());

        // Asking to save is not being let: the person's answer says what it may do.
        let plain = paired(&[]).unwrap();
        assert_eq!(plain["scopes"], json!([READ]));
        assert!(plain.get("save").is_none());

        // A section that is the library's own, or no section at all, is refused and nothing is given.
        for bad in ["library.purchases", "library", "colophon.requests", "", "*", "Kitchen"] {
            assert_eq!(paired(&["kitchen", bad]).unwrap_err(), "invalidSections", "{bad}");
        }
        let many: Vec<String> = (0..=MAX_SAVE).map(|n| format!("s{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(paired(&many).unwrap_err(), "invalidSections");
        assert_eq!(pairings.list(2).len(), 2);
    }

    #[test]
    fn clamping_ends_pairings_past_the_devices_access() {
        let store = Memory::default();
        let mut rng = Drbg::new([9; 32]);
        let pairings = Pairings::new(&store);
        for (end, name) in [(1_000, "short"), (9_000, "long")] {
            let p = pairings
                .request(&sign_in(name, &[READ]), 0, &mut rng)
                .unwrap();
            pairings
                .decide(&code_of(&sign_in(name, &[READ]), &p), true, &Allowed::default(), end, 0)
                .unwrap();
        }
        assert_eq!(pairings.clamp(Some(5_000), 1).unwrap(), 1);
        let names: Vec<Value> = pairings.list(1).iter().map(|p| p["name"].clone()).collect();
        assert_eq!(names, vec![json!("short")]);
        assert_eq!(pairings.clamp(None, 1).unwrap(), 1);
        assert!(pairings.list(1).is_empty());
    }

    #[test]
    fn the_device_pings_and_gives_up_on_a_silent_relay() {
        let store = Memory::default();
        let mut rng = Drbg::new([3; 32]);
        let identity = Identity::load_or_create(&store, "https://relay.example", &mut rng).unwrap();
        let mut device = GatewayDevice::new(&identity, None);
        device.opened(0);
        let out = device.tick(10_000).unwrap();
        assert!(out.iter().any(|f| f.contains("\"ping\"")));
        assert!(device.tick(46_000).is_err());
        assert!(identity
            .connect_url()
            .starts_with("wss://relay.example/v1/tunnels/"));
    }

    /// Seal a request as a chat app would, to `public`.
    fn sealed(public: [u8; 32], inner: &Value) -> (String, [u8; 32]) {
        let eph = x25519_dalek::StaticSecret::from([9u8; 32]);
        let epk = x25519_dalek::PublicKey::from(&eph).to_bytes();
        let shared = eph.diffie_hellman(&x25519_dalek::PublicKey::from(public));
        let mut salt = epk.to_vec();
        salt.extend_from_slice(&public);
        let mut m = [0u8; 64];
        hkdf::Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
            .expand(SEALED_INFO.as_bytes(), &mut m)
            .unwrap();
        let iv = [1u8; 12];
        let aad = format!("{SEALED_INFO} request");
        let ct = Aes256Gcm::new_from_slice(&m[..32])
            .unwrap()
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: inner.to_string().as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        let body = STANDARD.encode(
            json!({"v": 1, "epk": URL_SAFE_NO_PAD.encode(epk), "iv": URL_SAFE_NO_PAD.encode(iv),
                   "ct": URL_SAFE_NO_PAD.encode(ct)})
            .to_string(),
        );
        let mut key = [0u8; 32];
        key.copy_from_slice(&m[32..]);
        (body, key)
    }

    #[test]
    fn a_sealed_request_is_answered_sealed_and_opens_once() {
        let store = Memory::default();
        let mut rng = Drbg::new([5; 32]);
        let identity = Identity::load_or_create(&store, "https://relay.example", &mut rng).unwrap();
        let mut device = GatewayDevice::new(&identity, None);
        let mut tools = Echo(Vec::new());
        let inner = json!({"method": "POST", "path": "/mcp", "headers": {}, "body": "",
                           "ts": 100, "queued": false});
        let (body, key) = sealed(identity.public_key(), &inner);
        let f = json!({"id": 1, "method": "POST", "path": "/sealed", "headers": {}, "body": body})
            .to_string();
        let out = device.receive(&f, 100_000, &store, &mut tools, [1; 32]);
        let v: Value = serde_json::from_str(&out.frames[0]).unwrap();
        assert_eq!(v["status"], 200);
        assert_eq!(v["id"], 1);
        let outer: Value =
            serde_json::from_slice(&STANDARD.decode(v["body"].as_str().unwrap()).unwrap()).unwrap();
        let plain = Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .decrypt(
                Nonce::from_slice(
                    &URL_SAFE_NO_PAD
                        .decode(outer["iv"].as_str().unwrap())
                        .unwrap(),
                ),
                Payload {
                    msg: &URL_SAFE_NO_PAD
                        .decode(outer["ct"].as_str().unwrap())
                        .unwrap(),
                    aad: format!("{SEALED_INFO} reply").as_bytes(),
                },
            )
            .unwrap();
        let inner_reply: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(
            inner_reply["status"], 401,
            "no key: refused inside the seal"
        );
        assert!(tools.0.is_empty());
        let again = device.receive(&f, 100_000, &store, &mut tools, [2; 32]);
        let v: Value = serde_json::from_str(&again.frames[0]).unwrap();
        assert_eq!(v["status"], 400, "a replay is refused");
    }

    #[test]
    fn a_deferred_call_is_answered_by_its_number_once() {
        let store = Memory::default();
        let mut rng = Drbg::new([11; 32]);
        let identity = Identity::load_or_create(&store, "https://relay.example", &mut rng).unwrap();
        let pairings = Pairings::new(&store);
        let p = pairings
            .request(&sign_in("Chat", &[READ]), 0, &mut rng)
            .unwrap();
        pairings
            .decide(&code_of(&sign_in("Chat", &[READ]), &p), true, &Allowed::default(), 9_000, 0)
            .unwrap();
        let got = pairings
            .collect(
                p["id"].as_str().unwrap(),
                p["secret"].as_str().unwrap(),
                1,
                &mut rng,
            )
            .unwrap()
            .unwrap();
        let token = got["token"].as_str().unwrap();
        let mut device = GatewayDevice::new(&identity, Some("sepia"));
        let f = frame(
            42,
            "POST",
            "/sepia/mcp",
            json!({"authorization": format!("Bearer {token}")}),
            br#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#,
        );
        let out = device.receive(&f, 2, &store, &mut Deferred, [1; 32]);
        assert!(out.frames.is_empty());
        let call = out.calls[0].clone();
        assert_eq!(call.from.id, p["id"].as_str().unwrap());
        assert_eq!(call.from.name, "Chat");
        assert_eq!(call.from.allowed, Allowed::default());
        let frame_out = device
            .answer(
                call.call,
                Some(json!({"jsonrpc": "2.0", "id": 7, "result": {}})),
                3,
                &store,
                [2; 32],
            )
            .unwrap();
        let v: Value = serde_json::from_str(&frame_out).unwrap();
        assert_eq!(v["id"], 42);
        assert_eq!(v["status"], 200);
        assert!(
            device.answer(call.call, None, 3, &store, [3; 32]).is_err(),
            "answered once"
        );
    }

    #[test]
    fn a_pairing_that_is_over_when_the_answer_is_ready_does_not_get_it() {
        let store = Memory::default();
        let mut rng = Drbg::new([12; 32]);
        let identity = Identity::load_or_create(&store, "https://relay.example", &mut rng).unwrap();
        let pairings = Pairings::new(&store);
        let p = pairings.request(&sign_in("Chat", &[READ]), 0, &mut rng).unwrap();
        pairings.decide(&code_of(&sign_in("Chat", &[READ]), &p), true, &Allowed::default(), 9_000, 0).unwrap();
        let (id, secret) = (p["id"].as_str().unwrap(), p["secret"].as_str().unwrap());
        let got = pairings.collect(id, secret, 1, &mut rng).unwrap().unwrap();
        let headers = json!({"authorization": format!("Bearer {}", got["token"].as_str().unwrap())});
        let mut device = GatewayDevice::new(&identity, None);
        let mut ask = |n: i64| {
            let f = frame(n, "POST", "/mcp", headers.clone(), br#"{"jsonrpc":"2.0","id":7,"method":"tools/call"}"#);
            device.receive(&f, 2, &store, &mut Deferred, [n as u8; 32]).calls.remove(0).call
        };
        let calls = [ask(1), ask(2), ask(3), ask(4)];
        let records = || Some(json!({"jsonrpc": "2.0", "id": 7, "result": {"note": "fern"}}));
        let mut answer = |call: u64, answer: Option<Value>, now: i64| {
            body_of(&device.answer(call, answer, now, &store, [9; 32]).unwrap())
        };

        assert_eq!(answer(calls[0], records(), 8_999), (200, records().unwrap()), "still standing");
        let (status, body) = answer(calls[1], records(), 9_000);
        assert_eq!((status, &body["error"]["code"], &body["error"]["ends"]), (401, &json!("ended"), &json!(9_000)), "its time ran out");
        pairings.revoke(id, 3).unwrap();
        for (call, reply) in [(calls[2], records()), (calls[3], None)] {
            let (status, body) = answer(call, reply, 4);
            assert_eq!((status, &body["error"]["code"]), (401, &json!("revoked")), "the person removed it");
        }
    }
}
