//! `/5` operation headers (§11.2), operation IDs and opening (§11.3), and the admission steps
//! of §11.5, with the record-layer view of a verified authority history.
//!
//! **What is here.**
//!
//! * [`OperationHeader`], [`operation_id`] and [`admit`] / [`admit_opened`]: one header against
//!   a given author view and namespace view (the earlier, caller-fed form).
//! * [`RecordAuthority`]: the record-layer view **derived from the verifier's own verdict**
//!   (`verify_history`): members and their terms, expiry and revocation, the epoch current at
//!   each authority seq, the revocation `kept`/`heads` fields, the seals each epoch object
//!   carries. Nothing is caller-supplied.
//! * [`judge_records`]: end-to-end admission of a held set of headers in fold order,
//!   opening with held keys and folding proposals (§11.6).
//! * [`EpochKey`]: an opaque epoch key, bound to its account, namespace and epoch.
//!
//! **The epoch key guarantee, and the trust boundary, exactly.** An [`EpochKey`] has private
//! fields, no accessor visible outside this crate, no `Serialize`, a redacted `Debug` and no
//! `Display`; it erases its bytes on drop (best effort: ordinary writes, `black_box`). What the
//! core guarantees:
//!
//! * it never returns epoch key bytes through its interface;
//! * a new epoch is sealed only to the recipients the verified state names (§7.1);
//! * a handle opens only headers of its own account, namespace and epoch.
//!
//! What it does **not** guarantee, by design: a grant's `shares` are part of the body the
//! controller signs, so they must be sealed before signing and the core cannot hold them back
//! until after. **Holding [`EpochKeys`] handles is therefore as trusted as holding the keys:** a
//! host that holds them can have them sealed to a member it is preparing to admit (through
//! `prepare_grant`) and read the raw key from that seal with the member's own agreement key.
//! The host is likewise trusted with the seed it supplies for a new epoch (it can recompute the
//! key from it), and with the ECDH results and vault seed it passes in. Do not hand handles to
//! code the host does not trust as much as the keys.
//!
//! A member that was provisional (§8.7) or expired when an epoch was made is not sealed to it;
//! it gets its shares by a `renew` once it is current ([`RecordAuthority::owed_shares`] lists
//! who is owed what).
//!
//! Not here: folding and live state (§11.8, §6: the domain modules), and the
//! caveated-live-writer rule of 0.3 §5 (§11.8 incorporates it; the §19 results have no code for
//! it, see the E4 report).
use super::encoding::{bounds, canonical, canonical_record, is_lower_hex, Obj};
use super::history::envelope::AuthEnvelope;
use super::history::law::Retained;
use super::history::{verify_history, MemberRecord, Objects, Persisted, State, Stop};
use super::ids::{is_key_id, AccountId};
use super::signature::RawEnvelope;
use super::suggest;
use super::terms::{valid_namespace, Access};
use super::vault::{EcdhOutput, SealedBox, VaultPublic, VaultSeed};
use super::{bad_signature, malformed, require, Failure, Reason, Result, Unknown};
use colophon_law::rules::Answer;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// `level` of a header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// A write.
    Write,
    /// A proposal.
    Propose,
}
/// A live stamp (§11.2, §11.8).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LiveStamp {
    /// The account (64 hex).
    pub account: String,
    /// Slot name.
    pub slot: String,
    /// Generation (namespace clock).
    pub generation: u64,
    /// Operation ID.
    pub operation_id: String,
}
/// A parsed and signature-checked `/5` operation header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationHeader {
    /// Exact body bytes.
    pub body: Vec<u8>,
    /// Account.
    pub account: AccountId,
    /// Namespace.
    pub namespace: String,
    /// Author member ID.
    pub author: String,
    /// Epoch.
    pub epoch: u64,
    /// Operation ID (32 hex).
    pub id: String,
    /// Clock, 1 to 2^53 − 1.
    pub clock: u64,
    /// Cited authority seq.
    pub authority: u64,
    /// `created`, spelling and ms.
    pub created: (String, i64),
    /// Level.
    pub level: Level,
    /// Previous header digest in this author's chain.
    pub previous: Option<String>,
    /// 12-byte nonce.
    pub nonce: Vec<u8>,
    /// Ciphertext including the 16-byte tag.
    pub ciphertext: Vec<u8>,
    /// Live stamp.
    pub live: Option<LiveStamp>,
    /// Unknown content in the header.
    pub unknown: Unknown,
}

fn invalid_payload(_why: &str) -> super::Failure {
    super::Failure::Refused(Reason::InvalidPayload)
}

/// The storage path of a header (§11.2).
pub fn operation_path(author: &str, namespace: &str, clock: u64, id: &str) -> String {
    format!("ops/{author}/{namespace}/{clock:012}-{id}.json")
}

impl OperationHeader {
    /// Parse a header envelope and check its shape. The signature is checked by
    /// [`OperationHeader::verify`] once the author's key is known.
    pub fn parse(envelope: &[u8]) -> Result<(Self, RawEnvelope)> {
        let mut sink = Unknown::default();
        let unknown = &mut sink;
        let env = RawEnvelope::parse(envelope, bounds::OPERATION_HEADER_BODY, false)?;
        // The fields known here are whole anyway: this is for one that is not known.
        require(super::encoding::numbers_are_whole(&env.value), "a number that is not whole, or too large")?;
        let mut o = Obj::new(env.value.clone(), "header")?;
        require(
            o.string("protocol")? == "colophon/operation/5",
            "not a colophon/operation/5 header",
        )?;
        let account = AccountId::parse(&o.string("account")?)?;
        let namespace = o.string("namespace")?;
        require(valid_namespace(&namespace), "invalid namespace")?;
        let author = o.key_id("author")?;
        let epoch = o.uint("epoch")?;
        require(epoch >= 1, "epoch starts at 1")?;
        let id = o.key_id("id")?;
        let clock = o.uint("clock")?;
        require(clock >= 1, "clock must be positive")?;
        let authority = o.uint("authority")?;
        require(authority >= 1, "authority must cite a seq")?;
        let created = o.date("created")?;
        let level = match o.string("level")?.as_str() {
            "write" => Level::Write,
            "propose" => Level::Propose,
            _ => return Err(malformed("level must be write or propose")),
        };
        let previous = match o.value("previous")? {
            Value::Null => None,
            Value::String(s) if super::encoding::is_digest(&s) => Some(s),
            _ => return Err(malformed("previous must be a digest or null")),
        };
        let nonce = o.bytes("nonce", 12)?;
        require(nonce.len() == 12, "nonce must be 12 bytes")?;
        let ciphertext = o.bytes("ciphertext", bounds::OPERATION_HEADER_BODY)?;
        require(ciphertext.len() >= 16, "ciphertext shorter than its tag")?;
        let live = match o.opt_obj("live")? {
            None => None,
            Some(mut l) => {
                let account = l.string("account")?;
                require(is_lower_hex(&account, 64), "live.account must be 64 hex")?;
                let slot = l.string("slot")?;
                require(!slot.is_empty(), "live.slot must not be empty")?;
                let generation = l.uint("generation")?;
                let operation_id = l.key_id("operationID")?;
                l.finish(unknown);
                Some(LiveStamp {
                    account,
                    slot,
                    generation,
                    operation_id,
                })
            }
        };
        if live.is_some() {
            require(
                level == Level::Write && previous.is_none(),
                "a live-stamped header has level write and previous null",
            )?;
        }
        o.finish(unknown);
        Ok((
            Self {
                body: env.body.clone(),
                account,
                namespace,
                author,
                epoch,
                id,
                clock,
                authority,
                created,
                level,
                previous,
                nonce,
                ciphertext,
                live,
                unknown: sink,
            },
            env,
        ))
    }
    /// Check that `author` and `namespace` match the storage path, and the clock and ID too.
    pub fn check_path(&self, path: &str) -> Result<()> {
        require(
            path == self.path(),
            "header does not match its path",
        )
    }
    /// Where a record with this header is stored.
    pub(crate) fn path(&self) -> String {
        operation_path(&self.author, &self.namespace, self.clock, &self.id)
    }
    /// The AES-GCM AAD (§11.2): canonical JSON of the eleven authenticated fields.
    pub fn aad(&self) -> Result<Vec<u8>> {
        canonical(&json!({
            "account": self.account.as_str(),
            "author": self.author,
            "authority": self.authority,
            "clock": self.clock,
            "created": self.created.0,
            "epoch": self.epoch,
            "id": self.id,
            "level": match self.level { Level::Write => "write", Level::Propose => "propose" },
            "namespace": self.namespace,
            "previous": self.previous,
            "protocol": "colophon/operation/5",
        }))
    }
    /// The header body digest (author chains and `kept` use it).
    pub fn digest(&self) -> String {
        super::encoding::digest(&self.body)
    }
    /// Open the ciphertext with the epoch key and check the plaintext against the header and
    /// its content-derived ID (§11.3). `v1`: the library is a 1.0 library. Returns the plaintext object.
    pub fn open(&self, epoch_key: &[u8; 32], v1: bool) -> Result<Value> {
        open_plaintext(
            epoch_key,
            &self.aad()?,
            &Sealed {
                v1,
                namespace: &self.namespace,
                author: &self.author,
                epoch: self.epoch,
                id: &self.id,
                clock: self.clock,
                authority: self.authority,
                created: &self.created.0,
                nonce: &self.nonce,
                ciphertext: &self.ciphertext,
            },
        )
    }
    /// Verify the header's `raw` signature under the author's member key.
    pub fn verify(env: &RawEnvelope, author_signing: &[u8]) -> Result<()> {
        env.verify(author_signing)
            .map_err(|e| bad_signature(e.to_string()))
    }
}

/// The fields of a header that opening a ciphertext needs, `/5` or `/3` alike.
struct Sealed<'a> {
    v1: bool,
    namespace: &'a str,
    author: &'a str,
    epoch: u64,
    id: &'a str,
    clock: u64,
    authority: u64,
    created: &'a str,
    nonce: &'a [u8],
    ciphertext: &'a [u8],
}
/// AES-256-GCM open with `aad`, then the §11.3 checks: the plaintext is canonical-parseable
/// JSON with exactly the seven fields, its ID, clock, authority and date match the header, and
/// its content-derived ID verifies. In a 1.0 library the bytes are also the one spelling of what
/// they say ([`canonical_record`]). Every failure after decryption is `invalidPayload`.
fn open_plaintext(epoch_key: &[u8; 32], aad: &[u8], h: &Sealed<'_>) -> Result<Value> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher =
        aes_gcm::Aes256Gcm::new_from_slice(epoch_key).map_err(|_| malformed("epoch key"))?;
    if h.nonce.len() != 12 {
        return Err(invalid_payload("nonce length"));
    }
    let plain = cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(h.nonce),
            Payload {
                msg: h.ciphertext,
                aad,
            },
        )
        .map_err(|_| invalid_payload("decryption failed"))?;
    let check = || -> Result<Value> {
        let value =
            super::encoding::strict_parse(&plain).map_err(|_| invalid_payload("plaintext JSON"))?;
        if h.v1 {
            require(canonical_record(&value)? == plain, "plaintext is not canonical")?;
        }
        let mut o = Obj::new(value.clone(), "plaintext")?;
        let id = o.string("id")?;
        let _kind = o.string("kind")?;
        let _v = o.uint("v")?;
        let clock = o.uint("clock")?;
        let authority = o.uint("authority")?;
        let created = o.string("created")?;
        let _payload = o.value("payload")?;
        o.finish_closed()?;
        require(
            id == h.id && clock == h.clock && authority == h.authority && created == h.created,
            "plaintext does not match the header",
        )?;
        require(
            operation_id(h.v1, h.namespace, h.author, h.epoch, h.nonce, &value)? == h.id,
            "operation ID",
        )?;
        Ok(value)
    };
    check().map_err(|_| invalid_payload("plaintext"))
}

/// The operation ID (§11.3): first 32 hex of SHA-256 of canonical
/// `{"purpose":"colophon/operation-id/3","namespace","author","epoch","nonce","operation"}`,
/// `nonce` as twelve integer octets and `operation` the plaintext with `id` set to `""`. A 1.0
/// library (`v1`) spells the numbers as its records do.
pub fn operation_id(
    v1: bool,
    namespace: &str,
    author: &str,
    epoch: u64,
    nonce: &[u8],
    plaintext: &Value,
) -> Result<String> {
    let mut operation = plaintext.clone();
    let map = operation
        .as_object_mut()
        .ok_or_else(|| malformed("plaintext is not an object"))?;
    map.insert("id".into(), Value::String(String::new()));
    let preimage = json!({
        "purpose": "colophon/operation-id/3",
        "namespace": namespace,
        "author": author,
        "epoch": epoch,
        "nonce": nonce,
        "operation": operation,
    });
    Ok(super::encoding::digest(&plaintext_bytes(v1, &preimage)?)[..32].to_string())
}

/// The bytes of a plaintext as a record of a 1.0 library (`v1`) or of an older one holds them.
pub(crate) fn plaintext_bytes(v1: bool, value: &Value) -> Result<Vec<u8>> {
    if v1 { canonical_record(value) } else { canonical(value) }
}

/// What the record layer knows about the author when deciding admission (a given view).
#[derive(Clone, Debug)]
pub struct AuthorView {
    /// The member's records access in this namespace at the cited authority (`None`: none).
    pub access: Option<Access>,
    /// The member's latest verified expiry, ms.
    pub expires_ms: Option<i64>,
    /// The seq of the member's revocation, if revoked.
    pub revoked_seq: Option<u64>,
    /// The outcome of the §9.5 walk for this header (kept or not), computed by the caller.
    pub kept: Kept,
    /// The member's remaining `writes` budget (`None`: unbounded).
    pub writes_left: Option<u64>,
    /// The member was added by an activation that isn't final yet: its records are held
    /// `authorityBehind` (§8.7, revision 6).
    pub provisional: bool,
}
/// The revocation walk outcome for one header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// In `kept` or reached by the walk.
    Kept,
    /// Not kept.
    NotKept,
    /// The walk could not be completed: a missing intermediate header.
    Incomplete,
}
/// The namespace and replica state admission compares against.
#[derive(Clone, Debug)]
pub struct NamespaceView {
    /// The highest seq of this replica's verified authority.
    pub authority_seq: u64,
    /// The seq of an unresolved fork, if any.
    pub fork_seq: Option<u64>,
    /// The current epoch of the namespace at the cited seq.
    pub epoch_at_cited: u64,
    /// The highest clock the bound of 1,024 is measured from ([`Reach`]).
    pub highest_clock: u64,
}
/// An admission decision before opening (§11.5 steps 1–8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Admitted; reserves one budget slot.
    Admitted,
    /// Refused with a reason.
    Refused(Reason),
    /// Held with a reason (`revokedBackdated`, `authorityBehind`, `unavailable`).
    Held(&'static str),
    /// An unknown condition operator decided the after-opening check (§10.4).
    NewerFormat,
}

/// §11.5 after opening: a kind outside the member's `kinds`, or a `conditions` predicate that
/// is false on the payload, is refused `outOfScope` (and still reserves its slot); an unknown
/// operator that decides the result is `newerFormat`.
pub fn admit_opened(
    plaintext: &Value,
    entry: &super::terms::RecordsEntry,
    terms: &super::terms::Terms,
) -> Admission {
    let kind = plaintext
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // A suggestion of several records asks for the right to suggest each of them, and for no other.
    if kind == suggest::KIND {
        let each = plaintext["payload"]["children"].as_array().into_iter().flatten();
        return each
            .map(|child| admit_opened(child, entry, terms))
            .find(|admission| *admission != Admission::Admitted)
            .unwrap_or(Admission::Admitted);
    }
    if entry
        .kinds
        .as_ref()
        .is_some_and(|k| !k.iter().any(|x| x == kind))
    {
        return Admission::Refused(Reason::OutOfScope);
    }
    let payload = plaintext.get("payload").unwrap_or(&Value::Null);
    if kind == crate::imports::BATCH_KIND {
        if let Some(children) = payload["children"].as_array() {
            // A batch gives nobody more than an operation of their own would: every record in it
            // is held to the kinds and conditions that hold the batch.
            for child in children {
                let admission = admit_opened(child, entry, terms);
                if admission != Admission::Admitted {
                    return admission;
                }
            }
        }
        // An older batch lists files beside its children: each publishes one.
        for manifest in payload["blobs"].as_array().into_iter().flatten() {
            let published = serde_json::json!({"kind": "colophon.blobPublish", "payload": {"manifest": manifest}});
            let admission = admit_opened(&published, entry, terms);
            if admission != Admission::Admitted {
                return admission;
            }
        }
    }
    match terms.conditions_on(payload) {
        super::terms::Truth::True => Admission::Admitted,
        super::terms::Truth::False => Admission::Refused(Reason::OutOfScope),
        super::terms::Truth::Unknown => Admission::NewerFormat,
    }
}

/// Whether a member may answer a proposal (§11.6): it may write each kind the proposal holds there, and
/// to accept it, exactly what the proposal says.
pub(crate) fn may_resolve(
    p: &ProposalStatus,
    entry: &super::terms::RecordsEntry,
    terms: &super::terms::Terms,
    accept: bool,
) -> bool {
    let unlimited = entry.kinds.is_none() && terms.conditions().is_none();
    entry.access >= Access::Write
        && entry.kinds.as_ref().is_none_or(|k| p.records().iter().all(|(kind, _)| k.iter().any(|x| x == kind)))
        && (!accept
            || unlimited
            || admit_opened(&serde_json::json!({"kind": p.kind, "payload": p.payload}), entry, terms)
                == Admission::Admitted)
}

/// How far above the highest clock before it that counts a record's may be (§11.4).
pub(crate) const CLOCK_AHEAD: u64 = 1_024;

/// §11.5 steps 1–8, in order, after the signature, binding, format and path checks.
pub fn admit(header: &OperationHeader, author: &AuthorView, ns: &NamespaceView) -> Admission {
    let needed = match header.level {
        Level::Write => Access::Write,
        Level::Propose => Access::Propose,
    };
    if author.access.is_none_or(|a| a < needed) {
        return Admission::Refused(Reason::NotGranted);
    }
    if author.expires_ms.is_some_and(|e| header.created.1 > e) {
        return Admission::Refused(Reason::Expired);
    }
    if let Some(revoked) = author.revoked_seq {
        // A record citing the revocation or later is refused whatever the walk says: a kept
        // record citing it is refused too (§9.5), so an incomplete walk can't change that.
        if header.authority >= revoked {
            return Admission::Refused(Reason::Revoked);
        }
        match author.kept {
            Kept::Kept => {}
            Kept::Incomplete => return Admission::Held("unavailable"),
            Kept::NotKept => return Admission::Held("revokedBackdated"),
        }
    }
    if author.provisional
        || header.authority > ns.authority_seq
        || ns.fork_seq.is_some_and(|f| header.authority >= f)
    {
        return Admission::Held("authorityBehind");
    }
    if header.epoch != ns.epoch_at_cited {
        return Admission::Refused(Reason::WrongEpoch);
    }
    if header.clock > ns.highest_clock.saturating_add(CLOCK_AHEAD) {
        return Admission::Refused(Reason::ClockJump);
    }
    if author.writes_left == Some(0) {
        return Admission::Refused(Reason::BudgetSpent);
    }
    Admission::Admitted
}

/// Helper for callers: true when `s` is a member ID.
pub fn is_member_id(s: &str) -> bool {
    is_key_id(s)
}

// ---------------------------------------------------------------------------------------------
// Epoch keys.

/// The HPKE `info` and AAD of an epoch seal (§11.1):
/// `colophon/epoch/3\n<account-prefix>\n<namespace>\n<epoch>\n<recipientID>`, `<account-prefix>` the
/// first 32 characters of the account ID.
pub fn epoch_info(account: &AccountId, namespace: &str, epoch: u64, recipient: &str) -> Vec<u8> {
    format!(
        "colophon/epoch/3\n{}\n{namespace}\n{epoch}\n{recipient}",
        &account.as_str()[..32]
    )
    .into_bytes()
}

fn erase(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(&*bytes);
}

/// A namespace epoch key (§11.1) bound to the account, namespace and epoch it was made or
/// opened for. See the file header for exactly what is guaranteed.
///
/// ```compile_fail
/// fn read(k: &colophon_core::v05::records::EpochKey) -> [u8; 32] {
///     k.key // the field is private
/// }
/// ```
pub struct EpochKey {
    account: AccountId,
    namespace: String,
    epoch: u64,
    key: [u8; 32],
}
impl EpochKey {
    /// Wrap key bytes the core made or opened. Crate-internal.
    pub(crate) fn from_secret(
        account: &AccountId,
        namespace: &str,
        epoch: u64,
        key: [u8; 32],
    ) -> Self {
        Self {
            account: account.clone(),
            namespace: namespace.to_string(),
            epoch,
            key,
        }
    }
    /// The key bytes, for the functions of this crate that seal or encrypt with them. Not
    /// visible to a caller of the library.
    pub(crate) fn expose(&self) -> &[u8; 32] {
        &self.key
    }
    /// The account.
    pub fn account(&self) -> &AccountId {
        &self.account
    }
    /// The namespace.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
    /// The epoch number.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    /// What the entry that introduces the epoch says of this key.
    pub(crate) fn check(&self) -> String {
        crate::v05::members::epoch_check(&self.account, &self.namespace, self.epoch, &self.key)
    }
    fn binds(&self, account: &AccountId, namespace: &str, epoch: u64) -> bool {
        &self.account == account && self.namespace == namespace && self.epoch == epoch
    }
    /// Open a `/5` header with this key (§11.3). A header of another account, namespace or
    /// epoch is refused before any decryption. `v1` as in [`OperationHeader::open`].
    pub fn open(&self, header: &OperationHeader, v1: bool) -> Result<Value> {
        require(
            self.binds(&header.account, &header.namespace, header.epoch),
            "the key is for another account, namespace or epoch",
        )?;
        header.open(&self.key, v1)
    }
}
impl Clone for EpochKey {
    fn clone(&self) -> Self {
        Self {
            account: self.account.clone(),
            namespace: self.namespace.clone(),
            epoch: self.epoch,
            key: self.key,
        }
    }
}
impl Drop for EpochKey {
    fn drop(&mut self) {
        erase(&mut self.key);
    }
}
impl std::fmt::Debug for EpochKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EpochKey({}/{}, ..)", self.namespace, self.epoch)
    }
}

/// The epoch keys one holder has, by `(namespace, epoch)`, for one account. The first key
/// inserted fixes the account; a key bound to another account is refused, never substituted.
#[derive(Debug, Default)]
pub struct EpochKeys {
    account: Option<AccountId>,
    keys: BTreeMap<(String, u64), EpochKey>,
}
impl EpochKeys {
    /// No keys.
    pub fn new() -> Self {
        Self::default()
    }
    /// Add a key (replacing an equal `(namespace, epoch)` of the same account). A key of
    /// another account than the keys already held is `malformed`.
    pub fn insert(&mut self, key: EpochKey) -> Result<()> {
        match &self.account {
            Some(a) => require(a == &key.account, "a key of another account")?,
            None => self.account = Some(key.account.clone()),
        }
        self.keys.insert((key.namespace.clone(), key.epoch), key);
        Ok(())
    }
    /// The key for `(namespace, epoch)` of `account`, if held.
    pub fn get(&self, account: &AccountId, namespace: &str, epoch: u64) -> Option<&EpochKey> {
        self.keys
            .get(&(namespace.to_string(), epoch))
            .filter(|k| k.binds(account, namespace, epoch))
    }
    /// How many keys are held.
    pub fn len(&self) -> usize {
        self.keys.len()
    }
    /// True when none is held.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
    /// The keys held for `namespace`, oldest epoch first. Crate-private, like the bytes.
    pub(crate) fn of_namespace<'a>(
        &'a self,
        namespace: &'a str,
    ) -> impl Iterator<Item = &'a EpochKey> {
        self.keys
            .iter()
            .filter(move |((n, _), _)| n == namespace)
            .map(|(_, k)| k)
    }
}

// ---------------------------------------------------------------------------------------------
// The record-layer view of a verified authority history.

/// A recipient the verified state names for a new epoch (§7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    /// The recipient ID: a member ID, or the vault ID (the key ID of the vault's signing point).
    pub id: String,
    /// The agreement point sealed to.
    pub agreement: Vec<u8>,
    /// True for the vault.
    pub vault: bool,
}
/// One epoch a member is owed a share of (see [`RecordAuthority::owed_shares`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwedShare {
    /// The member ID.
    pub member: String,
    /// The namespace.
    pub namespace: String,
    /// The epoch.
    pub epoch: u64,
    /// The member is provisional (its activation is not final yet).
    pub provisional: bool,
}
/// What an ECDH needs to open an epoch seal: the peer point to agree with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealRequest {
    /// The seal's ephemeral point: the peer for the host's ECDH with the recipient's key.
    pub enc: Vec<u8>,
    /// The recipient's agreement point.
    pub recipient: Vec<u8>,
}
#[derive(Clone, Debug)]
struct RevokeInfo {
    kept: BTreeSet<String>,
    heads: Vec<(String, String)>,
}

/// The record layer's view of an account, derived from the verifier's verdict over the held
/// authority objects. It holds the folded state, the verified branch's epoch introductions and
/// seals, and each revocation's `kept` and `heads`.
#[derive(Clone, Debug)]
pub struct RecordAuthority {
    modules: crate::domain::ModuleRegistry,
    /// The paths of records held whose clocks don't count here, as no home has them. One whose writer is in has no effect.
    uncounted: std::sync::Arc<BTreeSet<String>>,
    state: State,
    authority_seq: u64,
    fork_seq: Option<u64>,
    stop: Option<Stop>,
    namespaces: Vec<String>,
    introductions: Vec<(u64, String, u64)>,
    sealed: BTreeMap<(String, u64), BTreeMap<String, Vec<SealedBox>>>,
    /// What each epoch's key must hash to, from the entry that introduced it (1.0 libraries).
    checks: BTreeMap<(String, u64), String>,
    revokes: BTreeMap<String, RevokeInfo>,
    member_links: BTreeMap<String, Vec<u64>>,
    /// Member ID to its index in `state.members()`, the first record for that ID, so that
    /// finding a record's author does not hash every member's key once per record.
    member_index: BTreeMap<String, usize>,
    /// The state under the laws before an entry that keeps only what they allowed, by its seq.
    before: BTreeMap<u64, std::sync::OnceLock<Option<Box<State>>>>,
}

fn entry_value(bytes: &[u8]) -> Option<(String, Value)> {
    let env = AuthEnvelope::parse(
        bytes,
        bounds::AUTHORITY_BODY,
        bounds::AUTHORITY_BODY.saturating_mul(2),
        false,
    )
    .ok()?;
    Some((env.digest, env.value))
}

impl RecordAuthority {
    /// Select the data modules for record admission, including validation of live slots.
    pub fn with_modules(mut self, modules: crate::domain::ModuleRegistry) -> Self {
        self.modules = modules;
        self
    }

    /// Judge as if the clocks of the records at these paths counted for nothing.
    pub(crate) fn leaving_uncounted(mut self, uncounted: std::sync::Arc<BTreeSet<String>>) -> Self {
        self.uncounted = uncounted;
        self
    }

    pub(crate) fn uncounted(&self) -> &std::sync::Arc<BTreeSet<String>> {
        &self.uncounted
    }

    /// Whether the law lets this record's author write it at the record's own date, as
    /// a reader judges it, for a home that stores it. An error where that turns on a rule this
    /// version cannot run. Yes for what only a reader that holds the other records can judge: one
    /// that cites a later entry than this history has, and one a change of law may have kept.
    pub fn law_on_record(&self, header: &OperationHeader) -> Result<bool> {
        let Some(member) = self.member(&header.author) else {
            return Ok(false);
        };
        let closed = self.state().retained_write(
            &header.author,
            &header.namespace,
            header.level == Level::Propose,
            header.authority,
            header.created.1,
            &header.digest(),
            |_| None,
        );
        if header.authority > self.authority_seq() || member.revoked_seq.is_some() || closed.is_some() {
            return Ok(true);
        }
        let needed = match header.level {
            Level::Write => Access::Write,
            Level::Propose => Access::Propose,
        };
        super::history::law::decided(self.state().member_answers_records_at(
            &header.author,
            &header.namespace,
            needed,
            header.created.1,
        ))
    }

    /// Whether member `id` may hand records of `namespace` to a home now ([`crate::v05::calls::verify_home_write`]).
    pub fn member_may_store(&self, id: &str, namespace: &str, at_ms: i64) -> bool {
        [Access::Propose, Access::Write].into_iter().any(|need| self.state().may_store(id, namespace, need, at_ms))
    }

    /// Whether this record's writer may write there now at the record's level. A home takes as many of those as come:
    /// the writer could hand them in itself.
    pub fn writer_may_now(&self, header: &OperationHeader, at_ms: i64) -> bool {
        let need = match header.level {
            Level::Write => Access::Write,
            Level::Propose => Access::Propose,
        };
        let held = |m: &MemberRecord| m.revoked_seq.is_none()
            && m.terms.records().is_some_and(|r| r.iter().any(|e| e.namespace == header.namespace && e.access >= need));
        self.member(&header.author).is_some_and(held)
            && self.state().member_granted_at(&header.author, false, at_ms)
            && self.state().could_write(&header.author, &header.namespace, need, at_ms)
    }

    /// Whether the law's own rules name this key, for more than recovery: it decides what the library is, and a home
    /// sets it no limits of its own.
    pub fn keeps_the_library(&self, id: &str) -> bool {
        self.state().controller_in_law(id)
    }

    /// What the law says of a member's record at its date: the law before entry `seq`, or
    /// today's. Yes where the law before it could refuse nothing the entry keeps.
    pub(crate) fn answers_before(&self, seq: Option<u64>, id: &str, ns: &str, need: Access, at_ms: i64) -> Answer {
        let state = match seq.map(|seq| (seq, self.before.get(&seq))) {
            None => &self.state,
            // No entry of this history that keeps anything so.
            Some((_, None)) => return Answer::No,
            Some((seq, Some(was))) => match was.get_or_init(|| self.state.as_before(seq).map(Box::new)) {
                Some(state) => state,
                None => return Answer::Yes,
            },
        };
        state.member_answers_records_at(id, ns, need, at_ms)
    }

    pub(crate) fn modules(&self) -> &crate::domain::ModuleRegistry {
        &self.modules
    }

    /// Whether `kind`, or a record it carries, is one that `member` may only suggest
    /// ([`crate::domain::DomainModule::suggested_only`]). Never in a section with declared kinds: how a suggestion there is read
    /// and accepted is part of the frozen format. A member that is out is still what it was: its key never comes back.
    pub(crate) fn only_suggests(&self, namespace: &str, kind: &str, payload: &Value, member: &str) -> bool {
        if self.kinds(namespace).is_some() || self.modules.module(namespace).is_none() {
            return false;
        }
        let writer = self.member(member).map(|m| super::account::model_kind(&m.request.kind));
        // Whoever is no member states nothing.
        let states = |kind: &str| writer.is_none_or(|writer| self.modules.only_suggests(namespace, kind, writer));
        super::account::carries(&states, kind, payload, 0)
    }

    pub(crate) fn live_slot(&self, namespace: &str, kind: &str, payload: &Value) -> Option<String> {
        self.modules.module(namespace)?.live_slot(kind, payload)
    }

    /// Run the history verifier over `objects` at `now_ms` and take the record-layer view of
    /// its verdict. An unauthenticated suffix leaves its verified prefix writable. A held entry
    /// or an unresolved fork leaves the verified prefix (the fork seq is kept: §11.5 step 4).
    pub fn from_objects(objects: &Objects, now_ms: i64) -> Result<Self> {
        let verdict = verify_history(objects, &Persisted::default(), now_ms);
        if let Some(Stop::Failed { failure, .. }) = &verdict.stop {
            if !verdict.unverified_suffix {
                return Err(failure.clone());
            }
        }
        Self::from_verdict(objects, verdict)
    }
    /// The record-layer view of a verdict the caller already holds, over the same `objects`
    /// the verdict was made from (the account layer's, which resumes from persisted state).
    /// A verdict that holds no genesis is refused. One that stopped with a failure after its
    /// genesis gives the view of the verified prefix. For an authenticated failure,
    /// [`RecordAuthority::require_clean`] returns the failure.
    pub(crate) fn from_verdict(
        objects: &Objects,
        verdict: super::history::Verdict,
    ) -> Result<Self> {
        let state = verdict
            .state
            .clone()
            .ok_or_else(|| malformed("the held objects hold no genesis"))?;
        let fork_seq = match &verdict.stop {
            Some(Stop::Fork { seq }) => Some(*seq),
            _ => None,
        };
        let seq_of: BTreeMap<&str, u64> = verdict
            .branch
            .iter()
            .enumerate()
            .map(|(i, d)| (d.as_str(), i as u64 + 1))
            .collect();
        let mut by_seq: BTreeMap<u64, Value> = BTreeMap::new();
        for bytes in &objects.entries {
            if let Some((digest, value)) = entry_value(bytes) {
                if let Some(seq) = seq_of.get(digest.as_str()) {
                    by_seq.insert(*seq, value);
                }
            }
        }
        let namespaces = state.namespaces().to_vec();
        let mut introductions = Vec::new();
        let mut sealed: BTreeMap<(String, u64), BTreeMap<String, Vec<SealedBox>>> = BTreeMap::new();
        let mut checks = BTreeMap::new();
        let mut revokes = BTreeMap::new();
        let mut member_links: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        // What a change of law carries counts from the entry that puts it in force. A change
        // that waits, or was cancelled, gives nobody anything.
        let mut waiting: BTreeMap<String, &Value> = BTreeMap::new();
        for (seq, entry) in &by_seq {
            let mut v = entry;
            let kind = v.get("kind").and_then(Value::as_str);
            if kind == Some("law") {
                match v.get("operation").and_then(Value::as_str) {
                    Some("propose" | "proposeRecovery") => {
                        waiting.insert(verdict.branch[(*seq - 1) as usize].clone(), v);
                        continue;
                    }
                    Some("enact") => {
                        let proposal = v.get("proposal").and_then(Value::as_str);
                        let Some(change) = proposal.and_then(|id| waiting.get(id)) else {
                            continue;
                        };
                        v = change;
                    }
                    _ => {}
                }
            }
            if kind == Some("member.link") {
                if let Some(link) = v
                    .get("proof")
                    .and_then(|proof| super::member_link::MemberLink::parse(proof).ok())
                {
                    member_links.entry(link.member).or_default().push(*seq);
                }
            }
            if kind == Some("law") {
                for proof in v
                    .get("links")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Ok(link) = super::member_link::MemberLink::parse(proof) {
                        member_links.entry(link.member).or_default().push(*seq);
                    }
                }
            }
            // A change of law that admits members carries each one's shares with it.
            let admitted: Vec<Value> = if kind == Some("law") {
                ["members", "access"]
                    .into_iter()
                    .filter_map(|field| v.get(field).and_then(Value::as_array))
                    .flatten()
                    .filter_map(|m| m.get("shares").and_then(Value::as_array))
                    .flatten()
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            for (field, introduces) in [("epochs", true), ("shares", false)] {
                let items = if !introduces && kind == Some("law") {
                    admitted.as_slice()
                } else if matches!(
                    (kind, introduces),
                    (
                        Some("rekey" | "revoke" | "namespace.add" | "namespace.add.v2"),
                        true
                    ) | (Some("grant" | "renew" | "widen"), false)
                ) {
                    match v.get(field).and_then(Value::as_array) {
                        Some(items) => items.as_slice(),
                        None => continue,
                    }
                } else {
                    continue;
                };
                for item in items {
                    let (Some(ns), Some(epoch)) = (
                        item.get("namespace").and_then(Value::as_str),
                        item.get("epoch").and_then(Value::as_u64),
                    ) else {
                        continue;
                    };
                    let key = (ns.to_string(), epoch);
                    let recipients = if introduces {
                        introductions.push((*seq, ns.to_string(), epoch));
                        if let Some(check) = item.get("check").and_then(Value::as_str) {
                            checks.insert(key.clone(), check.to_string());
                        }
                        sealed.entry(key).or_default()
                    } else if let Some(recipients) = sealed.get_mut(&key) {
                        recipients
                    } else {
                        continue;
                    };
                    let Some(seals) = item.get("seals").and_then(Value::as_object) else {
                        continue;
                    };
                    for (rid, sb) in seals {
                        if let Ok(sb) = super::encoding::from_signed::<SealedBox>(sb) {
                            // Every one is kept: a later share repairs a bad one, and
                            // never takes the place of a good one.
                            let held = recipients.entry(rid.clone()).or_default();
                            if !held.contains(&sb) {
                                held.push(sb);
                            }
                        }
                    }
                }
            }
            // A revoke names what is kept of the member's writing; so does each member a
            // change of law ends (`removed`).
            let ended: Vec<&Value> = match kind {
                Some("revoke") => vec![v],
                Some("law") => v
                    .get("removed")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .collect(),
                _ => Vec::new(),
            };
            for v in ended {
                let member = v.get("member").and_then(Value::as_str);
                if let Some(member) = member {
                    let kept = v
                        .get("kept")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(|d| d.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let heads = v
                        .get("heads")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(|h| {
                                    Some((
                                        h.get("namespace")?.as_str()?.to_string(),
                                        h.get("digest")?.as_str()?.to_string(),
                                    ))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    // A member ends once: a change that waited meanwhile may name it again.
                    revokes.entry(member.to_string()).or_insert(RevokeInfo { kept, heads });
                }
            }
        }
        let mut member_index = BTreeMap::new();
        for (i, m) in state.members().iter().enumerate() {
            member_index.entry(m.request.member_id()).or_insert(i);
        }
        let before = state.asks_before().map(|seq| (seq, std::sync::OnceLock::new())).collect();
        Ok(Self {
            modules: Default::default(),
            uncounted: Default::default(),
            authority_seq: verdict.branch.len() as u64,
            state,
            fork_seq,
            stop: if verdict.unverified_suffix {
                None
            } else {
                verdict.stop
            },
            namespaces,
            introductions,
            sealed,
            checks,
            revokes,
            member_links,
            member_index,
            before,
        })
    }

    /// Whether a record cited authority this home still needs for its namespace, author or
    /// kind. The citation alone is insufficient: an unrelated entry also advances that seq.
    pub(crate) fn needs_authority(
        &self,
        header: &OperationHeader,
        keys: &EpochKeys,
        acked: u64,
        prefix: Option<&State>,
    ) -> bool {
        if header.authority <= acked {
            return false;
        }
        let namespace = &header.namespace;
        if self.epoch_at(namespace, acked) != Some(header.epoch)
            || self.member_links.get(&header.author).is_some_and(|seqs| {
                seqs.iter()
                    .any(|seq| acked < *seq && *seq <= header.authority)
            })
        {
            return true;
        }
        let Some(member) = self.member(&header.author) else {
            return true;
        };
        if self.state.adopted()
            && !prefix.is_some_and(|s| s.member_granted_at(&header.author, false, header.created.1))
        {
            return true;
        }
        let Some(grant) = member.record_entry_at(namespace, acked) else {
            return true;
        };
        let needed = match header.level {
            Level::Write => Access::Write,
            Level::Propose => Access::Propose,
        };
        let expiry = member
            .renewals
            .iter()
            .rev()
            .find(|(seq, _)| *seq <= acked)
            .map(|(_, expiry)| *expiry)
            .or_else(|| member.terms.expires_ms());
        if grant.access < needed || expiry.is_some_and(|expiry| header.created.1 > expiry) {
            return true;
        }
        let changed_kinds = self
            .state
            .kinds_changed_between(namespace, acked, header.authority);
        let restricted = grant.kinds.is_some()
            && member.record_entry_at(namespace, header.authority) != Some(grant);
        if !changed_kinds && !restricted {
            return false;
        }
        let Some(plaintext) = keys
            .get(&header.account, namespace, header.epoch)
            .and_then(|key| key.open(header, self.state.is_v1()).ok())
        else {
            // Without the epoch key, the record's kind cannot be proved independent.
            return true;
        };
        let Some(kind) = plaintext.get("kind").and_then(Value::as_str) else {
            return true;
        };
        let document = |seq| {
            self.state
                .kind_at(namespace, kind, seq)
                .map(|kind| &kind.document)
        };
        (changed_kinds && document(acked) != document(header.authority))
            || (restricted && admit_opened(&plaintext, grant, &member.terms) != Admission::Admitted)
    }
    /// Whether an opened record, or one an import batch carries, is of a kind whose document at
    /// the authority it cites is written in a later language than this reader knows.
    pub(crate) fn of_newer_kind(&self, namespace: &str, cited: u64, plaintext: &Value) -> bool {
        let newer = |record: &Value| {
            record["kind"]
                .as_str()
                .and_then(|kind| self.state.kind_at(namespace, kind, cited))
                .is_some_and(|kind| !kind.readable())
        };
        newer(plaintext)
            || ([crate::imports::BATCH_KIND, suggest::KIND].iter().any(|kind| plaintext["kind"] == *kind)
                && plaintext["payload"]["children"]
                    .as_array()
                    .is_some_and(|children| children.iter().any(newer)))
    }
    /// Whether a record of a 1.0 library has something in it that only a later version reads: a
    /// field of its header, another version of the plaintext, or a kind of the engine's own that
    /// this one does not have.
    pub(super) fn in_later_form(&self, header: &OperationHeader, plaintext: &Value) -> bool {
        self.state.is_v1()
            && (!header.unknown.is_empty()
                || plaintext["v"] != 1
                || self.reads_built_in(header, plaintext).is_none())
    }
    /// Whether the payload of an engine kind is what that kind holds in a 1.0 library, with no
    /// other field; `None` for an engine kind this version does not have. A kind of an app is
    /// read where it is folded.
    fn reads_built_in(&self, header: &OperationHeader, plaintext: &Value) -> Option<bool> {
        let (kind, payload) = (plaintext["kind"].as_str().unwrap_or_default(), &plaintext["payload"]);
        Some(match kind {
            "colophon.accept" | "colophon.decline" => {
                payload.as_object().is_some_and(|fields| fields.len() == 1) && resolution_targets(plaintext).is_some()
            }
            super::account::take_back::KIND => {
                payload.as_object().is_some_and(|fields| fields.len() == 2)
                    && super::account::take_back::named(payload).is_some()
            }
            crate::imports::BATCH_KIND => {
                crate::imports::read_batch(&header.namespace, header.level == Level::Propose, payload).is_ok()
            }
            // Whether a suggestion may compare (`was`) or skip (`ifThere`) is asked of the kinds
            // there are now, not of those where it was made. The two are the same: a section gets
            // kinds with the entry that adds it or never, and it is added once (the law cases
            // "A section made without kinds never gets them" and "A section is made once").
            suggest::KIND => {
                header.level == Level::Propose
                    && suggest::read(payload, self.kinds(&header.namespace).is_some()).is_ok()
            }
            kind if crate::imports::blob_kind(kind) => crate::imports::read_blob_operation(kind, payload).is_ok(),
            // For the alternatives of an older import, which a 1.0 library has none of.
            "colophon.resolveHistorical" => false,
            kind if kind.starts_with("colophon.") => return None,
            _ => true,
        })
    }
    /// What the fold would silently leave out of an import into a 1.0 library, for whoever wrote it
    /// or for the shape of what it brings, is refused before it takes a place or a slot. A section
    /// without kinds is read by its module, which only the fold has.
    fn admit_import(&self, header: &OperationHeader, plaintext: &Value, terms: &super::terms::Terms) -> Admission {
        if plaintext["kind"] != crate::imports::BATCH_KIND {
            return Admission::Admitted;
        }
        // Nor does the fold take one from a member held to conditions.
        if !terms.import() || terms.conditions().is_some() {
            return Admission::Refused(Reason::NotGranted);
        }
        let child = &plaintext["payload"]["children"][0];
        let kind = child["kind"].as_str().unwrap_or_default();
        let declared = self.state.kind_at(&header.namespace, kind, header.authority);
        let has_shape = self.kinds(&header.namespace).is_none()
            || crate::imports::blob_kind(kind)
            || crate::imports::check_declared(&header.namespace, declared, &child["payload"]).is_ok();
        if has_shape { Admission::Admitted } else { Admission::Refused(Reason::InvalidPayload) }
    }
    /// Whether a record this version cannot read holds up nothing but itself: what is new is in
    /// the record, and it is only a suggestion or an agent wrote it. Whoever may only suggest
    /// could otherwise keep the library from being closed, or an import from being taken back.
    pub(crate) fn stands_alone(&self, record: &Judged) -> bool {
        record.outcome == Outcome::NewerFormat
            && record.plaintext.is_some()
            && (record.level == Some(Level::Propose)
                || record.author.as_deref().and_then(|id| self.member(id))
                    .is_some_and(|m| m.request.kind == super::members::MemberKind::Agent))
    }
    /// Whether the verified prefix is writable. Unauthenticated suffix diagnostics do not
    /// block a write. A held entry is `unavailable` and a fork is `refused:fork`.
    pub fn require_clean(&self) -> Result<()> {
        match &self.stop {
            None => Ok(()),
            Some(Stop::Held { why, .. }) => Err(Failure::Unavailable(format!("held: {why}"))),
            Some(Stop::Fork { .. }) => Err(Failure::Refused(Reason::Fork)),
            Some(Stop::Failed { failure, .. }) => Err(failure.clone()),
        }
    }
    /// The account.
    pub fn account(&self) -> &AccountId {
        self.state.account()
    }
    /// The folded state at the last verified entry.
    pub fn state(&self) -> &State {
        &self.state
    }
    /// The highest verified seq.
    pub fn authority_seq(&self) -> u64 {
        self.authority_seq
    }
    /// The seq of an unresolved fork, if any.
    pub fn fork_seq(&self) -> Option<u64> {
        self.fork_seq
    }
    /// Declared namespaces: the genesis's and those a `namespace.add` declared since.
    pub fn namespaces(&self) -> &[String] {
        &self.namespaces
    }
    /// The kind documents of a namespace declared with them.
    pub fn kinds(&self, namespace: &str) -> Option<&std::sync::Arc<super::kinds::Kinds>> {
        self.state.kinds(namespace)
    }
    /// A member by ID (revoked members included).
    pub fn member(&self, id: &str) -> Option<&MemberRecord> {
        self.member_index
            .get(id)
            .and_then(|&i| self.state.members().get(i))
            // An index that is not of this state finds nobody, never someone else.
            .filter(|m| m.request.member_id() == id)
    }
    /// The epoch of `namespace` current at authority seq `seq` (§11.5 step 5): the highest
    /// epoch introduced at or before it. `None` before the first.
    pub fn epoch_at(&self, namespace: &str, seq: u64) -> Option<u64> {
        self.introductions
            .iter()
            .filter(|(s, n, _)| *s <= seq && n == namespace)
            .map(|(_, _, e)| *e)
            .max()
    }
    /// True while the vault is retiring (§8.3): hosts MUST NOT introduce epochs.
    pub fn vault_retiring(&self) -> bool {
        self.state.vault_retiring()
    }
    /// Members owed shares: each current (not revoked) member with a `records` entry for a
    /// namespace and an epoch of it that no epoch object of the verified history sealed to it,
    /// for example an epoch made while it was expired or provisional (§9.4: a `renew` carries
    /// the shares; a member that was provisional when an epoch was made gets its shares by a
    /// `renew` once its activation is final). Sorted by member, namespace, epoch.
    /// A member whose own end has passed at `at_ms` is owed nothing until it is given a later one.
    pub fn owed_shares(&self, at_ms: i64) -> Vec<OwedShare> {
        let mut out = Vec::new();
        let now = at_ms.max(self.state.last_issued_ms());
        for m in self.state.members() {
            if m.revoked_seq.is_some()
                || m.expires_ms.is_some_and(|end| now > end)
                || !self
                    .state
                    .member_granted_at(&m.request.member_id(), false, now)
            {
                continue;
            }
            let id = m.request.member_id();
            for entry in m.terms.records().unwrap_or_default() {
                // A key the law keeps out of a namespace is owed nothing there.
                if !self
                    .state
                    .law_allows_records_at(&id, &entry.namespace, Access::Read, now)
                {
                    continue;
                }
                for e in 1..=self.latest_epoch(&entry.namespace) {
                    if !self.sealed_to(&entry.namespace, e).contains(&id) {
                        out.push(OwedShare {
                            member: id.clone(),
                            namespace: entry.namespace.clone(),
                            epoch: e,
                            provisional: m.provisional.is_some(),
                        });
                    }
                }
            }
        }
        out.sort_by(|a, b| {
            (&a.member, &a.namespace, a.epoch).cmp(&(&b.member, &b.namespace, b.epoch))
        });
        out
    }
    /// The namespaces whose latest epoch is sealed to someone who may no longer read them: a
    /// member that ended, expired, left or was held to less, or a vault since replaced. Each
    /// is owed a new epoch, however the reader was lost: a key that may make one does so unasked.
    /// Until then others go on writing under the old one, for whoever ends a member may be unable
    /// to make epochs, and nobody else's writing waits for it. What keeps those records from the
    /// one who left is that an honest home hands it nothing.
    pub fn stale_epochs(&self, at_ms: i64) -> Vec<String> {
        if self.vault_retiring() {
            return Vec::new();
        }
        let now = at_ms.max(self.state.last_issued_ms());
        self.namespaces
            .iter()
            .filter(|ns| {
                let readers = self.recipients(ns, now, None);
                self.sealed_to(ns, self.latest_epoch(ns))
                    .iter()
                    .any(|id| readers.iter().all(|r| &r.id != id))
            })
            .cloned()
            .collect()
    }
    /// The latest epoch of `namespace` in the verified history (0: none yet).
    pub fn latest_epoch(&self, namespace: &str) -> u64 {
        self.epoch_at(namespace, self.authority_seq).unwrap_or(0)
    }
    /// The vault's public identity from the folded keyring.
    pub fn vault(&self) -> VaultPublic {
        VaultPublic::from_pair(&self.state.keyring().vault)
    }
    /// Who a new epoch of `namespace` introduced by an entry issued at `at_ms` is sealed to
    /// (§7.1, §10.2): the current vault, and every member that is not revoked, not provisional,
    /// not expired at `at_ms` and has any `records` entry for the namespace, except `exclude`.
    /// Sorted by ID.
    pub fn recipients(&self, namespace: &str, at_ms: i64, exclude: Option<&str>) -> Vec<Recipient> {
        let vault = self.vault();
        let mut out = BTreeMap::new();
        out.insert(
            vault.id(),
            Recipient {
                id: vault.id(),
                agreement: vault.agreement.clone(),
                vault: true,
            },
        );
        for m in self.state.members() {
            let id = m.request.member_id();
            if self.state.member_reads_at(m, namespace, at_ms) && exclude != Some(id.as_str())
            {
                out.insert(
                    id.clone(),
                    Recipient {
                        id,
                        agreement: m.request.agreement.clone(),
                        vault: false,
                    },
                );
            }
        }
        out.into_values().collect()
    }
    /// The recipient IDs the verified history sealed `(namespace, epoch)` to, in any epoch
    /// object, `shares` included.
    pub fn sealed_to(&self, namespace: &str, epoch: u64) -> BTreeSet<String> {
        self.sealed
            .get(&(namespace.to_string(), epoch))
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }
    fn recipient_point(&self, recipient_id: &str) -> Option<Vec<u8>> {
        let vault = self.vault();
        if vault.id() == recipient_id {
            return Some(vault.agreement);
        }
        self.member(recipient_id)
            .map(|m| m.request.agreement.clone())
    }
    /// Begin opening the seal of `(namespace, epoch)` addressed to `recipient_id`: the point
    /// the host agrees with its key for that recipient (§11.1: "decapsulation takes raw ECDH
    /// from the host"). `None` when the history holds no such seal. The first, where an epoch
    /// was sealed to the recipient more than once ([`Self::epoch_seal_requests`]).
    pub fn epoch_seal_request(
        &self,
        namespace: &str,
        epoch: u64,
        recipient_id: &str,
    ) -> Option<SealRequest> {
        self.epoch_seal_requests(namespace, epoch, recipient_id).into_iter().next()
    }
    /// Every seal of `(namespace, epoch)` addressed to `recipient_id`, oldest first.
    pub fn epoch_seal_requests(
        &self,
        namespace: &str,
        epoch: u64,
        recipient_id: &str,
    ) -> Vec<SealRequest> {
        let Some(recipient) = self.recipient_point(recipient_id) else { return Vec::new() };
        self.seals(namespace, epoch, recipient_id)
            .iter()
            .map(|sb| SealRequest { enc: sb.enc.clone(), recipient: recipient.clone() })
            .collect()
    }
    fn seals(&self, namespace: &str, epoch: u64, recipient_id: &str) -> &[SealedBox] {
        self.sealed
            .get(&(namespace.to_string(), epoch))
            .and_then(|m| m.get(recipient_id))
            .map_or(&[], Vec::as_slice)
    }
    /// Whether `key` is the one the entry that introduced its epoch named. An epoch of a
    /// library from before 1.0 names none.
    pub fn is_epoch_key(&self, key: &EpochKey) -> bool {
        key.account() == self.account()
            && self
                .checks
                .get(&(key.namespace().to_string(), key.epoch()))
                .is_none_or(|check| *check == key.check())
    }
    /// The first of `seals` that `open` opens to this epoch's key.
    fn open_seals(
        &self,
        seals: &[SealedBox],
        namespace: &str,
        epoch: u64,
        open: impl Fn(&SealedBox) -> Result<Vec<u8>>,
    ) -> Result<EpochKey> {
        let mut failed = Failure::Unavailable("no such seal in the verified history".into());
        for sb in seals {
            let mut plain = match open(sb) {
                Ok(plain) => plain,
                Err(e) => {
                    // A seal that holds another key says more than one that does not open.
                    if !matches!(failed, Failure::Malformed(_)) {
                        failed = e;
                    }
                    continue;
                }
            };
            let bytes = <[u8; 32]>::try_from(plain.as_slice());
            erase(&mut plain);
            let Ok(bytes) = bytes else { continue };
            let key = EpochKey::from_secret(self.account(), namespace, epoch, bytes);
            if self.is_epoch_key(&key) {
                return Ok(key);
            }
            failed = malformed(format!("the key shared for {namespace} epoch {epoch} is not that epoch's key"));
        }
        Err(failed)
    }
    /// Finish opening an epoch seal with the host's raw ECDH result. The key is bound to this
    /// account, `namespace` and `epoch`. A wrong result, or a seal made for another context, is
    /// `refused:vaultLocked`; a seal that holds another key than the epoch's is `malformed`.
    pub fn open_epoch(
        &self,
        namespace: &str,
        epoch: u64,
        recipient_id: &str,
        dh: &EcdhOutput,
    ) -> Result<EpochKey> {
        let recipient = self
            .recipient_point(recipient_id)
            .ok_or_else(|| malformed("the recipient is not in the verified history"))?;
        let info = epoch_info(self.account(), namespace, epoch, recipient_id);
        self.open_seals(self.seals(namespace, epoch, recipient_id), namespace, epoch, |sb| {
            super::vault::open_core_seal_with_dh(sb, &recipient, dh, &info)
        })
    }
    /// Open the seal addressed to the vault with the vault seed. The seed must derive this
    /// account's keyring `vault`.
    pub fn open_epoch_with_vault(
        &self,
        seed: &VaultSeed,
        namespace: &str,
        epoch: u64,
    ) -> Result<EpochKey> {
        if seed.public()? != self.vault() {
            return Err(super::vault::locked());
        }
        self.open_epoch_with_seed(seed, namespace, epoch)
    }
}

impl RecordAuthority {
    /// Open the seal of `(namespace, epoch)` addressed to the vault that `seed` derives, which
    /// may be an earlier vault of this account (§7.1, §8.3: epochs sealed to an earlier vault
    /// are reached through `previousVault`). The seal must be addressed to that vault's ID, and
    /// the ID must not be a member's. The key is bound to this account, namespace and epoch.
    pub(crate) fn open_epoch_with_seed(
        &self,
        seed: &VaultSeed,
        namespace: &str,
        epoch: u64,
    ) -> Result<EpochKey> {
        let id = seed.public()?.id();
        require(
            self.member(&id).is_none(),
            "the seal is addressed to a member, not a vault",
        )?;
        let info = epoch_info(self.account(), namespace, epoch, &id);
        self.open_seals(self.seals(namespace, epoch, &id), namespace, epoch, |sb| {
            seed.open_core_seal(sb, &info)
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Held headers, the `/3` and `/5` formats, and end-to-end admission.

/// A header the reader holds: its storage path and the exact envelope bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRecord {
    /// `ops/<author>/<namespace>/<clock, 12 digits>-<id>.json`.
    pub path: String,
    /// The envelope bytes (`{"body","signature"}`).
    pub bytes: Vec<u8>,
}
/// The admission result of one header (§11.5, §19).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Admitted (and, if its epoch key is held, authenticated and in scope).
    Admitted,
    /// Refused, by §19 reason or `duplicateID`.
    Refused(&'static str),
    /// Held: `revokedBackdated`, `authorityBehind`, `unavailable`.
    Held(&'static str),
    /// An unknown condition operator decided the scope check (§10.4).
    NewerFormat,
    /// Not a record: it failed before admission (`malformed`, `badSignature`). Reserves nothing.
    Invalid(String),
}
impl Outcome {
    /// The protocol spelling: `admitted`, `refused:<reason>`, `held:<why>`, `newerFormat`, or
    /// the failure code.
    pub fn code(&self) -> String {
        match self {
            Self::Admitted => "admitted".into(),
            Self::Refused(r) => format!("refused:{r}"),
            Self::Held(w) => format!("held:{w}"),
            Self::NewerFormat => "newerFormat".into(),
            Self::Invalid(c) => c.clone(),
        }
    }
}
/// One judged record.
#[derive(Clone, Debug)]
pub struct Judged {
    /// The storage path it was held at.
    pub path: String,
    /// The result.
    pub outcome: Outcome,
    /// The header body digest, when it parsed.
    pub digest: Option<String>,
    /// Author.
    pub author: Option<String>,
    /// Namespace.
    pub namespace: Option<String>,
    /// Operation ID.
    pub id: Option<String>,
    /// Clock.
    pub clock: u64,
    /// Level.
    pub level: Option<Level>,
    /// The opened plaintext, when it authenticated and was admitted. Shared with the judgement memo: one copy of a
    /// record's content however many judgements name it.
    pub plaintext: Option<std::sync::Arc<Value>>,
    /// False for an unknown payload version (0.3 §5: admitted, not folded).
    pub folded: bool,
    /// The header passed §11.5 steps 1–8 and so reserved a budget slot and counted its clock,
    /// whatever opening then found.
    pub reserved: bool,
    /// Whether the clocks of later records are measured from this one's.
    pub(crate) reach: Reach,
    /// The previous header digest, or `None` when this header starts a chain.
    pub previous: Option<String>,
    /// The header carries a live stamp (a retained copy of a replaceable revision).
    pub live: bool,
    /// The time on the signed header, for checking the final grant interval.
    pub(crate) created_ms: i64,
    /// The authority the header cites.
    pub authority: u64,
    /// The epoch the header cites.
    pub epoch: u64,
    /// The header's nonce.
    pub nonce: Vec<u8>,
    /// Its author was one of the owner's devices at the entry it cites, and it counts as from one.
    pub(crate) owners: bool,
}
impl Judged {
    pub(crate) fn invalid(path: &str, why: Failure) -> Self {
        Self {
            path: path.to_string(),
            outcome: Outcome::Invalid(why.code()),
            digest: None,
            author: None,
            namespace: None,
            id: None,
            clock: 0,
            level: None,
            plaintext: None,
            folded: false,
            reserved: false,
            reach: Reach::None,
            previous: None,
            live: false,
            created_ms: 0,
            authority: 0,
            epoch: 0,
            nonce: Vec::new(),
            owners: false,
        }
    }
}

struct Cand {
    path: String,
    digest: String,
    header: OperationHeader,
    aad: Vec<u8>,
}
impl Cand {
    /// A candidate a sealed memo made: its header without the body (only its digest is ever read) and without the
    /// ciphertext, which is never opened again while the memo holds its plaintext. A lean candidate is used only then
    /// (see [`JudgeCache::stage_hit`]).
    fn lean(&self) -> bool {
        self.header.ciphertext.is_empty()
    }
}

/// Parse a held 0.5 operation header.
fn parse_candidate(held: &HeldRecord) -> Result<Cand> {
    let (mut header, _) = OperationHeader::parse(&held.bytes)?;
    let aad = header.aad()?;
    let digest = header.digest();
    // Only the digest of the body is read after parsing; the bytes stay in the held record.
    header.body = Vec::new();
    Ok(Cand {
        path: held.path.clone(),
        digest,
        header,
        aad,
    })
}

/// What the §9.5 walk needs of a held header.
#[derive(Clone, Debug)]
pub(crate) struct Walk {
    pub author: String,
    pub namespace: String,
    pub previous: Option<String>,
    /// Live-stamped: a retained copy, which a `heads` item never starts a walk from.
    pub live: bool,
}
/// The §9.5 kept set of one revocation: the `kept` digests plus every header the walk reaches,
/// and whether some walk met a header it does not hold.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct KeptSet {
    pub digests: BTreeSet<String>,
    pub incomplete: bool,
    /// The digests the walk wanted and did not hold: a record that arrives with one of these
    /// changes the kept set.
    pub missing: BTreeSet<String>,
}
/// The kept set of a member's revocation (`None`), or of its writing change at an index that
/// names chain heads (`retained`).
type KeptSets = BTreeMap<(String, Option<usize>), KeptSet>;
/// Compute the §9.5 kept set from `kept` and `heads` over the held headers by digest.
pub(crate) fn kept_set(
    kept: &BTreeSet<String>,
    heads: &[(String, String)],
    member: &str,
    held: &BTreeMap<String, Walk>,
    v1: bool,
) -> KeptSet {
    let mut digests = kept.clone();
    let mut incomplete = false;
    let mut missing = BTreeSet::new();
    for (namespace, digest) in heads {
        let Some(start) = held.get(digest) else {
            incomplete = true;
            missing.insert(digest.clone());
            continue;
        };
        // An item names a header of this member in that namespace that is not live-stamped;
        // anything else (another author's or namespace's header, or a retained live copy,
        // which is outside the author chain) starts no walk and is not an error (§9.5).
        let of_the_chain =
            |w: &Walk| w.author == member && &w.namespace == namespace && !w.live;
        if !of_the_chain(start) {
            continue;
        }
        let mut cur_digest = digest.clone();
        let mut cur = start;
        for _ in 0..=held.len() {
            digests.insert(cur_digest.clone());
            match &cur.previous {
                None => break,
                Some(p) => match held.get(p) {
                    // Nothing further is of this chain, whatever its writer says came before.
                    Some(next) if v1 && !of_the_chain(next) => break,
                    Some(next) => {
                        cur_digest = p.clone();
                        cur = next;
                    }
                    None => {
                        incomplete = true;
                        missing.insert(p.clone());
                        break;
                    }
                },
            }
        }
    }
    KeptSet {
        digests,
        incomplete,
        missing,
    }
}

/// A proposal's standing after the §11.6 fold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProposalState {
    /// No valid resolution yet.
    Pending,
    /// The first valid resolution in fold order is an `accept` (by this operation ID).
    Accepted {
        /// The accept record's operation ID.
        resolution: String,
        /// The accepter's member ID.
        by: String,
        /// The accept's fold position `(clock, author, id)`: where the proposal is folded.
        at: (u64, String, String),
        /// The authority entry the accept cites.
        authority: u64,
        /// Whether the accept counts as from one of the owner's devices.
        owners: bool,
    },
    /// The first valid resolution is a `decline`.
    Declined {
        /// The decline record's operation ID.
        resolution: String,
        /// The decliner's member ID.
        by: String,
    },
}
/// One proposal and what resolves it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalStatus {
    /// Namespace.
    pub namespace: String,
    /// The proposal's operation ID.
    pub id: String,
    /// The proposer.
    pub proposer: String,
    /// The proposal's kind.
    pub kind: String,
    /// The proposal's clock.
    pub clock: u64,
    /// What it proposes: the operation's payload, as the proposer signed it.
    pub payload: Value,
    /// Standing.
    pub state: ProposalState,
    /// Operation IDs of later valid resolutions: evidence only.
    pub evidence: Vec<String>,
    /// Operation IDs of resolutions naming this proposal that are not valid (the resolver may
    /// not write the kind, or its clock does not exceed the proposal's).
    pub ignored: Vec<String>,
}
impl ProposalStatus {
    /// Each record it would write, by kind and payload: those of a suggestion of several, or its own.
    pub fn records(&self) -> Vec<(&str, &Value)> {
        if self.kind == suggest::KIND {
            return suggest::children(&self.payload).into_iter().map(|child| (child.kind, child.payload)).collect();
        }
        vec![(&self.kind, &self.payload)]
    }
}
/// A resolution naming a proposal the reader lacks: held for it (§11.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldResolution {
    /// The resolution's operation ID.
    pub resolution: String,
    /// The proposal it waits for.
    pub proposal: String,
}
/// The result of [`judge_records`].
#[derive(Clone, Debug)]
pub struct Judgement {
    /// One entry per held record, in the order given.
    pub records: Vec<Arc<Judged>>,
    /// Proposals and their standing, by `(namespace, id)`.
    pub proposals: Vec<ProposalStatus>,
    /// Resolutions held for a proposal the reader lacks.
    pub held_resolutions: Vec<HeldResolution>,
    /// The digests of the records that count as from one of the owner's devices.
    pub(crate) owners: BTreeSet<String>,
}
fn owners_records<'a>(records: impl Iterator<Item = &'a Arc<Judged>>) -> BTreeSet<String> {
    records.filter(|j| j.owners).filter_map(|j| j.digest.clone()).collect()
}

/// Parse a resolution payload (§11.6): `{"proposals": [<operation ID>, …]}`, 1–64.
pub(crate) fn resolution_targets(plaintext: &Value) -> Option<Vec<String>> {
    let kind = plaintext.get("kind")?.as_str()?;
    if kind != "colophon.accept" && kind != "colophon.decline" {
        return None;
    }
    let list = plaintext.get("payload")?.get("proposals")?.as_array()?;
    if list.is_empty() || list.len() > 64 {
        return None;
    }
    let mut out = Vec::new();
    for v in list {
        let id = v.as_str()?;
        if !is_key_id(id) {
            return None;
        }
        // A proposal named twice is named once (the text counts 1-64 IDs, not distinct ones).
        if !out.iter().any(|x| x == id) {
            out.push(id.to_string());
        }
    }
    Some(out)
}

/// Admit a held set of 0.5 headers end to end (§11.5).
///
/// Every record is checked in this order: parse, then signature under the author's member key
/// from the verified state, account binding and path (a failure is
/// `Outcome::Invalid` and reserves nothing); then steps 1–8 in fold order `(clock, author, id)` through [`admit`] with the
/// author and namespace views derived from `auth`, including the walk of §9.5; then, for an
/// admitted header, opening with the key in `keys` (`held:unavailable` without one;
/// `invalidPayload`, `duplicateID`, `outOfScope` and `newerFormat` after it). Step 8 reserves a
/// budget slot per distinct `(author, id)` whatever opening finds.
///
/// An author that is not a member of the verified history has no key to check a signature
/// with: its header is `refused:notGranted` (§11.5 step 1; the order of this and the
/// signature check is a spec question).
pub fn judge_records(auth: &RecordAuthority, keys: &EpochKeys, held: &[HeldRecord]) -> Judgement {
    judge_core(auth, keys, held, None)
}

/// Stage one of admission for one held record.
#[derive(Clone)]
enum Stage {
    /// Failed before admission.
    Bad(Box<Judged>),
    /// Parsed and bound, but the author is not a member: no key to check a signature with.
    Unknown(Arc<Cand>),
    /// Parsed, bound, path-checked and signature-checked.
    Ready(Arc<Cand>),
}
/// Stage one of one held record. `sigs` counts the signature verifications performed.
fn stage_one(
    auth: &RecordAuthority,
    h: &HeldRecord,
    skip_signature: bool,
    sigs: &mut u64,
    known: Option<&BTreeSet<[u8; 32]>>,
    prepared: Option<&super::signature::PreparedKeys>,
) -> Stage {
    let account = auth.account();
    let c = match parse_candidate(h) {
        Ok(c) => c,
        Err(f) => return Stage::Bad(Box::new(Judged::invalid(&h.path, f))),
    };
    let hd = &c.header;
    // Account binding is checked before the signature and path.
    if &hd.account != account {
        return Stage::Bad(Box::new(Judged::invalid(
            &h.path,
            malformed("header names another account"),
        )));
    }
    if hd.check_path(&h.path).is_err() {
        return Stage::Bad(Box::new(Judged::invalid(
            &h.path,
            malformed("path mismatch"),
        )));
    }
    let Some(member) = auth.member(&hd.author) else {
        return Stage::Unknown(Arc::new(c));
    };
    let already = known.is_some_and(|k| {
        k.contains(&verified_key(
            &bytes_digest(&h.bytes),
            &member.request.signing,
        ))
    });
    if !skip_signature && !already {
        *sigs += 1;
        let sig =
            RawEnvelope::parse(&h.bytes, bounds::OPERATION_HEADER_BODY, false).and_then(|env| {
                match prepared {
                    Some(keys) => keys
                        .verify_raw(&member.request.signing, &env.body, &env.signature)
                        .map_err(|e| bad_signature(e.to_string())),
                    None => OperationHeader::verify(&env, &member.request.signing),
                }
            });
        if let Err(f) = sig {
            return Stage::Bad(Box::new(Judged::invalid(&h.path, f)));
        }
    }
    Stage::Ready(Arc::new(c))
}

/// Whether `member` is caveated for live state in `namespace` (0.3 §5.1 as §11.8 reads it,
/// decided per namespace): its terms for that namespace carry a `kinds` list, a condition, a
/// budget or an expiry. A caveat on another namespace does not count.
pub fn live_caveated(member: &MemberRecord, namespace: &str) -> bool {
    live_caveated_at(member, namespace, u64::MAX)
}

pub(crate) fn live_caveated_at(member: &MemberRecord, namespace: &str, seq: u64) -> bool {
    let kinds = member
        .record_entry_at(namespace, seq)
        .is_none_or(|e| e.kinds.is_some());
    kinds
        || member.terms.conditions().is_some()
        || member.terms.writes().is_some()
        || member.expires_ms.is_some()
        || member.terms.expires_ms().is_some()
}

/// Whether `h` is a record of this account at all: it parses, binds to the account and its
/// path, and (when its author is a member) carries a valid signature. An author the verified
/// history does not know yet is not junk (the grant may arrive later). Pure, one signature check.
pub(crate) fn is_record_candidate(auth: &RecordAuthority, h: &HeldRecord) -> bool {
    !matches!(stage_one(auth, h, false, &mut 0, None, None), Stage::Bad(_))
}

/// [`judge_records`], optionally skipping the signature check of the one held record at index
/// `unsigned` (the write side judges its own header before the host has signed it).
///
/// The verdict is a function of the set of objects, not of the order of `held`: one body under
/// several envelopes is one object (§2.2) and is judged once, the result given to each of its
/// envelopes; fold order is `(clock, author, id)` with the body digest, lowest first, as the
/// last tie-break (the text has none past `id`; two bodies by one author with one ID and clock
/// differ only in AAD-only fields such as `level` or `previous`).
pub(crate) fn judge_core(
    auth: &RecordAuthority,
    keys: &EpochKeys,
    held: &[HeldRecord],
    unsigned: Option<usize>,
) -> Judgement {
    judge_impl(auth, keys, held, unsigned, None)
}

/// What one candidate's admission reads besides the walk state.
struct JudgeEnv<'a> {
    auth: &'a RecordAuthority,
    keys: &'a EpochKeys,
    account: AccountId,
    /// The §9.5 kept set of each revoked member whose revocation is on the verified branch, and
    /// of each writing permission that ended.
    kept: &'a KeptSets,
}
/// How a record stands to the bound on clocks (§11.4): a clock is at most 1,024 above the highest
/// one before it that counts here.
///
/// In a 1.0 library every record counts that is signed by someone who is or was a member and cites
/// no entry before the one that let it in, whatever else is said of it. So what one writer's records
/// come to later, when it is out or its permission changes, moves nobody else's. In a library from
/// before 1.0 the admitted ones count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Reach {
    /// It doesn't count.
    #[default]
    None,
    /// It counts, and is within the bound: the ones after it are measured from it.
    Counts,
    /// It would count, and is itself too far ahead. A record placed before it can change that.
    TooFar,
}

/// What the walk in fold order carries from one candidate to the next: the highest clock that
/// counts ([`Reach`]) per namespace, the budget slots reserved per author, and the `(author, id)` pairs
/// that authenticated.
#[derive(Clone, Default)]
struct WalkState {
    highest: BTreeMap<String, u64>,
    reserved: BTreeMap<String, BTreeSet<String>>,
    authentic: BTreeSet<(String, String)>,
    /// The fold positions of the records whose clock counts, by namespace: the highest clock
    /// before a position is the clock of the last of these before it.
    counted_keys: BTreeMap<String, BTreeSet<FoldKey>>,
    /// The fold positions of the records that are too far ahead, by namespace: the only records a
    /// record inserted before them can change anything of (the bound only loosens).
    jump_keys: BTreeMap<String, BTreeSet<FoldKey>>,
}
impl WalkState {
    /// Note what the judgement of the candidate at `key` added to the walk.
    fn note(&mut self, key: &FoldKey, ns: &str, j: &Judged) {
        if j.reach == Reach::Counts {
            self.counted_keys
                .entry(ns.to_string())
                .or_default()
                .insert(key.clone());
        }
        if j.reach == Reach::TooFar || j.outcome == Outcome::Refused(Reason::ClockJump.as_str()) {
            self.jump_keys
                .entry(ns.to_string())
                .or_default()
                .insert(key.clone());
        }
    }
}
type FoldKey = (u64, String, String, String);
/// What a resumed walk starts from: its state, the new candidates, the last key walked and the
/// last key walked in each namespace.
type Resume = (
    WalkState,
    Vec<usize>,
    Option<FoldKey>,
    BTreeMap<String, FoldKey>,
);
fn fold_key(c: &Cand) -> FoldKey {
    (
        c.header.clock,
        c.header.author.clone(),
        c.header.id.clone(),
        c.digest.clone(),
    )
}

/// Admit one candidate at its place in the walk (§11.5 steps 1–8 and opening). The same code
/// serves the full judgement and the incremental one.
fn judge_candidate(
    env: &JudgeEnv<'_>,
    st: &mut WalkState,
    memo: Option<&mut BTreeMap<String, Option<std::sync::Arc<Value>>>>,
    stats: &mut JudgeStats,
    c: &Cand,
    early: bool,
) -> Judged {
    let hd = &c.header;
    let auth = env.auth;
    let mut j = Judged {
        path: c.path.clone(),
        outcome: Outcome::Admitted,
        digest: Some(c.digest.clone()),
        author: Some(hd.author.clone()),
        namespace: Some(hd.namespace.clone()),
        id: Some(hd.id.clone()),
        clock: hd.clock,
        level: Some(hd.level),
        plaintext: None,
        folded: false,
        reserved: false,
        reach: Reach::None,
        previous: hd.previous.clone(),
        live: hd.live.is_some(),
        created_ms: hd.created.1,
        authority: hd.authority,
        epoch: hd.epoch,
        nonce: hd.nonce.clone(),
        owners: auth.state().as_an_owners(&hd.author, &hd.namespace, hd.authority, &c.digest, |index| {
            env.kept.get(&(hd.author.clone(), Some(index)))
        }),
    };
    if early {
        j.outcome = Outcome::Refused("notGranted");
        return j;
    }
    let Some(member) = auth.member(&hd.author) else {
        j.outcome = Outcome::Refused("notGranted");
        return j;
    };
    let left_out = auth.uncounted.contains(&c.path);
    // One of this device's own that stays here: its clock could not count, and does not later either.
    if left_out && member.revoked_seq.is_none() {
        j.outcome = Outcome::Refused(Reason::ClockJump.as_str());
        return j;
    }
    let highest_clock = st.highest.get(&hd.namespace).copied().unwrap_or(0);
    let mut count = |j: &mut Judged| {
        j.reach = if hd.clock <= highest_clock.saturating_add(CLOCK_AHEAD) { Reach::Counts } else { Reach::TooFar };
        if j.reach == Reach::Counts {
            st.highest.insert(hd.namespace.clone(), highest_clock.max(hd.clock));
        }
    };
    if auth.state().is_v1() && hd.authority >= member.granted_seq && !left_out {
        count(&mut j);
    }
    let needed = match hd.level {
        Level::Write => Access::Write,
        Level::Propose => Access::Propose,
    };
    // Earlier cutoffs still apply across later grants and revocations. Deny a
    // late edit before it can advance a clock or consume a write reservation.
    let interval = auth.state().retained_write(
        &hd.author,
        &hd.namespace,
        hd.level == Level::Propose,
        hd.authority,
        hd.created.1,
        &c.digest,
        |index| env.kept.get(&(hd.author.clone(), Some(index))),
    );
    // Only the chain of durable records is walked: a live copy is kept by its own digest.
    let interval = match interval {
        Some(Retained::Unavailable) if hd.live.is_some() => Some(Retained::Lost),
        Some(Retained::MaybeKept) if hd.live.is_some() => None,
        other => other,
    };
    if interval == Some(Retained::Unavailable) {
        j.outcome = Outcome::Held("unavailable");
        return j;
    }
    // A revoked author still has to pass the separate signed revocation below.
    // For a continuing member the law checked at the cited interval applies. What a change
    // of law said is kept stays, also where that change left its grant and made it hold
    // nothing: with another holder, out of its reach, or at the level only owners have.
    let state = auth.state();
    let asks = state.asked_before(member.revoked_seq, interval);
    let allowed = if interval == Some(Retained::Lost) {
        Answer::No
    } else if asks.is_some() {
        // Only a change of law keeps what the law and its rules refused.
        auth.answers_before(asks, &hd.author, &hd.namespace, needed, hd.created.1)
    } else if member.revoked_seq.is_some() || interval.is_some_and(|said| said != Retained::MaybeKept) {
        Answer::Yes
    } else {
        state.member_answers_records_at(&hd.author, &hd.namespace, needed, hd.created.1)
    };
    if allowed != Answer::Yes {
        // A record that turns on a rule this version cannot run is held alone.
        j.outcome = match allowed {
            _ if interval == Some(Retained::MaybeKept) => Outcome::Held("unavailable"),
            Answer::Unknown => Outcome::NewerFormat,
            _ => Outcome::Refused("notGranted"),
        };
        return j;
    }
    let entry = member.record_entry_at(&hd.namespace, hd.authority);
    let kept = match member.revoked_seq {
        None => Kept::NotKept,
        Some(_) => match env.kept.get(&(hd.author.clone(), None)) {
            Some(set) if set.digests.contains(&c.digest) => Kept::Kept,
            Some(set) if set.incomplete => Kept::Incomplete,
            _ => Kept::NotKept,
        },
    };
    // A live-stamped record under `ops/` (a retained copy) from a caveated writer is refused
    // (0.3 §5.1: "including retained copies under `ops/`"), and its stamp must say what the
    // header says.
    if let Some(stamp) = &hd.live {
        if live_caveated_at(member, &hd.namespace, hd.authority) {
            j.outcome = Outcome::Refused(Reason::CaveatedLive.as_str());
            return j;
        }
        if stamp.account != env.account.as_str()
            || stamp.generation != hd.clock
            || stamp.operation_id != hd.id
        {
            j.outcome = Outcome::Refused(Reason::InvalidPayload.as_str());
            return j;
        }
    }
    let spent = st.reserved.get(&hd.author);
    let writes_left = match member.terms.writes() {
        None => None,
        Some(budget) => {
            if spent.is_some_and(|s| s.contains(&hd.id)) {
                None
            } else {
                Some(budget.saturating_sub(spent.map_or(0, |s| s.len() as u64)))
            }
        }
    };
    let author_view = AuthorView {
        access: entry.map(|e| e.access),
        expires_ms: member.expires_ms,
        revoked_seq: member.revoked_seq,
        kept,
        writes_left,
        provisional: member.provisional.is_some(),
    };
    let cited = hd.authority.min(auth.authority_seq());
    let ns_view = NamespaceView {
        authority_seq: auth.authority_seq(),
        fork_seq: auth.fork_seq(),
        epoch_at_cited: auth.epoch_at(&hd.namespace, cited).unwrap_or(0),
        highest_clock,
    };
    match admit(hd, &author_view, &ns_view) {
        Admission::Refused(r) => j.outcome = Outcome::Refused(r.as_str()),
        Admission::Held(w) => j.outcome = Outcome::Held(w),
        Admission::NewerFormat => j.outcome = Outcome::NewerFormat,
        Admission::Admitted => {
            // Step 8: reserve, and count the clock, whatever opening finds.
            j.reserved = true;
            if j.reach == Reach::None && !left_out {
                count(&mut j);
            }
            st.reserved
                .entry(hd.author.clone())
                .or_default()
                .insert(hd.id.clone());
            match env.keys.get(&env.account, &hd.namespace, hd.epoch) {
                None => j.outcome = Outcome::Held("unavailable"),
                Some(key) => {
                    let mut open = || {
                        stats.opened += 1;
                        open_plaintext(
                            key.expose(),
                            &c.aad,
                            &Sealed {
                                v1: auth.state().is_v1(),
                                namespace: &hd.namespace,
                                author: &hd.author,
                                epoch: hd.epoch,
                                id: &hd.id,
                                clock: hd.clock,
                                authority: hd.authority,
                                created: &hd.created.0,
                                nonce: &hd.nonce,
                                ciphertext: &hd.ciphertext,
                            },
                        )
                        .ok()
                        .map(std::sync::Arc::new)
                    };
                    let opened: Option<std::sync::Arc<Value>> = match memo {
                        None => open(),
                        Some(m) => match m.get(&c.digest) {
                            Some(r) => r.clone(),
                            None => {
                                let r = open();
                                m.insert(c.digest.clone(), r.clone());
                                r
                            }
                        },
                    };
                    let later = opened.as_ref().is_some_and(|pt| auth.in_later_form(hd, pt));
                    match opened {
                        None => j.outcome = Outcome::Refused("invalidPayload"),
                        Some(pt)
                            if !later && hd.live.as_ref().is_some_and(|st| {
                                auth.live_slot(
                                    &hd.namespace,
                                    pt.get("kind").and_then(Value::as_str).unwrap_or_default(),
                                    pt.get("payload").unwrap_or(&Value::Null),
                                )
                                .as_deref()
                                    != Some(st.slot.as_str())
                            }) =>
                        {
                            j.outcome = Outcome::Refused(Reason::InvalidPayload.as_str());
                        }
                        Some(pt)
                            if !later && auth.state.is_v1() && auth.reads_built_in(hd, &pt) == Some(false) =>
                        {
                            j.outcome = Outcome::Refused(Reason::InvalidPayload.as_str());
                        }
                        Some(pt) => {
                            let scope = match entry {
                                Some(e) => admit_opened(&pt, e, &member.terms),
                                None => Admission::Refused(Reason::NotGranted),
                            };
                            let scope = match scope {
                                Admission::Admitted
                                    if later || auth.of_newer_kind(&hd.namespace, hd.authority, &pt) =>
                                {
                                    Admission::NewerFormat
                                }
                                Admission::Admitted if auth.state.is_v1() => auth.admit_import(hd, &pt, &member.terms),
                                scope => scope,
                            };
                            match scope {
                                Admission::Refused(r) => {
                                    j.outcome = Outcome::Refused(r.as_str());
                                }
                                Admission::NewerFormat => {
                                    j.outcome = Outcome::NewerFormat;
                                    // With what it says, for `stands_alone`.
                                    j.plaintext = later.then_some(pt);
                                }
                                _ => {
                                    if !st.authentic.insert((hd.author.clone(), hd.id.clone())) {
                                        j.outcome = Outcome::Refused("duplicateID");
                                    } else {
                                        j.folded = pt.get("v").and_then(Value::as_u64) == Some(1);
                                        j.plaintext = Some(pt);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    j
}

/// The §9.5 kept set of every member whose revocation is on the verified branch, and of every
/// writing permission closed with chain heads, over the candidates held.
fn kept_sets(auth: &RecordAuthority, cands: &[&Arc<Cand>]) -> KeptSets {
    let owners: Vec<String> = auth
        .state()
        .members()
        .iter()
        .filter(|m| m.revoked_seq.is_some())
        .map(|m| m.request.member_id())
        .filter(|id| auth.revokes.contains_key(id))
        .collect();
    let retained = auth.state().retained_heads();
    let v1 = auth.state().is_v1();
    if owners.is_empty() && retained.is_empty() {
        return BTreeMap::new();
    }
    let walkable: BTreeMap<String, Walk> = cands
        .iter()
        .map(|c| {
            (
                c.digest.clone(),
                Walk {
                    author: c.header.author.clone(),
                    namespace: c.header.namespace.clone(),
                    previous: c.header.previous.clone(),
                    live: c.header.live.is_some(),
                },
            )
        })
        .collect();
    owners
        .into_iter()
        .filter_map(|id| {
            let info = auth.revokes.get(&id)?;
            let set = kept_set(&info.kept, &info.heads, &id, &walkable, v1);
            Some(((id, None), set))
        })
        .chain(retained.into_iter().map(|(id, index, heads)| {
            let set = kept_set(&BTreeSet::new(), &heads, &id, &walkable, v1);
            ((id, Some(index)), set)
        }))
        .collect()
}

/// What a member's removal kept of `namespace`, walked over the headers in `held`, by digest. None when the member was
/// not removed.
pub(crate) fn kept_of_section(
    auth: &RecordAuthority,
    member: &str,
    namespace: &str,
    held: &BTreeMap<String, Walk>,
) -> Option<KeptSet> {
    let info = auth.revokes.get(member)?;
    let heads: Vec<_> = info.heads.iter().filter(|(of, _)| of == namespace).cloned().collect();
    Some(kept_set(&info.kept, &heads, member, held, auth.state().is_v1()))
}

/// What a member's removal kept, walked over the records of several copies of the library.
/// None when the member was not removed.
pub(crate) fn kept_by_removal<'a>(
    auth: &RecordAuthority,
    member: &str,
    held: impl Iterator<Item = &'a Judged>,
) -> Option<KeptSet> {
    let info = auth.revokes.get(member)?;
    let walkable = held
        .filter_map(|j| Some((j.digest.clone()?, Walk {
            author: j.author.clone()?,
            namespace: j.namespace.clone()?,
            previous: j.previous.clone(),
            live: j.live,
        })))
        .collect();
    Some(kept_set(&info.kept, &info.heads, member, &walkable, auth.state().is_v1()))
}

/// What the cache remembers of one held record's stage one, with what it was valid for.
struct StageEntry {
    /// The author the header names, when it parsed.
    author: Option<String>,
    /// The signing key the author had in the verified state when this was computed.
    signing: Option<Vec<u8>>,
    stage: Stage,
}
/// Work counters of the judgements a cache made (`since` creation; see
/// [`JudgeCache::last_run`] for the latest call).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JudgeStats {
    /// Records parsed.
    pub parsed: u64,
    /// Signatures verified.
    pub signatures: u64,
    /// Payloads decrypted.
    pub opened: u64,
    /// Candidates admitted in the walk (the walk resumed from the previous state counts only
    /// the new ones).
    pub walked: u64,
    /// The walk resumed from the previous walk's state.
    pub resumed: bool,
}
struct Last {
    print: [u8; 32],
    keys: Vec<(String, u64)>,
    kept: KeptSets,
    by_digest: BTreeMap<String, Arc<Judged>>,
    state: WalkState,
    last_key: Option<FoldKey>,
    /// The last fold key walked in each namespace.
    ns_last: BTreeMap<String, FoldKey>,
    /// How many records the walk was over (every body of the walk is still held only if the
    /// set it was made over is the set an extension grows).
    held: usize,
}
/// Memory for incremental judgement. It remembers stage one of each held record (parse and
/// signature, valid while the author's key is the same) and the opened payload of each
/// admitted body, and the state of the last walk in fold order, so a merge that only adds
/// records after the last one resumes the walk instead of redoing it. Every answer is the one
/// [`judge_core`] gives over the same inputs: the same code decides each candidate, and the
/// cache is used only when the inputs it was made under are the inputs now.
#[derive(Default)]
pub struct JudgeCache {
    account: Option<String>,
    stage: BTreeMap<(String, [u8; 32]), StageEntry>,
    opened: BTreeMap<String, Option<std::sync::Arc<Value>>>,
    imported_floor: usize,
    /// The [`verified_key`] of every signature that verified.
    verified: BTreeSet<[u8; 32]>,
    last: Option<Last>,
    totals: JudgeStats,
    run: JudgeStats,
}
/// What a device may remember about one held record between sessions, so a restart need not
/// verify its signature or decrypt it again. It is a cache of results that are functions of the
/// record's exact bytes and the author's key; the engine keeps it only inside a sealed
/// checkpoint and takes it back only from one whose tag verified.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RecordMemo {
    /// The record's path.
    pub path: String,
    /// SHA-256 of the exact envelope bytes, hex.
    pub sha256: String,
    /// The `verified_key` of the bytes and the author's signing key, hex, when the signature verified.
    pub verified: Option<String>,
    /// The body digest, when it opened.
    pub body: Option<String>,
    /// The opened plaintext.
    pub plaintext: Option<std::sync::Arc<Value>>,
    /// Stage one of the record (parsed, bound, path- and signature-checked), so that a restart does not parse it
    /// again: present only with the plaintext, the one case where the ciphertext is never read again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<HeaderMemo>,
}
/// Stage one of a held record, as a sealed memo keeps it: the parsed header without its body and ciphertext, the
/// author's signing key the stage was made under, and whether the author was a member then.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct HeaderMemo {
    /// Namespace.
    pub namespace: String,
    /// Author.
    pub author: String,
    /// Epoch.
    pub epoch: u64,
    /// Operation ID.
    pub id: String,
    /// Clock.
    pub clock: u64,
    /// Cited authority seq.
    pub authority: u64,
    /// `created`, spelling and ms.
    pub created: (String, i64),
    /// Level.
    pub level: Level,
    /// Previous header digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    /// Nonce, hex.
    pub nonce: String,
    /// Live stamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<LiveStamp>,
    /// Unknown content.
    #[serde(default, skip_serializing_if = "Unknown::is_empty")]
    pub unknown: Unknown,
    /// The author's signing key when the stage was made, hex; `None` when the author was not a member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<String>,
}
/// What names "these exact bytes verified under this signing key": the bytes' SHA-256 digest and the key, hashed
/// together. Taking the digest, which every caller already has, keeps a record's bytes hashed once.
pub(crate) fn verified_key(digest: &[u8; 32], signing: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"colophon/verified-key\0");
    h.update(digest);
    h.update(signing);
    h.finalize().into()
}
/// The SHA-256 digest of a held record's bytes.
pub(crate) fn bytes_digest(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}
fn hex32(b: &[u8; 32]) -> String {
    crate::v05::encoding::hex(b)
}
fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    Some(
        s.as_bytes()
            .chunks_exact(2)
            .map(|p| digit(p[0]) * 16 + digit(p[1]))
            .collect(),
    )
}
fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !is_lower_hex(s, 64) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, c) in s.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()?;
    }
    Some(out)
}
/// A cache with nothing in it that a key opened. Only [`JudgeCache::signatures_only`] makes one.
pub(crate) struct SignaturesOnly(JudgeCache);
impl From<SignaturesOnly> for JudgeCache {
    fn from(only: SignaturesOnly) -> Self {
        only.0
    }
}
impl JudgeCache {
    /// A cache that remembers only which signatures verified (their [`verified_key`]): no stage
    /// answers, no opened plaintext. A derivation rebuilt without keys (a lock) takes it so that
    /// it does not verify again every signature this account already verified.
    pub(crate) fn signatures_only(&self) -> SignaturesOnly {
        SignaturesOnly(JudgeCache {
            account: self.account.clone(),
            verified: self.verified.clone(),
            totals: self.totals,
            ..JudgeCache::default()
        })
    }
    /// Forget what was opened, and the walk made over it: another key may be the epoch's now.
    pub(crate) fn forget_opened(&mut self) {
        self.wipe_plaintext();
        self.last = None;
    }
    /// Overwrite the opened plaintexts the cache remembers, and forget them.
    pub(crate) fn wipe_plaintext(&mut self) {
        for v in self.opened.values_mut().flatten() {
            if let Some(v) = std::sync::Arc::get_mut(v) {
                crate::v05::account::wipe_value(v);
            }
        }
        self.opened.clear();
        self.imported_floor = 0;
        if let Some(last) = self.last.as_mut() {
            for j in last.by_digest.values_mut() {
                if let Some(p) = Arc::get_mut(j)
                    .and_then(|j| j.plaintext.as_mut())
                    .and_then(std::sync::Arc::get_mut)
                {
                    crate::v05::account::wipe_value(p);
                }
            }
        }
        self.last = None;
    }
    /// Whether this exact signature check already succeeded.
    pub(crate) fn sig_known(&self, k: &[u8; 32]) -> bool {
        self.verified.contains(k)
    }
    /// Remember a successful signature check.
    pub(crate) fn mark_sig(&mut self, k: [u8; 32]) {
        if self.verified.len() <= 1 << 20 {
            self.verified.insert(k);
        }
    }
    /// The opened payload of a body, when it was opened before.
    pub(crate) fn opened_get(&self, body: &str) -> Option<Option<Value>> {
        self.opened.get(body).map(|v| v.as_deref().cloned())
    }
    /// Remember an opened payload.
    pub(crate) fn opened_put(&mut self, body: &str, v: Option<Value>) {
        self.opened
            .insert(body.to_string(), v.map(std::sync::Arc::new));
    }
    /// The memo of the given held records.
    pub(crate) fn export_memo<'a>(
        &self,
        held: impl Iterator<Item = &'a HeldRecord>,
    ) -> Vec<RecordMemo> {
        held.map(|h| self.memo_of(h)).collect()
    }
    fn memo_of(&self, h: &HeldRecord) -> RecordMemo {
        use sha2::{Digest, Sha256};
        {
            let d: [u8; 32] = Sha256::digest(&h.bytes).into();
            let entry = self.stage.get(&(h.path.clone(), d));
            let (verified, body, plaintext, header) = match entry.map(|e| (&e.stage, &e.signing)) {
                Some((Stage::Ready(c), Some(sk))) => {
                    let vk = verified_key(&d, sk);
                    let verified = self.verified.contains(&vk);
                    let plaintext = self.opened.get(&c.digest).cloned().flatten();
                    // Stage one is kept only for a record whose signature verified and whose payload opened:
                    // then nothing of the envelope but these facts is read again.
                    let header = (verified && plaintext.is_some()).then(|| {
                        let hd = &c.header;
                        HeaderMemo {
                            namespace: hd.namespace.clone(),
                            author: hd.author.clone(),
                            epoch: hd.epoch,
                            id: hd.id.clone(),
                            clock: hd.clock,
                            authority: hd.authority,
                            created: hd.created.clone(),
                            level: hd.level,
                            previous: hd.previous.clone(),
                            nonce: crate::v05::engine::hex(&hd.nonce),
                            live: hd.live.clone(),
                            unknown: hd.unknown.clone(),
                            signing: Some(crate::v05::engine::hex(sk)),
                        }
                    });
                    (
                        verified.then(|| hex32(&vk)),
                        Some(c.digest.clone()),
                        plaintext,
                        header,
                    )
                }
                _ => (None, None, None, None),
            };
            RecordMemo {
                path: h.path.clone(),
                sha256: hex32(&d),
                verified,
                body,
                plaintext,
                header,
            }
        }
    }
    /// Take a memo back. The caller vouches for it (the engine, from a sealed checkpoint).
    ///
    /// A lock keeps the signatures taken back here ([`JudgeCache::signatures_only`]). They come
    /// from a checkpoint whose seal verified, and the engine relies on them from the open on:
    /// checking them again at the lock would show a forged seal only after it was used, and an
    /// engine that starts from its saved state would check nearly every signature twice.
    pub(crate) fn import_memo(&mut self, memo: Vec<RecordMemo>, account: &AccountId) {
        for m in memo {
            let verified = m.verified.as_deref().and_then(unhex32);
            if let Some(v) = verified {
                self.verified.insert(v);
            }
            let (Some(body), Some(pt)) = (m.body, m.plaintext) else {
                continue;
            };
            if !is_lower_hex(&body, 64) {
                continue;
            }
            self.opened.insert(body.clone(), Some(pt));
            let (Some(h), Some(sha), true) = (m.header, unhex32(&m.sha256), verified.is_some())
            else {
                continue;
            };
            let (Some(signing), Some(nonce)) =
                (h.signing.as_deref().and_then(unhex), unhex(&h.nonce))
            else {
                continue;
            };
            let header = OperationHeader {
                body: Vec::new(),
                account: account.clone(),
                namespace: h.namespace,
                author: h.author.clone(),
                epoch: h.epoch,
                id: h.id,
                clock: h.clock,
                authority: h.authority,
                created: h.created,
                level: h.level,
                previous: h.previous,
                nonce,
                ciphertext: Vec::new(),
                live: h.live,
                unknown: h.unknown,
            };
            let cand = Cand {
                path: m.path.clone(),
                digest: body,
                header,
                aad: Vec::new(),
            };
            self.stage.insert(
                (m.path, sha),
                StageEntry {
                    author: Some(h.author),
                    signing: Some(signing),
                    stage: Stage::Ready(Arc::new(cand)),
                },
            );
        }
        self.imported_floor = self.imported_floor.max(self.opened.len());
    }
    /// Whether a remembered stage can stand for parsing the record again: always, except a lean one (made from a
    /// sealed memo, without its ciphertext) once the plaintext it needs is no longer remembered.
    fn usable(&self, e: &StageEntry) -> bool {
        match &e.stage {
            Stage::Ready(c) | Stage::Unknown(c) if c.lean() => {
                matches!(self.opened.get(&c.digest), Some(Some(_)))
            }
            _ => true,
        }
    }
    /// A new, empty cache.
    pub fn new() -> Self {
        Self::default()
    }
    /// Work done since the cache was made.
    pub fn totals(&self) -> JudgeStats {
        self.totals
    }
    /// Work done by the latest judgement.
    pub fn last_run(&self) -> JudgeStats {
        self.run
    }
    /// Remembered records.
    pub fn len(&self) -> usize {
        self.stage.len()
    }
    /// True when nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.stage.is_empty()
    }
}

/// [`judge_core`] with a cache, for a caller (the account) that judges a growing set again and
/// again. `print` must be a hash of everything the judgement reads from `auth` that `auth`'s
/// verified branch does not fix (members and their terms, expiries, revocations, the fork
/// seq); the walk is resumed only when it is equal to the previous call's.
pub(crate) fn judge_cached(
    auth: &RecordAuthority,
    keys: &EpochKeys,
    held: &[HeldRecord],
    cache: &mut JudgeCache,
    print: [u8; 32],
) -> Judgement {
    judge_impl(auth, keys, held, None, Some((cache, print)))
}

fn judge_impl(
    auth: &RecordAuthority,
    keys: &EpochKeys,
    held: &[HeldRecord],
    unsigned: Option<usize>,
    cache: Option<(&mut JudgeCache, [u8; 32])>,
) -> Judgement {
    judge_with_prepared(
        auth,
        keys,
        held,
        unsigned,
        cache,
        &super::signature::PreparedKeys::default(),
    )
}

fn judge_with_prepared(
    auth: &RecordAuthority,
    keys: &EpochKeys,
    held: &[HeldRecord],
    unsigned: Option<usize>,
    mut cache: Option<(&mut JudgeCache, [u8; 32])>,
    prepared: &super::signature::PreparedKeys,
) -> Judgement {
    use sha2::{Digest, Sha256};
    let account = auth.account().clone();
    let mut run = JudgeStats::default();
    if let Some((c, _)) = cache.as_mut() {
        if c.account.as_deref().is_some_and(|a| a != account.as_str()) {
            **c = JudgeCache::default();
        }
        c.account = Some(account.as_str().to_string());
    }
    // Stage one.
    let mut records: Vec<Option<Arc<Judged>>> = vec![None; held.len()];
    // `(held index, candidate, unknown author)`, one per distinct body.
    let mut cands: Vec<(usize, Arc<Cand>, bool)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut aliases: Vec<(usize, String)> = Vec::new();
    let mut fresh_stage: Vec<((String, [u8; 32]), StageEntry)> = Vec::new();
    let mut fresh_verified: Vec<[u8; 32]> = Vec::new();
    // Prepare only keys that reach signature verification on a stage-cache miss.
    // The shared cache also bounds distinct authors in a single parallel batch.
    let indexed: Vec<_> = held.iter().enumerate().collect();
    let stages = crate::verification::parallel_map(&indexed, |&(idx, h)| {
        let memo_key = cache.as_ref().map(|_| {
            let d: [u8; 32] = Sha256::digest(&h.bytes).into();
            (h.path.clone(), d)
        });
        let hit = match (&cache, &memo_key) {
            (Some((c, _)), Some(k)) => c.stage.get(k).filter(|e| {
                c.usable(e)
                    && match &e.author {
                        None => true,
                        Some(a) => {
                            auth.member(a).map(|m| m.request.signing.as_slice())
                                == e.signing.as_deref()
                                && unsigned != Some(idx)
                        }
                    }
            }),
            _ => None,
        };
        let mut work = JudgeStats::default();
        let stage = match hit {
            Some(e) => e.stage.clone(),
            None => {
                work.parsed = 1;
                stage_one(
                    auth,
                    h,
                    unsigned == Some(idx),
                    &mut work.signatures,
                    cache.as_ref().map(|(c, _)| &c.verified),
                    Some(prepared),
                )
            }
        };
        (memo_key, stage, work)
    });
    for (idx, (memo_key, stage, work)) in stages.into_iter().enumerate() {
        let h = &held[idx];
        run.parsed += work.parsed;
        run.signatures += work.signatures;
        if work.parsed != 0 {
            if let (Some(k), true) = (memo_key, unsigned.is_none()) {
                let (author, signing) = match &stage {
                    Stage::Bad(_) => match parse_candidate(h) {
                        Ok(c) => {
                            let s = auth
                                .member(&c.header.author)
                                .map(|m| m.request.signing.clone());
                            (Some(c.header.author), s)
                        }
                        Err(_) => (None, None),
                    },
                    Stage::Unknown(c) | Stage::Ready(c) => (
                        Some(c.header.author.clone()),
                        auth.member(&c.header.author)
                            .map(|m| m.request.signing.clone()),
                    ),
                };
                if let (Stage::Ready(_), Some(sk)) = (&stage, &signing) {
                    fresh_verified.push(verified_key(&k.1, sk));
                }
                fresh_stage.push((
                    k,
                    StageEntry {
                        author,
                        signing,
                        stage: stage.clone(),
                    },
                ));
            }
        }
        let (c, unknown) = match stage {
            Stage::Bad(j) => {
                records[idx] = Some(Arc::new(*j));
                continue;
            }
            Stage::Unknown(c) => (c, true),
            Stage::Ready(c) => (c, false),
        };
        if !seen.insert(c.digest.clone()) {
            aliases.push((idx, c.digest.clone()));
            continue;
        }
        cands.push((idx, c, unknown));
    }
    let mut order: Vec<usize> = (0..cands.len()).collect();
    order.sort_by(|a, b| fold_key(&cands[*a].1).cmp(&fold_key(&cands[*b].1)));
    let all: Vec<&Arc<Cand>> = cands.iter().map(|(_, c, _)| c).collect();
    let kept = kept_sets(auth, &all);
    let keys_fp: Vec<(String, u64)> = auth
        .namespaces()
        .iter()
        .flat_map(|ns| {
            (1..=auth.latest_epoch(ns))
                .filter(|e| keys.get(&account, ns, *e).is_some())
                .map(|e| (ns.clone(), e))
                .collect::<Vec<_>>()
        })
        .collect();
    // Can the previous walk be resumed? Only when everything it read is as it was, every body
    // it judged is still held, and every new body sorts after the last one it judged.
    let mut resume: Option<Resume> = None;
    let mut by_digest: BTreeMap<String, Arc<Judged>> = BTreeMap::new();
    if let Some((c, print)) = cache.as_mut() {
        if let Some(last) = c.last.take() {
            let old_held =
                last.by_digest.keys().filter(|d| seen.contains(*d)).count() == last.by_digest.len();
            let fresh: Vec<usize> = order
                .iter()
                .copied()
                .filter(|i| !last.by_digest.contains_key(&cands[*i].1.digest))
                .collect();
            let after = fresh.iter().all(|i| {
                last.last_key
                    .as_ref()
                    .is_none_or(|k| fold_key(&cands[*i].1) > *k)
            });
            if old_held
                && after
                && last.print == *print
                && last.keys == keys_fp
                && last.kept == kept
            {
                by_digest = last.by_digest;
                resume = Some((last.state, fresh, last.last_key, last.ns_last));
            }
        }
    }
    let (mut state, walk, mut last_key, mut ns_last): (
        WalkState,
        Vec<usize>,
        Option<FoldKey>,
        BTreeMap<String, FoldKey>,
    ) = match resume {
        Some((s, fresh, k, n)) => {
            run.resumed = true;
            (s, fresh, k, n)
        }
        None => (WalkState::default(), order.clone(), None, BTreeMap::new()),
    };
    let env = JudgeEnv {
        auth,
        keys,
        account: account.clone(),
        kept: &kept,
    };
    for &ci in &walk {
        let (_, c, early) = &cands[ci];
        run.walked += 1;
        let memo = cache.as_mut().map(|(cc, _)| &mut cc.opened);
        let j = judge_candidate(&env, &mut state, memo, &mut run, c, *early);
        let key = fold_key(c);
        state.note(&key, &c.header.namespace, &j);
        last_key = Some(key.clone());
        ns_last.insert(c.header.namespace.clone(), key);
        by_digest.insert(c.digest.clone(), Arc::new(j));
    }
    for (ci, (idx, c, _)) in cands.iter().enumerate() {
        let _ = ci;
        records[*idx] = by_digest.get(&c.digest).cloned();
    }
    for (idx, digest) in aliases {
        // An alias is the same body at another path: its own judgement, with its own path.
        records[idx] = by_digest.get(&digest).map(|j| {
            let mut j = Judged::clone(j);
            j.path = held[idx].path.clone();
            Arc::new(j)
        });
    }
    if let Some((c, print)) = cache {
        for (k, e) in fresh_stage {
            c.stage.insert(k, e);
        }
        c.verified.extend(fresh_verified);
        // Forget what no held record names, so the cache stays the size of the held set.
        // Opened payloads of live candidates share this memo, so it is not pruned to the held
        // records; it is bounded by size instead.
        if c.opened.len()
            > held
                .len()
                .max(c.imported_floor)
                .saturating_mul(4)
                .saturating_add(65_536)
        {
            let live: BTreeSet<&str> = by_digest.keys().map(String::as_str).collect();
            c.opened.retain(|d, _| live.contains(d.as_str()));
        }
        if !held.is_empty() && held.len() >= c.imported_floor {
            c.imported_floor = 0;
        }
        if c.verified.len() > 1 << 20 {
            c.verified.clear();
        }
        c.totals.parsed += run.parsed;
        c.totals.signatures += run.signatures;
        c.totals.opened += run.opened;
        c.totals.walked += run.walked;
        c.run = run;
        c.last = Some(Last {
            print,
            keys: keys_fp,
            kept,
            by_digest: by_digest.clone(),
            state,
            last_key,
            ns_last,
            held: held.len(),
        });
        // A memo taken back from a sealed checkpoint is kept until the records it covers are held (the first walks of
        // an open judge the authority side before any record is read).
        if c.stage.len()
            > held
                .len()
                .max(c.imported_floor)
                .saturating_mul(2)
                .saturating_add(64)
        {
            let held_keys: BTreeSet<(String, [u8; 32])> = held
                .iter()
                .map(|h| (h.path.clone(), Sha256::digest(&h.bytes).into()))
                .collect();
            c.stage.retain(|k, _| held_keys.contains(k));
        }
    }
    let records: Vec<Arc<Judged>> = records
        .into_iter()
        .enumerate()
        .map(|(i, j)| {
            j.unwrap_or_else(|| Arc::new(Judged::invalid(&held[i].path, malformed("not judged"))))
        })
        .collect();
    let (proposals, held_resolutions) = fold_proposals(auth, &records);
    Judgement {
        owners: owners_records(records.iter()),
        records,
        proposals,
        held_resolutions,
    }
}

/// What [`judge_extend`] found about the records it added.
pub(crate) struct Extended {
    /// Whether some new record could change the §11.6 proposal fold (a proposal, an accept or a
    /// decline), so that the proposals were folded again.
    pub proposals_refolded: bool,
}

/// Whether the walk of the last judgement can be resumed for `new` records: nothing the walk
/// read has changed (the same `print`, the same epoch keys, no revoked member's kept set, the
/// same account) and the previous walk is remembered. Pure; changes nothing.
fn can_resume(
    auth: &RecordAuthority,
    keys: &EpochKeys,
    cache: &JudgeCache,
    print: [u8; 32],
) -> bool {
    let account = auth.account();
    if cache.account.as_deref() != Some(account.as_str()) {
        return false;
    }
    let Some(last) = cache.last.as_ref() else {
        return false;
    };
    // A revoked member's kept set stays as it was unless a record arrives that a walk wanted
    // (checked per new record in `judge_extend`).
    if last.print != print {
        return false;
    }
    let keys_fp: Vec<(String, u64)> = auth
        .namespaces()
        .iter()
        .flat_map(|ns| {
            (1..=auth.latest_epoch(ns))
                .filter(|e| keys.get(account, ns, *e).is_some())
                .map(|e| (ns.clone(), e))
                .collect::<Vec<_>>()
        })
        .collect();
    last.keys == keys_fp
}

/// The judgement of a held set that grew by `held[at]` for each `at` in `new_at` (ascending,
/// positions in the grown set), computed from the judgement of the set before: only the new
/// records are parsed, signature-checked and walked, and `j` is changed to be exactly what
/// [`judge_cached`] would give over the grown set. Returns `None`, changing nothing, when that
/// cannot be promised: the walk cannot be resumed (see [`can_resume`]), a new record is no
/// record at all, or some new record sorts before the last one walked in fold order.
pub(crate) fn judge_extend(
    auth: &RecordAuthority,
    keys: &EpochKeys,
    cache: &mut JudgeCache,
    print: [u8; 32],
    j: &mut Judgement,
    fresh: &[(usize, &HeldRecord)],
    total: usize,
) -> Option<Extended> {
    use sha2::{Digest, Sha256};
    if fresh.is_empty() || j.records.len() + fresh.len() != total {
        return None;
    }
    if !can_resume(auth, keys, cache, print) {
        return None;
    }
    let account = auth.account().clone();
    // Stage one of each new record, without touching the cache yet.
    let mut run = JudgeStats::default();
    let mut staged: Vec<(usize, Stage)> = Vec::with_capacity(fresh.len());
    let mut fresh_stage: Vec<((String, [u8; 32]), StageEntry)> = Vec::new();
    let mut fresh_verified: Vec<[u8; 32]> = Vec::new();
    for &(at, h) in fresh {
        let d: [u8; 32] = Sha256::digest(&h.bytes).into();
        let k = (h.path.clone(), d);
        let hit = cache.stage.get(&k).filter(|e| {
            cache.usable(e)
                && match &e.author {
                    None => true,
                    Some(a) => auth.member(a).map(|m| m.request.signing.clone()) == e.signing,
                }
        });
        let stage = match hit {
            Some(e) => e.stage.clone(),
            None => {
                run.parsed += 1;
                let stage = stage_one(
                    auth,
                    h,
                    false,
                    &mut run.signatures,
                    Some(&cache.verified),
                    None,
                );
                let (author, signing) = match &stage {
                    Stage::Bad(_) => return None,
                    Stage::Unknown(c) | Stage::Ready(c) => (
                        Some(c.header.author.clone()),
                        auth.member(&c.header.author)
                            .map(|m| m.request.signing.clone()),
                    ),
                };
                if let (Stage::Ready(_), Some(sk)) = (&stage, &signing) {
                    fresh_verified.push(verified_key(&k.1, sk));
                }
                fresh_stage.push((
                    k,
                    StageEntry {
                        author,
                        signing,
                        stage: stage.clone(),
                    },
                ));
                stage
            }
        };
        if matches!(stage, Stage::Bad(_)) {
            return None;
        }
        staged.push((at, stage));
    }
    let last = cache.last.as_ref()?;
    // The remembered walk must be over exactly the records this judgement is of: the cache is
    // shared with candidate derivations that can be discarded.
    if last.held != j.records.len() {
        return None;
    }
    // One candidate per body: a body already judged (or earlier among the new ones) is an alias.
    let mut by_new: BTreeMap<String, usize> = BTreeMap::new();
    let mut cands: Vec<(usize, Arc<Cand>, bool)> = Vec::new();
    let mut aliases: Vec<(usize, String)> = Vec::new();
    for (at, stage) in &staged {
        let (c, unknown) = match stage {
            Stage::Unknown(c) => (c.clone(), true),
            Stage::Ready(c) => (c.clone(), false),
            Stage::Bad(_) => return None,
        };
        if last.by_digest.contains_key(&c.digest) || by_new.contains_key(&c.digest) {
            aliases.push((*at, c.digest.clone()));
            continue;
        }
        by_new.insert(c.digest.clone(), *at);
        cands.push((*at, c, unknown));
    }
    let mut order: Vec<usize> = (0..cands.len()).collect();
    order.sort_by(|a, b| fold_key(&cands[*a].1).cmp(&fold_key(&cands[*b].1)));
    // A record that a revoked member's kept walk wanted changes that kept set: rebuild.
    if cands
        .iter()
        .any(|(_, c, _)| last.kept.values().any(|k| k.missing.contains(&c.digest)))
    {
        return None;
    }
    // Each new record must come after the last walked in its own namespace (the clock rule reads
    // the highest clock of the namespace so far), and must not interact with the records walked
    // after it through its author: no write budget (a budget counts across namespaces) and an
    // operation ID no walked record used (`duplicateID`). Records after the global last key
    // need neither check: nothing was walked after them.
    {
        let mut ns_last = last.ns_last.clone();
        let mut ids: BTreeSet<(String, String)> = BTreeSet::new();
        for &i in &order {
            let (_, c, _) = &cands[i];
            let key = fold_key(c);
            let after_all = last.last_key.as_ref().is_none_or(|k| key > *k);
            if !after_all {
                // A record placed before the last one walked in its namespace changes the
                // highest clock the records after it read, and no more: a record after it
                // passed the clock bound with a lower highest clock and passes with a higher
                // one, so only for a record too far ahead after it can anything change.
                if ns_last.get(&c.header.namespace).is_some_and(|k| key <= *k)
                    && last
                        .state
                        .jump_keys
                        .get(&c.header.namespace)
                        .is_some_and(|s| {
                            s.range((std::ops::Bound::Excluded(&key), std::ops::Bound::Unbounded))
                                .next()
                                .is_some()
                        })
                {
                    return None;
                }
                let budgeted = auth
                    .member(&c.header.author)
                    .is_none_or(|m| m.terms.writes().is_some());
                let seen = last
                    .state
                    .reserved
                    .get(&c.header.author)
                    .is_some_and(|s| s.contains(&c.header.id))
                    || last
                        .state
                        .authentic
                        .contains(&(c.header.author.clone(), c.header.id.clone()))
                    || !ids.insert((c.header.author.clone(), c.header.id.clone()));
                if budgeted || seen {
                    return None;
                }
            }
            ns_last.insert(c.header.namespace.clone(), key);
        }
    }
    // From here nothing refuses: the walk resumes.
    let mut last = cache.last.take()?;
    let kept: KeptSets = last.kept.clone();
    let env = JudgeEnv {
        auth,
        keys,
        account,
        kept: &kept,
    };
    let mut judged_new: Vec<(usize, Arc<Judged>)> = Vec::with_capacity(fresh.len());
    for &ci in &order {
        let (at, c, early) = &cands[ci];
        run.walked += 1;
        let key = fold_key(c);
        let ns = &c.header.namespace;
        let late = last.ns_last.get(ns).is_some_and(|k| key <= *k);
        let jd = if late {
            // Judged at its place: the highest clock before it is that of the last record
            // that counts before it, and nothing else of the walk is read (its
            // author holds no budget and its ID is new, checked above).
            let before = last
                .state
                .counted_keys
                .get(ns)
                .and_then(|s| s.range(..&key).next_back())
                .map_or(0, |k| k.0);
            let mut at = WalkState::default();
            at.highest.insert(ns.clone(), before);
            let jd = judge_candidate(&env, &mut at, Some(&mut cache.opened), &mut run, c, *early);
            for (a, ids) in at.reserved {
                last.state.reserved.entry(a).or_default().extend(ids);
            }
            last.state.authentic.extend(at.authentic);
            if jd.reach == Reach::Counts {
                let h = last.state.highest.entry(ns.clone()).or_insert(0);
                *h = (*h).max(c.header.clock);
            }
            jd
        } else {
            judge_candidate(
                &env,
                &mut last.state,
                Some(&mut cache.opened),
                &mut run,
                c,
                *early,
            )
        };
        last.state.note(&key, ns, &jd);
        if last.last_key.as_ref().is_none_or(|k| key > *k) {
            last.last_key = Some(key.clone());
        }
        if !late {
            last.ns_last.insert(ns.clone(), key);
        }
        let jd = Arc::new(jd);
        last.by_digest.insert(c.digest.clone(), jd.clone());
        judged_new.push((*at, jd));
    }
    for (at, digest) in aliases {
        let mut jd = Judged::clone(last.by_digest.get(&digest)?);
        jd.path = fresh.iter().find(|(a, _)| *a == at)?.1.path.clone();
        judged_new.push((at, Arc::new(jd)));
    }
    judged_new.sort_by_key(|(at, _)| *at);
    let new_owners = owners_records(judged_new.iter().map(|(_, jd)| jd));
    let proposals_refolded = judged_new.iter().any(|(_, jd)| {
        jd.level == Some(Level::Propose)
            || jd
                .plaintext
                .as_ref()
                .is_some_and(|p| resolution_targets(p).is_some())
    });
    // Splice the new judgements in at their positions (ascending, final positions): a few are
    // inserted in place; many are merged in one pass.
    if judged_new.len() <= 16 {
        for (at, jd) in judged_new {
            if at > j.records.len() {
                return None;
            }
            j.records.insert(at, jd);
        }
    } else {
        let old = std::mem::take(&mut j.records);
        let mut merged: Vec<Arc<Judged>> = Vec::with_capacity(total);
        let mut old_it = old.into_iter();
        let mut new_it = judged_new.into_iter().peekable();
        for pos in 0..total {
            match new_it.peek() {
                Some((at, _)) if *at == pos => {
                    if let Some((_, jd)) = new_it.next() {
                        merged.push(jd);
                    }
                }
                _ => {
                    if let Some(o) = old_it.next() {
                        merged.push(o);
                    }
                }
            }
        }
        j.records = merged;
    }
    j.owners.extend(new_owners);
    if proposals_refolded {
        let (proposals, held_resolutions) = fold_proposals(auth, &j.records);
        j.proposals = proposals;
        j.held_resolutions = held_resolutions;
    }
    for (k, e) in fresh_stage {
        cache.stage.insert(k, e);
    }
    cache.verified.extend(fresh_verified);
    cache.totals.parsed += run.parsed;
    cache.totals.signatures += run.signatures;
    cache.totals.opened += run.opened;
    cache.totals.walked += run.walked;
    run.resumed = true;
    cache.run = run;
    last.held = total;
    cache.last = Some(last);
    Some(Extended { proposals_refolded })
}

/// Whether this answer to a proposal counts. Where only some may write a field it holds, only
/// they settle it: a member picks its own clock, so anyone else's no could come before their yes.
pub(crate) fn may_settle(
    auth: &RecordAuthority,
    p: &ProposalStatus,
    resolver: &str,
    accept: bool,
    authority: u64,
    owners: bool,
) -> bool {
    let state = auth.state();
    let by = super::kinds::Writer {
        // Who may write it needs only a yes; a no is the answer of whoever gives it.
        author: if accept { &p.proposer } else { resolver },
        accepter: Some(resolver),
        controller: owners,
        unsettled: false,
    };
    p.records().iter().all(|(kind, payload)| {
        state
            .kind_at(&p.namespace, kind, authority)
            .is_none_or(|kind| kind.may_settle(payload, by))
    })
}

/// The §11.6 fold over the admitted, authenticated records.
fn fold_proposals(
    auth: &RecordAuthority,
    records: &[Arc<Judged>],
) -> (Vec<ProposalStatus>, Vec<HeldResolution>) {
    let mut live: Vec<&Judged> = records
        .iter()
        .map(|r| &**r)
        .filter(|r| r.outcome == Outcome::Admitted && r.plaintext.is_some() && r.folded)
        .collect();
    live.sort_by(|a, b| {
        (a.clock, a.author.as_deref(), a.id.as_deref()).cmp(&(
            b.clock,
            b.author.as_deref(),
            b.id.as_deref(),
        ))
    });
    let mut proposals: Vec<ProposalStatus> = Vec::new();
    for r in &live {
        if r.level == Some(Level::Propose) {
            let (Some(ns), Some(id), Some(author), Some(pt)) = (
                r.namespace.clone(),
                r.id.clone(),
                r.author.clone(),
                r.plaintext.as_ref(),
            ) else {
                continue;
            };
            if proposals.iter().any(|p| p.namespace == ns && p.id == id) {
                continue;
            }
            proposals.push(ProposalStatus {
                namespace: ns,
                id,
                proposer: author,
                kind: pt
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                clock: r.clock,
                payload: pt.get("payload").cloned().unwrap_or(Value::Null),
                state: ProposalState::Pending,
                evidence: Vec::new(),
                ignored: Vec::new(),
            });
        }
    }
    let mut held_res = Vec::new();
    let mut withdrawn = BTreeSet::new();
    for r in &live {
        if r.level != Some(Level::Write) {
            continue;
        }
        let (Some(ns), Some(rid), Some(resolver), Some(pt)) = (
            r.namespace.as_ref(),
            r.id.as_ref(),
            r.author.as_ref(),
            r.plaintext.as_ref(),
        ) else {
            continue;
        };
        let Some(targets) = resolution_targets(pt) else {
            continue;
        };
        let accept = pt.get("kind").and_then(Value::as_str) == Some("colophon.accept");
        for target in targets {
            let Some(p) = proposals
                .iter_mut()
                .find(|p| &p.namespace == ns && p.id == target)
            else {
                held_res.push(HeldResolution {
                    resolution: rid.clone(),
                    proposal: target,
                });
                continue;
            };
            let may_write = auth.member(resolver).is_some_and(|m| {
                m.record_entry_at(ns, r.authority)
                    .is_some_and(|e| may_resolve(p, e, &m.terms, accept))
            });
            // An agent's yes would make its own suggestion a fact, which its word alone never is.
            let settles = may_settle(auth, p, resolver, accept, r.authority, r.owners)
                && !(accept && auth.only_suggests(ns, &p.kind, &p.payload, resolver));
            // Its proposer may take it back, which holds until someone who may settles it, either way.
            let takes_back = !settles
                && !accept
                && *resolver == p.proposer
                && p.state == ProposalState::Pending;
            if !may_write || !(settles || takes_back) || r.clock <= p.clock {
                p.ignored.push(rid.clone());
                continue;
            }
            let this = (ns.clone(), p.id.clone());
            let taken_back = withdrawn.remove(&this);
            if takes_back {
                withdrawn.insert(this);
            }
            if p.state == ProposalState::Pending || taken_back {
                p.state = if accept {
                    ProposalState::Accepted {
                        resolution: rid.clone(),
                        by: resolver.clone(),
                        at: (r.clock, resolver.clone(), rid.clone()),
                        authority: r.authority,
                        owners: r.owners,
                    }
                } else {
                    ProposalState::Declined {
                        resolution: rid.clone(),
                        by: resolver.clone(),
                    }
                };
            } else {
                p.evidence.push(rid.clone());
            }
        }
    }
    (proposals, held_res)
}

/// Admit a held set against the account's authority objects: the verifier's verdict, then
/// [`judge_records`]. This is the end-to-end admission API.
pub fn admit_records(
    objects: &Objects,
    now_ms: i64,
    keys: &EpochKeys,
    held: &[HeldRecord],
) -> Result<Judgement> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    Ok(judge_records(&auth, keys, held))
}

/// A held header whose signature, account binding and path check out, as the write side needs
/// to know it (author chains, revocation heads).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderInfo {
    /// The header body digest.
    pub digest: String,
    /// Author.
    pub author: String,
    /// Namespace.
    pub namespace: String,
    /// Operation ID.
    pub id: String,
    /// Clock.
    pub clock: u64,
    /// Epoch.
    pub epoch: u64,
    /// The previous header digest.
    pub previous: Option<String>,
    /// Nonce.
    pub nonce: Vec<u8>,
    /// The path it is held at.
    pub path: String,
    /// Carries a live stamp: a retained copy of a replaceable revision (0.3 §5.1), which is
    /// not part of any author chain (`previous` is null by rule).
    pub live: bool,
}
/// The held headers that parse, bind to the account and path and carry a valid signature by a
/// member of the verified history. Anything else is left out.
pub fn verified_headers(auth: &RecordAuthority, held: &[HeldRecord]) -> Vec<HeaderInfo> {
    let mut out = Vec::new();
    for h in held.iter() {
        if let Stage::Ready(c) = stage_one(auth, h, false, &mut 0, None, None) {
            out.push(HeaderInfo {
                digest: c.digest.clone(),
                author: c.header.author.clone(),
                namespace: c.header.namespace.clone(),
                id: c.header.id.clone(),
                clock: c.header.clock,
                epoch: c.header.epoch,
                previous: c.header.previous.clone(),
                nonce: c.header.nonce.clone(),
                path: c.path.clone(),
                live: c.header.live.is_some(),
            });
        }
    }
    out
}
/// The maximal heads of `author`'s `/5` chain in `namespace` among `headers`: the digests no
/// other of its headers there names as `previous` (§11.2).
pub fn chain_heads(headers: &[HeaderInfo], author: &str, namespace: &str) -> Vec<String> {
    let mine: Vec<&HeaderInfo> = headers
        .iter()
        .filter(|h| h.author == author && h.namespace == namespace && !h.live)
        .collect();
    let named: BTreeSet<&str> = mine.iter().filter_map(|h| h.previous.as_deref()).collect();
    let mut heads: Vec<String> = mine
        .iter()
        .filter(|h| !named.contains(h.digest.as_str()))
        .map(|h| h.digest.clone())
        .collect();
    heads.sort();
    heads.dedup();
    heads
}
/// The §9.5 kept set a revocation of `member` with these `kept` digests and `heads` would
/// have over `headers`, and whether some walk is incomplete (a header of a chain is not held).
pub fn revocation_reach(
    headers: &[HeaderInfo],
    member: &str,
    kept: &[String],
    heads: &[(String, String)],
    v1: bool,
) -> (BTreeSet<String>, bool) {
    let held: BTreeMap<String, Walk> = headers
        .iter()
        .map(|h| {
            (
                h.digest.clone(),
                Walk {
                    author: h.author.clone(),
                    namespace: h.namespace.clone(),
                    previous: h.previous.clone(),
                    live: h.live,
                },
            )
        })
        .collect();
    let set = kept_set(&kept.iter().cloned().collect(), heads, member, &held, v1);
    (set.digests, set.incomplete)
}
impl Outcome {
    /// The refusal as a [`Failure`], or `None` for `Admitted`.
    pub fn failure(&self) -> Option<Failure> {
        const REASONS: [Reason; 11] = [
            Reason::NotGranted,
            Reason::Expired,
            Reason::Revoked,
            Reason::WrongEpoch,
            Reason::ClockJump,
            Reason::BudgetSpent,
            Reason::InvalidPayload,
            Reason::OutOfScope,
            Reason::Fork,
            Reason::Rollback,
            Reason::CaveatedLive,
        ];
        match self {
            Self::Admitted => None,
            Self::Refused(r) => Some(
                REASONS
                    .iter()
                    .find(|x| x.as_str() == *r)
                    .map_or_else(|| malformed(*r), |x| Failure::Refused(*x)),
            ),
            Self::Held(w) => Some(Failure::Unavailable(format!("held: {w}"))),
            Self::NewerFormat => Some(Failure::NewerFormat("something this version does not know".into())),
            Self::Invalid(c) => Some(malformed(c.clone())),
        }
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    fn assert_parallel_stage_parity(auth: &RecordAuthority, record: &HeldRecord) {
        let held: Vec<_> = (0..256)
            .map(|i| {
                let mut h = record.clone();
                match i % 4 {
                    1 => h.path.push_str("bad"),
                    2 => h.bytes = b"malformed".to_vec(),
                    3 => {
                        let mut env: Value = serde_json::from_slice(&h.bytes).expect("envelope");
                        env["signature"] =
                            Value::String(super::super::encoding::encode_base64(&[0; 64]));
                        h.bytes = canonical(&env).expect("canonical");
                    }
                    _ => {}
                }
                h
            })
            .collect();
        let prepared = super::super::signature::PreparedKeys::default();
        let check = |h: &HeldRecord, prepared| {
            let mut sigs = 0;
            let stage = stage_one(auth, h, false, &mut sigs, None, prepared);
            let result = match stage {
                Stage::Ready(c) => format!("ready {}", c.digest),
                Stage::Unknown(c) => format!("unknown {}", c.digest),
                Stage::Bad(j) => format!("bad {j:?}"),
            };
            (sigs, result)
        };
        let serial: Vec<_> = held.iter().map(|h| check(h, None)).collect();
        let parallel = crate::verification::parallel_map(&held, |h| check(h, Some(&prepared)));
        assert_eq!(serial, parallel);
        let keys = EpochKeys::new();
        let mut cache = JudgeCache::new();
        let first = judge_cached(auth, &keys, &held, &mut cache, [0; 32]);
        assert_eq!(cache.last_run().parsed, held.len() as u64);
        assert_eq!(
            cache.last_run().signatures,
            serial.iter().map(|r| r.0).sum::<u64>()
        );
        let again = judge_cached(auth, &keys, &held, &mut cache, [0; 32]);
        assert_eq!(cache.last_run().parsed, 0);
        assert_eq!(cache.last_run().signatures, 0);
        assert_eq!(format!("{first:?}"), format!("{again:?}"));
        assert_eq!(
            format!("{first:?}"),
            format!("{:?}", judge_core(auth, &keys, &held, None))
        );
    }

    #[test]
    fn judgement_prepares_only_uncached_verified_authors() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/0.5/records/proposal-missing");
        let mut entries: Vec<_> = std::fs::read_dir(root.join("records/authority"))
            .expect("authority")
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        let objects = Objects {
            entries: entries
                .iter()
                .map(|p| std::fs::read(p).expect("entry bytes"))
                .collect(),
            ..Objects::default()
        };
        let mut auth =
            RecordAuthority::from_objects(&objects, 1_795_132_800_000).expect("authority");
        let path = "ops/f17697d3f071101fdd021f98f624dcfb/notes/000000000002-fc58fdbeb049de584f32bc779e867cbe.json";
        let held = HeldRecord {
            path: path.into(),
            bytes: std::fs::read(root.join(path)).expect("record"),
        };
        let author = parse_candidate(&held).expect("candidate").header.author;
        let template = auth.member(&author).expect("author").clone();
        for i in 1..=512u64 {
            let mut member = template.clone();
            let mut secret = [0; 32];
            secret[24..].copy_from_slice(&i.to_be_bytes());
            let key = p256::ecdsa::SigningKey::from_slice(&secret).expect("signing key");
            member.request.signing = key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec();
            member.revoked_seq = Some(auth.authority_seq);
            auth.state.members.push(member);
        }
        let keys = EpochKeys::new();
        let mut cache = JudgeCache::new();
        for (batch, expected) in [
            (&[][..], 0),
            (std::slice::from_ref(&held), 1),
            (std::slice::from_ref(&held), 0),
        ] {
            let prepared = super::super::signature::PreparedKeys::default();
            judge_with_prepared(
                &auth,
                &keys,
                batch,
                None,
                Some((&mut cache, [0; 32])),
                &prepared,
            );
            assert_eq!(prepared.len(), expected);
            assert_eq!(cache.last_run().signatures, expected as u64);
        }
        let prepared = super::super::signature::PreparedKeys::default();
        judge_with_prepared(&auth, &keys, &[held], Some(0), None, &prepared);
        assert_eq!(prepared.len(), 0, "unsigned records need no prepared key");
    }

    /// What a lock hands on: which signatures verified, for exactly those bytes under exactly that key.
    #[test]
    fn what_a_lock_hands_on_vouches_for_the_same_bytes_and_key_only() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/0.5/records/proposal-missing");
        let mut entries: Vec<_> =
            std::fs::read_dir(root.join("records/authority")).expect("authority").map(|e| e.expect("entry").path()).collect();
        entries.sort();
        let objects = Objects {
            entries: entries.iter().map(|p| std::fs::read(p).expect("entry bytes")).collect(),
            ..Objects::default()
        };
        let mut auth = RecordAuthority::from_objects(&objects, 1_795_132_800_000).expect("authority");
        let path = "ops/f17697d3f071101fdd021f98f624dcfb/notes/000000000002-fc58fdbeb049de584f32bc779e867cbe.json";
        let held = HeldRecord { path: path.into(), bytes: std::fs::read(root.join(path)).expect("record") };
        let keys = EpochKeys::new();
        let mut cache = JudgeCache::new();
        judge_cached(&auth, &keys, std::slice::from_ref(&held), &mut cache, [0; 32]);
        assert_eq!(cache.last_run().signatures, 1);
        cache.opened_put("body", Some(json!({"secret": true})));
        assert!(!cache.stage.is_empty() && cache.last.is_some());

        let mut handed = JudgeCache::from(cache.signatures_only());
        assert!(handed.stage.is_empty() && handed.opened.is_empty() && handed.last.is_none());
        assert_eq!(handed.verified, cache.verified);
        judge_cached(&auth, &keys, std::slice::from_ref(&held), &mut handed, [0; 32]);
        assert_eq!((handed.last_run().parsed, handed.last_run().signatures), (1, 0), "the same bytes under the same key");

        // One byte of the signature is another.
        let mut envelope: Value = serde_json::from_slice(&held.bytes).expect("envelope");
        let signature = envelope["signature"].as_str().expect("signature").to_string();
        let first = if signature.starts_with('A') { "B" } else { "A" };
        envelope["signature"] = format!("{first}{}", &signature[1..]).into();
        let text = String::from_utf8(held.bytes.clone()).expect("text");
        let forged = HeldRecord {
            path: path.into(),
            bytes: text.replace(&signature, envelope["signature"].as_str().expect("signature")).into_bytes(),
        };
        assert_ne!(forged.bytes, held.bytes);
        let mut handed = JudgeCache::from(cache.signatures_only());
        let judged = judge_cached(&auth, &keys, std::slice::from_ref(&forged), &mut handed, [0; 32]);
        assert_eq!(handed.last_run().signatures, 1, "checked, not taken from memory");
        let cold = judge_core(&auth, &keys, std::slice::from_ref(&forged), None);
        assert!(matches!(judged.records[0].outcome, Outcome::Invalid(_)), "{:?}", judged.records[0]);
        assert_eq!(format!("{judged:?}"), format!("{cold:?}"));

        // The same bytes verified, but under another key than the author has.
        let mut other = JudgeCache::from(cache.signatures_only());
        other.verified = BTreeSet::from([verified_key(&bytes_digest(&held.bytes), &[4; 65])]);
        judge_cached(&auth, &keys, std::slice::from_ref(&held), &mut other, [0; 32]);
        assert_eq!(other.last_run().signatures, 1);

        // The index finds a member that is out, nobody for an ID that is none, and nobody in a state it was not made for.
        let author = parse_candidate(&held).expect("candidate").header.author;
        auth.state.members.iter_mut().find(|m| m.request.member_id() == author).expect("author").revoked_seq = Some(1);
        assert_eq!(auth.member(&author).and_then(|m| m.revoked_seq), Some(1));
        assert!(auth.member("00000000000000000000000000000000").is_none());
        auth.state.members.clear();
        assert!(auth.member(&author).is_none());
    }

    #[test]
    fn an_entry_that_keeps_nothing_by_an_earlier_law_answers_no() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/0.5/records/proposal-missing/records/authority");
        let mut entries: Vec<_> = std::fs::read_dir(root)
            .expect("authority")
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        let objects = Objects {
            entries: entries.iter().map(|p| std::fs::read(p).expect("entry bytes")).collect(),
            ..Objects::default()
        };
        let now = 1_795_132_800_000;
        let mut auth = RecordAuthority::from_objects(&objects, now).expect("authority");
        let author = "f17697d3f071101fdd021f98f624dcfb";
        let ask = |auth: &RecordAuthority, seq| auth.answers_before(seq, author, "notes", Access::Propose, now);
        assert!(matches!(ask(&auth, None), Answer::Yes), "today's law allows it");
        let seq = auth.authority_seq();
        assert!(matches!(ask(&auth, Some(seq)), Answer::No), "no entry keeps anything so");
        auth.before.insert(seq, std::sync::OnceLock::from(None));
        assert!(matches!(ask(&auth, Some(seq)), Answer::Yes), "the law before it refused nothing");
    }

    #[test]
    fn imported_plaintexts_survive_empty_and_partial_reopen() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/0.5/records/proposal-missing");
        let mut entries: Vec<_> = std::fs::read_dir(root.join("records/authority"))
            .expect("authority")
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        let objects = Objects {
            entries: entries
                .iter()
                .map(|p| std::fs::read(p).expect("entry bytes"))
                .collect(),
            ..Objects::default()
        };
        let auth = RecordAuthority::from_objects(&objects, 1_795_132_800_000).expect("authority");
        let path = "ops/f17697d3f071101fdd021f98f624dcfb/notes/000000000002-fc58fdbeb049de584f32bc779e867cbe.json";
        let held = HeldRecord {
            path: path.into(),
            bytes: std::fs::read(root.join(path)).expect("record"),
        };
        assert_parallel_stage_parity(&auth, &held);
        let c = parse_candidate(&held).expect("candidate");
        let plaintext = json!({"id": c.header.id, "kind": "colophon.accept", "payload": {"proposals": ["eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"]}});
        let mut memo: Vec<_> = (0..70_000)
            .map(|i| RecordMemo {
                path: String::new(),
                sha256: String::new(),
                verified: None,
                body: Some(format!("{i:064x}")),
                plaintext: Some(json!({"synthetic": i}).into()),
                header: None,
            })
            .collect();
        memo.push(RecordMemo {
            path: path.into(),
            sha256: String::new(),
            verified: None,
            body: Some(c.digest.clone()),
            plaintext: Some(plaintext.clone().into()),
            header: None,
        });
        let mut cache = JudgeCache::new();
        cache.import_memo(memo, auth.account());
        let mut keys = EpochKeys::new();
        keys.insert(EpochKey::from_secret(
            auth.account(),
            "notes",
            c.header.epoch,
            [42; 32],
        ))
        .expect("epoch");
        judge_cached(&auth, &keys, &[], &mut cache, [0; 32]);
        assert_eq!(cache.opened.len(), 70_001);
        assert_eq!(cache.imported_floor, 70_001);
        // The same load pattern as an engine's first batch, without manufacturing 16k signatures.
        let batch = vec![held.clone(); 16_384];
        let got = judge_cached(&auth, &keys, &batch, &mut cache, [0; 32]);
        assert_eq!(cache.last_run().opened, 0);
        assert_eq!(cache.opened.len(), 70_001);
        assert_eq!(got.records[0].plaintext.as_deref(), Some(&plaintext));
        let cold = judge_core(&auth, &keys, std::slice::from_ref(&held), None);
        assert_ne!(
            cold.records[0].plaintext, got.records[0].plaintext,
            "without the memo the deliberately different epoch key cannot decrypt"
        );
        let complete = vec![held; 70_001];
        judge_cached(&auth, &keys, &complete, &mut cache, [0; 32]);
        assert_eq!(cache.last_run().opened, 0);
        assert_eq!(cache.imported_floor, 0);
        judge_cached(&auth, &keys, &[], &mut cache, [0; 32]);
        assert!(
            cache.opened.is_empty(),
            "normal pruning resumes after the full load"
        );
        cache.import_memo(
            vec![RecordMemo {
                path: String::new(),
                sha256: String::new(),
                verified: None,
                body: Some(format!("{:064x}", 1)),
                plaintext: Some(Value::Null.into()),
                header: None,
            }],
            auth.account(),
        );
        cache.wipe_plaintext();
        assert_eq!(cache.imported_floor, 0);
    }
}
