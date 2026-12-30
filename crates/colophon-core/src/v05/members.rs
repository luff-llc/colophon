//! Members (§9): membership requests, and the `grant`, `renew`, `revoke` and `endSessions`
//! entry shapes with the §9 rules that don't depend on pending transitions; and the §3.3
//! one-key-one-principal invariant, including "a member is never a controller" (§9.7).
//!
//! Not here: who may sign these entries (§8.4 rules), sequencing and replay (§8.5), and whether
//! a grant containing `serves` or `import` is admissible as an immediate entry (§8.4 makes them
//! pending transitions; that classification is step 2). Callers pass the authority context a
//! rule needs (declared namespaces, current members, known principal keys).
use super::descriptor::valid_point;
use super::encoding::{bounds, byte_len_in, is_digest, Obj};
use super::ids::{key_id, AccountId};
use super::signature::RawEnvelope;
use super::terms::{valid_namespace, Terms, TermsKind};
use super::{bad_signature, malformed, require, Result, Unknown};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The generic header of an authority body (§8.1), split from the kind's fields. Shape only:
/// sequencing, `previous`, monotonic `issued` and signer binding are §8.5 (not here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityHeader {
    /// `colophon/authority/5`.
    pub protocol: String,
    /// Sequence number from 1.
    pub seq: u64,
    /// SHA-256 hex of the preceding body; `None` only at seq 1.
    pub previous: Option<String>,
    /// The recording by which the preceding entry is allowed, in a 1.0 library where that entry
    /// needs one: the home's receipt in base64.
    pub recorded: Option<String>,
    /// `issued` in ms, and its spelling.
    pub issued: (String, i64),
    /// The primary signer's ID.
    pub by: String,
    /// The kind.
    pub kind: String,
}
impl AuthorityHeader {
    /// Split a parsed `/5` authority body into its header and the remaining kind fields.
    pub fn split(body: Value) -> Result<(Self, Obj)> {
        let mut o = Obj::new(body, "")?;
        let protocol = o.string("protocol")?;
        let seq = o.uint("seq")?;
        require(seq >= 1, "seq must be at least 1")?;
        let previous = match o.value("previous")? {
            Value::Null => None,
            Value::String(s) if is_digest(&s) => Some(s),
            _ => return Err(malformed("previous must be a digest or null")),
        };
        require(
            previous.is_none() == (seq == 1),
            "previous is null exactly at seq 1",
        )?;
        // A first entry follows nothing, and an earlier library has no such field.
        let named = seq > 1 && protocol == crate::v05::history::law::PROTOCOL;
        let recorded = named.then(|| o.opt_string("recorded")).transpose()?.flatten();
        let issued = o.date("issued")?;
        let by = o.key_id("by")?;
        let kind = o.string("kind")?;
        Ok((
            Self {
                protocol,
                seq,
                previous,
                recorded,
                issued,
                by,
                kind,
            },
            o,
        ))
    }
}

/// A member's kind (§9.1).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum MemberKind {
    /// A device.
    Device,
    /// An app.
    App,
    /// An agent: its records are shown as written by AI.
    Agent,
    /// A server.
    Server,
    /// A kind this reader doesn't know (reported as unknown content).
    Unknown(String),
}
/// `custody` (§9.1), display only.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Custody {
    /// Hardware.
    Hardware,
    /// Platform.
    Platform,
    /// Software.
    Software,
    /// Custodial (needs `operator`).
    Custodial,
    /// Unknown (reported as unknown content).
    Unknown(String),
}

/// A verified membership request (§9.1).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Request {
    /// Exact request body bytes.
    pub body: Vec<u8>,
    /// The account it names.
    pub account: AccountId,
    /// Member signing point.
    pub signing: Vec<u8>,
    /// Member agreement point.
    pub agreement: Vec<u8>,
    /// Label.
    pub label: String,
    /// Kind.
    pub kind: MemberKind,
    /// Requested terms.
    pub terms: Terms,
    /// `created`, ms.
    pub created_ms: i64,
    /// Custody.
    pub custody: Option<Custody>,
    /// Operator.
    pub operator: Option<String>,
    /// Service endpoints (iff `terms.serves`).
    pub endpoints: Option<Vec<String>>,
    /// Unknown content in the request (fields, kind, custody, terms).
    pub unknown: Unknown,
}
/// How long a device's request to join can be allowed after it was made (its `created`): seven days. Every host
/// that lets a device in keeps this rule (the `colophon` CLI here, the Swift flow's `requestLifetime`), and the
/// waiting device shows the end and asks again after it, so a request is never waited on forever.
pub const JOIN_REQUEST_LIFETIME_MS: i64 = 7 * 24 * 60 * 60 * 1000;

impl Request {
    /// What it asks to be: `device`, `app`, `agent` or `server`, or a kind this version doesn't know.
    pub fn kind_name(&self) -> &str {
        match &self.kind {
            MemberKind::Device => "device",
            MemberKind::App => "app",
            MemberKind::Agent => "agent",
            MemberKind::Server => "server",
            MemberKind::Unknown(other) => other,
        }
    }

    /// When this request stops being one a device allows (`created` + [`JOIN_REQUEST_LIFETIME_MS`]), for a
    /// device's request; `None` for an app's, agent's or server's, which keep no such end.
    pub fn join_ends_ms(&self) -> Option<i64> {
        matches!(self.kind, MemberKind::Device)
            .then(|| self.created_ms.saturating_add(JOIN_REQUEST_LIFETIME_MS))
    }

    /// When a home's inbox forgets this request: `created` + [`JOIN_REQUEST_LIFETIME_MS`] for a device's or an
    /// app's (a browser asks as an app). `None` for an agent's or a server's, which no inbox takes. This bounds only
    /// how long it waits at the home: an app's request scanned or pasted keeps no end ([`Self::join_ends_ms`]).
    pub fn inbox_ends_ms(&self) -> Option<i64> {
        matches!(self.kind, MemberKind::Device | MemberKind::App)
            .then(|| self.created_ms.saturating_add(JOIN_REQUEST_LIFETIME_MS))
    }

    /// Whether this is a device's request whose end has passed at `now_ms`.
    pub fn join_ended(&self, now_ms: i64) -> bool {
        self.join_ends_ms().is_some_and(|end| now_ms >= end)
    }

    /// The member ID.
    pub fn member_id(&self) -> String {
        key_id(&self.signing)
    }
    /// Parse a request envelope (exactly `body` and `signature`), check its shape and verify
    /// its `raw` signature under `member.signing`. With `embedded` (inside a grant), the
    /// envelope bytes must be canonical too. Unknown content is kept in `unknown`.
    pub fn parse(envelope: &[u8], embedded: bool) -> Result<Self> {
        Self::parse_by(super::terms::valid_address, envelope, embedded)
    }
    /// The request that a signed entry carries, `v1` as [`super::history::State::is_v1`] says of its library.
    /// Apps from before 1.0 let a home in by almost any address that begins with `https://`, and the entry stays
    /// in the history when that home is gone. For reading such a history only: what a key is asked to sign, and
    /// all of a 1.0 library, is [`Self::parse`].
    pub(crate) fn parse_recorded(envelope: &[u8], embedded: bool, v1: bool) -> Result<Self> {
        Self::parse_by(if v1 { super::terms::valid_address } else { super::terms::older_address }, envelope, embedded)
    }
    fn parse_by(is_address: fn(&str) -> bool, envelope: &[u8], embedded: bool) -> Result<Self> {
        let mut sink = Unknown::default();
        let unknown = &mut sink;
        let env = RawEnvelope::parse(envelope, bounds::REQUEST_BODY, embedded)?;
        require(
            crate::v05::encoding::numbers_are_whole(&env.value),
            "a number that is not whole, or too large",
        )?;
        let mut o = Obj::new(env.value.clone(), "request")?;
        require(
            o.string("protocol")? == "colophon/request/5",
            "not a colophon/request/5 request",
        )?;
        let account = AccountId::parse(&o.string("account")?)?;
        let mut m = o.obj("member")?;
        let signing = m.bytes("signing", 65)?;
        let agreement = m.bytes("agreement", 65)?;
        m.finish(unknown);
        require(
            valid_point(&signing) && valid_point(&agreement),
            "member points must be valid",
        )?;
        require(signing != agreement, "member points must be distinct")?;
        let label = o.string("label")?;
        require(byte_len_in(&label, 1, 200), "label must be 1–200 bytes")?;
        let kind = match o.string("kind")?.as_str() {
            "device" => MemberKind::Device,
            "app" => MemberKind::App,
            "agent" => MemberKind::Agent,
            "server" => MemberKind::Server,
            other => {
                unknown.push(format!("request.kind={other}"));
                MemberKind::Unknown(other.into())
            }
        };
        let terms = Terms::parse(o.value("terms")?, TermsKind::Member)?;
        unknown.0.extend(terms.unknown().0.iter().cloned());
        require(!terms.import(), "requested terms contain import")?;
        let (_, created_ms) = o.date("created")?;
        let custody = o.opt_string("custody")?.map(|c| match c.as_str() {
            "hardware" => Custody::Hardware,
            "platform" => Custody::Platform,
            "software" => Custody::Software,
            "custodial" => Custody::Custodial,
            other => {
                unknown.push(format!("request.custody={other}"));
                Custody::Unknown(other.into())
            }
        });
        let operator = o.opt_string("operator")?;
        if let Some(op) = &operator {
            require(byte_len_in(op, 1, 200), "operator must be 1–200 bytes")?;
        }
        if custody == Some(Custody::Custodial) {
            require(operator.is_some(), "custodial custody needs an operator")?;
        }
        let endpoints = match o.opt_obj("service")? {
            None => None,
            Some(mut s) => {
                let items = s.array("endpoints")?;
                require(
                    (1..=8).contains(&items.len()),
                    "service.endpoints must have 1–8 entries",
                )?;
                let list = items
                    .into_iter()
                    .map(|v| match v {
                        Value::String(e) if is_address(&e) => Ok(e),
                        _ => Err(malformed("invalid service endpoint")),
                    })
                    .collect::<Result<Vec<_>>>()?;
                require(
                    list.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes()),
                    "service.endpoints must be sorted and distinct",
                )?;
                s.finish(unknown);
                Some(list)
            }
        };
        require(
            endpoints.is_some() == terms.serves_present(),
            "service is present if and only if terms.serves is",
        )?;
        o.finish(unknown);
        env.verify(&signing)
            .map_err(|e| bad_signature(format!("request: {e}")))?;
        Ok(Self {
            body: env.body,
            account,
            signing,
            agreement,
            label,
            kind,
            terms,
            created_ms,
            custody,
            operator,
            endpoints,
            unknown: sink,
        })
    }

    /// Whether its label, and its operator if it names one, are names a 1.0 library takes.
    pub(crate) fn check_names(&self) -> Result<()> {
        super::names::check_shown(&self.label, 200)?;
        self.operator.as_deref().map_or(Ok(()), |operator| super::names::check_shown(operator, 200))
    }
}

/// One epoch object, as used in `shares` and `epochs` (§11.1): `{namespace, epoch, seals}`
/// with seals `{recipientID: {enc (65 bytes), ciphertext (48 bytes)}}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSeals {
    /// Namespace.
    pub namespace: String,
    /// Epoch number, from 1.
    pub epoch: u64,
    /// Recipient IDs sealed to.
    pub recipients: BTreeSet<String>,
}
/// The one line that names an epoch's key without giving it away: `check` on the epoch object
/// that introduces it, in a 1.0 library. Lowercase hex.
pub(crate) fn epoch_check(account: &AccountId, namespace: &str, epoch: u64, key: &[u8; 32]) -> String {
    let mut h = <sha2::Sha256 as sha2::Digest>::new();
    let named = format!("colophon/epoch-check/1\n{}\n{namespace}\n{epoch}\n", account.as_str());
    sha2::Digest::update(&mut h, named.as_bytes());
    sha2::Digest::update(&mut h, key);
    crate::v05::encoding::hex(&sha2::Digest::finalize(h))
}
/// The epoch objects an entry introduces: in a 1.0 library each names its key by `check`, so
/// nobody can later be handed another key as that epoch's. An earlier library has none.
pub(crate) fn check_introduced(v1: bool, epochs: &Value) -> Result<()> {
    for e in epochs.as_array().into_iter().flatten() {
        let named = match e.get("check") {
            None => false,
            Some(c) => {
                require(
                    c.as_str().is_some_and(|c| crate::v05::encoding::is_lower_hex(c, 64)),
                    "an epoch's check is 64 lowercase hex digits",
                )?;
                true
            }
        };
        require(named || !v1, "a new epoch names its key by check")?;
        require(!named || v1, "an epoch has a check only in a 1.0 library")?;
    }
    Ok(())
}
impl EpochSeals {
    pub(crate) fn check_share(
        &self,
        member: &str,
        terms: &Terms,
        epochs: Option<&BTreeMap<String, u64>>,
    ) -> Result<()> {
        require(
            self.recipients.len() == 1 && self.recipients.contains(member),
            "share must be sealed only to the member",
        )?;
        require(
            terms
                .records()
                .unwrap_or_default()
                .iter()
                .any(|r| r.namespace == self.namespace),
            "share outside the member's scope",
        )?;
        require(
            epochs.is_none_or(|epochs| {
                epochs
                    .get(&self.namespace)
                    .is_some_and(|latest| self.epoch <= *latest)
            }),
            "share for an epoch that does not exist",
        )
    }
}

pub(crate) fn parse_epochs(
    items: Vec<Value>,
    field: &str,
    unknown: &mut Unknown,
) -> Result<Vec<EpochSeals>> {
    items
        .into_iter()
        .map(|item| {
            let mut e = Obj::new(item, field)?;
            let namespace = e.string("namespace")?;
            require(valid_namespace(&namespace), "invalid namespace in epoch")?;
            let epoch = e.uint("epoch")?;
            require(epoch >= 1, "epochs start at 1")?;
            let mut recipients = BTreeSet::new();
            let Value::Object(map) = e.value("seals")? else {
                return Err(malformed("seals must be an object"));
            };
            for (id, sealed) in map {
                require(super::ids::is_key_id(&id), "seal recipient is not a key ID")?;
                let mut s = Obj::new(sealed, "seal")?;
                let enc = s.bytes("enc", 65)?;
                require(valid_point(&enc), "seal enc is not a valid point")?;
                require(
                    s.bytes("ciphertext", 48)?.len() == 48,
                    "seal ciphertext must be 48 bytes",
                )?;
                s.finish(unknown);
                recipients.insert(id);
            }
            // Judged where the epoch is introduced ([`check_introduced`]); a share repeats nothing.
            if e.opt_string("check")?.is_some() {
                require(field == "epochs", "only the entry that introduces an epoch has its check")?;
            }
            e.finish(unknown);
            Ok(EpochSeals {
                namespace,
                epoch,
                recipients,
            })
        })
        .collect()
}
/// Context a grant is validated in (supplied by the authority replayer).
#[derive(Clone, Copy, Debug)]
pub struct GrantContext<'a> {
    /// This account.
    pub account: &'a AccountId,
    /// The entry's `issued`, ms.
    pub issued_ms: i64,
    /// Declared namespaces.
    pub namespaces: &'a [String],
    /// Every signing and agreement point and key ID used by any principal in the history so
    /// far (§3.3). A grant to any of them is `malformed`.
    pub known_keys: &'a BTreeSet<Vec<u8>>,
    /// Latest epoch per namespace, when the caller can check the `shares`.
    pub epochs: Option<&'a BTreeMap<String, u64>>,
    /// Whether every epoch must be shared. If not, the member is owed the ones left out.
    pub complete: bool,
}

/// A validated grant (§9.2).
#[derive(Clone, Debug, PartialEq)]
pub struct Grant {
    /// The embedded, verified request.
    pub request: Request,
    /// The granted terms.
    pub terms: Terms,
    /// The shares.
    pub shares: Vec<EpochSeals>,
    /// Unknown content (the request's, the terms', the fields').
    pub unknown: Unknown,
}
/// The rules a granted `terms` must meet whichever way it is granted, by an immediate `grant`
/// entry (§9.2) or by the `grant` component of a transition (§8.7): every granted namespace is
/// declared, and an `import` term (§9.3) goes only to a device or app, with `write` in every
/// `records` entry and an `expires` later than `issued`. One function, so the two paths cannot
/// disagree.
pub(crate) fn check_granted_terms(
    request: &Request,
    terms: &Terms,
    namespaces: &[String],
    issued_ms: i64,
) -> Result<()> {
    if let Some(records) = terms.records() {
        for r in records {
            require(
                namespaces.contains(&r.namespace),
                "granted namespace not declared",
            )?;
        }
    }
    if terms.import() {
        require(
            matches!(request.kind, MemberKind::Device | MemberKind::App),
            "import is granted only to a device or app",
        )?;
        let records = terms
            .records()
            .ok_or_else(|| malformed("import needs records"))?;
        require(
            records
                .iter()
                .all(|r| r.access == super::terms::Access::Write),
            "import needs write in every records entry",
        )?;
        require(
            terms.expires_ms().is_some_and(|e| e > issued_ms),
            "import needs expires later than issued",
        )?;
    }
    Ok(())
}

/// Read the `request` and `terms` members of a grant, whichever way it is granted: the embedded
/// request verified under its own key and naming `account`, and the granted terms. Returns the
/// unknown content of both (§2.3), for the caller to report after its checks.
pub(crate) fn read_granted(
    fields: &mut Obj,
    account: &AccountId,
    v1: bool,
) -> Result<(Request, Terms, Unknown)> {
    let mut unknown = Unknown::default();
    let request_bytes = fields.bytes("request", bounds::REQUEST_BODY * 2 + 4_096)?;
    let request = Request::parse_recorded(&request_bytes, true, v1)?;
    unknown.0.extend(request.unknown.0.iter().cloned());
    require(&request.account == account, "request names another account")?;
    let terms = Terms::parse(fields.value("terms")?, TermsKind::Member)?;
    unknown.0.extend(terms.unknown().0.iter().cloned());
    Ok((request, terms, unknown))
}

/// Every rule a granted member meets whichever way it is granted, by an immediate `grant` entry
/// (§9.2) or by the `grant` component or a `homes.appoint` item of a transition (§9.3 "A grant
/// inside a transition"): the terms are covered by the request; both member points, and their
/// key IDs, are new to the account (§3.3: `known_keys` holds every point and key ID any
/// principal has used); the [`check_granted_terms`] rules; and `serves` never goes to an
/// `agent`. One function, so the paths cannot disagree.
pub(crate) fn check_granted(
    request: &Request,
    terms: &Terms,
    namespaces: &[String],
    known_keys: &BTreeSet<Vec<u8>>,
    issued_ms: i64,
) -> Result<()> {
    require(
        terms.covered_by(&request.terms),
        "granted terms are not covered by the request",
    )?;
    for k in [&request.signing, &request.agreement] {
        require(
            !known_keys.contains(k),
            "member key already used by a principal (§3.3)",
        )?;
        require(
            !known_keys.contains(key_id(k).as_bytes()),
            "member key ID already used by a principal (§3.3)",
        )?;
    }
    check_granted_terms(request, terms, namespaces, issued_ms)?;
    if terms.serves_home() {
        require(
            request.kind != MemberKind::Agent,
            "serves is never granted to an agent",
        )?;
    }
    Ok(())
}

/// A member granted inside a transition: the `grant` component or one `homes.appoint` item
/// (§9.3). The component is exactly `{"request","terms"}`: `shares`, or any other member, is
/// `malformed`. It meets every rule an immediate grant meets ([`check_granted`]); an appointed
/// home (`home`) also serves `home`. Returns the request, the terms and their unknown content.
#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_transition_grant(
    component: Value,
    path: &str,
    account: &AccountId,
    namespaces: &[String],
    known_keys: &BTreeSet<Vec<u8>>,
    issued_ms: i64,
    home: bool,
    v1: bool,
) -> Result<(Request, Terms, Unknown)> {
    let mut fields = Obj::new(component, path)?;
    let (request, terms, unknown) = read_granted(&mut fields, account, v1)?;
    fields.finish_closed()?;
    check_granted(&request, &terms, namespaces, known_keys, issued_ms)?;
    if home {
        check_home_terms(&terms)?;
    }
    Ok((request, terms, unknown))
}

/// A home carries the account's state and nothing else.
pub(crate) fn check_home_terms(terms: &Terms) -> Result<()> {
    require(terms.serves_home(), "an appointed home must serve home")?;
    require(
        terms.records().is_none() && terms.services().is_none() && !terms.import(),
        "an appointed home cannot receive records, services or import",
    )
}

impl Grant {
    /// The member ID.
    pub fn member_id(&self) -> String {
        self.request.member_id()
    }
    /// Validate the fields of a `grant` entry (`request`, `terms`, `shares`) under §9.2–§9.3.
    pub fn parse(fields: Obj, ctx: GrantContext<'_>) -> Result<Self> {
        Self::parse_recorded(fields, ctx, true)
    }
    /// The same of a member that comes in in a history, which is of a 1.0 library or not
    /// ([`Request::parse_recorded`]).
    pub(crate) fn parse_recorded(mut fields: Obj, ctx: GrantContext<'_>, v1: bool) -> Result<Self> {
        let (request, terms, mut sink) = read_granted(&mut fields, ctx.account, v1)?;
        let unknown = &mut sink;
        let shares = parse_epochs(fields.array("shares")?, "shares", unknown)?;
        fields.finish(unknown);
        check_granted(
            &request,
            &terms,
            ctx.namespaces,
            ctx.known_keys,
            ctx.issued_ms,
        )?;
        let member = request.member_id();
        if terms.records().is_none() {
            require(shares.is_empty(), "shares must be empty without records")?;
        }
        for share in &shares {
            share.check_share(&member, &terms, ctx.epochs)?;
        }
        if let (true, Some(epochs), Some(records)) = (ctx.complete, ctx.epochs, terms.records()) {
            for r in records {
                let latest = epochs.get(&r.namespace).copied().unwrap_or(0);
                for e in 1..=latest {
                    require(
                        shares
                            .iter()
                            .any(|s| s.namespace == r.namespace && s.epoch == e),
                        "shares miss a historical epoch of a granted namespace",
                    )?;
                }
            }
        }
        Ok(Self {
            request,
            terms,
            shares,
            unknown: sink,
        })
    }
}

/// A validated `renew` (§9.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renew {
    /// The member.
    pub member: String,
    /// The new expiry, ms; `None` for the shares-only form, which leaves the expiry as it is.
    pub expires_ms: Option<i64>,
    /// Shares.
    pub shares: Vec<EpochSeals>,
    /// Unknown content.
    pub unknown: Unknown,
}
impl Renew {
    /// Validate `renew` fields. `current_expiry` is the member's expiry now (`None` for none);
    /// the member must be current (`is_current`: not revoked, not provisional).
    ///
    /// With `expires`, the member must have an expiry and `expires` must be later than the entry's
    /// `issued` and than that expiry. Without `expires` (the shares-only form), the expiry is left
    /// exactly as it is, including none, and `shares` must not be empty.
    pub fn parse(
        mut fields: Obj,
        issued_ms: i64,
        is_current: bool,
        current_expiry: Option<i64>,
    ) -> Result<Self> {
        let mut sink = Unknown::default();
        let unknown = &mut sink;
        let member = fields.key_id("member")?;
        let expires = match fields.opt_string("expires")? {
            Some(s) => Some(crate::v05::encoding::date(&s, "expires")?),
            None => None,
        };
        let shares = parse_epochs(fields.array("shares")?, "shares", unknown)?;
        fields.finish(unknown);
        require(is_current, "renew of a member that isn't current")?;
        match expires {
            Some(expires_ms) => {
                require(
                    expires_ms > issued_ms,
                    "renew expires must be later than issued",
                )?;
                let current =
                    current_expiry.ok_or_else(|| malformed("renew of a member with no expiry"))?;
                require(expires_ms > current, "renew must extend the expiry")?;
            }
            None => {
                require(
                    !shares.is_empty(),
                    "a renew without expires must carry shares",
                )?;
                require(
                    current_expiry.is_none_or(|e| issued_ms <= e),
                    "a renew without expires of an expired member",
                )?;
            }
        }
        Ok(Self {
            member,
            expires_ms: expires,
            shares,
            unknown: sink,
        })
    }
}

/// A controller-approved increase in a current member's record access.
pub(crate) struct Widen {
    pub member: String,
    pub records: Vec<super::terms::RecordsEntry>,
    pub shares: Vec<EpochSeals>,
}

impl Widen {
    pub fn parse(mut fields: Obj) -> Result<Self> {
        let member = fields.key_id("member")?;
        let records = Self::parse_records(fields.value("records")?)?;
        let shares = parse_epochs(fields.array("shares")?, "shares", &mut Unknown::default())?;
        fields.finish_closed()?;
        Ok(Self {
            member,
            records,
            shares,
        })
    }

    pub fn parse_records(value: Value) -> Result<Vec<super::terms::RecordsEntry>> {
        let mut unknown = Unknown::default();
        let records = Self::read_records(value, &mut unknown)?;
        unknown.check()?;
        Ok(records)
    }
    fn read_records(value: Value, unknown: &mut Unknown) -> Result<Vec<super::terms::RecordsEntry>> {
        let terms = Terms::parse(serde_json::json!({"records": value}), TermsKind::Member)?;
        unknown.0.extend(terms.unknown().0.iter().cloned());
        Ok(terms
            .records()
            .ok_or_else(|| malformed("widen needs records"))?
            .to_vec())
    }
}

/// More for a member already in: a later end, wider record access, or both.
pub(crate) struct AccessChange {
    pub member: String,
    pub expires_ms: Option<i64>,
    pub records: Vec<super::terms::RecordsEntry>,
    /// Every epoch of a newly readable namespace, and epochs made while the member had ended.
    pub shares: Vec<EpochSeals>,
}

impl AccessChange {
    /// What it holds that this version does not know goes to `unknown`: whoever may not make the
    /// entry at all is refused for that first.
    pub fn parse(mut fields: Obj, unknown: &mut Unknown) -> Result<Self> {
        let member = fields.key_id("member")?;
        let expires_ms = match fields.opt_string("expires")? {
            Some(s) => Some(crate::v05::encoding::date(&s, "expires")?),
            None => None,
        };
        let records = match fields.opt_value("records")? {
            Some(records) => Widen::read_records(records, unknown)?,
            None => Vec::new(),
        };
        let shares = parse_epochs(fields.array("shares")?, "shares", unknown)?;
        fields.finish_closed()?;
        require(
            !records.is_empty() || expires_ms.is_some(),
            "a change of access gives records or a later end",
        )?;
        Ok(Self {
            member,
            expires_ms,
            records,
            shares,
        })
    }
}

/// One `revoke.heads` item: a header of the member in a namespace (§9.5).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RevokeHead {
    /// Namespace.
    pub namespace: String,
    /// Header body digest.
    pub digest: String,
}
/// A validated `revoke` (§9.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revoke {
    /// The member.
    pub member: String,
    /// Kept header digests, sorted and distinct.
    pub kept: Vec<String>,
    /// Walk starting points, at most 16 per namespace.
    pub heads: Vec<RevokeHead>,
    /// New epochs.
    pub epochs: Vec<EpochSeals>,
    /// Unknown content.
    pub unknown: Unknown,
}
impl Revoke {
    /// Validate `revoke` fields (shapes only; the walk is the record layer's).
    pub fn parse(mut fields: Obj) -> Result<Self> {
        let mut sink = Unknown::default();
        let unknown = &mut sink;
        let member = fields.key_id("member")?;
        let kept = fields
            .array("kept")?
            .into_iter()
            .map(|v| match v {
                Value::String(s) if is_digest(&s) => Ok(s),
                _ => Err(malformed("kept entries must be digests")),
            })
            .collect::<Result<Vec<_>>>()?;
        require(
            kept.windows(2).all(|w| w[0] < w[1]),
            "kept must be sorted and distinct",
        )?;
        let mut heads = Vec::new();
        for item in fields.array("heads")? {
            let mut h = Obj::new(item, "heads[]")?;
            let namespace = h.string("namespace")?;
            require(valid_namespace(&namespace), "invalid namespace in heads")?;
            let digest = h.digest("digest")?;
            h.finish(unknown);
            heads.push(RevokeHead { namespace, digest });
        }
        require(
            heads.windows(2).all(|w| w[0] < w[1]),
            "heads must be sorted and distinct",
        )?;
        let mut per: BTreeMap<&str, usize> = BTreeMap::new();
        for h in &heads {
            *per.entry(&h.namespace).or_default() += 1;
        }
        require(
            per.values().all(|n| *n <= 16),
            "more than 16 heads in a namespace",
        )?;
        let epochs = parse_epochs(fields.array("epochs")?, "epochs", unknown)?;
        fields.finish(unknown);
        Ok(Self {
            member,
            kept,
            heads,
            epochs,
            unknown: sink,
        })
    }
}

/// Validate `endSessions` fields: exactly `member` (§9.6). Returns the member and any
/// unknown content.
pub fn parse_end_sessions(mut fields: Obj) -> Result<(String, Unknown)> {
    let mut unknown = Unknown::default();
    let member = fields.key_id("member")?;
    fields.finish(&mut unknown);
    Ok((member, unknown))
}

/// The kind of principal a key belongs to (§3.3).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Principal {
    /// A controller, by ID.
    Controller(String),
    /// A member, by ID.
    Member(String),
    /// A vault generation.
    Vault(u64),
}
/// How a point is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Usage {
    /// A signing point.
    Signing,
    /// An agreement point.
    Agreement,
}

/// Check §3.3 rule 2 over every key the history has used: each point and each key ID belongs
/// to exactly one principal and one usage, for ever. `uses` lists `(principal, usage, point)`
/// in history order; repeats by the same principal and usage are allowed (rule 3). In
/// particular no member key, of any kind (agents included), is ever a controller key (§9.7).
pub fn check_principals(uses: &[(Principal, Usage, Vec<u8>)]) -> Result<()> {
    let mut by_point: BTreeMap<&[u8], (&Principal, Usage)> = BTreeMap::new();
    let mut by_id: BTreeMap<String, (&Principal, Usage)> = BTreeMap::new();
    for (principal, usage, point) in uses {
        let owner = (principal, *usage);
        if let Some(prev) = by_point.insert(point, owner) {
            require(
                prev == owner,
                &format!("point reused across principals or usages: {prev:?} and {owner:?}"),
            )?;
        }
        if let Some(prev) = by_id.insert(key_id(point), owner) {
            require(prev == owner, "key ID reused across principals or usages")?;
        }
    }
    Ok(())
}

/// §9.7 as a checkable invariant over a keyring history and member set: no key that was ever
/// a member's (signing or agreement) is ever a controller's, and no controller key is ever
/// granted. `controllers` lists every controller descriptor ever present; `members` every
/// granted member's `(signing, agreement, kind)`.
pub fn check_members_never_controllers(
    controllers: &[super::descriptor::KeyDescriptor],
    members: &[(Vec<u8>, Vec<u8>, MemberKind)],
) -> Result<()> {
    let mut uses = Vec::new();
    for c in controllers {
        uses.push((
            Principal::Controller(c.id()),
            Usage::Signing,
            c.signing().to_vec(),
        ));
        if let Some(a) = c.agreement() {
            uses.push((Principal::Controller(c.id()), Usage::Agreement, a.to_vec()));
        }
    }
    for (signing, agreement, kind) in members {
        let id = key_id(signing);
        if controllers.iter().any(|c| {
            c.signing() == signing.as_slice()
                || c.agreement() == Some(signing.as_slice())
                || c.agreement() == Some(agreement.as_slice())
                || c.signing() == agreement.as_slice()
        }) {
            return Err(malformed(format!(
                "member {id} ({kind:?}) uses a controller key"
            )));
        }
        uses.push((
            Principal::Member(id.clone()),
            Usage::Signing,
            signing.clone(),
        ));
        uses.push((Principal::Member(id), Usage::Agreement, agreement.clone()));
    }
    check_principals(&uses)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod epoch_check_tests {
    use super::*;

    /// The value is from another implementation of SHA-256 over the text the format gives.
    #[test]
    fn an_epochs_check_is_the_hash_the_format_names() {
        let account = AccountId::parse(&"ab".repeat(32)).unwrap();
        assert_eq!(
            epoch_check(&account, "notes", 7, &[42; 32]),
            "39feb90980a73e5f5d46fae04260905ead161d2e04ebee64bdb266832987c293"
        );
    }
}
