//! The tool-call dispatcher (docs/agent-access.md §3.2): one entry from a listed tool name to a
//! query, a write or a §11.6 proposal, for every host that offers this account's tools to an
//! agent.
//!
//! The core is sans-IO and the member key is the host's, so a call that signs is a pair:
//! [`Account::begin_tool_call`] checks everything a merge would and prepares the record, the
//! host signs, and [`Account::finish_tool_call`] holds it.
//!
//! # Request IDs and the ledger
//!
//! A request ID makes a call repeatable without changing any record. Operation IDs cover the
//! nonce, clock and date (§11.3), so they cannot be derived from a request ID, and deriving the
//! nonce from it would reuse a nonce under the epoch key if a signed attempt was lost. Instead
//! the account keeps a member-local **ledger** keyed by request ID, holding the digest of the
//! tool and input and either a reservation (the call is prepared and not finished) or a
//! receipt (the record was finished). Failures are not kept: a refused call can be asked again.
//!
//! The ledger is state the host persists with its replica ([`Account::tool_ledger`],
//! [`Account::restore_tool_ledger`]), in this order:
//!
//! 1. `begin_tool_call` with a request ID reserves it: the reservation names the operation ID
//!    and path of the prepared record. The host saves the ledger **before** it signs.
//! 2. While the reservation stands, the same request ID with the same tool and input is
//!    answered [`ToolCall::InFlight`] and nothing is prepared; with other input it is refused
//!    `conflict`.
//! 3. `finish_tool_call` turns the reservation into a receipt in the same state change that
//!    yields the record. The host stores the record and the ledger together, then publishes.
//!    A finish that fails yields no record and drops the reservation.
//! 4. After a restore, a reservation whose record the replica holds is settled into a receipt
//!    ([`Account::settle_tool_calls`]). One whose record is absent stays reserved until the
//!    host, having synced this member's own records from the home and still not found it,
//!    releases it ([`Account::release_tool_call`]); the call can then be prepared again.
//!
//! # Limits of the guarantee
//!
//! At-most-once holds only for request IDs still in the ledger. The ledger holds at most
//! [`MAX_LEDGER_ENTRIES`]; at capacity a new request ID is refused `unavailable` and nothing is
//! evicted. The host decides retention and frees room with [`Account::prune_tool_receipts`].
//! The ledger is the member's own local state: a host that restores an older ledger, or
//! tampers with it, can suppress or repeat calls. It protects against retries, not against a
//! hostile host.
//!
//! # One writer per chain
//!
//! Like every prepared record, a tool call is refused `fork` by [`Account::finish`] if the
//! author's chain tip moved since preparation. A host still signs one call per member and
//! namespace at a time, as §11.2 requires of every writer.
use super::{Account, Finished, PendingAction};
use crate::domain::{self, Effect, Spec};
use crate::model::{Denial, Outcome};
use crate::v05::encoding::{bounds, canonical_bounded_at, digest, hex, is_lower_hex};
use crate::v05::records::Level;
use crate::v05::suggest::{self, ChatApp};
use crate::v05::terms::Access;
use crate::v05::write::SignatureResult;
use crate::v05::{malformed, Failure, Reason, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Request IDs are 1 to 128 bytes of printable ASCII.
const MAX_REQUEST_ID: usize = 128;
/// Entries (reservations and receipts) the request ledger holds. At capacity a new request ID
/// is refused; nothing is evicted.
pub const MAX_LEDGER_ENTRIES: usize = 4_096;
/// What a record envelope holds besides the base64 of its header body: the signature's base64,
/// member names and punctuation, rounded well up.
const ENVELOPE_OVERHEAD: usize = 256;
/// What a `/5` header body holds besides the base64 of its ciphertext, at most: every other
/// member at its widest (account, author, a 128-byte namespace, epoch, id, clock, authority,
/// created, level, previous, nonce, protocol) with names and punctuation, rounded well up.
const HEADER_OVERHEAD: usize = 2_048;
/// The AES-GCM tag the ciphertext adds to the plaintext.
const GCM_TAG: usize = 16;
/// What an operation's plaintext holds besides the payload, at most: `authority`, `clock`,
/// `created`, `id`, a kind of at most 128 bytes and `v`, with names and punctuation, rounded
/// well up.
const PLAINTEXT_OVERHEAD: usize = 1_024;
/// The largest header body a record can carry: the header bound, or what the record bound
/// leaves for the body's base64, whichever is smaller.
const MAX_HEADER_BODY: usize = {
    let in_record = (super::MAX_RECORD_BYTES - ENVELOPE_OVERHEAD) / 4 * 3;
    if in_record < bounds::OPERATION_HEADER_BODY {
        in_record
    } else {
        bounds::OPERATION_HEADER_BODY
    }
};
const _: () = assert!(MAX_HEADER_BODY <= bounds::OPERATION_HEADER_BODY);
/// Largest canonical encoding of a tool call's input. The input becomes the payload of the
/// operation's plaintext; the plaintext is sealed (adding the GCM tag), travels as base64 in
/// the header body, and the header body as base64 in the record. So the bound is the largest
/// header body less its other members, as base64 decodes, less the tag and the plaintext's
/// other members, and an input within it always fits the record it becomes. It is measured on
/// the canonical encoding, which is the payload's exact encoding in the plaintext, escapes
/// included.
pub const MAX_TOOL_INPUT_BYTES: usize =
    (MAX_HEADER_BODY - HEADER_OVERHEAD) / 4 * 3 - GCM_TAG - PLAINTEXT_OVERHEAD;
/// How deep a tool call's input may nest: one less than the §2.3 bound, since the payload sits
/// inside the plaintext object.
pub const MAX_TOOL_INPUT_DEPTH: usize = crate::v05::encoding::MAX_NESTING - 1;

/// The answer to a tool call.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "camelCase")]
pub enum CallResult {
    /// A query's answer.
    Read {
        /// The query's value.
        value: Value,
    },
    /// A record was written: it folds once admitted.
    Written {
        /// The namespace written.
        namespace: String,
        /// The operation ID.
        operation: String,
        /// The object ID for a create tool that returns one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// A proposal was made: it folds only when accepted (`colophon.accept`).
    Proposed {
        /// The namespace proposed to.
        namespace: String,
        /// The proposal's operation ID.
        proposal: String,
        /// The object ID that the proposal creates if accepted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
}

/// What [`Account::begin_tool_call`] produced. Made once per call and moved, not stored, so the
/// prepared record is held inline.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum ToolCall {
    /// Answered without signing: a query, or a repeat of a finished request.
    Done(CallResult),
    /// A record to sign: save the ledger ([`Account::tool_ledger`]) when the call has a request
    /// ID, then pass the signatures for [`PendingToolCall::steps`] to
    /// [`Account::finish_tool_call`].
    Sign(PendingToolCall),
    /// The request ID is reserved by a call that was prepared and has not finished. Nothing was
    /// prepared; ask again once that call finishes or its reservation is released.
    InFlight {
        /// The operation ID the reserved call will have.
        operation: String,
    },
}

/// A prepared write or proposal awaiting the member key's signature.
#[derive(Debug)]
pub struct PendingToolCall {
    pub(crate) action: PendingAction,
    namespace: String,
    effect: Effect,
    request_id: Option<String>,
    operation: String,
    record_id: Option<String>,
    path: String,
}

impl PendingToolCall {
    /// Whether the record writes or proposes.
    pub fn effect(&self) -> Effect {
        self.effect
    }
    /// The action, whose steps the host signs.
    pub fn action(&self) -> &PendingAction {
        &self.action
    }
    /// The bytes to sign, in order.
    pub fn steps(&self) -> &[crate::v05::write::SigningStep] {
        self.action.steps()
    }
    /// The request ID the call reserved, if it has one.
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }
    /// The operation ID the record will have.
    pub fn operation(&self) -> &str {
        &self.operation
    }
}

/// A finished tool call: the records to store and publish, and the answer.
#[derive(Debug)]
pub struct ToolFinished {
    /// What `finish` produced; `records` are the ones to store, with the ledger, and publish.
    pub finished: Finished,
    /// The answer.
    pub result: CallResult,
}

/// One request ID in the member-local ledger (never signed, never sent).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolLedgerEntry {
    /// The caller's request ID.
    pub request_id: String,
    /// SHA-256 hex of canonical `{"input","tool"}`.
    pub digest: String,
    /// Reserved or finished.
    #[serde(flatten)]
    pub state: ToolLedgerState,
}

/// Where a request stands.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum ToolLedgerState {
    /// Prepared and not finished: the record may have been signed.
    #[serde(rename_all = "camelCase")]
    InFlight {
        /// The namespace.
        namespace: String,
        /// Whether the record writes or proposes.
        effect: Effect,
        /// The prepared operation ID.
        operation: String,
        /// The object ID reserved by a create tool.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        /// The prepared record's path.
        path: String,
    },
    /// Finished: a retry returns `result`.
    #[serde(rename_all = "camelCase")]
    Finished {
        /// The outcome.
        result: CallResult,
        /// The account clock when the receipt was kept, for the host's retention
        /// ([`Account::prune_tool_receipts`]).
        finished_ms: i64,
    },
}

/// What [`Account::release_tool_call`] did.
#[derive(Clone, Debug, PartialEq)]
pub enum ToolRelease {
    /// The reservation was dropped: the call can be prepared again.
    Released,
    /// The record is held after all: the reservation became this receipt instead.
    Finished(CallResult),
    /// The request ID holds no reservation (unknown, or already finished).
    NotInFlight,
}

/// What a tool name resolves to in a namespace.
#[derive(Debug)]
enum Resolved<'a> {
    Query(&'a Spec),
    Operation,
}

/// Resolve `name` against a namespace's queries and operations. A query wins when both use the
/// name, and [`Account::tools`] lists only the query then, so the list and the dispatcher agree.
fn resolve<'a>(queries: &'a [Spec], operations: &'a [Spec], name: &str) -> Option<Resolved<'a>> {
    if let Some(q) = queries.iter().find(|s| s.name == name) {
        return Some(Resolved::Query(q));
    }
    operations
        .iter()
        .find(|s| s.name == name)
        .map(|_| Resolved::Operation)
}

/// Every query of `module`, including the import metadata queries every namespace offers.
pub(super) fn query_specs(module: &dyn domain::DomainModule) -> Vec<Spec> {
    module
        .queries()
        .into_iter()
        .chain(crate::imports::query_specs())
        .collect()
}

/// One write tool per kind document: its name is the kind's, its input one operation's payload.
pub(super) fn kind_operation_specs(kinds: &crate::v05::kinds::Kinds) -> Vec<Spec> {
    kinds
        .iter()
        .filter(|k| k.readable())
        .map(|k| Spec {
            name: k.name.clone(),
            description: format!(
                "Write one {} record ({} merge). Fields left out keep their values only under the fields merge.",
                k.name,
                k.merge.name()
            ),
            input_schema: k.tool_schema(),
            effect: None,
        })
        .collect()
}

/// Create tools may supply an ID before validating against the operation schema.
pub(super) fn operation_specs(module: &dyn domain::DomainModule) -> Vec<Spec> {
    let mut specs = module.operations();
    for spec in &mut specs {
        if module.generates_id(&spec.name) {
            if let Some(required) = spec.input_schema["required"].as_array_mut() {
                required.retain(|field| field != "id");
            }
            spec.input_schema["properties"]["id"]["description"] =
                json!("Object ID. Omit to generate a fresh ID returned by the call.");
        }
    }
    specs
}

fn new_object_id(seed: [u8; 32]) -> String {
    // Keep UUID entropy separate from the record nonce derived from the same host seed.
    let mut bytes = Sha256::new()
        .chain_update(b"colophon/tool-object-id")
        .chain_update(seed)
        .finalize();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let id = hex(&bytes[..16]);
    format!(
        "{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    )
}

pub(super) fn valid_request_id(id: &str) -> bool {
    (1..=MAX_REQUEST_ID).contains(&id.len()) && id.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn deny(reason: &str, detail: &str) -> Outcome<ToolCall> {
    Outcome::failure(Denial::new(reason, detail))
}

/// The operation ID at the end of a record path `…/<clock>-<id>.json`.
pub(crate) fn operation_of(path: &str) -> Option<&str> {
    path.rsplit('-').next()?.strip_suffix(".json")
}

impl Account {
    /// Whether a fully qualified name resolves to a domain tool, regardless of member access.
    pub fn has_tool(modules: &domain::ModuleRegistry, tool: &str) -> bool {
        let Some((ns, name)) = tool.split_once("__") else {
            return false;
        };
        modules.module(ns).is_some_and(|module| {
            resolve(&query_specs(module), &module.operations(), name).is_some()
        })
    }

    /// Begin a call of a tool from [`Account::tools`] (`<namespace>__<name>`) with `input`.
    ///
    /// The input must be an object whose canonical encoding is at most
    /// [`MAX_TOOL_INPUT_BYTES`] and nests at most [`MAX_TOOL_INPUT_DEPTH`] containers deep (so the
    /// record it becomes always fits its bounds); both are checked before
    /// it is hashed or validated, and a refusal is `invalidPayload`. A name that is both a
    /// query and an operation is the query.
    ///
    /// A query is answered at once. An operation is checked as a merge would check it (the
    /// grant's access and `kinds`, the role fence and the domain's agent policy, the schema,
    /// the conditions, expiry and budget) and prepared as a write, or as a §11.6 proposal under
    /// `propose` access or a kind the domain keeps propose-only for agents. A refusal carries
    /// the merge's reason code and signs nothing. `seed` is fresh host entropy for the nonce.
    ///
    /// With `request_id` (see the module documentation for the order of persistence): a
    /// finished request with the same tool and input returns its receipt without signing; one
    /// still in flight is answered [`ToolCall::InFlight`]; the same ID with another tool or
    /// input is refused `conflict`; a new ID when the ledger is full is refused `unavailable`;
    /// otherwise the ID is reserved for the prepared record, and the host saves the ledger
    /// before signing. Reads are answered afresh and keep nothing.
    pub fn begin_tool_call(
        &mut self,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        seed: [u8; 32],
    ) -> Result<Outcome<ToolCall>> {
        self.dispatch_tool(tool, input, request_id, None, seed)
    }

    /// A chat pairing can only lower the member's access. Its request IDs are
    /// private to that pairing, including when a device serves several clients.
    pub(crate) fn dispatch_tool(
        &mut self,
        tool: &str,
        mut input: Value,
        request_id: Option<&str>,
        from: Option<&ChatApp<'_>>,
        seed: [u8; 32],
    ) -> Result<Outcome<ToolCall>> {
        let pairing = from.map(|from| from.pairing);
        let Some((ns, name)) = tool.split_once("__") else {
            return Ok(deny("unavailable", "Unknown tool"));
        };
        // A namespace declared with kind documents offers the generic kind tools, even when a
        // built-in domain has its name (the core folds it by its kinds then).
        let kinds = self.d.auth.kinds(ns).cloned();
        let module = if kinds.is_none() {
            self.modules().module(ns)
        } else {
            None
        };
        if kinds.is_none() && module.is_none() {
            return Ok(deny("unavailable", "Unknown tool"));
        }
        if !input.is_object() {
            return Ok(deny("invalidPayload", "Tool input must be an object"));
        }
        // Bounded before anything else reads it: no hash, schema walk or query sees an input
        // past the size or depth limits.
        let Ok(input_bytes) =
            canonical_bounded_at(&input, MAX_TOOL_INPUT_BYTES, MAX_TOOL_INPUT_DEPTH)
        else {
            return Ok(deny(
                "invalidPayload",
                "The input is too large or nests more than 63 levels deep",
            ));
        };
        let (queries, operations) = match (&kinds, module) {
            (Some(k), _) => (crate::v05::kinds::query_specs(), kind_operation_specs(k)),
            (None, Some(m)) => (query_specs(m), m.operations()),
            (None, None) => return Ok(deny("unavailable", "Unknown tool")),
        };
        match resolve(&queries, &operations, name) {
            None => return Ok(deny("unavailable", "Unknown tool")),
            Some(Resolved::Query(spec)) => {
                return self.answer_query(ns, name, spec, input, module);
            }
            Some(Resolved::Operation) => {}
        };
        if pairing.is_some_and(|p| !valid_request_id(p)) {
            return Ok(deny("invalidPayload", "Invalid chat pairing ID"));
        }
        let reserve = match request_id {
            None => None,
            Some(id) if !valid_request_id(id) => {
                return Ok(deny(
                    "invalidPayload",
                    "A request ID is 1 to 128 printable ASCII characters",
                ))
            }
            Some(id) => {
                // Validate the original ID before hashing. NUL cannot occur in
                // either identifier. Tool and input stay in the conflict digest.
                let scoped;
                let id = if let Some(pairing) = pairing {
                    scoped = digest(format!("colophon/chat\0{pairing}\0{id}").as_bytes());
                    scoped.as_str()
                } else {
                    id
                };
                let d = call_digest(tool, &input_bytes)?;
                self.settle_one(id);
                if let Some(entry) = self.tool_ledger.get(id) {
                    if entry.digest != d {
                        return Ok(deny(
                            "conflict",
                            "This request ID was used for another tool or input",
                        ));
                    }
                    return Ok(Outcome::success(match &entry.state {
                        ToolLedgerState::Finished { result, .. } => ToolCall::Done(result.clone()),
                        ToolLedgerState::InFlight { operation, .. } => ToolCall::InFlight {
                            operation: operation.clone(),
                        },
                    }));
                }
                if self.tool_ledger.len() >= MAX_LEDGER_ENTRIES {
                    return Ok(deny(
                        "unavailable",
                        "The request ledger is full: the host must prune receipts before a new request ID is accepted",
                    ));
                }
                Some((id.to_string(), d))
            }
        };
        let Some(effect) = self.operation_effect(ns, name) else {
            // Say why the tool is not offered, with the merge's reason where there is one.
            let need = Access::Propose;
            if let Some(d) = self.authorize(ns, need) {
                return Ok(Outcome::failure(d));
            }
            return Ok(deny(
                "outOfScope",
                "This tool is not offered to this member",
            ));
        };
        let effect = if pairing.is_some() {
            Effect::Propose
        } else {
            effect
        };
        let record_id = match self.payload_of(ns, name, &mut input, seed) {
            Ok((record_id, _)) => record_id,
            Err(why) => return Ok(deny("invalidPayload", &why)),
        };
        let level = match effect {
            Effect::Propose => Level::Propose,
            _ => Level::Write,
        };
        // What a chat app suggests names it, so every device can say who asked. Before 1.0, or past the format's own
        // size, only the record itself fits.
        let said = from.and_then(|from| from.said()).filter(|_| self.d.auth.state().is_v1());
        let wrapped = said.map(|said| json!({"from": said, "children": [{"kind": name, "payload": input}]}));
        let wrapped = wrapped.filter(|payload| suggest::read(payload, kinds.is_some()).is_ok());
        let (kind, input) = wrapped.map_or((name, input), |payload| (suggest::KIND, payload));
        let action = match self.begin_write(ns, kind, input, level, seed) {
            Ok(Ok(action)) => action,
            Ok(Err(d)) => return Ok(Outcome::failure(d)),
            Err(Failure::Refused(r)) => {
                let why = match r {
                    Reason::Outdated => "The record has changed since: read it again before deciding",
                    _ => "Refused before signing, as a merge would",
                };
                return Ok(deny(r.as_str(), why));
            }
            Err(Failure::Rule(why)) => {
                return Ok(deny("rule", &format!("The change breaks a rule of this kind of record ({why})")));
            }
            Err(e) => return Err(e),
        };
        let path = match action.steps() {
            [step] => step.path().to_string(),
            _ => return Err(malformed("a tool call prepares one record")),
        };
        let operation = operation_of(&path)
            .ok_or_else(|| malformed("a tool call prepares one record"))?
            .to_string();
        let request_id = if let Some((id, digest)) = reserve {
            self.tool_ledger.insert(
                id.clone(),
                ToolLedgerEntry {
                    request_id: id.clone(),
                    digest,
                    state: ToolLedgerState::InFlight {
                        namespace: ns.to_string(),
                        effect,
                        operation: operation.clone(),
                        id: record_id.clone(),
                        path: path.clone(),
                    },
                },
            );
            Some(id)
        } else {
            None
        };
        Ok(Outcome::success(ToolCall::Sign(PendingToolCall {
            action,
            namespace: ns.to_string(),
            effect,
            request_id,
            operation,
            record_id,
            path,
        })))
    }

    /// Makes a tool's `input` the payload of the operation `name`: with an ID of its own from `seed` where it may leave
    /// that out, and checked. Gives the record's ID, if it has one, and whether that was made here.
    pub(super) fn payload_of(
        &self,
        ns: &str,
        name: &str,
        input: &mut Value,
        seed: [u8; 32],
    ) -> std::result::Result<(Option<String>, bool), String> {
        let kinds = self.d.auth.kinds(ns);
        let module = self.modules().module(ns).filter(|_| kinds.is_none());
        let keyed = kinds.and_then(|k| k.get(name)).is_some_and(|k| k.keyed());
        let (mut record_id, mut made) = (None, false);
        if module.is_some_and(|m| m.generates_id(name)) || keyed {
            if input.get("id").is_none() {
                input["id"] = json!(new_object_id(seed));
                made = true;
                if canonical_bounded_at(input, MAX_TOOL_INPUT_BYTES, MAX_TOOL_INPUT_DEPTH).is_err() {
                    return Err("The input with its generated ID is too large".into());
                }
            }
            record_id = input["id"].as_str().map(str::to_owned);
        }
        let operations = kinds.map_or_else(|| module.map(|m| m.operations()).unwrap_or_default(), |k| kind_operation_specs(k));
        let spec = operations.iter().find(|s| s.name == name).ok_or("Unknown tool")?;
        if !module.map_or_else(
            || domain::validate_input(&spec.input_schema, input),
            |m| m.validate_input(&spec.input_schema, input),
        ) {
            return Err("The input does not match the tool's schema".into());
        }
        if let Some(kind) = kinds.and_then(|k| k.get(name)) {
            kind.payload_of(input).and_then(|()| kind.check(input))?;
        }
        Ok((record_id, made))
    }

    fn answer_query(
        &self,
        ns: &str,
        name: &str,
        spec: &Spec,
        input: Value,
        module: Option<&dyn domain::DomainModule>,
    ) -> Result<Outcome<ToolCall>> {
        if !module.map_or_else(
            || domain::validate_input(&spec.input_schema, &input),
            |m| m.validate_input(&spec.input_schema, &input),
        ) {
            return Ok(deny(
                "invalidPayload",
                "The input does not match the tool's schema",
            ));
        }
        let answered = if name == "read" {
            match self.view(ns)? {
                Outcome::Success { value, .. } => Outcome::success(json!(value)),
                Outcome::Failure { reason, detail, .. } => {
                    return Ok(Outcome::Failure {
                        ok: false,
                        reason,
                        detail,
                    })
                }
            }
        } else {
            self.query(ns, name, input)?
        };
        Ok(match answered {
            Outcome::Success { value, .. } => {
                Outcome::success(ToolCall::Done(CallResult::Read { value }))
            }
            Outcome::Failure { reason, detail, .. } => Outcome::Failure {
                ok: false,
                reason,
                detail,
            },
        })
    }

    /// Finish a tool call with the host's signatures for its steps: hold the record and, for a
    /// call with a request ID, turn its reservation into a receipt in the same change. The host
    /// stores [`ToolFinished::finished`]'s records and the ledger together before publishing.
    ///
    /// Refused, with no record, when the reservation is no longer this call's (released, or
    /// replaced by a restore: `conflict`), when the member's chain tip in the namespace moved
    /// since the call was prepared (another record finished first: `fork`, since publishing
    /// this one would fork the chain), or when the account would not admit the record. A
    /// refusal drops the call's reservation, unless the replica holds its record, in which
    /// case the reservation is settled into a receipt.
    pub fn finish_tool_call(
        &mut self,
        pending: PendingToolCall,
        signatures: Vec<SignatureResult>,
    ) -> Result<ToolFinished> {
        let PendingToolCall {
            action,
            namespace,
            effect,
            request_id,
            operation,
            record_id,
            path,
        } = pending;
        if let Some(id) = &request_id {
            let ours = matches!(
                self.tool_ledger.get(id).map(|e| &e.state),
                Some(ToolLedgerState::InFlight { path: p, .. }) if *p == path
            );
            if !ours {
                return Err(Failure::Refused(Reason::Conflict));
            }
        }
        let finished = match self.finish(action, signatures) {
            Ok(f) => f,
            Err(e) => {
                if let Some(id) = &request_id {
                    if !self.settle_one(id) {
                        self.tool_ledger.remove(id);
                    }
                }
                return Err(e);
            }
        };
        let result = result_of(effect, namespace, operation, record_id);
        if let Some(id) = request_id {
            if let Some(entry) = self.tool_ledger.get_mut(&id) {
                entry.state = ToolLedgerState::Finished {
                    result: result.clone(),
                    finished_ms: self.now_ms,
                };
            }
        }
        Ok(ToolFinished { finished, result })
    }

    /// The request ledger, for the host to keep with its replica: every reservation and
    /// receipt, by request ID. Save it after every `begin_tool_call` that reserved an ID
    /// (before signing), with the records of every `finish_tool_call`, and after a settle,
    /// release or prune.
    pub fn tool_ledger(&self) -> Vec<ToolLedgerEntry> {
        self.tool_ledger.values().cloned().collect()
    }

    /// Take back a ledger the host kept, then settle reservations whose records the replica
    /// holds ([`Account::settle_tool_calls`]). All or nothing: an entry that is not well formed
    /// for this member (a request ID, digest, namespace, operation ID or path that could not
    /// have come from this account's own ledger, or a read kept as a receipt), a request ID
    /// given twice, or more entries than [`MAX_LEDGER_ENTRIES`] in all, is `malformed` and
    /// nothing changes. An entry whose request ID is already held is ignored, so what the
    /// account holds stands. Returns the request IDs settled.
    pub fn restore_tool_ledger(&mut self, entries: Vec<ToolLedgerEntry>) -> Result<Vec<String>> {
        let me = self.me.id().to_string();
        // A namespace with a built-in module, or one the library declares (kind documents).
        let declared = self.d.auth.namespaces();
        let known =
            |ns: &str| self.modules().module(ns).is_some() || declared.iter().any(|d| d == ns);
        let mut fresh = std::collections::BTreeMap::new();
        for e in entries {
            if !valid_entry(&e, &me, &known) {
                return Err(malformed("a tool ledger entry is not well formed"));
            }
            if fresh.contains_key(&e.request_id) {
                return Err(malformed("a tool ledger names a request ID twice"));
            }
            if !self.tool_ledger.contains_key(&e.request_id) {
                fresh.insert(e.request_id.clone(), e);
            }
        }
        if self.tool_ledger.len().saturating_add(fresh.len()) > MAX_LEDGER_ENTRIES {
            return Err(malformed("a tool ledger holds more entries than its bound"));
        }
        self.tool_ledger.extend(fresh);
        Ok(self.settle_tool_calls())
    }

    /// Settle every reservation whose record the replica now holds into a receipt (after a
    /// restore or a sync). Returns the request IDs settled.
    pub fn settle_tool_calls(&mut self) -> Vec<String> {
        let ids: Vec<String> = self
            .tool_ledger
            .iter()
            .filter(|(_, e)| matches!(e.state, ToolLedgerState::InFlight { .. }))
            .map(|(id, _)| id.clone())
            .collect();
        ids.into_iter().filter(|id| self.settle_one(id)).collect()
    }

    /// Release a reservation whose record the replica does not hold, so the call can be
    /// prepared again. Release only what was never signed, or what was signed and is known
    /// not to have been published: after syncing this member's own records from the home and
    /// still not finding the operation. Releasing a call whose record was published elsewhere
    /// and not yet synced lets it be written twice. A reservation whose record is held is
    /// settled instead.
    pub fn release_tool_call(&mut self, request_id: &str) -> ToolRelease {
        if self.settle_one(request_id) {
            return match self.tool_ledger.get(request_id).map(|e| &e.state) {
                Some(ToolLedgerState::Finished { result, .. }) => {
                    ToolRelease::Finished(result.clone())
                }
                _ => ToolRelease::NotInFlight,
            };
        }
        match self.tool_ledger.get(request_id).map(|e| &e.state) {
            Some(ToolLedgerState::InFlight { .. }) => {
                self.tool_ledger.remove(request_id);
                ToolRelease::Released
            }
            _ => ToolRelease::NotInFlight,
        }
    }

    /// Forget receipts kept before `before_ms` (account clock), so their request IDs are new
    /// again and the ledger has room. Reservations are never pruned. The host decides when to
    /// prune: a request ID forgotten here is no longer protected against a repeat. Returns how
    /// many receipts were forgotten.
    pub fn prune_tool_receipts(&mut self, before_ms: i64) -> usize {
        self.prune_tool_receipts_where(|_, finished| finished < before_ms)
    }

    /// Forget only finished receipts selected by request ID and completion time.
    /// A host can retire its own batch without disturbing other callers or reservations.
    pub fn prune_tool_receipts_where(&mut self, remove: impl Fn(&str, i64) -> bool) -> usize {
        let before = self.tool_ledger.len();
        self.tool_ledger.retain(|id, e| match e.state {
            ToolLedgerState::Finished { finished_ms, .. } => !remove(id, finished_ms),
            ToolLedgerState::InFlight { .. } => true,
        });
        before - self.tool_ledger.len()
    }

    /// Settle `id`'s reservation if the replica holds its record. True when it did.
    fn settle_one(&mut self, id: &str) -> bool {
        let Some(entry) = self.tool_ledger.get(id) else {
            return false;
        };
        let ToolLedgerState::InFlight {
            namespace,
            effect,
            operation,
            id: record_id,
            path,
        } = &entry.state
        else {
            return false;
        };
        if !self.holds_record(path) {
            return false;
        }
        let result = result_of(
            *effect,
            namespace.clone(),
            operation.clone(),
            record_id.clone(),
        );
        let now = self.now_ms;
        if let Some(entry) = self.tool_ledger.get_mut(id) {
            entry.state = ToolLedgerState::Finished {
                result,
                finished_ms: now,
            };
        }
        true
    }

    /// Whether a record at `path` that is a record at all (not garbage, not another account's,
    /// not a bad signature) is held.
    fn holds_record(&self, path: &str) -> bool {
        self.judged_index(path)
            .and_then(|i| self.d.judgement.records.get(i))
            .is_some_and(|j| !matches!(j.outcome, crate::v05::records::Outcome::Invalid(_)))
    }
}

fn result_of(
    effect: Effect,
    namespace: String,
    operation: String,
    id: Option<String>,
) -> CallResult {
    match effect {
        Effect::Propose => CallResult::Proposed {
            namespace,
            proposal: operation,
            id,
        },
        _ => CallResult::Written {
            namespace,
            operation,
            id,
        },
    }
}

/// SHA-256 hex of canonical `{"input":…,"tool":…}`, from the input's canonical bytes (keys
/// sort `input` before `tool`).
fn call_digest(tool: &str, input: &[u8]) -> Result<String> {
    let tool = serde_json::to_vec(tool).map_err(|_| malformed("tool name"))?;
    let mut bytes = Vec::with_capacity(input.len() + tool.len() + 18);
    bytes.extend_from_slice(b"{\"input\":");
    bytes.extend_from_slice(input);
    bytes.extend_from_slice(b",\"tool\":");
    bytes.extend_from_slice(&tool);
    bytes.push(b'}');
    Ok(digest(&bytes))
}

/// Whether a restored entry could have come from this member's own ledger.
fn valid_entry(e: &ToolLedgerEntry, me: &str, known: &dyn Fn(&str) -> bool) -> bool {
    if !valid_request_id(&e.request_id) || !is_lower_hex(&e.digest, 64) {
        return false;
    }
    // The stored receipt can name a record ID in any namespace.
    let valid_object = |_ns: &str, id: &Option<String>| {
        id.as_deref().is_none_or(|value| {
            !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
        })
    };
    match &e.state {
        ToolLedgerState::InFlight {
            namespace,
            effect,
            operation,
            id,
            path,
        } => {
            let prefix = format!("ops/{me}/{namespace}/");
            let clock = path
                .strip_prefix(&prefix)
                .and_then(|rest| rest.strip_suffix(&format!("-{operation}.json")));
            known(namespace)
                && valid_object(namespace, id)
                && matches!(effect, Effect::Write | Effect::Propose)
                && is_lower_hex(operation, 32)
                && clock.is_some_and(|c| c.len() == 12 && c.bytes().all(|b| b.is_ascii_digit()))
        }
        ToolLedgerState::Finished { result, .. } => match result {
            CallResult::Written {
                namespace,
                operation,
                id,
            }
            | CallResult::Proposed {
                namespace,
                proposal: operation,
                id,
            } => known(namespace) && valid_object(namespace, id) && is_lower_hex(operation, 32),
            CallResult::Read { .. } => false,
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn spec(name: &str) -> Spec {
        Spec {
            name: name.into(),
            description: String::new(),
            input_schema: json!({"type": "object"}),
            effect: None,
        }
    }

    #[test]
    fn a_name_used_by_a_query_and_an_operation_is_the_query() {
        let queries = [spec("item"), spec("items")];
        let operations = [spec("item"), spec("addItem")];
        assert!(matches!(
            resolve(&queries, &operations, "item"),
            Some(Resolved::Query(s)) if std::ptr::eq(s, &queries[0])
        ));
        assert!(
            matches!(
                resolve(&operations, &queries, "item"),
                Some(Resolved::Query(s)) if std::ptr::eq(s, &operations[0])
            ),
            "whichever list is the queries wins"
        );
        assert!(matches!(resolve(&queries, &operations, "addItem"), Some(Resolved::Operation)));
        assert!(resolve(&queries, &operations, "nothing").is_none());
    }

    #[test]
    fn the_call_digest_is_the_canonical_digest_of_input_and_tool() {
        let input = json!({"z": 1, "a": {"y": [true, null], "b": "é"}});
        let bytes = crate::v05::encoding::canonical_bounded(&input, MAX_TOOL_INPUT_BYTES).unwrap();
        let expected = digest(
            &crate::v05::encoding::canonical(&json!({"tool": "ns__t", "input": input})).unwrap(),
        );
        assert_eq!(call_digest("ns__t", &bytes).unwrap(), expected);
    }

    #[test]
    fn the_overheads_cover_the_widest_plaintext_and_header() {
        use crate::v05::encoding::canonical;
        let int = bounds::MAX_INTEGER;
        let date = "9999-12-31T23:59:59.999Z";
        let plain = canonical(&json!({
            "authority": int, "clock": int, "created": date, "id": "f".repeat(32),
            "kind": "k".repeat(255), "payload": null, "v": 1,
        }))
        .unwrap();
        assert!(
            plain.len() - "null".len() <= PLAINTEXT_OVERHEAD,
            "{}",
            plain.len()
        );
        let header = canonical(&json!({
            "protocol": "colophon/operation/5", "account": "f".repeat(64),
            "namespace": "n".repeat(128), "author": "f".repeat(64), "epoch": int,
            "id": "f".repeat(32), "clock": int, "authority": int, "created": date,
            "level": "propose", "previous": "f".repeat(64), "nonce": "A".repeat(16),
            "ciphertext": "",
        }))
        .unwrap();
        assert!(header.len() <= HEADER_OVERHEAD, "{}", header.len());
        let envelope = canonical(&json!({"body": "", "signature": "A".repeat(88)})).unwrap();
        assert!(envelope.len() <= ENVELOPE_OVERHEAD, "{}", envelope.len());
    }
}
