//! The tool-call dispatcher (docs/agent-access.md §3.2): one entry from a listed tool name to a
//! query, a write or a §11.6 proposal, for every host that offers this account's tools to an
//! agent.
//!
//! The core is sans-IO and the member key is the host's, so a call that signs is a pair:
//! [`Account::begin_tool_call`] checks everything a merge would and prepares the record, the
//! host signs, and [`Account::finish_tool_call`] holds it.
//!
//! A request ID makes a call repeatable without changing any record. Operation IDs cover the
//! nonce, clock and date (§11.3), so they cannot be derived from a request ID, and deriving the
//! nonce from it would reuse a nonce under the epoch key if a signed attempt was lost. Instead
//! the account keeps a member-local receipt per request ID: the digest of the tool and input
//! and the first outcome. The host keeps receipts with its replica
//! ([`Account::tool_receipts`], [`Account::restore_tool_receipts`]).
use super::{Account, Finished, PendingAction};
use crate::domain::{self, Effect};
use crate::model::{Denial, Outcome};
use crate::v05::encoding::{canonical, digest};
use crate::v05::records::Level;
use crate::v05::terms::Access;
use crate::v05::write::SignatureResult;
use crate::v05::{Failure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Request IDs are 1 to 128 bytes of printable ASCII.
const MAX_REQUEST_ID: usize = 128;
/// Receipts an account keeps; the oldest by insertion is dropped beyond this.
const MAX_RECEIPTS: usize = 4_096;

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
    },
    /// A proposal was made: it folds only when accepted (`colophon.accept`).
    Proposed {
        /// The namespace proposed to.
        namespace: String,
        /// The proposal's operation ID.
        proposal: String,
    },
}

/// What [`Account::begin_tool_call`] produced.
#[derive(Debug)]
pub enum ToolCall {
    /// Answered without signing: a query, or a repeat of a finished request.
    Done(CallResult),
    /// A record to sign: pass the signatures for [`PendingToolCall::steps`] to
    /// [`Account::finish_tool_call`].
    Sign(PendingToolCall),
}

/// A prepared write or proposal awaiting the member key's signature.
#[derive(Debug)]
pub struct PendingToolCall {
    action: PendingAction,
    namespace: String,
    effect: Effect,
    receipt: Option<(String, String)>,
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
}

/// A finished tool call: the records to store and publish, and the answer.
#[derive(Debug)]
pub struct ToolFinished {
    /// What `finish` produced; `records` are the ones to publish.
    pub finished: Finished,
    /// The answer.
    pub result: CallResult,
}

/// The first outcome of a request, kept so a retry returns it (member-local; never signed).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolReceipt {
    /// The caller's request ID.
    pub request_id: String,
    /// SHA-256 hex of canonical `{"input","tool"}`.
    pub digest: String,
    /// The first outcome.
    pub result: CallResult,
}

fn valid_request_id(id: &str) -> bool {
    (1..=MAX_REQUEST_ID).contains(&id.len()) && id.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn deny(reason: &str, detail: &str) -> Outcome<ToolCall> {
    Outcome::failure(Denial::new(reason, detail))
}

impl Account {
    /// Begin a call of a tool from [`Account::tools`] (`<namespace>__<name>`) with `input`.
    ///
    /// A query is answered at once. An operation is checked as a merge would check it (the
    /// grant's access and `kinds`, the role fence and the domain's agent policy, the schema,
    /// the conditions, expiry and budget) and prepared as a write, or as a §11.6 proposal under
    /// `propose` access or a kind the domain keeps propose-only for agents. A refusal carries
    /// the merge's reason code and signs nothing. `seed` is fresh host entropy for the nonce.
    ///
    /// With `request_id`, a retry with the same tool and input returns the first finished
    /// outcome without signing again, and the same ID with another tool or input is refused
    /// `conflict`. Reads are answered afresh and keep no receipt.
    pub fn begin_tool_call(
        &self,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        seed: [u8; 32],
    ) -> Result<Outcome<ToolCall>> {
        let Some((ns, name)) = tool.split_once("__") else {
            return Ok(deny("unavailable", "Unknown tool"));
        };
        let Some(module) = domain::module(ns) else {
            return Ok(deny("unavailable", "Unknown tool"));
        };
        if !input.is_object() {
            return Ok(deny("invalidPayload", "Tool input must be an object"));
        }
        let query = module
            .queries()
            .into_iter()
            .chain(crate::imports::query_specs())
            .find(|s| s.name == name);
        if let Some(spec) = query {
            if !domain::validate_input(&spec.input_schema, &input) {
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
            return Ok(match answered {
                Outcome::Success { value, .. } => {
                    Outcome::success(ToolCall::Done(CallResult::Read { value }))
                }
                Outcome::Failure { reason, detail, .. } => Outcome::Failure {
                    ok: false,
                    reason,
                    detail,
                },
            });
        }
        let Some(spec) = module.operations().into_iter().find(|s| s.name == name) else {
            return Ok(deny("unavailable", "Unknown tool"));
        };
        let receipt = match request_id {
            None => None,
            Some(id) if !valid_request_id(id) => {
                return Ok(deny(
                    "invalidPayload",
                    "A request ID is 1 to 128 printable ASCII characters",
                ))
            }
            Some(id) => {
                let d = digest(&canonical(&json!({"input": &input, "tool": tool}))?);
                if let Some(r) = self.tool_receipts.get(id) {
                    return Ok(if r.digest == d {
                        Outcome::success(ToolCall::Done(r.result.clone()))
                    } else {
                        deny(
                            "conflict",
                            "This request ID was used for another tool or input",
                        )
                    });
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
        if !domain::validate_input(&spec.input_schema, &input) {
            return Ok(deny(
                "invalidPayload",
                "The input does not match the tool's schema",
            ));
        }
        let level = match effect {
            Effect::Propose => Level::Propose,
            _ => Level::Write,
        };
        let action = match self.begin_write(ns, name, input, level, seed) {
            Ok(Ok(action)) => action,
            Ok(Err(d)) => return Ok(Outcome::failure(d)),
            Err(Failure::Refused(r)) => {
                return Ok(deny(r.as_str(), "Refused before signing, as a merge would"))
            }
            Err(e) => return Err(e),
        };
        Ok(Outcome::success(ToolCall::Sign(PendingToolCall {
            action,
            namespace: ns.to_string(),
            effect,
            receipt,
        })))
    }

    /// Finish a tool call with the host's signatures for its steps: hold the record and, for
    /// a call with a request ID, keep its receipt.
    pub fn finish_tool_call(
        &mut self,
        pending: PendingToolCall,
        signatures: Vec<SignatureResult>,
    ) -> Result<ToolFinished> {
        let PendingToolCall {
            action,
            namespace,
            effect,
            receipt,
        } = pending;
        let finished = self.finish(action, signatures)?;
        let operation = finished
            .records
            .first()
            .and_then(|r| r.path.rsplit('-').next())
            .and_then(|s| s.strip_suffix(".json"))
            .ok_or_else(|| crate::v05::malformed("a tool call finishes with one record"))?
            .to_string();
        let result = match effect {
            Effect::Propose => CallResult::Proposed {
                namespace,
                proposal: operation,
            },
            _ => CallResult::Written {
                namespace,
                operation,
            },
        };
        if let Some((request_id, digest)) = receipt {
            self.keep_receipt(ToolReceipt {
                request_id,
                digest,
                result: result.clone(),
            });
        }
        Ok(ToolFinished { finished, result })
    }

    /// The receipts of finished requests, for the host to keep with its replica.
    pub fn tool_receipts(&self) -> Vec<ToolReceipt> {
        self.receipt_order
            .iter()
            .filter_map(|id| self.tool_receipts.get(id).cloned())
            .collect()
    }

    /// Take back receipts the host kept. A receipt whose request ID is already held is
    /// ignored, so the first outcome stands.
    pub fn restore_tool_receipts(&mut self, receipts: Vec<ToolReceipt>) {
        for r in receipts {
            if valid_request_id(&r.request_id) && !self.tool_receipts.contains_key(&r.request_id)
            {
                self.keep_receipt(r);
            }
        }
    }

    fn keep_receipt(&mut self, receipt: ToolReceipt) {
        if self.tool_receipts.contains_key(&receipt.request_id) {
            return;
        }
        self.receipt_order.push_back(receipt.request_id.clone());
        self.tool_receipts
            .insert(receipt.request_id.clone(), receipt);
        while self.receipt_order.len() > MAX_RECEIPTS {
            if let Some(old) = self.receipt_order.pop_front() {
                self.tool_receipts.remove(&old);
            }
        }
    }
}
