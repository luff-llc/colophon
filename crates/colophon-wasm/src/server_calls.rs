//! The service's side of a call. JS owns the durable compare-and-swap.
use crate::server_api::{
    authority_objects, guard, target_of, AccountError, AuthorityObjects, CallTarget,
};
use colophon_core::v05::{
    calls::{verify_call_parsed, verify_membership_call_parsed, AccountView, CallConfig, CallSigner, ParsedCall},
    history::{verify_history, Persisted, Stop},
    replay::{MemoryReplayStore, ReplayKey, ReplayStore},
    terms::Terms,
    Failure, Reason,
};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

fn key_json(key: &ReplayKey) -> Value {
    json!({
        "account": key.account, "audience": key.audience, "actingKey": key.acting_key,
        "purpose": key.purpose, "requestId": key.request_id,
    })
}

/// Read the key to look up in the host's replay table, after checking possession and audience.
#[wasm_bindgen]
pub fn server_call_key(envelope: &[u8], audiences: Vec<String>) -> Result<String, AccountError> {
    guard(|| {
        let parsed = ParsedCall::parse(envelope)?;
        let call = parsed.call();
        call.verify_possession()?;
        if !audiences.contains(&call.audience) {
            return Err(Failure::Refused(Reason::Audience).into());
        }
        if matches!(&call.signer, CallSigner::Controller(id) if id != &call.replay_key().acting_key)
        {
            return Err(Failure::Refused(Reason::Revoked).into());
        }
        Ok(key_json(&call.replay_key()).to_string())
    })
}

/// Check a call over held authority objects and the host's replay row (both fields absent for
/// a miss). Returns the caller and the proposed Pending row as JSON. The host must atomically
/// reserve that row in its own replay store before trusting the result or running any effect.
#[wasm_bindgen]
pub fn server_prepare_call(
    envelope: &[u8],
    held: AuthorityObjects,
    target: CallTarget,
    now_ms: i64,
    existing_digest: Option<String>,
    existing_at: Option<i64>,
) -> Result<String, AccountError> {
    prepare(envelope, held, target, now_ms, existing_digest, existing_at, false)
}

/// [`server_prepare_call`] for a membership proof (`colophon.membership`): the signer must be a
/// current member acting with its own key; no grant is asked for. Any other purpose is refused.
#[wasm_bindgen]
pub fn server_prepare_membership(
    envelope: &[u8],
    held: AuthorityObjects,
    target: CallTarget,
    now_ms: i64,
    existing_digest: Option<String>,
    existing_at: Option<i64>,
) -> Result<String, AccountError> {
    prepare(envelope, held, target, now_ms, existing_digest, existing_at, true)
}

fn prepare(
    envelope: &[u8],
    held: AuthorityObjects,
    target: CallTarget,
    now_ms: i64,
    existing_digest: Option<String>,
    existing_at: Option<i64>,
    membership: bool,
) -> Result<String, AccountError> {
    guard(|| {
        let parsed = ParsedCall::parse(envelope)?;
        let signer = parsed.call().signer.clone();
        let key = parsed.call().replay_key();
        let mut replay = MemoryReplayStore::new();
        match (existing_digest, existing_at) {
            (Some(digest), Some(at)) => {
                replay.reserve(&key, &digest, at);
            }
            (None, None) => {}
            _ => {
                return Err(AccountError::bad(
                    "a replay row needs both its digest and timestamp",
                ))
            }
        }

        let objects = authority_objects(held)?;
        let verdict = verify_history(&objects, &Persisted::default(), now_ms);
        if verdict.stop.is_some()
            && verdict.stopped.is_none()
            && !matches!(&verdict.stop, Some(Stop::Fork { .. }))
        {
            return Err(Failure::Unavailable("held history did not settle".into()).into());
        }
        let view = AccountView::from_history_verifier(&verdict, &objects, now_ms)?;
        let state = verdict.state.as_ref();
        let member = match &signer {
            CallSigner::Member(id) => {
                state.and_then(|s| s.members().iter().find(|m| m.request.member_id() == *id))
            }
            CallSigner::Controller(_) => None,
        };
        let target = target_of(target)?;
        let config = CallConfig {
            now_ms,
            audiences: &target.audiences,
            call_origins: &target.call_origins,
            controller_purposes: &target.controller_purposes,
            home_endpoints: &target.home_endpoints,
        };
        let verified = match if membership {
            verify_membership_call_parsed(parsed, &view, &config, &mut replay)
        } else {
            verify_call_parsed(parsed, &view, &config, &mut replay)
        } {
            Err(Failure::Refused(Reason::Revoked))
                if matches!(&signer, CallSigner::Member(_)) && member.is_none() =>
            {
                // Keep the core's refusal reason and distinguish a never-admitted member for JS.
                return Err(AccountError::Refused {
                    code: "notMember".into(),
                    reason: Reason::Revoked.as_str().into(),
                    detail: "the verified history has no grant for this member".into(),
                });
            }
            result => result?,
        };
        // The caller's allowlist applies to every signer, including home purposes.
        if !target.controller_purposes.contains(&verified.call.purpose) {
            return Err(Failure::Refused(Reason::OutOfScope).into());
        }
        let grant_terms = match member {
            Some(member) => {
                let links = verified
                    .call
                    .link_terms()
                    .map(|(terms, expires_at)| {
                        Ok(json!({
                            "scope": scope(terms, &key.audience)?,
                            "expiresAt": expires_at,
                        }))
                    })
                    .collect::<Result<Vec<Value>, AccountError>>()?;
                json!({
                    "member": scope(&member.terms, &key.audience)?,
                    "links": links,
                    "expiresAt": view.stream_grant(&verified).and_then(|(expiry, _)| expiry),
                })
            }
            None => Value::Null,
        };
        let (kind, id) = match signer {
            CallSigner::Member(id) => ("member", id),
            CallSigner::Controller(id) => ("controller", id),
        };
        Ok(json!({
            "kind": kind, "id": id, "args": verified.call.args, "grantTerms": grant_terms,
            "key": key_json(&verified.replay_key), "digest": verified.call.digest, "at": now_ms,
        })
        .to_string())
    })
}

fn scope(terms: &Terms, audience: &str) -> Result<Value, AccountError> {
    let conditions = terms
        .conditions()
        .map_or(Ok(vec![]), |conditions| {
            conditions
                .canonical
                .iter()
                .map(|bytes| serde_json::from_slice::<Value>(bytes))
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|_| AccountError::internal("invalid verified grant conditions"))?;
    let purposes = terms
        .service(audience)
        .map(|service| service.purposes.clone().unwrap_or_else(|| vec!["*".into()]));
    Ok(json!({ "purposes": purposes, "conditions": conditions, "depth": terms.depth() }))
}

#[cfg(test)]
#[path = "server_calls/tests.rs"]
mod tests;
