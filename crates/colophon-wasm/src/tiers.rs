//! Access tiers for a server that shows pages (`colophon_core::tier`). Tiers cross as codes.
use crate::v05::api::{guard, AccountError};
use colophon_core::tier::{self, Misplaced, Tier};
use serde_json::{json, Value};
use std::net::IpAddr;
use wasm_bindgen::prelude::*;

fn tier_of(code: &str) -> Result<Tier, AccountError> {
    Tier::parse(code).ok_or_else(|| AccountError::bad("not an access tier"))
}

fn address(text: &str) -> Result<IpAddr, AccountError> {
    text.parse().map_err(|_| AccountError::bad("not an IP address"))
}

fn misplaced(why: Misplaced) -> AccountError {
    AccountError::Refused { code: "tier".into(), reason: "tier".into(), detail: why.0.into() }
}

/// Every tier, nearest first, with its words: `[{code, name, about}]`.
#[wasm_bindgen]
pub fn access_tiers() -> String {
    Tier::ALL
        .iter()
        .map(|t| json!({"code": t.code(), "name": t.name(), "about": t.about()}))
        .collect::<Value>()
        .to_string()
}

/// The tier a `library.tiers` `get` answer declares; anything unreadable is `local`.
#[wasm_bindgen]
pub fn declared_tier(record: &str) -> String {
    tier::declared(&serde_json::from_str(record).unwrap_or(Value::Null)).code().into()
}

/// The nearest of several tiers; `local` for none.
#[wasm_bindgen]
pub fn nearest_tier(codes: Vec<String>) -> Result<String, AccountError> {
    guard(|| {
        let tiers = codes.iter().map(|c| tier_of(c)).collect::<Result<Vec<_>, _>>()?;
        Ok(Tier::nearest(tiers).code().into())
    })
}

/// Whether a page of `page`'s tier may be shown to a request that arrived from `arrived`.
#[wasm_bindgen]
pub fn tier_reaches(page: &str, arrived: &str) -> Result<bool, AccountError> {
    guard(|| Ok(tier_of(page)?.reaches(tier_of(arrived)?)))
}

/// Refuses an address a listener of this tier must not bind.
#[wasm_bindgen]
pub fn check_tier_listener(tier: &str, bind: &str) -> Result<(), AccountError> {
    guard(|| tier::may_bind(tier_of(tier)?, address(bind)?).map_err(misplaced))
}

/// The tier a request arrived from, given the peer's address and its header names. Refused when
/// the request shows that the listener is reachable from further away than its tier.
#[wasm_bindgen]
pub fn tier_arrival(
    listener: &str,
    peer: &str,
    headers: Vec<String>,
) -> Result<String, AccountError> {
    guard(|| {
        tier::arrival(tier_of(listener)?, address(peer)?, headers.iter().map(String::as_str))
            .map(|t| t.code().into())
            .map_err(misplaced)
    })
}
