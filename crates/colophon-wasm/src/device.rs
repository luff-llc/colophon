//! What a page needs of `colophon_core::device` beside the calls every platform has: the reason for a
//! fault, since a page classifies its own errors. JSON in, JSON out.
use crate::v05::api::{guard, AccountError};
use colophon_core::device;
use wasm_bindgen::prelude::*;

/// The reason a fault is shown as. `retry_at_ms`: the next scheduled try.
#[wasm_bindgen]
pub fn device_fault_reason(
    fault_json: &str,
    retry_at_ms: Option<f64>,
) -> Result<String, AccountError> {
    guard(|| {
        device::fault_reason_json(fault_json, retry_at_ms.map(|ms| ms.max(0.0) as u64))
            .map_err(AccountError::bad)
    })
}
