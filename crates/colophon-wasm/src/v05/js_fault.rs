//! JavaScript representation of a binding error.
use super::AccountError;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(inline_js = r#"
export class AccountFault extends Error {
  constructor(kind, code, detail, reason) {
    super(detail);
    this.name = 'AccountFault';
    this.kind = kind;
    this.code = code;
    this.detail = detail;
    this.reason = reason;
  }
}
export function makeFault(kind, code, detail, reason) { return new AccountFault(kind, code, detail, reason); }
"#)]
extern "C" {
    #[wasm_bindgen(js_name = makeFault)]
    fn make_fault(kind: &str, code: &str, detail: &str, reason: Option<String>) -> JsValue;
}

/// What is thrown is a real JS `Error` subclass (`AccountFault`) with `kind`, `code`, `detail`
/// and `reason` (the §19 reason of a `Refused` or `Denied`, else `undefined`): a typed error with
/// its protocol code, never a message to parse.
impl From<AccountError> for JsValue {
    fn from(e: AccountError) -> JsValue {
        make_fault(&e.kind(), &e.code(), &e.detail(), e.reason())
    }
}
