//! The device machine (`colophon_core::device`): launch and bring-in decisions and the closed list
//! of reasons, one JSON value in and one out, so every platform runs the same rules.
use super::fault::AccountError;
use super::guard;

macro_rules! free_fn {
    ($($item:item)*) => {
        $(
            #[cfg_attr(feature = "native05", uniffi::export)]
            #[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
            $item
        )*
    };
}

free_fn! {
    /// One step of the device machine: `{machine?, event, nowMs}` in, `{machine, state, notice,
    /// effects}` out. The host keeps `machine` as an opaque value and performs `effects` in order.
    pub fn device_step(input_json: String) -> Result<String, AccountError> {
        guard(|| {
            let out = colophon_core::device::step_json(input_json.as_bytes()).map_err(AccountError::bad)?;
            String::from_utf8(out).map_err(|_| AccountError::internal("device step output"))
        })
    }
}

free_fn! {
    /// What every platform shows for a reason: a `Reason` JSON in, `{stillWorks, wayOn, quiet, bug}` out.
    pub fn device_reason_info(reason_json: String) -> Result<String, AccountError> {
        guard(|| {
            let out = colophon_core::device::reason_info_json(reason_json.as_bytes()).map_err(AccountError::bad)?;
            String::from_utf8(out).map_err(|_| AccountError::internal("reason info output"))
        })
    }
}
