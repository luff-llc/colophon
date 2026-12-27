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

free_fn! {
    /// A reason as a person reads it: `{reason, place: {app, device, platform, when?, day?}}` in,
    /// `{title, line, action}` out, the same words on every platform.
    pub fn device_reason_words(input_json: String) -> Result<String, AccountError> {
        guard(|| {
            let out = colophon_core::device::reason_words_json(input_json.as_bytes()).map_err(AccountError::bad)?;
            String::from_utf8(out).map_err(|_| AccountError::internal("reason words output"))
        })
    }
}

free_fn! {
    /// The bring-in journey's step: `{decisions, plan?, importRequest?, needsCatalog, keys, nowMs}` in
    /// (`plan` as `bring_in_plan_json` gave it), `{step, nextCheck, canBringIn, everythingIn}` out.
    pub fn device_journey_step(input_json: String) -> Result<String, AccountError> {
        guard(|| {
            let out = colophon_core::device::journey_step_json(input_json.as_bytes()).map_err(AccountError::bad)?;
            String::from_utf8(out).map_err(|_| AccountError::internal("journey step output"))
        })
    }
}

free_fn! {
    /// The libraries on this device that belong together: `{sightings: [{library, name?, apps, device, items?, changedMs?,
    /// format, standing, combinedInto?}], decided?: [{earlier, kept, choice}]}` in, `[{earlier, kept, because}]` out, the
    /// library to keep already chosen. Empty when nobody needs to be asked.
    pub fn device_libraries_found(input_json: String) -> Result<String, AccountError> {
        guard(|| {
            let out = colophon_core::device::find_json(input_json.as_bytes()).map_err(AccountError::bad)?;
            String::from_utf8(out).map_err(|_| AccountError::internal("libraries output"))
        })
    }
}

free_fn! {
    /// The one screen that asks about a pair, with every word: `{earlier: {name, holds?}, kept: {name, holds?}, because,
    /// apps, plan, needsCatalog, importRequest?, decisions, keys, nowMs, when?}` in (`plan` as `bring_in_plan_json` gave
    /// it, the rest as `device_journey_step` takes it), `{step, form, title, line, primary, secondary, rules, details,
    /// separate, toPick}` out.
    pub fn device_merge_offer(input_json: String) -> Result<String, AccountError> {
        guard(|| {
            let out = colophon_core::device::offer_json(input_json.as_bytes()).map_err(AccountError::bad)?;
            String::from_utf8(out).map_err(|_| AccountError::internal("offer output"))
        })
    }
}

free_fn! {
    /// The `library.devices` record for a pair's decisions: `{member, earlier, kept, decisions}` in,
    /// `{kind, id, fields}` out.
    pub fn device_pair_write(input_json: String) -> Result<String, AccountError> {
        guard(|| {
            let out = colophon_core::device::pair_write_json(input_json.as_bytes()).map_err(AccountError::bad)?;
            String::from_utf8(out).map_err(|_| AccountError::internal("pair write output"))
        })
    }
}

free_fn! {
    /// This device's decisions for a pair, read only from records it signed: `{member, earlier, kept,
    /// records: [{id, author, fields}]}` in, `{choice?, bringing, broughtIn}` out.
    pub fn device_decisions(input_json: String) -> Result<String, AccountError> {
        guard(|| {
            let out = colophon_core::device::decisions_json(input_json.as_bytes()).map_err(AccountError::bad)?;
            String::from_utf8(out).map_err(|_| AccountError::internal("decisions output"))
        })
    }
}

free_fn! {
    /// A home's refusal code (`refused:historyQuota`) to the refusal every platform shows: `"full"`,
    /// `"accessEnded"`, `"needsAccess"`, or `null` when the code isn't a refusal of the device's changes.
    pub fn device_home_refusal(code: String) -> String {
        colophon_core::device::home_refusal_json(&code)
    }
}
