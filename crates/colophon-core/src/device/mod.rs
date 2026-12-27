//! What a device does with its library, decided once for every platform.
//!
//! The launch and bring-in rules used to live in each host (Swift `DeviceLibraryFlow`, Kotlin
//! `DeviceLibraryFlow.kt`), so every fix landed on one platform and drifted from the others. Here
//! they are a sans-IO state machine: the host gathers [`DeviceFacts`] and reports [`DeviceEvent`]s;
//! [`Device::step`] returns the next [`DeviceState`] and the [`Effect`]s the host performs (open the
//! engine, show the passkey sheet, write a decision record). The host decides nothing.
//!
//! Every failure is a [`Reason`] from one closed list: what still works and the way on. The host
//! classifies its platform errors into a [`Fault`]; a fault it cannot name is [`Fault::Unexpected`],
//! which is shown honestly and logged as an SDK bug, never as a generic failure.
//!
//! Decisions about a pair of libraries (Not Now, Keep Separate, Bring In, finished) are read from the
//! library as [`Decisions`], never from app files, so no build can strand a screen another build left.
//! Library machinery only: no kind of data appears here. Concordance: `spec/colophon/catalog/foundation.yaml`.

mod journey;
mod launch;
mod merge;
mod reasons;
pub mod records;
mod words;

pub use journey::{
    journey_step, ApprovalRoute, ImportRequest, ImportRequestState, JourneyFacts, JourneyStep,
    PlanFacts,
};
pub use launch::{
    AppsInLibrary, Arrival, Decisions, Device, DeviceEvent, DeviceFacts, DeviceNote, DeviceState,
    Effect, LibrarySide, OpenPhase, OpenedLibrary, OtherApps, Owner, PairChoice, PasskeyOutcome,
    RecordsOnDevice, Removal, Step, SyncResult, Trigger,
};
pub use merge::{find, offer, Decided, Form, KeptBecause, Named, Offer, OfferFacts, Pair, Sighting, Standing};
pub use reasons::{Fault, HomeRefusal, Reason, ReasonInfo, StillWorks, WayOn};
pub use words::{Place, Platform, ReasonWords};

/// One call from a host: the machine it holds (or none on first use), an event and the time.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepInput {
    /// The machine returned by the previous call; `None` starts a new one.
    #[serde(default)]
    pub machine: Option<Device>,
    /// What happened.
    pub event: DeviceEvent,
    /// Milliseconds since the Unix epoch.
    pub now_ms: u64,
}

/// [`Device::step`] over JSON, for the FFI and wasm surfaces: [`StepInput`] in, [`Step`] out.
pub fn step_json(input: &[u8]) -> Result<Vec<u8>, String> {
    let input: StepInput =
        serde_json::from_slice(input).map_err(|e| format!("device step input: {e}"))?;
    let mut machine = input.machine.unwrap_or_default();
    let step = machine.step(input.event, input.now_ms);
    serde_json::to_vec(&step).map_err(|e| format!("device step output: {e}"))
}

/// [`find`] over JSON: `{sightings, decided?}` in, the pairs out.
pub fn find_json(input: &[u8]) -> Result<Vec<u8>, String> {
    #[derive(serde::Deserialize)]
    struct Input {
        sightings: Vec<Sighting>,
        #[serde(default)]
        decided: Vec<Decided>,
    }
    let input: Input = serde_json::from_slice(input).map_err(|e| format!("libraries input: {e}"))?;
    serde_json::to_vec(&find(&input.sightings, &input.decided)).map_err(|e| format!("libraries output: {e}"))
}

/// [`offer`] over JSON: [`OfferFacts`] in, [`Offer`] out.
pub fn offer_json(input: &[u8]) -> Result<Vec<u8>, String> {
    let input: OfferFacts = serde_json::from_slice(input).map_err(|e| format!("offer input: {e}"))?;
    serde_json::to_vec(&offer(&input)).map_err(|e| format!("offer output: {e}"))
}

/// [`Reason::info`] over JSON: a reason in, `{stillWorks, wayOn, quiet, bug}` out.
pub fn reason_info_json(reason: &[u8]) -> Result<Vec<u8>, String> {
    let reason: Reason = serde_json::from_slice(reason).map_err(|e| format!("reason: {e}"))?;
    serde_json::to_vec(&reason.info()).map_err(|e| format!("reason info: {e}"))
}

/// [`Reason::words`] over JSON: `{reason, place}` in, `{title, line, action}` out.
pub fn reason_words_json(input: &[u8]) -> Result<Vec<u8>, String> {
    #[derive(serde::Deserialize)]
    struct In {
        reason: Reason,
        place: Place,
    }
    let i: In = serde_json::from_slice(input).map_err(|e| format!("reason words: {e}"))?;
    serde_json::to_vec(&i.reason.words(&i.place)).map_err(|e| format!("reason words: {e}"))
}

/// [`journey_step`] over JSON: `{decisions, plan?, importRequest?, needsCatalog, keys, nowMs}` in, with
/// `plan` as the engine's bring-in plan came; `{step, nextCheck?, canBringIn, everythingIn}` out.
pub fn journey_step_json(input: &[u8]) -> Result<Vec<u8>, String> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct In {
        #[serde(default)]
        decisions: Decisions,
        #[serde(default)]
        plan: Option<serde_json::Value>,
        #[serde(default)]
        import_request: Option<ImportRequest>,
        #[serde(default)]
        needs_catalog: bool,
        #[serde(default)]
        keys: JourneyFacts,
        now_ms: u64,
    }
    let i: In = serde_json::from_slice(input).map_err(|e| format!("journey step: {e}"))?;
    let mut plan = i
        .plan
        .map(|plan| PlanFacts::of_plan(&plan, i.needs_catalog))
        .unwrap_or_default();
    plan.import_request = i.import_request;
    let step = journey_step(&i.decisions, &plan, &i.keys, i.now_ms);
    serde_json::to_vec(&serde_json::json!({
        "nextCheck": step.next_check(),
        "step": step,
        "canBringIn": plan.can_bring_in,
        "everythingIn": plan.everything_in,
    }))
    .map_err(|e| format!("journey step: {e}"))
}

/// The `library.devices` record for a pair's decisions, over JSON: `{member, earlier, kept, decisions}` in,
/// a [`records::DeviceWrite`] out.
pub fn pair_write_json(input: &[u8]) -> Result<Vec<u8>, String> {
    #[derive(serde::Deserialize)]
    struct In {
        member: String,
        earlier: String,
        kept: String,
        decisions: Decisions,
    }
    let i: In = serde_json::from_slice(input).map_err(|e| format!("pair write: {e}"))?;
    serde_json::to_vec(&records::pair_write(
        &i.member,
        &i.earlier,
        &i.kept,
        &i.decisions,
    ))
    .map_err(|e| e.to_string())
}

/// This device's decisions for a pair, over JSON: `{member, earlier, kept, records}` in, [`Decisions`] out.
pub fn decisions_json(input: &[u8]) -> Result<Vec<u8>, String> {
    #[derive(serde::Deserialize)]
    struct In {
        member: String,
        earlier: String,
        kept: String,
        records: Vec<records::DeviceRecord>,
    }
    let i: In = serde_json::from_slice(input).map_err(|e| format!("decisions: {e}"))?;
    serde_json::to_vec(&records::decisions(
        &i.records, &i.member, &i.earlier, &i.kept,
    ))
    .map_err(|e| e.to_string())
}

/// A home's refusal code to the reason's refusal, as JSON (`"full"`) or `null`.
pub fn home_refusal_json(code: &str) -> String {
    serde_json::to_string(&HomeRefusal::from_code(code)).unwrap_or_else(|_| "null".into())
}

/// [`Fault::reason`] over JSON.
pub fn fault_reason_json(fault: &str, retry_at_ms: Option<u64>) -> Result<String, String> {
    let fault: Fault = serde_json::from_str(fault).map_err(|e| format!("fault: {e}"))?;
    serde_json::to_string(&fault.reason(retry_at_ms)).map_err(|e| format!("reason: {e}"))
}
