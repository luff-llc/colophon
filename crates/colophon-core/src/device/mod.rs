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
mod reasons;
pub mod records;

pub use journey::{
    journey_step, ApprovalRoute, ImportRequest, ImportRequestState, JourneyFacts, JourneyStep,
    PlanFacts,
};
pub use launch::{
    AppsInLibrary, Arrival, Decisions, Device, DeviceEvent, DeviceFacts, DeviceNote, DeviceState,
    Effect, LibrarySide, OpenPhase, OpenedLibrary, OtherApps, Owner, PairChoice, PasskeyOutcome,
    RecordsOnDevice, Removal, Step, SyncResult, Trigger,
};
pub use reasons::{Fault, HomeRefusal, Reason, ReasonInfo, StillWorks, WayOn};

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

/// [`Reason::info`] over JSON: a reason in, `{stillWorks, wayOn, quiet, bug}` out.
pub fn reason_info_json(reason: &[u8]) -> Result<Vec<u8>, String> {
    let reason: Reason = serde_json::from_slice(reason).map_err(|e| format!("reason: {e}"))?;
    serde_json::to_vec(&reason.info()).map_err(|e| format!("reason info: {e}"))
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
