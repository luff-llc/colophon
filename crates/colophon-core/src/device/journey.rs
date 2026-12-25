//! The bring-in journey's step, from the plan both libraries give and the device's decisions.
use super::launch::{Decisions, PairChoice, Trigger};
use serde::{Deserialize, Serialize};

/// Where the kept library's permission for this device to add records stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ImportRequestState {
    /// Signed and waiting for its safety period.
    Pending,
    /// Needs the owner's signature.
    NeedsOwner,
    /// The last signature is being added.
    Finishing,
    /// It ended before it was used.
    Ended,
}

/// The permission request the kept library's history holds for this device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportRequest {
    /// Where it stands.
    pub state: ImportRequestState,
    /// When a pending request's safety period ends.
    pub due_ms: Option<u64>,
}

/// What a preview of both libraries found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PlanFacts {
    /// Records of the earlier library already in the kept one.
    pub already_imported: u64,
    /// Every record of the earlier library is in the kept one.
    pub everything_in: bool,
    /// This device may add the records now.
    pub can_bring_in: bool,
    /// The permission request, when there is one.
    pub import_request: Option<ImportRequest>,
}

impl PlanFacts {
    /// What a bring-in plan (`bring_in_plan`, as JSON) says. `needs_catalog`: the kept library doesn't
    /// declare a collection the earlier one holds items of, so not everything can be in it yet.
    pub fn of_plan(plan: &serde_json::Value, needs_catalog: bool) -> PlanFacts {
        let count = |field: &str| plan[field].as_u64().unwrap_or(0);
        let none = |field: &str| plan[field].as_array().is_none_or(Vec::is_empty);
        let total: u64 = plan["operations"]
            .as_object()
            .into_iter()
            .flat_map(|spaces| spaces.values())
            .filter_map(|kinds| kinds.as_object())
            .flat_map(|kinds| kinds.values())
            .filter_map(serde_json::Value::as_u64)
            .sum();
        let already_imported = count("alreadyImported");
        let open = none("blockers") && none("operationBlockers");
        PlanFacts {
            already_imported,
            everything_in: !needs_catalog && open && total <= already_imported,
            can_bring_in: plan["review"].is_string() && open && total > already_imported,
            import_request: None,
        }
    }
}

/// Who holds the keys of the kept library, from its history.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct JourneyFacts {
    /// This device's key is one of the kept library's.
    pub this_device_is_key: bool,
    /// A passkey stored on this device is one.
    pub passkey_is_key: bool,
    /// The names of the devices that hold its keys.
    pub key_devices: Vec<String>,
}

/// Who approves the bring-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum ApprovalRoute {
    /// This device, with its own key.
    ThisDevice,
    /// This device, with the library's passkey.
    Passkey,
    /// Another device that holds a key.
    #[serde(rename_all = "camelCase")]
    AnotherDevice {
        /// Its names.
        names: Vec<String>,
    },
}

/// The journey's step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum JourneyStep {
    /// Nothing chosen yet.
    Found,
    /// Not Now: the app stays on its earlier library.
    NotNow,
    /// Keep Them Separate.
    Separate,
    /// The kept library must allow this device to add the records.
    #[serde(rename_all = "camelCase")]
    Approval {
        /// Who approves.
        route: ApprovalRoute,
        /// The request ended unused; a new one is needed.
        expired: bool,
        /// The last signature is being added.
        finishing: bool,
    },
    /// Approved: the safety period runs until `due_ms`.
    #[serde(rename_all = "camelCase")]
    Waiting {
        /// Its end.
        due_ms: u64,
        /// The devices that finish it, when this device can't.
        finish_on: Vec<String>,
    },
    /// The records are being copied; resumes by itself.
    Bringing,
    /// The records are in the kept library and the app opens it.
    BroughtIn,
}

impl JourneyStep {
    /// When to look at the journey again. None: only the person moves it.
    pub fn next_check(&self) -> Option<Trigger> {
        match self {
            JourneyStep::Waiting { due_ms, .. } => Some(Trigger::AtOrNetwork { at_ms: *due_ms }),
            JourneyStep::Approval { .. } | JourneyStep::Bringing => {
                Some(Trigger::HomeEventOrForeground)
            }
            JourneyStep::Found
            | JourneyStep::NotNow
            | JourneyStep::Separate
            | JourneyStep::BroughtIn => None,
        }
    }
}

/// The step, from the device's decisions in the library, the plan and who holds the keys.
pub fn journey_step(
    decisions: &Decisions,
    plan: &PlanFacts,
    keys: &JourneyFacts,
    now_ms: u64,
) -> JourneyStep {
    if decisions.brought_in {
        return JourneyStep::BroughtIn;
    }
    if decisions.bringing {
        return JourneyStep::Bringing;
    }
    match decisions.choice {
        None => return JourneyStep::Found,
        Some(PairChoice::NotNow) => return JourneyStep::NotNow,
        Some(PairChoice::Separate) => return JourneyStep::Separate,
        Some(PairChoice::BringIn) => {}
    }
    // Everything the earlier library holds is already in the kept one: done, whatever became of
    // the permission it used.
    if plan.already_imported > 0 && plan.everything_in {
        return JourneyStep::BroughtIn;
    }
    if plan.can_bring_in {
        return JourneyStep::Bringing;
    }
    let route = if keys.this_device_is_key {
        ApprovalRoute::ThisDevice
    } else if keys.passkey_is_key {
        ApprovalRoute::Passkey
    } else {
        ApprovalRoute::AnotherDevice {
            names: keys.key_devices.clone(),
        }
    };
    let approval = |expired: bool, finishing: bool| JourneyStep::Approval {
        route: route.clone(),
        expired,
        finishing,
    };
    match &plan.import_request {
        Some(ImportRequest {
            state: ImportRequestState::Pending,
            due_ms: Some(due),
        }) if *due > now_ms => {
            let finish_on = if keys.this_device_is_key || keys.passkey_is_key {
                Vec::new()
            } else {
                keys.key_devices.clone()
            };
            JourneyStep::Waiting {
                due_ms: *due,
                finish_on,
            }
        }
        Some(ImportRequest {
            state: ImportRequestState::Ended,
            ..
        }) => approval(true, false),
        Some(ImportRequest {
            state: ImportRequestState::Finishing,
            ..
        }) => approval(false, true),
        _ => approval(false, false),
    }
}
