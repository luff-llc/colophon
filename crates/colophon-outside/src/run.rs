//! A run that waits for the person's yes, and what their answer makes of it.
//!
//! The person says yes to one digest over everything that is about to happen: who asked, what they gave, and the
//! address it goes to. The keeper takes the same digest of what it is about to do, so nothing can change in between.
use serde_json::Value;
use sha2::{Digest, Sha256};

/// How long a run waits for an answer, in seconds.
pub const WAITS: i64 = 24 * 3_600;

/// The digest of what a run does (`asked`), from its record: SHA-256, in hex, over a first line `colophon/outside/run/1`
/// and the fields `id`, `agent`, `connection`, `action`, `to` and `input`, each on a line of its own. `input` is the
/// JSON text as it was judged, so no reader spells it differently.
pub fn asked(run: &Value) -> String {
    let mut text = String::from("colophon/outside/run/1");
    for field in ["id", "agent", "connection", "action", "to", "input"] {
        text.push('\n');
        text.push_str(run[field].as_str().unwrap_or_default());
    }
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// What to do with a run that waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Nothing yet.
    Wait,
    /// Do it, once.
    Go,
    /// The person said no.
    Declined,
    /// Nobody answered in time. A yes that comes later does nothing.
    Expired,
    /// The yes is to something else.
    Changed,
}

impl Next {
    /// In a word.
    pub fn word(self) -> &'static str {
        match self {
            Next::Wait => "wait",
            Next::Go => "go",
            Next::Declined => "declined",
            Next::Expired => "expired",
            Next::Changed => "changed",
        }
    }
}

/// What a waiting run's record, the person's `answer` record (or none) and the time, as a record has it, come to.
pub fn next(run: &Value, answer: Option<&Value>, now: &str) -> Next {
    if answer.is_some_and(|a| a["yes"] == false) {
        return Next::Declined;
    }
    // Dates of one spelling sort as text; one that can't be read is over.
    if run["until"].as_str().is_none_or(|u| u.len() != now.len() || u <= now) {
        return Next::Expired;
    }
    let Some(answer) = answer else { return Next::Wait };
    let digest = asked(run);
    if answer["yes"] != true || answer["id"] != run["id"] || run["asked"] != digest.as_str() || answer["asked"] != digest.as_str() {
        return Next::Changed;
    }
    Next::Go
}
