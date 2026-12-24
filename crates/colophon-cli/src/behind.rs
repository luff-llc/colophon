//! Who a change would leave behind, and a person's yes to it.
//!
//! The engine names every member that reads the library now and couldn't read what a change
//! writes, and won't finish such a change until its host says a person chose it. Here the
//! person sees that list before anything is signed: asked on a terminal (the answer is no
//! unless they say yes), told to repeat it with `--leave-behind` without one. What no person
//! asked for (upkeep, a device this computer makes by itself) is left out instead, and an MCP
//! server never goes ahead: nobody is there to choose.
use crate::error::{CliError, CliResult};
use crate::host::{Confirm, Preview};
use colophon_core::v05::readers::LeftBehind;
use serde_json::{json, Value};
use std::cell::RefCell;

/// What this command may do about a change that leaves someone behind. The default is to refuse.
#[derive(Default)]
struct Choice {
    /// A person said yes: `--leave-behind`, or an answer on the terminal.
    given: bool,
    /// How to ask them, on a terminal.
    ask: Option<Confirm>,
    /// Who a change of this command leaves behind (in a dry run, would).
    shown: Vec<LeftBehind>,
}

thread_local! {
    static CHOICE: RefCell<Choice> = RefCell::default();
}

/// While it lives, changes on this thread follow its choice; the earlier one comes back when it drops.
pub(crate) struct Consent(Choice);

impl Consent {
    /// A person's own command: `given` with `--leave-behind`, else asked with `ask`.
    pub(crate) fn begin(given: bool, ask: Option<Confirm>) -> Self {
        let choice = Choice { given, ask, shown: Vec::new() };
        Consent(CHOICE.with(|c| c.replace(choice)))
    }
    /// Nobody asked for what follows, so it never leaves anyone behind.
    pub(crate) fn never() -> Self {
        Self::begin(false, None)
    }
}

impl Drop for Consent {
    fn drop(&mut self) {
        CHOICE.with(|c| c.replace(std::mem::take(&mut self.0)));
    }
}

/// Go ahead with a change that leaves `left` behind? Yes at once when nobody is, or when a
/// person already said so in this command; a dry run only shows the list.
pub(crate) fn settle(left: &[LeftBehind]) -> CliResult<()> {
    if left.is_empty() {
        return Ok(());
    }
    if !Preview::active() {
        let (given, ask) = CHOICE.with(|c| {
            let c = c.borrow();
            (c.given, c.ask.clone())
        });
        if !given {
            let refused = |detail| Err(CliError::LeavesBehind { detail, left: left.to_vec() });
            let Some(ask) = ask else {
                return refused(format!(
                    "{}\nNothing changed. To go ahead anyway, run it again with --leave-behind.",
                    text(left)
                ));
            };
            let yes = (ask.borrow_mut())(&format!("{}\nGo ahead anyway? [y/N] ", text(left)));
            if !yes {
                return refused("Nothing changed.".into());
            }
        }
    }
    CHOICE.with(|c| {
        let mut c = c.borrow_mut();
        c.given |= !Preview::active();
        for l in left {
            if !c.shown.contains(l) {
                c.shown.push(l.clone());
            }
        }
    });
    Ok(())
}

/// Who this command's changes leave behind, for its answer.
pub(crate) fn shown() -> Vec<LeftBehind> {
    CHOICE.with(|c| c.borrow().shown.clone())
}

/// The list as a person reads it.
pub(crate) fn text(left: &[LeftBehind]) -> String {
    let mut out = String::from(
        "This change needs a newer version than these have. They stop following the library until they are updated:",
    );
    for l in left {
        out.push_str(&format!("\n  \"{}\" ({})", l.label, seen(&l.app, &l.version, l.last_ms)));
    }
    out
}

/// `Reader 1.2, last seen 16 Dec 2026, 14:05 UTC`.
fn seen(app: &str, version: &str, last_ms: Option<i64>) -> String {
    let app = match app_words(app, version) {
        Some(app) => app,
        None => "an app that doesn't say its version".into(),
    };
    match last_ms {
        Some(at) => format!("{app}, last seen {}", crate::words::when(at)),
        None => format!("{app}, last seen not known"),
    }
}

/// An app's name and version, when it said them.
pub(crate) fn app_words(app: &str, version: &str) -> Option<String> {
    (!app.is_empty()).then(|| format!("{app} {version}").trim_end().to_owned())
}

/// The list as data.
pub(crate) fn rows(left: &[LeftBehind]) -> Value {
    left.iter()
        .map(|l| {
            json!({"id": l.id, "label": l.label, "app": l.app, "version": l.version,
                   "lastSeenAt": l.last_ms.map(colophon_core::v05::write::format_date)})
        })
        .collect()
}
