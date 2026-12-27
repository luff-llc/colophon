//! Who a change would leave behind, and a person's yes to it.
//!
//! The engine names every member that reads the library now and couldn't read what a change
//! writes, and won't finish such a change until its host says a person chose it. Here the
//! person sees that list before anything is signed: asked on a terminal (the answer is no
//! unless they say yes), told to repeat it with `--leave-behind` without one. What no person
//! asked for (upkeep, a device this computer makes by itself) is left out instead, and an MCP
//! server never goes ahead: nobody is there to choose.
use crate::error::{CliError, CliResult};
use crate::host::Confirm;
use colophon_core::v05::account::HomeInfo;
use colophon_core::v05::readers::{LeftBehind, Row};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::time::{Duration, Instant};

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

/// How long the question may stay open: a home takes no change made more than five minutes ago.
const ANSWER: Duration = Duration::from_secs(4 * 60);

/// Go ahead with a change that leaves `left` behind? Yes at once when nobody is, or when a
/// person already said so in this command.
pub(crate) fn settle(left: &[LeftBehind]) -> CliResult<()> {
    if left.is_empty() || agreed(left) {
        return Ok(());
    }
    let refused = |detail| Err(CliError::LeavesBehind { detail, left: left.to_vec() });
    let Some(ask) = CHOICE.with(|c| c.borrow().ask.clone()) else {
        return refused(format!(
            "{}\nNothing changed. To go ahead anyway, run it again with --leave-behind.",
            text(left)
        ));
    };
    let asked = Instant::now();
    if !(ask.borrow_mut())(&format!("{}\nGo ahead anyway? [y/N] ", text(left))) {
        return refused("Nothing changed.".into());
    }
    if asked.elapsed() > ANSWER {
        return refused(
            "Nothing changed: the answer came more than four minutes after the question. Run the command again.".into(),
        );
    }
    CHOICE.with(|c| c.borrow_mut().given = true);
    show(left);
    Ok(())
}

/// Whether a person already said in this command that a change may leave someone behind. If so,
/// `left` is named in its answer.
pub(crate) fn agreed(left: &[LeftBehind]) -> bool {
    let given = !left.is_empty() && CHOICE.with(|c| c.borrow().given);
    if given {
        show(left);
    }
    given
}

/// Name `left` in this command's answer: a dry run shows whom the change would leave behind.
pub(crate) fn show(left: &[LeftBehind]) {
    CHOICE.with(|c| {
        let shown = &mut c.borrow_mut().shown;
        for l in left {
            if !shown.contains(l) {
                shown.push(l.clone());
            }
        }
    });
}

/// Who this command's changes leave behind, for its answer.
pub(crate) fn shown() -> Vec<LeftBehind> {
    CHOICE.with(|c| c.borrow().shown.clone())
}

/// The list as a person reads it.
pub(crate) fn text(left: &[LeftBehind]) -> String {
    // Named alone, for a change that only takes access away: no member holds such a change up.
    let homes: Vec<_> = left.iter().filter(|l| l.home).map(|l| format!("\n  \"{}\"", l.label)).collect();
    if !homes.is_empty() {
        return format!(
            "This only takes access away, so it needn't wait for a home. These homes have a version that takes neither \
             this change nor any after it, and may still answer whoever loses access, until they are updated:{}",
            homes.concat()
        );
    }
    let list = |follows: bool, words: &str| {
        let mut out = String::new();
        for l in left.iter().filter(|l| l.follows == follows) {
            out.push_str(&format!("\n  \"{}\" ({})", l.label, seen(&l.app, &l.version, l.last_ms)));
        }
        (!out.is_empty()).then(|| format!("{words}{out}"))
    };
    let stop = "This change needs a newer version than these have. They stop following the library until they are updated:";
    let miss = "These have a version that won't show what this change writes until they are updated. They get everything else:";
    [list(false, stop), list(true, miss)].into_iter().flatten().collect::<Vec<_>>().join("\n")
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
            let mut row = json!({"id": l.id, "label": l.label, "app": l.app, "version": l.version, "follows": l.follows,
                                 "lastSeenAt": l.last_ms.map(colophon_core::v05::write::format_date)});
            if l.home {
                row["home"] = json!(true);
            }
            row
        })
        .collect()
}

/// Refuse a change that a home of the library can't read: `behind` has each.
pub(crate) fn homes_read(behind: &[HomeInfo]) -> CliResult<()> {
    match behind.first() {
        Some(home) => Err(home_needs_update(home.endpoints.first().unwrap_or(&home.label))),
        None => Ok(()),
    }
}

/// A home, named by its address, that can't read what a change or a whole library asks of it. No
/// choice passes this: it would take nothing that comes after. A change that only takes access away
/// names the home in the list instead, and a person may go ahead.
pub(crate) fn home_needs_update(home: &str) -> CliError {
    CliError::refused(
        "homeNeedsUpdate",
        &format!(
            "This home needs an update first: {home}. Its version can't keep this library yet. Nothing changed. \
             Update the home, then run this again."
        ),
    )
}

/// What to say, before someone lets an app in, when it may be too old to open the library, which
/// asks for `need`. `reads` is what the app said it reads: none when its request couldn't say.
pub(crate) fn newcomer_words(need: u32, reads: Option<u32>) -> Option<&'static str> {
    match reads {
        _ if need == 0 => None,
        Some(reads) if reads >= need => None,
        Some(_) => Some("The app that asks is too old: it won't open this library until it is updated."),
        None => Some("Make sure the app that asks is up to date: an older version can't open this library."),
    }
}

/// What to say before the member `id` stops reading a part of the library. Apps from before
/// versions were said (reading level 3 came with the first that did) close the whole library then.
pub(crate) fn narrowed_words(rows: &[Row], id: &str) -> Option<&'static str> {
    let signer = format!("member:{id}");
    let mut mine = rows.iter().filter(|r| r.signer == signer).peekable();
    let old = mine.peek().is_none() || mine.any(|r| r.reads < 3);
    old.then_some(
        "An older app there may close the whole library, not only that. Updating it, or giving the access back, \
         opens the library again.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_old_app_is_named_and_an_unknown_one_gets_a_calm_line() {
        assert_eq!(newcomer_words(0, Some(0)), None);
        assert_eq!(newcomer_words(0, None), None);
        assert_eq!(newcomer_words(3, Some(3)), None);
        assert!(newcomer_words(3, Some(2)).is_some_and(|w| w.contains("too old")));
        // What a build from before addresses could have a port says, and a 1.0 library or one with such a home asks.
        assert!(newcomer_words(colophon_core::v05::readers::V1_ASKS, Some(6)).is_some_and(|w| w.contains("too old")));
        assert!(newcomer_words(3, None).is_some_and(|w| w.contains("up to date")));
    }

    #[test]
    fn narrowing_warns_only_about_an_app_that_may_be_old() {
        let row = |reads| Row {
            signer: "member:a".into(),
            app: String::new(),
            version: String::new(),
            reads,
            seq: 1,
            at: 0,
            behind_since: None,
        };
        assert!(narrowed_words(&[], "a").is_some());
        assert!(narrowed_words(&[row(3), row(0)], "a").is_some());
        assert_eq!(narrowed_words(&[row(3)], "a"), None);
    }
}
