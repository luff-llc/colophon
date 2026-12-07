//! `colophon import books FILE [--dry-run]`: bring a reading history into `reading.books`.
//!
//! A thin caller: reading the file is `colophon_core::domains::books::exports::parse` (Booklist
//! CSV or JSON, Goodreads, a saved Amazon wish list or cart, HTML or `.webarchive`), and writing
//! is `exports::apply`, the same copy the apps use: never duplicate, never overwrite, removed
//! books stay removed, request IDs make retries harmless, a full request ledger is pruned and
//! the write retried once. It runs as this directory's device member.
//!
//! `--dry-run` reads the library and prints the same report without writing.
use crate::commands::Reply;
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use colophon_core::domains::books::exports::{self, Host, HostError, Options};
use colophon_core::v05::account::CallResult;
use serde_json::{json, Value};

/// `exports::Host` over this directory's session; keeps the last CLI error so a failure the
/// import can't go on from is reported as the CLI would report it.
pub(crate) struct CliHost<'a> {
    pub(crate) session: &'a mut Session,
    pub(crate) last: Option<CliError>,
}

impl CliHost<'_> {
    fn keep(&mut self, e: CliError) -> HostError {
        let out = HostError {
            reason: e.reason().to_string(),
            detail: e.detail().to_string(),
        };
        self.last = Some(e);
        out
    }
}

impl Host for CliHost<'_> {
    fn call(
        &mut self,
        tool: &str,
        input: Value,
        request: Option<&str>,
    ) -> Result<CallResult, HostError> {
        match self.session.call(tool, input, request) {
            Ok(r) => Ok(r),
            Err(e) => Err(self.keep(e)),
        }
    }
    fn prune_receipts(&mut self) -> Result<(), HostError> {
        let now = self.session.engine.account().now_ms();
        self.session
            .engine
            .prune_tool_receipts(now.saturating_add(1));
        self.session.persist().map_err(|e| self.keep(e))
    }
    fn checkpoint(&mut self) -> Result<(), HostError> {
        self.session.persist().map_err(|e| self.keep(e))
    }
}

/// Run `import books FILE [--dry-run]` as this directory's device member.
pub fn run(env: &mut Env, mut session: Session, rest: &[String]) -> CliResult<Reply> {
    let mut dry_run = false;
    let mut what = None;
    let mut path = None;
    for a in rest {
        match a.as_str() {
            "--dry-run" => dry_run = true,
            s if s.starts_with("--") => {
                return Err(CliError::Usage(format!("unknown option `{s}`")))
            }
            s if what.is_none() => what = Some(s.to_string()),
            s if path.is_none() => path = Some(s.to_string()),
            s => return Err(CliError::Usage(format!("unexpected `{s}`"))),
        }
    }
    match what.as_deref() {
        Some("books") | Some("saved") => {}
        Some(other) => {
            return Err(CliError::Usage(format!(
                "`import {other}` isn't supported: use `import books FILE` or `import saved FILE`"
            )))
        }
        None => {
            return Err(CliError::Usage(
                "usage: import books|saved FILE [--dry-run]".into(),
            ))
        }
    }
    let path = path.ok_or_else(|| CliError::Usage("name the export file".into()))?;
    if what.as_deref() == Some("saved") {
        return crate::saved::run(env, &mut session, &path, dry_run);
    }
    let parsed = exports::parse(&std::fs::read(&path)?).map_err(CliError::Usage)?;
    let mut host = CliHost {
        session: &mut session,
        last: None,
    };
    let options = Options {
        dry_run,
        ..Options::default()
    };
    let mut report = match exports::apply(&mut host, &parsed, &options) {
        Ok(r) => r,
        Err(e) => {
            return Err(host
                .last
                .take()
                .unwrap_or(CliError::Usage(format!("{}: {}", e.reason, e.detail))))
        }
    };
    let mut published = Value::Null;
    if report["wrote"] == true {
        published = match session.sync(env) {
            Ok(_) => json!(true),
            Err(e) => {
                env.say(&format!(
                    "written on this machine, not yet published: {}",
                    e.detail()
                ));
                json!(false)
            }
        };
    }
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let len = |v: &Value| v.as_array().map_or(0, Vec::len);
    let word = if dry_run { "would add" } else { "added" };
    let text = format!(
        "{} rows read ({}): {word} {} books, {} already here, {} already here under another source, {} removed and left removed; plans {} set, {} left as edited; holdings {} set, {} kept; notes {} added, {} already here. {} finishes known only to the year or month. {} rows need a look, {} titles appear more than once, {} added books share a title with one already here, {} refused.{}",
        n(&report["source"]["rows"]), report["source"]["format"].as_str().unwrap_or(""),
        n(&report["books"]["added"]), n(&report["books"]["unchanged"]), n(&report["books"]["matched"]),
        n(&report["books"]["removedLeftAlone"]), n(&report["plans"]["set"]), n(&report["plans"]["leftAsEdited"]),
        n(&report["holdings"]["set"]), n(&report["holdings"]["kept"]), n(&report["notes"]["added"]),
        n(&report["notes"]["unchanged"]), n(&report["books"]["yearOrMonthOnlyFinishes"]),
        len(&report["issues"]), len(&report["duplicates"]), len(&report["sameTitleAdded"]),
        len(&report["refusals"]),
        if dry_run { " Nothing was written." } else { "" }
    );
    let exit = if report["ok"] == true { 0 } else { 1 };
    report["file"] = json!(path);
    report["published"] = published;
    if let Some(o) = report.as_object_mut() {
        o.remove("wrote");
        o.remove("outcomes");
    }
    Ok(Reply {
        value: report,
        text: Some(text),
        exit,
    })
}
