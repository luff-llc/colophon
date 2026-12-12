//! `colophon import books FILE|FOLDER [--dry-run]`: bring a reading history into `reading.books`.
//!
//! A thin caller: reading is `colophon_books::exports` (Booklist CSV or JSON,
//! Goodreads, StoryGraph, a saved Amazon wish list or cart, a Douban page, HTML or
//! `.webarchive`; a folder is an unzipped Amazon data download, read for its Kindle files), and writing
//! is `exports::apply`, the same copy the apps use: never duplicate, never overwrite, removed
//! books stay removed. A checkpoint retires only this import's finished request IDs.
//!
//! `--dry-run` reads the library and prints the same report without writing.
use crate::commands::Reply;
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use colophon_books::exports::{self, Host, HostError, Options};
use colophon_core::domain::Effect;
use colophon_core::v05::account::{CallResult, MAX_LEDGER_ENTRIES};
use serde_json::{json, Value};
use std::collections::HashSet;

/// `exports::Host` over this directory's session; keeps the last CLI error so a failure the
/// import can't go on from is reported as the CLI would report it.
pub(crate) struct CliHost<'a> {
    session: &'a mut Session,
    last: Option<CliError>,
    writable: HashSet<String>,
    before_import: Option<HashSet<String>>,
    ledger_full: bool,
}

impl<'a> CliHost<'a> {
    pub(crate) fn new(session: &'a mut Session) -> Self {
        // Both batch commands read through this locked session and publish only
        // after the batch. Neither command can handle a proposal as a write.
        let writable = session
            .tools()
            .into_iter()
            .filter(|t| t.effect == Some(Effect::Write))
            .map(|t| t.name)
            .collect();
        Self {
            session,
            writable,
            last: None,
            before_import: None,
            ledger_full: false,
        }
    }

    /// A local write survives a failed publication. Both book commands report
    /// that distinction, and neither publishes a preview or an unchanged batch.
    pub(crate) fn finish(
        self,
        env: &mut Env,
        result: Result<Value, HostError>,
    ) -> CliResult<Value> {
        let mut report = result.map_err(|e| {
            self.last
                .unwrap_or_else(|| CliError::Usage(format!("{}: {}", e.reason, e.detail)))
        })?;
        report["published"] = if report["wrote"] == true {
            match self.session.sync_active(env) {
                Ok(_) => json!(true),
                Err(e) => {
                    env.say(&format!(
                        "written on this machine, not yet published: {}",
                        e.detail()
                    ));
                    json!(false)
                }
            }
        } else {
            Value::Null
        };
        Ok(report)
    }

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
        if let Some(id) = request {
            if !self.writable.contains(tool) {
                return Err(self.keep(CliError::refused(
                    "outOfScope",
                    "this operation requires write access",
                )));
            }
            let ledger = &self.session.state.ledger;
            if ledger.len() == MAX_LEDGER_ENTRIES
                && !ledger.iter().any(|entry| entry.request_id == id)
            {
                if !self.ledger_full {
                    self.checkpoint()?;
                }
                if self.ledger_full {
                    return Err(self.keep(CliError::refused(
                        "unavailable",
                        "the ledger is full. Sync unfinished requests or wait for receipts to expire",
                    )));
                }
            }
        }
        match self.session.call(tool, input, request, None) {
            Ok(r) => {
                if request.is_some() {
                    self.ledger_full = false;
                }
                Ok(r)
            }
            Err(e) => Err(self.keep(e)),
        }
    }
    fn checkpoint(&mut self) -> Result<(), HostError> {
        if let Some(prior) = &self.before_import {
            self.session
                .engine
                .prune_tool_receipts_where(|id, _| !prior.contains(id));
        }
        self.session.persist().map_err(|e| self.keep(e))?;
        self.ledger_full = self.session.state.ledger.len() == MAX_LEDGER_ENTRIES;
        Ok(())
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
    let parsed = if std::path::Path::new(&path).is_dir() {
        // An unzipped Amazon data download: every CSV and JSON file under it.
        let mut files = Vec::new();
        collect(std::path::Path::new(&path), &mut files)?;
        exports::parse_files(&files)
    } else {
        exports::parse(&std::fs::read(&path)?)
    }
    .map_err(CliError::Usage)?;
    // The member lock excludes other callers. Even an ID starting with "import:"
    // can belong to a CLI or MCP request made before we took the lock.
    let prior = session
        .state
        .ledger
        .iter()
        .map(|e| e.request_id.clone())
        .collect();
    let mut host = CliHost::new(&mut session);
    host.before_import = Some(prior);
    let options = Options {
        dry_run,
        ..Options::default()
    };
    let result = exports::apply(&mut host, &parsed, &options);
    let mut report = host.finish(env, result)?;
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

/// Every `.csv` and `.json` file under `dir`, with its path relative to `dir`'s parent.
fn collect(dir: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) -> CliResult<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect(&path, out)?;
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("csv") || e.eq_ignore_ascii_case("json"))
        {
            out.push((path.to_string_lossy().into_owned(), std::fs::read(&path)?));
        }
    }
    Ok(())
}
