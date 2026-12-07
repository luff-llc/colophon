//! `colophon lookup`: find a book's edition and cover in outside catalogues
//! (`colophon_books_lookup`, the same copy the apps call).
//!
//! - `lookup books --title T [--author A] [--isbn I]`: the ranked editions, each with its covers,
//!   the source's IDs and how sure the match is. Needs no library.
//! - `lookup covers [--dry-run] [--check] [--limit N]`: for books with no cover, fill blank
//!   cover, ISBN, catalogue key, year and pages from a `sure` or `likely` match, as this
//!   directory's device member; never replaces a value. `--check` also lists covers already
//!   filled whose edition is no longer a sure or likely match (it rewrites none). The report
//!   lists every write, so each can be undone with `editBook`.
//!
//! Only a book's title, author and ISBN are sent. Google Books is asked only when
//! `COLOPHON_GOOGLE_BOOKS_KEY` is set, and WeRead only when `COLOPHON_WEREAD_SEARCH` names the
//! person's own search; both are read from the environment, never stored.
use crate::commands::Reply;
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use crate::import::CliHost;
use crate::transport::HttpRequest;
use colophon_books_lookup::{self as lookup, Fetch, FillOptions, Query, Sources};
use colophon_core::v05::engine::exchange::Method;
use serde_json::{json, Value};

/// The environment variable holding a Google Books API key.
pub const GOOGLE_KEY: &str = "COLOPHON_GOOGLE_BOOKS_KEY";
/// The environment variable naming the person's own WeRead search: an https URL with `{q}`
/// for the keyword (their skill or proxy, which holds their key).
pub const WEREAD_SEARCH: &str = "COLOPHON_WEREAD_SEARCH";

struct EnvFetch<'a>(&'a mut Env);

impl Fetch for EnvFetch<'_> {
    fn get(&mut self, url: &str) -> Result<(u16, Vec<u8>), String> {
        let req = HttpRequest {
            method: Method::Get,
            url: url.to_string(),
            headers: vec![("Accept".into(), "application/json".into())],
            body: Vec::new(),
        };
        // The key is in the URL's query; the error names the host only.
        self.0
            .transport
            .send(&req)
            .map(|r| (r.status, r.body))
            .map_err(|_| format!("{} was not reached", crate::transport::host_of(url)))
    }
}

fn sources() -> Sources {
    Sources {
        google_key: std::env::var(GOOGLE_KEY)
            .ok()
            .filter(|k| !k.trim().is_empty()),
        weread_search: std::env::var(WEREAD_SEARCH)
            .ok()
            .filter(|k| !k.trim().is_empty()),
        ..Sources::default()
    }
}

/// Whether `rest` is `lookup books`, which needs no library.
pub fn needs_library(rest: &[String]) -> bool {
    rest.first().map(String::as_str) != Some("books")
}

/// `lookup books ...`.
pub fn books(env: &mut Env, rest: &[String]) -> CliResult<Reply> {
    let mut q = Query::default();
    let mut it = rest.iter().skip(1);
    while let Some(a) = it.next() {
        let mut value = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| CliError::Usage(format!("{name} needs a value")))
        };
        match a.as_str() {
            "--title" => q.title = value("--title")?,
            "--author" => q.creator = value("--author")?,
            "--isbn" => {
                let raw = value("--isbn")?;
                q.isbn = Some(
                    lookup::isbn13(&raw)
                        .ok_or_else(|| CliError::Usage(format!("`{raw}` is not an ISBN")))?,
                );
            }
            other => {
                return Err(CliError::Usage(format!(
                    "lookup books: unknown option `{other}`"
                )))
            }
        }
    }
    if q.title.trim().is_empty() && q.isbn.is_none() {
        return Err(CliError::Usage(
            "lookup books --title <title> [--author <author>] [--isbn <isbn>]".into(),
        ));
    }
    let s = sources();
    let (editions, failures) = lookup::search(&mut EnvFetch(env), &q, &s);
    let mut text = String::new();
    for (i, e) in editions.iter().take(10).enumerate() {
        let j = e.to_json();
        text.push_str(&format!(
            "{}. [{}] {} / {} {} {} covers: {}\n",
            i + 1,
            e.confidence.name(),
            j["title"].as_str().unwrap_or(""),
            j["creator"].as_str().unwrap_or("?"),
            j["year"]
                .as_i64()
                .map(|y| y.to_string())
                .unwrap_or_default(),
            j["isbn"].as_str().unwrap_or(""),
            e.covers().len(),
        ));
    }
    if editions.is_empty() {
        text.push_str("No editions found.\n");
    }
    for f in &failures {
        text.push_str(&format!("not asked or failed: {f}\n"));
    }
    if s.google_key.is_none() {
        text.push_str(&format!(
            "Google Books skipped: set {GOOGLE_KEY} to ask it.\n"
        ));
    }
    Ok(Reply {
        value: json!({
            "ok": true,
            "sources": s.active().iter().map(|x| x.name()).collect::<Vec<_>>(),
            "editions": editions.iter().map(|e| e.to_json()).collect::<Vec<_>>(),
            "failures": failures,
        }),
        text: Some(text.trim_end().to_string()),
        exit: 0,
    })
}

/// `lookup covers ...` as this directory's member.
pub fn covers(env: &mut Env, mut session: Session, rest: &[String]) -> CliResult<Reply> {
    let mut options = FillOptions {
        sources: sources(),
        ..FillOptions::default()
    };
    let mut it = rest.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dry-run" => options.dry_run = true,
            "--check" => options.check_filled = true,
            "--limit" => {
                options.limit = it
                    .next()
                    .and_then(|n| n.parse().ok())
                    .ok_or_else(|| CliError::Usage("--limit needs a number".into()))?
            }
            other => {
                return Err(CliError::Usage(format!(
                    "lookup covers: unknown option `{other}`"
                )))
            }
        }
    }
    let mut host = CliHost {
        session: &mut session,
        last: None,
    };
    let mut report = match lookup::fill(&mut host, &mut EnvFetch(env), &options) {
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
    report["published"] = published;
    let len = |v: &Value| v.as_array().map_or(0, Vec::len);
    let text = format!(
        "{} books looked up ({}): {} {} covers, {} need a look, {} filled covers look doubtful, {} failures.{}",
        report["looked"],
        report["sources"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
        if options.dry_run { "would fill" } else { "filled" },
        len(&report["filled"]),
        len(&report["needsALook"]),
        len(&report["doubtful"]),
        len(&report["failures"]),
        if options.dry_run { " Nothing was written." } else { "" },
    );
    Ok(Reply {
        value: report,
        text: Some(text),
        exit: 0,
    })
}
