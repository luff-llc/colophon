//! `colophon import books FILE [--dry-run]`: bring a reading history into `reading.books`.
//!
//! Reads a Booklist CSV export (`index,Title,Author,Format,Status,Ownership,Added date,Started
//! date,Finished date,Archived`), the JSON shape the JavaScript CLI took (`items` and `notes`), a
//! Goodreads library export or a saved Amazon wish-list page (`sources`).
//! It runs as this directory's device member, so it needs a library made with `create` here.
//!
//! The rules, from what a history is worth to its owner:
//!
//! - **Never duplicate, never overwrite.** Each book's ID comes from the source (`booklist:<index>`
//!   or the JSON `id`). A book already in the library is left as it is; its plan is set only if
//!   nobody has changed it since the import added it (an interrupted run), and its holding only
//!   if it has none. Writes carry request IDs, so a retried write returns the first one.
//! - **Nothing invented.** "Read in 2019" with no finish date is finished in `2019`, never on
//!   January 1. A date that can't be read is reported and left out, not guessed.
//! - **Ownership is not a plan.** Status becomes the plan; Ownership and Format become the holding.
//! - **Nothing dropped silently.** Every source column except title and author is kept in the
//!   book's `source` extension, and every row that needed a decision is in the report: unknown
//!   values, unreadable dates, reading-list rows that aren't books, rows without a source key,
//!   and titles that appear on several rows (kept apart: rereads and editions stay separate).
//!
//! `--dry-run` reads the library and prints the same report without writing.
use crate::commands::Reply;
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use colophon_core::v05::account::CallResult;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

mod sources;

const BOOKS: &str = "reading.books";

/// One book as the source has it, already mapped.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceBook {
    /// 1-based data row (CSV) or item index (JSON).
    pub row: usize,
    /// The book's ID in the library, from the source key.
    pub id: String,
    pub title: String,
    pub creator: String,
    /// A checked ISBN-10 or ISBN-13, when the source has one.
    pub isbn: Option<String>,
    /// The plan to write, if the source says more than "unplanned".
    pub plan: Option<Plan>,
    /// The holding to write, if the source says who has the book.
    pub holding: Option<Holding>,
    /// Every other source field, as given.
    pub source: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub status: &'static str,
    pub started: Option<String>,
    pub finished: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Holding {
    pub ownership: &'static str,
    pub format: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SourceNote {
    pub row: usize,
    pub id: String,
    pub book: String,
    pub text: String,
    pub quote: Option<String>,
    pub location: Option<String>,
    pub source: Value,
}

/// A row or value that needed a decision.
#[derive(Debug, Clone, PartialEq)]
pub struct Issue {
    pub row: usize,
    pub id: Option<String>,
    pub field: &'static str,
    pub value: String,
    pub reason: &'static str,
}

impl Issue {
    fn json(&self) -> Value {
        json!({"row": self.row, "id": self.id, "field": self.field, "value": self.value, "reason": self.reason})
    }
}

/// A source read and mapped, before the library is looked at.
#[derive(Debug, Default)]
pub struct Parsed {
    pub format: &'static str,
    pub rows: usize,
    pub books: Vec<SourceBook>,
    pub notes: Vec<SourceNote>,
    pub issues: Vec<Issue>,
}

impl Parsed {
    /// Titles (with author) on more than one row: kept as separate books, listed for review.
    pub fn duplicates(&self) -> Vec<Value> {
        let mut by: BTreeMap<(String, String), Vec<&SourceBook>> = BTreeMap::new();
        for b in &self.books {
            let key = (fold(&b.title), fold(&b.creator));
            by.entry(key).or_default().push(b);
        }
        by.into_values()
            .filter(|v| v.len() > 1)
            .map(|v| {
                json!({"title": v[0].title, "creator": v[0].creator,
                    "rows": v.iter().map(|b| json!({"row": b.row, "id": b.id,
                        "status": b.plan.as_ref().map_or("unplanned", |p| p.status),
                        "finished": b.plan.as_ref().and_then(|p| p.finished.clone())})).collect::<Vec<_>>()})
            })
            .collect()
    }
}

fn fold(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Read `bytes` as a Booklist CSV or the JSON export shape.
pub fn parse(bytes: &[u8]) -> CliResult<Parsed> {
    if bytes.starts_with(b"bplist00") {
        // A Safari web archive: the saved page's bytes are inside as they are.
        let text = String::from_utf8_lossy(bytes);
        if sources::is_amazon_cart(&text) {
            return sources::parse_amazon_cart(&text);
        }
        if sources::is_amazon_list(&text) {
            return sources::parse_amazon_list(&text);
        }
        return Err(CliError::Usage(
            "this web archive holds no Amazon list or cart".into(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CliError::Usage("the export is not UTF-8 text".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if sources::is_amazon_cart(text) {
        return sources::parse_amazon_cart(text);
    }
    if sources::is_amazon_list(text) {
        return sources::parse_amazon_list(text);
    }
    if text.trim_start().starts_with('{') {
        let value: Value = serde_json::from_str(text)
            .map_err(|_| CliError::Usage("could not read the export as JSON".into()))?;
        parse_json(&value)
    } else {
        parse_csv(text)
    }
}

/// RFC 4180 records: quoted fields may hold commas, doubled quotes and line breaks.
pub fn csv_records(text: &str) -> CliResult<Vec<Vec<String>>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        any = true;
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => quoted = false,
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => quoted = true,
            ',' => record.push(std::mem::take(&mut field)),
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
                any = false;
            }
            _ => field.push(c),
        }
    }
    if quoted {
        return Err(CliError::Usage("the CSV ends inside a quoted field".into()));
    }
    if any {
        record.push(field);
        records.push(record);
    }
    records.retain(|r| !(r.len() == 1 && r[0].trim().is_empty()));
    Ok(records)
}

fn parse_csv(text: &str) -> CliResult<Parsed> {
    let records = csv_records(text)?;
    let Some((header, rows)) = records.split_first() else {
        return Err(CliError::Usage("the CSV is empty".into()));
    };
    if sources::is_goodreads(header) {
        return sources::parse_goodreads(header, rows);
    }
    let names: Vec<String> = header.iter().map(|h| fold(h)).collect();
    let col = |name: &str| names.iter().position(|n| n == name);
    let title_at =
        col("title").ok_or_else(|| CliError::Usage("the CSV has no Title column".into()))?;
    let index_at = col("index");
    let mut out = Parsed {
        format: "booklist-csv",
        rows: rows.len(),
        ..Parsed::default()
    };
    let mut seen = HashSet::new();
    for (i, r) in rows.iter().enumerate() {
        let row = i + 1;
        let get = |name: &str| {
            col(name)
                .and_then(|c| r.get(c))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let key = index_at
            .and_then(|c| r.get(c))
            .map(|s| s.trim())
            .unwrap_or("");
        if key.is_empty() {
            out.issues.push(Issue {
                row,
                id: None,
                field: "index",
                value: String::new(),
                reason: "noSourceKey",
            });
            continue;
        }
        let id = format!("booklist:{key}");
        if !seen.insert(id.clone()) {
            out.issues.push(Issue {
                row,
                id: Some(id),
                field: "index",
                value: key.into(),
                reason: "repeatedSourceKey",
            });
            continue;
        }
        let mut source = Map::new();
        for (c, name) in header.iter().enumerate() {
            if c != title_at && Some(c) != col("author") {
                let v = r.get(c).map(String::as_str).unwrap_or("");
                source.insert(name.trim().to_string(), json!(v));
            }
        }
        source.insert("importSource".into(), json!("booklist-csv"));
        let fields = Fields {
            row,
            id,
            title: r
                .get(title_at)
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
            creator: get("author"),
            status: get("status"),
            ownership: get("ownership"),
            format: get("format"),
            started: get("started date"),
            finished: get("finished date"),
            isbn: None,
            source: Value::Object(source),
        };
        map_book(fields, &mut out);
    }
    Ok(out)
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn parse_json(value: &Value) -> CliResult<Parsed> {
    let (Some(items), notes) = (value["items"].as_array(), value["notes"].as_array()) else {
        return Err(CliError::Usage(
            "expected an object with an items array".into(),
        ));
    };
    let mut out = Parsed {
        format: "json",
        rows: items.len(),
        ..Parsed::default()
    };
    let mut seen = HashSet::new();
    for (i, item) in items.iter().enumerate() {
        let row = i + 1;
        let id = text(&item["id"]);
        if id.is_empty() || !seen.insert(id.clone()) {
            out.issues.push(Issue {
                row,
                id: (!id.is_empty()).then_some(id),
                field: "id",
                value: String::new(),
                reason: if text(&item["id"]).is_empty() {
                    "noSourceKey"
                } else {
                    "repeatedSourceKey"
                },
            });
            continue;
        }
        let mut source = item.as_object().cloned().unwrap_or_default();
        for k in ["id", "title", "author"] {
            source.remove(k);
        }
        let fields = Fields {
            row,
            id,
            title: text(&item["title"]),
            creator: text(&item["author"]),
            status: text(&item["status"]),
            ownership: text(&item["ownership"]),
            format: text(&item["format"]),
            started: text(&item["started_date"]),
            finished: text(&item["finished_date"]),
            isbn: sources::isbn(&text(&item["isbn"])),
            source: Value::Object(source),
        };
        map_book(fields, &mut out);
    }
    for (i, n) in notes.into_iter().flatten().enumerate() {
        let row = i + 1;
        let id = text(&n["id"]);
        let book = [&n["item_id"], &n["book_id"], &n["reading_item_id"]]
            .into_iter()
            .map(text)
            .find(|s| !s.is_empty())
            .unwrap_or_default();
        let body = [&n["content"], &n["text"], &n["body"]]
            .into_iter()
            .map(|v| v.as_str().map(str::to_string))
            .find(Option::is_some)
            .flatten();
        let quote = n["quote"].as_str().map(str::to_string);
        if id.is_empty() || book.is_empty() || (body.is_none() && quote.is_none()) {
            out.issues.push(Issue {
                row,
                id: (!id.is_empty()).then_some(id),
                field: "note",
                value: String::new(),
                reason: "incompleteNote",
            });
            continue;
        }
        let place = text(&n["location"]);
        let place = if place.is_empty() {
            text(&n["page"])
        } else {
            place
        };
        let mut source = n.as_object().cloned().unwrap_or_default();
        for k in [
            "id",
            "item_id",
            "book_id",
            "reading_item_id",
            "content",
            "text",
            "body",
            "quote",
            "location",
            "page",
        ] {
            source.remove(k);
        }
        out.notes.push(SourceNote {
            row,
            id,
            book,
            text: body.unwrap_or_default(),
            quote,
            location: (!place.is_empty()).then_some(place),
            source: Value::Object(source),
        });
    }
    Ok(out)
}

struct Fields {
    row: usize,
    id: String,
    title: String,
    creator: String,
    status: String,
    ownership: String,
    format: String,
    started: String,
    finished: String,
    isbn: Option<String>,
    source: Value,
}

fn map_book(f: Fields, out: &mut Parsed) {
    let issue = |field, value: &str, reason| Issue {
        row: f.row,
        id: Some(f.id.clone()),
        field,
        value: value.to_string(),
        reason,
    };
    if f.title.is_empty() {
        out.issues.push(issue("title", "", "noTitle"));
        return;
    }
    let mapped = match status(&f.status) {
        Status::Container => {
            out.issues
                .push(issue("status", &f.status, "readingListNotABook"));
            return;
        }
        Status::Unknown => {
            out.issues
                .push(issue("status", &f.status, "unknownStatusLeftUnplanned"));
            ("unplanned", None)
        }
        Status::Is(s, year) => (s, year),
    };
    let mut date = |field: &'static str, raw: &str| match reading_date(raw) {
        Ok(d) => d,
        Err(()) => {
            out.issues.push(issue(field, raw, "unreadableDateLeftOut"));
            None
        }
    };
    let started = date("started date", &f.started);
    let finished = date("finished date", &f.finished).or(mapped.1);
    let plan =
        (mapped.0 != "unplanned" || started.is_some() || finished.is_some()).then_some(Plan {
            status: mapped.0,
            started,
            finished,
        });
    let format = match format(&f.format) {
        Ok(v) => v,
        Err(()) => {
            out.issues
                .push(issue("format", &f.format, "unknownFormatKeptInSource"));
            None
        }
    };
    let holding = match ownership(&f.ownership) {
        Ok(Some(ownership)) => Some(Holding { ownership, format }),
        Ok(None) => {
            if format.is_some() {
                out.issues
                    .push(issue("ownership", "", "formatWithoutOwnershipKeptInSource"));
            }
            None
        }
        Err(()) => {
            out.issues.push(issue(
                "ownership",
                &f.ownership,
                "unknownOwnershipKeptInSource",
            ));
            None
        }
    };
    out.books.push(SourceBook {
        row: f.row,
        id: f.id,
        title: f.title,
        creator: f.creator,
        isbn: f.isbn,
        plan,
        holding,
        source: f.source,
    });
}

enum Status {
    Is(&'static str, Option<String>),
    Container,
    Unknown,
}

fn status(raw: &str) -> Status {
    let s = fold(raw);
    if let Some(year) = s
        .strip_prefix("read in ")
        .or_else(|| s.strip_prefix("read "))
        .or(Some(s.as_str()))
        .filter(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()) && *y != "0000")
    {
        return Status::Is("finished", Some(year.to_string()));
    }
    Status::Is(
        match s.as_str() {
            "" | "uncategorized" | "unplanned" | "on the shelf" => "unplanned",
            "at hand" | "wish list" | "wishlist" | "inbox" | "to read" | "want to read"
            | "wanttoread" => "wantToRead",
            "reading" | "currently reading" | "reading now" => "reading",
            "parking lot" | "paused" | "set aside" | "on hold" => "paused",
            "finished" | "read" | "done" | "completed" => "finished",
            "done enough" | "doneenough" => "doneEnough",
            "abandoned" | "stopped" | "dnf" | "did not finish" => "abandoned",
            "reading list" | "reading lists" => return Status::Container,
            _ => return Status::Unknown,
        },
        None,
    )
}

fn ownership(raw: &str) -> Result<Option<&'static str>, ()> {
    let s = fold(raw);
    Ok(Some(match s.as_str() {
        "" => return Ok(None),
        "owned" | "own" | "yes" | "bought" | "purchased" | "have" | "have it" => "owned",
        "borrowed" | "lent" | "loan" | "on loan" => "borrowed",
        "library" | "from the library" | "library loan" => "library",
        "service" | "subscription" | "kindle unlimited" | "weread" | "scribd" | "everand"
        | "audible plus" => "service",
        "none" | "no" | "not owned" | "don't own" | "dont own" | "wish" | "wish list" => "none",
        _ => return Err(()),
    }))
}

fn format(raw: &str) -> Result<Option<&'static str>, ()> {
    let s = fold(raw);
    Ok(Some(match s.as_str() {
        "" => return Ok(None),
        "print" | "physical" | "paper" | "paperback" | "hardcover" | "hardback" | "book"
        | "mass market" => "print",
        "ebook" | "e-book" | "kindle" | "epub" | "pdf" | "digital" | "apple books" | "weread" => {
            "ebook"
        }
        "audiobook" | "audio" | "audible" | "audio book" => "audiobook",
        _ => return Err(()),
    }))
}

/// `2019`, `2019-03`, `2019-03-14`, `2019/3/14`, `March 14, 2019`, `14 March 2019`, `March 2019`;
/// a time after the day is dropped. Empty is `None`; anything else is an error.
pub fn reading_date(raw: &str) -> Result<Option<String>, ()> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    let num = |t: &str| t.parse::<u32>().map_err(|_| ());
    let ymd = |y: u32, m: u32, d: Option<u32>| -> Result<Option<String>, ()> {
        if !(1..=9999).contains(&y) || !(1..=12).contains(&m) {
            return Err(());
        }
        match d {
            None => Ok(Some(format!("{y:04}-{m:02}"))),
            Some(d) if d >= 1 && d <= days_in(y, m) => Ok(Some(format!("{y:04}-{m:02}-{d:02}"))),
            Some(_) => Err(()),
        }
    };
    // Numeric: year first, `-` or `/`, optional time.
    let head = s.split(['T', ' ']).next().unwrap_or(s);
    let parts: Vec<&str> = head.split(['-', '/']).collect();
    if parts.iter().all(|p| digits(p)) && parts[0].len() == 4 {
        let y = num(parts[0])?;
        return match parts.len() {
            1 if y >= 1 => Ok(Some(format!("{y:04}"))),
            2 => ymd(y, num(parts[1])?, None),
            3 => ymd(y, num(parts[1])?, Some(num(parts[2])?)),
            _ => Err(()),
        };
    }
    // Words: `March 14, 2019`, `14 March 2019`, `Mar 2019`.
    let words: Vec<&str> = s
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|w| !w.is_empty())
        .collect();
    let month = |w: &str| {
        let w = w.trim_end_matches('.').to_lowercase();
        if w.len() < 3 {
            return None;
        }
        [
            "january",
            "february",
            "march",
            "april",
            "may",
            "june",
            "july",
            "august",
            "september",
            "october",
            "november",
            "december",
        ]
        .iter()
        .position(|m| m.starts_with(&w))
        .map(|i| i as u32 + 1)
    };
    match words.as_slice() {
        [m, d, y] if month(m).is_some() && digits(d) && digits(y) && y.len() == 4 => {
            ymd(num(y)?, month(m).ok_or(())?, Some(num(d)?))
        }
        [d, m, y] if month(m).is_some() && digits(d) && digits(y) && y.len() == 4 => {
            ymd(num(y)?, month(m).ok_or(())?, Some(num(d)?))
        }
        [m, y] if month(m).is_some() && digits(y) && y.len() == 4 => {
            ymd(num(y)?, month(m).ok_or(())?, None)
        }
        _ => Err(()),
    }
}

fn days_in(y: u32, m: u32) -> u32 {
    match m {
        2 if y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400)) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// What the library already has of a book.
struct Existing {
    deleted: bool,
    untouched_plan: bool,
    status: String,
    has_holding: bool,
}

/// A book the library has, as its list row shows it, for matching another source's copy.
struct Held {
    id: String,
    title: String,
    names: HashSet<String>,
    isbn: Option<String>,
    status: String,
}

enum Found<'a> {
    /// Same ISBN, or same title and a shared author name.
    Same(&'a Held, &'static str),
    /// Same title, authors that don't agree: added, and listed for a look.
    TitleOnly(&'a Held),
}

fn find_held<'a>(shelf: &'a [Held], b: &SourceBook) -> Option<Found<'a>> {
    if let Some(i) = &b.isbn {
        if let Some(h) = shelf.iter().find(|h| h.isbn.as_ref() == Some(i)) {
            return Some(Found::Same(h, "isbn"));
        }
    }
    let title = sources::title_key(&b.title);
    if title.is_empty() {
        return None;
    }
    let names = sources::name_words(&b.creator);
    let same_title: Vec<&Held> = shelf.iter().filter(|h| h.title == title).collect();
    same_title
        .iter()
        .find(|h| !h.names.is_disjoint(&names))
        .map(|h| Found::Same(h, "titleAndAuthor"))
        .or_else(|| same_title.first().map(|h| Found::TitleOnly(h)))
}

#[derive(Default)]
struct Counts {
    matched: usize,
    added: usize,
    unchanged: usize,
    removed: usize,
    plans: usize,
    plans_unchanged: usize,
    holdings: usize,
    holdings_unchanged: usize,
    notes: usize,
    notes_unchanged: usize,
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
    let parsed = parse(&std::fs::read(&path)?)?;

    // What the library has: one bounded read per page, then one detail per source book present.
    let mut existing: HashMap<String, Existing> = HashMap::new();
    let mut live = HashSet::new();
    let mut shelf: Vec<Held> = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut input = json!({"limit": 100});
        if let Some(c) = &cursor {
            input["cursor"] = json!(c);
        }
        let page = read(&mut session, "books", input)?;
        for row in page["rows"].as_array().into_iter().flatten() {
            if let Some(id) = row["id"].as_str() {
                live.insert(id.to_string());
                shelf.push(Held {
                    id: id.to_string(),
                    title: sources::title_key(row["title"].as_str().unwrap_or("")),
                    names: sources::name_words(row["creator"].as_str().unwrap_or("")),
                    isbn: row["isbn"].as_str().and_then(sources::isbn),
                    status: row["status"].as_str().unwrap_or("").to_string(),
                });
            }
        }
        match page["next"].as_str() {
            Some(n) => cursor = Some(n.to_string()),
            None => break,
        }
    }
    for b in &parsed.books {
        match session.call(&format!("{BOOKS}__book"), json!({"id": b.id}), None) {
            Ok(CallResult::Read { value }) if value.get("value").is_some() => {
                let v = &value["value"];
                let heads = &v["heads"];
                existing.insert(
                    b.id.clone(),
                    Existing {
                        deleted: false,
                        untouched_plan: heads["plan"].is_string()
                            && heads["plan"] == heads["metadata"],
                        status: v["currentReading"]["status"]
                            .as_str()
                            .unwrap_or("")
                            .to_string(),
                        has_holding: v["holding"].is_object(),
                    },
                );
            }
            Ok(CallResult::Read { value }) if value["reason"] == "deleted" => {
                existing.insert(
                    b.id.clone(),
                    Existing {
                        deleted: true,
                        untouched_plan: false,
                        status: String::new(),
                        has_holding: false,
                    },
                );
            }
            Ok(_) => {}
            Err(e) if e.reason() == "deleted" => {
                existing.insert(
                    b.id.clone(),
                    Existing {
                        deleted: true,
                        untouched_plan: false,
                        status: String::new(),
                        has_holding: false,
                    },
                );
            }
            Err(e) if e.reason() == "notFound" => {}
            Err(e) => return Err(e),
        }
    }

    let mut c = Counts::default();
    let mut refusals = Vec::new();
    let mut matched = Vec::new();
    let mut maybe_same = Vec::new();
    // A source book the library already has under another ID: notes follow it there.
    let mut moved: HashMap<String, String> = HashMap::new();
    let mut wrote = false;
    for b in &parsed.books {
        let found = existing.get(&b.id);
        if found.is_some_and(|e| e.deleted) {
            c.removed += 1;
            continue;
        }
        if found.is_none() {
            match find_held(&shelf, b) {
                Some(Found::Same(h, by)) => {
                    c.matched += 1;
                    moved.insert(b.id.clone(), h.id.clone());
                    let fill = b.plan.as_ref().filter(|_| h.status == "unplanned");
                    matched.push(json!({"row": b.row, "id": b.id, "title": b.title, "inLibrary": h.id, "by": by,
                        "fillsPlan": fill.map(|p| p.status)}));
                    if let Some(p) = fill {
                        let cmd = json!({"id": h.id, "status": p.status, "started": p.started, "finished": p.finished});
                        if dry_run {
                            c.plans += 1;
                        } else {
                            match write(
                                &mut session,
                                "setPlan",
                                cmd,
                                &format!("import:{}:plan:{}", b.id, h.id),
                            ) {
                                Ok(_) => {
                                    wrote = true;
                                    c.plans += 1;
                                }
                                Err(err) => refusals.push(refusal(b, "setPlan", &err)),
                            }
                        }
                    } else if b.plan.is_some() {
                        c.plans_unchanged += 1;
                    }
                    continue;
                }
                Some(Found::TitleOnly(h)) => {
                    maybe_same.push(json!({"row": b.row, "id": b.id, "title": b.title, "creator": b.creator, "inLibrary": h.id}));
                }
                None => {}
            }
        }
        let mut plan_expect: Option<String> = None;
        let new = found.is_none();
        if new {
            let mut add =
                json!({"id": b.id, "title": b.title, "creator": b.creator, "source": b.source});
            if let Some(i) = &b.isbn {
                add["isbn"] = json!(i);
            }
            if let Some(p) = &b.plan {
                add["source_plan"] =
                    json!({"status": p.status, "started": p.started, "finished": p.finished});
            }
            if dry_run {
                c.added += 1;
            } else {
                match write(
                    &mut session,
                    "addBook",
                    add,
                    &format!("import:{}:add", b.id),
                ) {
                    Ok(op) => {
                        wrote = true;
                        c.added += 1;
                        plan_expect = Some(op);
                    }
                    Err(e) => {
                        refusals.push(refusal(b, "addBook", &e));
                        continue;
                    }
                }
            }
        } else {
            c.unchanged += 1;
        }
        let e = found;
        if let Some(p) = &b.plan {
            let may = new || e.is_some_and(|e| e.untouched_plan && e.status == "unplanned");
            if may {
                let mut cmd = json!({"id": b.id, "status": p.status, "started": p.started, "finished": p.finished});
                if let Some(x) = plan_expect.take() {
                    cmd["expect"] = json!(x);
                }
                if dry_run {
                    c.plans += 1;
                } else {
                    match write(
                        &mut session,
                        "setPlan",
                        cmd,
                        &format!("import:{}:plan", b.id),
                    ) {
                        Ok(_) => {
                            wrote = true;
                            c.plans += 1;
                        }
                        Err(err) => refusals.push(refusal(b, "setPlan", &err)),
                    }
                }
            } else {
                c.plans_unchanged += 1;
            }
        }
        if let Some(h) = &b.holding {
            if new || e.is_some_and(|e| !e.has_holding) {
                let mut cmd = json!({"id": b.id, "ownership": h.ownership});
                if let Some(f) = h.format {
                    cmd["format"] = json!(f);
                }
                if dry_run {
                    c.holdings += 1;
                } else {
                    match write(
                        &mut session,
                        "setHolding",
                        cmd,
                        &format!("import:{}:holding", b.id),
                    ) {
                        Ok(_) => {
                            wrote = true;
                            c.holdings += 1;
                        }
                        Err(err) => refusals.push(refusal(b, "setHolding", &err)),
                    }
                }
            } else {
                c.holdings_unchanged += 1;
            }
        }
        live.insert(b.id.clone());
    }
    for n in &parsed.notes {
        let book = moved.get(&n.book).unwrap_or(&n.book);
        let exists = matches!(
            session.call(&format!("{BOOKS}__note"), json!({"id": n.id}), None),
            Ok(CallResult::Read { value }) if value.get("value").is_some() || value["reason"] == "deleted"
        );
        if exists {
            c.notes_unchanged += 1;
            continue;
        }
        if !live.contains(book) {
            refusals
                .push(json!({"kind": "addNote", "row": n.row, "id": n.id, "reason": "noLiveBook"}));
            continue;
        }
        if dry_run {
            c.notes += 1;
            continue;
        }
        let cmd = json!({"id": n.id, "book": book, "text": n.text, "quote": n.quote, "location": n.location, "source": n.source});
        match write(&mut session, "addNote", cmd, &format!("import:{}:note", n.id)) {
            Ok(_) => {
                wrote = true;
                c.notes += 1;
            }
            Err(e) => refusals.push(json!({"kind": "addNote", "row": n.row, "id": n.id, "reason": e.reason(), "detail": e.detail()})),
        }
    }

    let mut published = Value::Null;
    if wrote {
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
    let mut by_status: BTreeMap<&str, usize> = BTreeMap::new();
    for b in &parsed.books {
        *by_status
            .entry(b.plan.as_ref().map_or("unplanned", |p| p.status))
            .or_default() += 1;
    }
    let year_only = parsed
        .books
        .iter()
        .filter(|b| {
            b.plan
                .as_ref()
                .and_then(|p| p.finished.as_deref())
                .is_some_and(|f| f.len() < 10)
        })
        .count();
    let issues: Vec<Value> = parsed.issues.iter().map(Issue::json).collect();
    let duplicates = parsed.duplicates();
    let word = if dry_run { "would add" } else { "added" };
    let text = format!(
        "{} rows read ({}): {word} {} books, {} already here, {} already here under another source, {} removed and left removed; plans {} set, {} left as edited; holdings {} set, {} kept; notes {} added, {} already here. {} finishes known only to the year or month. {} rows need a look, {} titles appear more than once, {} added books share a title with one already here, {} refused.{}",
        parsed.rows, parsed.format, c.added, c.unchanged, c.matched, c.removed, c.plans, c.plans_unchanged,
        c.holdings, c.holdings_unchanged, c.notes, c.notes_unchanged, year_only, issues.len(),
        duplicates.len(), maybe_same.len(), refusals.len(),
        if dry_run { " Nothing was written." } else { "" }
    );
    let exit = if refusals.is_empty() { 0 } else { 1 };
    Ok(Reply {
        value: json!({
            "ok": refusals.is_empty(), "dryRun": dry_run, "file": path,
            "source": {"format": parsed.format, "rows": parsed.rows, "books": parsed.books.len(), "notes": parsed.notes.len()},
            "books": {"added": c.added, "unchanged": c.unchanged, "matched": c.matched, "removedLeftAlone": c.removed, "byStatus": by_status, "yearOrMonthOnlyFinishes": year_only},
            "plans": {"set": c.plans, "leftAsEdited": c.plans_unchanged},
            "holdings": {"set": c.holdings, "kept": c.holdings_unchanged},
            "notes": {"added": c.notes, "unchanged": c.notes_unchanged},
            "issues": issues, "duplicates": duplicates, "matched": matched, "sameTitleAdded": maybe_same, "refusals": refusals, "published": published,
        }),
        text: Some(text),
        exit,
    })
}

fn read(s: &mut Session, query: &str, input: Value) -> CliResult<Value> {
    match s.call(&format!("{BOOKS}__{query}"), input, None)? {
        CallResult::Read { value } if value.get("value").is_some() => Ok(value["value"].clone()),
        CallResult::Read { value } => Err(CliError::Usage(format!(
            "`{query}` was refused: {}",
            value["reason"].as_str().unwrap_or("unknown")
        ))),
        _ => Err(CliError::Usage(format!(
            "`{query}` did not answer as a query"
        ))),
    }
}

fn write(s: &mut Session, kind: &str, input: Value, request: &str) -> CliResult<String> {
    let tool = format!("{BOOKS}__{kind}");
    let result = match s.call(&tool, input.clone(), Some(request)) {
        // A large import fills the request ledger (4,096 receipts). Each row is checked
        // against the library before it is written, so a repeat is harmless: forget the
        // finished receipts and go on, rather than refusing the rest of the file.
        Err(e) if e.detail().contains("request ledger is full") => {
            let now = s.engine.account().now_ms();
            s.engine.prune_tool_receipts(now.saturating_add(1));
            s.persist()?;
            s.call(&tool, input, Some(request))?
        }
        other => other?,
    };
    match result {
        CallResult::Written { operation, .. } => Ok(operation),
        _ => Err(CliError::Usage(format!("`{kind}` was not written"))),
    }
}

fn refusal(b: &SourceBook, kind: &str, e: &CliError) -> Value {
    json!({"kind": kind, "row": b.row, "id": b.id, "reason": e.reason(), "detail": e.detail()})
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const HEADER: &str = "index,Title,Author,Format,Status,Ownership,Added date,Started date,Finished date,Archived\n";

    #[test]
    fn csv_keeps_quoted_commas_quotes_and_line_breaks() {
        let r = csv_records("a,\"b, c\",\"say \"\"hi\"\"\"\r\n1,\"two\nlines\",3\n").unwrap();
        assert_eq!(
            r,
            vec![
                vec!["a", "b, c", "say \"hi\""],
                vec!["1", "two\nlines", "3"]
            ]
        );
        assert!(csv_records("a,\"open").is_err());
    }

    #[test]
    fn dates_keep_their_precision_and_bad_ones_are_refused() {
        for (raw, want) in [
            ("2019", Some("2019")),
            ("2019-03", Some("2019-03")),
            ("2019/3/4", Some("2019-03-04")),
            ("2019-03-04T10:00:00Z", Some("2019-03-04")),
            ("March 4, 2019", Some("2019-03-04")),
            ("4 Mar 2019", Some("2019-03-04")),
            ("Sept 2019", Some("2019-09")),
            ("", None),
        ] {
            assert_eq!(reading_date(raw), Ok(want.map(str::to_string)), "{raw}");
        }
        for raw in [
            "2019-02-30",
            "2019-13",
            "yesterday",
            "03/04/2019",
            "Marchy 2019",
            "0000",
        ] {
            assert_eq!(reading_date(raw), Err(()), "{raw}");
        }
    }

    #[test]
    fn booklist_rows_map_plan_holding_and_issues() {
        let csv = format!(
            "{HEADER}1,Middlemarch,George Eliot,Paperback,Read in 2019,Owned,2018-01-02,,,\n\
             2,論語,孔子,Kindle,Reading,Owned,,2026-11-01,,\n\
             3,Der Prozess,Franz Kafka,,At Hand,,,,,\n\
             4,Some list,,,Reading Lists,,,,,\n\
             5,\"Title, with comma\",Anon,Scroll,Parking Lot,Maybe,,last spring,,TRUE\n\
             ,No key,,,,,,,,\n\
             6,Middlemarch,George Eliot,Hardcover,Read in 2024,Library,,,2024-06-01,\n"
        );
        let p = parse(csv.as_bytes()).unwrap();
        assert_eq!(p.rows, 7);
        let ids: Vec<&str> = p.books.iter().map(|b| b.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "booklist:1",
                "booklist:2",
                "booklist:3",
                "booklist:5",
                "booklist:6"
            ]
        );
        let first = &p.books[0];
        assert_eq!(
            first.plan,
            Some(Plan {
                status: "finished",
                started: None,
                finished: Some("2019".into())
            })
        );
        assert_eq!(
            first.holding,
            Some(Holding {
                ownership: "owned",
                format: Some("print")
            })
        );
        assert_eq!(first.source["Added date"], "2018-01-02");
        assert_eq!(first.source["Status"], "Read in 2019");
        assert_eq!(p.books[1].title, "論語");
        assert_eq!(p.books[1].plan.as_ref().unwrap().status, "reading");
        assert_eq!(p.books[2].plan.as_ref().unwrap().status, "wantToRead");
        assert_eq!(
            p.books[2].holding, None,
            "At Hand is a plan; ownership comes only from Ownership"
        );
        let odd = &p.books[3];
        assert_eq!(odd.title, "Title, with comma");
        assert_eq!(
            odd.plan,
            Some(Plan {
                status: "paused",
                started: None,
                finished: None
            })
        );
        assert_eq!(odd.source["Archived"], "TRUE");
        let reasons: Vec<&str> = p.issues.iter().map(|i| i.reason).collect();
        assert_eq!(
            reasons,
            [
                "readingListNotABook",
                "unreadableDateLeftOut",
                "unknownFormatKeptInSource",
                "unknownOwnershipKeptInSource",
                "noSourceKey"
            ]
        );
        let dup = p.duplicates();
        assert_eq!(dup.len(), 1, "a reread stays two books, listed for review");
        assert_eq!(dup[0]["rows"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn json_shape_reads_items_and_notes() {
        let j = json!({"items": [{"id": 7, "title": "T", "author": "A", "status": "Wish List", "started_date": null}],
            "notes": [{"id": "n1", "item_id": 7, "content": "x", "page": 12}, {"id": "n2", "item_id": 7}]});
        let p = parse(j.to_string().as_bytes()).unwrap();
        assert_eq!(p.books[0].id, "7");
        assert_eq!(p.notes.len(), 1);
        assert_eq!(p.notes[0].location.as_deref(), Some("12"));
        assert_eq!(p.issues[0].reason, "incompleteNote");
    }

    /// A synthetic 800-row export: every status, format and ownership value, Unicode, multiline
    /// quoted fields, empty and invalid dates, reading-list rows and repeated titles. No real data.
    pub(crate) fn synthetic(rows: usize) -> String {
        let statuses = [
            "Read in 2019",
            "Read in 2023",
            "Reading",
            "At Hand",
            "Wish List",
            "On the Shelf",
            "Parking Lot",
            "Uncategorized",
            "Reading Lists",
            "",
        ];
        let formats = ["Paperback", "Hardcover", "Kindle", "Audible", "", "PDF"];
        let owners = [
            "Owned",
            "Borrowed",
            "Library",
            "",
            "Not owned",
            "Kindle Unlimited",
        ];
        let titles = [
            "Synthetic Volume",
            "合成之書",
            "Das synthetische Buch",
            "A \"quoted\" title",
            "Line one\nline two",
        ];
        let mut s = String::from(HEADER);
        for i in 1..=rows {
            let title = format!("{} {}", titles[i % titles.len()], i % 97);
            let started = match i % 7 {
                0 => "2020-02-30".to_string(),
                1 => format!("2021-{:02}-01", i % 12 + 1),
                _ => String::new(),
            };
            let finished = if i % 11 == 0 { "2022-05-06" } else { "" };
            let q = |v: &str| format!("\"{}\"", v.replace('"', "\"\""));
            s.push_str(&format!(
                "{i},{},{},{},{},{},2018-01-01,{started},{finished},{}\n",
                q(&title),
                q(&format!("Author {}", i % 97)),
                formats[i % formats.len()],
                statuses[i % statuses.len()],
                owners[i % owners.len()],
                if i % 13 == 0 { "TRUE" } else { "" }
            ));
        }
        s
    }

    #[test]
    fn eight_hundred_synthetic_rows_parse_with_every_exception_reported() {
        let p = parse(synthetic(800).as_bytes()).unwrap();
        assert_eq!(p.rows, 800);
        let containers = p
            .issues
            .iter()
            .filter(|i| i.reason == "readingListNotABook")
            .count();
        assert_eq!(containers, 80);
        assert_eq!(p.books.len(), 720);
        assert!(p.issues.iter().any(|i| i.reason == "unreadableDateLeftOut"));
        assert!(!p.duplicates().is_empty());
        let year_only = p
            .books
            .iter()
            .filter(|b| {
                b.plan
                    .as_ref()
                    .and_then(|x| x.finished.as_deref())
                    .is_some_and(|f| f.len() == 4)
            })
            .count();
        assert!(year_only > 0);
        assert!(p.books.iter().any(|b| b.title.contains('\n')));
        // Reading again gives the same IDs: a second run matches the first.
        let again = parse(synthetic(800).as_bytes()).unwrap();
        assert_eq!(p.books, again.books);
    }
}
