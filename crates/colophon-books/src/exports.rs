//! Book exports from people's other apps and services, read into candidate books.
//!
//! Reading is pure: bytes in, candidates out, no library touched. A host (the CLI's
//! `import books`, an app's import screen) shows the candidates, then writes the chosen ones
//! with the ordinary `reading.books` writes. Formats: a Booklist CSV export (`index,Title,
//! Author,Format,Status,Ownership,Added date,Started date,Finished date,Archived`), the JSON
//! shape (`items` and `notes`), a Goodreads library export, and a saved Amazon wish list or
//! cart page (HTML or Safari `.webarchive`) (`sources`).
//!
//! - **Nothing invented.** "Read in 2019" with no finish date is finished in `2019`, never on
//!   January 1. A date that can't be read is reported and left out, not guessed.
//! - **Ownership is not a plan.** Status becomes the plan; Ownership and Format become the holding.
//! - **Nothing dropped silently.** Every source column except title and author is kept in the
//!   book's `source` extension, and every row that needed a decision is an `Issue`.
//! - **One book once.** `find_held` matches a candidate to a book the library already has under
//!   another source's ID (same ISBN, or same short title and a shared author name).
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};

pub mod apply;
pub mod douban;
pub mod kindle;
pub mod sources;

pub use apply::{apply, find_held, Found, Held, Host, HostError, Options};

/// One book as the source has it, already mapped.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceBook {
    /// 1-based data row (CSV) or item index (JSON).
    pub row: usize,
    /// The book's ID in the library, from the source key.
    pub id: String,
    /// The title as the source gives it.
    pub title: String,
    /// Author(s) as the source gives them.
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

impl SourceBook {
    fn add_book(&self) -> Value {
        let mut input = json!({"id": self.id, "title": self.title, "creator": self.creator, "source": self.source});
        if let Some(isbn) = &self.isbn {
            input["isbn"] = json!(isbn);
        }
        if let Some(p) = &self.plan {
            input["source_plan"] =
                json!({"status": p.status, "started": p.started, "finished": p.finished});
        }
        input
    }
}

/// The reading plan a source records.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// `reading.books` status (`wantToRead`, `reading`, `finished`, ...).
    pub status: &'static str,
    /// Start date: `YYYY`, `YYYY-MM` or `YYYY-MM-DD`.
    pub started: Option<String>,
    /// Finish date, same precision rules.
    pub finished: Option<String>,
}

/// Who has the book, as the source records it.
#[derive(Debug, Clone, PartialEq)]
pub struct Holding {
    /// `owned`, `borrowed`, `library`, `service` or `none`.
    pub ownership: &'static str,
    /// `print`, `ebook` or `audiobook`.
    pub format: Option<&'static str>,
    /// Where the copy is kept: `atHand` (with the person) or `away` (stored elsewhere).
    pub place: Option<&'static str>,
}

impl Holding {
    fn set_holding(&self, id: &str) -> Value {
        let mut input = json!({"id": id, "ownership": self.ownership});
        if let Some(format) = self.format {
            input["format"] = json!(format);
        }
        if let Some(place) = self.place {
            input["place"] = json!(place);
        }
        input
    }
}

/// A note on a book (a review, a highlight) as the source has it.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceNote {
    /// 1-based row of the note in the source.
    pub row: usize,
    /// The note's ID in the library, from the source.
    pub id: String,
    /// The source ID of the book it belongs to.
    pub book: String,
    /// The person's own words.
    pub text: String,
    /// Quoted passage, if any.
    pub quote: Option<String>,
    /// Page or location, if any.
    pub location: Option<String>,
    /// Every other source field.
    pub source: Value,
}

/// A row or value that needed a decision.
#[derive(Debug, Clone, PartialEq)]
pub struct Issue {
    /// 1-based source row.
    pub row: usize,
    /// The candidate's ID, when it has one.
    pub id: Option<String>,
    /// The source field that needed the decision.
    pub field: &'static str,
    /// The value as given.
    pub value: String,
    /// What was decided, as a stable code (`notABookLeftOut`, `unreadableDateLeftOut`, ...).
    pub reason: &'static str,
}

impl Issue {
    /// The issue as report JSON.
    pub fn json(&self) -> Value {
        json!({"row": self.row, "id": self.id, "field": self.field, "value": self.value, "reason": self.reason})
    }
}

/// A source read and mapped, before the library is looked at.
#[derive(Debug, Default)]
pub struct Parsed {
    /// The format recognized (`booklist-csv`, `goodreads-csv`, `amazon-cart-html`, ...).
    pub format: &'static str,
    /// Rows or items read.
    pub rows: usize,
    /// Candidate books, in source order.
    pub books: Vec<SourceBook>,
    /// Candidate notes.
    pub notes: Vec<SourceNote>,
    /// Rows and values that needed a decision.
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

/// Whitespace collapsed, lower case: for comparing names and headers.
pub fn fold(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Read `bytes` as any supported export, recognized by its shape.
pub fn parse(bytes: &[u8]) -> Result<Parsed, String> {
    // A Safari web archive keeps the saved page's bytes as they are, so it is read as text too.
    let archive = bytes.starts_with(b"bplist00");
    let lossy;
    let text = if archive {
        lossy = String::from_utf8_lossy(bytes);
        &*lossy
    } else {
        std::str::from_utf8(bytes).map_err(|_| "the export is not UTF-8 text".to_string())?
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if sources::is_amazon_cart(text) {
        return sources::parse_amazon_cart(text);
    }
    if sources::is_amazon_list(text) {
        return sources::parse_amazon_list(text);
    }
    if douban::is_douban(text) {
        return douban::parse_douban(text);
    }
    if archive {
        return Err("this web archive holds no Amazon list or cart and no Douban page".to_string());
    }
    if text.trim_start().starts_with('{') {
        let value: Value = serde_json::from_str(text)
            .map_err(|_| "could not read the export as JSON".to_string())?;
        parse_json(&value)
    } else {
        parse_csv(text)
    }
}

/// Read several files as one export: the Kindle part of an Amazon data download (a folder),
/// or a single file of any other kind.
pub fn parse_files(files: &[(String, Vec<u8>)]) -> Result<Parsed, String> {
    match files {
        [(_, bytes)] if !files.iter().any(|(n, _)| kindle::is_kindle_file(n)) => parse(bytes),
        _ => kindle::parse_kindle(files),
    }
}

/// RFC 4180 records: quoted fields may hold commas, doubled quotes and line breaks.
fn csv_records(text: &str) -> Result<Vec<Vec<String>>, String> {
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
        return Err("the CSV ends inside a quoted field".to_string());
    }
    if any {
        record.push(field);
        records.push(record);
    }
    records.retain(|r| !(r.len() == 1 && r[0].trim().is_empty()));
    Ok(records)
}

fn parse_csv(text: &str) -> Result<Parsed, String> {
    let records = csv_records(text)?;
    let Some((header, rows)) = records.split_first() else {
        return Err("the CSV is empty".to_string());
    };
    if sources::is_goodreads(header) {
        return sources::parse_goodreads(header, rows);
    }
    if sources::is_storygraph(header) {
        return sources::parse_storygraph(header, rows);
    }
    let names: Vec<String> = header.iter().map(|h| fold(h)).collect();
    let col = |name: &str| names.iter().position(|n| n == name);
    let title_at = col("title").ok_or_else(|| "the CSV has no Title column".to_string())?;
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

fn parse_json(value: &Value) -> Result<Parsed, String> {
    let (Some(items), notes) = (value["items"].as_array(), value["notes"].as_array()) else {
        return Err("expected an object with an items array".to_string());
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
    let place = place(&f.status);
    let holding = match ownership(&f.ownership) {
        Ok(Some(ownership)) => Some(Holding {
            ownership,
            format,
            place,
        }),
        // A copy kept somewhere is a copy the person has.
        Ok(None) if place.is_some() => Some(Holding {
            ownership: "owned",
            format,
            place,
        }),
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
            "" | "uncategorized" | "unplanned" | "on the shelf" | "at hand" => "unplanned",
            "wish list" | "wishlist" | "inbox" | "to read" | "want to read" | "wanttoread" => {
                "wantToRead"
            }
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

/// Booklist's At Hand and On the Shelf describe where a copy is kept.
fn place(raw: &str) -> Option<&'static str> {
    match fold(raw).as_str() {
        "at hand" => Some("atHand"),
        "on the shelf" => Some("away"),
        _ => None,
    }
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
fn reading_date(raw: &str) -> Result<Option<String>, ()> {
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
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// What an import screen shows before anything is written: every candidate with where it would
/// go and whether the library already has it, given the library's `reading.books__books` rows
/// (all pages). Pure: the library is not touched. Write the ones the person keeps with `apply`
/// and `Options::only`.
pub fn preview(parsed: &Parsed, library_rows: &[Value]) -> Value {
    let shelf: Vec<Held> = library_rows.iter().filter_map(Held::from_row).collect();
    let candidates: Vec<Value> = parsed
        .books
        .iter()
        .map(|b| {
            let held = if shelf.iter().any(|h| h.id == b.id) {
                json!({"inLibrary": b.id, "by": "id"})
            } else {
                match find_held(&shelf, b) {
                    Some(Found::Same(h, by)) => json!({"inLibrary": h.id, "by": by}),
                    Some(Found::TitleOnly(h)) => json!({"sameTitleAs": h.id}),
                    None => Value::Null,
                }
            };
            json!({
                "id": b.id, "row": b.row, "title": b.title, "creator": b.creator, "isbn": b.isbn,
                "asin": b.source.get("asin"),
                "status": b.plan.as_ref().map_or("unplanned", |p| p.status),
                "started": b.plan.as_ref().and_then(|p| p.started.clone()),
                "finished": b.plan.as_ref().and_then(|p| p.finished.clone()),
                "holding": b.holding.as_ref().map(|h| json!({"ownership": h.ownership, "format": h.format, "place": h.place})),
                "rating": b.source.get("My Rating").filter(|r| r.as_str().is_some_and(|r| r != "0")),
                "notes": parsed.notes.iter().filter(|n| n.book == b.id).count(),
                "alreadyInLibrary": held.get("inLibrary").is_some(),
                "match": held,
            })
        })
        .collect();
    json!({
        "format": parsed.format, "rows": parsed.rows, "candidates": candidates,
        "issues": parsed.issues.iter().map(Issue::json).collect::<Vec<_>>(),
    })
}

/// The writes an app makes for the candidates a person kept (`only`; `None` is all), in order,
/// for a host whose session is asynchronous and so can't run `apply`'s loop: each is
/// `{"tool", "input", "request"}`, a `reading.books` write with its request ID. Same rules as
/// `apply`: a candidate the library has (its own ID, or another source's copy) is not added; a
/// matched book that is still unplanned gets the plan.
pub fn writes(
    parsed: &Parsed,
    library_rows: &[Value],
    only: Option<&HashSet<String>>,
) -> Vec<Value> {
    let shelf: Vec<Held> = library_rows.iter().filter_map(Held::from_row).collect();
    let mut out = Vec::new();
    let mut moved: std::collections::HashMap<&str, String> = std::collections::HashMap::new();
    let mut added: HashSet<&str> = HashSet::new();
    let w = |tool: &str, input: Value, request: String| json!({"tool": format!("reading.books__{tool}"), "input": input, "request": request});
    for b in parsed
        .books
        .iter()
        .filter(|b| only.is_none_or(|o| o.contains(&b.id)))
    {
        if shelf.iter().any(|h| h.id == b.id) {
            continue;
        }
        if let Some(Found::Same(h, _)) = find_held(&shelf, b) {
            moved.insert(&b.id, h.id.clone());
            if let (Some(p), true) = (&b.plan, h.status == "unplanned") {
                out.push(w("setPlan", json!({"id": h.id, "status": p.status, "started": p.started, "finished": p.finished}),
                    format!("import:{}:plan:{}", b.id, h.id)));
            }
            continue;
        }
        out.push(w("addBook", b.add_book(), format!("import:{}:add", b.id)));
        added.insert(&b.id);
        if let Some(p) = &b.plan {
            out.push(w("setPlan", json!({"id": b.id, "status": p.status, "started": p.started, "finished": p.finished}),
                format!("import:{}:plan", b.id)));
        }
        if let Some(h) = &b.holding {
            out.push(w(
                "setHolding",
                h.set_holding(&b.id),
                format!("import:{}:holding", b.id),
            ));
        }
    }
    for n in &parsed.notes {
        let book = moved
            .get(n.book.as_str())
            .cloned()
            .or_else(|| added.contains(n.book.as_str()).then(|| n.book.clone()));
        if let Some(book) = book {
            out.push(w("addNote", json!({"id": n.id, "book": book, "text": n.text, "quote": n.quote, "location": n.location, "source": n.source}),
                format!("import:{}:note", n.id)));
        }
    }
    out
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
                format: Some("print"),
                place: None
            })
        );
        assert_eq!(first.source["Added date"], "2018-01-02");
        assert_eq!(first.source["Status"], "Read in 2019");
        assert_eq!(p.books[1].title, "論語");
        assert_eq!(p.books[1].plan.as_ref().unwrap().status, "reading");
        assert_eq!(
            p.books[2].plan, None,
            "At Hand is where the copy is, not a plan"
        );
        assert_eq!(
            p.books[2].holding,
            Some(Holding {
                ownership: "owned",
                format: None,
                place: Some("atHand")
            }),
            "a copy kept at hand is one the person has"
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
