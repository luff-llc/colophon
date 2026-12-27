//! Writing candidates into `reading.books`: one copy for every host (the CLI, the apps).
//!
//! - **Never duplicate, never overwrite.** A candidate whose ID the library has is left as it
//!   is; its plan is set only if nobody has changed it since an import added it (an interrupted
//!   run), its holding only if it has none. A candidate the library has under another ID
//!   (`find_held`) is not added again; its plan is filled only if the book is still unplanned.
//!   A book that was removed stays removed, also when the library had it under another ID.
//! - **A change made meanwhile wins.** Each write names the head it was decided on (`expect`),
//!   so one that arrives later than somebody else's is kept aside, never put over it.
//! - **Retries are harmless.** Writes carry request IDs (`import:<id>:add|plan|holding`), so a
//!   retry in a batch returns the first write. A checkpoint can retire this batch's finished
//!   receipts because a fresh import checks each row against the library first.
//! - **Batches.** The host is asked to save its state (`Host::checkpoint`) after every
//!   `Options::batch` books, so a long import that stops keeps what it wrote.
use super::{sources, Parsed, SourceBook};
use colophon_core::v05::account::CallResult;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

const BOOKS: &str = "reading.books";

/// A refused or failed call, as the host reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostError {
    /// Stable reason code (`notFound`, `deleted`, `conflict`, ...).
    pub reason: String,
    /// Human-readable detail.
    pub detail: String,
}

/// What an import needs from the library session it runs in.
pub trait Host {
    /// Call a `reading.books__*` tool as this member. `request` is the write's request ID.
    fn call(
        &mut self,
        tool: &str,
        input: Value,
        request: Option<&str>,
    ) -> Result<CallResult, HostError>;
    /// Save what has been written so far.
    fn checkpoint(&mut self) -> Result<(), HostError> {
        Ok(())
    }
}

/// How to run an import.
#[derive(Debug, Clone)]
pub struct Options {
    /// Read the library and report, without writing.
    pub dry_run: bool,
    /// Only these candidate IDs (the ones a person ticked); `None` is all.
    pub only: Option<HashSet<String>>,
    /// Books between checkpoints.
    pub batch: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            dry_run: false,
            only: None,
            batch: 256,
        }
    }
}

/// A book the library has, as its list row shows it, for matching another source's copy.
#[derive(Debug, Clone)]
pub struct Held {
    /// The book's ID in the library.
    pub id: String,
    /// `sources::title_key` of its title.
    pub title: String,
    /// `sources::name_words` of its creator.
    pub names: HashSet<String>,
    /// Its ISBN, when checked.
    pub isbn: Option<String>,
    /// Its current status.
    pub status: String,
}

impl Held {
    /// From a `reading.books__books` row.
    pub fn from_row(row: &Value) -> Option<Self> {
        Some(Self {
            id: row["id"].as_str()?.to_string(),
            title: sources::title_key(row["title"].as_str().unwrap_or("")),
            names: sources::name_words(row["creator"].as_str().unwrap_or("")),
            isbn: row["isbn"].as_str().and_then(sources::isbn),
            status: row["status"].as_str().unwrap_or("").to_string(),
        })
    }
}

/// How a candidate relates to a book the library has under another ID.
#[derive(Debug)]
pub enum Found<'a> {
    /// Same ISBN, or same title and a shared author name.
    Same(&'a Held, &'static str),
    /// Same title, authors that don't agree: added, and listed for a look.
    TitleOnly(&'a Held),
}

/// The book the library already has for `b`, if any.
pub fn find_held<'a>(shelf: &'a [Held], b: &SourceBook) -> Option<Found<'a>> {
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

/// What the library already has of a candidate's own ID.
struct Existing {
    deleted: bool,
    plan_head: Value,
    untouched_plan: bool,
    status: String,
    has_holding: bool,
}

#[derive(Default)]
struct Counts {
    added: usize,
    unchanged: usize,
    matched: usize,
    removed: usize,
    plans: usize,
    plans_unchanged: usize,
    holdings: usize,
    holdings_unchanged: usize,
    notes: usize,
    notes_unchanged: usize,
}

fn read(host: &mut dyn Host, query: &str, input: Value) -> Result<Value, HostError> {
    match host.call(&format!("{BOOKS}__{query}"), input, None)? {
        CallResult::Read { value } if value.get("value").is_some() => Ok(value["value"].clone()),
        CallResult::Read { value } => Err(HostError {
            reason: value["reason"].as_str().unwrap_or("refused").to_string(),
            detail: format!("`{query}` was refused"),
        }),
        _ => Err(HostError {
            reason: "notAQuery".into(),
            detail: format!("`{query}` did not answer as a query"),
        }),
    }
}

fn write(
    host: &mut dyn Host,
    kind: &str,
    input: Value,
    request: &str,
) -> Result<String, HostError> {
    let tool = format!("{BOOKS}__{kind}");
    match host.call(&tool, input, Some(request))? {
        CallResult::Written { operation, .. } => Ok(operation),
        _ => Err(HostError {
            reason: "notWritten".into(),
            detail: format!("`{kind}` was not written"),
        }),
    }
}

fn refusal(b: &SourceBook, kind: &str, e: &HostError) -> Value {
    json!({"kind": kind, "row": b.row, "id": b.id, "reason": e.reason, "detail": e.detail})
}

/// Every `books` row, one bounded read per page: the shelf, or what was `removed` from it.
fn rows(host: &mut dyn Host, removed: bool) -> Result<Vec<Held>, HostError> {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut input = json!({"limit": 100});
        if removed {
            input["removed"] = json!(true);
        }
        if let Some(c) = &cursor {
            input["cursor"] = json!(c);
        }
        let page = read(host, "books", input)?;
        out.extend(
            page["rows"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Held::from_row),
        );
        match page["next"].as_str() {
            Some(n) => cursor = Some(n.to_string()),
            None => return Ok(out),
        }
    }
}

/// Look at the library, then write (or, with `dry_run`, only count) what `parsed` adds.
/// Returns the report: counts, every candidate's outcome, issues and refusals. `wrote` in the
/// report says whether anything was written, so the host knows to publish.
pub fn apply(host: &mut dyn Host, parsed: &Parsed, options: &Options) -> Result<Value, HostError> {
    let dry_run = options.dry_run;
    let chosen = |id: &str| options.only.as_ref().is_none_or(|o| o.contains(id));
    let books: Vec<&SourceBook> = parsed.books.iter().filter(|b| chosen(&b.id)).collect();

    // What the library has and what was removed from it, then one detail per candidate.
    let shelf = rows(host, false)?;
    let removed = rows(host, true)?;
    let mut live: HashSet<String> = shelf.iter().map(|h| h.id.clone()).collect();
    let gone = || Existing {
        deleted: true,
        plan_head: Value::Null,
        untouched_plan: false,
        status: String::new(),
        has_holding: false,
    };
    let mut existing: HashMap<String, Existing> = HashMap::new();
    for b in &books {
        match host.call(&format!("{BOOKS}__book"), json!({"id": b.id}), None) {
            Ok(CallResult::Read { value }) if value.get("value").is_some() => {
                let v = &value["value"];
                let heads = &v["heads"];
                existing.insert(
                    b.id.clone(),
                    Existing {
                        deleted: false,
                        plan_head: heads["plan"].clone(),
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
                existing.insert(b.id.clone(), gone());
            }
            Ok(_) => {}
            Err(e) if e.reason == "deleted" => {
                existing.insert(b.id.clone(), gone());
            }
            Err(e) if e.reason == "notFound" => {}
            Err(e) => return Err(e),
        }
    }

    let mut c = Counts::default();
    let mut refusals = Vec::new();
    let mut matched = Vec::new();
    let mut same_title = Vec::new();
    let mut outcomes = Vec::new();
    // A candidate the library has under another ID: its notes follow it there.
    let mut moved: HashMap<String, String> = HashMap::new();
    let mut wrote = false;
    for (n, b) in books.iter().enumerate() {
        if !dry_run && n > 0 && n % options.batch.max(1) == 0 {
            host.checkpoint()?;
        }
        let found = existing.get(&b.id);
        if found.is_some_and(|e| e.deleted) {
            c.removed += 1;
            outcomes.push(json!({"id": b.id, "outcome": "removedLeftAlone"}));
            continue;
        }
        if found.is_none() {
            let held = find_held(&shelf, b);
            // The library had it under another ID, and the person removed it there.
            if !matches!(held, Some(Found::Same(..)))
                && matches!(find_held(&removed, b), Some(Found::Same(..)))
            {
                c.removed += 1;
                outcomes.push(json!({"id": b.id, "outcome": "removedLeftAlone"}));
                continue;
            }
            match held {
                Some(Found::Same(h, by)) => {
                    c.matched += 1;
                    moved.insert(b.id.clone(), h.id.clone());
                    let fill = b.plan.as_ref().filter(|_| h.status == "unplanned");
                    matched.push(
                        json!({"row": b.row, "id": b.id, "title": b.title, "inLibrary": h.id,
                        "by": by, "fillsPlan": fill.map(|p| p.status)}),
                    );
                    outcomes.push(
                        json!({"id": b.id, "outcome": "alreadyInLibrary", "inLibrary": h.id}),
                    );
                    if let Some(p) = fill {
                        let head = read(host, "book", json!({"id": h.id}))?;
                        let cmd = json!({"id": h.id, "status": p.status, "started": p.started, "finished": p.finished,
                            "expect": head["heads"]["plan"]});
                        if dry_run {
                            c.plans += 1;
                        } else {
                            match write(
                                host,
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
                    same_title.push(json!({"row": b.row, "id": b.id, "title": b.title,
                        "creator": b.creator, "inLibrary": h.id}));
                }
                None => {}
            }
        }
        let mut plan_expect: Option<String> = None;
        let new = found.is_none();
        if new {
            if dry_run {
                c.added += 1;
            } else {
                match write(
                    host,
                    "addBook",
                    b.add_book(),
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
            outcomes.push(json!({"id": b.id, "outcome": "added"}));
        } else {
            c.unchanged += 1;
            outcomes.push(json!({"id": b.id, "outcome": "alreadyHere"}));
        }
        if let Some(p) = &b.plan {
            let may = new || found.is_some_and(|e| e.untouched_plan && e.status == "unplanned");
            if may {
                let mut cmd = json!({"id": b.id, "status": p.status, "started": p.started, "finished": p.finished});
                cmd["expect"] = match (plan_expect.take(), found) {
                    (Some(added), _) => json!(added),
                    (None, Some(e)) => e.plan_head.clone(),
                    (None, None) => Value::Null,
                };
                if dry_run {
                    c.plans += 1;
                } else {
                    match write(host, "setPlan", cmd, &format!("import:{}:plan", b.id)) {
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
            if new || found.is_some_and(|e| !e.has_holding) {
                if dry_run {
                    c.holdings += 1;
                } else {
                    // Written only where there is still none.
                    let mut cmd = h.set_holding(&b.id);
                    cmd["expect"] = Value::Null;
                    match write(
                        host,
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
    for n in parsed.notes.iter().filter(|n| chosen(&n.book)) {
        let book = moved.get(&n.book).unwrap_or(&n.book);
        let exists = matches!(
            host.call(&format!("{BOOKS}__note"), json!({"id": n.id}), None),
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
        match write(host, "addNote", cmd, &format!("import:{}:note", n.id)) {
            Ok(_) => {
                wrote = true;
                c.notes += 1;
            }
            Err(e) => refusals.push(json!({"kind": "addNote", "row": n.row, "id": n.id, "reason": e.reason, "detail": e.detail})),
        }
    }
    if wrote {
        host.checkpoint()?;
    }

    let mut by_status: BTreeMap<&str, usize> = BTreeMap::new();
    for b in &books {
        *by_status
            .entry(b.plan.as_ref().map_or("unplanned", |p| p.status))
            .or_default() += 1;
    }
    let year_only = books
        .iter()
        .filter(|b| {
            b.plan
                .as_ref()
                .and_then(|p| p.finished.as_deref())
                .is_some_and(|f| f.len() < 10)
        })
        .count();
    let issues: Vec<Value> = parsed.issues.iter().map(super::Issue::json).collect();
    Ok(json!({
        "ok": refusals.is_empty(), "dryRun": dry_run, "wrote": wrote,
        "source": {"format": parsed.format, "rows": parsed.rows, "books": parsed.books.len(), "notes": parsed.notes.len()},
        "books": {"added": c.added, "unchanged": c.unchanged, "matched": c.matched, "removedLeftAlone": c.removed, "byStatus": by_status, "yearOrMonthOnlyFinishes": year_only},
        "plans": {"set": c.plans, "leftAsEdited": c.plans_unchanged},
        "holdings": {"set": c.holdings, "kept": c.holdings_unchanged},
        "notes": {"added": c.notes, "unchanged": c.notes_unchanged},
        "issues": issues, "duplicates": parsed.duplicates(), "matched": matched,
        "sameTitleAdded": same_title, "outcomes": outcomes, "refusals": refusals,
    }))
}
