//! Shelf books, readings, notes, permanent tombstones and attributed alternatives.
//!
//! `apply_with_member_kind` is the deliberately small engine integration seam for loan
//! authorization: the current `OperationView` erases member kind. Ordinary `apply`
//! fails closed for loans rather than trusting a payload or treating servers as devices.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod exports;
pub mod import;
mod merge;
pub mod lookup;
mod query;
mod specs;
use colophon_core::{
    domain::{AdmittedOperation, AuthorContext, DomainModule, ModuleState, Reducer, Spec},
    model::MemberKind,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
pub use specs::{validate, validate_new};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

type Order = (Reverse<u64>, Reverse<String>, Reverse<String>, String);
fn order(op: &AdmittedOperation, id: &str) -> Order {
    (
        Reverse(op.clock),
        Reverse(op.author.clone()),
        Reverse(op.id.clone()),
        id.into(),
    )
}
fn hash(value: &impl Serialize) -> String {
    // All values here are finite JSON / serializable domain structs.
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    colophon_core::v05::encoding::hex(&Sha256::digest(bytes))
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn stamp(v: &mut Value, op: &AdmittedOperation) {
    for (k, x) in [
        ("revision", json!(op.id)),
        ("author", json!(op.author)),
        ("authorLabel", json!(op.author_label)),
        ("origin", json!(op.origin)),
        ("clock", json!(op.clock)),
    ] {
        v[k] = x;
    }
}
fn extensions(v: &mut Value, op: &AdmittedOperation) {
    if !v["extensions"].is_object() {
        v["extensions"] = json!({});
    }
    if let (Some(p), Some((_, defined))) = (op.payload.as_object(), specs::fields(&op.kind)) {
        for (k, x) in p {
            if !defined.contains(&k.as_str()) {
                v["extensions"][k] = x.clone();
            }
        }
    }
}
fn patch(v: &mut Value, p: &Value, keys: &[&str]) {
    for k in keys {
        if let Some(x) = p.get(k) {
            v[*k] = x.clone();
        }
    }
}
/// Whether a note payload carries fields beyond a text-only change.
fn structured_payload(p: &Value) -> bool {
    p.as_object().is_some_and(|p| {
        p.keys().any(|k| !matches!(k.as_str(), "id" | "expect" | "text" | "resolves"))
    })
}
/// A text-only choice could separate a structured note's text from its extensions.
fn structured_note<'a>(n: &Note, rows: impl IntoIterator<Item = &'a Conflict>) -> bool {
    n.value["extensions"].as_object().is_some_and(|e| !e.is_empty())
        || rows.into_iter().any(|c| structured_payload(&c.row["candidate"]))
}
fn stale(op: &AdmittedOperation, head: &Value) -> bool {
    op.payload.get("expect").is_some_and(|e| e != head)
}

#[derive(Clone, Serialize, Deserialize)]
struct Book {
    value: Value,
    heads: Value,
    readings: Vec<Value>,
    loan: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    holding: Option<Value>,
    deleted: bool,
    added: Order,
    creation: Value,
    note_count: usize,
    /// Who said what suggested the book, by the last write that carried `suggestedBy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    suggested: Option<Suggested>,
}
/// The author of a book's `suggestedBy`.
#[derive(Clone, Serialize, Deserialize)]
struct Suggested {
    author: String,
    #[serde(rename = "authorLabel")]
    author_label: String,
    origin: String,
    /// The book came with a source, and this one is still the word of whoever added the book.
    #[serde(rename = "byAdder")]
    by_adder: bool,
}
impl Suggested {
    fn of(op: &AdmittedOperation, by_adder: bool) -> Self {
        Self {
            author: op.author.clone(),
            author_label: op.author_label.clone(),
            origin: op.origin.clone(),
            by_adder,
        }
    }
}
impl Book {
    /// What suggested the book, when it is one this version can show. The fold keeps the field as it came, under
    /// `extensions` like any field it gives no meaning to, so builds that don't know it accept and refuse the same
    /// writes and keep the same heads.
    fn suggested_by(&self) -> Option<&Value> {
        self.value["extensions"].get("suggestedBy").filter(|v| specs::suggested_by(v))
    }
    /// What suggested the book and who said so, for a row or the book itself. It is that author's word. The book is a
    /// candidate only while it is unplanned and came with a source from the one who added it: a source named later is
    /// about a book the person has.
    fn show_suggestion(&self, shown: &mut Value) {
        let (Some(from), Some(by)) = (self.suggested_by(), &self.suggested) else { return };
        shown["suggestedBy"] = from.clone();
        shown["suggestion"] = json!({"author":by.author,"authorLabel":by.author_label,"origin":by.origin,
            "candidate":by.by_adder && self.current()["status"] == "unplanned"});
    }
    fn current(&self) -> &Value {
        self.readings.last().unwrap_or(&Value::Null)
    }
    fn index_keys(&self) -> Vec<String> {
        let status = s(self.current(), "status");
        let year = year(self.current());
        vec![
            "all".into(),
            format!("status:{status}"),
            format!("year:{year:?}"),
            format!("status:{status}/year:{year:?}"),
        ]
    }
}
fn year(reading: &Value) -> Option<i64> {
    reading["finished"]
        .as_str()
        .and_then(|s| s.get(..4))
        .and_then(|s| s.parse().ok())
}
#[derive(Clone, Serialize, Deserialize)]
struct Note {
    value: Value,
    deleted: bool,
    added: Order,
    creation: Value,
    alternatives: BTreeSet<String>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Conflict {
    book: Option<String>,
    row: Value,
    active: bool,
}
/// Serializable books projection and incrementally maintained collection/count indexes.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct BooksState {
    books: BTreeMap<String, Book>,
    notes: BTreeMap<String, Note>,
    indexes: BTreeMap<String, BTreeSet<Order>>,
    note_index: BTreeMap<String, BTreeSet<Order>>,
    catalog: BTreeMap<String, BTreeSet<String>>,
    by_status: BTreeMap<String, usize>,
    years: BTreeMap<String, usize>,
    conflicts: BTreeMap<String, Vec<Conflict>>,
    conflict_counts: BTreeMap<String, usize>,
    book_conflicts: BTreeMap<String, usize>,
    active_conflicts: usize,
    receipts: BTreeMap<String, Value>,
    invalid: Vec<Value>,
    prefix: String,
}
/// The `reading.books` domain module.
pub struct ReadingBooks;
impl DomainModule for ReadingBooks {
    fn new_state(&self) -> Box<dyn ModuleState> {
        Box::new(BooksState::default())
    }

    fn restore_state(&self, checkpoint: &str) -> colophon_core::Result<Box<dyn ModuleState>> {
        let state = serde_json::from_str::<BooksState>(checkpoint)?;
        // Every build keeps `suggestedBy` with the book, but one from before it did not keep who said it: fold the
        // records again. That fold names someone for each, so this happens once.
        if state.books.values().any(|b| b.suggested_by().is_some() && b.suggested.is_none()) {
            return Err(colophon_core::Error("checkpointPredatesField".into()));
        }
        Ok(Box::new(state))
    }

    fn identity_category(&self, kind: &str) -> &'static str {
        if kind.contains("Note") {
            "note"
        } else {
            "book"
        }
    }

    fn generates_id(&self, kind: &str) -> bool {
        matches!(kind, "addBook" | "addNote")
    }

    fn creates_identity(&self, kind: &str, _payload: &Value) -> bool {
        self.generates_id(kind)
    }

    fn record_references(&self) -> &'static [&'static str] {
        &["suggestedBy.ref"]
    }

    fn validate_input(&self, schema: &Value, input: &Value) -> bool {
        if let Some(kind) = schema["x-colophon-books-kind"].as_str() {
            let optional_id = schema["required"]
                .as_array()
                .is_some_and(|required| required.iter().all(|field| field != "id"));
            return specs::validate_input(kind, input, optional_id);
        }
        colophon_core::domain::validate_input(schema, input)
    }

    fn says(&self, change: &colophon_core::merge::Change<'_>, _side: &colophon_core::merge::Side) -> Option<colophon_core::merge::Says> {
        merge::says(change)
    }

    fn removes(&self, kind: &str) -> bool {
        matches!(kind, "deleteBook" | "deleteNote")
    }

    fn namespace(&self) -> &'static str {
        "reading.books"
    }
    fn display_name(&self) -> &'static str {
        "books"
    }
    fn write_phrase(&self, kind: &str) -> Option<&'static str> {
        Some(match kind {
            "addBook" => "added a book",
            "editBook" => "edited a book",
            "deleteBook" => "removed a book",
            "setPlan" => "updated a reading plan",
            "setHolding" => "updated a book holding",
            "position" => "updated reading progress",
            "addNote" => "added a book note",
            "editNote" => "edited a book note",
            "resolveNote" => "resolved a book note",
            "resolvePlan" => "kept one reading plan",
            "deleteNote" => "removed a book note",
            "setCopyLoan" => "updated a copy loan",
            _ => return None,
        })
    }
    fn contribution_names(&self, kind: &str) -> (&'static str, &'static str) {
        if kind.ends_with("Note") {
            ("note", "notes")
        } else {
            ("book", "books")
        }
    }
    fn agent_policies(&self) -> &'static [(&'static str, colophon_core::domain::AgentPolicy)] {
        use colophon_core::domain::AgentPolicy::{Allowed, ProposeOnly, Withheld};
        // docs/agent-access.md §8.1: edits that replace a person's words are proposed;
        // deletions and loans stay with the person.
        &[
            ("addBook", Allowed),
            ("editBook", Allowed),
            ("setPlan", Allowed),
            ("setHolding", Allowed),
            ("position", Allowed),
            ("addNote", Allowed),
            ("editNote", ProposeOnly),
            ("resolveNote", ProposeOnly),
            ("resolvePlan", ProposeOnly),
            ("deleteBook", Withheld),
            ("deleteNote", Withheld),
            ("setCopyLoan", Withheld),
        ]
    }
    fn role_fenced(&self, kind: &str) -> bool {
        kind == "setCopyLoan"
    }
    fn operations(&self) -> Vec<Spec> {
        specs::operations()
    }
    fn queries(&self) -> Vec<Spec> {
        let mut specs = query::specs();
        specs.push(colophon_core::marks::spec());
        specs
    }
    fn fold(&self, ops: &[AdmittedOperation]) -> Value {
        let mut state = BooksState::default();
        for op in ops {
            self.apply(&mut state, op);
        }
        state.projection()
    }
}
impl BooksState {
    fn projection(&self) -> Value {
        json!({"books":self.books.iter().map(|(id,b)|{
            let mut row = json!({"book":b.value,"heads":b.heads,"readings":b.readings,"loan":b.loan,"deleted":b.deleted});
            if let Some(holding) = &b.holding {
                row["holding"] = holding.clone();
            }
            (id, row)
        }).collect::<BTreeMap<_,_>>(),"notes":self.notes.iter().map(|(id,n)|(id,json!({"note":n.value,"deleted":n.deleted,"alternatives":n.alternatives}))).collect::<BTreeMap<_,_>>(),"conflicts":self.conflicts.iter().map(|(id,c)|(id,c.iter().map(|c|&c.row).collect::<Vec<_>>())).collect::<BTreeMap<_,_>>(),"invalid":self.invalid})
    }
    fn invalid(&mut self, op: &AdmittedOperation, reason: &str) {
        self.invalid
            .push(json!({"operation":op.id,"reason":reason}));
    }
    /// The operations of a book's plan changes that were kept aside and not yet settled, sorted:
    /// the alternatives a "Keep this plan" names.
    fn active_plan_alternatives(&self, id: &str) -> Vec<String> {
        let mut ops: Vec<String> = self
            .conflicts
            .get(id)
            .into_iter()
            .flatten()
            .filter(|c| c.active && s(&c.row, "component") == "plan")
            .map(|c| s(&c.row, "operation").to_owned())
            .collect();
        ops.sort();
        ops.dedup();
        ops
    }
    /// Every object part with alternatives kept aside and not settled, as one row each: the
    /// book (and its title), the object (a book, or a note of it), the part, its current head,
    /// the sorted alternative operations a resolve names, each alternative as it was written,
    /// and the kind that settles it (`resolvePlan`, `resolveNote`) when there is one.
    pub(crate) fn open_conflicts(&self) -> Vec<Value> {
        let mut out = Vec::new();
        for (object, rows) in &self.conflicts {
            let mut parts: BTreeMap<&str, Vec<&Conflict>> = BTreeMap::new();
            for c in rows.iter().filter(|c| c.active) {
                parts.entry(s(&c.row, "component")).or_default().push(c);
            }
            for (component, list) in parts {
                let book = list.first().and_then(|c| c.book.clone());
                let title = book
                    .as_deref()
                    .and_then(|b| self.books.get(b))
                    .map(|b| b.value["title"].clone());
                // Book and note identifiers live in separate maps. Only a live target
                // can accept a resolution, and a note also needs its parent.
                let mut current = Value::Null;
                let (head, resolve) = match component {
                    "text" => self.notes.get(object)
                        .filter(|n| !n.deleted && self.books.get(s(&n.value, "book")).is_some_and(|b| !b.deleted))
                        .map(|n| {
                            current = n.value["text"].clone();
                            // A text-only choice could separate a reading session's
                            // summary from its duration or retraction. Leave structured
                            // notes to a client that understands the extra fields.
                            let structured = structured_note(n, list.iter().copied());
                            let action = if structured { Value::Null } else { json!("resolveNote") };
                            (n.value["revision"].clone(), action)
                        }),
                    "parent" => None,
                    part => self.books.get(object).filter(|b| !b.deleted).map(|b| {
                        let action = if part == "plan" {
                            // Only the fields resolvePlan can keep. Unrelated book
                            // extensions need not fit in a conflict review.
                            current = json!({});
                            patch(&mut current, b.current(), &["status", "started", "finished"]);
                            json!("resolvePlan")
                        } else {
                            Value::Null
                        };
                        (b.heads[part].clone(), action)
                    }),
                }.unwrap_or((Value::Null, Value::Null));
                let mut alternatives: Vec<Value> = list
                    .iter()
                    .map(|c| json!({"operation": c.row["operation"], "candidate": c.row["candidate"],
                                    "authorLabel": c.row["authorLabel"], "origin": c.row["origin"],
                                    "clock": c.row["clock"]}))
                    .collect();
                alternatives.sort_by(|a, b| s(a, "operation").cmp(s(b, "operation")));
                alternatives.dedup_by(|a, b| a["operation"] == b["operation"]);
                let resolves: Vec<Value> = alternatives.iter().map(|a| a["operation"].clone()).collect();
                out.push(json!({"object": object, "book": book, "title": title, "component": component,
                                "head": head, "current": current, "resolves": resolves, "alternatives": alternatives,
                                "resolve": resolve}));
            }
        }
        out
    }
    /// Mark the active conflicts of `id` that `which` picks as resolved, and keep the counts.
    fn settle(&mut self, id: &str, which: impl Fn(&Conflict) -> bool) {
        let Some(conflicts) = self.conflicts.get_mut(id) else {
            return;
        };
        for c in conflicts.iter_mut().filter(|c| c.active && which(c)) {
            c.active = false;
            c.row["resolved"] = json!(true);
            if let Some(book) = &c.book {
                if let Some(count) = self.book_conflicts.get_mut(book) {
                    *count = count.saturating_sub(1);
                }
            }
            self.active_conflicts = self.active_conflicts.saturating_sub(1);
            if let Some(count) = self.conflict_counts.get_mut(id) {
                *count = count.saturating_sub(1);
            }
        }
    }
    fn conflict(&mut self, op: &AdmittedOperation, component: &str, found: Value) {
        let id = s(&op.payload, "id");
        let row = json!({"operation":op.id,"component":component,"expected":op.payload.get("expect"),"found":found,"candidate":op.payload,"author":op.author,"authorLabel":op.author_label,"origin":op.origin,"clock":op.clock,"historical":false,"resolved":false});
        let book = if op.kind.ends_with("Note") {
            self.notes
                .get(id)
                .map(|n| s(&n.value, "book").to_owned())
                .or_else(|| op.payload["book"].as_str().map(str::to_owned))
        } else {
            Some(id.to_owned())
        };
        if let Some(parent) = &book {
            *self.book_conflicts.entry(parent.clone()).or_default() += 1;
        }
        self.conflicts.entry(id.into()).or_default().push(Conflict {
            row,
            book,
            active: true,
        });
        *self.conflict_counts.entry(id.into()).or_default() += 1;
        self.active_conflicts += 1;
        if component == "text" {
            if let Some(n) = self.notes.get_mut(id) {
                n.alternatives.insert(op.id.clone());
            }
        }
    }
    fn index(&mut self, id: &str, insert: bool) {
        let Some(b) = self.books.get(id).filter(|b| !b.deleted) else {
            return;
        };
        for k in b.index_keys() {
            let set = self.indexes.entry(k).or_default();
            if insert {
                set.insert(b.added.clone());
            } else {
                set.remove(&b.added);
            }
        }
        let status = s(b.current(), "status").to_owned();
        let count = self.by_status.entry(status.clone()).or_default();
        if insert {
            *count += 1
        } else {
            *count -= 1
        }
        if status == "finished" {
            let count = self
                .years
                .entry(year(b.current()).map_or_else(|| "undated".into(), |y| format!("{y:04}")))
                .or_default();
            if insert {
                *count += 1
            } else {
                *count -= 1
            }
        }
        if let Some(key) = b.value["catalogKey"].as_str() {
            let set = self.catalog.entry(key.into()).or_default();
            if insert {
                set.insert(id.into());
            } else {
                set.remove(id);
            }
        }
    }
    fn activity(&mut self, book: &str, op: &AdmittedOperation) {
        if let Some(b) = self.books.get_mut(book) {
            b.heads["activity"] = json!(op.id);
            stamp(&mut b.value, op);
        }
    }
}
impl ReadingBooks {
    /// Apply with the signer's authenticated grant kind, supplied by the engine, never payload JSON.
    /// Pass `None` if unavailable; `setCopyLoan` then records an invalid diagnostic and has no effect.
    pub fn apply_with_member_kind(
        &self,
        state: &mut BooksState,
        op: &AdmittedOperation,
        kind: Option<MemberKind>,
    ) {
        state.prefix = hash(&(state.prefix.as_str(), op));
        if specs::fields(&op.kind).is_none() {
            return;
        }
        if !validate(&op.kind, &op.payload) {
            state.invalid(op, "invalidPayload");
            return;
        }
        if op.kind == "setCopyLoan" && !matches!(kind, Some(MemberKind::App | MemberKind::Device)) {
            state.invalid(op, "authenticatedAppOrDeviceRequired");
            return;
        }
        let id = s(&op.payload, "id");
        if op.kind.ends_with("Note") {
            self.note(state, op);
            return;
        }
        if op.kind == "addBook" {
            if let Some(b) = state.books.get(id) {
                if !b.deleted && b.creation == op.payload {
                    return;
                }
                state.conflict(op, "metadata", b.heads["metadata"].clone());
                return;
            }
            let mut value = json!({"id":id,"fraction":0,"page":null});
            patch(
                &mut value,
                &op.payload,
                &[
                    "title",
                    "creator",
                    "isbn",
                    "pages",
                    "coverID",
                    "cover",
                    "publicationYear",
                    "catalogKey",
                ],
            );
            extensions(&mut value, op);
            stamp(&mut value, op);
            state.books.insert(id.into(),Book{value,heads:json!({"metadata":op.id,"plan":op.id,"progress":null,"loan":null,"activity":op.id}),readings:vec![json!({"id":op.id,"status":"unplanned","started":null,"finished":null,"revision":op.id,"extensions":{}})],loan:None,holding:None,deleted:false,added:order(op,id),creation:op.payload.clone(),note_count:0,suggested:op.payload.get("suggestedBy").map(|_| Suggested::of(op, true))});
            state.index(id, true);
            return;
        }
        let component = match op.kind.as_str() {
            "editBook" => "metadata",
            "setPlan" | "resolvePlan" => "plan",
            "setHolding" => "holding",
            "position" => "progress",
            "setCopyLoan" => "loan",
            _ => "activity",
        };
        let Some(book) = state.books.get(id) else {
            state.conflict(op, component, Value::Null);
            return;
        };
        if op.kind == "setCopyLoan" && !book.deleted {
            let receipt = hash(&(op.author.as_str(), s(&op.payload, "requestID")));
            if let Some(prior) = state.receipts.get(&receipt) {
                if prior == &logical_loan(&op.payload) {
                    return;
                }
                state.conflict(op, "loan", book.heads["loan"].clone());
                return;
            }
        }
        // Keeping a plan names exactly the alternatives the person was shown: a set that has
        // since changed is a conflict of its own, never a silent overwrite.
        let wrong_set = op.kind == "resolvePlan" && {
            let shown = state.active_plan_alternatives(id);
            shown.is_empty() || op.payload["resolves"] != json!(shown)
        };
        // A position states none, so one that carries an `expect` of its own means nothing by it.
        if book.deleted || (op.kind != "position" && stale(op, &book.heads[component])) || wrong_set {
            let head = book.heads[component].clone();
            state.conflict(op, component, head);
            return;
        }
        state.index(id, false);
        if let Some(book) = state.books.get_mut(id) {
            match op.kind.as_str() {
                "editBook" => patch(
                    &mut book.value,
                    &op.payload,
                    &[
                        "title",
                        "creator",
                        "isbn",
                        "pages",
                        "coverID",
                        "cover",
                        "publicationYear",
                        "catalogKey",
                    ],
                ),
                "deleteBook" => book.deleted = true,
                "setPlan" => {
                    if op.payload["reread"] == true {
                        book.readings.push(
                            json!({"id":op.id,"started":null,"finished":null,"extensions":{}}),
                        );
                    }
                    if let Some(r) = book.readings.last_mut() {
                        patch(r, &op.payload, &["status", "started", "finished"]);
                        r["revision"] = json!(op.id);
                        extensions(r, op);
                    }
                }
                "resolvePlan" => {
                    if let Some(r) = book.readings.last_mut() {
                        patch(r, &op.payload, &["status", "started", "finished"]);
                        r["revision"] = json!(op.id);
                        extensions(r, op);
                    }
                }
                "position" => {
                    patch(&mut book.value, &op.payload, &["fraction", "page"]);
                }
                "setHolding" => {
                    let holding = book.holding.get_or_insert_with(|| json!({}));
                    patch(holding, &op.payload, &["ownership", "format", "via", "place"]);
                }
                "setCopyLoan" => {
                    let mut loan = json!({});
                    patch(
                        &mut loan,
                        &op.payload,
                        &["status", "requestID", "reflection", "proposal"],
                    );
                    extensions(&mut loan, op);
                    stamp(&mut loan, op);
                    book.loan = Some(loan);
                    state.receipts.insert(
                        hash(&(op.author.as_str(), s(&op.payload, "requestID"))),
                        logical_loan(&op.payload),
                    );
                }
                _ => {}
            }
            extensions(&mut book.value, op);
            if op.payload.get("suggestedBy").is_some() {
                let Reverse(adder) = &book.added.1;
                let by_adder = *adder == op.author && book.suggested.as_ref().is_some_and(|s| s.by_adder);
                book.suggested = Some(Suggested::of(op, by_adder));
            }
            book.heads[component] = json!(op.id);
        }
        if op.kind == "resolvePlan" {
            state.settle(id, |c| s(&c.row, "component") == "plan");
        }
        state.activity(id, op);
        state.index(id, true);
    }
    fn note(&self, state: &mut BooksState, op: &AdmittedOperation) {
        let id = s(&op.payload, "id");
        if op.kind == "addNote" {
            if let Some(n) = state.notes.get(id) {
                if !n.deleted
                    && n.creation == op.payload
                    && state
                        .books
                        .get(s(&n.value, "book"))
                        .is_some_and(|b| !b.deleted)
                {
                    return;
                }
                state.conflict(op, "text", n.value["revision"].clone());
                return;
            }
            let parent = s(&op.payload, "book");
            if state.books.get(parent).is_none_or(|b| b.deleted) {
                state.conflict(op, "parent", Value::Null);
                return;
            }
            let mut value = json!({});
            patch(
                &mut value,
                &op.payload,
                &["id", "book", "text", "quote", "location"],
            );
            extensions(&mut value, op);
            stamp(&mut value, op);
            value["created"] = json!(op.created);
            let added = order(op, id);
            state.notes.insert(
                id.into(),
                Note {
                    value,
                    deleted: false,
                    added: added.clone(),
                    creation: op.payload.clone(),
                    alternatives: BTreeSet::new(),
                },
            );
            state
                .note_index
                .entry(parent.into())
                .or_default()
                .insert(added);
            if let Some(b) = state.books.get_mut(parent) {
                b.note_count += 1;
            }
            state.activity(parent, op);
            return;
        }
        let Some(n) = state.notes.get(id) else {
            state.conflict(op, "text", Value::Null);
            return;
        };
        let parent = s(&n.value, "book").to_owned();
        let wrong_set = op.kind == "resolveNote" && op.payload["resolves"] != json!(n.alternatives);
        if n.deleted
            || state.books.get(&parent).is_none_or(|b| b.deleted)
            || stale(op, &n.value["revision"])
            || wrong_set
        {
            state.conflict(op, "text", n.value["revision"].clone());
            return;
        }
        if let Some(n) = state.notes.get_mut(id) {
            if op.kind == "deleteNote" {
                n.deleted = true;
                if let Some(set) = state.note_index.get_mut(&parent) {
                    set.remove(&n.added);
                }
                if let Some(b) = state.books.get_mut(&parent) {
                    b.note_count -= 1;
                }
            } else {
                n.value["text"] = op.payload["text"].clone();
            }
            if op.kind == "resolveNote" {
                if let Some(conflicts) = state.conflicts.get_mut(id) {
                    for c in conflicts {
                        if c.active && n.alternatives.contains(s(&c.row, "operation")) {
                            c.active = false;
                            c.row["resolved"] = json!(true);
                            if let Some(book) = &c.book {
                                if let Some(count) = state.book_conflicts.get_mut(book) {
                                    *count -= 1;
                                }
                            }
                            state.active_conflicts -= 1;
                            if let Some(count) = state.conflict_counts.get_mut(id) {
                                *count -= 1;
                            }
                        }
                    }
                }
                n.alternatives.clear();
            }
            extensions(&mut n.value, op);
            stamp(&mut n.value, op);
        }
        state.activity(&parent, op);
    }
}
fn logical_loan(p: &Value) -> Value {
    let mut p = p.clone();
    if let Some(o) = p.as_object_mut() {
        o.remove("expect");
    }
    p
}
impl Reducer for ReadingBooks {
    type State = BooksState;
    fn apply(&self, state: &mut BooksState, op: &AdmittedOperation) {
        self.apply_with_member_kind(state, op, None)
    }
    fn query(&self, state: &BooksState, name: &str, args: &Value) -> colophon_core::Result<Value> {
        if name == "marks" {
            return Ok(colophon_core::marks::page(state.marks(), args));
        }
        query::query(state, name, args)
    }
}

impl BooksState {
    /// Every live note on a live book as a shared mark (`colophon_core::marks`).
    pub(crate) fn marks(&self) -> Vec<colophon_core::marks::Mark> {
        use colophon_core::marks::{mark, Attribution};
        self.notes
            .iter()
            .filter(|(_, n)| !n.deleted)
            .filter(|(_, n)| self.books.get(s(&n.value, "book")).is_some_and(|b| !b.deleted))
            .map(|(id, n)| {
                let v = &n.value;
                let location = v["location"].as_str().filter(|l| !l.is_empty());
                // Several notes can share a page. Keep the display location in place, separate from the target.
                let reference = json!({
                    "namespace": "reading.books", "kind": "book", "id": s(v, "book"), "anchor": {"note": id}
                });
                let mut mark = mark(
                    reference,
                    id,
                    v["quote"].as_str(),
                    v["text"].as_str(),
                    location.map(str::to_owned),
                    v["extensions"]["via"].as_str(),
                    Attribution {
                        author: s(v, "author"),
                        author_label: &v["authorLabel"],
                        origin: s(v, "origin"),
                        clock: n.added.0 .0,
                        revision: &n.added.2 .0,
                        at: v.get("created").cloned().unwrap_or(Value::Null),
                    },
                );
                // By who added it, not by who changed it last.
                mark.order.1.clone_from(&n.added.1 .0);
                mark
            })
            .collect()
    }
    pub(crate) fn identity_exists(&self, category: &str, id: &str) -> bool {
        match category {
            "book" => self.books.contains_key(id),
            "note" => self.notes.contains_key(id),
            _ => false,
        }
    }
}

impl ModuleState for BooksState {
    fn clone_box(&self) -> Box<dyn ModuleState> {
        Box::new(self.clone())
    }

    fn apply(&mut self, op: &AdmittedOperation, author: &AuthorContext, _baseline: bool) {
        ReadingBooks.apply_with_member_kind(self, op, Some(author.kind));
    }

    fn query(&self, name: &str, args: &Value) -> colophon_core::Result<Value> {
        ReadingBooks.query(self, name, args)
    }

    fn identity_exists(&self, category: &str, id: &str) -> bool {
        self.identity_exists(category, id)
    }

    fn check_acceptance(&self, proposals: &[(&str, &Value)]) -> colophon_core::Result<()> {
        for &(kind, payload) in proposals {
            if !matches!(kind, "editNote" | "resolveNote") {
                continue;
            }
            let id = s(payload, "id");
            // Check the original target. An add in this same batch cannot supply a
            // missing target: its fields have never been reviewed as the current note.
            let Some(n) = self.notes.get(id).filter(|n| !n.deleted) else {
                return Err(colophon_core::Error("This note is unavailable.".into()));
            };
            if self.books.get(s(&n.value, "book")).is_none_or(|b| b.deleted) {
                return Err(colophon_core::Error("The book is unavailable.".into()));
            }
            let rows = self
                .conflicts
                .get(id)
                .into_iter()
                .flatten()
                .filter(|c| c.active && s(&c.row, "component") == "text");
            // A second add can introduce an alternative absent from this review.
            // Settle it separately. Ordinary stale edits still become conflicts.
            if kind == "resolveNote"
                && proposals.iter().any(|&(k, p)| k == "addNote" && s(p, "id") == id)
            {
                return Err(colophon_core::Error(
                    "Review the new note before choosing between versions.".into(),
                ));
            }
            if structured_payload(payload)
                || (kind == "editNote" && payload.get("resolves").is_some())
                || structured_note(n, rows)
            {
                return Err(colophon_core::Error(
                    "Decline this suggestion or edit the note directly in its original app.".into(),
                ));
            }
        }
        Ok(())
    }

    fn conflict_count(&self) -> usize {
        self.conflicts.values().map(Vec::len).sum()
    }

    // Only these can be answered.
    fn choices(&self) -> usize {
        self.conflicts.values().filter(|of| of.iter().any(|c| c.active && matches!(s(&c.row, "component"), "text" | "plan"))).count()
    }

    fn settle(&self, place: &colophon_core::merge::Place, words: &[colophon_core::merge::Word]) -> Option<(String, Value)> {
        merge::settle(self, place, words)
    }

    fn checkpoint(&self) -> colophon_core::Result<Box<serde_json::value::RawValue>> {
        Ok(serde_json::value::to_raw_value(self)?)
    }
}
