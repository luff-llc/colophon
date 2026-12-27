//! Two large libraries, made at random from a seed, go through everything a person does with
//! their real ones: a rehearsal, the move of the first, the second brought in, both closed, and
//! lost connections on the way. What arrived is read through the ordinary queries and compared
//! here, in plain values, so the tool's own `ok` is not what proves it.
//!
//! `COLOPHON_BIG_SEEDS=n` runs n more seeds, and `COLOPHON_BIG_SEED=s` only the seed s. A seed
//! fixes the choices made and which requests are lost. Keys and nonces are new in every run, so
//! what two devices write at one clock may come in another order, and what follows then differs a
//! little: run a seed that failed more than once before you call it gone.
#![allow(clippy::unwrap_used, clippy::panic, dead_code)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;

use colophon_cli::args;
use colophon_cli::commands::Reply;
use colophon_cli::error::CliResult;
use colophon_cli::host::{Env, Session};
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::blobs::BlobRead;
use colophon_core::domain::AgentPolicy;
use colophon_core::model::{NamespaceView, Outcome};
use colophon_core::records::{canonical, digest};
use colophon_core::v05::account::{finish_request, prepare_request, Account, Identity};
use colophon_core::v05::engine::exchange::{Method, Request, Response};
use colophon_core::v05::history::Objects;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::records::Level;
use colophon_core::v05::write::calls::RequestSpec;
use colophon_core::v05::write::{format_date, SignatureResult};
use serde_json::{json, Map, Value};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use support::{Host, SimHome, Wire, SEC, T0};

include!("rehearsal_support/rig.rs");

const BOOKS: &str = "reading.books";
const SAVED: &str = "reading.saved";
const NOTES: &str = "notes";
const PODCASTS: &str = "listening.podcasts";
const PROJECTS: &str = "reading.projects";
const MODULES: [&str; 4] = [BOOKS, SAVED, NOTES, PODCASTS];
/// The seeds of an ordinary run.
const SEEDS: [u64; 3] = [1, 2, 3];
/// Rounds in which every device writes, and the most writes of one device in a round.
const ROUNDS: usize = 4;
const WRITES: usize = 28;

// ------------------------------------------------------------------------------------------
// Chance

/// SplitMix64.
struct Rand(u64);
impl Rand {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    /// True once in `n` times.
    fn once(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
    fn some<T: Clone>(&mut self, of: &[T]) -> Option<T> {
        (!of.is_empty()).then(|| self.pick(of).clone())
    }
    fn words(&mut self) -> String {
        const WORDS: [&str; 16] = ["river", "Ω mega", "slow", "\"quoted\"", "paper", "ночь", "three", "line\nbreak",
            "0123abcd", "lamp", "活着", "north", "glass", "o'clock", "{brace}", "salt"];
        (0..1 + self.below(4)).map(|_| *self.pick(&WORDS)).collect::<Vec<_>>().join(" ")
    }
    fn day(&mut self) -> String {
        format!("20{:02}-{:02}-{:02}", 10 + self.below(16), 1 + self.below(12), 1 + self.below(28))
    }
}

// ------------------------------------------------------------------------------------------
// A device or an agent, and what it writes

struct Actor {
    s: Session,
    root: PathBuf,
    ai: bool,
    /// Let in for some parts only, which the law gives no live values.
    limited: bool,
}

fn open(rig: &Rig, root: &Path, library: &str, name: &str) -> Session {
    let dir = colophon_cli::dir::MemberDir::new(root, library, name).unwrap();
    Session::open(&rig.env(root), dir).unwrap()
}

fn ask(s: &Session, ns: &str, query: &str, args: Value) -> Value {
    match s.engine.query(ns, query, args.clone()).unwrap() {
        Outcome::Success { value, .. } => value,
        Outcome::Failure { reason, detail, .. } => panic!("{ns} {query} {args}: {reason}: {detail}"),
    }
}

fn view(s: &Session, ns: &str) -> NamespaceView {
    match s.engine.view(ns).unwrap() {
        Outcome::Success { value, .. } => value,
        Outcome::Failure { reason, detail, .. } => panic!("{ns}: {reason}: {detail}"),
    }
}

/// A place in the text that a source or transcript has.
fn passage(r: &mut Rand) -> Value {
    json!({"kind": "text", "passageID": "p1", "startUTF16": r.below(50), "lengthUTF16": 5, "quote": "hello"})
}

fn file_of(text: &str) -> Value {
    json!({"digest": digest(text.as_bytes()), "size": text.len(), "mediaType": "text/plain"})
}

/// The values of a list or map of records.
fn rows(of: &Value) -> Vec<Value> {
    match of {
        Value::Array(rows) => rows.clone(),
        Value::Object(map) => map.values().cloned().collect(),
        _ => Vec::new(),
    }
}

/// Records that both libraries have and that stay as they were made: the even ones.
fn kept_alike(id: &str) -> bool {
    id.starts_with("both-") && id.ends_with(['0', '2', '4', '6', '8'])
}

/// What one library writes. Every payload fits its module's own schema, which the write checks.
struct Maker {
    tag: &'static str,
    made: usize,
    agent: String,
}

type Op = (&'static str, &'static str, Value);

impl Maker {
    /// A new ID, one in four of a record that the other library may have too.
    fn id(&mut self, r: &mut Rand, what: &str) -> String {
        if r.once(4) {
            return format!("both-{what}-{}", r.below(8));
        }
        self.own(what)
    }
    /// A new ID in a record that has a home of its own, such as a cell in its notebook. Both libraries
    /// can have one of them only inside a record that both have: with another home there, the change
    /// has no effect in the kept library, and nothing is brought in at all.
    fn inside(&mut self, r: &mut Rand, what: &str, of: &Value) -> String {
        match of.as_str().filter(|of| of.starts_with("both-")) {
            Some(of) if r.once(2) => format!("{of}-{what}-{}", 1 + 2 * r.below(3)),
            _ => self.own(what),
        }
    }
    fn own(&mut self, what: &str) -> String {
        self.made += 1;
        format!("{}-{what}-{}", self.tag, self.made)
    }
    /// Words for a new record: those of its ID where both libraries make it alike.
    fn text(&self, r: &mut Rand, id: &str) -> String {
        if kept_alike(id) { format!("The same {id}") } else { format!("{} {}", self.tag, r.words()) }
    }

    fn op(&mut self, r: &mut Rand, a: &Actor) -> Option<Op> {
        match r.below(12) {
            0..=2 => self.books(r, a).map(|(kind, p)| (BOOKS, kind, p)),
            3..=5 => self.saved(r, a).map(|(kind, p)| (SAVED, kind, p)),
            6..=7 => self.notes(r, a).map(|(kind, p)| (NOTES, kind, p)),
            8..=9 => self.podcasts(r, a).map(|(kind, p)| (PODCASTS, kind, p)),
            _ => self.declared(r, a),
        }
    }

    fn books(&mut self, r: &mut Rand, a: &Actor) -> Option<(&'static str, Value)> {
        let state = ask(&a.s, BOOKS, "read", json!({}));
        let live = |of: &str, one: &str| rows(&state[of]).into_iter()
            .filter(|v| v["deleted"] != true && !kept_alike(v[one]["id"].as_str().unwrap())).collect::<Vec<_>>();
        let (books, notes) = (live("books", "book"), live("notes", "note"));
        let choice = r.below(16);
        if choice < 3 || books.is_empty() {
            let id = self.id(r, "book");
            let mut p = json!({"id": id, "title": self.text(r, &id), "creator": self.text(r, &id)});
            if !kept_alike(&id) && r.once(2) {
                p["pages"] = json!(1 + r.below(900));
                p["isbn"] = json!(format!("978{}", r.below(1_000_000)));
                p["cover"] = json!({"url": "https://example.org/cover.jpg", "source": "page"});
                p["note of an app"] = json!({"kept": r.below(9)});
            }
            return (state["books"].get(&id).is_none() || r.once(8)).then_some(("addBook", p));
        }
        let book = r.some(&books)?;
        let id = &book["book"]["id"];
        let head = |r: &mut Rand, mut p: Value, head: &Value| {
            if r.below(4) != 0 {
                p["expect"] = head.clone();
            }
            p
        };
        let status = *r.pick(&["unplanned", "wantToRead", "reading", "paused", "finished", "doneEnough", "abandoned"]);
        Some(match choice {
            3..=4 => {
                let p = json!({"id": id, "title": self.text(r, ""), "publicationYear": 1900 + r.below(120)});
                ("editBook", head(r, p, &book["heads"]["metadata"]))
            }
            5 => ("editBook", json!({"id": id, "pages": null, "expect": book["heads"]["metadata"]})),
            6 => {
                let mut p = json!({"id": id, "status": status, "started": r.day()});
                if r.once(3) {
                    p["reread"] = json!(true);
                }
                ("setPlan", head(r, p, &book["heads"]["plan"]))
            }
            7 => {
                let aside = rows(&ask(&a.s, BOOKS, "openConflicts", json!({}))["value"]["rows"]).into_iter()
                    .find(|c| c["resolve"] == "resolvePlan" && !kept_alike(c["object"].as_str().unwrap()))?;
                ("resolvePlan", json!({"id": aside["object"], "status": status, "finished": "2024", "expect": aside["head"],
                    "resolves": aside["resolves"]}))
            }
            8 => {
                let mut p = json!({"id": id, "ownership": r.pick(&["owned", "borrowed", "library", "service", "none"])});
                if r.once(2) {
                    p["format"] = json!(r.pick(&["print", "ebook", "audiobook"]));
                    p["place"] = json!("Shelf");
                }
                ("setHolding", head(r, p, &book["heads"].get("holding").cloned().unwrap_or(Value::Null)))
            }
            9 => ("position", json!({"id": id, "fraction": r.below(101) as f64 / 100.0, "page": r.below(500)})),
            10..=11 => {
                let note = self.inside(r, "mark", id);
                let p = json!({"id": note, "book": id, "text": self.text(r, &note), "quote": "A quote", "location": "p. 7"});
                return state["notes"].get(&note).is_none().then_some(("addNote", p));
            }
            12 => {
                let note = r.some(&notes)?;
                let p = json!({"id": note["note"]["id"], "text": self.text(r, "")});
                ("editNote", head(r, p, &note["note"]["revision"]))
            }
            13 => {
                let note = notes.iter().find(|n| !rows(&n["alternatives"]).is_empty())?;
                ("resolveNote", json!({"id": note["note"]["id"], "text": self.text(r, ""), "expect": note["note"]["revision"],
                    "resolves": note["alternatives"]}))
            }
            14 if r.once(2) => ("deleteNote", json!({"id": r.some(&notes)?["note"]["id"]})),
            14 => ("setCopyLoan", json!({"id": id, "status": "needsReturn", "requestID": self.own("loan"), "expect": book["loan"]["revision"]})),
            _ if r.once(3) => ("deleteBook", json!({"id": id, "expect": book["heads"]["activity"]})),
            _ => return None,
        })
    }

    fn saved(&mut self, r: &mut Rand, a: &Actor) -> Option<(&'static str, Value)> {
        let state = ask(&a.s, SAVED, "read", json!({}));
        let items: Vec<_> = rows(&state["items"]).into_iter()
            .filter(|v| v["deleted"] != true && !kept_alike(v["id"].as_str().unwrap())).collect();
        let choice = r.below(24);
        if choice < 3 || items.is_empty() {
            let id = self.id(r, "link");
            let mut p = json!({"id": id, "url": format!("https://example.org/{id}"), "title": self.text(r, &id)});
            if !kept_alike(&id) && r.once(3) {
                p["consumption"] = json!("inProgress");
                p["retention"] = json!("chosen");
                p["app"] = json!({"kept": true});
            }
            let there = rows(&state["items"]).iter().any(|v| v["id"] == id.as_str());
            return (!there || r.once(8)).then_some(("capture", p));
        }
        let item = r.some(&items)?["id"].clone();
        let detail = ask(&a.s, SAVED, "item", json!({"id": item}))["value"].clone();
        let heads = &detail["heads"];
        let sources: Vec<_> = rows(&state["sources"]).into_iter().filter(|s| s["item"] == item).collect();
        // The threads of one item, open and with one head.
        let threads: Vec<(String, Value)> = state["annotations"].as_object().into_iter().flatten()
            .filter(|(_, g)| g["deleted"] != true && items.iter().any(|i| i["id"] == g["item"]))
            .map(|(id, g)| (id.clone(), g.clone())).collect();
        let manifest = |text: &str, origin: Value| {
            let mut m = json!({"original": file_of(text), "metadata": file_of(&format!("about {text}")), "mediaType": "text/plain",
                "origin": origin, "capturedAt": "2026-01-02T03:04:05Z", "extractionVersion": 1, "coverage": "whole"});
            m["id"] = json!(colophon_saved::source_id(&m).unwrap());
            m
        };
        Some(match choice {
            3 => ("setState", json!({"id": item, "consumption": r.pick(&["notStarted", "inProgress", "doneEnough", "completed", "abandoned"]),
                "retention": r.pick(&["captured", "saved", "chosen", "resurface", "released"]), "expect": heads["state"]})),
            4 => ("setState", json!({"id": item, "state": r.pick(&["reading", "read", "unread"])})),
            5..=6 => {
                let mut p = json!({"id": item, "title": self.text(r, ""), "creator": r.words(), "summary": r.words(),
                    "tags": [r.words(), "common"], "collection": "Shelf"});
                if r.below(3) != 0 {
                    p["expect"] = heads["metadata"].clone();
                }
                ("editMetadata", p)
            }
            7 if r.once(3) => ("delete", json!({"id": item, "expectActivity": heads["activity"]})),
            7..=8 => {
                let text = if r.once(4) { format!("shared source {}", r.below(3)) } else { self.own("source") };
                let m = manifest(&text, json!({"kind": "import"}));
                ("retainSource", json!({"id": m["id"], "item": item, "manifest": m, "select": true, "expect": heads["source"]}))
            }
            9 => ("selectSource", json!({"item": item, "source": r.some(&sources)?["id"], "expect": heads["source"]})),
            10 => ("position", json!({"item": item, "source": r.some(&sources)?["id"], "expect": heads["position"],
                "position": {"kind": "passage", "id": "p1", "offsetUTF16": r.below(400)}})),
            11..=12 => {
                let id = self.inside(r, "thread", &item);
                (state["annotations"].get(&id).is_none()).then_some(())?;
                ("reviseAnnotation", json!({"id": id, "thread": id, "item": item, "source": r.some(&sources)?["id"], "parents": [],
                    "action": "create", "anchor": passage(r), "text": self.text(r, "")}))
            }
            13 => {
                let (thread, g) = r.some(&threads)?;
                let several = rows(&g["heads"]).len() > 1;
                let action = if several { "resolve" } else if r.once(4) { "delete" } else { "edit" };
                let anchor = g["nodes"].as_object()?.values().next()?["anchor"].clone();
                ("reviseAnnotation", json!({"id": self.own("revision"), "thread": thread, "item": g["item"], "source": g["source"],
                    "parents": g["heads"], "action": action, "anchor": anchor, "text": self.text(r, "")}))
            }
            14 => {
                let (thread, g) = r.some(&threads)?;
                let tag = *r.pick(&["idea", "later"]);
                ("tagAnnotations", json!({"id": self.own("tagging"), "threads": [thread], "tag": tag, "included": !r.once(4),
                    "expect": g["tags"][tag]["revision"]}))
            }
            15..=16 => {
                let feeds: Vec<_> = rows(&state["feeds"]);
                let Some(feed) = r.some(&feeds).filter(|_| choice == 15) else {
                    let id = self.id(r, "feed");
                    state["feeds"].get(&id).is_none().then_some(())?;
                    return Some(("followFeed", json!({"id": id, "url": format!("https://example.org/{id}.xml"), "title": self.text(r, &id),
                        "folders": [["News", "Daily"]]})));
                };
                let (id, head) = (&feed["value"]["id"], &feed["value"]["revision"]);
                if kept_alike(id.as_str()?) {
                    return None;
                }
                if feed["value"]["followed"] != true {
                    ("followFeed", json!({"id": id, "url": feed["value"]["url"], "title": "Again", "folders": [], "expect": head}))
                } else {
                    match r.below(3) {
                        0 => ("unfollowFeed", json!({"id": id, "expect": head})),
                        1 => ("organizeFeed", json!({"id": id, "folders": [["Other"]], "expect": head})),
                        _ => {
                            let entry = self.own("entry");
                            ("refreshFeed", json!({"id": id, "expect": head, "response": file_of(&entry), "entries": [{"id": entry,
                                "title": self.text(r, ""), "publisherIdentity": entry, "author": "A", "summary": r.words()}]}))
                        }
                    }
                }
            }
            17 => {
                let views: Vec<(String, Value)> = state["savedViews"].as_object().into_iter().flatten()
                    .filter(|(_, g)| g["deleted"] != true).map(|(id, g)| (id.clone(), g.clone())).collect();
                let id = self.own("view");
                let (view, parents, deleted) = match r.some(&views) {
                    Some((view, g)) if r.once(2) => (view, g["heads"].clone(), r.once(4)),
                    _ => (id.clone(), json!([]), false),
                };
                ("reviseView", json!({"id": id, "view": view, "parents": parents, "name": "View", "deleted": deleted,
                    "query": {"version": 2, "shelf": "all", "search": r.words(), "sort": "newest"}}))
            }
            18 => {
                let id = self.own("review");
                if r.once(4) {
                    return Some(("changeReview", json!({"id": id, "action": r.pick(&["enable", "disable"])})));
                }
                let (thread, g) = r.some(&threads)?;
                match r.below(3) {
                    0 => ("changeReview", json!({"id": id, "action": r.pick(&["exclude", "include"]), "thread": thread})),
                    _ => ("changeReview", json!({"id": id, "action": r.pick(&["revisited", "passed"]), "thread": thread,
                        "annotation": g["heads"][0]})),
                }
            }
            19 => {
                let evidence = json!([{"source": r.some(&sources)?["id"],
                    "anchor": {"kind": "unresolved", "quote": "hello", "location": "top", "reason": "moved"}}]);
                ("keepAnswer", json!({"id": self.own("answer"), "question": self.text(r, ""), "evidence": evidence,
                    "claims": [{"text": self.text(r, ""), "citations": evidence}], "engine": "e", "runtime": "r", "promptRevision": "1"}))
            }
            20 => {
                let answer = r.some(&rows(&state["answers"]))?["id"].clone();
                let heads = state["visibility"][answer.as_str()?].get("heads").cloned().unwrap_or(json!([]));
                ("setAnswerVisibility", json!({"id": self.own("visibility"), "answer": answer, "parents": heads, "hidden": r.once(2)}))
            }
            21 => {
                let id = self.own("connection");
                let target = r.some(&items)?["id"].clone();
                if target == item {
                    return None;
                }
                ("reviseConnection", json!({"id": id, "connection": id, "parents": [], "source": {"kind": "item", "item": item},
                    "target": {"kind": "item", "item": target}, "relation": "supports", "reason": r.words(), "retracted": false}))
            }
            22 => {
                let publication = *r.pick(&["weekly", "monthly", "own"]);
                let publication = if publication == "own" { format!("{}-paper", self.tag) } else { publication.into() };
                ("setMagazineSubscription", json!({"id": self.own("subscription"), "status": r.pick(&["active", "paused"]), "plan": "print",
                    "expect": state["subscriptions"][&publication]["revision"], "publication": publication}))
            }
            _ if r.once(2) => {
                let raw = file_of(&self.own("export"));
                ("retainSourceMetadata", json!({"id": self.own("metadata"), "item": item, "kind": "readerMetadata", "raw": raw,
                    "value": {"version": 1, "provenance": {"version": 1, "documentID": "d", "sourceRecordDigest": "a".repeat(64),
                        "rawExport": raw, "importedAt": "2026-01-02T03:04:05Z"},
                        "values": {"title": r.words(), "author": "A", "summary": "", "sourceName": "S", "tags": ["t"]}}}))
            }
            _ => {
                let text = self.own("page");
                let mut m = manifest(&text, json!({"kind": "browserExtraction"}));
                m.as_object_mut()?.remove("original");
                m["id"] = json!(colophon_saved::source_id(&m).unwrap());
                ("captureReading", json!({"id": self.own("checkpoint"), "item": item, "source": m, "expect": heads["activity"],
                    "position": {"kind": "passage", "id": "p1", "offsetUTF16": 3},
                    "notes": [{"id": self.own("thread"), "anchor": passage(r), "text": self.text(r, "")}]}))
            }
        })
    }

    fn notes(&mut self, r: &mut Rand, a: &Actor) -> Option<(&'static str, Value)> {
        let state = ask(&a.s, NOTES, "read", json!({}));
        let open = |of: &str| rows(&state[of]).into_iter()
            .filter(|v| v["deleted"] != true && !kept_alike(v["id"].as_str().unwrap())).collect::<Vec<_>>();
        let (books, cells, entries) = (open("notebooks"), open("cells"), open("entries"));
        let there = |of: &str, id: &str| rows(&state[of]).iter().any(|v| v["id"] == id);
        let choice = r.below(18);
        if choice < 2 || books.is_empty() {
            let id = self.id(r, "notebook");
            let p = json!({"id": id, "title": self.text(r, &id), "kind": "lecture"});
            return (!there("notebooks", &id) || r.once(8)).then_some(("createNotebook", p));
        }
        let book = r.some(&books)?;
        let of_book = |of: &[Value]| of.iter().filter(|v| v["notebook"] == book["id"]).cloned().collect::<Vec<_>>();
        let (cells, entries) = (of_book(&cells), of_book(&entries));
        let notebook = &book["id"];
        Some(match choice {
            2 => ("renameNotebook", json!({"id": notebook, "title": self.text(r, ""), "expect": book["revision"]})),
            3 => ("archiveNotebook", json!({"id": notebook, "archived": r.once(2)})),
            4..=6 => {
                let id = self.inside(r, "cell", notebook);
                (!there("cells", &id)).then_some(())?;
                let mut p = json!({"id": id, "notebook": notebook, "kind": r.pick(&["markdown", "code"]), "source": self.text(r, ""), "expect": null});
                if let Some(after) = r.some(&cells) {
                    p["after"] = after["id"].clone();
                }
                if let Some(entry) = r.some(&entries) {
                    p["entry"] = entry["id"].clone();
                }
                ("putCell", p)
            }
            7..=8 => {
                let cell = r.some(&cells)?;
                let mut p = json!({"id": cell["id"], "notebook": notebook, "kind": cell["kind"], "source": self.text(r, "")});
                if r.below(4) != 0 {
                    p["expect"] = cell["revision"].clone();
                }
                ("putCell", p)
            }
            9 => {
                let cell = r.some(&cells)?;
                let aside = ask(&a.s, NOTES, "contentDetail", json!({"notebook": notebook, "category": "cellConflict", "id": cell["id"]}));
                let resolves: Vec<_> = rows(&aside["value"]["versions"]["rows"]).iter().map(|v| v["revision"].clone()).collect();
                if resolves.is_empty() || resolves.contains(&Value::Null) {
                    return None;
                }
                ("resolveCell", json!({"id": cell["id"], "notebook": notebook, "source": self.text(r, ""), "expect": cell["revision"],
                    "resolves": resolves}))
            }
            10 => {
                let (cell, after) = (r.some(&cells)?, r.some(&cells)?);
                if cell["id"] == after["id"] {
                    return None;
                }
                ("moveCell", json!({"id": cell["id"], "notebook": notebook, "after": after["id"], "expect": book["orderRevision"]}))
            }
            11 if r.once(2) => ("deleteCell", json!({"id": r.some(&cells)?["id"], "notebook": notebook})),
            11 => {
                let cell = r.some(&cells)?;
                ("recordOutput", json!({"id": self.own("run"), "cell": cell["id"], "notebook": notebook, "runtime": "js",
                    "sourceDigest": digest(cell["source"].as_str()?.as_bytes()), "outputs": [{"mime": "text/plain", "text": r.words()}]}))
            }
            12 => {
                let id = self.inside(r, "entry", notebook);
                (!there("entries", &id)).then_some(())?;
                ("putEntry", json!({"id": id, "notebook": notebook, "title": self.text(r, ""), "date": r.day(), "tags": ["b", "a"], "expect": null}))
            }
            13 => {
                let entry = r.some(&entries)?;
                ("putEntry", json!({"id": entry["id"], "notebook": notebook, "title": self.text(r, ""), "tags": [r.words()], "expect": entry["revision"]}))
            }
            14 => ("addAttachment", json!({"id": self.own("material"), "notebook": notebook, "role": "link", "name": "Page",
                "source": {"kind": "web", "url": "https://example.org/page"}})),
            15 => {
                // Material that points at a saved article of this library, or of one elsewhere.
                let item = r.some(&rows(&ask(&a.s, SAVED, "read", json!({}))["items"]))?;
                let (library, revision) = if r.once(4) { ("e".repeat(64), json!("f".repeat(32))) } else { (a.s.dir.account.clone(), item["revision"].clone()) };
                ("addAttachment", json!({"id": self.own("material"), "notebook": notebook, "role": "reading", "name": "Article",
                    "source": {"kind": "library", "library": library, "namespace": SAVED, "artifact": item["id"], "revision": revision}}))
            }
            16 => {
                let entry = r.some(&entries)?["id"].clone();
                let inputs: Map<_, _> = cells.iter().filter(|c| c["entry"] == entry)
                    .map(|c| (c["id"].as_str().unwrap().to_owned(), c["revision"].clone())).collect();
                ("proposeEntry", json!({"id": self.own("draft"), "notebook": notebook, "entry": entry, "markdown": self.text(r, ""),
                    "inputs": inputs, "tags": ["t"]}))
            }
            _ => {
                let waiting: Vec<_> = rows(&state["proposals"]).into_iter()
                    .filter(|p| p["status"] == "pending" && p["notebook"] == *notebook).collect();
                let draft = r.some(&waiting)?;
                ("reviewProposal", json!({"id": draft["id"], "notebook": notebook, "keep": draft["inputCurrent"] == true && !r.once(3)}))
            }
        })
    }

    fn podcasts(&mut self, r: &mut Rand, a: &Actor) -> Option<(&'static str, Value)> {
        let state = ask(&a.s, PODCASTS, "read", json!({}));
        let open = |of: &str| rows(&state[of]).into_iter()
            .filter(|v| v["deleted"] != true && !kept_alike(v["id"].as_str().unwrap_or_default())).collect::<Vec<_>>();
        let (shows, episodes, notes) = (open("shows"), open("episodes"), open("notes"));
        let choice = r.below(26);
        if choice < 2 || episodes.is_empty() {
            let id = self.id(r, "show");
            let there = shows.iter().any(|s| s["id"] == id.as_str());
            return (!there).then(|| ("follow", json!({"id": id, "url": format!("https://example.org/{id}"), "title": self.text(r, &id)})));
        }
        let episode = r.some(&episodes)?;
        let (id, show) = (&episode["id"], &episode["show"]);
        let recording = digest(id.as_str()?.as_bytes());
        let transcripts = open("transcripts");
        // A passage of a transcript the library has.
        let anchor = r.some(&transcripts).map(|t| json!({"reference": {"transcript": t["id"], "revision": t["revision"],
            "blob": t["blob"], "episode": t["episode"]}, "startUTF16": r.below(90), "lengthUTF16": 5, "quote": "hello"}));
        let jobs = |kind: &str| rows(&state["jobs"]).into_iter().filter(|j| j["kind"] == kind).collect::<Vec<_>>();
        Some(match choice {
            2 => {
                let show = r.some(&shows)?;
                let kind = if show["following"] == true { "unfollow" } else { "follow" };
                let mut p = json!({"id": show["id"], "expect": show["revision"]});
                if kind == "follow" {
                    p["url"] = show["url"].clone();
                }
                (kind, p)
            }
            3 => ("editShow", json!({"id": r.some(&shows)?["id"], "title": self.text(r, ""), "skipIntro": r.below(60)})),
            4 => {
                let show = r.some(&shows)?["id"].clone();
                let id = self.inside(r, "episode", &show);
                ("episode", json!({"id": id, "show": show, "title": self.text(r, &id), "duration": 1800.0}))
            }
            5..=7 => {
                let mut p = json!({"id": id, "show": show, "seconds": r.below(1800), "duration": 1800});
                if r.once(4) {
                    p["seek"] = json!(true);
                }
                ("position", p)
            }
            8..=9 => ("setState", json!({"id": id, "show": show, "expect": episode["stateRevision"],
                "consumption": r.pick(&["notStarted", "inProgress", "doneEnough", "completed", "abandoned"])})),
            10 => ("recoverPosition", json!({"id": id, "show": show, "seconds": r.below(900), "expectedPosition": episode["positionRevision"],
                "expectedState": episode["stateRevision"], "inProgress": r.once(2)})),
            11..=12 => {
                let ids: BTreeSet<_> = (0..1 + r.below(8)).filter_map(|_| r.some(&episodes)?["id"].as_str().map(str::to_owned)).collect();
                let mut ids: Vec<_> = ids.into_iter().collect();
                let by = r.below(ids.len());
                ids.rotate_left(by);
                ("queue", json!({"episodes": ids, "expect": state["queue"]["revision"]}))
            }
            13 => {
                let first = rows(&state["queue"]["episodes"]).first()?.clone();
                let episode = rows(&state["episodes"]).into_iter().find(|e| e["id"] == first)?;
                ("completePlayback", json!({"id": self.own("ending"), "baseQueue": state["queue"]["episodes"], "expect": state["queue"]["revision"],
                    "events": [{"eventID": self.own("end"), "episode": first, "show": episode["show"], "audio": "a", "endSeconds": 1800,
                        "actualDuration": 1800, "expectedPosition": episode["positionRevision"], "expectedState": episode["stateRevision"]}]}))
            }
            14..=15 => {
                let note = self.inside(r, "said", id);
                (!rows(&state["notes"]).iter().any(|n| n["id"] == note.as_str())).then_some(())?;
                let mut p = json!({"id": note, "episode": id, "show": show, "text": self.text(r, ""), "seconds": r.below(1800)});
                if let Some(anchor) = anchor.filter(|_| r.once(2)) {
                    p["anchor"] = anchor;
                }
                if r.once(4) {
                    p["capture"] = json!({"requestID": self.own("thought"), "originalText": "As said", "surroundingText": "Around it",
                        "targetAgentID": self.agent});
                }
                ("addNote", p)
            }
            16 => {
                let note = r.some(&notes)?;
                let mut p = json!({"id": note["id"], "text": self.text(r, "")});
                if r.below(4) != 0 {
                    p["expect"] = note["revision"].clone();
                }
                ("editNote", p)
            }
            17 if r.once(2) => ("deleteNote", json!({"id": r.some(&notes)?["id"]})),
            17 => {
                let note = r.some(&notes)?;
                let mut aside: Vec<_> = rows(&state["conflicts"]).iter()
                    .filter(|c| c["object"] == note["id"] && ["note", "text"].contains(&c["component"].as_str().unwrap_or_default()))
                    .map(|c| c["revision"].as_str().unwrap().to_owned()).collect();
                aside.sort();
                if aside.is_empty() {
                    return None;
                }
                ("resolveNote", json!({"id": note["id"], "text": self.text(r, ""), "expect": note["revision"], "resolves": aside}))
            }
            18 => ("setPreferences", {
                let scope = *r.pick(&["global", "show", "episode"]);
                let (field, value) = r.pick(&[("speed", json!(1.5)), ("speed", json!(2.0)), ("forward", json!(30)), ("monoAudio", json!(true))]).clone();
                let target = match scope { "show" => show.as_str()?, "episode" => id.as_str()?, _ => "" };
                let mut change = json!({"scope": scope, "field": field, "value": value,
                    "expect": state["preferences"][format!("{scope}:{target}:{field}")]["revision"]});
                if scope != "global" {
                    change["target"] = json!(target);
                }
                json!({"id": self.own("choice"), "changes": [change]})
            }),
            19 => ("setSegments", json!({"episode": id, "show": show, "recording": recording, "source": r.pick(&["detected", "person"]),
                "segments": [{"start": 30, "end": 60, "kind": "sponsor"}, {"start": 5, "end": 9 + r.below(9), "kind": "sponsor"}]})),
            20 => ("setChapters", json!({"episode": id, "show": show, "recording": recording, "source": "publisher", "origin": "id3",
                "entries": [{"start": 0, "title": "Start"}, {"start": 10 + r.below(50), "title": r.words()}]})),
            21 => {
                let transcript = self.inside(r, "transcript", id);
                (!rows(&state["transcripts"]).iter().any(|t| t["id"] == transcript.as_str())).then_some(())?;
                ("saveTranscript", json!({"id": transcript, "episode": id, "show": show, "blob": file_of(&transcript), "source": "publisher",
                    "timed": r.once(2), "language": "en"}))
            }
            22 => {
                let lists = open("playlists");
                let old = r.some(&lists).filter(|_| r.once(2));
                let list = old.as_ref().map_or_else(|| self.id(r, "list"), |l| l["id"].as_str().unwrap().to_owned());
                let old = rows(&state["playlists"]).into_iter().find(|l| l["id"] == list.as_str());
                if old.is_some() && kept_alike(&list) {
                    return None;
                }
                ("savePlaylist", json!({"id": list, "name": self.text(r, &list), "mode": "manual",
                    "episodes": if kept_alike(&list) { json!([]) } else { json!([id]) }, "expect": old.map_or(Value::Null, |l| l["revision"].clone())}))
            }
            23 => {
                let anchor = anchor?;
                if a.ai || r.once(2) {
                    return Some(("saveAnswer", json!({"id": self.own("answer"), "question": self.text(r, ""),
                        "claims": [{"text": r.words(), "citations": [anchor]}]})));
                }
                ("askQuestion", json!({"id": self.own("question"), "question": self.text(r, ""), "scope": [anchor], "worker": self.agent,
                    "expires": "2027-01-01T00:00:00Z"}))
            }
            24 if a.ai => {
                // What only the agent may do: an answer, a transcript, a reply to a thought, a remark.
                let waiting = |kind: &str| jobs(kind).into_iter().find(|j| j["status"] == "pendingSource");
                if let Some(job) = waiting("question") {
                    return Some(("answerQuestion", json!({"id": job["id"], "request": job["requestRevision"], "scopeDigest": job["scopeDigest"],
                        "claims": [{"text": r.words(), "citations": job["scope"]}]})));
                }
                if let Some(job) = waiting("transcript") {
                    return Some(("supplyTranscript", json!({"id": job["id"], "request": job["requestRevision"], "result": file_of("result")})));
                }
                if let Some(job) = waiting("capture") {
                    return Some(("respondCapture", json!({"id": job["id"], "request": job["requestRevision"], "text": r.words()})));
                }
                let id = self.own("remark");
                ("proposeContext", json!({"id": id, "contributionID": id, "reference": anchor?["reference"], "text": r.words(), "citation": "hello"}))
            }
            24 => ("requestTranscript", json!({"id": self.own("job"), "episode": id, "show": show, "worker": self.agent,
                "audio": {"digest": recording, "size": 9, "mediaType": "audio/mpeg"}, "recording": recording, "language": "en"})),
            _ if a.ai => return None,
            _ => {
                if let Some(job) = jobs("question").into_iter().find(|j| j["status"] == "respondedPendingVerification") {
                    return Some(("acceptAnswer", json!({"id": job["id"], "request": job["requestRevision"], "response": job["responseRevision"]})));
                }
                if let Some(job) = jobs("question").into_iter().find(|j| j["status"] == "pendingSource").filter(|_| r.once(3)) {
                    return Some(("cancelQuestion", json!({"id": job["id"], "request": job["requestRevision"]})));
                }
                let remark = rows(&state["contributions"]).into_iter()
                    .find(|c| c["kind"] == "context" && c.get("acceptanceRevision").is_none())?;
                ("acceptContext", json!({"id": self.own("acceptance"), "contributionID": remark["id"], "reference": remark["reference"],
                    "proposal": remark["proposalRevision"], "note": r.words(), "expect": remark["proposalRevision"]}))
            }
        })
    }

    /// The parts whose kinds are documents: one of the person's own, projects and connections.
    fn declared(&mut self, r: &mut Rand, a: &Actor) -> Option<Op> {
        // By day, as the ID of a line is another one in every run.
        let read = |ns: &str, kind: &str| {
            let mut all = rows(&ask(&a.s, ns, "read", json!({}))["records"][kind]);
            all.sort_by_key(|v| (v["updated"]["created"].to_string(), v["value"].to_string()));
            all
        };
        let open = |ns: &str, kind: &str| read(ns, kind).into_iter()
            .filter(|v| !kept_alike(v["id"].as_str().unwrap())).collect::<Vec<_>>();
        let line = |id: &Value| json!({"namespace": "work", "kind": "line", "id": id});
        let task = |id: &Value| json!({"namespace": "work", "kind": "task", "id": id});
        let choice = r.below(if a.ai { 7 } else { 13 });
        Some(match choice {
            0..=1 => {
                let mut p = json!({"text": self.text(r, "")});
                if let Some(about) = r.some(&read("work", "line")).filter(|_| r.once(2)) {
                    p["about"] = line(&about["id"]);
                } else if let Some(about) = r.some(&read("work", "task")) {
                    p["about"] = task(&about["id"]);
                }
                ("work", "line", p)
            }
            2..=3 => {
                let id = self.id(r, "task");
                ("work", "task", json!({"id": id, "status": if kept_alike(&id) { "open" } else { *r.pick(&["open", "doing"]) },
                    "summary": self.text(r, &id)}))
            }
            4..=5 => {
                let id = r.some(&open("work", "task"))?["id"].clone();
                let mut p = json!({"id": id, "status": r.pick(&["doing", "done"])});
                if r.once(2) {
                    p["tags"] = json!([r.words(), "z", "a"]);
                }
                if let Some(from) = r.some(&read("work", "line")).filter(|_| r.once(2)) {
                    p["from"] = line(&from["id"]);
                }
                ("work", "task", p)
            }
            6 => ("work", "pick", json!({"id": r.pick(&["today", self.tag]), "what": task(&r.some(&read("work", "task"))?["id"]), "why": r.words()})),
            7 => {
                let id = self.id(r, "project");
                (PROJECTS, "project", json!({"id": id, "name": self.text(r, &id), "form": "plan"}))
            }
            8 => (PROJECTS, "project", json!({"id": r.some(&open(PROJECTS, "project"))?["id"], "archived": r.once(2), "about": r.words()})),
            9 => {
                let book = r.some(&rows(&ask(&a.s, BOOKS, "read", json!({}))["books"]))?["book"]["id"].clone();
                let (id, project) = (self.id(r, "place"), r.some(&read(PROJECTS, "project"))?["id"].clone());
                if kept_alike(&id) {
                    return None;
                }
                (PROJECTS, "entry", json!({"id": id, "project": project, "position": r.below(9), "note": r.words(),
                    "item": {"namespace": BOOKS, "kind": "book", "id": book}}))
            }
            10 => {
                let from = r.some(&read("work", "line"))?["id"].clone();
                let to = r.some(&read(PROJECTS, "project"))?["id"].clone();
                ("connections", "connection", json!({"id": self.own("connection"), "from": line(&from), "relation": "supports",
                    "to": {"namespace": PROJECTS, "kind": "project", "id": to}, "reason": r.words()}))
            }
            // Only the owner's own devices write one.
            11 if !a.limited => ("library", "app", json!({"id": self.id(r, "app"), "name": "An app", "publisher": "Someone", "link": "https://example.org/app"})),
            _ => ("library.purchases", "purchase", json!({"id": self.own("purchase"), "app": "app", "product": "one", "jws": "a.b.c"})),
        })
    }
}

impl Actor {
    fn now(&mut self, rig: &Rig) {
        rig.clock.set(rig.clock.get() + SEC);
        self.s.engine.advance(rig.clock.get()).unwrap();
    }

    fn may(&self, ns: &str, kind: &str) -> bool {
        !self.ai || !MODULES.contains(&ns) || colophon_cli::modules().module(ns).unwrap().agent_policies().iter()
            .any(|(name, policy)| *name == kind && !matches!(policy, AgentPolicy::Withheld))
            && !(ns == SAVED && colophon_saved::protected_kind(kind))
    }

    fn write(&mut self, rig: &Rig, ns: &str, kind: &str, payload: Value, level: Level) {
        self.now(rig);
        let action = self.s.engine.account()
            .begin_write(ns, kind, payload.clone(), level, colophon_cli::host::fresh().unwrap())
            .unwrap_or_else(|e| panic!("{ns} {kind} {payload}: {e:?}"))
            .unwrap_or_else(|d| panic!("{ns} {kind} {payload}: {d:?}"));
        self.sign(action);
    }

    /// `Session::act` without saving its state each time, which the next sync does.
    fn sign(&mut self, action: colophon_core::v05::account::PendingAction) {
        let signatures = action.steps().iter()
            .map(|step| SignatureResult { signature: self.s.sign_raw(step.body()).unwrap(), assertion: None }).collect();
        let written = self.s.engine.finish_write(action, signatures).unwrap();
        self.s.store_chunks(&written.stores).unwrap();
    }

    /// Where the player is now, as a value that the next one replaces.
    fn live(&mut self, rig: &Rig, payload: Value) {
        self.now(rig);
        let pending = self.s.engine.begin_live_write(PODCASTS, "position", payload, colophon_cli::host::fresh().unwrap()).unwrap().unwrap();
        let signature = SignatureResult { signature: self.s.sign_raw(pending.step().body()).unwrap(), assertion: None };
        let written = self.s.engine.finish_live_write(pending, signature).unwrap();
        self.s.store_chunks(&written.stores).unwrap();
    }

    fn sync(&mut self, rig: &Rig) {
        rig.clock.set(rig.clock.get() + SEC);
        self.s.sync(&mut rig.env(&self.root)).unwrap();
    }

    fn waiting(&self, ns: &str, by: Option<&str>) -> Vec<String> {
        let mut all: Vec<_> = self.s.engine.account().proposals(ns).into_iter()
            .filter(|p| p.state == "pending" && by.is_none_or(|by| p.proposer == by)).collect();
        all.sort_by_key(|p| format!("{} {}", p.kind, p.payload));
        all.into_iter().map(|p| p.id).collect()
    }

    /// Accept or decline what waits here, or, as the agent, take its own suggestion back.
    fn answer(&mut self, rig: &Rig, r: &mut Rand, spaces: &[&str]) -> [usize; 2] {
        let (mut answered, me) = ([0, 0], self.s.id().to_owned());
        for ns in spaces {
            let waiting = self.waiting(ns, self.ai.then_some(&me));
            for ids in waiting.chunks(3) {
                self.now(rig);
                let say = |accept| self.s.engine.account()
                    .begin_resolution(ns, accept, ids, colophon_cli::host::fresh().unwrap());
                let accept = !self.ai && r.below(3) != 0;
                // A suggestion that could have no effect any more can only be declined.
                let (accept, action) = match say(accept) {
                    // Of a kind that agents may only suggest, which a person answers.
                    Err(_) if self.ai => continue,
                    Err(_) if accept => (false, say(false).unwrap()),
                    action => (accept, action.unwrap()),
                };
                self.sign(action);
                answered[usize::from(accept)] += ids.len();
            }
        }
        answered
    }
}

// ------------------------------------------------------------------------------------------
// Making a library

/// A library, its devices and what they still have to do.
struct Library {
    tag: &'static str,
    id: String,
    actors: Vec<Actor>,
    maker: Maker,
}

fn library_part(id: &str, name: &str) -> String {
    format!("{id}/{name}")
}

type Sample = Vec<(&'static str, String, Value)>;

/// Sample records of `fill`, made once in a test library of its own.
fn sample(tag: &'static str, count: &str) -> Sample {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "listening.podcasts,reading.saved", "--expires", "1d"]);
    let id = made["account"].as_str().unwrap();
    let mut out = Vec::new();
    for ns in [PODCASTS, SAVED] {
        rig.owner_ok(&["--as", &library_part(id, "device"), "fill", ns, "--count", count, "--tag", tag]);
        let s = open(&rig, &rig.owner_root, id, "device");
        out.extend(view(&s, ns).admitted.into_iter().filter(|op| !op.payload.to_string().contains("\"expect\":\""))
            .map(|op| (ns, op.kind, op.payload)));
    }
    out
}

fn make(rig: &Rig, r: &mut Rand, tag: &'static str, samples: &[&Sample]) -> Library {
    let made = rig.agent_ok(&["create", "--home", ORIGIN, "--namespaces", &MODULES.join(","), "--label", tag]);
    let id = made["account"].as_str().unwrap().to_owned();
    let home = made["home"].as_str().unwrap();
    colophon_cli::dir::Dir::root(&rig.owner_root).unwrap();
    std::fs::rename(rig.agent_root.join(&id), rig.owner_root.join(&id)).unwrap();
    let owner = library_part(&id, "owner");
    let kinds = rig.owner_root.with_extension(format!("{tag}.json"));
    std::fs::write(&kinds, json!([
        {"name": "line", "version": 1, "merge": "append", "maxBytes": 900, "required": ["text"],
            "fields": {"text": {"type": "string"}, "about": {"type": "ref"}}},
        {"name": "task", "version": 1, "merge": "fields", "maxBytes": 900, "required": ["status"],
            "fields": {"status": {"type": "string"}, "summary": {"type": "string"}, "from": {"type": "ref"},
                "tags": {"type": "list", "of": "string", "max": 5}}},
        {"name": "pick", "version": 1, "merge": "replace", "maxBytes": 900, "required": ["what"],
            "fields": {"what": {"type": "ref"}, "why": {"type": "string"}}}]).to_string()).unwrap();
    rig.owner_ok(&["--as", &owner, "namespace", "add", "work", "--kinds", kinds.to_str().unwrap()]);
    std::fs::remove_file(&kinds).unwrap();
    rig.owner_ok(&["--as", &owner, "namespace", "add", "library.names", "--kinds",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../kinds/library.names.kinds.json")]);
    let this = made["device"].as_str().unwrap();
    let device = library_part(&id, "device");
    let proof = rig.owner_ok(&["--as", &device, "members", "link", this, "--project", &id]);
    rig.owner_ok(&["--as", &device, "members", "link", this, "--proof", proof["proof"].as_str().unwrap()]);
    rig.owner_ok(&["--as", &device, "rename", &id, &format!("Private name {tag}")]);

    let everything = [&MODULES[..], &["work", PROJECTS, "connections", "library", "library.purchases"]].concat().join(",");
    let mut agent = String::new();
    for (name, role) in [("phone", "device"), ("tablet", "device"), ("helper", "agent")] {
        let key = format!("{tag}{name}");
        let mut ask = vec!["--as", &key, "request", "--account", &id, "--home", home, "--role", role, "--label", name];
        ask.extend(if role == "device" { vec!["--write", &everything] } else {
            vec!["--write", "listening.podcasts,notes,work", "--propose", "reading.books,reading.saved"]
        });
        let asked = rig.agent_ok(&ask);
        let approved = rig.owner_ok(&["--as", &owner, "approve", asked["request"].as_str().unwrap(), "--yes"]);
        rig.agent_ok(&["--as", &library_part(&id, &key), "sync"]);
        agent = approved["approved"].as_str().unwrap().to_owned();
    }
    rig.owner_ok(&["--as", &device, "sync"]);
    let mut actors = vec![Actor { s: open(rig, &rig.owner_root, &id, "device"), root: rig.owner_root.clone(), ai: false, limited: false }];
    for name in ["phone", "tablet", "helper"] {
        actors.push(Actor { s: open(rig, &rig.agent_root, &id, &format!("{tag}{name}")), root: rig.agent_root.clone(), ai: name == "helper", limited: true });
    }
    for (ns, kind, payload) in samples.iter().copied().flatten() {
        actors[0].write(rig, ns, kind, payload.clone(), Level::Write);
    }
    // One record at least of each part that is written rarely.
    let project = format!("{tag}-plan");
    let (app, end) = (json!({"id": "app", "name": "The app of both"}), |ns: &str, kind: &str, id: &str| json!({"namespace": ns, "kind": kind, "id": id}));
    for (ns, kind, payload) in [("library", "app", app), (PROJECTS, "project", json!({"id": project, "name": "A plan"})),
        ("library.purchases", "purchase", json!({"id": format!("{tag}-first"), "app": "app", "product": "one", "jws": "a.b.c"})),
        ("work", "task", json!({"id": "both-task-0", "status": "open", "summary": "The same both-task-0"})),
        ("connections", "connection", json!({"id": format!("{tag}-link"), "from": end("work", "task", "both-task-0"),
            "to": end(PROJECTS, "project", &project), "relation": "supports"}))] {
        actors[0].write(rig, ns, kind, payload, Level::Write);
    }
    actors[0].sync(rig);
    let mut library = Library { tag, id, actors, maker: Maker { tag, made: 0, agent } };
    library.live_on(rig, r);
    library
}

impl Library {
    /// Every device writes for some rounds, and only sometimes sends what it has.
    fn live_on(&mut self, rig: &Rig, r: &mut Rand) {
        let mut answered = [0, 0];
        for _ in 0..ROUNDS {
            for a in &mut self.actors {
                if r.once(2) {
                    a.sync(rig);
                }
                for _ in 0..1 + r.below(WRITES) {
                    let Some((ns, kind, payload)) = self.maker.op(r, a) else { continue };
                    if !a.may(ns, kind) {
                        continue;
                    }
                    // Which apps open a library is written by the owner's own device alone.
                    let owners = ns == "library" && !a.s.engine.account().is_controller_member(a.s.id());
                    let propose = owners || a.ai && ([BOOKS, SAVED].contains(&ns) || (ns != PODCASTS && r.once(4)));
                    if ns == PODCASTS && kind == "position" && !a.limited && payload.get("seek").is_none() {
                        a.live(rig, payload);
                    } else {
                        a.write(rig, ns, kind, payload, if propose { Level::Propose } else { Level::Write });
                    }
                }
            }
            if r.once(3) {
                let [no, yes] = self.actors[0].answer(rig, r, &[BOOKS, SAVED, NOTES, "work", "library"]);
                answered = [answered[0] + no, answered[1] + yes];
            }
        }
        // One at least of each: the agent takes a suggestion back, and has one accepted and one declined.
        let agent = self.actors.last_mut().unwrap();
        agent.write(rig, "work", "line", json!({"text": "Not this after all"}), Level::Propose);
        let took_back = agent.answer(rig, r, &[NOTES, "work"])[0];
        for title in ["Take this", "Not this"] {
            let id = format!("{} {title}", self.tag);
            agent.write(rig, BOOKS, "addBook", json!({"id": id, "title": title, "creator": "Someone"}), Level::Propose);
        }
        self.send_all(rig);
        let person = &mut self.actors[0];
        for p in person.s.engine.account().proposals(BOOKS).into_iter().filter(|p| p.state == "pending" && p.payload["creator"] == "Someone") {
            person.now(rig);
            let accept = p.payload["title"] == "Take this";
            let action = person.s.engine.account().begin_resolution(BOOKS, accept, &[p.id], colophon_cli::host::fresh().unwrap()).unwrap();
            person.sign(action);
            answered[usize::from(accept)] += 1;
        }
        // The first library may not have an open suggestion when it moves. The second one may.
        let spaces: &[&str] = if self.tag == "a" { &[BOOKS, SAVED, NOTES, "work", "library"] } else { &[SAVED, "work", "library"] };
        let [no, yes] = self.actors[0].answer(rig, r, spaces);
        answered = [answered[0] + no, answered[1] + yes];
        self.send_all(rig);
        assert!(answered[0] > 0 && answered[1] > 0 && took_back > 0, "declined, accepted {answered:?}, withdrawn {took_back}");
    }

    fn send_all(&mut self, rig: &Rig) {
        for _ in 0..2 {
            for a in &mut self.actors {
                a.sync(rig);
            }
        }
    }
}

// ------------------------------------------------------------------------------------------
// Reading a library with the test's own eyes

type Records = BTreeMap<(String, String), Value>;

/// One library as plain values: no IDs of operations and no ID of the library in them.
struct Seen {
    /// What was written, each as its kind, day, writer and words, with how often.
    ops: BTreeMap<(String, String, String), usize>,
    /// The words of each of them.
    words: HashMap<String, (String, Value)>,
    /// Every record of every part by its place.
    records: Records,
    /// The order of the rows in the ordinary lists.
    lists: BTreeMap<String, Vec<Value>>,
    files: BTreeMap<String, (Vec<u8>, Value)>,
    pending: usize,
    /// What each change is called here, by its ID, with those of the libraries it came from.
    names: HashMap<String, String>,
}

/// One change as its writer made it, whether it was written here or brought in.
struct Wrote {
    id: String,
    kind: String,
    created: String,
    author: String,
    payload: Value,
}

/// What was written in a part, with what an import brought unpacked.
fn written(s: &Session, ns: &str, view: &NamespaceView) -> Vec<Wrote> {
    let mut brought: HashMap<String, Value> = HashMap::new();
    if view.admitted.iter().any(|op| op.kind == "colophon.importBatch") {
        for row in pages(s, ns, "importEvidence", json!({})) {
            brought.insert(row["publication"].as_str().unwrap().to_owned(), row);
        }
    }
    let text = |v: &Value| v.as_str().unwrap().to_owned();
    // A file's manifest is sealed anew in a new library. Which file it is stays.
    let file = |kind: &str, mut p: Value| {
        if kind == "colophon.blobPublish" {
            p["manifest"] = p["manifest"]["descriptor"]["digest"].clone();
        }
        p
    };
    view.admitted.iter().flat_map(|op| {
        let Some(row) = brought.get(&op.id) else {
            return vec![Wrote { id: op.id.clone(), kind: op.kind.clone(), created: op.created.clone(), author: op.author.clone(),
                payload: file(&op.kind, op.payload.clone()) }];
        };
        let from = &row["evidence"]["written"];
        rows(&op.payload["children"]).into_iter().map(|child| Wrote { id: text(&row["outputOperationIDs"][child["key"].as_str().unwrap()]),
            kind: text(&child["kind"]), created: text(&from["created"]), author: text(&from["author"]),
            payload: file(child["kind"].as_str().unwrap(), child["payload"].clone()) }).collect()
    }).collect()
}

/// Fields with the number of a change in its library, which is another one after a move. What they
/// are for is the order of lists, and that is compared.
const PLACES: [&str; 6] = ["clock", "creationOrder", "touched", "history_order", "arrival", "orderRevision"];
/// Digests of a payload with such IDs in it, so another one for the same words.
const DIGESTS: [&str; 1] = ["bodyDigest"];

struct Plain<'a> {
    ops: HashMap<&'a str, &'a Wrote>,
    done: RefCell<HashMap<String, String>>,
    library: &'a str,
    /// The names of changes in the libraries this one was made from. A citation keeps the revision it
    /// was cited at (docs/domains/listening.podcasts.md), and nothing else may still have an old ID.
    before: &'a HashMap<String, String>,
}

impl Plain<'_> {
    /// The same words for an operation in every library that has it.
    fn op(&self, id: &str) -> Option<String> {
        if let Some(done) = self.done.borrow().get(id) {
            return Some(done.clone());
        }
        let op = self.ops.get(id)?;
        let text = format!("{} {} {} {}", op.kind, op.created, op.author, canonical_text(&self.value(&op.payload)));
        let name = format!("op:{} {} {}", op.kind, op.created, &digest(text.as_bytes())[..12]);
        self.done.borrow_mut().insert(id.to_owned(), name.clone());
        Some(name)
    }
    fn text(&self, s: &str) -> String {
        s.split_inclusive(|c: char| !matches!(c, '0'..='9' | 'a'..='f')).map(|part| {
            let id = part.trim_end_matches(|c: char| !matches!(c, '0'..='9' | 'a'..='f'));
            let now = if id == self.library { Some("library".into()) } else { self.op(id) };
            now.map_or_else(|| part.to_owned(), |now| now + &part[id.len()..])
        }).collect()
    }
    fn cited(&self, v: &Value) -> Value {
        let mut now = self.value(v);
        if let Some(name) = v["revision"].as_str().filter(|id| !self.ops.contains_key(id)).and_then(|id| self.before.get(id)) {
            now["revision"] = json!(name);
        }
        now
    }
    fn value(&self, v: &Value) -> Value {
        match v {
            Value::String(s) => json!(self.text(s)),
            Value::Array(all) => {
                let mut all: Vec<_> = all.iter().map(|v| self.value(v)).collect();
                // A set of revisions is listed by their IDs, which are new in a new library.
                if all.iter().all(|v| v.as_str().is_some_and(|s| s.starts_with("op:"))) {
                    all.sort_by_key(Value::to_string);
                }
                json!(all)
            }
            Value::Object(map) => Value::Object(map.iter().filter(|(k, _)| !PLACES.contains(&k.as_str()) && !DIGESTS.contains(&k.as_str()))
                .map(|(k, v)| (self.text(k), if k == "reference" { self.cited(v) } else { self.value(v) })).collect()),
            _ => v.clone(),
        }
    }
}

fn canonical_text(v: &Value) -> String {
    String::from_utf8(canonical(v).unwrap()).unwrap()
}

/// The rows of a list as a person pages through it.
fn pages(s: &Session, ns: &str, query: &str, args: Value) -> Vec<Value> {
    let (mut args, mut out) = (args, Vec::new());
    args["limit"] = json!(50);
    loop {
        let page = ask(s, ns, query, args.clone())["value"].clone();
        out.extend(rows(&page["rows"]));
        if page["next"].is_null() {
            return out;
        }
        args["cursor"] = page["next"].clone();
    }
}

fn look(rig: &Rig, library: &str, from: &[&Seen]) -> Seen {
    let mut s = open(rig, &rig.owner_root, library, "device");
    let spaces: Vec<String> = [&MODULES[..], &["work", PROJECTS, "connections", "library", "library.purchases", "library.names"]].concat()
        .into_iter().map(str::to_owned).collect();
    let views: Vec<_> = spaces.iter().map(|ns| (ns.clone(), view(&s, ns))).collect();
    let wrote: Vec<_> = views.iter().map(|(ns, v)| written(&s, ns, v)).collect();
    let before: HashMap<String, String> = from.iter().flat_map(|seen| seen.names.clone()).collect();
    let plain = Plain { ops: wrote.iter().flatten().map(|op| (op.id.as_str(), op)).collect(),
        done: RefCell::default(), library, before: &before };
    let mut seen = Seen { ops: BTreeMap::new(), words: HashMap::new(), records: BTreeMap::new(), lists: BTreeMap::new(), files: BTreeMap::new(), pending: 0, names: before.clone() };
    for ((ns, view), wrote) in views.iter().zip(&wrote) {
        // The private names are set again by the owner, so only what they say is compared.
        for op in wrote.iter().filter(|_| ns != "library.names") {
            let name = plain.op(&op.id).unwrap();
            seen.names.insert(op.id.clone(), name.clone());
            seen.words.insert(name.clone(), (op.created.clone(), plain.value(&op.payload)));
            *seen.ops.entry((ns.clone(), op.kind.clone(), name)).or_default() += 1;
        }
        seen.pending += s.engine.account().proposals(ns).iter().filter(|p| p.state == "pending").count();
        // Rows with no ID of their own, such as conflicts, by what they say and how often.
        let mut loose: BTreeMap<String, usize> = BTreeMap::new();
        let mut put = |at: String, v: &Value| {
            let old = seen.records.insert((ns.clone(), at.clone()), v.clone());
            assert!(old.is_none(), "two records at {ns} {at}: {old:?} and {v}");
        };
        let state = plain.value(&view.state);
        let state = if state.get("records").is_some() && !MODULES.contains(&ns.as_str()) { state["records"].clone() } else { state };
        for (part, v) in state.as_object().unwrap() {
            if ns == "library.names" {
                // The library's own name. The names it knows for others are not of its records.
                put(part.clone(), &v[0]["value"]["labels"]["library"]);
                continue;
            }
            match v {
                Value::Object(map) if !(ns == PODCASTS && part == "queue") => map.iter().for_each(|(id, v)| put(format!("{part}/{id}"), v)),
                Value::Array(all) => all.iter().for_each(|v| match v.get("id").and_then(Value::as_str).filter(|_| part != "conflicts" && part != "invalid") {
                    Some(id) => put(format!("{part}/{id}"), v),
                    None => *loose.entry(format!("{part}/{}", canonical_text(v))).or_default() += 1,
                }),
                v => put(part.clone(), v),
            }
        }
        loose.into_iter().for_each(|(row, n)| put(row, &json!(n)));
    }
    let id_of = |row: &Value| ["id", "book", "note", "episode", "cell"].iter().find_map(|k| match &row[*k] {
        Value::String(id) => Some(json!(id)),
        inner => inner["id"].as_str().map(|id| json!(id)),
    }).unwrap_or_else(|| row.clone());
    let mut lists = vec![(BOOKS, "books", json!({})), (SAVED, "items", json!({})), (SAVED, "annotations", json!({})), (SAVED, "feeds", json!({})),
        (NOTES, "notebooks", json!({})), (PODCASTS, "shows", json!({})), (PODCASTS, "episodes", json!({})),
        (PODCASTS, "notes", json!({})), (PODCASTS, "playlists", json!({}))];
    for (_, book) in views.iter().find(|(ns, _)| ns == BOOKS).into_iter().flat_map(|(ns, v)| rows(&v.state["books"]).into_iter().map(move |b| (ns, b))) {
        if book["deleted"] != true {
            lists.push((BOOKS, "bookNotes", json!({"book": book["book"]["id"]})));
        }
    }
    for (_, notebook) in views.iter().find(|(ns, _)| ns == NOTES).into_iter().flat_map(|(ns, v)| rows(&v.state["notebooks"]).into_iter().map(move |n| (ns, n))) {
        if notebook["deleted"] != true {
            lists.push((NOTES, "cells", json!({"notebook": notebook["id"]})));
            lists.push((NOTES, "entries", json!({"notebook": notebook["id"]})));
        }
    }
    let clocks: HashMap<(&str, &str), Value> = views.iter().filter(|(ns, _)| ns == PODCASTS)
        .flat_map(|(ns, v)| v.state["notes"].as_array().unwrap().iter().map(move |n| ((ns.as_str(), n["id"].as_str().unwrap()), n["creation"]["clock"].clone()))).collect();
    for (ns, query, args) in lists {
        let mut order: Vec<(Value, Value)> = pages(&s, ns, query, args.clone()).iter()
            .map(|row| (clocks.get(&(ns, row["id"].as_str().unwrap_or(""))).cloned().unwrap_or_default(), plain.value(&id_of(row)))).collect();
        // Rows of one clock are in the order of their changes' IDs, which are new in a new library.
        order.chunk_by_mut(|a, b| !a.0.is_null() && a.0 == b.0).for_each(|tied| tied.sort_by_key(|row| row.1.to_string()));
        let order = order.into_iter().map(|row| row.1).collect();
        seen.lists.insert(format!("{ns} {query} {args}"), order);
    }
    drop(plain);
    let files = rows(&ask(&s, NOTES, "blobs", json!({"limit": 100}))["blobs"]);
    let home = s.engine.account().homes()[0].id.clone();
    for file in &files {
        let at = file["digest"].as_str().unwrap();
        let mut read = s.engine.read_blob(NOTES, at).unwrap();
        if !matches!(read, BlobRead::Available(_)) {
            s.engine.exchange_want_blob(&home, NOTES, at).unwrap();
            s.sync(&mut rig.env(&rig.owner_root)).unwrap();
            read = s.engine.read_blob(NOTES, at).unwrap();
        }
        let BlobRead::Available(bytes) = read else { panic!("the bytes of {at} are nowhere: {read:?}") };
        seen.files.insert(at.to_owned(), (bytes, file.clone()));
    }
    seen
}

// ------------------------------------------------------------------------------------------
// Lost connections

/// Lose one request, or its answer, after so many. The connection is then gone or comes back.
#[derive(Default)]
struct Loss {
    after: Option<usize>,
    answer_only: bool,
    comes_back: bool,
    lost: usize,
    sent: usize,
}
struct Lossy {
    net: Box<dyn Transport>,
    loss: Rc<RefCell<Loss>>,
}
impl Transport for Lossy {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        let mut loss = self.loss.borrow_mut();
        loss.sent += 1;
        let gone = "no connection".to_owned();
        if loss.lost > 0 && !loss.comes_back {
            return Err(gone);
        }
        if loss.lost == 0 && loss.after.is_some_and(|n| loss.sent > n) {
            loss.lost = 1;
            if loss.answer_only {
                let _ = self.net.send(req);
            }
            return Err(gone);
        }
        self.net.send(req)
    }
}

/// Preview and approve a step until it is done, with the connection lost up to `losses` times. Returns
/// the first preview, which is of the whole step, and what the last run said.
fn insist(rig: &Rig, r: &mut Rand, step: &[&str], losses: usize) -> (Value, Value) {
    let (mut lost, mut most, mut first) = (0, 12, None);
    for _ in 0..losses * 4 + 2 {
        let loss = Rc::new(RefCell::new(Loss {
            after: (lost < losses).then(|| r.below(most)), answer_only: r.once(2), comes_back: r.once(3), ..Loss::default()
        }));
        let run = |argv: &[&str]| {
            rig.clock.set(rig.clock.get() + 5 * SEC);
            let mut env = rig.env(&rig.owner_root);
            let net = std::mem::replace(&mut env.transport, Box::new(Silent));
            env.transport = Box::new(Lossy { net, loss: loss.clone() });
            colophon_cli::commands::run(&mut env, &args::parse(&strs(argv))?)
        };
        let done = (|| {
            if step[0] == "combine" {
                let into = step[step.iter().position(|a| *a == "--into").unwrap() + 1];
                run(&["--as", into, "sync"])?;
            }
            let preview = run(step)?.value;
            first.get_or_insert_with(|| preview.clone());
            let review = preview["review"].as_str().unwrap_or_else(|| panic!("no review: {preview:#}")).to_owned();
            let done = run(&[step, &["--yes", "--review", &review]].concat())?;
            Ok::<_, colophon_cli::error::CliError>(done)
        })();
        let (hit, sent) = (loss.borrow().lost > 0, loss.borrow().sent);
        lost += usize::from(hit);
        // A step gets a little further each time, so the later losses come later in it.
        most = (most * 3).min(sent.max(most) * 2);
        match done {
            Ok(done) if done.exit == 0 || !hit => {
                assert!(lost > 0, "{step:?} was never cut off");
                return (first.unwrap(), done.value);
            }
            Ok(_) => {}
            Err(e) => assert!(hit, "{step:?} without a lost request: {e}\n{:#}", first.map_or(Value::Null, |p| p["refused"].clone())),
        }
    }
    panic!("{step:?} is not done after {lost} lost connections")
}
struct Silent;
impl Transport for Silent {
    fn send(&mut self, _: &HttpRequest) -> Result<Response, String> {
        unreachable!()
    }
}

// ------------------------------------------------------------------------------------------
// The comparison

/// What differs, by where it is with the IDs left out: one example of each and how often. It is said
/// at the end, also when a step stops the journey.
struct Found {
    seed: u64,
    all: BTreeMap<String, (usize, String)>,
}
impl Drop for Found {
    fn drop(&mut self) {
        for (sort, (n, example)) in &self.all {
            eprintln!("seed {}: {sort}, {n} times, as here:\n{example}", self.seed);
        }
    }
}
impl Found {
    fn add(&mut self, sort: String, example: impl FnOnce() -> String) {
        self.all.entry(sort).or_insert_with(|| (0, example())).0 += 1;
    }
}

/// Where two values differ first, and what each has there.
fn first_difference(at: &str, a: &Value, b: &Value) -> Option<(String, String)> {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => x.keys().chain(y.keys()).collect::<BTreeSet<_>>().into_iter()
            .find_map(|k| first_difference(&format!("{at}.{k}"), x.get(k).unwrap_or(&Value::Null), y.get(k).unwrap_or(&Value::Null))),
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => x.iter().zip(y).find_map(|(x, y)| first_difference(&format!("{at}[]"), x, y)),
        _ => (a != b).then(|| (at.to_owned(), format!("    was {a}\n    now {b}"))),
    }
}

/// The records of `was` that `now` has not, or has otherwise.
fn differences(was: &Records, now: &Records) -> Vec<((String, String), Value, Value)> {
    was.iter().filter_map(|(at, v)| {
        let there = now.get(at).cloned().unwrap_or(Value::Null);
        (there != *v).then(|| (at.clone(), v.clone(), there))
    }).collect()
}

/// Everything of `was` that was written is written in `now`, as often as it was. What is not, by part and kind.
fn missing(was: &Seen, now: &Seen) -> BTreeMap<(String, String), Vec<String>> {
    let mut out: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for ((ns, kind, name), n) in &was.ops {
        let there = now.ops.get(&(ns.clone(), kind.clone(), name.clone())).copied().unwrap_or_default();
        if there < *n {
            out.entry((ns.clone(), kind.clone())).or_default().extend(vec![name.clone(); n - there]);
        }
    }
    out
}

/// Changes of `was` that are not in `now`, each beside the one of the same kind and moment there.
fn lost(found: &mut Found, what: &str, was: &Seen, now: &Seen, said: &Value) {
    for ((ns, kind), names) in missing(was, now) {
        if said[&ns][&kind].as_u64() == Some(names.len() as u64) {
            continue;
        }
        for name in names {
            let (created, payload) = &was.words[&name];
            let twin = now.ops.keys().filter(|k| (&k.0, &k.1) == (&ns, &kind)).map(|k| &now.words[&k.2])
                .find(|(day, p)| day == created && p.get("id") == payload.get("id"));
            let (at, text) = twin.and_then(|(_, there)| first_difference("", payload, there))
                .unwrap_or_else(|| (String::new(), format!("    {created} {payload}")));
            found.add(format!("{what}: {ns} {kind}{at} did not arrive as it was, and the tool names {}", said[&ns][&kind]), || text);
        }
    }
}

/// What the tool says did not come in, by part and kind, for either reason.
fn left_out(tool: &Value) -> Value {
    counted(tool, &["cantBringHere", "noEffectHere"])
}

/// That, and the removals of things that the kept library still uses. They don't keep the old library open.
fn not_brought(tool: &Value) -> Value {
    counted(tool, &["cantBringHere", "noEffectHere", "stillInUse"])
}

fn counted(tool: &Value, whys: &[&str]) -> Value {
    let mut all = json!({});
    for why in whys {
        for (ns, kinds) in tool[*why].as_object().into_iter().flatten() {
            for (kind, n) in kinds.as_object().unwrap() {
                all[ns][kind] = json!(all[ns][kind].as_u64().unwrap_or(0) + n.as_u64().unwrap());
            }
        }
    }
    all
}

fn count(v: &Value) -> u64 {
    match v {
        Value::Number(n) => n.as_u64().unwrap(),
        Value::Object(map) => map.values().map(count).sum(),
        _ => 0,
    }
}

/// Records of one library after the other came in. One that only this library had is as it was, unless
/// it is in a record that both had, or in a conflict that the kept library shows. What differs must be said by the
/// tool: as many in each part, and by its ID where the tool lists all.
fn named(found: &mut Found, what: &str, [mine, other, after]: [&Seen; 3], said: &Value, tool: &Value) {
    let mut by_part: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let all = tool["firstDifferences"].as_array().unwrap();
    let theirs: BTreeSet<(&str, &str)> = other.records.keys().filter_map(|(ns, at)| Some((ns.as_str(), at.split_once('/')?.1))).collect();
    let is_conflict = |at: &str| at.starts_with("conflicts/");
    let conflicts: String = after.records.iter().filter(|(at, v)| is_conflict(&at.1) && mine.records.get(at) != Some(v))
        .map(|((_, at), v)| format!("{at} {v}\n")).collect();
    let within = |v: &Value| ["item", "notebook", "book", "episode", "show", "project"].iter().filter_map(|of| v[*of].as_str().map(str::to_owned)).collect::<Vec<_>>();
    let text = all.iter().map(|v| v.as_str().unwrap()).collect::<Vec<_>>().join("\n");
    for ((ns, at), was, now) in differences(&mine.records, &after.records) {
        let (part, id) = at.split_once('/').unwrap_or((&at, &at));
        // What only one library had set is named by its name.
        if tool["sharedSettings"][&ns].as_array().into_iter().flatten().any(|field| field.as_str().unwrap().contains(id)) {
            continue;
        }
        // A queue that nobody set says nothing.
        if part == "queue" && was["revision"].is_null() {
            continue;
        }
        let (place, both) = first_difference("", &was, &now).unwrap();
        let sort = format!("{what}: {ns} {part}{place}");
        // A list of conflicts that has more in it is counted as new conflicts.
        if is_conflict(&at) && tool["newConflicts"][&ns].as_u64() > Some(0) && rows(&was).iter().all(|row| rows(&now).contains(row)) && !now.is_null() {
            continue;
        }
        let parents = [within(&was), rows(&was).iter().flat_map(within).collect()].concat();
        let shared = parents.iter().map(String::as_str).chain([id]).any(|id| theirs.contains(&(ns.as_str(), id)))
            // The last name in a composite ID is the record's own.
            || conflicts.contains(id.trim_matches(['"', ']']).rsplit('"').next().unwrap());
        if at.contains('/') && !["conflicts", "invalid"].contains(&part) && !shared
            // A record whose changes were all left out, which the tool counts.
            && !(now.is_null() && count(&not_brought(tool)[&ns]) > 0) {
            found.add(format!("{sort} changed, though the other library has no such record"), || format!("    {id}\n{both}"));
        }
        if all.len() < 20 && !text.contains(id) {
            found.add(format!("{sort} changed, and the tool does not name it"), || format!("    {id}\n{both}\n    it names\n{text}"));
        }
        by_part.entry(ns).or_default().push(format!("{at}{place}\n{both}"));
    }
    for (ns, all) in by_part {
        if said[&ns].as_u64().unwrap_or(0) < all.len() as u64 {
            found.add(format!("{what}: {ns}: more records differ than the tool counts"),
                || format!("    {} and {}\n    {}", all.len(), said[&ns], all[..all.len().min(6)].join("\n    ")));
        }
    }
}

/// Two libraries that must be the same in all.
fn same(found: &mut Found, what: &str, was: &Seen, now: &Seen) {
    lost(found, what, was, now, &Value::Null);
    let new = missing(now, was).values().map(Vec::len).sum::<usize>();
    if new != missing(was, now).values().map(Vec::len).sum::<usize>() {
        found.add(format!("{what}: changes nobody made"), || format!("    {:?}", missing(now, was)));
    }
    for ((ns, at), was, now) in [differences(&was.records, &now.records), differences(&now.records, &was.records)].concat() {
        let (place, both) = first_difference("", &was, &now).unwrap();
        let (part, id) = at.split_once('/').unwrap_or((&at, ""));
        found.add(format!("{what}: {ns} {part}{place} is not the same"), || format!("    {id}\n{both}"));
    }
    for (list, rows) in &was.lists {
        if now.lists.get(list) != Some(rows) {
            found.add(format!("{what}: the order of {}", list.split(" {").next().unwrap()),
                || format!("    {list}\n    was {}\n    now {}", json!(rows), json!(now.lists.get(list))));
        }
    }
    if was.files != now.files {
        found.add(format!("{what}: files"), || format!("    was {:?}\n    now {:?}", was.files.values().map(|f| &f.1).collect::<Vec<_>>(),
            now.files.values().map(|f| &f.1).collect::<Vec<_>>()));
    }
}

// ------------------------------------------------------------------------------------------
// The journey

fn journey(seed: u64, samples: &[Sample; 3]) {
    let start = std::time::Instant::now();
    let say = |what: &str| eprintln!("seed {seed}, {} s: {what}", start.elapsed().as_secs());
    say("starts");
    let (mut r, mut found) = (Rand(seed), Found { seed, all: BTreeMap::new() });
    let rig = Rig::new();
    let [both, only_a, only_b] = samples;
    let mut a = make(&rig, &mut r, "a", &[both, only_a]);
    let mut b = make(&rig, &mut r, "b", &[both, only_b]);
    let (first, second) = (a.id.clone(), b.id.clone());
    a.actors.clear();
    b.actors.clear();
    // Files: one that both have, one of which only the second says that every device keeps it, and
    // one of each.
    for (id, tag, required) in [(&first, "a", false), (&second, "b", true)] {
        publish_file(&rig, id, "both", &vec![7; 70_000], false);
        publish_file(&rig, id, "kept", b"kept by both", required);
        publish_file(&rig, id, "own", &(0..9_000).map(|_| r.next() as u8).collect::<Vec<_>>(), false);
        rig.owner_ok(&["--as", &library_part(id, "device"), "write", NOTES, "colophon.blobReference",
            &json!({"reference": format!("again {tag}"), "required": false, "retain": true, "digest": digest(b"kept by both")}).to_string()]);
        rig.owner_ok(&["--as", &library_part(id, "owner"), "sync"]);
    }
    let (was, mut other) = (look(&rig, &first, &[]), look(&rig, &second, &[]));
    for (tag, seen) in [("first", &was), ("second", &other)] {
        let total: usize = seen.ops.values().sum();
        say(&format!("the {tag} library has {total} changes, {} records, {} open suggestions", seen.records.len(), seen.pending));
        assert!(total >= 200, "a large library, not {total} changes");
        for ns in [BOOKS, SAVED, NOTES, PODCASTS, PROJECTS, "work", "connections", "library", "library.purchases"] {
            assert!(seen.ops.keys().any(|k| k.0 == ns), "{tag} has nothing in {ns}");
        }
    }

    // Its private name is for its own ID, and is not the name of the library that takes it in.
    other.records.retain(|(ns, _), _| ns != "library.names");

    // The rehearsal sends nothing, and the move ends as it said.
    let sent = rig.home_ops();
    let rehearsal = rig.owner(&["upgrade", "--from", &first, "--rehearse"]).unwrap().value;
    assert_eq!(rig.home_ops(), sent, "seed {seed}: a rehearsal sends nothing");
    let losses = 4 + r.below(3);
    let (_, moved) = insist(&rig, &mut r, &["upgrade", "--from", &first], losses);
    for (what, tool) in [("the rehearsal", &rehearsal), ("the move", &moved)] {
        for (ns, check) in tool["check"]["namespaces"].as_object().into_iter().flatten().filter(|(_, c)| count(&c["differences"]) + count(&c["missing"]) != 0) {
            found.add(format!("{what} of the first library says that {ns} is not the same"), || format!("    {check}"));
        }
        if tool["ok"] != true {
            found.add(format!("{what} of the first library is not ok"), || format!("    {}", tool["check"]["same"]));
        }
    }
    let new = moved["into"].as_str().unwrap().to_owned();
    // When the answer to the very first request is lost, its empty place stays reserved at the home.
    assert_eq!(rig.world.borrow().sims.len(), 3, "seed {seed}: one new library, however often it was cut off");
    let device = library_part(&new, "device");
    rig.owner_ok(&["--as", &device, "sync"]);
    let now = look(&rig, &new, &[&was]);
    same(&mut found, "the first library after its move", &was, &now);
    assert!(was.pending == 0 && rig.home_ops() > sent);
    say("the first has moved");

    // The second one, rehearsed beside what is there now.
    let sent = rig.home_ops();
    let rehearsed = rig.owner(&["upgrade", "--from", &first, "--rehearse", "--with", &second]).unwrap().value["with"].clone();
    assert_eq!(rig.home_ops(), sent);
    let importer = library_part(&new, "importer");
    let source = library_part(&second, "device");
    let bring = ["combine", "--from", &source, "--into", &importer, "--bring-in"];
    let losses = 4 + r.below(3);
    let (preview, done) = insist(&rig, &mut r, &bring, losses);
    assert_eq!(done["ok"], true, "seed {seed}: {done:#}");
    rig.owner_ok(&["--as", &device, "sync"]);
    let after = look(&rig, &new, &[&now, &other]);

    // All that either wrote is there, but for what the rehearsal says can't come.
    lost(&mut found, "the first library after the bring-in", &now, &after, &Value::Null);
    lost(&mut found, "the second library after the bring-in", &other, &after, &not_brought(&rehearsed));
    assert_eq!(rehearsed["unansweredSuggestions"].as_u64().unwrap_or(0) as usize, other.pending, "seed {seed}: {rehearsed:#}");
    for tool in [&rehearsed, &preview] {
        named(&mut found, "the first library after the bring-in", [&now, &other, &after], &tool["changedRecords"], tool);
        named(&mut found, "the second library after the bring-in", [&other, &now, &after], &tool["differsFromSource"], tool);
    }
    for (at, (bytes, _)) in was.files.iter().chain(&other.files) {
        assert!(after.files.get(at).is_some_and(|(there, _)| there == bytes), "seed {seed}: the file {at}");
    }

    say("the second is brought in");

    // Both old ones close, once every suggestion is answered, and nothing is left to bring.
    for ns in [BOOKS, SAVED, NOTES, "work"] {
        let open = open(&rig, &rig.owner_root, &second, "device").engine.account().proposals(ns);
        for p in open.iter().filter(|p| p.state == "pending") {
            rig.owner_ok(&["--as", &source, "decline", "--namespace", ns, &p.id]);
        }
    }
    for old in [&second, &first] {
        let sent = rig.home_ops();
        let again = ["combine", "--from", &library_part(old, "device"), "--into", &importer, "--bring-in"];
        let preview = rig.owner_ok(&again);
        assert_eq!(preview["alreadyImported"], count(&preview["operations"]), "seed {seed}: a second bring-in {preview:#}");
        rig.owner_ok(&[&again[..], &["--yes", "--review", preview["review"].as_str().unwrap()]].concat());
        assert_eq!(rig.home_ops(), sent, "seed {seed}: a second bring-in brings nothing");
        // The names a library gave itself never come in, and it still closes. Anything else keeps it open.
        let stays = left_out(&preview);
        if stays.as_object().unwrap().iter().any(|(ns, kinds)| !ns.starts_with("library.") && count(kinds) > 0) {
            let refused = rig.owner(&["combine", "--from", old, "--into", &importer, "--close"]).map(|r| r.value);
            say(&format!("an old library stays open for {stays}"));
            let text = format!("{:?}", refused.expect_err("a library with changes left out does not close"));
            assert!(stays.as_object().unwrap().keys().any(|ns| text.contains(ns.as_str())), "seed {seed}: {text} does not say what is left of {stays}");
            continue;
        }
        let (_, closed) = insist(&rig, &mut r, &["combine", "--from", old, "--into", &importer, "--close"], 1);
        assert_eq!(closed["combinedInto"]["into"], new.as_str(), "seed {seed}: {closed:#}");
        assert_eq!(rig.home_ops(), sent, "seed {seed}: closing writes no record");
    }
    rig.owner_ok(&["--as", &device, "sync"]);
    same(&mut found, "the new library after both were closed", &after, &look(&rig, &new, &[&after]));
    say("done");
    assert!(found.all.is_empty(), "seed {seed}: {} kinds of differences", found.all.len());
}

#[test]
fn two_large_libraries_become_one_and_nothing_is_lost_unsaid() {
    let set = |name: &str| std::env::var(name).ok().map(|v| v.parse::<u64>().unwrap());
    let seeds: Vec<u64> = match set("COLOPHON_BIG_SEED") {
        Some(seed) => vec![seed],
        None => SEEDS.into_iter().chain((0..set("COLOPHON_BIG_SEEDS").unwrap_or(0)).map(|n| 100 + n)).collect(),
    };
    let samples = [sample("both", "12"), sample("a", "16"), sample("b", "16")];
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(2, usize::from).min(seeds.len()) {
            scope.spawn(|| while let Some(seed) = seeds.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                if std::panic::catch_unwind(|| journey(*seed, &samples)).is_err() {
                    failed.lock().unwrap().push(*seed);
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    assert!(failed.is_empty(), "these seeds failed, each with what it found above: {failed:?}; COLOPHON_BIG_SEED=n runs one");
}
