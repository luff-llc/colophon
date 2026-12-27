//! What each change says, and what makes the newest word stand, when two libraries were joined (see
//! [`colophon_core::merge`]). A book's details, its place and where its copy is go by date, field by field. A plan and a
//! note's text are only put back where an older one went over them unseen; where both are kept, a person picks.
use crate::{s, BooksState};
use colophon_core::merge::{gone_over, unsaid, Change, Place, Says, Word};
use serde_json::{json, Map, Value};
use std::borrow::Cow;

const DETAILS: [&str; 8] = ["title", "creator", "isbn", "pages", "coverID", "cover", "publicationYear", "catalogKey"];

pub(crate) fn says(change: &Change<'_>) -> Option<Says> {
    let p = change.payload;
    let id = s(p, "id");
    let place = |component| -> Place { (id.to_owned(), Cow::Borrowed(component)) };
    Some(match change.kind {
        "addBook" => Says { creates: vec![place("metadata"), place("plan")], ..Says::default() },
        "editBook" => Says::of(id, "metadata", p, &DETAILS),
        // Which reading a plan is of is not a word to compare.
        "setPlan" | "resolvePlan" => Says::of(id, "plan", p, &["status", "started", "finished", "reread"]),
        "setHolding" => Says::of(id, "holding", p, &["ownership", "format", "via", "place"]),
        "position" => Says { expects: Vec::new(), ..Says::of(id, "progress", p, &["fraction", "page"]) },
        "addNote" => Says { creates: vec![place("text")], sets: vec![(place("text"), "text".into(), p["text"].clone())], ..Says::default() },
        "editNote" | "resolveNote" => Says::of(id, "text", p, &["text"]),
        _ => return None,
    })
}

pub(crate) fn settle(state: &BooksState, (id, component): &Place, words: &[Word]) -> Option<(String, Value)> {
    if component == "text" {
        let note = state.notes.get(id).filter(|n| !n.deleted)?;
        let newer = gone_over(words.first()?, &note.value["text"])?;
        return Some(("editNote".into(), json!({"id": id, "text": newer, "expect": note.value["revision"]})));
    }
    let book = state.books.get(id).filter(|b| !b.deleted)?;
    let of = |kind: &str, fields: Map<String, Value>, needed: &str, now: &Value| {
        if fields.is_empty() {
            return None;
        }
        let mut p = json!({"id": id, needed: now[needed]});
        p.as_object_mut()?.extend(fields);
        if component != "progress" {
            p["expect"] = book.heads[component.as_ref()].clone();
        }
        Some((kind.to_owned(), p))
    };
    match component.as_ref() {
        "metadata" => of("editBook", unsaid(words, &book.value), "title", &book.value),
        "progress" => of("position", unsaid(words, &book.value), "fraction", &book.value),
        "holding" => {
            let holding = book.holding.clone().unwrap_or_default();
            of("setHolding", unsaid(words, &holding), "ownership", &holding)
        }
        "plan" if words.iter().all(|w| w.field != "reread") => {
            let now = book.current();
            let gone = words.iter()
                .filter_map(|w| Some((w.field.to_string(), gone_over(w, now.get(w.field.as_ref()).unwrap_or(&Value::Null))?.clone())))
                .collect();
            of("setPlan", gone, "status", now)
        }
        _ => None,
    }
}
