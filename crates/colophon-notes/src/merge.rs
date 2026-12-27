//! What each change says, and what makes the newest word stand, when two libraries were joined (see
//! [`colophon_core::merge`]). A notebook's title, and whether it is put away, go by date. The words of a cell are only put
//! back where an older edit went over them unseen; where both are kept, a person picks.
use crate::{is_deleted, string, NotesState};
use colophon_core::merge::{gone_over, unsaid, Change, Place, Says, Word};
use serde_json::{json, Value};
use std::borrow::Cow;

pub(crate) fn says(change: &Change<'_>) -> Option<Says> {
    let p = change.payload;
    let id = string(p, "id");
    let source = |field: &str| {
        let mut out = Says::of(id, "cell", p, &[]);
        out.sets.push(((id.to_owned(), Cow::Borrowed("cell")), "source".into(), p[field].clone()));
        out
    };
    Some(match change.kind {
        "createNotebook" => Says { creates: vec![(id.to_owned(), Cow::Borrowed("notebook"))], ..Says::default() },
        "renameNotebook" => Says::of(id, "notebook", p, &["title"]),
        "archiveNotebook" => Says::of(id, "notebook", p, &["archived"]),
        "putCell" | "resolveCell" => source("source"),
        "editNote" => source("text"),
        "addNote" => Says { expects: Vec::new(), creates: vec![(id.to_owned(), Cow::Borrowed("cell"))], ..source("text") },
        _ => return None,
    })
}

pub(crate) fn settle(state: &NotesState, (id, component): &Place, words: &[Word]) -> Option<(String, Value)> {
    if component == "notebook" {
        let book = state.books.get(id)?;
        // One after the other: each has the notebook's version to follow.
        let (field, value) = unsaid(words, book).into_iter().next()?;
        let kind = if field == "title" { "renameNotebook" } else { "archiveNotebook" };
        return Some((kind.into(), json!({"id": id, "expect": book["revision"], field: value})));
    }
    let cell = state.cells.get(id).map(|c| &c.value).filter(|c| !is_deleted(c))?;
    let newer = gone_over(words.first()?, &cell["source"])?;
    Some(("putCell".into(), json!({"id": id, "notebook": cell["notebook"], "kind": cell["kind"], "source": newer,
        "expect": cell["revision"]})))
}
