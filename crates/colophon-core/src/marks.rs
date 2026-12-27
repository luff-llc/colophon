//! The shared `marks` query: highlights and notes from any namespace that holds them, in one
//! shape, so an app can show marks from every source without knowing each domain.
//!
//! A mark is `{"ref", "mark", "quote", "note", "place", "via", "author", "authorLabel",
//! "authorKind", "at", "clock"}`. `ref` is a `ref` value (see `v05::kinds`) naming the record the
//! mark is on, with its anchor. `authorKind` is `agent` when the authenticated author is an
//! agent and `person` otherwise. `at` is the author's claimed time and may be null. Pages are
//! newest first by fold order (clock, author, operation ID), `offset`/`limit` (default 50, maximum
//! 200), with `nextOffset` null at the end.
use serde_json::{json, Value};

/// One mark before paging.
pub struct Mark {
    /// Fold-order key: the clock, author and ID of the operation that wrote it.
    pub order: (u64, String, String),
    /// The mark in the shared shape.
    pub value: Value,
}

/// Fields every domain fills the same way.
pub struct Attribution<'a> {
    /// Authenticated author ID.
    pub author: &'a str,
    /// Authenticated author label, if held.
    pub author_label: &'a Value,
    /// Reducer origin for the authenticated author.
    pub origin: &'a str,
    /// Operation clock.
    pub clock: u64,
    /// Operation ID.
    pub revision: &'a str,
    /// The claimed time, if held.
    pub at: Value,
}

/// Build one mark.
pub fn mark(
    reference: Value,
    id: &str,
    quote: Option<&str>,
    note: Option<&str>,
    place: Option<String>,
    via: Option<&str>,
    who: Attribution<'_>,
) -> Mark {
    let text = |s: Option<&str>| {
        s.filter(|s| !s.is_empty())
            .map_or(Value::Null, |s| json!(s))
    };
    Mark {
        order: (who.clock, who.author.to_owned(), who.revision.to_owned()),
        value: json!({
            "ref": reference,
            "mark": id,
            "quote": text(quote),
            "note": text(note),
            "place": place.map_or(Value::Null, |p| json!(p)),
            "via": text(via),
            "author": who.author,
            "authorLabel": who.author_label,
            "authorKind": if who.origin == "ai" { "agent" } else { "person" },
            "at": who.at,
            "clock": who.clock,
        }),
    }
}

/// The `marks` query's input contract.
pub fn spec() -> crate::domain::Spec {
    crate::domain::Spec {
        name: "marks".into(),
        description: "Highlights and notes in one shared shape, newest first (default 50, maximum 200); nextOffset is null at the end".into(),
        input_schema: json!({"type":"object","properties":{
            "offset":{"type":"integer","minimum":0},
            "limit":{"type":"integer","minimum":1,"maximum":200}},
            "additionalProperties":false}),
        effect: None,
    }
}

/// One page of marks, newest first.
pub fn page(mut marks: Vec<Mark>, args: &Value) -> Value {
    let offset = args["offset"].as_u64();
    let limit = args["limit"].as_u64();
    let bad = |v: &Value| !v.is_null() && !v.is_u64();
    if bad(&args["offset"]) || bad(&args["limit"]) || limit.is_some_and(|l| l == 0 || l > 200) {
        return json!({"failure": "invalidArgument"});
    }
    let offset = offset.unwrap_or(0) as usize;
    let limit = limit.unwrap_or(50) as usize;
    marks.sort_by(|a, b| b.order.cmp(&a.order));
    let total = marks.len();
    let end = offset.saturating_add(limit).min(total);
    let items: Vec<Value> = marks
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|m| m.value)
        .collect();
    json!({"items": items, "nextOffset": (end < total).then_some(end)})
}
