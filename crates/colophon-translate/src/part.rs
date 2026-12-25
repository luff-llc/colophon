//! What the parts built into Colophon answer, as records of kinds, so that a translation can start
//! from them. Saved links, podcasts, books and notes are not kept as records of declared kinds: each
//! has its own commands and its own queries. `conformance/translation/parts.json` says which query
//! answers with rows, and where in a row each field is.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use colophon_core::v05::kinds::{FieldType, Kind, Scalar};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::document::MOST;
use crate::KindName;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    namespace: String,
    query: String,
    rows: String,
    #[serde(default)]
    at: BTreeMap<String, String>,
    kind: Value,
}

/// The rows of one query of a built-in part, as records of a kind.
#[derive(Debug)]
pub struct Part {
    pub name: KindName,
    /// The query that answers with them.
    pub query: String,
    /// What its records look like. No library declares it, and nothing is written to it.
    pub kind: Kind,
    rows: String,
    at: BTreeMap<String, String>,
}

fn find<'a>(v: &'a Value, path: &str) -> &'a Value {
    path.split('.').fold(v, |v, name| &v[name])
}

/// Every one there is.
pub fn parts() -> &'static [Part] {
    static ALL: OnceLock<Vec<Part>> = OnceLock::new();
    ALL.get_or_init(|| {
        let text = include_str!("../../../conformance/translation/parts.json");
        let written: Vec<Written> = serde_json::from_str(text).unwrap_or_default();
        let read = |w: Written| {
            let kind = Kind::parse(w.kind).ok()?;
            Some(Part {
                name: KindName {
                    namespace: w.namespace,
                    kind: kind.name.clone(),
                },
                query: w.query,
                rows: w.rows,
                at: w.at,
                kind,
            })
        };
        written.into_iter().filter_map(read).collect()
    })
}

impl Part {
    /// The rows in one answer of its query.
    pub fn rows<'a>(&self, answer: &'a Value) -> &'a [Value] {
        find(answer, &self.rows)
            .as_array()
            .map_or(&[], Vec::as_slice)
    }

    /// A row as a record: its id and its value. `None` if it is not one of this kind.
    pub fn record(&self, row: &Value) -> Option<(String, Map<String, Value>)> {
        let held = |name: &str| find(row, self.at.get(name).map_or(name, String::as_str));
        let id = held("id").as_str()?;
        let mut value = Map::new();
        for (name, field) in &self.kind.fields {
            let v = match held(name) {
                Value::Null => continue,
                Value::Number(n) if field.ty == FieldType::Scalar(Scalar::Integer) => whole(n)?,
                v => v.clone(),
            };
            value.insert(name.clone(), v);
        }
        let mut payload = Value::Object(value.clone());
        payload["id"] = json!(id);
        self.kind.check(&payload).ok()?;
        Some((id.to_owned(), value))
    }
}

/// A number rounded down: seconds are kept with their fractions, and kinds have whole numbers.
fn whole(n: &serde_json::Number) -> Option<Value> {
    if n.is_f64() {
        let down = n.as_f64()?.floor();
        return (down.abs() <= MOST as f64).then(|| json!(down as i64));
    }
    Some(Value::Number(n.clone()))
}
