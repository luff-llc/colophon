//! The document, read strictly. What it says is not compared with any kind here.

use std::collections::{BTreeMap, BTreeSet};

use colophon_core::v05::encoding::{canonical, canonical_bounded_at, strict_parse};
use colophon_core::v05::terms::{valid_kind, valid_namespace};
use serde_json::{Map, Value};

use crate::{refuse, Code, Refused};

pub const FORMAT: &str = "colophon/translation/1";
pub const ENGINE: &str = "fields/1";
const LARGEST: usize = 65_536;
const DEEPEST: usize = 64;
/// The largest whole number every reader holds exactly.
pub(crate) const MOST: u64 = (1 << 53) - 1;

/// A kind, by the namespace that declares it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KindName {
    pub namespace: String,
    pub kind: String,
}

impl std::fmt::Display for KindName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.namespace, self.kind)
    }
}

/// What happens to a value on its way.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum How {
    Plain,
    /// Pairs of theirs and ours, and the value for anything else. `null` on our side is a field that
    /// is not there.
    Values(Vec<(Value, Value)>, Option<Value>),
    Times(i64),
    /// Divided by this and rounded down.
    Per(i64),
    One,
    First,
    /// The `ref` to the record of this kind that has the value as its `id`.
    Ref(KindName),
}

/// Where a field's value comes from.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Rule {
    From {
        field: String,
        how: How,
        absent: Option<Value>,
    },
    Value(Value),
    Record,
}

/// A translation as written. Only [`crate::install`] says whether two kinds can use it.
#[derive(Clone, Debug, PartialEq)]
pub struct Translation {
    pub name: String,
    pub about: String,
    pub from: KindName,
    pub to: KindName,
    pub(crate) only: BTreeMap<String, Vec<Value>>,
    pub(crate) fields: BTreeMap<String, Rule>,
    /// What a record made through it starts with. `None` if it is only for reading.
    pub(crate) back: Option<Map<String, Value>>,
    /// What to write so that a record is not shown any more. Empty if it does not say.
    pub(crate) remove: Map<String, Value>,
}

fn malformed<T>(why: impl Into<String>) -> Result<T, Refused> {
    refuse(Code::Malformed, why)
}

fn object<'a>(v: &'a Value, what: &str) -> Result<&'a Map<String, Value>, Refused> {
    match v {
        Value::Object(m) => Ok(m),
        _ => malformed(format!("{what} is not an object")),
    }
}

fn closed(m: &Map<String, Value>, names: &[&str], what: &str) -> Result<(), Refused> {
    match m.keys().find(|k| !names.contains(&k.as_str())) {
        Some(k) => malformed(format!("{what} has no field \"{k}\"")),
        None => Ok(()),
    }
}

fn need<'a>(m: &'a Map<String, Value>, name: &str, what: &str) -> Result<&'a Value, Refused> {
    match m.get(name) {
        Some(v) => Ok(v),
        None => malformed(format!("{what} lacks \"{name}\"")),
    }
}

/// `WORD/N`, where `N` has 1 to 9 digits and no leading zero.
fn numbered(s: &str) -> Option<&str> {
    let (word, n) = s.rsplit_once('/')?;
    let plain =
        (1..=9).contains(&n.len()) && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit());
    plain.then_some(word)
}

fn plain_name(v: &Value) -> Result<String, Refused> {
    let ok = |s: &&str| {
        (1..=64).contains(&s.len())
            && !s.starts_with(['-', '.'])
            && s.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'.'))
    };
    match v.as_str().filter(ok) {
        Some(s) => Ok(s.to_owned()),
        None => malformed("a name is 1 to 64 lowercase letters, digits, '-' and '.', starting with a letter or digit"),
    }
}

fn kind_name(v: &Value, what: &str) -> Result<KindName, Refused> {
    let m = object(v, what)?;
    closed(m, &["namespace", "kind"], what)?;
    let read = |name: &str, valid: fn(&str) -> bool| {
        need(m, name, what)?
            .as_str()
            .filter(|s| valid(s) && !s.starts_with("colophon."))
            .map(str::to_owned)
            .ok_or_else(|| Refused::new(Code::Malformed, format!("{what} names no {name}")))
    };
    Ok(KindName {
        namespace: read("namespace", valid_namespace)?,
        kind: read("kind", valid_kind)?,
    })
}

fn text(v: &Value) -> Result<Vec<u8>, Refused> {
    canonical(v).map_err(|e| Refused::new(Code::Malformed, e.to_string()))
}

/// Whether every number is written as a whole one that any reader holds exactly. `1.0` is not:
/// after parsing, some languages cannot tell it from `1`.
fn whole_numbers(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.as_i64().is_some_and(|n| n.unsigned_abs() <= MOST),
        Value::Array(items) => items.iter().all(whole_numbers),
        Value::Object(m) => m.values().all(whole_numbers),
        _ => true,
    }
}

fn listed(v: &Value, most: usize, what: &str) -> Result<Vec<Value>, Refused> {
    match v.as_array() {
        Some(items) if (1..=most).contains(&items.len()) => Ok(items.clone()),
        _ => malformed(format!("{what} is a list of 1 to {most}")),
    }
}

fn rule(v: &Value) -> Result<Rule, Refused> {
    let m = object(v, "a rule")?;
    if let Some(value) = m.get("value") {
        closed(m, &["value"], "a fixed value")?;
        return Ok(Rule::Value(value.clone()));
    }
    if let Some(record) = m.get("record") {
        closed(m, &["record"], "a ref to the record")?;
        return match record {
            Value::Bool(true) => Ok(Rule::Record),
            _ => malformed("\"record\" is true"),
        };
    }
    let Some(field) = need(m, "from", "a rule")?.as_str() else {
        return malformed("\"from\" names a field");
    };
    let how: Vec<&str> = ["values", "times", "per", "list", "ref"]
        .into_iter()
        .filter(|k| m.contains_key(*k))
        .collect();
    if how.len() > 1 {
        return malformed("a rule has one of \"values\", \"times\", \"per\", \"list\" and \"ref\"");
    }
    let mut names = vec!["from", "absent"];
    names.extend(&how);
    let how = match how.first() {
        None => How::Plain,
        Some(&"values") => {
            names.push("else");
            let mut seen = BTreeSet::new();
            let mut pairs = vec![];
            for pair in listed(&m["values"], 256, "\"values\"")? {
                let Some([theirs, ours]) = pair.as_array().map(Vec::as_slice) else {
                    return malformed("\"values\" holds pairs");
                };
                if !seen.insert(text(theirs)?) {
                    return malformed(format!("{theirs} is listed twice"));
                }
                pairs.push((theirs.clone(), ours.clone()));
            }
            How::Values(pairs, m.get("else").cloned())
        }
        Some(&name @ ("times" | "per")) => match m[name].as_i64() {
            Some(n) if (2..=1_000_000_000).contains(&n) && name == "times" => How::Times(n),
            Some(n) if (2..=1_000_000_000).contains(&n) => How::Per(n),
            _ => return malformed(format!("\"{name}\" is from 2 to 1,000,000,000")),
        },
        Some(&"ref") => How::Ref(kind_name(&m["ref"], "\"ref\"")?),
        Some(_) => match m["list"].as_str() {
            Some("one") => How::One,
            Some("first") => How::First,
            _ => return malformed("\"list\" is \"one\" or \"first\""),
        },
    };
    closed(m, &names, "a rule")?;
    Ok(Rule::From {
        field: field.to_owned(),
        how,
        absent: m.get("absent").cloned(),
    })
}

impl Translation {
    /// Whether anything may be written through it: not with `"back": false`.
    pub fn can_write(&self) -> bool {
        self.back.is_some()
    }

    /// Read a document from its text, which is how one is installed: once parsed, nobody can tell
    /// that a name was given twice.
    pub fn parse(text: &str) -> Result<Translation, Refused> {
        match strict_parse(text.as_bytes()) {
            Ok(document) => Self::read(&document),
            Err(e) => malformed(e.to_string()),
        }
    }

    /// Read a document. One for a newer reader is [`Code::Later`], anything else that is not a
    /// translation [`Code::Malformed`].
    pub fn read(document: &Value) -> Result<Translation, Refused> {
        let what = "a translation";
        let m = object(document, what)?;
        match need(m, "format", what)?.as_str() {
            Some(FORMAT) => {}
            Some(s) if numbered(s) == Some("colophon/translation") => {
                return refuse(Code::Later, format!("it is written as {s}"))
            }
            _ => return malformed(format!("\"format\" is not \"{FORMAT}\"")),
        }
        let name = plain_name(need(m, "name", what)?)?;
        let from = kind_name(need(m, "from", what)?, "\"from\"")?;
        let to = kind_name(need(m, "to", what)?, "\"to\"")?;
        if from == to {
            return malformed("\"from\" and \"to\" are one kind");
        }
        let word =
            |w: &str| (1..=32).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase());
        match need(m, "engine", what)?.as_str() {
            Some(ENGINE) => {}
            Some(s) if numbered(s).is_some_and(word) => {
                return refuse(Code::Later, format!("it is worked out by {s}"))
            }
            _ => return malformed(format!("\"engine\" is not \"{ENGINE}\"")),
        }
        let names = [
            "format", "engine", "name", "about", "from", "to", "only", "fields", "back", "remove",
        ];
        closed(m, &names, what)?;
        if canonical_bounded_at(document, LARGEST, DEEPEST).is_err() {
            return malformed(format!(
                "it is over {LARGEST} bytes or nests over {DEEPEST} deep"
            ));
        }
        if !whole_numbers(document) {
            return malformed("a number in it is not a whole one between -(2^53 - 1) and 2^53 - 1");
        }
        let about = match m.get("about") {
            None => String::new(),
            Some(v) => match v.as_str().filter(|s| s.len() <= 400) {
                Some(s) => s.to_owned(),
                None => return malformed("\"about\" is a text of up to 400 bytes"),
            },
        };
        let mut only = BTreeMap::new();
        if let Some(v) = m.get("only") {
            for (field, values) in object(v, "\"only\"")? {
                only.insert(field.clone(), listed(values, 64, "a field of \"only\"")?);
            }
        }
        let rules = object(need(m, "fields", what)?, "\"fields\"")?;
        if !(1..=64).contains(&rules.len()) {
            return malformed("\"fields\" holds 1 to 64 rules");
        }
        let fields = rules
            .iter()
            .map(|(field, v)| Ok((field.clone(), rule(v)?)))
            .collect::<Result<_, Refused>>()?;
        let back = match m.get("back") {
            None => Some(Map::new()),
            Some(Value::Bool(false)) => None,
            Some(v) => Some(object(v, "\"back\"")?.clone()),
        };
        let remove = match m.get("remove") {
            None => Map::new(),
            Some(_) if back.is_none() => {
                return malformed("nothing is removed through what is only for reading")
            }
            Some(v) => match object(v, "\"remove\"")? {
                m if m.is_empty() => return malformed("\"remove\" writes something"),
                m => m.clone(),
            },
        };
        Ok(Translation {
            name,
            about,
            from,
            to,
            only,
            fields,
            back,
            remove,
        })
    }
}
