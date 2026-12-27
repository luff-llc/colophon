//! A suggestion of several records that stand or fall together, `colophon.suggest`: who asked for it,
//! which list it is on, and its children in order. It is one operation with one ID, so an accept names
//! all of it or none. Written only in 1.0 libraries.
use super::encoding::{digest, record_len, Obj};
use super::ids::is_key_id;
use super::kinds::valid_field_name;
use super::names::{self, check_label};
use super::terms::valid_kind;
use super::{require, Result};
use crate::model::OperationView;
use serde_json::{json, Value};

/// The kind.
pub const KIND: &str = "colophon.suggest";
/// The most children in one suggestion.
pub const MAX_CHILDREN: usize = 64;
/// The largest payload, in bytes of canonical JSON.
pub const MAX_BYTES: usize = 1 << 20;
/// The longest name or title, in characters.
pub const MAX_TEXT: usize = 80;

/// The chat app a suggestion is made for.
#[derive(Clone, Copy, Debug)]
pub struct ChatApp<'a> {
    /// Its pairing's ID, as the gateway made it.
    pub pairing: &'a str,
    /// What it calls itself. Without a name the suggestion doesn't say who asked.
    pub name: Option<&'a str>,
}

/// The chat app that `payload` was suggested for, as a person is shown it: `{"id", "callsItself"}`. The name is its own
/// claim, and whoever suggests wrote it, so it is given as words show it.
pub fn shown_chat_app(payload: &Value) -> Option<Value> {
    let from = payload.get("from").filter(|f| f.is_object())?;
    Some(json!({"id": from["pairing"], "callsItself": names::shown_name(from["name"].as_str().unwrap_or_default())}))
}

/// The list that `payload` is on, as a person is shown it: `{"id", "title"?}`.
pub fn shown_list(payload: &Value) -> Option<Value> {
    let list = payload.get("list").filter(|l| l.is_object())?;
    let mut shown = json!({"id": list["id"]});
    if let Some(title) = list["title"].as_str() {
        shown["title"] = json!(names::shown(title));
    }
    Some(shown)
}

impl ChatApp<'_> {
    /// The suggestion's `from`: the pairing's ID in digits alone, and the name as far as the format takes it.
    pub(crate) fn said(&self) -> Option<Value> {
        let name: String = self.name?.chars().filter(|c| !names::restyles(*c)).take(MAX_TEXT).collect();
        let name = Some(name).filter(|n| !names::is_blank(n)).unwrap_or_else(|| "Chat app".into());
        let digits = self.pairing.replace('-', "");
        let pairing = if is_key_id(&digits) { digits } else { digest(self.pairing.as_bytes())[..32].to_owned() };
        Some(json!({"pairing": pairing, "name": name}))
    }
}

/// One record a suggestion would write.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Child<'a> {
    /// Its kind.
    pub kind: &'a str,
    /// Its payload.
    pub payload: &'a Value,
    /// What the record must hold when an owner says yes, `null` for no record. Only the device that says yes
    /// looks: judged later, a change that arrives late would undo what people have acted on.
    pub was: Option<&'a Value>,
    /// Do nothing where the record is there already. Every reader decides it, where the group takes effect.
    /// As `was`, only for a kind with one record for each ID.
    pub skip: bool,
}

/// The children of a suggestion's payload, if it keeps to the format. `declared`: its namespace is one with
/// declared kinds, which the entry that adds a namespace settles for good. A module compares versions itself.
pub fn read(payload: &Value, declared: bool) -> Result<Vec<Child<'_>>> {
    let text = |s: &str| s.chars().count() <= MAX_TEXT && !names::is_blank(s) && check_label(s).is_ok();
    let mut o = Obj::new(payload.clone(), "suggestion")?;
    if let Some(mut from) = o.opt_obj("from")? {
        require(is_key_id(&from.string("pairing")?), "suggestion: a pairing ID")?;
        require(text(&from.string("name")?), "suggestion: a name of 1 to 80 characters, on one line and visible")?;
        from.finish_closed()?;
    }
    if let Some(mut list) = o.opt_obj("list")? {
        require(is_key_id(&list.string("id")?), "suggestion: a list ID")?;
        if let Some(title) = list.opt_string("title")? {
            require(text(&title), "suggestion: a title of 1 to 80 characters, on one line and visible")?;
        }
        list.finish_closed()?;
    }
    o.value("children")?;
    o.finish_closed()?;
    require(record_len(payload)? <= MAX_BYTES, "a suggestion is at most 1 MiB")?;
    let children = payload["children"].as_array().map(Vec::as_slice).unwrap_or_default();
    require((1..=MAX_CHILDREN).contains(&children.len()), "a suggestion holds 1 to 64 records")?;
    children.iter().map(|child| read_child(child, declared)).collect()
}

fn read_child(child: &Value, declared: bool) -> Result<Child<'_>> {
    let known = |name: &String| ["kind", "payload", "was", "ifThere"].contains(&name.as_str());
    let fields = child.as_object().filter(|all| all.keys().all(known));
    let kind = child["kind"].as_str().filter(|kind| valid_kind(kind) && !kind.starts_with("colophon."));
    let (Some(fields), Some(kind), true) = (fields, kind, child["payload"].is_object()) else {
        return Err(super::malformed("suggestion: a child is a kind and a payload"));
    };
    let (was, skip) = (fields.get("was"), fields.get("ifThere"));
    require(
        was.is_none_or(|was| {
            was.is_null()
                || was.as_object().is_some_and(|all| !all.is_empty() && all.keys().all(|name| valid_field_name(name)))
        }),
        "suggestion: `was` is null or names fields",
    )?;
    require(skip.is_none_or(|skip| skip == "skip"), "suggestion: `ifThere` is \"skip\"")?;
    require(was.is_none() || skip.is_none(), "suggestion: a record is compared or skipped, not both")?;
    require(declared || (was.is_none() && skip.is_none()), "suggestion: this section compares versions itself")?;
    Ok(Child { kind, payload: &child["payload"], was, skip: skip.is_some() })
}

/// The children of a payload [`read`] has passed. Never some of them: all or none.
pub(crate) fn children(payload: &Value) -> Vec<Child<'_>> {
    let all = payload["children"].as_array().map(Vec::as_slice).unwrap_or_default();
    all.iter().map(|child| read_child(child, true)).collect::<Result<_>>().unwrap_or_default()
}

/// The child at `at` as an operation of its own, by who made the suggestion and when.
pub(crate) fn view(op: &OperationView, child: &Child<'_>, at: usize) -> OperationView {
    OperationView {
        id: child_id(&op.id, at),
        kind: child.kind.to_owned(),
        author: op.author.clone(),
        author_label: op.author_label.clone(),
        origin: op.origin.clone(),
        clock: op.clock,
        authority: op.authority,
        created: op.created.clone(),
        payload: child.payload.clone(),
    }
}

/// Why an accepted suggestion has no effect, as an operation that broke a rule is listed.
pub(crate) fn refusal(op: &OperationView, at: usize, row: &Value) -> Value {
    json!({
        "operation": op.id, "child": at, "record": row["payload"]["id"].as_str().filter(|id| super::kinds::valid_id(id)),
        "author": op.author, "kind": row["kind"], "reason": row["refused"],
    })
}

/// The ID a child takes effect under: 30 digits of a digest over the suggestion's ID, then its place in two.
/// The IDs so sort as the children do, for a module that settles a tie by them. The preimage names its own
/// purpose, so to make one equal an operation's ID takes the same guessing as to forge that ID.
pub fn child_id(suggestion: &str, at: usize) -> String {
    let preimage = format!("colophon/suggest-child/1\n{suggestion}");
    format!("{}{at:02x}", &digest(preimage.as_bytes())[..30])
}
