//! Record kinds as documents (0.6 design, item 3).
//!
//! A kind is data: a name, a version, typed fields with bounds, the fields a record must hold
//! and one merge rule from a fixed set. A `namespace.add` authority entry carries the kind
//! documents of the namespace it declares, so they are controller-signed, ordered in the
//! history and the same for every member and home. The core validates each operation's payload
//! against its kind document and merges by the rule's name. Nothing in a kind document is
//! executed.
//!
//! The format is closed: a field this reader does not know, an unknown type or an unknown merge
//! rule is `malformed`. A document written in a later `language` (absent means 1) is the way
//! forward: this reader takes only its name, version and language, the namespace is declared all
//! the same, and each record of that kind, and nothing else, is `newerFormat`.
//!
//! Merge rules:
//!
//! - `replace`: one record per `id`. The operation latest in `(clock, author, operation id)`
//!   order holds the whole record.
//! - `fields`: one record per `id`. Each field holds the value of the latest operation that
//!   carried it, in the same order. A record is listed once it holds every required field.
//! - `append`: every operation is its own item, identified by its operation ID and listed in
//!   `(clock, author, operation id)` order. Items are never merged.
//!
//! Readers fold operations in authenticated order, replaying the suffix when a late operation arrives.
use super::encoding::{bounds, byte_len_in, canonical, decode_base64, parse_date, record_len, uint, Obj};
use super::suggest;
use super::terms::{valid_kind, valid_namespace};
use super::{malformed, require, Failure, Result};
mod rules;
use crate::model::OperationView;
use rules::Rules;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Most kind documents in one namespace.
pub const MAX_KINDS: usize = 64;
/// Most fields in one kind document.
pub const MAX_FIELDS: usize = 64;
/// Largest canonical kind document, in bytes.
pub const MAX_DOCUMENT_BYTES: usize = 16_384;
/// Largest `maxBytes` a kind may allow its payloads.
pub const MAX_PAYLOAD_BYTES: u64 = 262_144;
/// Longest record `id`, in bytes.
pub const MAX_ID_BYTES: usize = 256;

/// How operations of a kind combine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Merge {
    /// The latest operation holds the whole record.
    Replace,
    /// The latest operation that carried a field holds that field.
    Fields,
    /// Every operation is its own item.
    Append,
}
impl Merge {
    /// The rule's name in a kind document.
    pub fn name(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::Fields => "fields",
            Self::Append => "append",
        }
    }
    fn keyed(self) -> bool {
        !matches!(self, Self::Append)
    }
}

/// A scalar field type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scalar {
    /// A string. `max` bounds its bytes.
    String,
    /// An integer from −(2^53 − 1) to 2^53 − 1.
    Integer,
    /// `true` or `false`.
    Boolean,
    /// Standard padded base64. `max` bounds the decoded bytes.
    Bytes,
    /// A date as the protocol writes it: `YYYY-MM-DDTHH:mm:ssZ`, optionally with `.sss`.
    Timestamp,
    /// The `id` of another record: 1 to 256 bytes with no control characters.
    Id,
    /// A reference to a record in any namespace: the closed object
    /// `{"namespace", "kind", "id", "anchor"?}`. `anchor` is an object of at most
    /// [`MAX_ANCHOR_BYTES`] canonical bytes (a passage, a second, a page). The core checks the
    /// shape only, never that the record exists or that the reader may see it: a reference is
    /// not access.
    Ref,
}
impl Scalar {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "string" => Self::String,
            "integer" => Self::Integer,
            "boolean" => Self::Boolean,
            "bytes" => Self::Bytes,
            "timestamp" => Self::Timestamp,
            "id" => Self::Id,
            "ref" => Self::Ref,
            _ => return None,
        })
    }
    fn sized(self) -> bool {
        matches!(self, Self::String | Self::Bytes)
    }
    fn accepts(self, value: &Value, max: Option<u64>) -> bool {
        let within = |n: usize| max.is_none_or(|m| n as u64 <= m);
        match self {
            Self::String => value.as_str().is_some_and(|s| within(s.len())),
            Self::Integer => match value {
                Value::Number(n) if !n.is_f64() => n
                    .as_i64()
                    .is_some_and(|v| v.unsigned_abs() <= bounds::MAX_INTEGER),
                _ => false,
            },
            Self::Boolean => value.is_boolean(),
            Self::Bytes => value.as_str().is_some_and(|s| {
                let limit = max.unwrap_or(MAX_PAYLOAD_BYTES) as usize;
                decode_base64(s, limit).is_ok()
            }),
            Self::Timestamp => value.as_str().is_some_and(|s| parse_date(s).is_some()),
            Self::Id => value.as_str().is_some_and(valid_id),
            Self::Ref => valid_ref(value),
        }
    }
}

/// Largest canonical `anchor` of a `ref`, in bytes.
pub const MAX_ANCHOR_BYTES: usize = 1024;

/// A `ref` value: a closed object naming a namespace, a kind, a record `id` and optionally an
/// anchor object inside that record.
pub fn valid_ref(value: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    if !map
        .keys()
        .all(|k| matches!(k.as_str(), "namespace" | "kind" | "id" | "anchor"))
    {
        return false;
    }
    let text = |k: &str, ok: fn(&str) -> bool| map.get(k).and_then(Value::as_str).is_some_and(ok);
    text("namespace", valid_namespace)
        && text("kind", valid_kind)
        && text("id", valid_id)
        && map.get("anchor").is_none_or(|a| {
            a.is_object() && record_len(a).is_ok_and(|len| len <= MAX_ANCHOR_BYTES)
        })
}

/// A field's type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldType {
    /// One scalar.
    Scalar(Scalar),
    /// A list of one scalar type. `max` bounds its length.
    List(Scalar),
    /// A JSON object the core stores and never looks inside. `max` bounds its canonical bytes.
    Json,
}

/// One declared field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    /// Its type.
    pub ty: FieldType,
    /// Its bound, when the document gives one (see each type).
    pub max: Option<u64>,
}
impl Field {
    /// Whether a value is of its type and within its bound.
    pub fn accepts(&self, value: &Value) -> bool {
        match self.ty {
            FieldType::Scalar(s) => s.accepts(value, self.max),
            FieldType::List(s) => value.as_array().is_some_and(|items| {
                self.max.is_none_or(|m| items.len() as u64 <= m)
                    && items.iter().all(|item| s.accepts(item, None))
            }),
            FieldType::Json => {
                value.is_object()
                    && self
                        .max
                        .is_none_or(|m| record_len(value).is_ok_and(|len| len as u64 <= m))
            }
        }
    }
}

/// A record `id`: 1 to 256 bytes with no control characters.
pub fn valid_id(s: &str) -> bool {
    byte_len_in(s, 1, MAX_ID_BYTES) && !s.chars().any(char::is_control)
}

/// A field name: 1 to 64 bytes of `A–Z a–z 0–9 _`. `id` is the record's identity and cannot be
/// declared.
pub(crate) fn valid_field_name(s: &str) -> bool {
    byte_len_in(s, 1, 64) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && s != "id"
}

/// The latest language of kind documents this reader knows.
pub const LANGUAGE: u64 = 1;

/// One kind document, parsed. Never stored in this form: see [`Kinds`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kind {
    /// The operation kind this document describes.
    pub name: String,
    /// Version 1 is the original format. Versions starting at 2 use the v2 format.
    pub version: u64,
    /// The language it is written in. Past [`LANGUAGE`] only `name`, `version` and `document`
    /// are read, and no payload fits: see [`Kind::readable`].
    pub language: u64,
    /// How operations combine.
    pub merge: Merge,
    /// Declared fields by name.
    pub fields: BTreeMap<String, Field>,
    /// Fields a record must hold.
    pub required: BTreeSet<String>,
    /// Largest canonical payload, in bytes.
    pub max_bytes: u64,
    rules: Rules,
    /// The document as signed, for export.
    pub document: Value,
}
impl Kind {
    /// Whether this reader knows what the document says.
    pub fn readable(&self) -> bool {
        self.language <= LANGUAGE
    }

    /// Whether versions from before 1.0 refuse the document, and with it the entry that brings it.
    pub(crate) fn since_v1(&self) -> bool {
        self.language > 1 || self.rules.since_v1()
    }

    /// Whether a write that changes these fields has to name the operation it was based on.
    pub fn needs_basis<'a>(&self, fields: impl IntoIterator<Item = &'a str>) -> bool {
        self.rules.needs_basis(fields.into_iter())
    }

    /// The field in which a write names the operation it was based on, if the kind has one.
    pub fn basis(&self) -> Option<&str> {
        self.rules.basis()
    }

    /// Whether an answer to a proposal counts: nobody else has to write what it holds.
    pub(crate) fn may_settle(&self, payload: &Value, by: Writer<'_>) -> bool {
        self.rules.may_settle(payload, self.merge, by)
    }

    pub(crate) fn has_writers(&self) -> bool {
        self.rules.has_writers()
    }

    /// `made`: whether the author wrote the operation being withdrawn, which stands in here for
    /// having made the record. It is the stricter of the two.
    pub(crate) fn can_retract(
        &self,
        payload: &Value,
        author: &str,
        controller: bool,
        made: bool,
    ) -> bool {
        self.rules
            .can_retract(payload, self.merge, author, controller, made)
    }

    /// Point the payload's `ref` and `id` fields at the records they name in another library.
    /// `new` answers for a namespace (none is this kind's own), a kind when the link names one, and
    /// an ID, when that ID changed.
    pub(crate) fn point_links<'a>(
        &self,
        payload: &mut Value,
        new: impl Fn(Option<&str>, Option<&str>, &str) -> Option<&'a String>,
    ) {
        let point = |scalar: Scalar, value: &mut Value| {
            let changed = match scalar {
                Scalar::Ref => value["id"].as_str()
                    .and_then(|id| new(value["namespace"].as_str(), value["kind"].as_str(), id)),
                Scalar::Id => value.as_str().and_then(|id| new(None, None, id)),
                _ => None,
            };
            if let Some(id) = changed {
                if scalar == Scalar::Ref {
                    value["id"] = json!(id);
                } else {
                    *value = json!(id);
                }
            }
        };
        for (name, field) in &self.fields {
            let Some(value) = payload.get_mut(name) else { continue };
            match (field.ty, value) {
                (FieldType::Scalar(scalar), value) => point(scalar, value),
                (FieldType::List(scalar), Value::Array(items)) => items.iter_mut().for_each(|v| point(scalar, v)),
                _ => {}
            }
        }
    }

    /// Parse one kind document.
    pub fn parse(document: Value) -> Result<Self> {
        Self::parse_with_rules_format(document, true)
    }

    pub(crate) fn parse_with_rules_format(document: Value, rules_format: bool) -> Result<Self> {
        require(
            canonical(&document).is_ok_and(|b| b.len() <= MAX_DOCUMENT_BYTES),
            "kind: the document is too large or not canonical JSON",
        )?;
        let mut o = Obj::new(document.clone(), "kind")?;
        let version = o.uint("version")?;
        require(version >= 1, "kind: versions start at 1")?;
        if version >= 2 && !rules_format {
            return Err(Failure::NewerFormat(format!("kind version {version}")));
        }
        let name = o.string("name")?;
        require(
            valid_kind(&name) && !name.starts_with("colophon."),
            "kind: invalid or reserved name",
        )?;
        let language = if rules_format { o.opt_uint("language")? } else { None };
        require(
            language.is_none_or(|l| l > 1),
            "kind: the first language is not written",
        )?;
        let language = language.unwrap_or(1);
        if language > LANGUAGE {
            return Ok(Self {
                name,
                version,
                language,
                merge: Merge::Append,
                fields: BTreeMap::new(),
                required: BTreeSet::new(),
                max_bytes: 0,
                rules: Rules::default(),
                document,
            });
        }
        let merge = match o.string("merge")?.as_str() {
            "replace" => Merge::Replace,
            "fields" => Merge::Fields,
            "append" => Merge::Append,
            _ => return Err(malformed("kind: unknown merge rule")),
        };
        let Value::Object(declared) = o.value("fields")? else {
            return Err(malformed("kind: fields must be an object"));
        };
        require(
            !declared.is_empty() && declared.len() <= MAX_FIELDS,
            "kind: 1 to 64 fields",
        )?;
        let mut fields = BTreeMap::new();
        for (field, spec) in declared {
            require(valid_field_name(&field), "kind: invalid field name")?;
            let mut f = Obj::new(spec, "kind.fields")?;
            let type_name = f.string("type")?;
            let ty = match type_name.as_str() {
                "list" => {
                    let of = f.string("of")?;
                    FieldType::List(
                        Scalar::parse(&of).ok_or_else(|| malformed("kind: unknown list type"))?,
                    )
                }
                "json" => FieldType::Json,
                other => FieldType::Scalar(
                    Scalar::parse(other).ok_or_else(|| malformed("kind: unknown field type"))?,
                ),
            };
            let max = f.opt_uint("max")?;
            let bounded = match ty {
                FieldType::Scalar(s) => s.sized(),
                FieldType::List(_) | FieldType::Json => true,
            };
            require(
                max.is_none_or(|m| bounded && (1..=MAX_PAYLOAD_BYTES).contains(&m)),
                "kind: max is out of range or not allowed for this type",
            )?;
            f.finish_closed()?;
            fields.insert(field, Field { ty, max });
        }
        let mut required = BTreeSet::new();
        let mut previous: Option<String> = None;
        for item in o.array("required")? {
            let Value::String(field) = item else {
                return Err(malformed("kind: required holds field names"));
            };
            require(
                fields.contains_key(&field) && previous.as_ref().is_none_or(|p| *p < field),
                "kind: required names declared fields, sorted and distinct",
            )?;
            previous = Some(field.clone());
            required.insert(field);
        }
        let max_bytes = o.uint("maxBytes")?;
        require(
            (1..=MAX_PAYLOAD_BYTES).contains(&max_bytes),
            "kind: maxBytes out of range",
        )?;
        let rules = if version >= 2 {
            o.opt_value("rules")?
                .map(|v| Rules::parse(v, &fields, merge, &required))
                .transpose()?
                .unwrap_or_default()
        } else {
            Rules::default()
        };
        o.finish_closed()?;
        Ok(Self {
            name,
            version,
            language,
            merge,
            fields,
            required,
            max_bytes,
            rules,
            document,
        })
    }

    fn widens(&self, old: &Self) -> bool {
        if !self.readable() {
            // What a later language changes is for its readers to judge.
            return self.version > old.version && self.language >= old.language;
        }
        self.version > old.version
            && self.language >= old.language
            && self.merge == old.merge
            && self.required == old.required
            && self.max_bytes >= old.max_bytes
            && old.fields.iter().all(|(name, before)| {
                self.fields.get(name).is_some_and(|after| {
                    before.ty == after.ty
                        && (after.max.is_none()
                            || before.max.zip(after.max).is_some_and(|(a, b)| a <= b))
                })
            })
            && self.rules.widens(&old.rules, &old.fields)
    }

    /// Whether one operation's payload fits this kind: an object within `maxBytes`, an `id`
    /// where the rule keys records by it, only declared fields of the declared types, and the
    /// required fields where one operation is the whole record (`replace`, `append`). Under
    /// `fields` an operation carries any one or more fields, and `null` takes an optional one away.
    pub fn check(&self, payload: &Value) -> std::result::Result<(), &'static str> {
        if !self.readable() {
            return Err("the kind is written in a later language than this version reads");
        }
        let Some(map) = payload.as_object() else {
            return Err("the payload is not an object");
        };
        if !record_len(payload).is_ok_and(|len| len as u64 <= self.max_bytes) {
            return Err("the payload exceeds the kind's maxBytes");
        }
        match (self.merge.keyed(), map.get("id")) {
            (true, Some(Value::String(id))) if valid_id(id) => {}
            (true, _) => return Err("the payload needs a valid id"),
            (false, Some(_)) => return Err("an appended item takes its id from its operation"),
            (false, None) => {}
        }
        let mut carried = 0usize;
        for (name, value) in map {
            if name == "id" {
                continue;
            }
            match self.fields.get(name) {
                Some(_) if value.is_null() && self.merge == Merge::Fields => {
                    if self.required.contains(name) {
                        return Err("a required field cannot be taken away");
                    }
                    carried += 1;
                }
                Some(field) if field.accepts(value) => carried += 1,
                Some(_) => return Err("a field does not match its declared type or bound"),
                None => return Err("the payload holds a field the kind does not declare"),
            }
        }
        if self.merge == Merge::Fields {
            if carried == 0 {
                return Err("the payload carries no field");
            }
        } else if !self.required.iter().all(|f| map.contains_key(f)) {
            return Err("the payload lacks a required field");
        }
        Ok(())
    }
}

/// Whether an entry (`namespace.add`, `kind.update`) carries a kind document in a later language
/// than this reader knows.
pub(crate) fn declares_newer(entry: &Value) -> bool {
    let newer = |document: &Value| document["language"].as_u64().is_some_and(|l| l > LANGUAGE);
    newer(&entry["document"])
        || entry["namespaces"].as_array().is_some_and(|all| {
            all.iter()
                .filter_map(|n| n["kinds"].as_array())
                .flatten()
                .any(newer)
        })
}

/// The kind documents of one namespace, sorted by name.
///
/// Only the documents are persisted; a stored copy is parsed again on load, so a checkpoint
/// cannot hold kinds the entry format would have refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kinds(Vec<Kind>);
impl Serialize for Kinds {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        self.documents().serialize(s)
    }
}
impl<'de> Deserialize<'de> for Kinds {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::parse(Vec::<Value>::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}
impl Kinds {
    /// Parse a namespace's kind documents: 1 to 64, sorted by name and distinct.
    pub fn parse(documents: Vec<Value>) -> Result<Self> {
        Self::parse_with_rules_format(documents, true)
    }

    pub(crate) fn parse_with_rules_format(
        documents: Vec<Value>,
        rules_format: bool,
    ) -> Result<Self> {
        require(
            !documents.is_empty() && documents.len() <= MAX_KINDS,
            "kinds: 1 to 64 kind documents",
        )?;
        let mut kinds: Vec<Kind> = Vec::with_capacity(documents.len());
        for document in documents {
            let kind = Kind::parse_with_rules_format(document, rules_format)?;
            require(
                kinds.last().is_none_or(|p| p.name < kind.name),
                "kinds: documents are sorted by name and distinct",
            )?;
            kinds.push(kind);
        }
        Ok(Self(kinds))
    }
    /// The documents after a `kind.update`: a declared kind replaced by a higher version with
    /// only additive changes, or a kind the namespace does not declare yet added (itself an
    /// additive change: operations citing earlier authority still find no such kind).
    pub(crate) fn update(&self, kind: Kind) -> Result<Self> {
        let mut next = self.clone();
        match self.0.binary_search_by(|k| k.name.cmp(&kind.name)) {
            Ok(index) => {
                require(
                    kind.widens(&self.0[index]),
                    "kind.update: expected a higher version with only additive changes",
                )?;
                next.0[index] = kind;
            }
            Err(at) => {
                require(
                    self.0.len() < MAX_KINDS,
                    "kind.update: a namespace declares at most 64 kinds",
                )?;
                next.0.insert(at, kind);
            }
        }
        Ok(next)
    }

    /// The document for an operation kind.
    pub fn get(&self, name: &str) -> Option<&Kind> {
        self.0
            .binary_search_by(|k| k.name.as_str().cmp(name))
            .ok()
            .and_then(|i| self.0.get(i))
    }
    /// Every kind, by name.
    pub fn iter(&self) -> impl Iterator<Item = &Kind> {
        self.0.iter()
    }
    /// The documents as signed, by name.
    pub fn documents(&self) -> Vec<Value> {
        self.0.iter().map(|k| k.document.clone()).collect()
    }
}

/// Serde for the shared documents (serde's `rc` feature is off in this workspace).
pub(crate) mod shared {
    use super::Kinds;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::sync::Arc;
    pub fn serialize<S: Serializer>(v: &Arc<Kinds>, s: S) -> Result<S::Ok, S::Error> {
        Kinds::serialize(v, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<Kinds>, D::Error> {
        Kinds::deserialize(d).map(Arc::new)
    }
}

/// Where an operation stands in the fold: `(clock, author, operation id)`.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Stamp {
    clock: u64,
    author: String,
    id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tie: String,
}
impl Stamp {
    fn of(op: &OperationView) -> Self {
        Self {
            clock: op.clock,
            author: op.author.clone(),
            id: op.id.clone(),
            tie: String::new(),
        }
    }
    fn cursor(&self) -> String {
        let mut cursor = format!("{}/{}/{}", self.clock, self.author, self.id);
        if !self.tie.is_empty() {
            cursor.push('/');
            cursor.push_str(&self.tie);
        }
        cursor
    }
    fn from_cursor(text: &str) -> Option<Self> {
        let mut parts = text.splitn(4, '/');
        Some(Self {
            clock: parts.next()?.parse().ok()?,
            author: parts.next()?.into(),
            id: parts.next()?.into(),
            tie: parts.next().unwrap_or_default().into(),
        })
    }
}

/// The version and authenticated position a reader uses for one operation.
#[derive(Clone, Copy, Default)]
pub(crate) struct FoldContext<'a> {
    pub kind: Option<&'a Kind>,
    /// Whether the author, or whoever accepted the author's proposal, is one of the owner's.
    pub controller: bool,
    /// Who accepted it, for a proposal.
    pub accepter: Option<&'a str>,
    pub position: Option<&'a (u64, String, String, String)>,
    /// Where to look up the kinds of a suggestion's children: set for an accepted one, and for nothing else.
    pub group: Option<Group<'a>>,
    /// Whether a proposal folds where it was accepted, whatever version its kind has: in a 1.0
    /// library. In an older one a proposal of a version 1 kind folds at its own place.
    pub at_accept: bool,
    /// See [`Writer::unsettled`].
    pub unsettled: bool,
}

/// What knows the document a kind had at an authority sequence.
pub(crate) trait KindsAt {
    fn kind_at(&self, namespace: &str, name: &str, seq: u64) -> Option<&Kind>;
}

impl KindsAt for crate::v05::history::State {
    fn kind_at(&self, namespace: &str, name: &str, seq: u64) -> Option<&Kind> {
        Self::kind_at(self, namespace, name, seq)
    }
}

/// The kinds in force where a suggestion of several records was made.
#[derive(Clone, Copy)]
pub(crate) struct Group<'a> {
    pub state: &'a dyn KindsAt,
    pub namespace: &'a str,
    pub authority: u64,
}

impl FoldContext<'_> {
    /// Where the operation folds.
    pub(crate) fn source(&self, kind: &Kind, op: &OperationView) -> Source {
        Source::of(op, (kind.version >= 2 || self.at_accept).then_some(self.position).flatten())
    }

    pub(crate) fn writer<'w>(&'w self, author: &'w str) -> Writer<'w> {
        Writer {
            author,
            accepter: self.accepter,
            controller: self.controller,
            unsettled: self.unsettled,
        }
    }
}

/// Who answers for one write. A writer rule is met by its author, or by whoever accepted it.
#[derive(Clone, Copy)]
pub(crate) struct Writer<'a> {
    pub author: &'a str,
    pub accepter: Option<&'a str>,
    pub controller: bool,
    /// Not known yet: a proposal before anyone accepts it. Whoever does is checked then.
    pub unsettled: bool,
}
impl Writer<'_> {
    fn is(&self, member: &str) -> bool {
        self.author == member || self.accepter == Some(member)
    }
}

/// Who wrote a value, for answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Source {
    stamp: Stamp,
    /// A proposal folds at its acceptance, with its own author, time and ID for attribution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    order: Option<Stamp>,
    label: String,
    origin: String,
    created: String,
}
impl Source {
    fn of(op: &OperationView, position: Option<&(u64, String, String, String)>) -> Self {
        let stamp = Stamp::of(op);
        let order = position
            .filter(|(clock, author, id, _)| {
                (*clock, author, id) != (stamp.clock, &stamp.author, &stamp.id)
            })
            .map(|(clock, author, id, digest)| Stamp {
                clock: *clock,
                author: author.clone(),
                id: id.clone(),
                tie: digest.clone(),
            });
        Self {
            stamp,
            order,
            label: op.author_label.clone(),
            origin: op.origin.clone(),
            created: op.created.clone(),
        }
    }
    fn position(&self) -> &Stamp {
        self.order.as_ref().unwrap_or(&self.stamp)
    }

    fn json(&self) -> Value {
        json!({
            "operation": self.stamp.id,
            "author": self.stamp.author,
            "authorLabel": self.label,
            "origin": self.origin,
            "created": self.created,
            "clock": self.stamp.clock,
        })
    }
}

/// One keyed record: each field with the operation that last set it. A field that was taken away
/// is `null` here, so that an earlier write that arrives later does not bring it back.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    fields: BTreeMap<String, (Value, Source)>,
    /// Under `replace`, the operation that set the whole record. It decides the winner even
    /// when a payload carries no field, so the order of arrival never does.
    whole: Option<Source>,
    /// The author of the first write that was accepted, whoever has written it since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maker: Option<String>,
}
impl Record {
    fn get(&self, name: &str) -> Option<&Value> {
        let (value, _) = self.fields.get(name)?;
        (!value.is_null()).then_some(value)
    }
    fn latest(&self) -> Option<&Source> {
        self.whole.as_ref().or_else(|| {
            self.fields
                .values()
                .map(|(_, s)| s)
                .max_by(|a, b| a.position().cmp(b.position()))
        })
    }
}

/// One appended item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Item {
    source: Source,
    value: Map<String, Value>,
}

/// The reducer for namespaces declared with kind documents.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KindState {
    #[serde(with = "shared")]
    kinds: Arc<Kinds>,
    /// Kind name, then record `id`.
    records: BTreeMap<String, BTreeMap<String, Record>>,
    /// Kind name, then items in stamp order.
    items: BTreeMap<String, Vec<Item>>,
    /// Admitted operations that fit no kind document. They change nothing else.
    invalid: u64,
    /// Children of accepted suggestions that were to be made only where nothing was there, and something was.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    skipped: BTreeSet<String>,
}
impl KindState {
    /// An empty state for a namespace with these kinds.
    pub fn new(kinds: Arc<Kinds>) -> Self {
        Self {
            kinds,
            records: BTreeMap::new(),
            items: BTreeMap::new(),
            invalid: 0,
            skipped: BTreeSet::new(),
        }
    }

    /// See `skipped`.
    pub(crate) fn skipped(&self) -> &BTreeSet<String> {
        &self.skipped
    }

    /// The namespace's kind documents.
    pub fn kinds(&self) -> &Kinds {
        &self.kinds
    }

    /// Whether the rules allow a write to the records as they are. `at` is where it folds, or
    /// `None` for one not made yet, which will come after everything here.
    pub(crate) fn validate(
        &self,
        kind: &Kind,
        payload: &Value,
        writer: Writer<'_>,
        at: Option<&Source>,
    ) -> std::result::Result<(), String> {
        kind.check(payload).map_err(str::to_string)?;
        let map = payload
            .as_object()
            .ok_or_else(|| "the payload is not an object".to_string())?;
        let prior = map
            .get("id")
            .and_then(Value::as_str)
            .and_then(|id| self.records.get(&kind.name)?.get(id));
        kind.rules.check(map, prior, kind.merge, writer, at)
    }

    /// Apply one admitted operation. An operation of an unknown kind, or whose payload does
    /// not fit its kind document, is counted and otherwise ignored, so it cannot change what
    /// any other operation means.
    pub fn apply(&mut self, op: &OperationView) {
        let kinds = self.kinds.clone();
        self.apply_version(
            op,
            FoldContext {
                kind: kinds.get(&op.kind),
                ..FoldContext::default()
            },
        );
    }

    pub(crate) fn apply_version(&mut self, op: &OperationView, context: FoldContext<'_>) {
        if op.kind.starts_with("colophon.") {
            return;
        }
        let Some((kind, source)) = context
            .kind
            .map(|k| (k, context.source(k, op)))
            .filter(|(k, at)| {
                self.validate(k, &op.payload, context.writer(&op.author), Some(at))
                    .is_ok()
            })
        else {
            self.invalid += 1;
            return;
        };
        let Some(payload) = op.payload.as_object() else {
            return;
        };
        if kind.merge == Merge::Append {
            let items = self.items.entry(kind.name.clone()).or_default();
            let at = items.partition_point(|i| i.source.position() < source.position());
            if items.get(at).is_none_or(|i| {
                i.source.position() != source.position() || i.source.stamp != source.stamp
            }) {
                items.insert(
                    at,
                    Item {
                        source,
                        value: payload.clone(),
                    },
                );
            }
            return;
        }
        let Some(id) = payload.get("id").and_then(Value::as_str) else {
            return;
        };
        let record = self
            .records
            .entry(kind.name.clone())
            .or_default()
            .entry(id.to_string())
            .or_default();
        record.maker.get_or_insert_with(|| op.author.clone());
        if kind.merge == Merge::Replace {
            if record
                .whole
                .as_ref()
                .is_none_or(|l| l.position() < source.position())
            {
                record.whole = Some(source.clone());
                record.fields = payload
                    .iter()
                    .filter(|(name, _)| *name != "id")
                    .map(|(name, value)| (name.clone(), (value.clone(), source.clone())))
                    .collect();
            }
            return;
        }
        for (name, value) in payload.iter().filter(|(name, _)| *name != "id") {
            let newer = record
                .fields
                .get(name)
                .is_none_or(|(_, held)| held.position() < source.position());
            if newer {
                record
                    .fields
                    .insert(name.clone(), (value.clone(), source.clone()));
            }
        }
    }

    /// The operation this record stands on: what a write over it names as its basis.
    pub(crate) fn latest(&self, kind: &str, id: &str) -> Option<&str> {
        Some(self.records.get(kind)?.get(id)?.latest()?.stamp.id.as_str())
    }

    /// What this record says now, and whether a write of it takes the place of the whole.
    pub(crate) fn stands(&self, kind: &str, id: &str) -> Option<(Map<String, Value>, bool)> {
        let record = self.records.get(kind)?.get(id)?;
        let fields = record.fields.keys().filter_map(|name| Some((name.clone(), record.get(name)?.clone())));
        Some((fields.collect(), record.whole.is_some()))
    }

    /// Whether an accepted write has made this record.
    fn there(&self, kind: &str, id: &Value) -> bool {
        id.as_str().is_some_and(|id| self.records.get(kind).is_some_and(|all| all.contains_key(id)))
    }

    /// The first field in which the record is not what a child says it was.
    fn differs(&self, kind: &str, id: &Value, was: &Value) -> Option<String> {
        let record = id.as_str().and_then(|id| self.records.get(kind)?.get(id));
        let Some(fields) = was.as_object() else {
            return record.map(|_| "id".to_owned());
        };
        let same = |name: &str, value: &Value| match record.and_then(|r| r.get(name)) {
            None => value.is_null(),
            Some(now) => rules::same(now, value),
        };
        fields.iter().find(|(name, value)| !same(name, value)).map(|(name, _)| name.clone())
    }

    /// Apply the children of an accepted suggestion in their order, all of them or none. Answers with a row for each,
    /// up to the first that can't be; that one says why. `yes`: this is the device that is saying yes, so what
    /// the children say the records were is compared too.
    pub(crate) fn apply_group(&mut self, op: &OperationView, context: FoldContext<'_>, yes: bool) -> Vec<Value> {
        let Some(group) = context.group else { return Vec::new() };
        let mut rows = Vec::new();
        let mut before: BTreeMap<(String, String), Option<Record>> = BTreeMap::new();
        for (at, child) in suggest::children(&op.payload).into_iter().enumerate() {
            let view = suggest::view(op, &child, at);
            let kind = group.state.kind_at(group.namespace, child.kind, group.authority);
            let id = &child.payload["id"];
            let now = kind
                .filter(|kind| kind.merge.keyed())
                .and_then(|kind| Self::record_json(kind, id.as_str()?, self.records.get(child.kind)?.get(id.as_str()?)?));
            // Only a kind with one record for each ID has a record that can be there, or have been something.
            let keyed = kind.is_none_or(|kind| kind.merge.keyed());
            let skipped = child.skip && keyed && kind.is_some() && self.there(child.kind, id);
            let mut row = json!({"id": view.id, "kind": child.kind, "payload": child.payload, "before": now, "skipped": skipped});
            let changed = child.was.filter(|_| yes).and_then(|was| self.differs(child.kind, id, was));
            let refused = if !keyed && (child.skip || child.was.is_some()) {
                self.invalid += 1;
                Some(json!({"code": "payload", "detail": "an appended item has no record to compare or skip"}))
            } else if skipped {
                self.skipped.insert(view.id.clone());
                None
            } else if let Some(field) = changed {
                Some(json!({"code": "outdated", "detail": format!("was: {field}")}))
            } else {
                if let (Some(id), true) = (id.as_str(), kind.is_some_and(|kind| kind.merge.keyed())) {
                    before.entry((child.kind.to_owned(), id.to_owned()))
                        .or_insert_with(|| self.records.get(child.kind).and_then(|all| all.get(id)).cloned());
                }
                // Children of one suggestion stand at one place: theirs in it decides between them.
                let place = context.position.map(|(clock, author, id, digest)| {
                    (*clock, author.clone(), id.clone(), format!("{digest}/{at:02x}"))
                });
                let context = FoldContext { kind, position: place.as_ref(), group: None, ..context };
                self.apply_with_rejection(&view, context).map(|row| row["reason"].clone())
            };
            if let Some(why) = refused {
                row["refused"] = why;
                rows.push(row);
                self.put_back(op, before, rows.len());
                return rows;
            }
            rows.push(row);
        }
        rows
    }

    fn put_back(&mut self, op: &OperationView, before: BTreeMap<(String, String), Option<Record>>, children: usize) {
        for ((kind, id), record) in before {
            let all = self.records.entry(kind).or_default();
            match record {
                Some(record) => all.insert(id, record),
                None => all.remove(&id),
            };
        }
        let made: Vec<String> = (0..children).map(|at| suggest::child_id(&op.id, at)).collect();
        self.skipped.retain(|id| !made.contains(id));
        for items in self.items.values_mut() {
            items.retain(|item| !made.contains(&item.source.stamp.id));
        }
    }

    fn record_json(kind: &Kind, id: &str, record: &Record) -> Option<Value> {
        if !kind.required.iter().all(|f| record.get(f).is_some()) {
            return None;
        }
        let latest = record.latest()?;
        let value: Map<String, Value> = record
            .fields
            .iter()
            .filter(|(_, (value, _))| !value.is_null())
            .map(|(name, (value, _))| (name.clone(), value.clone()))
            .collect();
        Some(json!({"id": id, "kind": kind.name, "value": value, "updated": latest.json()}))
    }

    fn item_json(kind: &Kind, item: &Item) -> Value {
        json!({"id": item.source.stamp.id, "kind": kind.name, "value": item.value, "updated": item.source.json()})
    }

    fn all(&self, kind: &Kind) -> Vec<Value> {
        if kind.merge == Merge::Append {
            self.items
                .get(&kind.name)
                .into_iter()
                .flatten()
                .map(|item| Self::item_json(kind, item))
                .collect()
        } else {
            self.records
                .get(&kind.name)
                .into_iter()
                .flatten()
                .filter_map(|(id, record)| Self::record_json(kind, id, record))
                .collect()
        }
    }

    /// Answer one of the generic queries:
    ///
    /// - `read {}`: every record and item by kind, and the count of invalid operations.
    /// - `kinds {}`: the kind documents as signed.
    /// - `get {kind, id}`: one record or item, or `null`.
    /// - `list {kind, limit?, cursor?}`: a page (default 50, at most 200) and `nextCursor`,
    ///   `null` at the end. Records are in `id` order, items in fold order.
    pub fn query(&self, name: &str, args: &Value) -> crate::Result<Value> {
        let bad = |why: &str| crate::Error(format!("{name}: {why}"));
        let arg = |key: &str| args.get(key).and_then(Value::as_str);
        let kind = |allowed: &[&str]| -> crate::Result<&Kind> {
            let known = args
                .as_object()
                .is_some_and(|m| m.keys().all(|k| allowed.contains(&k.as_str())));
            if !known {
                return Err(bad("unknown argument"));
            }
            arg("kind")
                .and_then(|k| self.kinds.get(k))
                .ok_or_else(|| bad("the namespace declares no such kind"))
        };
        match name {
            "read" => {
                let records: Map<String, Value> = self
                    .kinds
                    .iter()
                    .map(|k| (k.name.clone(), Value::Array(self.all(k))))
                    .collect();
                Ok(json!({"records": records, "invalid": self.invalid}))
            }
            "kinds" => Ok(Value::Array(self.kinds.documents())),
            "get" => {
                let kind = kind(&["kind", "id"])?;
                let id = arg("id").ok_or_else(|| bad("id is required"))?;
                Ok(if kind.merge == Merge::Append {
                    self.items
                        .get(&kind.name)
                        .into_iter()
                        .flatten()
                        .find(|item| item.source.stamp.id == id)
                        .map_or(Value::Null, |item| Self::item_json(kind, item))
                } else {
                    self.records
                        .get(&kind.name)
                        .and_then(|records| records.get(id))
                        .and_then(|record| Self::record_json(kind, id, record))
                        .unwrap_or(Value::Null)
                })
            }
            "list" => {
                let kind = kind(&["kind", "limit", "cursor"])?;
                let limit = match args.get("limit") {
                    None => 50,
                    Some(v) => uint(v, "limit")
                        .ok()
                        .filter(|n| (1..=200).contains(n))
                        .ok_or_else(|| bad("limit is 1 to 200"))?
                        as usize,
                };
                let cursor = match args.get("cursor") {
                    None => None,
                    Some(Value::String(c)) => Some(c.as_str()),
                    Some(_) => return Err(bad("cursor is a string")),
                };
                let mut page = Vec::new();
                let mut next = Value::Null;
                if kind.merge == Merge::Append {
                    let items = self.items.get(&kind.name).map_or(&[][..], Vec::as_slice);
                    let from = match cursor {
                        None => 0,
                        Some(c) => {
                            let after =
                                Stamp::from_cursor(c).ok_or_else(|| bad("invalid cursor"))?;
                            items.partition_point(|i| i.source.position() <= &after)
                        }
                    };
                    for item in items.iter().skip(from).take(limit) {
                        page.push(Self::item_json(kind, item));
                    }
                    if from + page.len() < items.len() {
                        if let Some(last) = items.get(from + page.len() - 1) {
                            next = json!(last.source.position().cursor());
                        }
                    }
                } else if let Some(records) = self.records.get(&kind.name) {
                    let mut listed = records
                        .iter()
                        .filter(|(id, _)| cursor.is_none_or(|c| id.as_str() > c))
                        .filter_map(|(id, r)| Self::record_json(kind, id, r).map(|v| (id, v)));
                    let mut last = None;
                    for (id, value) in listed.by_ref().take(limit) {
                        page.push(value);
                        last = Some(id);
                    }
                    if listed.next().is_some() {
                        next = json!(last);
                    }
                }
                Ok(json!({"items": page, "nextCursor": next}))
            }
            "search" => {
                let known = args.as_object().is_some_and(|m| {
                    m.keys()
                        .all(|k| matches!(k.as_str(), "text" | "kind" | "limit"))
                });
                if !known {
                    return Err(bad("unknown argument"));
                }
                let text = arg("text")
                    .filter(|t| !t.trim().is_empty() && t.len() <= MAX_SEARCH_TEXT)
                    .ok_or_else(|| bad("text is 1 to 256 bytes"))?;
                let limit = match args.get("limit") {
                    None => 20,
                    Some(v) => uint(v, "limit")
                        .ok()
                        .filter(|n| (1..=100).contains(n))
                        .ok_or_else(|| bad("limit is 1 to 100"))?
                        as usize,
                };
                let only = match args.get("kind") {
                    None => None,
                    Some(Value::String(k)) => Some(
                        self.kinds
                            .get(k)
                            .ok_or_else(|| bad("the namespace declares no such kind"))?,
                    ),
                    Some(_) => return Err(bad("kind is a string")),
                };
                let needle = text.trim().to_lowercase();
                let mut found = Vec::new();
                let mut more = false;
                'kinds: for kind in self
                    .kinds
                    .iter()
                    .filter(|k| only.is_none_or(|o| o.name == k.name))
                {
                    for record in self.all(kind) {
                        if contains_text(&record["value"], &needle) {
                            if found.len() == limit {
                                more = true;
                                break 'kinds;
                            }
                            found.push(record);
                        }
                    }
                }
                Ok(json!({"items": found, "more": more}))
            }
            _ => Err(bad("unknown query")),
        }
    }
}

/// What a write tool calls the list of fields to take away. No field can have this name.
pub const CLEAR_FIELDS: &str = "clear-fields";

/// Longest `text` a `search` takes, in bytes.
pub const MAX_SEARCH_TEXT: usize = 256;

/// Does any string in `value` (at any depth, in lists and `json` fields too) contain `needle`,
/// compared in lower case? `needle` is already lower case.
fn contains_text(value: &Value, needle: &str) -> bool {
    match value {
        Value::String(s) => s.to_lowercase().contains(needle),
        Value::Array(a) => a.iter().any(|v| contains_text(v, needle)),
        Value::Object(m) => m.values().any(|v| contains_text(v, needle)),
        _ => false,
    }
}

impl Scalar {
    /// The JSON Schema a tool offers for this type. The core checks the exact bounds with
    /// [`Kind::check`]; this only tells a caller the shape.
    fn schema(self) -> Value {
        match self {
            Self::String => json!({"type": "string"}),
            Self::Integer => json!({"type": "integer"}),
            Self::Boolean => json!({"type": "boolean"}),
            Self::Bytes => json!({"type": "string", "description": "Standard padded base64."}),
            Self::Timestamp => {
                json!({"type": "string", "description": "A date: YYYY-MM-DDTHH:mm:ssZ."})
            }
            Self::Id => json!({"type": "string", "description": "The id of another record."}),
            Self::Ref => json!({
                "type": "object",
                "description": "A record anywhere in the library: {namespace, kind, id, anchor?}."
            }),
        }
    }
}

impl Kind {
    /// Whether records of this kind are keyed by `id` (every merge rule but `append`).
    pub fn keyed(&self) -> bool {
        self.merge.keyed()
    }

    fn may_clear(&self, field: &str) -> bool {
        self.merge == Merge::Fields && !self.required.contains(field) && self.rules.may_clear(field)
    }

    /// A tool's input as the payload it stands for: the fields named in [`CLEAR_FIELDS`] are `null`.
    /// Tools name them because many clients send `null` for what they were not told to change.
    pub(crate) fn payload_of(
        &self,
        input: &mut Value,
    ) -> std::result::Result<(), &'static str> {
        let Some(map) = input.as_object_mut() else {
            return Ok(());
        };
        let names = match map.remove(CLEAR_FIELDS) {
            None => return Ok(()),
            Some(Value::Array(names)) => names,
            Some(_) => return Err("clear-fields is a list of names"),
        };
        for name in names {
            let Value::String(name) = name else {
                return Err("clear-fields is a list of names");
            };
            if map.insert(name, Value::Null).is_some_and(|v| !v.is_null()) {
                return Err("a field is both given and taken away");
            }
        }
        Ok(())
    }

    /// The input schema of the tool that writes one operation of this kind. `id` is optional:
    /// the tool makes one when it is left out of a keyed kind. Under `fields` an operation may
    /// carry any of the fields, so none is required.
    pub fn tool_schema(&self) -> Value {
        let mut properties = Map::new();
        if self.merge.keyed() {
            properties.insert(
                "id".into(),
                json!({"type": "string", "description": "The record's id. Leave it out to make a new record."}),
            );
        }
        for (name, field) in &self.fields {
            let schema = match field.ty {
                FieldType::Scalar(s) => s.schema(),
                FieldType::List(s) => json!({"type": "array", "items": s.schema()}),
                FieldType::Json => json!({"type": "object"}),
            };
            properties.insert(name.clone(), schema);
        }
        let clearable: Vec<&String> = self.fields.keys().filter(|f| self.may_clear(f)).collect();
        if !clearable.is_empty() {
            properties.insert(
                CLEAR_FIELDS.into(),
                json!({"type": "array", "items": {"type": "string", "enum": clearable},
                    "description": "Fields to take away from the record, so that they hold nothing."}),
            );
        }
        let required: Vec<&String> = if self.merge == Merge::Fields {
            Vec::new()
        } else {
            self.required.iter().collect()
        };
        json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false,
        })
    }
}

/// The queries every namespace declared with kind documents answers, as tools. The four the
/// tool surface offers (`read` returns everything and is left to the CLI).
pub fn query_specs() -> Vec<crate::domain::Spec> {
    let spec = |name: &str, description: &str, schema: Value| crate::domain::Spec {
        name: name.into(),
        description: description.into(),
        input_schema: schema,
        effect: None,
    };
    vec![
        spec(
            "kinds",
            "The kinds of record this namespace holds, with their fields.",
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
        ),
        spec(
            "list",
            "A page of records of one kind (records by id, items in order), and the cursor for the next page.",
            json!({"type": "object", "properties": {
                "kind": {"type": "string"}, "limit": {"type": "integer"}, "cursor": {"type": "string"}
            }, "required": ["kind"], "additionalProperties": false}),
        ),
        spec(
            "get",
            "One record or item of a kind by its id, or null.",
            json!({"type": "object", "properties": {
                "kind": {"type": "string"}, "id": {"type": "string"}
            }, "required": ["kind", "id"], "additionalProperties": false}),
        ),
        spec(
            "search",
            "Records whose text contains these words (case does not matter), in every kind or one.",
            json!({"type": "object", "properties": {
                "text": {"type": "string"}, "kind": {"type": "string"}, "limit": {"type": "integer"}
            }, "required": ["text"], "additionalProperties": false}),
        ),
        spec(
            "invalidOperations",
            "Writes that were stored but not accepted, because they broke a rule of their kind or another write came first: which one, on what record, and why.",
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
        ),
    ]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn search_finds_text_at_any_depth_and_stops_at_the_limit() {
        let mut state =
            KindState::new(Arc::new(Kinds::parse(vec![doc("card", "fields")]).unwrap()));
        for (i, title) in ["Buy milk", "Read Dune", "milk again"].iter().enumerate() {
            let id = format!("c{i}");
            state.apply(&op(
                "card",
                i as u64 + 1,
                "a",
                &format!("o{i}"),
                json!({"id": id, "title": title, "tags": ["Kitchen"]}),
            ));
        }
        let hits = state.query("search", &json!({"text": "MILK"})).unwrap();
        assert_eq!(hits["items"].as_array().unwrap().len(), 2);
        assert_eq!(hits["more"], json!(false));
        let tag = state
            .query("search", &json!({"text": "kitchen", "limit": 1}))
            .unwrap();
        assert_eq!(tag["items"].as_array().unwrap().len(), 1);
        assert_eq!(tag["more"], json!(true));
        assert!(state.query("search", &json!({"text": " "})).is_err());
        assert!(state
            .query("search", &json!({"text": "x", "other": 1}))
            .is_err());
    }

    #[test]
    fn a_kinds_tool_schema_names_its_fields_and_needs_no_id() {
        let kind = Kind::parse(doc("card", "replace")).unwrap();
        let s = kind.tool_schema();
        assert_eq!(s["required"], json!(["title"]));
        assert_eq!(s["properties"]["tags"]["type"], json!("array"));
        assert!(s["properties"]["id"].is_object());
        let fields = Kind::parse(doc("card", "fields")).unwrap();
        assert_eq!(fields.tool_schema()["required"], json!([]));
        let clear = &fields.tool_schema()["properties"][CLEAR_FIELDS]["items"]["enum"];
        assert!(clear.as_array().unwrap().contains(&json!("tags")), "{clear}");
        assert!(!clear.as_array().unwrap().contains(&json!("title")), "{clear}");
        assert!(s["properties"].get(CLEAR_FIELDS).is_none());
        let append = Kind::parse(doc("entry", "append")).unwrap();
        assert!(append.tool_schema()["properties"].get("id").is_none());
    }

    fn doc(name: &str, merge: &str) -> Value {
        json!({
            "name": name, "version": 1, "merge": merge,
            "fields": {
                "title": {"type": "string", "max": 40},
                "state": {"type": "string"},
                "tags": {"type": "list", "of": "string", "max": 3},
                "count": {"type": "integer"},
                "updated": {"type": "timestamp"},
                "blob": {"type": "bytes", "max": 4},
                "extra": {"type": "json", "max": 64},
            },
            "required": ["title"],
            "maxBytes": 512,
        })
    }

    fn op(kind: &str, clock: u64, author: &str, id: &str, payload: Value) -> OperationView {
        OperationView {
            id: id.into(),
            kind: kind.into(),
            author: author.into(),
            author_label: author.to_uppercase(),
            origin: "person".into(),
            clock,
            authority: None,
            created: "2026-12-03T00:00:00Z".into(),
            payload,
        }
    }

    #[test]
    fn rules_are_closed_and_v1_stops_before_reading_v2_rules() {
        let mut kind = doc("card", "fields");
        kind["rules"] = json!({"transitions": {"state": {"": ["open"]}}});
        assert!(matches!(
            Kind::parse(kind.clone()),
            Err(Failure::Malformed(_))
        ));
        kind["version"] = json!(2);
        assert!(Kind::parse(kind.clone()).is_ok());
        kind["rules"]["unexpected"] = json!({});
        assert!(matches!(
            Kind::parse_with_rules_format(kind.clone(), false),
            Err(Failure::NewerFormat(_))
        ));
        assert!(matches!(Kind::parse(kind), Err(Failure::Malformed(_))));
    }

    fn record_cases() -> Value {
        serde_json::from_str(include_str!("../../../../conformance/1.0/records/kinds.json")).unwrap()
    }
    /// The rule a refusal names, or its code.
    fn why(reason: &Value) -> Value {
        match reason["code"] == "rule" || reason["code"] == "outdated" {
            true => json!(reason["detail"].as_str().unwrap().split(':').next()),
            false => reason["code"].clone(),
        }
    }
    fn case_records(state: &KindState, kind: &str) -> Value {
        let read = state.query("read", &json!({})).unwrap();
        let rows = ["records", "items"].iter().flat_map(|of| read[of][kind].as_array().cloned().unwrap_or_default());
        rows.map(|r| json!({"id": r["id"], "operation": r["updated"]["operation"], "value": r["value"]})).collect()
    }

    /// The cases of `conformance/1.0/records`, which the second reader answers too.
    #[test]
    fn kinds_and_folds_have_the_answers_the_cases_name() {
        let cases = record_cases();
        for c in cases["documents"].as_array().unwrap() {
            let got = match Kind::parse(c["document"].clone()) {
                Ok(_) => "ok",
                Err(Failure::Malformed(_)) => "malformed",
                Err(other) => panic!("{}: {other:?}", c["why"]),
            };
            assert_eq!(got, c["expect"], "{}", c["why"]);
        }
        for c in cases["folds"].as_array().unwrap() {
            let kinds = Arc::new(Kinds::parse(vec![c["kind"].clone()]).unwrap());
            let mut state = KindState::new(kinds.clone());
            let mut refused = Map::new();
            for (i, o) in c["operations"].as_array().unwrap().iter().enumerate() {
                let text = |name: &str| o[name].as_str().unwrap();
                let rejected = state.apply_with_rejection(
                    &op("request", i as u64 + 1, text("author"), text("id"), o["payload"].clone()),
                    FoldContext {
                        kind: kinds.get("request"),
                        controller: o["controller"].as_bool().unwrap(),
                        accepter: o["accepter"].as_str(),
                        ..FoldContext::default()
                    },
                );
                if let Some(row) = rejected {
                    refused.insert(text("id").into(), why(&row["reason"]));
                }
            }
            assert_eq!(case_records(&state, "request"), c["records"], "{}", c["why"]);
            assert_eq!(Value::Object(refused), c["refused"], "{}", c["why"]);
        }
    }

    impl KindsAt for Kinds {
        fn kind_at(&self, _: &str, name: &str, _: u64) -> Option<&Kind> {
            self.get(name)
        }
    }

    #[test]
    fn suggestions_have_the_answers_the_cases_name() {
        let cases = record_cases();
        for c in cases["suggestions"].as_array().unwrap() {
            let got = match suggest::read(&c["payload"], c["declared"].as_bool().unwrap()) {
                Ok(_) => "ok",
                Err(Failure::Malformed(_)) => "malformed",
                Err(other) => panic!("{}: {other:?}", c["why"]),
            };
            assert_eq!(got, c["expect"], "{}", c["why"]);
        }
        for c in cases["groups"].as_array().unwrap() {
            let kinds = Arc::new(Kinds::parse(c["kinds"].as_array().unwrap().clone()).unwrap());
            let mut state = KindState::new(kinds.clone());
            let mut refused = Map::new();
            for (i, o) in c["operations"].as_array().unwrap().iter().enumerate() {
                let text = |name: &str| o[name].as_str().unwrap();
                let position = (i as u64 + 1, text("author").to_owned(), text("id").to_owned(), String::new());
                let context = FoldContext {
                    kind: kinds.get(text("kind")),
                    controller: o["controller"].as_bool().unwrap(),
                    accepter: o["accepter"].as_str(),
                    position: Some(&position),
                    group: Some(Group { state: &*kinds, namespace: "kitchen", authority: 0 }),
                    at_accept: true,
                    ..FoldContext::default()
                };
                let view = op(text("kind"), position.0, text("author"), text("id"), o["payload"].clone());
                let row = if text("kind") == suggest::KIND {
                    let rows = state.apply_group(&view, context, false);
                    let last = rows.last().filter(|row| row.get("refused").is_some());
                    last.map(|row| json!({"child": rows.len() - 1, "why": why(&row["refused"])}))
                } else {
                    state.apply_with_rejection(&view, context).map(|row| why(&row["reason"]))
                };
                refused.extend(row.map(|row| (text("id").to_owned(), row)));
            }
            for (kind, records) in c["records"].as_object().unwrap() {
                assert_eq!(case_records(&state, kind), *records, "{}: {kind}", c["why"]);
            }
            assert_eq!(state.query("read", &json!({})).unwrap()["invalid"], refused.len(), "{}", c["why"]);
            assert_eq!(Value::Object(refused), c["refused"], "{}", c["why"]);
        }
    }

    /// A writer picks its own clock, so a write can name the latest one and still sort before it.
    /// Accepted, it would change what the latest left alone and let a second one name it too.
    #[test]
    fn a_write_that_sorts_before_its_basis_is_refused() {
        let kind = json!({"name": "job", "version": 2, "merge": "fields", "required": [], "maxBytes": 1024,
            "fields": {"a": {"type": "string"}, "b": {"type": "string"}, "seen": {"type": "id"}},
            "rules": {"basis": "seen"}});
        let kinds = Arc::new(Kinds::parse(vec![kind]).unwrap());
        let mut state = KindState::new(kinds.clone());
        let mut write = |clock, position: Option<(u64, String, String, String)>, id: &str, payload| {
            let context = FoldContext {
                kind: kinds.get("job"),
                controller: false,
                position: position.as_ref(),
                ..FoldContext::default()
            };
            let refused = state.apply_with_rejection(&op("job", clock, "ann", id, payload), context);
            refused.map(|r| r["reason"]["detail"].clone())
        };
        let at = |clock, id: &str| Some((clock, "ann".to_owned(), id.to_owned(), String::new()));
        let early = Some(json!("basis: seen"));
        assert_eq!(write(5, None, "1", json!({"id": "r", "a": "x", "b": "x"})), None);
        assert_eq!(write(9, None, "2", json!({"id": "r", "a": "y", "seen": "1"})), None);
        assert_eq!(write(7, None, "3", json!({"id": "r", "b": "z", "seen": "2"})), early);
        assert_eq!(write(9, None, "0", json!({"id": "r", "b": "z", "seen": "2"})), early);
        // Where a home gave it a place, that place counts and not the writer's clock.
        assert_eq!(write(20, at(8, "4"), "4", json!({"id": "r", "b": "z", "seen": "2"})), early);
        assert_eq!(write(3, at(10, "5"), "5", json!({"id": "r", "b": "z", "seen": "2"})), None);
        assert_eq!(write(11, None, "6", json!({"id": "r", "b": "w", "seen": "2"})), early);
        let value = state.query("get", &json!({"kind": "job", "id": "r"})).unwrap()["value"].clone();
        assert_eq!(value, json!({"a": "y", "b": "z", "seen": "2"}));
    }

    #[test]
    fn replacing_a_record_cannot_clear_a_protected_field() {
        let mut kind = doc("card", "replace");
        kind["version"] = json!(2);
        kind["rules"] = json!({"writers": {"state": ["controllers"]}});
        let kinds = Arc::new(Kinds::parse(vec![kind]).unwrap());
        let document = kinds.get("card").unwrap();
        let mut state = KindState::new(kinds.clone());
        state.apply_version(
            &op(
                "card",
                1,
                "owner",
                "a",
                json!({"id":"x","title":"First","state":"open"}),
            ),
            FoldContext {
                kind: Some(document),
                controller: true,
                accepter: None,
                ..FoldContext::default()
            },
        );
        state.apply(&op(
            "card",
            2,
            "writer",
            "b",
            json!({"id":"x","title":"Replacement"}),
        ));
        let read = state.query("read", &json!({})).unwrap();
        assert_eq!(read["invalid"], 1);
        assert_eq!(read["records"]["card"][0]["value"]["state"], "open");
    }

    /// Every permutation of up to six operations.
    fn permutations(n: usize) -> Vec<Vec<usize>> {
        fn go(rest: &mut Vec<usize>, at: usize, out: &mut Vec<Vec<usize>>) {
            if at == rest.len() {
                out.push(rest.clone());
                return;
            }
            for i in at..rest.len() {
                rest.swap(at, i);
                go(rest, at + 1, out);
                rest.swap(at, i);
            }
        }
        let mut out = Vec::new();
        go(&mut (0..n).collect(), 0, &mut out);
        out
    }

    #[test]
    fn an_unknown_field_type_or_rule_in_a_kind_document_is_malformed() {
        assert!(Kind::parse(doc("item", "fields")).is_ok());
        let change = |edit: fn(&mut Value)| {
            let mut d = doc("item", "fields");
            edit(&mut d);
            Kind::parse(d)
        };
        let cases: [fn(&mut Value); 12] = [
            |d| d["later"] = json!(true),
            |d| d["fields"]["title"]["pattern"] = json!("x"),
            |d| d["fields"]["title"]["type"] = json!("float"),
            |d| d["fields"]["tags"]["of"] = json!("json"),
            |d| d["merge"] = json!("counter"),
            |d| d["required"] = json!(["missing"]),
            |d| d["required"] = json!(["title", "title"]),
            |d| d["fields"]["id"] = json!({"type": "string"}),
            |d| d["fields"]["count"]["max"] = json!(4),
            |d| d["name"] = json!("colophon.item"),
            |d| d["version"] = json!(0),
            |d| d["maxBytes"] = json!(MAX_PAYLOAD_BYTES + 1),
        ];
        for (i, edit) in cases.into_iter().enumerate() {
            let failed = change(edit);
            assert!(
                matches!(failed, Err(crate::v05::Failure::Malformed(_))),
                "case {i}: {failed:?}"
            );
        }
        for field in ["name", "version", "merge", "fields", "required", "maxBytes"] {
            let mut d = doc("item", "fields");
            d.as_object_mut().unwrap().remove(field);
            assert!(Kind::parse(d).is_err(), "{field} is required");
        }
        let unsorted = Kinds::parse(vec![doc("b", "append"), doc("a", "append")]);
        assert!(unsorted.is_err());
        assert!(Kinds::parse(vec![doc("a", "append"), doc("a", "append")]).is_err());
        assert!(Kinds::parse(Vec::new()).is_err());
    }

    #[test]
    fn a_ref_is_a_closed_object_checked_for_shape_only() {
        let kind = Kind::parse(
            json!({"name": "connection", "version": 1, "merge": "fields",
            "fields": {"from": {"type": "ref"}, "to": {"type": "ref"},
                "also": {"type": "list", "of": "ref", "max": 2}},
            "required": ["from", "to"], "maxBytes": 8192}),
        )
        .unwrap();
        let note = json!({"namespace": "notes", "kind": "note", "id": "n1"});
        let passage = json!({"namespace": "reading.saved", "kind": "item", "id": "a",
            "anchor": {"start": 10, "end": 42}});
        assert!(kind
            .check(&json!({"id": "c", "from": note, "to": passage}))
            .is_ok());
        assert!(kind
            .check(&json!({"id": "c", "from": note, "to": note, "also": [passage]}))
            .is_ok());
        let big = json!({"namespace": "notes", "kind": "note", "id": "n",
            "anchor": {"x": "y".repeat(MAX_ANCHOR_BYTES)}});
        for bad in [
            json!("notes/note/n1"),
            json!({"namespace": "notes", "kind": "note"}),
            json!({"namespace": "notes", "kind": "note", "id": "n", "title": "copied"}),
            json!({"namespace": "notes", "kind": "note", "id": "n", "anchor": 3}),
            json!({"namespace": "", "kind": "note", "id": "n"}),
            json!({"namespace": "notes", "kind": "note", "id": ""}),
            big,
        ] {
            assert!(
                kind.check(&json!({"id": "c", "from": bad, "to": note}))
                    .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_payload_is_checked_against_its_kind_document() {
        let fields = Kind::parse(doc("item", "fields")).unwrap();
        let replace = Kind::parse(doc("item", "replace")).unwrap();
        let append = Kind::parse(doc("item", "append")).unwrap();
        assert!(fields.check(&json!({"id": "a", "state": "open"})).is_ok());
        assert!(fields.check(&json!({"id": "a", "state": null})).is_ok());
        assert!(replace
            .check(&json!({"id": "a", "title": "T", "count": -3}))
            .is_ok());
        assert!(append
            .check(&json!({"title": "T", "tags": ["x", "y"], "blob": "AQID",
                "updated": "2026-12-03T10:00:00.000Z", "extra": {"any": [1, null]}}))
            .is_ok());
        for (kind, payload) in [
            (&fields, json!({"state": "open"})),
            (&fields, json!({"id": "a"})),
            (&fields, json!({"id": "", "state": "open"})),
            (&fields, json!({"id": "a", "other": 1})),
            (&fields, json!({"id": "a", "title": 7})),
            (&fields, json!({"id": "a", "title": "x".repeat(41)})),
            (&fields, json!({"id": "a", "tags": ["a", "b", "c", "d"]})),
            (&fields, json!({"id": "a", "tags": ["a", 1]})),
            (&fields, json!({"id": "a", "count": 1.5})),
            (
                &fields,
                json!({"id": "a", "count": 9_007_199_254_740_992u64}),
            ),
            (&fields, json!({"id": "a", "updated": "yesterday"})),
            (&fields, json!({"id": "a", "blob": "AQIDBAU="})),
            (&fields, json!({"id": "a", "blob": "not base64"})),
            (&fields, json!({"id": "a", "extra": [1]})),
            (&fields, json!({"id": "a", "extra": {"k": "v".repeat(80)}})),
            (&fields, json!({"id": "a", "state": "s".repeat(600)})),
            (&fields, json!({"id": "a", "title": null})),
            (&replace, json!({"id": "a", "title": "T", "state": null})),
            (&replace, json!({"id": "a", "state": "open"})),
            (&append, json!({"id": "a", "title": "T"})),
            (&append, json!({"state": "open"})),
            (&append, json!([1])),
        ] {
            assert!(kind.check(&payload).is_err(), "{payload}");
        }
    }

    #[test]
    fn each_merge_rule_gives_one_state_in_any_arrival_order() {
        let kinds = Arc::new(
            Kinds::parse(vec![
                doc("card", "fields"),
                doc("note", "append"),
                doc("page", "replace"),
            ])
            .unwrap(),
        );
        let ops = [
            op(
                "card",
                1,
                "ann",
                "o1",
                json!({"id": "c", "title": "First", "state": "open"}),
            ),
            op("card", 2, "bob", "o2", json!({"id": "c", "state": "doing"})),
            op(
                "card",
                2,
                "ann",
                "o3",
                json!({"id": "c", "title": "Second"}),
            ),
            op(
                "page",
                3,
                "ann",
                "o4",
                json!({"id": "p", "title": "Old", "count": 1}),
            ),
            op("page", 3, "bob", "o5", json!({"id": "p", "title": "New"})),
            op("note", 1, "bob", "o6", json!({"title": "one"})),
            op("note", 1, "ann", "o7", json!({"title": "two"})),
            // Taken away before `o2` writes it again, and after.
            op("card", 1, "zoe", "p1", json!({"id": "c", "state": null, "count": 4})),
            op("card", 5, "zoe", "p2", json!({"id": "c", "count": null})),
            // Refused by their documents: they are counted and change nothing.
            op("card", 9, "bob", "o8", json!({"id": "c", "title": 5})),
            op("ghost", 9, "bob", "o9", json!({"id": "c"})),
        ];
        let fold = |order: &[usize]| {
            let mut state = KindState::new(kinds.clone());
            for i in order {
                state.apply(&ops[*i]);
            }
            state.query("read", &json!({})).unwrap()
        };
        let first = fold(&(0..ops.len()).collect::<Vec<_>>());
        assert_eq!(first["invalid"], 2);
        let card = &first["records"]["card"][0];
        assert_eq!(card["value"], json!({"title": "Second", "state": "doing"}));
        assert_eq!(card["updated"]["operation"], "p2");
        // `replace` keeps the latest operation whole: the earlier count is gone.
        assert_eq!(
            first["records"]["page"][0]["value"],
            json!({"title": "New"})
        );
        let notes: Vec<_> = first["records"]["note"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["value"]["title"].clone())
            .collect();
        assert_eq!(notes, [json!("two"), json!("one")]);
        // Six operations at a time: 720 orders each.
        let picks: Vec<usize> = vec![0, 1, 2, 7, 8, 9];
        let expected = fold(&picks);
        for order in permutations(picks.len()) {
            let chosen: Vec<usize> = order.iter().map(|i| picks[*i]).collect();
            assert_eq!(fold(&chosen), expected, "{chosen:?}");
        }
        let picks: Vec<usize> = vec![3, 4, 5, 6, 10, 2];
        let expected = fold(&picks);
        for order in permutations(picks.len()) {
            let chosen: Vec<usize> = order.iter().map(|i| picks[*i]).collect();
            assert_eq!(fold(&chosen), expected, "{chosen:?}");
        }
        // `replace` with nothing required: an empty later payload still wins, in any order.
        let mut bare = doc("bare", "replace");
        bare["required"] = json!([]);
        let bare_kinds = Arc::new(Kinds::parse(vec![bare]).unwrap());
        let bare_ops = [
            op("bare", 5, "ann", "b1", json!({"id": "x"})),
            op("bare", 1, "bob", "b2", json!({"id": "x", "title": "old"})),
            op("bare", 3, "bob", "b3", json!({"id": "x", "state": "mid"})),
            op("bare", 5, "bob", "b4", json!({"id": "y", "title": "kept"})),
            op("bare", 2, "ann", "b5", json!({"id": "y"})),
        ];
        let fold_bare = |order: &[usize]| {
            let mut state = KindState::new(bare_kinds.clone());
            for i in order {
                state.apply(&bare_ops[*i]);
            }
            state.query("read", &json!({})).unwrap()
        };
        let expected = fold_bare(&[0, 1, 2, 3, 4]);
        assert_eq!(expected["records"]["bare"][0]["value"], json!({}));
        assert_eq!(expected["records"]["bare"][0]["updated"]["operation"], "b1");
        assert_eq!(
            expected["records"]["bare"][1]["value"],
            json!({"title": "kept"})
        );
        for order in permutations(bare_ops.len()) {
            assert_eq!(fold_bare(&order), expected, "{order:?}");
        }
        // Stored kinds are their documents, parsed again on load.
        let stored = serde_json::to_value(bare_kinds.as_ref()).unwrap();
        assert_eq!(stored, json!(bare_kinds.documents()));
        assert_eq!(
            serde_json::from_value::<Kinds>(stored.clone()).unwrap(),
            *bare_kinds
        );
        let mut tampered = stored;
        tampered[0]["script"] = json!("run()");
        assert!(serde_json::from_value::<Kinds>(tampered).is_err());
        // The same operation delivered twice changes nothing.
        let mut twice: Vec<usize> = (0..ops.len()).collect();
        twice.extend(0..ops.len());
        let mut doubled = fold(&twice);
        doubled["invalid"] = first["invalid"].clone();
        assert_eq!(doubled, first);
    }

    #[test]
    fn a_record_is_listed_once_it_holds_its_required_fields_and_lists_page() {
        let kinds =
            Arc::new(Kinds::parse(vec![doc("card", "fields"), doc("note", "append")]).unwrap());
        let mut state = KindState::new(kinds);
        state.apply(&op(
            "card",
            1,
            "ann",
            "o1",
            json!({"id": "b", "state": "open"}),
        ));
        assert_eq!(
            state
                .query("get", &json!({"kind": "card", "id": "b"}))
                .unwrap(),
            Value::Null
        );
        state.apply(&op(
            "card",
            2,
            "ann",
            "o2",
            json!({"id": "b", "title": "B"}),
        ));
        state.apply(&op(
            "card",
            3,
            "ann",
            "o3",
            json!({"id": "a", "title": "A"}),
        ));
        state.apply(&op(
            "card",
            4,
            "ann",
            "o4",
            json!({"id": "c", "title": "C"}),
        ));
        let got = state
            .query("get", &json!({"kind": "card", "id": "b"}))
            .unwrap();
        assert_eq!(got["value"], json!({"state": "open", "title": "B"}));
        let page = state
            .query("list", &json!({"kind": "card", "limit": 2}))
            .unwrap();
        assert_eq!(page["items"].as_array().unwrap().len(), 2);
        assert_eq!(page["nextCursor"], "b");
        let rest = state
            .query("list", &json!({"kind": "card", "cursor": "b"}))
            .unwrap();
        assert_eq!(rest["items"][0]["id"], "c");
        assert_eq!(rest["nextCursor"], Value::Null);
        for i in 0..3u64 {
            state.apply(&op(
                "note",
                i,
                "ann",
                &format!("n{i}"),
                json!({"title": "t"}),
            ));
        }
        let page = state
            .query("list", &json!({"kind": "note", "limit": 2}))
            .unwrap();
        let cursor = page["nextCursor"].as_str().unwrap().to_string();
        let rest = state
            .query("list", &json!({"kind": "note", "cursor": cursor}))
            .unwrap();
        assert_eq!(rest["items"][0]["id"], "n2");
        assert_eq!(rest["nextCursor"], Value::Null);
        assert_eq!(
            state
                .query("get", &json!({"kind": "note", "id": "n1"}))
                .unwrap()["id"],
            "n1"
        );
        assert!(state.query("list", &json!({"kind": "nope"})).is_err());
        assert!(state
            .query("list", &json!({"kind": "note", "offset": 1}))
            .is_err());
        assert_eq!(
            state
                .query("kinds", &json!({}))
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
}
