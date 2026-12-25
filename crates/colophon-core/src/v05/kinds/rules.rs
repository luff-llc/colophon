//! Closed, data-only constraints on a kind's folded records.
use super::{valid_id, Field, FieldType, FoldContext, KindState, Merge, Record, Source, Writer};
use crate::model::OperationView;
use crate::v05::encoding::{is_lower_hex, Obj};
use crate::v05::{malformed, require, Result};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

type Choices = BTreeSet<String>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Rules {
    transitions: BTreeMap<String, BTreeMap<String, Choices>>,
    required_when: BTreeMap<(String, String), Choices>,
    writers: BTreeMap<String, Choices>,
    /// The field in which a write names the operation it was based on.
    basis: Option<String>,
    /// Fields a write may change without a basis, if it changes no other.
    basis_free: Choices,
    /// Fields that keep the first value they get.
    once: Choices,
}

fn object(value: Value) -> Result<Map<String, Value>> {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(malformed("kind.rules: expected an object")),
    }
}

fn choices(value: Value, valid: impl Fn(&str) -> bool) -> Result<Choices> {
    let Value::Array(items) = value else {
        return Err(malformed("kind.rules: expected an array"));
    };
    let mut out = Choices::new();
    for item in items {
        require(
            item.as_str()
                .is_some_and(|s| valid(s) && out.insert(s.into())),
            "kind.rules: invalid or repeated value",
        )?;
    }
    Ok(out)
}

// The JSON text of a number or boolean is what is compared, not the value against a string.
#[allow(clippy::cmp_owned)]
fn literal(field: &Field, text: &str) -> bool {
    let value = match field.ty {
        FieldType::Scalar(super::Scalar::Integer | super::Scalar::Boolean) => {
            serde_json::from_str::<Value>(text)
                .ok()
                .filter(|v| v.to_string() == text)
        }
        FieldType::Scalar(_) => Some(Value::String(text.into())),
        _ => None,
    };
    value.is_some_and(|v| field.accepts(&v))
}

// The JSON text of a number or boolean is what is compared, not the value against a string.
#[allow(clippy::cmp_owned)]
fn matches(value: &Value, text: &str) -> bool {
    match value {
        Value::String(s) => s == text,
        Value::Bool(_) | Value::Number(_) => value.to_string() == text,
        _ => false,
    }
}

/// Whether two values are the same to every reader: many can't tell `1.0` in a `json` field from `1`,
/// nor two whole numbers past 2^53 that lie side by side.
pub(super) fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| same(v, w)))
        }
        _ => a == b,
    }
}

impl Rules {
    pub(super) fn parse(
        value: Value,
        fields: &BTreeMap<String, Field>,
        merge: Merge,
        required: &BTreeSet<String>,
    ) -> Result<Self> {
        let mut obj = Obj::new(value, "kind.rules")?;
        let mut sections = |name| -> Result<Map<String, Value>> {
            obj.opt_value(name)?
                .map(object)
                .transpose()
                .map(Option::unwrap_or_default)
        };
        let mut rules = Self::default();
        for (name, values) in sections("transitions")? {
            let field = fields
                .get(&name)
                .ok_or_else(|| malformed("kind.rules: undeclared transition field"))?;
            require(
                matches!(field.ty, FieldType::Scalar(_)),
                "kind.rules: transitions require a scalar field",
            )?;
            let mut allowed = BTreeMap::new();
            for (from, next) in object(values)? {
                require(
                    from.is_empty() || literal(field, &from),
                    "kind.rules: invalid transition source",
                )?;
                allowed.insert(from, choices(next, |v| !v.is_empty() && literal(field, v))?);
            }
            rules.transitions.insert(name, allowed);
        }
        for (test, values) in sections("requiredWhen")? {
            let (name, value) = test
                .split_once('=')
                .ok_or_else(|| malformed("kind.rules: expected field=value"))?;
            require(
                fields.get(name).is_some_and(|f| literal(f, value)),
                "kind.rules: invalid requiredWhen condition",
            )?;
            rules.required_when.insert(
                (name.into(), value.into()),
                choices(values, |f| fields.contains_key(f))?,
            );
        }
        for (name, values) in sections("writers")? {
            require(
                fields.contains_key(&name),
                "kind.rules: undeclared writer field",
            )?;
            rules.writers.insert(
                name,
                choices(values, |v| {
                    matches!(v, "any" | "controllers" | "maker") || is_lower_hex(v, 32)
                })?,
            );
        }
        if let Some(name) = obj.opt_string("basis")? {
            require(
                fields.get(&name).is_some_and(|f| f.ty == FieldType::Scalar(super::Scalar::Id)),
                "kind.rules: basis names a declared id field",
            )?;
            require(merge == Merge::Fields, "kind.rules: basis is for records merged by fields")?;
            // The first write of a record has nothing to name.
            require(!required.contains(&name), "kind.rules: the basis field cannot be required")?;
            rules.basis = Some(name);
        }
        if let Some(names) = obj.opt_value("basisFree")? {
            require(rules.basis.is_some(), "kind.rules: basisFree needs a basis")?;
            rules.basis_free = choices(names, |f| {
                fields.contains_key(f) && rules.basis.as_deref() != Some(f)
            })?;
        }
        if let Some(names) = obj.opt_value("once")? {
            require(merge != Merge::Append, "kind.rules: what is appended is written once anyway")?;
            rules.once = choices(names, |f| {
                fields.contains_key(f) && rules.basis.as_deref() != Some(f)
            })?;
        }
        obj.finish_closed()?;
        Ok(rules)
    }

    /// Who made the record is not looked up here: a field its `maker` may write keeps nobody out.
    pub(super) fn may_settle(&self, payload: &Value, merge: Merge, by: Writer<'_>) -> bool {
        self.writers.iter().all(|(name, writers)| {
            (merge != Merge::Replace && payload.get(name).is_none())
                || Self::field_writer(writers, by, true)
        })
    }

    /// Whether it says something that only versions since 1.0 can read.
    pub(super) fn since_v1(&self) -> bool {
        self.basis.is_some()
            || !self.basis_free.is_empty()
            || !self.once.is_empty()
            || self.writers.values().any(|w| w.contains("maker"))
    }

    pub(super) fn has_writers(&self) -> bool {
        !self.writers.is_empty()
    }

    /// Whether a write that changes these fields has to name its basis.
    pub(super) fn needs_basis<'a>(&self, mut fields: impl Iterator<Item = &'a str>) -> bool {
        self.basis.is_some() && !fields.all(|f| f == "id" || self.basis_free.contains(f))
    }

    pub(super) fn basis(&self) -> Option<&str> {
        self.basis.as_deref()
    }

    /// `made`: the author made the record, or is making it now.
    fn field_writer(writers: &Choices, by: Writer<'_>, made: bool) -> bool {
        by.unsettled
            || writers.contains("any")
            || writers.iter().any(|w| by.is(w))
            || (by.controller && writers.contains("controllers"))
            || (made && writers.contains("maker"))
    }

    pub(super) fn can_retract(
        &self,
        payload: &Value,
        merge: Merge,
        author: &str,
        controller: bool,
        made: bool,
    ) -> bool {
        let by = Writer { author, accepter: None, controller, unsettled: false };
        self.writers.iter().all(|(name, writers)| {
            (merge != Merge::Replace && payload.get(name).is_none())
                || Self::field_writer(writers, by, made)
        })
    }

    pub(super) fn check(
        &self,
        payload: &Map<String, Value>,
        prior: Option<&Record>,
        merge: Merge,
        by: Writer<'_>,
        at: Option<&Source>,
    ) -> std::result::Result<(), String> {
        let before = |name: &str| prior.and_then(|r| r.get(name));
        let after = |name: &str| match payload.get(name) {
            None if merge == Merge::Fields => before(name),
            given => given.filter(|v| !v.is_null()),
        };
        // Whoever read another state of the record than the one it has here did not decide on this
        // one. The basis is a field too, so every accepted write leaves its mark in `latest`, as
        // long as it comes after what it names: one that sorts before it would change some fields
        // and leave the record open to a second write on the same basis.
        if let Some(field) = &self.basis {
            let named = payload.get(field);
            let latest = prior.and_then(Record::latest);
            let before = latest.zip(at).is_some_and(|(l, at)| at.position() <= l.position());
            let latest = latest.map(|s| s.stamp.id.as_str());
            let free = named.is_none()
                && !self.needs_basis(payload.keys().map(String::as_str));
            let stale = before || named.is_some() != latest.is_some() || named.and_then(Value::as_str) != latest;
            if stale && !free {
                return Err(format!("basis: {field}"));
            }
        }
        let made = prior.is_none_or(|r| r.maker.as_deref().is_some_and(|maker| by.is(maker)));
        for (field, writers) in &self.writers {
            let writes =
                payload.contains_key(field) || (merge == Merge::Replace && before(field).is_some());
            if writes && !Self::field_writer(writers, by, made) {
                return Err(format!("writers: {field}"));
            }
        }
        for field in &self.once {
            if before(field).is_some_and(|v| !after(field).is_some_and(|w| same(v, w))) {
                return Err(format!("once: {field}"));
            }
        }
        for (field, transitions) in &self.transitions {
            let from = before(field);
            let to = after(field);
            if from == to {
                continue;
            }
            let allowed = match from.filter(|value| value.as_str() != Some("")) {
                None => transitions.get(""),
                Some(v) => transitions
                    .iter()
                    .find(|(key, _)| matches(v, key))
                    .map(|(_, set)| set),
            };
            if !to
                .zip(allowed)
                .is_some_and(|(v, set)| set.iter().any(|s| matches(v, s)))
            {
                return Err(format!("transitions: {field}"));
            }
        }
        for ((field, value), required) in &self.required_when {
            if after(field).is_some_and(|v| matches(v, value)) {
                if let Some(missing) = required.iter().find(|f| after(f).is_none()) {
                    return Err(format!("requiredWhen: {field}={value} requires {missing}"));
                }
            }
        }
        Ok(())
    }

    /// Whether a write that takes this field away could ever be accepted.
    pub(super) fn may_clear(&self, field: &str) -> bool {
        self.basis() != Some(field)
            && !self.transitions.contains_key(field)
            && !self.once.contains(field)
    }

    pub(super) fn widens(&self, old: &Self, fields: &BTreeMap<String, Field>) -> bool {
        // Introducing a restriction on a previously unrestricted field can exclude old writes.
        self.transitions
            .iter()
            .all(|(f, _)| old.transitions.contains_key(f) || !fields.contains_key(f))
            && old.transitions.iter().all(|(f, before)| {
                self.transitions.get(f).is_some_and(|after| {
                    before
                        .iter()
                        .all(|(from, next)| after.get(from).is_some_and(|set| next.is_subset(set)))
                })
            })
            && self
                .writers
                .iter()
                .all(|(f, after)| match old.writers.get(f) {
                    Some(before) => after.contains("any") || before.is_subset(after),
                    None => !fields.contains_key(f) || after.contains("any"),
                })
            && old.writers.keys().all(|f| self.writers.contains_key(f))
            && old.basis == self.basis
            && old.basis_free.is_subset(&self.basis_free)
            && old.once.is_subset(&self.once)
            && self.once.iter().all(|f| old.once.contains(f) || !fields.contains_key(f))
            && old
                .required_when
                .iter()
                .all(|(test, required)| self.required_when.get(test) == Some(required))
            && self
                .required_when
                .keys()
                .all(|test| old.required_when.contains_key(test) || !fields.contains_key(&test.0))
    }
}

impl KindState {
    pub(crate) fn apply_with_rejection(
        &mut self,
        operation: &OperationView,
        context: FoldContext<'_>,
    ) -> Option<Value> {
        let before = self.invalid;
        let kind = context.kind;
        self.apply_version(operation, context);
        if self.invalid == before {
            return None;
        }

        // Rejected operations leave the record unchanged, so the same checks can explain
        // the rejection without repeating validation on the successful path.
        let reason = match kind {
            None => json!({"code": "unknownKind"}),
            Some(kind) => match kind.check(&operation.payload) {
                Err(detail) => json!({"code": "payload", "detail": detail}),
                Ok(()) => {
                    let detail = self
                        .validate(
                            kind,
                            &operation.payload,
                            context.writer(&operation.author),
                            Some(&context.source(kind, operation)),
                        )
                        .err()?;
                    // The word a writer is refused with who has seen the other write already.
                    let outdated = detail.starts_with("basis: ");
                    json!({"code": if outdated { "outdated" } else { "rule" }, "detail": detail})
                }
            },
        };
        let record = kind
            .filter(|kind| kind.merge.keyed())
            .and_then(|_| operation.payload.get("id")?.as_str())
            .filter(|id| valid_id(id));
        Some(json!({
            "operation": operation.id,
            "record": record,
            "author": operation.author,
            "kind": operation.kind,
            "reason": reason,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::{KindState, OperationView};
    use crate::v05::kinds::{Kind, Kinds, Writer};
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn an_empty_transition_source_uses_the_initial_choices() {
        let mut document = json!({
            "name": "task", "version": 2, "merge": "fields", "maxBytes": 120,
            "fields": {"status": {"type": "string"}}, "required": ["status"],
        });
        let kinds = Arc::new(Kinds::parse(vec![document.clone()]).expect("unrestricted kind"));
        let mut state = KindState::new(kinds);
        state.apply(&OperationView {
            id: "a".into(),
            kind: "task".into(),
            author: "writer".into(),
            author_label: "Writer".into(),
            origin: "person".into(),
            clock: 1,
            authority: None,
            created: "2026-12-05T00:00:00Z".into(),
            payload: json!({"id": "x", "status": ""}),
        });
        assert_eq!(state.records["task"]["x"].fields["status"].0, "");
        document["rules"] = json!({"transitions": {"status": {"": ["open"], "open": ["done"]}}});
        let kind = Kind::parse(document).expect("kind with transition rules");
        let check = |status| {
            state.validate(
                &kind,
                &json!({"id": "x", "status": status}),
                Writer { author: "writer", accepter: None, controller: false, unsettled: false },
                None,
            )
        };
        assert!(check("open").is_ok());
        assert!(check("done").is_err());
    }
}
