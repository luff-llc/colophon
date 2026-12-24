//! Installing a translation, and reading and writing records through one or several in a row.

use std::collections::{BTreeMap, BTreeSet};

use colophon_core::v05::kinds::{FieldType, Kind, Merge, Scalar};
use serde_json::{json, Map, Value};

use crate::document::{How, Rule};
use crate::{refuse, Code, KindName, Refused, Translation};

type Fields = Map<String, Value>;

/// The longest row there is.
pub const MOST_STEPS: usize = 4;
const MOST: u64 = (1 << 53) - 1;

fn holds(fields: &Fields, name: &str, v: &Value) -> bool {
    fields.get(name) == Some(v)
}

/// A translation that these two kinds can use.
#[derive(Clone, Debug)]
pub struct Installed {
    translation: Translation,
    from: Kind,
    to: Kind,
}

fn scalar_carries(from: Scalar, to: Scalar) -> bool {
    from == to || (to == Scalar::String && matches!(from, Scalar::Id | Scalar::Timestamp))
}

/// The types whose values can be listed one by one.
fn listable(ty: FieldType) -> bool {
    use Scalar::*;
    matches!(
        ty,
        FieldType::Scalar(String | Integer | Boolean | Id | Timestamp)
    )
}

fn carries(how: &How, from: FieldType, to: FieldType) -> bool {
    use FieldType::{Json, List, Scalar as One};
    match (how, from, to) {
        (How::Plain, One(a), One(b)) | (How::Plain, List(a), List(b)) => scalar_carries(a, b),
        (How::Plain, Json, Json) => true,
        (How::Values(..), _, One(_)) => listable(from),
        (How::Times(_), One(Scalar::Integer), One(Scalar::Integer)) => true,
        (How::One, One(a), List(b)) | (How::First, List(a), One(b)) => scalar_carries(a, b),
        _ => false,
    }
}

impl Installed {
    /// Check a translation against the documents of its two kinds.
    pub fn new(translation: Translation, from: &Kind, to: &Kind) -> Result<Installed, Refused> {
        let t = &translation;
        for (kind, name) in [(from, &t.from), (to, &t.to)] {
            if kind.name != name.kind {
                return refuse(Code::Field, format!("{} is not {name}", kind.name));
            }
        }
        if !from.readable() || !to.readable() {
            return refuse(Code::Later, "a kind is written in a later language");
        }
        let field = |kind: &Kind, name: &str| match kind.fields.contains_key(name) {
            true => Ok(()),
            false => refuse(
                Code::Field,
                format!("{} has no field \"{name}\"", kind.name),
            ),
        };
        for (name, rule) in &t.fields {
            field(to, name)?;
            if let Rule::From { field: theirs, .. } = rule {
                field(from, theirs)?;
            }
        }
        for name in t.only.keys().chain(t.back.keys()) {
            field(from, name)?;
        }
        if let Some(basis) = from.basis().filter(|b| t.back.contains_key(*b)) {
            return refuse(
                Code::Field,
                format!("a new record is based on nothing, so \"back\" cannot fill \"{basis}\""),
            );
        }

        for (name, rule) in &t.fields {
            let ty = to.fields[name].ty;
            let ok = match rule {
                Rule::From { field, how, .. } => carries(how, from.fields[field].ty, ty),
                Rule::Value(_) => true,
                Rule::Record => ty == FieldType::Scalar(Scalar::Ref),
            };
            if !ok {
                return refuse(
                    Code::Type,
                    format!("\"{name}\" cannot hold what its rule gives"),
                );
            }
        }
        if let Some(name) = t.only.keys().find(|n| !listable(from.fields[*n].ty)) {
            return refuse(
                Code::Type,
                format!("the values of \"{name}\" cannot be listed"),
            );
        }

        let accepts = |kind: &Kind, name: &str, v: &Value| match kind.fields[name].accepts(v) {
            true => Ok(()),
            false => refuse(
                Code::Value,
                format!("\"{name}\" of {} does not take {v}", kind.name),
            ),
        };
        for (name, rule) in &t.fields {
            match rule {
                Rule::Value(v) => accepts(to, name, v)?,
                Rule::Record => {}
                Rule::From { field, how, absent } => {
                    if let How::Values(pairs, other) = how {
                        for (theirs, ours) in pairs {
                            accepts(from, field, theirs)?;
                            accepts(to, name, ours)?;
                        }
                        other.iter().try_for_each(|v| accepts(to, name, v))?;
                    }
                    absent.iter().try_for_each(|v| accepts(to, name, v))?;
                }
            }
        }
        for (name, values) in &t.only {
            values.iter().try_for_each(|v| accepts(from, name, v))?;
        }
        for (name, v) in &t.back {
            accepts(from, name, v)?;
        }

        for name in &to.required {
            let always = match t.fields.get(name) {
                None => false,
                Some(Rule::From { field, how, absent }) => {
                    let there = from.required.contains(field) || t.only.contains_key(field);
                    absent.is_some() || (there && *how != How::First)
                }
                Some(_) => true,
            };
            if !always {
                return refuse(
                    Code::Required,
                    format!("{} requires \"{name}\", which may be missing", to.name),
                );
            }
        }
        Ok(Installed {
            from: from.clone(),
            to: to.clone(),
            translation,
        })
    }

    pub fn translation(&self) -> &Translation {
        &self.translation
    }

    /// The original's fields that no rule takes, for whoever approves it.
    pub fn not_carried(&self) -> Vec<&str> {
        let taken: BTreeSet<&str> = self
            .translation
            .fields
            .values()
            .filter_map(|r| match r {
                Rule::From { field, .. } => Some(field.as_str()),
                _ => None,
            })
            .collect();
        let fields = self.from.fields.keys().map(String::as_str);
        fields.filter(|f| !taken.contains(f)).collect()
    }

    /// The fields that can be read but not written back.
    pub fn read_only(&self) -> Vec<&str> {
        let fields = self.translation.fields.iter();
        fields
            .filter(|(_, rule)| self.is_read_only(rule))
            .map(|(name, _)| name.as_str())
            .collect()
    }

    fn is_read_only(&self, rule: &Rule) -> bool {
        match rule {
            Rule::From { field, how, .. } => *how == How::First || self.from.basis() == Some(field),
            _ => true,
        }
    }

    /// A record as `to` has it. `original` is the ref to it as it is kept.
    fn read(&self, value: &Fields, original: &Value) -> Read {
        let t = &self.translation;
        let named =
            |(name, values): (&String, &Vec<Value>)| values.iter().any(|v| holds(value, name, v));
        if !t.only.iter().all(named) {
            return Read::Skips;
        }
        let mut out = Fields::new();
        for (name, rule) in &t.fields {
            match give(rule, value, original) {
                Ok(Some(v)) => drop(out.insert(name.clone(), v)),
                Ok(None) => {}
                Err(Misfit) => return Read::Misfit,
            }
        }
        match !out.is_empty() && whole(&self.to, original["id"].as_str().unwrap_or_default(), &out)
        {
            true => Read::Value(out),
            false => Read::Misfit,
        }
    }

    /// The fields of `from` that give what is asked of `to`. `original` is absent when the record is
    /// not there to be named yet.
    fn undo(&self, asked: &Fields, original: Option<&Value>) -> Result<Fields, Refused> {
        let mut out = Fields::new();
        for (name, v) in asked {
            let (field, how) = match self.translation.fields.get(name) {
                None => return no(format!("nothing in the original holds \"{name}\"")),
                Some(Rule::Value(fixed)) if fixed == v => continue,
                Some(Rule::Record) if original == Some(v) => continue,
                Some(rule) if self.is_read_only(rule) => {
                    return no(format!("\"{name}\" can only be read"))
                }
                Some(Rule::From { field, how, .. }) => (field, how),
                Some(_) => return no(format!("\"{name}\" can only be read")),
            };
            let theirs = match how {
                _ if v.is_null() => Some(Value::Null),
                How::Plain => Some(v.clone()),
                How::Values(pairs, _) => pairs
                    .iter()
                    .find(|(_, ours)| ours == v)
                    .map(|(theirs, _)| theirs.clone()),
                How::Times(n) => v.as_i64().filter(|v| v % n == 0).map(|v| json!(v / n)),
                How::One => v
                    .as_array()
                    .filter(|items| items.len() == 1)
                    .map(|items| items[0].clone()),
                How::First => None,
            };
            let Some(theirs) = theirs else {
                return no(format!(
                    "the original has no value that reads as {v} in \"{name}\""
                ));
            };
            if out.get(field).is_some_and(|held| *held != theirs) {
                return no(format!(
                    "\"{field}\" of the original would have to hold two values"
                ));
            }
            out.insert(field.clone(), theirs);
        }
        Ok(out)
    }

    fn accepts(&self, changed: &Fields) -> Result<(), Refused> {
        match changed.iter().find(|(name, v)| match v {
            Value::Null => self.from.required.contains(*name),
            v => !self.from.fields[*name].accepts(v),
        }) {
            Some((name, v)) => no(format!("\"{name}\" of the original does not take {v}")),
            None => Ok(()),
        }
    }
}

struct Misfit;

/// What a rule gives, if anything.
fn give(rule: &Rule, value: &Fields, original: &Value) -> Result<Option<Value>, Misfit> {
    let (field, how, absent) = match rule {
        Rule::Value(v) => return Ok(Some(v.clone())),
        Rule::Record => return Ok(Some(original.clone())),
        Rule::From { field, how, absent } => (field, how, absent),
    };
    let held = match (how, value.get(field)) {
        (How::First, Some(v)) => v.as_array().ok_or(Misfit)?.first(),
        (_, v) => v,
    };
    let Some(v) = held else {
        return Ok(absent.clone());
    };
    Ok(Some(match how {
        How::Plain | How::First => v.clone(),
        How::One => json!([v]),
        How::Times(n) => {
            let product = v.as_i64().and_then(|v| v.checked_mul(*n)).ok_or(Misfit)?;
            json!(Some(product)
                .filter(|p| p.unsigned_abs() <= MOST)
                .ok_or(Misfit)?)
        }
        How::Values(pairs, other) => {
            let listed = pairs
                .iter()
                .find(|(theirs, _)| theirs == v)
                .map(|(_, ours)| ours);
            listed.or(other.as_ref()).ok_or(Misfit)?.clone()
        }
    }))
}

/// A record with this change made. `null` takes a field away.
fn over(value: &Fields, change: &Fields) -> Fields {
    let mut all = value.clone();
    all.extend(change.clone());
    all.retain(|_, v| !v.is_null());
    all
}

fn payload(kind: &Kind, id: &str, fields: &Fields) -> Value {
    let mut all = fields.clone();
    if kind.merge != Merge::Append {
        all.insert("id".into(), json!(id));
    }
    Value::Object(all)
}

/// Whether these fields are a whole record of a kind, and not just one write to it.
fn whole(kind: &Kind, id: &str, fields: &Fields) -> bool {
    !fields.contains_key("id")
        && !fields.values().any(Value::is_null)
        && kind.required.iter().all(|f| fields.contains_key(f))
        && kind.check(&payload(kind, id, fields)).is_ok()
}

fn no<T>(why: impl Into<String>) -> Result<T, Refused> {
    refuse(Code::Refused, why)
}

/// How a record reads through a translation.
#[derive(Clone, Debug, PartialEq)]
pub enum Read {
    Value(Fields),
    /// The translation is not for this record.
    Skips,
    /// It is, but the result would not be a record of the other kind.
    Misfit,
}

/// A record as it is kept.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    pub id: &'a str,
    pub value: &'a Fields,
    /// The operation that last wrote it (`updated.operation` in answers).
    pub operation: Option<&'a str>,
}

/// Translations used one after the other.
#[derive(Clone, Copy, Debug)]
pub struct Row<'a>(&'a [&'a Installed]);

impl<'a> Row<'a> {
    /// `None` if there are none or too many, or they do not follow on from each other.
    pub fn new(steps: &'a [&'a Installed]) -> Option<Row<'a>> {
        let follow = steps
            .windows(2)
            .all(|w| w[0].translation.to == w[1].translation.from);
        ((1..=MOST_STEPS).contains(&steps.len()) && follow).then_some(Row(steps))
    }

    fn original(&self, id: &str) -> Value {
        let KindName { namespace, kind } = &self.0[0].translation.from;
        json!({"namespace": namespace, "kind": kind, "id": id})
    }

    /// The record as each kind on the way has it, the original first.
    fn views(&self, value: &Fields, original: &Value) -> Result<Vec<Fields>, Read> {
        let mut all = vec![value.clone()];
        for step in self.0 {
            match step.read(&all[all.len() - 1], original) {
                Read::Value(v) => all.push(v),
                not => return Err(not),
            }
        }
        Ok(all)
    }

    pub fn read(&self, id: &str, value: &Fields) -> Read {
        match self.views(value, &self.original(id)) {
            Ok(mut all) => Read::Value(all.pop().unwrap_or_default()),
            Err(not) => not,
        }
    }

    /// What to write to the original so that it reads with this change made and nothing else. Without
    /// its `id`, and empty if it reads like that already. The original kind's own rules judge the write.
    pub fn write(&self, record: Record<'_>, change: &Fields) -> Result<Fields, Refused> {
        let kind = &self.0[0].from;
        if kind.merge == Merge::Append {
            return no("what is appended cannot be changed");
        }
        let original = self.original(record.id);
        let Ok(seen) = self.views(record.value, &original) else {
            return no("the record cannot be read this way");
        };
        let to = &self.0[self.0.len() - 1].to;
        for (name, v) in change {
            if !to
                .fields
                .get(name)
                .is_some_and(|f| v.is_null() || f.accepts(v))
            {
                return no(format!("\"{name}\" does not take {v}"));
            }
        }
        // Each step reads back exactly, so the whole row does.
        let mut change = change.clone();
        for (i, step) in self.0.iter().enumerate().rev() {
            change.retain(|name, v| match v {
                Value::Null => seen[i + 1].contains_key(name),
                v => !holds(&seen[i + 1], name, v),
            });
            let changed = step.undo(&change, Some(&original))?;
            step.accepts(&changed)?;
            let after = over(&seen[i], &changed);
            let wanted = over(&seen[i + 1], &std::mem::replace(&mut change, changed));
            match step.read(&after, &original) {
                Read::Value(v) if v == wanted => {}
                _ => {
                    return no("it would not read as asked, or something else would change with it")
                }
            }
        }
        if change.is_empty() {
            return Ok(change);
        }
        let mut written = match kind.merge {
            Merge::Replace => over(record.value, &change),
            _ => change,
        };
        if written.is_empty() {
            return no("nothing of the record would be left");
        }
        if let Some(basis) = kind.basis() {
            let Some(operation) = record.operation else {
                return no("the write has to say which operation it is based on");
            };
            written.insert(basis.to_owned(), json!(operation));
        }
        match kind.check(&payload(kind, record.id, &written)) {
            Ok(()) => Ok(written),
            Err(why) => no(why),
        }
    }

    /// A new original record that reads as `value`. An appended one gets its `id` later, so there is
    /// none to give.
    pub fn make(&self, id: Option<&str>, value: &Fields) -> Result<Fields, Refused> {
        let append = self.0[0].from.merge == Merge::Append;
        if append == id.is_some() {
            return no("a record has an id, unless it is appended");
        }
        // As long as the one it will get.
        let stand_in = "0".repeat(32);
        let id = id.unwrap_or(&stand_in);
        let original = self.original(id);
        let mut made = value.clone();
        for step in self.0.iter().rev() {
            let mut before = step.translation.back.clone();
            before.extend(step.undo(&made, (!append).then_some(&original))?);
            step.accepts(&before)?;
            if !whole(&step.from, id, &before) {
                return no(format!("it would not be a whole {}", step.from.name));
            }
            match step.read(&before, &original) {
                Read::Value(v) if made.iter().all(|(name, asked)| holds(&v, name, asked)) => {}
                _ => return no("it would not read as asked"),
            }
            made = before;
        }
        match self.read(id, &made) {
            Read::Value(v) if value.iter().all(|(name, asked)| holds(&v, name, asked)) => Ok(made),
            _ => no("it would not read as asked"),
        }
    }
}

/// How to get from one kind to another.
#[derive(Clone, Debug, PartialEq)]
pub enum Way<'a> {
    /// The translations to use, in order.
    Through(Vec<&'a Translation>),
    /// Two rows are equally short: somebody has to say which.
    Ambiguous,
    None,
}

/// The shortest row from one kind to another.
pub fn way<'a>(
    all: impl IntoIterator<Item = &'a Translation>,
    from: &KindName,
    to: &KindName,
) -> Way<'a> {
    let all: Vec<&Translation> = all.into_iter().collect();
    let mut seen = BTreeSet::from([from]);
    // The one shortest row to each kind that was reached last, or none where there are more.
    let mut ends: BTreeMap<&KindName, Option<Vec<&Translation>>> =
        BTreeMap::from([(from, Some(vec![]))]);
    for _ in 0..MOST_STEPS {
        let mut next: BTreeMap<&KindName, Option<Vec<&Translation>>> = BTreeMap::new();
        for t in &all {
            let Some(so_far) = ends.get(&t.from).filter(|_| !seen.contains(&t.to)) else {
                continue;
            };
            let row = so_far.clone().map(|mut row| {
                row.push(t);
                row
            });
            next.entry(&t.to).and_modify(|r| *r = None).or_insert(row);
        }
        match next.remove(to) {
            Some(Some(row)) => return Way::Through(row),
            Some(None) => return Way::Ambiguous,
            None => {}
        }
        seen.extend(next.keys().copied());
        ends = next;
    }
    Way::None
}
