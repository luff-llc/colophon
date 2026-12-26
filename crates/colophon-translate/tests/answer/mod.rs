//! What the Rust reader answers to one case of `conformance/translation/cases.json`.

use std::collections::BTreeMap;

use colophon_core::v05::kinds::Kind;
use colophon_translate::{
    parts, way, Installed, KindName, Read, Record, Refused, Row, Translation, Way,
};
use serde_json::{json, Map, Value};

pub type Kinds = BTreeMap<String, Kind>;

pub fn kinds(v: &Value) -> Kinds {
    let read = |(name, k): (&String, &Value)| (name.clone(), Kind::parse(k.clone()).unwrap());
    v.as_object().unwrap().iter().map(read).collect()
}

pub fn install(document: &Value, kinds: &Kinds) -> Result<Installed, Refused> {
    installed(Translation::read(document)?, kinds)
}

fn installed(t: Translation, kinds: &Kinds) -> Result<Installed, Refused> {
    let kind = |name: &KindName| &kinds[&name.to_string()];
    Installed::new(t.clone(), kind(&t.from), kind(&t.to))
}

fn told(t: &Installed) -> Value {
    json!({"notCarried": t.not_carried(), "notGiven": t.not_given(), "readOnly": t.read_only()})
}

fn write(r: Result<Map<String, Value>, Refused>) -> Value {
    match r {
        Ok(w) => json!({ "write": w }),
        Err(e) => json!(e.code.name()),
    }
}

pub fn answer(c: &Value, kinds: &Kinds) -> Value {
    if c["do"] == "record" {
        let mut all = parts().iter();
        let part = all.find(|p| p.name.to_string() == c["part"]).unwrap();
        return match part.record(&c["row"]) {
            Some((id, value)) => json!({"id": id, "value": value}),
            None => json!("misfit"),
        };
    }
    if let Some(text) = c["text"].as_str() {
        return match Translation::parse(text).and_then(|t| installed(t, kinds)) {
            Ok(t) => told(&t),
            Err(e) => json!(e.code.name()),
        };
    }
    let documents = c["translations"].as_array().unwrap();
    let object = |v: &Value| v.as_object().cloned().unwrap();
    if c["do"] == "way" {
        let known: Vec<Translation> = documents
            .iter()
            .filter_map(|d| Translation::read(d).ok())
            .collect();
        let end = |name: &str| {
            let (namespace, kind) = c[name].as_str().unwrap().split_once('/').unwrap();
            KindName {
                namespace: namespace.into(),
                kind: kind.into(),
            }
        };
        return match way(&known, &end("from"), &end("to")) {
            Way::Through(row) => row.iter().map(|t| t.name.as_str()).collect(),
            Way::Ambiguous => json!("ambiguous"),
            Way::None => json!("none"),
        };
    }
    let steps: Vec<Installed> = match documents.iter().map(|d| install(d, kinds)).collect() {
        Ok(steps) => steps,
        Err(Refused { code, .. }) => return json!(code.name()),
    };
    if c["do"] == "install" {
        return told(&steps[0]);
    }
    let steps: Vec<&Installed> = steps.iter().collect();
    let row = Row::new(&steps).unwrap();
    if c["do"] == "make" {
        return write(row.make(c["id"].as_str(), &object(&c["value"])));
    }
    let id = c["record"]["id"].as_str().unwrap();
    let value = object(&c["record"]["value"]);
    if c["do"] == "read" {
        return match row.read(id, &value) {
            Read::Value(v) if v.left_out.is_empty() => json!({ "value": v.value }),
            Read::Value(v) => json!({"value": v.value, "leftOut": v.left_out}),
            Read::Skips => json!("skips"),
            Read::Misfit => json!("misfit"),
        };
    }
    let record = Record {
        id,
        value: &value,
        operation: c["record"]["operation"].as_str(),
    };
    if c["do"] == "remove" {
        return match row.remove(record) {
            Ok(r) => json!({"write": r.write, "undo": r.undo}),
            Err(e) => json!(e.code.name()),
        };
    }
    write(row.write(record, &object(&c["change"])))
}
