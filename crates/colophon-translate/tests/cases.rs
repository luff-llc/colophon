//! The cases every reader answers the same way, and random ones to compare with the JavaScript
//! reader: `COLOPHON_TRANSLATE_CASES=FILE cargo test -p colophon-translate`, then
//! `node conformance/translation/run.mjs FILE` (`scripts/test-translation.sh` does both).
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use colophon_core::v05::kinds::Kind;
use colophon_translate::{
    parts, way, Code, Installed, KindName, Read, Record, Refused, Row, Translation, View, Way,
};
use serde_json::{json, Map, Value};

type Kinds = BTreeMap<String, Kind>;

fn kinds(v: &Value) -> Kinds {
    let read = |(name, k): (&String, &Value)| (name.clone(), Kind::parse(k.clone()).unwrap());
    v.as_object().unwrap().iter().map(read).collect()
}

fn install(document: &Value, kinds: &Kinds) -> Result<Installed, Refused> {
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

fn answer(c: &Value, kinds: &Kinds) -> Value {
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

#[test]
fn the_cases_have_the_answers_they_name() {
    let file: Value =
        serde_json::from_str(include_str!("../../../conformance/translation/cases.json")).unwrap();
    let kinds = kinds(&file["kinds"]);
    let mut wrong = vec![];
    for c in file["cases"].as_array().unwrap() {
        let got = answer(c, &kinds);
        if got != c["expect"] {
            wrong.push(format!(
                "{}\n    got     {got}\n    wanted  {}",
                c["name"], c["expect"]
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_library_keeps_a_translation_as_an_ordinary_record() {
    let documents: Vec<Value> = serde_json::from_str(include_str!(
        "../../../kinds/library.translations.kinds.json"
    ))
    .unwrap();
    let kind = Kind::parse(documents[0].clone()).unwrap();
    let cases: Value =
        serde_json::from_str(include_str!("../../../conformance/translation/cases.json")).unwrap();
    let document = &cases["cases"][0]["translations"][0];
    kind.check(&json!({"id": document["name"], "document": document}))
        .unwrap();
}

#[test]
fn every_part_that_is_named_can_be_read() {
    let text = include_str!("../../../conformance/translation/parts.json");
    let named: Value = serde_json::from_str(text).unwrap();
    assert_eq!(parts().len(), named.as_array().unwrap().len());
}

struct Rng(u64);
impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.next(n) == 0
    }
    fn pick<T: Clone>(&mut self, of: &[T]) -> T {
        of[self.next(of.len())].clone()
    }
}

const SCALARS: [&str; 6] = ["string", "integer", "boolean", "timestamp", "id", "ref"];
const NAMES: [&str; 8] = [
    "a",
    "b",
    "c",
    "d",
    "constructor",
    "__proto__",
    "toString",
    "Z_9",
];
const MOST: i64 = (1 << 53) - 1;

fn field(r: &mut Rng) -> Value {
    match r.next(8) {
        0 => json!({"type": "list", "of": r.pick(&SCALARS), "max": 1 + r.next(3)}),
        1 => json!({"type": "json", "max": 30}),
        2 => json!({"type": "string", "max": 1 + r.next(6)}),
        _ => json!({"type": r.pick(&SCALARS)}),
    }
}

/// Mostly a value the field takes, from so few that they meet each other.
fn value(r: &mut Rng, field: &Value) -> Value {
    if r.one_in(25) {
        let ty = r.pick(&SCALARS);
        return value(r, &json!({ "type": ty }));
    }
    match field["type"].as_str().unwrap() {
        "string" => r.pick(&[
            json!("x"),
            json!("y"),
            json!("é"),
            json!(""),
            json!("\u{1F600}"),
            json!("longer"),
        ]),
        "integer" => r.pick(&[
            json!(0),
            json!(1),
            json!(6),
            json!(-12),
            json!(MOST),
            json!(-MOST),
        ]),
        "boolean" => json!(r.one_in(2)),
        "timestamp" => r.pick(&[
            json!("2026-12-24T10:00:00Z"),
            json!("2028-02-29T23:59:59.250Z"),
        ]),
        "id" => r.pick(&[json!("x"), json!("y"), json!("é")]),
        "ref" => json!({"namespace": "p", "kind": "a", "id": r.pick(&["r1", "x"])}),
        "list" => (0..r.next(4))
            .map(|_| value(r, &json!({"type": field["of"]})))
            .collect(),
        _ => r.pick(&[
            json!({}),
            json!({"b": 1, "a": [null, {"\u{FF01}": 1, "\u{1F600}": 2}]}),
            json!({"k": "x"}),
        ]),
    }
}

fn kind(r: &mut Rng, name: &str) -> Value {
    let mut fields = Map::new();
    for _ in 0..1 + r.next(5) {
        fields.insert(r.pick(&NAMES).into(), field(r));
    }
    let mut required: Vec<String> = fields.keys().filter(|_| r.one_in(3)).cloned().collect();
    required.sort();
    let merge = r.pick(&["fields", "fields", "replace", "append"]);
    let mut k =
        json!({"name": name, "version": 1, "merge": merge, "maxBytes": r.pick(&[60, 120, 4096])});
    if merge == "fields" && r.one_in(3) {
        fields.insert("based".into(), json!({"type": "id"}));
        k["version"] = json!(2);
        let free: Vec<String> = fields
            .keys()
            .filter(|n| *n != "based" && r.one_in(3))
            .cloned()
            .collect();
        k["rules"] = json!({"basis": "based", "basisFree": free});
    }
    k["fields"] = Value::Object(fields);
    k["required"] = json!(required);
    k
}

fn rule(r: &mut Rng, from: &Map<String, Value>, to: &Value) -> Value {
    if r.one_in(12) {
        return json!({ "value": value(r, to) });
    }
    let ids: Vec<&String> = from
        .iter()
        .filter(|(_, f)| f["type"] == "id")
        .map(|(n, _)| n)
        .collect();
    if to["type"] == "ref" && !ids.is_empty() && r.one_in(2) {
        let mut rule = json!({"from": r.pick(&ids), "ref": {"namespace": "p", "kind": "a"}});
        if r.one_in(4) {
            rule["absent"] = value(r, to);
        }
        return rule;
    }
    if to["type"] == "ref" && r.one_in(2) {
        return json!({"record": true});
    }
    // Prefer a field that could fit.
    let names: Vec<&String> = from.keys().collect();
    let mut field = r.pick(&names);
    for _ in 0..4 {
        if from[field]["type"] == to["type"]
            || from[field]["of"] == to["type"]
            || from[field]["type"] == to["of"]
        {
            break;
        }
        field = r.pick(&names);
    }
    let theirs = &from[field];
    let mut rule = json!({ "from": field });
    if theirs["type"] != "list" && to["type"] == "list" {
        rule["list"] = json!("one");
    } else if theirs["type"] == "list" && to["type"] != "list" {
        rule["list"] = json!("first");
    } else if theirs["type"] == "integer" && to["type"] == "integer" && r.one_in(2) {
        rule[r.pick(&["times", "per"])] = json!(r.pick(&[2, 3, 60]));
    } else if theirs["type"] != to["type"] || r.one_in(4) {
        let mut pairs: Vec<Value> = vec![];
        for _ in 0..1 + r.next(4) {
            let ours = if r.one_in(6) {
                Value::Null
            } else {
                value(r, to)
            };
            let pair = json!([value(r, theirs), ours]);
            if pairs.iter().all(|p| p[0] != pair[0]) || r.one_in(30) {
                pairs.push(pair);
            }
        }
        rule["values"] = json!(pairs);
        if r.one_in(3) {
            rule["else"] = if r.one_in(6) {
                Value::Null
            } else {
                value(r, to)
            };
        }
    }
    if r.one_in(3) {
        rule["absent"] = value(r, to);
    }
    rule
}

fn translation(r: &mut Rng, kinds: &Value, from: &str, to: &str) -> Value {
    let fields = |k: &str| {
        kinds[format!("p/{k}")]["fields"]
            .as_object()
            .unwrap()
            .clone()
    };
    let (theirs, ours) = (fields(from), fields(to));
    let mut rules = Map::new();
    for (name, f) in &ours {
        if !r.one_in(6) {
            rules.insert(name.clone(), rule(r, &theirs, f));
        }
    }
    if rules.is_empty() || r.one_in(60) {
        rules.insert(r.pick(&NAMES).into(), json!({"from": r.pick(&NAMES)}));
    }
    let mut t = json!({"format": "colophon/translation/1", "engine": "fields/1", "name": format!("{from}-{to}"),
        "from": {"namespace": "p", "kind": from}, "to": {"namespace": "p", "kind": to}, "fields": rules});
    let some = |r: &mut Rng, one_in: usize| -> Vec<(String, Value)> {
        theirs
            .iter()
            .filter(|_| r.one_in(one_in))
            .map(|(n, f)| (n.clone(), f.clone()))
            .collect()
    };
    if r.one_in(5) {
        t["only"] = some(r, 4)
            .into_iter()
            .map(|(n, f)| {
                let other = if r.one_in(2) {
                    Value::Null
                } else {
                    value(r, &f)
                };
                (n, json!([value(r, &f), other]))
            })
            .collect();
    }
    if r.one_in(2) {
        t["back"] = some(r, 2)
            .into_iter()
            .map(|(n, f)| (n, value(r, &f)))
            .collect();
    } else if r.one_in(20) {
        t["back"] = json!(false);
    }
    let listable = |f: &Value| {
        ["string", "integer", "boolean", "timestamp"].contains(&f["type"].as_str().unwrap())
    };
    let named: Vec<(&String, &Value)> = theirs.iter().filter(|(_, f)| listable(f)).collect();
    if !named.is_empty() && r.one_in(4) {
        let (name, f) = r.pick(&named);
        if r.one_in(3) {
            t["only"][name] = json!([value(r, f), null]);
        } else {
            t["only"] = json!({ name: [value(r, f), value(r, f), null] });
        }
        let mut remove: Map<String, Value> = some(r, 8)
            .into_iter()
            .map(|(n, f)| (n, value(r, &f)))
            .collect();
        remove.insert(name.clone(), value(r, f));
        t["remove"] = json!(remove);
    }
    t
}

fn record(r: &mut Rng, kind: &Value, leave_out: usize) -> Map<String, Value> {
    let required = kind["required"].as_array().unwrap();
    let mut out = Map::new();
    for (name, f) in kind["fields"].as_object().unwrap() {
        if required.contains(&json!(name)) || !r.one_in(leave_out) {
            let mut v = value(r, f);
            for _ in 0..20 {
                if Kind::parse(kind.clone()).unwrap().fields[name].accepts(&v) {
                    break;
                }
                v = value(r, f);
            }
            out.insert(name.clone(), v);
        }
    }
    out
}

#[test]
fn what_is_written_reads_back() {
    let seed = std::env::var("COLOPHON_TRANSLATE_SEED").map_or(1, |s| s.parse().unwrap());
    let rounds = std::env::var("COLOPHON_TRANSLATE_ROUNDS").map_or(1_000, |s| s.parse().unwrap());
    let r = &mut Rng(seed);
    let mut lines = String::new();
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    let mut taken = 0;
    for round in 0..rounds {
        let documents = json!({"p/a": kind(r, "a"), "p/b": kind(r, "b"), "p/c": kind(r, "c")});
        let parsed = kinds(&documents);
        let mut say = |mut c: Value| {
            c["kinds"] = documents.clone();
            c["expect"] = answer(&c, &parsed);
            c["name"] = json!(format!("{seed}/{round} {}", c["do"]));
            let said = c["expect"].as_str().unwrap_or("done");
            *tally
                .entry(format!("{} {said}", c["do"].as_str().unwrap()))
                .or_default() += 1;
            lines += &format!("{c}\n");
            c["expect"].clone()
        };
        // A row that cannot be installed is only good for saying so.
        let mut row = vec![];
        for (from, to) in [("a", "b"), ("b", "c")] {
            for _ in 0..12 {
                let t = translation(r, &documents, from, to);
                if say(json!({"do": "install", "translations": [t]})).is_object() {
                    row.push(t);
                    break;
                }
            }
        }
        if row.is_empty() || row[0]["name"] != "a-b" {
            continue;
        }
        for row in (1..=row.len()).map(|n| &row[..n]) {
            let append = documents["p/a"]["merge"] == "append";
            let end = &documents[if row.len() == 1 { "p/b" } else { "p/c" }];
            let steps: Vec<Installed> = row.iter().map(|t| install(t, &parsed).unwrap()).collect();
            let steps: Vec<&Installed> = steps.iter().collect();
            let through = Row::new(&steps).unwrap();
            for _ in 0..4 {
                let value = record(r, &documents["p/a"], 3);
                let kept = json!({"id": "r1", "value": value, "operation": "op7"});
                let seen = say(json!({"do": "read", "translations": row, "record": kept}));
                let given = record(r, end, 2);
                let mut change = given.clone();
                if r.one_in(2) {
                    let mut named: Vec<String> = vec![];
                    named.extend(
                        seen["value"]
                            .as_object()
                            .into_iter()
                            .flatten()
                            .map(|(n, _)| n.clone()),
                    );
                    named.extend(
                        seen["leftOut"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(|n| n.as_str().unwrap().into()),
                    );
                    change.retain(|_, _| r.one_in(6));
                    change.extend(
                        named
                            .into_iter()
                            .filter(|_| r.one_in(3))
                            .map(|n| (n, Value::Null)),
                    );
                }
                if r.one_in(20) {
                    change.insert("a".into(), Value::Null);
                }
                let made = say(
                    json!({"do": "write", "translations": row, "record": kept, "change": change}),
                );
                let with = |written: &Map<String, Value>| {
                    let replaced = documents["p/a"]["merge"] == "replace" && !written.is_empty();
                    let mut after = if replaced { Map::new() } else { value.clone() };
                    after.extend(written.clone());
                    after.retain(|_, v| !v.is_null());
                    after
                };
                let removed = say(json!({"do": "remove", "translations": row, "record": kept}));
                if let Some(written) = removed["write"].as_object() {
                    assert_eq!(
                        through.read("r1", &with(written)),
                        Read::Skips,
                        "{kept} {written:?} {row:?}"
                    );
                    // Writing `undo` over that brings back the record as it was, but for its basis.
                    let undo = removed["undo"].as_object().unwrap();
                    let replaced = documents["p/a"]["merge"] == "replace";
                    let mut back = if replaced { Map::new() } else { with(written) };
                    back.extend(undo.clone());
                    let mut was = value.clone();
                    for record in [&mut back, &mut was] {
                        record.retain(|k, v| !v.is_null() && parsed["p/a"].basis() != Some(k));
                    }
                    assert_eq!(back, was, "{kept} {written:?} {undo:?} {row:?}");
                }
                if let Some(written) = made["write"].as_object() {
                    let mut after = with(written);
                    taken +=
                        usize::from(!written.is_empty() && change.values().any(Value::is_null));
                    let mut wanted = seen["value"].as_object().unwrap().clone();
                    wanted.extend(change.clone());
                    wanted.retain(|_, v| !v.is_null());
                    let mut left_out: Vec<&str> = seen["leftOut"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|n| n.as_str().unwrap())
                        .collect();
                    left_out.retain(|n| !change.contains_key(*n));
                    let wanted = View {
                        value: wanted,
                        left_out: left_out.into_iter().map(str::to_owned).collect(),
                    };
                    // The basis is the one field that may read differently without being asked for.
                    if let Some(basis) = parsed["p/a"].basis() {
                        match value.get(basis) {
                            Some(v) => after.insert(basis.into(), v.clone()),
                            None => after.remove(basis),
                        };
                    }
                    assert_eq!(
                        through.read("r1", &after),
                        Read::Value(wanted),
                        "{kept} {change:?} {written:?} {row:?}"
                    );
                }
                let mut making = json!({"do": "make", "translations": row, "value": given});
                if !append {
                    making["id"] = json!("r1");
                }
                if let Some(new) = say(making)["write"].as_object() {
                    let mut whole = new.clone();
                    if !append {
                        whole.insert("id".into(), json!("r1"));
                    }
                    parsed["p/a"].check(&Value::Object(whole)).unwrap();
                    let Read::Value(v) = through.read("r1", new) else {
                        panic!("{new:?} does not read");
                    };
                    assert!(given.iter().all(|(k, asked)| v.value.get(k) == Some(asked)));
                }
            }
        }
    }
    assert!(taken * 6_000 >= 50 * rounds, "{taken} fields taken away");
    // Every answer came up, so none of the above held for want of a case.
    for (what, least) in [
        ("write done", 200),
        ("make done", 200),
        ("read done", 1000),
        ("read misfit", 100),
        ("read skips", 20),
        ("remove done", 20),
        ("install type", 20),
        ("install value", 20),
        ("install required", 100),
        ("install malformed", 5),
    ] {
        assert!(
            tally
                .get(what)
                .is_some_and(|n| *n * 6_000 >= least * rounds),
            "{what} came up too little: {tally:?}"
        );
    }
    assert_eq!(Code::Refused.name(), "refused");
    println!("{tally:?}");
    if let Ok(path) = std::env::var("COLOPHON_TRANSLATE_CASES") {
        std::fs::write(path, lines).unwrap();
    }
}
