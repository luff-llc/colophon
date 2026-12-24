//! The kinds a namespace is declared with, and what a reader does with one from a later version.

use super::epochs::{check, epoch, library, plain, NS};
use super::*;

const RULE: &str = "A namespace is declared with the documents of its kinds, sorted by name. A document may say the language it is written in: absent means 1, which is never written. A reader takes from a document in a later language only its name and its version. The namespace is declared all the same, its other kinds read as ever, and each record of that kind is newerFormat. Anything a reader does not know in a document of a language it does know is malformed, and the entry is set aside.";

fn adds(c: &Case, kinds: Value) -> Value {
    json!({"namespaces": [{"namespace": NS, "kinds": kinds}], "epochs": [epoch(c, 1)]})
}

pub fn cases(out: &mut Out) {
    let card = json!({"name": "card", "version": 1, "merge": "fields", "required": ["title"], "maxBytes": 4096,
        "fields": {"title": {"type": "string", "max": 200}, "tags": {"type": "list", "of": "string", "max": 8}}});
    let tally = json!({"name": "tally", "version": 1, "language": 2, "merge": "counter", "steps": [1, 10]});

    let mut c = library("A kind from a later version stops nobody", RULE);
    let env = plain(&c, "namespace.add", adds(&c, json!([card, tally])), sg![A], 120);
    c.accept(env);
    c.epochs.insert(NS.into(), vec![check(&c, 1)]);
    c.newer_kinds.insert(NS.into(), vec!["tally".into()]);
    c.write(out, "kind-later-language");

    let request = json!({"name": "request", "version": 2, "merge": "fields", "required": ["text"], "maxBytes": 4096,
        "fields": {"text": {"type": "string", "max": 200}, "state": {"type": "string", "max": 20}, "basis": {"type": "id"}},
        "rules": {"basis": "basis", "transitions": {"state": {"": ["waiting"], "waiting": ["working"], "working": ["done", "waiting"]}}}});
    let mut c = library("A kind whose writes name the operation they were based on", RULE);
    let env = plain(&c, "namespace.add", adds(&c, json!([request])), sg![A], 120);
    c.accept(env);
    c.epochs.insert(NS.into(), vec![check(&c, 1)]);
    c.write(out, "kind-basis");

    let without = |field: &str| {
        let mut kind = card.clone();
        kind.as_object_mut().unwrap().remove(field);
        kind
    };
    for (name, title, kinds) in [
        ("kind-first-language-written", "The first language is not written", json!([with(&card, json!({"language": 1}))])),
        ("kind-unknown-merge", "An unknown merge rule in the first language", json!([with(&card, json!({"merge": "counter"}))])),
        ("kind-unknown-field", "An unknown field in the first language", json!([with(&card, json!({"note": "more"}))])),
        ("kind-unknown-rule", "An unknown rule in the first language", json!([with(&request, json!({"rules": {"unique": ["text"]}}))])),
        ("kind-basis-replaced", "A basis is for records merged by fields", json!([with(&request, json!({"merge": "replace"}))])),
        ("kind-unnamed", "A kind without its name", json!([without("name")])),
        ("kind-later-unnamed", "A kind in a later language has a name", json!([{"version": 1, "language": 2}])),
        ("kind-later-reserved", "A kind in a later language takes no name of colophon's",
            json!([with(&tally, json!({"name": "colophon.tally"}))])),
        ("kind-later-unsorted", "Kinds are sorted by name, whatever their language", json!([tally, card])),
    ] {
        let mut c = library(title, RULE);
        let env = plain(&c, "namespace.add", adds(&c, kinds), sg![A], 120);
        c.refuse(env, "malformed");
        c.write(out, name);
    }
}
