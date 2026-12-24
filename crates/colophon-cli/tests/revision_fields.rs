//! A move gives every operation a new ID, so each module names the payload fields that hold one.
//! These read the modules' own schemas: a field a module adds later cannot be forgotten.
use serde_json::Value;
use std::collections::BTreeSet;

/// The path of every property of a schema that is not an object.
fn paths(schema: &Value, at: &str, out: &mut BTreeSet<String>) {
    for (name, inner) in schema["properties"].as_object().into_iter().flatten() {
        let path = if at.is_empty() { name.clone() } else { format!("{at}.{name}") };
        if !inner["type"].is_null() && inner["type"] != "object" || !inner["oneOf"].is_null() || !inner["anyOf"].is_null() {
            out.insert(path.clone());
        }
        paths(inner, &path, out);
    }
    if schema["additionalProperties"].is_object() {
        out.insert(format!("{at}.*"));
    }
    if schema["items"].is_object() {
        paths(&schema["items"], at, out);
    }
    for one in ["oneOf", "anyOf"] {
        schema[one].as_array().into_iter().flatten().for_each(|inner| paths(inner, at, out));
    }
}

#[test]
fn every_field_that_holds_an_operations_id_is_named() {
    // What the modules call such a field. `revision` is not among them: it is part of a citation,
    // which keeps the words it was made with.
    let names = [
        "expect", "expectActivity", "expectedPosition", "expectedState", "resolves", "parents", "annotation",
        "undoing", "request", "response", "inputs.*", "proposal",
    ];
    let modules = colophon_cli::modules();
    for namespace in modules.namespaces() {
        let module = modules.module(namespace).expect("a listed module");
        let mut found = BTreeSet::new();
        for spec in module.operations() {
            paths(&spec.input_schema, "", &mut found);
        }
        let holds = |path: &&String| names.iter().any(|name| *path == name || path.ends_with(&format!(".{name}")));
        let found: BTreeSet<_> = found.iter().filter(holds).map(String::as_str).collect();
        let named: BTreeSet<_> = module.revision_fields().iter()
            .copied()
            .chain(module.record_or_revision_fields().iter().map(|(path, _)| *path))
            .filter(|path| !["expect", "resolves"].contains(path) || found.contains(path))
            .collect();
        assert_eq!(found, named, "{namespace}");
    }
}
