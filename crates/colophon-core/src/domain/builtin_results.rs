//! Successful result schemas for the stock reducers. Each domain owns its query shapes and
//! reusable definitions. Expand references once so each exported query schema stands alone.
use serde_json::Value;

#[cfg(any(
    feature = "domain-books",
    feature = "domain-notes",
    feature = "domain-podcasts",
    feature = "domain-saved"
))]
fn load(source: &str) -> Value {
    fn expand(schema: &mut Value, definitions: &Value) {
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            let name = reference
                .strip_prefix("#/$defs/")
                .expect("local result schema reference");
            *schema = definitions
                .get(name)
                .expect("known result schema definition")
                .clone();
            expand(schema, definitions);
        } else {
            match schema {
                Value::Object(object) => object.values_mut().for_each(|v| expand(v, definitions)),
                Value::Array(items) => items.iter_mut().for_each(|v| expand(v, definitions)),
                _ => {}
            }
        }
    }
    let mut document: Value = serde_json::from_str(source).expect("valid built-in result schemas");
    let mut queries = document["queries"].take();
    expand(&mut queries, &document["$defs"]);
    queries
}

pub(super) fn builtin_result_schema(namespace: &str, name: &str) -> Value {
    #[allow(unused_macros)]
    macro_rules! result {
        ($source:literal) => {{
            static QUERIES: std::sync::LazyLock<Value> =
                std::sync::LazyLock::new(|| load(include_str!($source)));
            QUERIES
                .get(name)
                .expect("registered built-in query has a result schema")
                .clone()
        }};
    }
    match namespace {
        #[cfg(feature = "domain-books")]
        "reading.books" => result!("../domains/books/results.json"),
        #[cfg(feature = "domain-podcasts")]
        "listening.podcasts" => result!("../domains/listening/results.json"),
        #[cfg(feature = "domain-notes")]
        "notes" => result!("../domains/notes/results.json"),
        #[cfg(feature = "domain-saved")]
        "reading.saved" => result!("../domains/saved/results.json"),
        _ => unreachable!("no built-in result schema for {namespace} query {name}"),
    }
}
