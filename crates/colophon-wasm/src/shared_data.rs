//! Shared data for a web page: the kinds catalog, refs and record links, and the books module's
//! import and lookup decisions. The rules are the core's; a page only reads, fetches and signs.
use crate::v05::api::{guard, plan_books_import, AccountError};
use colophon_books::exports;
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

fn parse(text: &str, what: &str) -> Result<Value, AccountError> {
    serde_json::from_str(text).map_err(|_| AccountError::bad(format!("{what} is not JSON")))
}

fn unreadable(why: String) -> AccountError {
    AccountError::Malformed {
        code: "import:unreadable".into(),
        detail: why.chars().take(512).collect(),
    }
}

/// Colophon's shared catalog: `[{namespace, kinds, byDefault}]`. `byDefault` is false for the
/// namespaces an owner declares only on choosing to (display names, tiers).
#[wasm_bindgen]
pub fn library_catalog() -> String {
    use colophon_core::catalog;
    catalog::ALL
        .iter()
        .map(|n| {
            let by_default = catalog::default_namespaces().any(|d| d == *n);
            json!({"namespace": n.namespace, "kinds": n.kinds(), "byDefault": by_default})
        })
        .collect::<Value>()
        .to_string()
}

/// Whether a value (JSON) is a well-formed `ref`: shape only, never access to what it names.
#[wasm_bindgen]
pub fn valid_record_ref(reference: &str) -> bool {
    serde_json::from_str(reference).is_ok_and(|v| colophon_core::v05::kinds::valid_ref(&v))
}

#[wasm_bindgen]
extern "C" {
    /// The page's library: `query(name, argumentsJson) -> string`, a synchronous `reading.books`
    /// query answered as its JSON.
    pub type BooksReader;
    #[wasm_bindgen(method, catch)]
    fn query(this: &BooksReader, name: &str, input: &str) -> Result<String, JsValue>;
}

/// A book export a person chose: one file, or the files of a folder.
#[wasm_bindgen]
#[derive(Default)]
pub struct BooksExport {
    files: Vec<(String, Vec<u8>)>,
}

#[wasm_bindgen]
impl BooksExport {
    /// An export with no files yet.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one file: its path inside the folder (empty for a file on its own) and its bytes.
    pub fn add(&mut self, name: String, bytes: Vec<u8>) {
        self.files.push((name, bytes));
    }

    /// What the export holds, each book marked if the library has it. `rows` is every
    /// `books` row. Nothing is written.
    pub fn preview(&self, rows: &str) -> Result<String, AccountError> {
        guard(|| {
            let parsed = exports::parse_files(&self.files).map_err(unreadable)?;
            let rows = parse(rows, "the library's books")?;
            let rows = rows.as_array().map_or(&[][..], Vec::as_slice);
            Ok(exports::preview(&parsed, rows).to_string())
        })
    }

    /// The writes for the books the person kept (`chosen`: a JSON array of candidate IDs, or
    /// `null` for all), decided by the import every host shares: `{writes: [{kind, input}], report}`.
    pub fn plan(&self, chosen: &str, library: &BooksReader) -> Result<String, AccountError> {
        guard(|| {
            plan_books_import(&self.files, chosen, |name, input| {
                let answer = library.query(name, &input.to_string()).ok()?;
                serde_json::from_str(&answer).ok()
            })
        })
    }
}
