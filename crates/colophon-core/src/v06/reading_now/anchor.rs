//! The anchor and presence values of `reading.books/reading-now` and their strict, canonical
//! coding, with the conversions between an anchor and a `position` record.
use super::{MAXIMUM_BYTES, MAXIMUM_INTEGER, MAXIMUM_PROGRESS, PLACE_EXTENSION};
use crate::v06::now_playing::json::{self, Value};
use crate::v06::now_playing::{valid_text, CodingError};

/// The cell's anchor: which book, and where in it. No clock is involved: a place does not move
/// by itself. Every value is valid by construction; [`Anchor::encode`] gives its canonical bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Anchor {
    book: String,
    locator: Option<String>,
    page: Option<u64>,
    progress: u64,
    reading: bool,
}

/// The five fields of an anchor, in canonical order.
pub const ANCHOR_FIELDS: [&str; 5] = ["book", "locator", "page", "progress", "reading"];
/// The two fields of a presence value, in canonical order.
pub const PRESENCE_FIELDS: [&str; 2] = ["label", "reading"];

impl Anchor {
    /// An anchor from its values: `OutOfRange` for a progress above 1,000,000 or a page above
    /// 2^53 − 1, `BadText` for a book ID or a locator that breaks the text rule.
    pub fn new(
        book: &str,
        progress: u64,
        page: Option<u64>,
        locator: Option<&str>,
        reading: bool,
    ) -> Result<Self, CodingError> {
        if progress > MAXIMUM_PROGRESS || page.is_some_and(|p| p > MAXIMUM_INTEGER) {
            return Err(CodingError::OutOfRange);
        }
        if !valid_text(book) || locator.is_some_and(|l| !valid_text(l)) {
            return Err(CodingError::BadText);
        }
        Ok(Self {
            book: book.to_owned(),
            locator: locator.map(str::to_owned),
            page,
            progress,
            reading,
        })
    }
    /// The book's ID in `reading.books`.
    pub fn book(&self) -> &str {
        &self.book
    }
    /// The application's own locator (an EPUB CFI, a PDF page and offset), if it has one.
    pub fn locator(&self) -> Option<&str> {
        self.locator.as_deref()
    }
    /// The page, if the application has pages.
    pub fn page(&self) -> Option<u64> {
        self.page
    }
    /// The fraction of the book read, in millionths (0 … 1,000,000).
    pub fn progress(&self) -> u64 {
        self.progress
    }
    /// Whether the publisher was reading here (`false`: a stopped place).
    pub fn reading(&self) -> bool {
        self.reading
    }
    /// The same anchor with `reading` set.
    pub fn with_reading(&self, reading: bool) -> Self {
        Self {
            reading,
            ..self.clone()
        }
    }
    /// Whether two anchors name the same place (everything but `reading`).
    pub fn same_place(&self, other: &Anchor) -> bool {
        self.book == other.book
            && self.locator == other.locator
            && self.page == other.page
            && self.progress == other.progress
    }

    /// The canonical text (0.5 §2.1).
    pub fn text(&self) -> String {
        let mut s = String::with_capacity(
            80 + self.book.len() + self.locator.as_ref().map_or(0, String::len),
        );
        s.push_str("{\"book\":");
        json::quoted(&self.book, &mut s);
        s.push_str(",\"locator\":");
        match &self.locator {
            Some(l) => json::quoted(l, &mut s),
            None => s.push_str("null"),
        }
        s.push_str(",\"page\":");
        match self.page {
            Some(p) => s.push_str(&p.to_string()),
            None => s.push_str("null"),
        }
        s.push_str(",\"progress\":");
        s.push_str(&self.progress.to_string());
        s.push_str(",\"reading\":");
        s.push_str(if self.reading { "true" } else { "false" });
        s.push('}');
        s
    }
    /// The canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        self.text().into_bytes()
    }

    /// Read an anchor from exactly its canonical bytes; anything else is the first failing check.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodingError> {
        let object = strict_object(bytes, &ANCHOR_FIELDS)?;
        let get = |k: &str| object.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        // Types, in canonical order. `null` is a type only `locator` and `page` have.
        for k in ANCHOR_FIELDS {
            let ok = match (k, get(k)) {
                ("book", Some(Value::String(_))) => true,
                ("locator", Some(Value::String(_) | Value::Null)) => true,
                ("page", Some(Value::Null)) => true,
                ("page" | "progress", Some(Value::Number(t))) => json::is_integer_token(t),
                ("reading", Some(Value::Bool(_))) => true,
                _ => false,
            };
            if !ok {
                return Err(CodingError::WrongType);
            }
        }
        // Ranges.
        let page = match get("page") {
            Some(Value::Number(t)) => Some(json::small_integer(t).ok_or(CodingError::OutOfRange)?),
            _ => None,
        };
        let progress = match get("progress") {
            Some(Value::Number(t)) => json::small_integer(t)
                .filter(|p| *p <= MAXIMUM_PROGRESS)
                .ok_or(CodingError::OutOfRange)?,
            _ => return Err(CodingError::WrongType),
        };
        // Text.
        let book = match get("book") {
            Some(Value::String(s)) if valid_text(s) => s.clone(),
            Some(Value::String(_)) => return Err(CodingError::BadText),
            _ => return Err(CodingError::WrongType),
        };
        let locator = match get("locator") {
            Some(Value::String(s)) if valid_text(s) => Some(s.clone()),
            Some(Value::String(_)) => return Err(CodingError::BadText),
            _ => None,
        };
        let reading = matches!(get("reading"), Some(Value::Bool(true)));
        let anchor = Anchor::new(&book, progress, page, locator.as_deref(), reading)?;
        if anchor.encode() != bytes {
            return Err(CodingError::NotCanonical);
        }
        Ok(anchor)
    }

    // --- The durable record -------------------------------------------------------------------

    /// The `fraction` of a `position` record for this place: `progress / 1,000,000` in binary64.
    pub fn fraction(&self) -> f64 {
        self.progress as f64 / MAXIMUM_PROGRESS as f64
    }
    /// The progress of a record's `fraction`: `round(fraction × 1,000,000)`, half away from
    /// zero, within 0 … 1,000,000. A fraction that is not a finite number counts as 0.
    pub fn progress_of(fraction: f64) -> u64 {
        if !fraction.is_finite() || fraction <= 0.0 {
            return 0;
        }
        let scaled = (fraction * MAXIMUM_PROGRESS as f64).round();
        if scaled >= MAXIMUM_PROGRESS as f64 {
            MAXIMUM_PROGRESS
        } else {
            scaled as u64
        }
    }
    /// The fields of the `position` operation that records this place (the caller adds the
    /// book's `id`): `fraction`, `page`, and the place itself as one extension property, so that
    /// a reader can tell whether the locator belongs to the fraction beside it.
    pub fn position_fields(&self) -> serde_json::Value {
        serde_json::json!({
            "fraction": self.fraction(),
            "page": self.page,
            PLACE_EXTENSION: {
                "locator": self.locator,
                "page": self.page,
                "progress": self.progress,
            },
        })
    }
    /// An anchor seeded from a book's record: its `fraction` and `page`, and the place extension
    /// (`extensions.readingNow` of `book(id)`) when the record has one. The locator is kept only
    /// when the extension's `progress` and `page` are the record's own: the reducer can leave a
    /// newer fraction beside an older extension, and a locator that may belong to another place
    /// is dropped.
    pub fn from_record(
        book: &str,
        fraction: f64,
        page: Option<u64>,
        place: Option<&serde_json::Value>,
        reading: bool,
    ) -> Result<Self, CodingError> {
        let progress = Self::progress_of(fraction);
        let locator = place.and_then(|p| {
            let same_progress = p.get("progress").and_then(serde_json::Value::as_u64) == Some(progress);
            let same_page = match p.get("page") {
                Some(serde_json::Value::Null) => page.is_none(),
                Some(v) => v.as_u64().is_some() && v.as_u64() == page,
                None => false,
            };
            let locator = p.get("locator").and_then(serde_json::Value::as_str);
            locator.filter(|l| same_progress && same_page && valid_text(l))
        });
        Anchor::new(book, progress, page, locator, reading)
    }
}

/// A member's presence in the cell: `{"label":…,"reading":…}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Presence {
    label: String,
    reading: bool,
}
impl Presence {
    /// A presence value: `BadText` for a label that breaks the text rule.
    pub fn new(label: &str, reading: bool) -> Result<Self, CodingError> {
        if !valid_text(label) {
            return Err(CodingError::BadText);
        }
        Ok(Self {
            label: label.to_owned(),
            reading,
        })
    }
    /// The member's label.
    pub fn label(&self) -> &str {
        &self.label
    }
    /// Whether the member reads as holder.
    pub fn reading(&self) -> bool {
        self.reading
    }
    /// The canonical text.
    pub fn text(&self) -> String {
        let mut s = String::from("{\"label\":");
        json::quoted(&self.label, &mut s);
        s.push_str(",\"reading\":");
        s.push_str(if self.reading { "true" } else { "false" });
        s.push('}');
        s
    }
    /// The canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        self.text().into_bytes()
    }
    /// Read a presence value from exactly its canonical bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodingError> {
        let object = strict_object(bytes, &PRESENCE_FIELDS)?;
        let get = |k: &str| object.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        let (label, reading) = match (get("label"), get("reading")) {
            (Some(Value::String(l)), Some(Value::Bool(r))) => (l.clone(), *r),
            _ => return Err(CodingError::WrongType),
        };
        let p = Presence::new(&label, reading)?;
        if p.encode() != bytes {
            return Err(CodingError::NotCanonical);
        }
        Ok(p)
    }
}

/// The members of one flat object after the size, syntax, duplicate, object and field-set
/// checks, in that order.
fn strict_object(bytes: &[u8], fields: &[&str]) -> Result<Vec<(String, Value)>, CodingError> {
    if bytes.len() > MAXIMUM_BYTES {
        return Err(CodingError::TooLarge);
    }
    let value = json::parse(bytes).map_err(|f| match f {
        json::Failure::Syntax => CodingError::Syntax,
        json::Failure::Duplicate => CodingError::DuplicateField,
    })?;
    let Value::Object(members) = value else {
        return Err(CodingError::NotObject);
    };
    if members.iter().any(|(k, _)| !fields.contains(&k.as_str())) {
        return Err(CodingError::UnknownField);
    }
    if fields.iter().any(|f| !members.iter().any(|(k, _)| k == f)) {
        return Err(CodingError::MissingField);
    }
    Ok(members)
}
