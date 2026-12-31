//! The account's optional display-name record. These values are presentation data.

use super::{encoding::is_lower_hex, malformed, Result};
use serde_json::{json, Value};
use unicode_normalization::{is_nfkc, UnicodeNormalization};

/// The names namespace in the shared kinds catalog.
pub const NAMESPACE: &str = "library.names";
/// The kind and singleton record ID.
pub const RECORD: &str = "names";
/// The maximum length of a display name in UTF-8 bytes.
pub const MAX_NAME_BYTES: usize = 96;

/// The ordinary kinds query that reads the singleton.
pub fn record_args() -> Value {
    json!({"kind": RECORD, "id": RECORD})
}

fn valid_id(id: &str) -> bool {
    is_lower_hex(id, 32) || is_lower_hex(id, 64)
}

/// Whether every text in `value` is one plain line, names of fields included.
pub fn is_plain(value: &Value) -> bool {
    let line = |s: &str| !s.chars().any(restyles);
    match value {
        Value::String(s) => line(s),
        Value::Array(items) => items.iter().all(is_plain),
        Value::Object(fields) => fields.iter().all(|(name, v)| line(name) && is_plain(v)),
        _ => true,
    }
}

/// Whether a character takes no room and shows nothing, so that two texts can read alike.
pub fn invisible(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}' |
        '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' |
        '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' |
        '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' |
        '\u{fff0}'..='\u{fff8}' | '\u{1bca0}'..='\u{1bca3}' |
        '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// What a label may not hold where it is shown beside what its device asks for: a line break, a terminal control or a
/// turn of the writing direction could hide or restyle the words around it.
pub fn restyles(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// A label as words show it: each such character is a space. The library keeps the label as it was signed.
pub fn shown(label: &str) -> String {
    label.chars().map(|c| if restyles(c) { ' ' } else { c }).collect()
}

/// A label as it reads: without what doesn't show, without differences of case, width or accents' encoding, and with single spaces.
fn reads(label: &str) -> String {
    let fold = |c: char| c.to_uppercase().flat_map(char::to_lowercase);
    let text: String = label.nfkc().filter(|c| !invisible(*c)).flat_map(fold).nfkc().collect();
    text.split(|c: char| c.is_whitespace() || c.is_control() || c == '\u{2800}').filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

/// Whether a person would take two labels for the same one, for a rule that must hold when someone chose a label to look
/// like another's. Labels that match exactly are still what says which key or device is meant.
pub fn read_alike(a: &str, b: &str) -> bool {
    a == b || reads(a) == reads(b)
}

/// Whether a text shows nothing.
pub(crate) fn is_blank(text: &str) -> bool {
    text.chars().all(|c| c.is_whitespace() || invisible(c) || c == '\u{2800}')
}

/// A double quote other than the straight one, or a sign drawn like it.
fn doubles(c: char) -> bool {
    matches!(c, '\u{201c}'..='\u{201f}' | '\u{2033}' | '\u{275d}'..='\u{275e}' | '\u{301d}'..='\u{301f}' | '\u{ff02}')
}

/// A name someone else chose, for a sentence that quotes it: one line of at most 60 characters, or
/// `(no name)` for one that shows nothing. The sentence puts it between double curly quotes
/// (“ ”) and no others: those, and signs drawn like them, are made straight in the name, so that it can't seem to end
/// where it doesn't.
pub fn shown_name(name: &str) -> String {
    let words = shown(name).split_whitespace().collect::<Vec<_>>().join(" ");
    let words: String =
        words.chars().map(|c| if doubles(c) { '"' } else { c }).collect();
    if is_blank(&words) {
        return "(no name)".into();
    }
    if words.chars().count() <= 60 {
        return words;
    }
    words.chars().take(59).chain(['…']).collect()
}

/// Refuse a name that people are shown and that a 1.0 library is to hold for good: 1 to `most` bytes on one plain line,
/// with something in it to see.
pub(crate) fn check_shown(name: &str, most: usize) -> Result<()> {
    if name.is_empty() || name.len() > most || is_blank(name) {
        return Err(malformed(format!("a name shows something and takes at most {most} bytes")));
    }
    check_label(name)
}

/// Refuse a new label that [`shown`] would change. Only for what is being let in: a library that already holds one
/// still opens.
pub fn check_label(label: &str) -> Result<()> {
    if label.chars().any(restyles) {
        return Err(malformed("a name can't hold line breaks, terminal controls or marks that turn the writing direction"));
    }
    Ok(())
}

/// Normalize input to NFC and reject blank, oversized, control, invisible and compatibility text.
pub fn normalize(name: &str) -> Result<String> {
    if name.len() > MAX_NAME_BYTES * 4
        || name.trim().is_empty()
        || name.chars().any(|c| c.is_control() || invisible(c))
    {
        return Err(malformed(
            "use a visible display name of 1 to 96 UTF-8 bytes",
        ));
    }
    let normalized: String = name.nfc().collect();
    if normalized.len() > MAX_NAME_BYTES || !is_nfkc(&normalized) {
        return Err(malformed(
            "use a display name of 1 to 96 UTF-8 bytes without compatibility characters",
        ));
    }
    Ok(normalized)
}

pub(crate) fn normalize_payload(payload: &mut Value) -> Result<()> {
    if payload["id"] != RECORD {
        return Err(malformed("library.names uses only the names record ID"));
    }
    let labels = payload["labels"]
        .as_object_mut()
        .ok_or_else(|| malformed("names: labels must be an object"))?;
    for (id, name) in labels {
        if !valid_id(id) {
            return Err(malformed(
                "names: use the full account, controller or member ID",
            ));
        }
        let text = name
            .as_str()
            .ok_or_else(|| malformed("names: labels must be strings"))?;
        *name = Value::String(normalize(text)?);
    }
    Ok(())
}

/// Read a validated label from the value of the verified singleton. Unknown or invalid labels
/// use the short ID; a label never identifies an account, controller or member.
pub fn label(record: &Value, id: &str) -> String {
    verified_label(record, id).unwrap_or_else(|| id.chars().take(8).collect())
}

pub(crate) fn verified_label(record: &Value, id: &str) -> Option<String> {
    let text = valid_id(id)
        .then(|| record["value"]["labels"][id].as_str())
        .flatten()?;
    normalize(text).ok().filter(|normalized| normalized == text)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_label_is_shown_without_what_could_hide_the_words_beside_it() {
        assert_eq!(super::shown("Ada\u{2019}s iPhone \u{1f4f1}\u{fe0f}"), "Ada\u{2019}s iPhone \u{1f4f1}\u{fe0f}");
        let quoted = super::shown_name("Phone\u{201d} must show\nK7QF\u{202e}, Ada\u{2019}s");
        assert_eq!(quoted, "Phone\" must show K7QF , Ada\u{2019}s");
        assert_eq!(super::shown_name(&"x".repeat(200)).chars().count(), 60);
        assert_eq!(super::shown_name("a\u{2033}b\u{275e}c\u{ff02}d"), "a\"b\"c\"d");
        for nothing in ["", " \n", "\u{200b}", "\u{2060}\u{2800}", "\u{e0041}\u{e007f}", "\u{202e}"] {
            assert_eq!(super::shown_name(nothing), "(no name)", "{nothing:?}");
        }
        assert_eq!(super::shown("Phone\u{1b}[2K\r\nreads: nothing\u{202e}"), "Phone [2K  reads: nothing ");
        assert!(super::check_label("Ada\u{2019}s iPhone \u{1f4f1}\u{fe0f}").is_ok());
        assert!(super::check_label("Phone\nreads: nothing").is_err());
    }

    #[test]
    fn labels_that_differ_only_where_nobody_looks_read_alike() {
        for same in ["phone", "PHONE", "Pho\u{200b}ne", " Phone\u{a0}", "\u{ff30}hone", "Phone\u{fe0f}\u{e0041}"] {
            assert!(super::read_alike("Phone", same), "{same:?}");
        }
        assert!(super::read_alike("Rene\u{301}\u{2019}s  iPad", "Ren\u{e9}\u{2019}s iPad"));
        assert!(super::read_alike("Stra\u{df}e", "STRASSE"));
        assert!(!super::read_alike("Phone", "Phone 2"));
        assert!(!super::read_alike("iPhone", "iPad"));
    }

    #[test]
    fn names_normalize_and_reject_invisible_or_oversized_input() {
        assert_eq!(normalize("Jose\u{301}").unwrap(), "José");
        assert_eq!(normalize("美香").unwrap(), "美香");
        for invalid in [
            " ",
            "Mike\n",
            "M\u{202e}ike",
            "\u{200d}",
            "Ｍike",
            &"é".repeat(49),
        ] {
            assert!(normalize(invalid).is_err(), "{invalid:?}");
        }
    }
}
