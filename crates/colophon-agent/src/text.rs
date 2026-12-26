//! What a text on a card, a control or a step may hold, whoever wrote it, and the limits, which are read from
//! `cards.json`.

use serde_json::{Map, Value};
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

/// The most of an ID, in bytes, as in a library.
const MAX_ID: usize = 256;

/// `cards.json`: the kinds of card, what an agent may say in each, and the limits.
pub fn cards() -> &'static Value {
    static TABLE: OnceLock<Value> = OnceLock::new();
    TABLE.get_or_init(|| serde_json::from_str(include_str!("../cards.json")).unwrap_or_default())
}

/// A limit of the table. One that isn't there lets nothing through.
pub(crate) fn limit(name: &str) -> usize {
    cards()["limits"][name].as_u64().and_then(|n| n.try_into().ok()).unwrap_or(0)
}

/// Characters that show nothing, or turn or hide what stands beside them. U+200D stays: emoji are joined with it. So does
/// U+200C inside a word of a script that is spelled with it ([`plain`]).
fn hidden(c: char) -> bool {
    static ALL: OnceLock<Vec<(u32, u32)>> = OnceLock::new();
    among(c, ALL.get_or_init(|| ranges("hidden")))
}

/// The characters of a list in the table, such as `202A-202E`.
fn ranges(name: &str) -> Vec<(u32, u32)> {
    let list = cards()["characters"][name].as_array().into_iter().flatten().filter_map(Value::as_str);
    // An entry that can't be read lets nothing through.
    list.map(|r| range(r).unwrap_or((0, u32::MAX))).collect()
}

fn range(entry: &str) -> Option<(u32, u32)> {
    let (from, to) = entry.split_once('-').unwrap_or((entry, entry));
    let one = |s: &str| char::from_u32(u32::from_str_radix(s, 16).ok()?).map(u32::from);
    let (from, to) = (one(from)?, one(to)?);
    (from <= to).then_some((from, to))
}

#[test]
fn every_entry_of_the_table_is_read() {
    for name in ["hidden", "blank"] {
        assert!(cards()["characters"][name].as_array().is_some_and(|l| !l.is_empty() && l.iter().all(|r| r.as_str().and_then(range).is_some())));
    }
    assert!(["", "20ZZ", "2060-", "206F-2060", "D800"].iter().all(|bad| range(bad).is_none()));
}

fn among(c: char, ranges: &[(u32, u32)]) -> bool {
    ranges.iter().any(|(from, to)| (*from..=*to).contains(&u32::from(c)))
}

/// Whether U+200C changes how a word with this letter looks: Arabic and its relatives, and the scripts of India.
fn joins(c: Option<&char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() && matches!(c, '\u{0600}'..='\u{077f}' | '\u{0860}'..='\u{08ff}' | '\u{0900}'..='\u{0dff}')
        || matches!(c, '\u{064b}'..='\u{0652}' | '\u{094d}' | '\u{09cd}' | '\u{0a4d}' | '\u{0acd}' | '\u{0b4d}' | '\u{0bcd}' | '\u{0c4d}' | '\u{0ccd}' | '\u{0d4d}' | '\u{0dca}'))
}

/// Whether a character by itself shows nothing.
pub(crate) fn blank(c: char) -> bool {
    static ALL: OnceLock<Vec<(u32, u32)>> = OnceLock::new();
    c.is_whitespace() || among(c, ALL.get_or_init(|| ranges("blank")))
}

/// Whether a text holds nothing that is a control or hidden. A line feed is a control where there is one line only.
fn plain(s: &str, lines: bool) -> Result<(), &'static str> {
    if s.chars().any(|c| (c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) && !(lines && c == '\n')) {
        return Err("control");
    }
    let all: Vec<char> = s.chars().collect();
    let spelled = |n: usize| all[n] == '\u{200c}' && n > 0 && joins(all.get(n - 1)) && joins(all.get(n + 1));
    if (0..all.len()).any(|n| hidden(all[n]) && !spelled(n)) {
        return Err("hidden");
    }
    Ok(())
}

/// Checks a text: at most `most` code points, on one line or on at most `lines`. Says what is wrong as `text` (it
/// is none), `control`, `hidden`, `empty`, `long` or `lines`, the first of these that holds.
pub(crate) fn check(text: &Value, most: usize, lines: Option<usize>) -> Result<(), &'static str> {
    let s = text.as_str().ok_or("text")?;
    plain(s, lines.is_some())?;
    if s.chars().all(blank) {
        return Err("empty");
    }
    if s.chars().count() > most {
        return Err("long");
    }
    if lines.is_some_and(|lines| s.split('\n').count() > lines) {
        return Err("lines");
    }
    Ok(())
}

/// Checks a text of one of the table's lengths: `line`, `short` or `long`, which alone may have several lines.
pub(crate) fn words(text: &Value, length: &str) -> Result<(), &'static str> {
    let lines = format!("{length}Lines");
    check(text, limit(length), cards()["limits"].get(&lines).map(|_| limit(&lines)))
}

/// Checks an ID, of a card or a record.
pub(crate) fn id(text: &Value) -> Result<(), &'static str> {
    check(text, MAX_ID, None)?;
    if text.as_str().is_some_and(|s| s.len() > MAX_ID) { Err("long") } else { Ok(()) }
}

/// Checks every text in a value, names of fields included: nothing hidden and no control but a line feed. How long
/// one may be, or that it is empty, is for the app's own kinds to say.
pub(crate) fn within(value: &Value) -> Result<(), &'static str> {
    match value {
        Value::String(s) => plain(s, true),
        Value::Array(list) => list.iter().try_for_each(within),
        Value::Object(map) => map.iter().try_for_each(|(k, v)| plain(k, false).and_then(|()| within(v))),
        _ => Ok(()),
    }
}

/// How a text looks when case, spaces and the width or style of its letters are passed over.
pub(crate) fn looks(s: &str) -> String {
    let same: String = s.nfkc().collect();
    same.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// How many bytes a value takes as JSON.
pub(crate) fn size(value: &Value) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |b| b.len())
}

/// A name someone gave that is not known, when it is harmless to repeat it.
pub(crate) fn tame(name: &str) -> Option<&str> {
    let fits = (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    fits.then_some(name)
}

/// The first name in an object that is not a `known` one.
pub(crate) fn unknown<'a>(map: &'a Map<String, Value>, known: &[&str]) -> Option<&'a str> {
    map.keys().map(String::as_str).find(|k| !known.contains(k))
}

/// An object of a document, with no field but the `known` ones.
pub(crate) fn closed<'a>(value: &'a Value, what: &str, known: &[&str]) -> Result<&'a Map<String, Value>, String> {
    let map = value.as_object().ok_or(format!("{what} is a JSON object"))?;
    match unknown(map, known) {
        Some(other) => Err(format!("{what} has a field that is not known{}", tame(other).map(|o| format!(": \"{o}\"")).unwrap_or_default())),
        None => Ok(map),
    }
}
