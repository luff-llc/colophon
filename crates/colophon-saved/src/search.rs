//! `items` with `query.search`, `query.source` or `query.availability`: a scan of the shelf the rest of the
//! query names, in its order, over each item's details and its saved text on this device.
//!
//! A page stops at its `limit`, once it has read [`SCAN_BYTES`] of saved text or would read more, or after
//! [`SCAN_ITEMS`] items, and `next` goes on from there, so paging through every match reads each article once
//! whatever the library's size. A page can have no match and still have a `next`.
use crate::host::{answered, copy, decoded, encoded, manifest, refused, Article, NoText, NAMESPACE};
use crate::strv;
use colophon_core::model::Outcome;
use colophon_core::v05::engine::{Engine, RecordSource};
use colophon_core::v05::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use unicode_normalization::char::{compose, decompose_compatible};

/// Saved text one page reads at most: as much as the largest one article's text may be.
const SCAN_BYTES: u64 = 16 * 1024 * 1024;
/// Items one page looks at, at most.
const SCAN_ITEMS: u32 = 2_000;
/// Words one search may have.
const MAX_WORDS: usize = 32;
/// Characters of the page a snippet shows around the match.
const SNIPPET: usize = 240;

/// Whether the query needs the host: the fold holds no text to search.
pub(crate) fn asked(query: &Value) -> bool {
    !strv(query, "search").is_empty() || !strv(query, "source").is_empty() || query["availability"] == "savedText"
}

/// Where a scan goes on, and what it has seen so far.
#[derive(Serialize, Deserialize, Default)]
struct Scan {
    revision: String,
    binding: String,
    at: u64,
    found: u64,
    text: u64,
    away: u64,
    unreadable: u64,
}

/// What one page may still look at.
struct Budget {
    /// Below zero once copies turned out larger than they were said to be.
    bytes: i64,
    items: u32,
}

impl Budget {
    fn page() -> Self {
        Self { bytes: i64::try_from(SCAN_BYTES).unwrap_or(i64::MAX), items: SCAN_ITEMS }
    }

    /// Whether one more item fits, with `size` bytes of text to read. The first item of a page always does, so
    /// every page goes on.
    fn takes(&mut self, size: u64) -> bool {
        let size = i64::try_from(size).unwrap_or(i64::MAX);
        if self.items < SCAN_ITEMS && (self.items == 0 || size > self.bytes) {
            return false;
        }
        self.items -= 1;
        self.bytes = self.bytes.saturating_sub(size);
        true
    }

    /// `bytes` of text were read where `size` was expected: a record's word for its size is its writer's, so what was
    /// read beyond it counts too.
    fn read(&mut self, size: u64, bytes: usize) {
        let more = (bytes as u64).saturating_sub(size);
        self.bytes = self.bytes.saturating_sub(i64::try_from(more).unwrap_or(i64::MAX));
    }
}

/// How much was read to get `bytes`. A copy that turned out damaged was read as well, and how large it is isn't known: it
/// counts as a whole page's worth.
fn looked_at(source: Option<&Value>, bytes: &std::result::Result<Vec<u8>, NoText>) -> usize {
    match bytes {
        Ok(bytes) => bytes.len(),
        Err(NoText::Unreadable) if source.is_some_and(|m| m["metadata"]["digest"].is_string()) => {
            usize::try_from(SCAN_BYTES).unwrap_or(usize::MAX)
        }
        Err(_) => 0,
    }
}

pub(crate) fn items<S: RecordSource>(engine: &Engine<S>, args: &Value) -> Result<Outcome<Value>> {
    let query = &args["query"];
    let words = words(strv(query, "search"));
    if words.is_empty() && !strv(query, "search").is_empty() {
        return Ok(refused("The search has no word in it"));
    }
    if words.len() > MAX_WORDS {
        return Ok(refused("A search takes at most 32 words"));
    }
    let site = fold(strv(query, "source"));
    let need_text = query["availability"] == "savedText";
    // The fold answers the rest of the query, and keeps its order.
    let mut rest = query.clone();
    if let Some(rest) = rest.as_object_mut() {
        for key in ["search", "source", "availability"] {
            rest.remove(key);
        }
    }
    let binding = crate::hash(query.to_string().as_bytes());
    let mut scan = Scan { binding: binding.clone(), at: args["offset"].as_u64().unwrap_or(0), ..Default::default() };
    if let Some(cursor) = args["cursor"].as_str() {
        scan = match decoded(cursor) {
            Some(scan) => scan,
            None => return Ok(refused("Unknown cursor")),
        };
    }
    let limit = args["limit"].as_u64().unwrap_or(50) as usize;
    let mut rows = Vec::new();
    let mut budget = Budget::page();
    let more = 'scan: loop {
        let page = answered!(engine.query(NAMESPACE, "items", json!({"query": rest, "limit": 100, "offset": scan.at}))?);
        if scan.revision.is_empty() {
            scan.revision = strv(&page, "revision").into();
        }
        if page["revision"] != scan.revision || scan.binding != binding {
            return Ok(Outcome::success(json!({"revision": page["revision"], "value": {"outcome": "staleCursor"}})));
        }
        let page = &page["value"];
        for row in page["rows"].as_array().into_iter().flatten() {
            if rows.len() == limit {
                break 'scan true;
            }
            let detail = answered!(engine.query(NAMESPACE, "item", json!({"id": row["id"], "includeDeleted": true}))?);
            let detail = &detail["value"];
            let source = match detail["selectedSource"].as_str() {
                None => None,
                Some(source) => Some(answered!(manifest(engine, strv(row, "id"), source)?)),
            };
            // A copy that doesn't say its size may be as large as any.
            let size = source.as_ref().map_or(0, |m| m["metadata"]["size"].as_u64().unwrap_or(SCAN_BYTES));
            if !budget.takes(size) {
                break 'scan true;
            }
            scan.at += 1;
            let bytes = match &source {
                None => Err(NoText::NotSaved),
                Some(source) => copy(engine, source)?,
            };
            budget.read(size, looked_at(source.as_ref(), &bytes));
            let article = bytes.as_ref().map_err(|why| *why).and_then(|b| Article::read(b).ok_or(NoText::Unreadable));
            match &article {
                Ok(_) => scan.text += 1,
                Err(NoText::NotSaved) => {}
                Err(NoText::NotHere) => scan.away += 1,
                Err(NoText::Pdf | NoText::Unreadable) => scan.unreadable += 1,
            }
            let article = article.ok();
            if need_text && article.is_none() {
                continue;
            }
            if !site.is_empty() && !sites(&detail["item"], article.as_ref()).iter().any(|s| fold(s).contains(&site)) {
                continue;
            }
            let mut row = row.clone();
            if !words.is_empty() {
                match found(&words, &detail["item"], article.as_ref()) {
                    Some(at) => row["match"] = at,
                    None => continue,
                }
            }
            scan.found += 1;
            rows.push(row);
        }
        if page["next"].is_null() {
            break false;
        }
    };
    let searched = json!({"items": scan.at, "withText": scan.text, "textNotOnThisDevice": scan.away,
        "textUnreadable": scan.unreadable});
    let next = more.then(|| encoded(&scan));
    Ok(Outcome::success(json!({"revision": scan.revision, "value": {
        "rows": rows, "total": scan.found, "next": next, "searched": searched}})))
}

/// The site's name as the page gives it, and the host of the address it was saved from.
fn sites<'a>(item: &'a Value, article: Option<&'a Article<'_>>) -> Vec<&'a str> {
    let host = strv(item, "url").split('/').nth(2);
    article.and_then(|a| a.metadata.site_name.as_deref()).into_iter().chain(host).collect()
}

/// Where every word was found, or none when one is nowhere: the fields, and the passage that has the most of
/// them with a snippet of it.
fn found(words: &[Word], item: &Value, article: Option<&Article<'_>>) -> Option<Value> {
    let mut seen = vec![false; words.len()];
    let mut fields = Vec::new();
    let mut look = |name: &str, texts: Vec<&str>| {
        let mut any = false;
        for text in texts {
            let text = fold(text);
            for (word, seen) in words.iter().zip(&mut seen) {
                if word.find(&text).is_some() {
                    (*seen, any) = (true, true);
                }
            }
        }
        if any {
            fields.push(json!(name));
        }
    };
    let about = article.map(|a| &a.metadata);
    look("title", [strv(item, "title")].into_iter().chain(about.map(|a| a.title.as_ref())).collect());
    look("author", [strv(item, "creator")].into_iter().chain(about.and_then(|a| a.author.as_deref())).collect());
    look("address", [strv(item, "url")].into_iter().chain(article.map(|a| a.address.as_ref())).collect());
    look("site", sites(item, article));
    look("tags", item["tags"].as_array().into_iter().flatten().filter_map(Value::as_str).collect());
    let mut best: Option<(usize, usize, usize)> = None;
    let mut folded = String::new();
    for (index, passage) in article.map_or(&[][..], |a| &a.body.passages).iter().enumerate() {
        folded.clear();
        fold_into(&passage.text, &mut folded, |_, _| {});
        let mut here = 0;
        let mut first = usize::MAX;
        for (word, seen) in words.iter().zip(&mut seen) {
            if let Some(at) = word.find(&folded) {
                *seen = true;
                here += 1;
                first = first.min(at);
            }
        }
        if here > best.map_or(0, |(most, ..)| most) {
            best = Some((here, index, first));
        }
    }
    if seen.contains(&false) {
        return None;
    }
    let mut at = json!({"in": fields});
    if let (Some((_, index, first)), Some(article)) = (best, article) {
        let passage = &article.body.passages[index];
        fields.push(json!("text"));
        at = json!({"in": fields, "passage": passage.id, "snippet": snippet(&passage.text, first)});
    }
    Some(at)
}

/// The passage around a match at byte `at` of its folded text.
fn snippet(text: &str, at: usize) -> String {
    let mut folded = String::new();
    let mut origin = 0;
    fold_into(text, &mut folded, |byte, written| {
        if written <= at {
            origin = byte;
        }
    });
    let before = text[..origin].char_indices().rev().take(SNIPPET / 3).last().map_or(origin, |(i, _)| i);
    let shown = &text[before..];
    let end = shown.char_indices().nth(SNIPPET).map_or(shown.len(), |(i, _)| i);
    let (lead, tail) = (if before > 0 { "…" } else { "" }, if end < shown.len() { "…" } else { "" });
    format!("{lead}{}{tail}", &shown[..end])
}

/// One word of a search, folded.
struct Word {
    text: String,
    /// The word must start where a word of the text does. Scripts written without spaces match anywhere.
    at_start: bool,
}

impl Word {
    fn find(&self, folded: &str) -> Option<usize> {
        if !self.at_start {
            return folded.find(&self.text);
        }
        folded
            .match_indices(&self.text)
            .map(|(at, _)| at)
            .find(|at| folded[..*at].chars().next_back().is_none_or(|c| !c.is_alphanumeric() || unspaced(c)))
    }
}

fn words(search: &str) -> Vec<Word> {
    let folded = fold(search);
    let mut words: Vec<Word> = Vec::new();
    let quotes = |c: char| matches!(c, '"' | '\'' | '“' | '”' | '‘' | '’' | '«' | '»' | '「' | '」' | ',' | ';' | '、');
    for text in folded.split_whitespace().map(|w| w.trim_matches(quotes)) {
        if text.chars().any(char::is_alphanumeric) && !words.iter().any(|w| w.text == text) {
            let at_start = text.starts_with(|c: char| c.is_alphanumeric() && !unspaced(c));
            words.push(Word { text: text.into(), at_start });
        }
    }
    words
}

/// Letters of scripts whose words run together or take endings without a space: Chinese, Japanese, Korean,
/// Thai, Lao, Khmer and Burmese.
fn unspaced(c: char) -> bool {
    matches!(c as u32, 0x0E00..=0x0EFF | 0x1000..=0x109F | 0x1100..=0x11FF | 0x1780..=0x17FF | 0x3005..=0x3007
        | 0x3040..=0x30FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xAC00..=0xD7AF | 0xF900..=0xFAFF | 0x20000..=0x3FFFF)
}

/// Marks that a search without them still finds: Latin, Greek and Cyrillic accents, Hebrew points, Arabic
/// vowels. Not the marks other scripts spell with.
fn accent(c: char) -> bool {
    matches!(c as u32, 0x0300..=0x036F | 0x0591..=0x05C7 | 0x064B..=0x065F | 0x0670 | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF)
}

fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    fold_into(text, &mut out, |_, _| {});
    out
}

/// Append `text` in lower case, without accents and with compatibility forms (full width, ligatures) made
/// plain. `each` hears every character's byte in `text` and the length of `out` before it.
fn fold_into(text: &str, out: &mut String, mut each: impl FnMut(usize, usize)) {
    for (at, c) in text.char_indices() {
        each(at, out.len());
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
            continue;
        }
        // Whole as they are: taken apart, one syllable or kana would match another.
        if matches!(c as u32, 0x3040..=0x3098 | 0x309B..=0x30FF | 0x4E00..=0x9FFF | 0xAC00..=0xD7AF) {
            out.push(c);
            continue;
        }
        decompose_compatible(c, |c| match c {
            // Kana voicing marks written apart join the kana before them.
            '\u{3099}' | '\u{309A}' => {
                if let Some(joined) = out.chars().next_back().and_then(|last| compose(last, c)) {
                    out.pop();
                    out.push(joined);
                }
            }
            'ß' => out.push_str("ss"),
            'ø' | 'Ø' => out.push('o'),
            'ł' | 'Ł' => out.push('l'),
            'đ' | 'Đ' => out.push('d'),
            'æ' | 'Æ' => out.push_str("ae"),
            'œ' | 'Œ' => out.push_str("oe"),
            c if accent(c) => {}
            c => out.extend(c.to_lowercase().filter(|c| !accent(*c))),
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hit(search: &str, text: &str) -> bool {
        let folded = fold(text);
        let words = words(search);
        !words.is_empty() && words.iter().all(|w| w.find(&folded).is_some())
    }

    #[test]
    fn a_page_looks_at_so_much_and_always_goes_on() {
        let mut page = Budget::page();
        assert!(page.takes(SCAN_BYTES - 10) && page.takes(10) && page.takes(0));
        assert!(!page.takes(1));
        // One larger than a page's worth is still read, alone.
        let mut page = Budget::page();
        assert!(page.takes(SCAN_BYTES + 1));
        assert!(!page.takes(1));
        let mut page = Budget::page();
        assert_eq!((0..SCAN_ITEMS + 5).filter(|_| page.takes(0)).count(), SCAN_ITEMS as usize);
        // What is read counts, whatever its record says.
        let mut page = Budget::page();
        let half = SCAN_BYTES as usize / 2 + 1;
        for _ in 0..2 {
            assert!(page.takes(1));
            page.read(1, half);
        }
        assert!(!page.takes(0) && !page.takes(1));
        // So does a damaged copy, which may be as large as any; one that names no copy was not read.
        let (named, bare) = (json!({"metadata": {"digest": "d", "size": 1}}), json!({"metadata": null}));
        for (source, more) in [(&named, false), (&bare, true)] {
            let mut page = Budget::page();
            assert!(page.takes(1));
            page.read(1, looked_at(Some(source), &Err(NoText::Unreadable)));
            assert_eq!(page.takes(1), more);
        }
    }

    #[test]
    fn words_match_whatever_the_case_accents_and_width() {
        for (search, text) in [
            ("cafe", "Un Café à Paris"),
            ("CAFÉ", "cafe\u{301} society"),
            ("strasse", "Straße 9"),
            ("tide pool", "Pools left by the TIDE"),
            ("iphone", "新しいiPhoneの話"),
            ("iphone", "IPHONE"),
            ("猫头鹰", "城市里的猫头鹰"),
            ("ガイド", "旅行ガイドブック"),
            ("ガイド", "旅行カ\u{3099}イト\u{3099}"),
            ("도서관", "국립도서관에서"),
            ("\"tide,\"", "tide-pools"),
            ("c++", "Modern C++ notes"),
        ] {
            assert!(hit(search, text), "{search} in {text}");
        }
    }

    #[test]
    fn a_word_starts_where_a_word_does_and_every_word_is_needed() {
        for (search, text) in [
            ("art", "The party started"),
            ("ai", "She said so"),
            ("tide moon", "tide pools"),
            ("カイト", "ガイドブック"),
            ("가", "각자"),
            (",;", "a, b; c"),
        ] {
            assert!(!hit(search, text), "{search} in {text}");
        }
    }

    #[test]
    fn a_snippet_shows_the_page_as_written_around_the_match() {
        let text = format!("{}Le Café ferme tôt.{}", "é ".repeat(200), " x".repeat(200));
        let at = words("cafe")[0].find(&fold(&text)).unwrap();
        let shown = snippet(&text, at);
        assert!(shown.starts_with('…') && shown.ends_with('…'));
        assert!(shown.contains("Le Café ferme tôt."));
        assert_eq!(shown.chars().count(), SNIPPET + 2);
        assert_eq!(snippet("猫头鹰", 0), "猫头鹰");
    }
}
