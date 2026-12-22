//! Book exports from other services, mapped onto the same `Fields` the Booklist reader uses.
//!
//! - **Goodreads** library export (CSV, desktop "Import and export"): `goodreads:<Book Id>`. The
//!   exclusive shelf becomes the plan, Date Read the finish, Owned Copies the holding, My Review
//!   a note on the book.
//! - **Amazon wish list**, as the page saved from a signed-in browser after scrolling to the end
//!   (Amazon offers no wish-list API outside the EU, and fetching a list by script breaks its
//!   terms, so the file is the person's own copy). `amazon:<ASIN>`, plan `wantToRead`.
//!   Items without a "by …" line (not books) are reported and left out.
//! - **Amazon cart**, saved the same way: the "Saved for Later" list and the cart's own items,
//!   with the same `amazon:<ASIN>` IDs, so a book saved from both pages is one book.
//!
//! Safari saves a page as a `.webarchive` (a binary property list). Its page bytes are stored
//! as they are, so the readers look for their markers in the file read as lossy UTF-8.
use super::{fold, map_book, Fields, Issue, Parsed, SourceNote};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

/// True when the CSV header is a Goodreads library export.
pub fn is_goodreads(header: &[String]) -> bool {
    let names: Vec<String> = header.iter().map(|h| fold(h)).collect();
    names.iter().any(|n| n == "book id") && names.iter().any(|n| n == "exclusive shelf")
}

/// `="0143127748"` (how Goodreads quotes ISBNs) to `0143127748`; anything not an ISBN is None.
pub fn isbn(raw: &str) -> Option<String> {
    let s: String = raw
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == 'X' || *c == 'x')
        .collect::<String>()
        .to_uppercase();
    valid_isbn(&s).then_some(s)
}

fn valid_isbn(s: &str) -> bool {
    let b = s.as_bytes();
    match b.len() {
        10 => {
            let mut sum = 0u32;
            for (i, c) in b.iter().enumerate() {
                let v = match c {
                    b'0'..=b'9' => u32::from(c - b'0'),
                    b'X' if i == 9 => 10,
                    _ => return false,
                };
                sum += v * (10 - i as u32);
            }
            sum % 11 == 0
        }
        13 => {
            if !b.iter().all(u8::is_ascii_digit) {
                return false;
            }
            let sum: u32 = b
                .iter()
                .enumerate()
                .map(|(i, c)| u32::from(c - b'0') * if i % 2 == 0 { 1 } else { 3 })
                .sum();
            sum % 10 == 0
        }
        _ => false,
    }
}

/// Read a Goodreads library export, its header already split off.
pub fn parse_goodreads(header: &[String], rows: &[Vec<String>]) -> Result<Parsed, String> {
    let names: Vec<String> = header.iter().map(|h| fold(h)).collect();
    let col = |name: &str| names.iter().position(|n| n == name);
    let mut out = Parsed {
        format: "goodreads-csv",
        rows: rows.len(),
        ..Parsed::default()
    };
    let mut seen = HashSet::new();
    for (i, r) in rows.iter().enumerate() {
        let row = i + 1;
        let get = |name: &str| {
            col(name)
                .and_then(|c| r.get(c))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let key = get("book id");
        if key.is_empty() {
            out.issues.push(Issue {
                row,
                id: None,
                field: "book id",
                value: String::new(),
                reason: "noSourceKey",
            });
            continue;
        }
        let id = format!("goodreads:{key}");
        if !seen.insert(id.clone()) {
            out.issues.push(Issue {
                row,
                id: Some(id),
                field: "book id",
                value: key,
                reason: "repeatedSourceKey",
            });
            continue;
        }
        let shelf = get("exclusive shelf");
        let status = match shelf.as_str() {
            "read" => "finished".to_string(),
            "currently-reading" => "reading".to_string(),
            "to-read" => "want to read".to_string(),
            other => other.replace('-', " "),
        };
        let copies: u32 = get("owned copies").parse().unwrap_or(0);
        let mut source = Map::new();
        for (c, name) in header.iter().enumerate() {
            let n = fold(name);
            if n != "title" && n != "author" && n != "my review" {
                let v = r.get(c).map(String::as_str).unwrap_or("");
                if !v.trim().is_empty() {
                    source.insert(name.trim().to_string(), json!(v));
                }
            }
        }
        source.insert("importSource".into(), json!("goodreads-csv"));
        let review = get("my review");
        let fields = Fields {
            row,
            id: id.clone(),
            title: get("title"),
            creator: get("author"),
            status,
            ownership: if copies > 0 {
                "owned".into()
            } else {
                String::new()
            },
            format: if copies > 0 {
                get("binding")
            } else {
                String::new()
            },
            started: String::new(),
            finished: get("date read"),
            isbn: isbn(&get("isbn13")).or_else(|| isbn(&get("isbn"))),
            source: Value::Object(source),
        };
        let added = out.books.len();
        map_book(fields, &mut out);
        if out.books.len() > added && !review.is_empty() {
            out.notes.push(SourceNote {
                row,
                id: format!("{id}:review"),
                book: id,
                text: review.replace("<br/>", "\n").replace("<br />", "\n"),
                quote: None,
                location: None,
                source: json!({"importSource": "goodreads-csv", "field": "My Review"}),
            });
        }
    }
    Ok(out)
}

/// True when the CSV header is a StoryGraph export.
pub fn is_storygraph(header: &[String]) -> bool {
    let names: Vec<String> = header.iter().map(|h| fold(h)).collect();
    names.iter().any(|n| n == "read status") && names.iter().any(|n| n == "isbn/uid")
}

/// Read a StoryGraph export (Title, Authors, ISBN/UID, Format, Read Status, Last Date Read,
/// Dates Read, Star Rating, Review, Owned?, ...). StoryGraph gives no book ID, so the ID is
/// `storygraph:<ISBN/UID>`, or the title and author when that is empty. "Dates Read" holds
/// `start-end` ranges: the last range gives the start and finish of the latest read.
pub fn parse_storygraph(header: &[String], rows: &[Vec<String>]) -> Result<Parsed, String> {
    let names: Vec<String> = header.iter().map(|h| fold(h)).collect();
    let col = |name: &str| names.iter().position(|n| n == name);
    let mut out = Parsed {
        format: "storygraph-csv",
        rows: rows.len(),
        ..Parsed::default()
    };
    let mut seen = HashSet::new();
    for (i, r) in rows.iter().enumerate() {
        let row = i + 1;
        let get = |name: &str| {
            col(name)
                .and_then(|c| r.get(c))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let title = get("title");
        let creator = get("authors");
        let uid = get("isbn/uid");
        let key = if uid.is_empty() {
            format!("{}|{}", title_key(&title), fold(&creator))
        } else {
            uid.clone()
        };
        let id = format!("storygraph:{key}");
        if title.is_empty() || !seen.insert(id.clone()) {
            out.issues.push(Issue {
                row,
                id: Some(id),
                field: "title",
                value: title,
                reason: if get("title").is_empty() {
                    "noTitle"
                } else {
                    "repeatedSourceKey"
                },
            });
            continue;
        }
        let status = match get("read status").as_str() {
            "read" => "finished".to_string(),
            "currently-reading" => "reading".to_string(),
            "to-read" => "want to read".to_string(),
            "did-not-finish" => "abandoned".to_string(),
            other => other.replace('-', " "),
        };
        let last_range = get("dates read");
        let last_range = last_range
            .rsplit(',')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let (started, ended) = match last_range.split_once('-') {
            Some((a, b)) if a.trim().len() >= 4 && b.trim().len() >= 4 => {
                (a.trim().to_string(), b.trim().to_string())
            }
            _ => (String::new(), String::new()),
        };
        let finished = if status == "finished" {
            Some(get("last date read"))
                .filter(|d| !d.is_empty())
                .unwrap_or(ended)
        } else {
            String::new()
        };
        let owned = matches!(fold(&get("owned?")).as_str(), "yes" | "true");
        let mut source = Map::new();
        for (c, name) in header.iter().enumerate() {
            let n = fold(name);
            if n != "title" && n != "authors" && n != "review" {
                let v = r.get(c).map(String::as_str).unwrap_or("");
                if !v.trim().is_empty() {
                    source.insert(name.trim().to_string(), json!(v));
                }
            }
        }
        source.insert("importSource".into(), json!("storygraph-csv"));
        let review = get("review");
        let added = out.books.len();
        map_book(
            Fields {
                row,
                id: id.clone(),
                title,
                creator,
                status: status.clone(),
                ownership: if owned { "owned".into() } else { String::new() },
                format: if owned {
                    match get("format").as_str() {
                        "digital" => "ebook".to_string(),
                        "audio" => "audiobook".to_string(),
                        "paperback" | "hardcover" => "print".to_string(),
                        other => other.to_string(),
                    }
                } else {
                    String::new()
                },
                started: if status == "finished" || status == "reading" {
                    started
                } else {
                    String::new()
                },
                finished,
                isbn: isbn(&uid),
                source: Value::Object(source),
            },
            &mut out,
        );
        if out.books.len() > added && !review.is_empty() {
            out.notes.push(SourceNote {
                row,
                id: format!("{id}:review"),
                book: id,
                text: review,
                quote: None,
                location: None,
                source: json!({"importSource": "storygraph-csv", "field": "Review"}),
            });
        }
    }
    Ok(out)
}

/// True when the text is a saved Amazon list page.
pub fn is_amazon_list(text: &str) -> bool {
    text.contains("id=\"itemName_") || text.contains("id='itemName_")
}

/// The saved page, item by item: `itemName_<id>` carries the title and the `/dp/<ASIN>` link,
/// `item-byline-<id>` the "by Author (Format)" line, `itemAddedDate_<id>` the date added.
pub fn parse_amazon_list(text: &str) -> Result<Parsed, String> {
    let mut out = Parsed {
        format: "amazon-wishlist-html",
        ..Parsed::default()
    };
    let mut seen = HashSet::new();
    let mut at = 0;
    while let Some(found) = text[at..].find("itemName_") {
        let start = at + found + "itemName_".len();
        at = start;
        let item: String = text[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if item.is_empty() {
            continue;
        }
        let Some(tag_end) = text[start..].find('>').map(|e| start + e) else {
            break;
        };
        let tag = &text[start..tag_end];
        let close = text[tag_end..]
            .find("</a>")
            .map_or(tag_end, |e| tag_end + e);
        let inner = strip_tags(&text[tag_end + 1..close.max(tag_end + 1)]);
        let title = attr(tag, "title")
            .map(|t| decode(&t))
            .filter(|t| !t.trim().is_empty())
            .unwrap_or(inner);
        let title = collapse(&title);
        out.rows += 1;
        let row = out.rows;
        let asin = attr(tag, "href").and_then(|h| asin_in(&h));
        let byline = element_text(text, &format!("item-byline-{item}"));
        let added = element_text(text, &format!("itemAddedDate_{item}"));
        let Some(asin) = asin else {
            out.issues.push(Issue {
                row,
                id: None,
                field: "link",
                value: title,
                reason: "noSourceKey",
            });
            continue;
        };
        let id = format!("amazon:{asin}");
        if !seen.insert(id.clone()) {
            continue; // the same item is linked more than once on the page
        }
        let Some((creator, format)) = byline.as_deref().and_then(split_byline) else {
            out.issues.push(Issue {
                row,
                id: Some(id),
                field: "byline",
                value: title,
                reason: "notABookLeftOut",
            });
            continue;
        };
        let added = added
            .map(|a| collapse(&a))
            .map(|a| a.trim_start_matches("Item added").trim().to_string())
            .unwrap_or_default();
        let mut source = Map::new();
        source.insert("importSource".into(), json!("amazon-wishlist-html"));
        source.insert("asin".into(), json!(asin));
        if !format.is_empty() {
            source.insert("format".into(), json!(format));
        }
        if !added.is_empty() {
            source.insert("added".into(), json!(added));
        }
        map_book(
            Fields {
                row,
                id,
                title,
                creator,
                status: "want to read".to_string(),
                ownership: String::new(),
                format: String::new(),
                started: String::new(),
                finished: String::new(),
                isbn: isbn(&asin),
                source: Value::Object(source),
            },
            &mut out,
        );
    }
    if out.rows == 0 {
        return Err(
            "no list items found: scroll to the end of the list before saving the page".to_string(),
        );
    }
    Ok(out)
}

/// True when the text is a saved Amazon cart page.
pub fn is_amazon_cart(text: &str) -> bool {
    text.contains("data-itemtype=\"saved\"") || text.contains("data-itemtype=\"active\"")
}

/// Each cart item is a `div` whose attributes carry the ASIN, title and list; the author is the
/// item's `sc-product-creator` line and the format its `sc-product-binding`.
pub fn parse_amazon_cart(text: &str) -> Result<Parsed, String> {
    let mut out = Parsed {
        format: "amazon-cart-html",
        ..Parsed::default()
    };
    let mut items = Vec::new();
    let mut at = 0;
    while let Some(found) = text[at..].find("<div ") {
        let start = at + found;
        let Some(end) = text[start..].find('>').map(|e| start + e) else {
            break;
        };
        at = end;
        let tag = &text[start..end];
        let list = match attr(tag, "data-itemtype").as_deref() {
            Some("saved") => "saved for later",
            Some("active") => "cart",
            _ => continue,
        };
        if let Some(asin) = attr(tag, "data-asin").filter(|a| a.len() == 10) {
            items.push((
                end,
                asin.to_uppercase(),
                attr(tag, "data-producttitle"),
                list,
            ));
        }
    }
    // One entry per ASIN: the same book can be in the cart and in Saved for Later, and an
    // entry that shows its author wins over one that doesn't (a removed cart row shows none).
    let mut entries: Vec<(String, String, Option<String>, String, &str)> = Vec::new();
    for (n, (start, asin, title, list)) in items.iter().enumerate() {
        let block_end = items.get(n + 1).map_or(text.len(), |next| next.0);
        let block = &text[*start..block_end];
        let title = collapse(&decode(title.as_deref().unwrap_or("")));
        let creator = class_text(block, "sc-product-creator")
            .and_then(|b| split_byline(&format!("{b} ()")))
            .map(|(who, _)| who);
        let format = class_text(block, "sc-product-binding").unwrap_or_default();
        out.rows += 1;
        match entries.iter_mut().find(|e| e.0 == *asin) {
            Some(e) if e.2.is_none() && creator.is_some() => {
                *e = (asin.clone(), title, creator, format, list)
            }
            Some(_) => {}
            None => entries.push((asin.clone(), title, creator, format, list)),
        }
    }
    for (n, (asin, title, creator, format, list)) in entries.into_iter().enumerate() {
        let row = n + 1;
        let id = format!("amazon:{asin}");
        // A brand line looks like an author line ("by Tim Tam"): with no ISBN and no binding,
        // a "by" name that is part of the title is a brand, and the item is not a book.
        let creator = creator.filter(|who| {
            isbn(&asin).is_some()
                || !format.is_empty()
                || !title.to_lowercase().contains(&who.to_lowercase())
        });
        let Some(creator) = creator else {
            out.issues.push(Issue {
                row,
                id: Some(id),
                field: "byline",
                value: title,
                reason: "notABookLeftOut",
            });
            continue;
        };
        let mut source = Map::new();
        source.insert("importSource".into(), json!("amazon-cart-html"));
        source.insert("asin".into(), json!(asin));
        source.insert("list".into(), json!(list));
        if !format.is_empty() {
            source.insert("format".into(), json!(format));
        }
        map_book(
            Fields {
                row,
                id,
                title,
                creator,
                status: "want to read".to_string(),
                ownership: String::new(),
                format: String::new(),
                started: String::new(),
                finished: String::new(),
                isbn: isbn(&asin),
                source: Value::Object(source),
            },
            &mut out,
        );
    }
    if out.rows == 0 {
        return Err("no cart items found in the saved page".to_string());
    }
    Ok(out)
}

/// Text of the first element whose class list holds `class`, tags stripped.
fn class_text(block: &str, class: &str) -> Option<String> {
    let i = block.find(class)?;
    let open = block[i..].find('>')? + i + 1;
    let end = block[open..]
        .find("</span>")
        .map_or(block.len(), |e| open + e);
    let t = collapse(&strip_tags(&block[open..end]));
    (!t.is_empty()).then_some(t)
}

/// "by Jane Doe, John Roe (Paperback)" to ("Jane Doe, John Roe", "Paperback").
fn split_byline(raw: &str) -> Option<(String, String)> {
    let s = collapse(raw);
    let rest = s.strip_prefix("by ").or_else(|| s.strip_prefix("By "))?;
    let (who, format) = match rest.rfind(" (") {
        Some(i) if rest.ends_with(')') => (&rest[..i], &rest[i + 2..rest.len() - 1]),
        _ => (rest, ""),
    };
    let who = who.trim();
    (!who.is_empty()).then(|| (who.to_string(), format.trim().to_string()))
}

fn asin_in(href: &str) -> Option<String> {
    for marker in ["/dp/", "/gp/product/"] {
        if let Some(i) = href.find(marker) {
            let a: String = href[i + marker.len()..]
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            if a.len() == 10 {
                return Some(a.to_uppercase());
            }
        }
    }
    None
}

pub(super) fn attr(tag: &str, name: &str) -> Option<String> {
    for q in ['"', '\''] {
        let pat = format!(" {name}={q}");
        if let Some(i) = tag.find(&pat) {
            let v = &tag[i + pat.len()..];
            return v.find(q).map(|e| v[..e].to_string());
        }
    }
    None
}

/// Text of the element whose id is `id`, tags stripped.
fn element_text(text: &str, id: &str) -> Option<String> {
    let i = text
        .find(&format!("id=\"{id}\""))
        .or_else(|| text.find(&format!("id='{id}'")))?;
    let open = text[i..].find('>')? + i + 1;
    // Up to the element's own close: enough for a span holding inline children.
    let end = text[open..]
        .find("</span>")
        .map_or(text.len(), |e| open + e);
    let end = end.min(open + 2000).min(text.len());
    let mut end = end;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Some(collapse(&strip_tags(&text[open..end])))
}

pub(super) fn strip_tags(s: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for c in s.chars() {
        match c {
            '<' => inside = true,
            '>' => inside = false,
            _ if !inside => out.push(c),
            _ => {}
        }
    }
    decode(&out)
}

pub(super) fn decode(s: &str) -> String {
    let mut out = s
        .replace("&amp;", "\u{0}")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ");
    out = out.replace('\u{0}', "&");
    out
}

pub(super) fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The part of a title two editions share: lower case, letters and digits only, no subtitle or
/// series note. Used to find a book the library already has under another source's ID.
pub fn title_key(title: &str) -> String {
    let short = title.split([':', '(', '[', '|']).next().unwrap_or(title);
    let cleaned: String = short
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_lowercase().next().unwrap_or(c)
            } else {
                ' '
            }
        })
        .collect();
    collapse(&cleaned)
}

/// Name words of three letters or more, for "same author" between sources.
pub fn name_words(creator: &str) -> HashSet<String> {
    creator
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 3 || !w.is_ascii())
        .map(str::to_lowercase)
        .filter(|w| w != "and" && w != "the")
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn isbns_are_checked() {
        assert_eq!(isbn("=\"0143127748\"").as_deref(), Some("0143127748"));
        assert_eq!(isbn("=\"9780143127741\"").as_deref(), Some("9780143127741"));
        assert_eq!(isbn("=\"\""), None);
        assert_eq!(isbn("B0D1234567"), None);
        assert_eq!(isbn("0143127749"), None);
    }

    #[test]
    fn goodreads_rows_map_shelf_dates_holding_and_review() {
        let csv = "Book Id,Title,Author,Author l-f,Additional Authors,ISBN,ISBN13,My Rating,Average Rating,Publisher,Binding,Number of Pages,Year Published,Original Publication Year,Date Read,Date Added,Bookshelves,Bookshelves with positions,Exclusive Shelf,My Review,Spoiler,Private Notes,Read Count,Owned Copies\n\
11,\"Thinking, Fast and Slow\",Daniel Kahneman,\"Kahneman, Daniel\",,\"=\"\"0374533555\"\"\",\"=\"\"9780374533557\"\"\",4,4.18,FSG,Paperback,499,2013,2011,2019/03/14,2018/01/02,,,read,Loved it<br/>Mostly.,,,1,1\n\
12,Piranesi,Susanna Clarke,\"Clarke, Susanna\",,,,0,4.2,,Hardcover,272,2020,2020,,2021/05/05,,,to-read,,,,0,0\n\
13,Dune,Frank Herbert,,,,,0,,,,,,,,2021/05/05,,,currently-reading,,,,0,0\n\
14,Odd,Some One,,,,,0,,,,,,,,2021/05/05,did-not-finish,,did-not-finish,,,,0,0\n";
        let p = super::super::parse(csv.as_bytes()).unwrap();
        assert_eq!(p.format, "goodreads-csv");
        assert_eq!(p.books.len(), 4);
        let b = &p.books[0];
        assert_eq!(b.id, "goodreads:11");
        assert_eq!(b.title, "Thinking, Fast and Slow");
        assert_eq!(b.isbn.as_deref(), Some("9780374533557"));
        let plan = b.plan.as_ref().unwrap();
        assert_eq!(plan.status, "finished");
        assert_eq!(plan.finished.as_deref(), Some("2019-03-14"));
        let h = b.holding.as_ref().unwrap();
        assert_eq!((h.ownership, h.format), ("owned", Some("print")));
        assert_eq!(p.books[1].plan.as_ref().unwrap().status, "wantToRead");
        assert!(p.books[1].holding.is_none());
        assert_eq!(p.books[2].plan.as_ref().unwrap().status, "reading");
        assert_eq!(p.books[3].plan.as_ref().unwrap().status, "abandoned");
        assert_eq!(p.notes.len(), 1);
        assert_eq!(p.notes[0].book, "goodreads:11");
        assert_eq!(p.notes[0].text, "Loved it\nMostly.");
    }

    #[test]
    fn amazon_list_keeps_books_and_reports_the_rest() {
        let html = r#"<html><body><ul id="g-items">
<li data-itemId="I1AAA"><h2><a id="itemName_I1AAA" class="a-link-normal" title="Piranesi" href="/dp/1635575761/?coliid=I1AAA&amp;ref_=lv">Piranesi</a></h2>
<span id="item-byline-I1AAA" class="a-size-base">by Susanna Clarke (Hardcover)</span>
<span id="itemAddedDate_I1AAA">Item added December 1, 2026</span></li>
<li data-itemId="I2BBB"><a id="itemName_I2BBB" href="/dp/B08FHBV4ZX/ref=x">The Ministry for the Future: A Novel</a>
<span id="item-byline-I2BBB">by Kim Stanley Robinson (Kindle Edition)</span></li>
<li data-itemId="I3CCC"><a id="itemName_I3CCC" title="USB-C Cable, 2 pack" href="/dp/B0CABLE123/">USB-C</a>
<span id="item-byline-I3CCC"></span></li>
<li data-itemId="I1AAA"><a id="itemName_I1AAA" href="/dp/1635575761/">Piranesi</a></li>
</ul></body></html>"#;
        let p = super::super::parse(html.as_bytes()).unwrap();
        assert_eq!(p.format, "amazon-wishlist-html");
        assert_eq!(p.books.len(), 2);
        let b = &p.books[0];
        assert_eq!(b.id, "amazon:1635575761");
        assert_eq!(b.creator, "Susanna Clarke");
        assert_eq!(b.isbn.as_deref(), Some("1635575761"));
        assert_eq!(b.plan.as_ref().unwrap().status, "wantToRead");
        assert_eq!(b.source["added"], "December 1, 2026");
        assert_eq!(b.source["format"], "Hardcover");
        let k = &p.books[1];
        assert_eq!(k.title, "The Ministry for the Future: A Novel");
        assert_eq!(k.isbn, None);
        assert_eq!(p.issues.len(), 1);
        assert_eq!(p.issues[0].reason, "notABookLeftOut");
    }

    #[test]
    fn amazon_cart_reads_saved_for_later_and_the_cart() {
        let page = "bplist00\u{1}junk<div data-asin=\"022658660X\" data-itemtype=\"active\" data-producttitle=\"The Human Condition: Second Edition\">\
<span class=\"a-size-base sc-product-creator\" data-x=\"1\">\n by Hannah Arendt\n</span></div>\
<div data-asin=\"022658660X\" data-itemtype=\"saved\" data-producttitle=\"The Human Condition: Second Edition\"></div>\
<div data-asin=\"B0STAND001\" data-itemtype=\"saved\" data-producttitle=\"Laptop Stand &amp; Riser\"><span class=\"sc-product-binding\">Office Product</span></div>\
<div data-asin=\"B07GJJYSKM\" data-itemtype=\"saved\" data-producttitle=\"Arnott's Double Coat Chocolate Tim Tam 200g\"><span class=\"sc-product-creator\">by Tim Tam</span></div>\
<div data-asin=\"0593135202\" data-itemtype=\"saved\" data-producttitle=\"Project Hail Mary\"><span class=\"sc-product-creator\">by Andy Weir</span>\
<span class=\"a-size-small sc-product-binding\">Hardcover</span></div>";
        let p = super::super::parse(page.as_bytes()).unwrap();
        assert_eq!(p.format, "amazon-cart-html");
        assert_eq!(p.rows, 5);
        assert_eq!(p.books.len(), 2);
        assert_eq!(p.books[0].id, "amazon:022658660X");
        assert_eq!(p.books[0].creator, "Hannah Arendt");
        assert_eq!(p.books[0].source["list"], "cart");
        assert_eq!(
            p.issues
                .iter()
                .filter(|i| i.id.as_deref() == Some("amazon:022658660X"))
                .count(),
            0
        );
        assert_eq!(p.books[1].source["format"], "Hardcover");
        assert_eq!(p.books[1].isbn.as_deref(), Some("0593135202"));
        assert_eq!(p.issues.len(), 2);
        assert_eq!(p.issues[0].value, "Laptop Stand & Riser");
        assert_eq!(
            p.issues[1].value,
            "Arnott's Double Coat Chocolate Tim Tam 200g"
        );
    }

    #[test]
    fn preview_marks_what_the_library_has_and_writes_add_only_the_rest() {
        let html = r#"<li><a id="itemName_I1" title="Synthetic Classic: A Novel" href="/dp/B000000001/">x</a>
<span id="item-byline-I1">by Writer A (Kindle Edition)</span></li>
<li><a id="itemName_I2" title="Another Synthetic Book" href="/dp/B000000002/">x</a>
<span id="item-byline-I2">by Writer E (Paperback)</span></li>"#;
        let parsed = super::super::parse(html.as_bytes()).unwrap();
        let rows = vec![
            json!({"id": "booklist:1", "title": "Synthetic Classic", "creator": "Writer A", "status": "unplanned"}),
        ];
        let p = super::super::preview(&parsed, &rows);
        assert_eq!(p["candidates"][0]["alreadyInLibrary"], true);
        assert_eq!(p["candidates"][0]["match"]["inLibrary"], "booklist:1");
        assert_eq!(p["candidates"][1]["alreadyInLibrary"], false);
        let w = super::super::writes(&parsed, &rows, None);
        let tools: Vec<(&str, &str)> = w
            .iter()
            .map(|w| {
                (
                    w["tool"].as_str().unwrap(),
                    w["input"]["id"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            tools,
            [
                ("reading.books__setPlan", "booklist:1"),
                ("reading.books__addBook", "amazon:B000000002"),
                ("reading.books__setPlan", "amazon:B000000002"),
            ]
        );
        assert_eq!(w[0]["input"]["status"], "wantToRead");
        let only: HashSet<String> = ["amazon:B000000002".to_string()].into();
        assert_eq!(super::super::writes(&parsed, &rows, Some(&only)).len(), 2);
    }

    #[test]
    fn storygraph_rows_map_status_ranges_and_ownership() {
        let csv = "Title,Authors,Contributors,ISBN/UID,Format,Read Status,Date Added,Last Date Read,Dates Read,Read Count,Moods,Pace,Star Rating,Review,Tags,Owned?\n\
Piranesi,Susanna Clarke,,9781635575996,hardcover,read,2021/01/02,2021/02/10,\"2020/05/01-2020/05/20, 2021/01/05-2021/02/10\",2,,,4.5,Strange and lovely.,,Yes\n\
Dune,Frank Herbert,,,digital,currently-reading,2026/11/01,,2026/11/03-,0,,,,,,No\n\
Odd Book,Some One,,abc-uid-1,paperback,did-not-finish,2020/01/01,,,0,,,,,,No\n";
        let p = super::super::parse(csv.as_bytes()).unwrap();
        assert_eq!(p.format, "storygraph-csv");
        assert_eq!(p.books.len(), 3);
        let b = &p.books[0];
        assert_eq!(b.id, "storygraph:9781635575996");
        assert_eq!(b.isbn.as_deref(), Some("9781635575996"));
        let plan = b.plan.as_ref().unwrap();
        assert_eq!(
            (
                plan.status,
                plan.started.as_deref(),
                plan.finished.as_deref()
            ),
            ("finished", Some("2021-01-05"), Some("2021-02-10"))
        );
        let h = b.holding.as_ref().unwrap();
        assert_eq!((h.ownership, h.format), ("owned", Some("print")));
        assert_eq!(p.books[1].id, "storygraph:dune|frank herbert");
        assert_eq!(p.books[1].plan.as_ref().unwrap().status, "reading");
        assert_eq!(p.books[2].plan.as_ref().unwrap().status, "abandoned");
        assert_eq!(p.notes[0].text, "Strange and lovely.");
    }

    #[test]
    fn titles_and_names_match_across_editions() {
        assert_eq!(
            title_key("The Ministry for the Future: A Novel"),
            title_key("The Ministry for the Future")
        );
        assert_eq!(title_key("Dune (Dune Chronicles, Book 1)"), "dune");
        let a = name_words("Herbert, Frank");
        let b = name_words("Frank Herbert");
        assert!(!a.is_disjoint(&b));
        assert!(!name_words("村上春树").is_empty());
    }
}
