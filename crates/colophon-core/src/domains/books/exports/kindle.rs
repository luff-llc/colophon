//! The Kindle part of Amazon's "Request your data" download, unzipped: Kindle has no
//! reading-status API, and this is Amazon's own copy of what a person owns and finished.
//!
//! The download is a folder of CSV and JSON files whose names and columns Amazon changes, so
//! the reader goes by what a file holds, not by its path:
//! - a file with an ASIN and a title per item (the owned-content files, one JSON per item, or a
//!   CSV) is a book the person **owns** as an ebook;
//! - a CSV with an ASIN whose name or header says "completed" is a book **finished**, on the
//!   date in its date column.
//!
//! IDs are `amazon:<ASIN>`, the same as the Amazon cart and wish list, so a book saved there and
//! bought later is one book. Items whose content type says they are not books are left out.
use super::sources::isbn;
use super::{csv_records, fold, map_book, Fields, Issue, Parsed};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

#[derive(Default)]
struct Item {
    title: String,
    owned: bool,
    purchased: String,
    finished: Option<String>,
}

/// True when a file name looks like part of an Amazon data download's Kindle files.
pub fn is_kindle_file(name: &str) -> bool {
    let n = name.to_lowercase();
    n.contains("kindle") || n.contains("digital.content.ownership") || n.contains("completed")
}

fn asin_ok(a: &str) -> Option<String> {
    let a = a.trim();
    (a.len() == 10 && a.chars().all(|c| c.is_ascii_alphanumeric())).then(|| a.to_uppercase())
}

fn not_a_book(kind: &str) -> bool {
    let k = kind.to_lowercase();
    !k.is_empty()
        && !(k.contains("book")
            || k.contains("kindle")
            || k.contains("pdoc")
            || k.contains("ebook"))
}

/// Every object in `v` that names an ASIN and a title.
fn walk_json(v: &Value, items: &mut BTreeMap<String, Item>) {
    match v {
        Value::Object(map) => {
            let get = |want: &[&str]| {
                map.iter()
                    .find(|(k, _)| want.contains(&fold(k).replace(['_', ' '], "").as_str()))
                    .and_then(|(_, v)| v.as_str())
                    .map(str::to_string)
            };
            let asin = get(&["asin"]).and_then(|a| asin_ok(&a));
            let title = get(&["productname", "title", "producttitle"]);
            let kind = get(&["contenttype", "resourcetype", "producttype"]).unwrap_or_default();
            if let (Some(asin), Some(title)) = (asin, title) {
                if !not_a_book(&kind) {
                    let it = items.entry(asin).or_default();
                    if it.title.is_empty() {
                        it.title = title;
                    }
                    it.owned = true;
                    if it.purchased.is_empty() {
                        it.purchased = get(&[
                            "purchasedate",
                            "orderdate",
                            "acquireddate",
                            "acquisitiondate",
                        ])
                        .unwrap_or_default();
                    }
                }
            }
            for v in map.values() {
                walk_json(v, items);
            }
        }
        Value::Array(a) => a.iter().for_each(|v| walk_json(v, items)),
        _ => {}
    }
}

fn read_csv(name: &str, text: &str, items: &mut BTreeMap<String, Item>) {
    let Ok(records) = csv_records(text) else {
        return;
    };
    let Some((header, rows)) = records.split_first() else {
        return;
    };
    let names: Vec<String> = header.iter().map(|h| fold(h)).collect();
    let Some(asin_at) = names.iter().position(|n| n == "asin") else {
        return;
    };
    let title_at = names
        .iter()
        .position(|n| n == "product name" || n == "title" || n == "product title");
    let kind_at = names
        .iter()
        .position(|n| n.contains("content type") || n == "type");
    let completed =
        name.to_lowercase().contains("complet") || names.iter().any(|n| n.contains("complet"));
    if !completed && title_at.is_none() {
        return; // reading sessions and the like: no title, no finish
    }
    let date_at = names
        .iter()
        .position(|n| n.contains("complet") && (n.contains("date") || n.contains("time")))
        .or_else(|| {
            names
                .iter()
                .position(|n| n.contains("date") || n.contains("time"))
        });
    for r in rows {
        let Some(asin) = r.get(asin_at).and_then(|a| asin_ok(a)) else {
            continue;
        };
        if kind_at
            .and_then(|k| r.get(k))
            .is_some_and(|k| not_a_book(k))
        {
            continue;
        }
        let it = items.entry(asin).or_default();
        if let Some(t) = title_at
            .and_then(|t| r.get(t))
            .filter(|t| !t.trim().is_empty())
        {
            if it.title.is_empty() {
                it.title = t.trim().to_string();
            }
        }
        if completed {
            let date = date_at
                .and_then(|d| r.get(d))
                .map(|d| d.trim().to_string())
                .unwrap_or_default();
            // Keep the latest finish when a book was finished more than once.
            if it.finished.as_ref().is_none_or(|f| date > *f) {
                it.finished = Some(date);
            }
        } else if title_at.is_some() {
            it.owned = true;
        }
    }
}

/// Read the Kindle files of an Amazon data download: `(file name, bytes)` for each file.
pub fn parse_kindle(files: &[(String, Vec<u8>)]) -> Result<Parsed, String> {
    let mut items: BTreeMap<String, Item> = BTreeMap::new();
    for (name, bytes) in files {
        let text = String::from_utf8_lossy(bytes);
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let lower = name.to_lowercase();
        if lower.ends_with(".json") {
            if let Ok(v) = serde_json::from_str::<Value>(text) {
                walk_json(&v, &mut items);
            }
        } else if lower.ends_with(".csv") {
            read_csv(name, text, &mut items);
        }
    }
    if items.is_empty() {
        return Err(
            "no Kindle books found: unzip Amazon's download and choose its folder".to_string(),
        );
    }
    let mut out = Parsed {
        format: "kindle-export",
        rows: items.len(),
        ..Parsed::default()
    };
    for (n, (asin, it)) in items.into_iter().enumerate() {
        let row = n + 1;
        let id = format!("amazon:{asin}");
        if it.title.is_empty() {
            out.issues.push(Issue {
                row,
                id: Some(id),
                field: "title",
                value: asin,
                reason: "noTitle",
            });
            continue;
        }
        let mut source = Map::new();
        source.insert("importSource".into(), json!("kindle-export"));
        source.insert("asin".into(), json!(asin));
        if !it.purchased.is_empty() {
            source.insert("purchased".into(), json!(it.purchased));
        }
        let finished = it.finished.clone().unwrap_or_default();
        map_book(
            Fields {
                row,
                id,
                title: it.title,
                creator: String::new(),
                status: if it.finished.is_some() {
                    "finished".into()
                } else {
                    String::new()
                },
                ownership: if it.owned {
                    "owned".into()
                } else {
                    String::new()
                },
                format: if it.owned {
                    "ebook".into()
                } else {
                    String::new()
                },
                started: String::new(),
                finished,
                isbn: isbn(&asin),
                source: Value::Object(source),
            },
            &mut out,
        );
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn owned_and_finished_books_come_from_whatever_file_holds_them() {
        let files = vec![
            (
                "Digital.Content.Ownership/Digital.Content.Ownership.1.json".to_string(),
                br#"{"resource":{"ASIN":"B00ICN066A","Product Name":"Sapiens: A Brief History of Humankind","Content Type":"KindleEBook"},"rights":[{"Purchase Date":"2016-02-01T10:00:00Z"}]}"#.to_vec(),
            ),
            (
                "Digital.Content.Ownership/Digital.Content.Ownership.2.json".to_string(),
                br#"{"resource":{"ASIN":"B07APPLE01","Product Name":"Some App","Content Type":"MobileApp"}}"#.to_vec(),
            ),
            (
                "Kindle.ReadingInsights/datasets/Kindle.UserUniqueTitlesCompleted/Kindle.UserUniqueTitlesCompleted.csv".to_string(),
                b"ASIN,Product Name,Completed Date\nB00ICN066A,Sapiens,2016-03-14T21:00:00Z\nB000FC1PJI,The Road,2019-07-01T00:00:00Z\n".to_vec(),
            ),
            ("Kindle.Devices.ReadingSession/sessions.csv".to_string(), b"start_timestamp,ASIN,total_reading_millis\n2019-01-01T00:00:00Z,B00ICN066A,1000\n".to_vec()),
        ];
        let p = parse_kindle(&files).unwrap();
        assert_eq!(p.format, "kindle-export");
        assert_eq!(p.books.len(), 2, "{:?}", p.books);
        let s = p
            .books
            .iter()
            .find(|b| b.id == "amazon:B00ICN066A")
            .unwrap();
        assert_eq!(s.title, "Sapiens: A Brief History of Humankind");
        let plan = s.plan.as_ref().unwrap();
        assert_eq!(
            (plan.status, plan.finished.as_deref()),
            ("finished", Some("2016-03-14"))
        );
        let h = s.holding.as_ref().unwrap();
        assert_eq!((h.ownership, h.format), ("owned", Some("ebook")));
        let r = p
            .books
            .iter()
            .find(|b| b.id == "amazon:B000FC1PJI")
            .unwrap();
        assert!(r.holding.is_none());
        assert_eq!(r.plan.as_ref().unwrap().status, "finished");
    }
}
