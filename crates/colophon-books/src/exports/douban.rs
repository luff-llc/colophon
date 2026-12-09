//! Douban (豆瓣读书) pages the person has open in their own signed-in browser and shares or saves:
//! Douban has no API and no export, so the page is the person's own copy of their marks.
//!
//! - A **collection page** (`/people/<id>/collect`, `/do`, `/wish`; about 15 books a page):
//!   each `subject-item` gives the subject ID, title, the "author / publisher / year" line, the
//!   mark with its date ("2023-01-05 读过") and the person's short comment.
//! - A **book page** (`/subject/<id>/`): one book, Want to Read unless the page shows the
//!   person's own mark.
//!
//! IDs are `douban:<subject id>`. 读过 is finished on the mark's date, 在读 reading since it,
//! 想读 want to read. A comment becomes a note on the book. Nothing is fetched: one page in,
//! the books on it out.
use super::sources::{attr, collapse, decode, isbn, strip_tags};
use super::{map_book, Fields, Issue, Parsed, SourceNote};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

/// True when the text is a Douban book page or collection page.
pub fn is_douban(text: &str) -> bool {
    text.contains("book.douban.com")
        && (text.contains("subject-item") || text.contains("v:itemreviewed"))
}

/// Read a Douban collection page or book page.
pub fn parse_douban(text: &str) -> Result<Parsed, String> {
    if text.contains("subject-item") {
        parse_collection(text)
    } else {
        parse_subject(text)
    }
}

fn subject_id(href: &str) -> Option<String> {
    let i = href.find("/subject/")? + "/subject/".len();
    let id: String = href[i..].chars().take_while(char::is_ascii_digit).collect();
    (!id.is_empty()).then_some(id)
}

/// "[美] 尤瓦尔·赫拉利 / 林俊宏 / 中信出版社 / 2014-11 / 68.00元" to the first author, without
/// the bracketed country.
fn first_author(pub_line: &str) -> String {
    let first = pub_line.split(" / ").next().unwrap_or("").trim();
    let first = match first.find([']', '】', '）', ')']) {
        Some(i) if first.starts_with(['[', '【', '（', '(']) => {
            first[i..].chars().skip(1).collect::<String>()
        }
        _ => first.to_string(),
    };
    collapse(&first)
}

/// "2023-01-05 读过" to (status, date).
fn mark(raw: &str) -> Option<(&'static str, String)> {
    let s = collapse(raw);
    let status = if s.contains("读过") {
        "finished"
    } else if s.contains("在读") {
        "reading"
    } else if s.contains("想读") {
        "want to read"
    } else {
        return None;
    };
    let date: String = s
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    Some((status, date))
}

fn class_inner<'a>(block: &'a str, class: &str) -> Option<&'a str> {
    let i = block.find(&format!("class=\"{class}"))?;
    let open = block[i..].find('>')? + i + 1;
    let end = block[open..].find("</").map_or(block.len(), |e| open + e);
    Some(&block[open..end])
}

fn parse_collection(text: &str) -> Result<Parsed, String> {
    let mut out = Parsed {
        format: "douban-html",
        ..Parsed::default()
    };
    let starts: Vec<usize> = text
        .match_indices("class=\"subject-item")
        .map(|(i, _)| i)
        .collect();
    let mut seen = HashSet::new();
    for (n, start) in starts.iter().enumerate() {
        let block = &text[*start..starts.get(n + 1).copied().unwrap_or(text.len())];
        out.rows += 1;
        let row = out.rows;
        // The title link is the one inside `<h2>`; the cover link before it has no title.
        let h2 = block.find("<h2").unwrap_or(0);
        let link = block[h2..].find("<a ").map(|i| h2 + i);
        let tag = link.and_then(|i| block[i..].find('>').map(|e| &block[i..i + e]));
        let Some(id) = tag
            .and_then(|t| attr(t, "href"))
            .and_then(|h| subject_id(&h))
        else {
            out.issues.push(Issue {
                row,
                id: None,
                field: "link",
                value: String::new(),
                reason: "noSourceKey",
            });
            continue;
        };
        let id = format!("douban:{id}");
        if !seen.insert(id.clone()) {
            continue;
        }
        let title = tag
            .and_then(|t| attr(t, "title"))
            .map(|t| collapse(&decode(&t)))
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| {
                let a = link.unwrap_or(0);
                let end = block[a..].find("</a>").map_or(block.len(), |e| a + e);
                collapse(&strip_tags(&block[a..end]))
            });
        let pub_line = class_inner(block, "pub")
            .map(|p| collapse(&strip_tags(p)))
            .unwrap_or_default();
        let marked = class_inner(block, "date").and_then(|d| mark(&strip_tags(d)));
        let comment = class_inner(block, "comment")
            .map(|c| collapse(&strip_tags(c)))
            .unwrap_or_default();
        let rating = [
            "rating5-t",
            "rating4-t",
            "rating3-t",
            "rating2-t",
            "rating1-t",
        ]
        .iter()
        .position(|r| block.contains(r))
        .map(|i| 5 - i);
        let (status, date) = marked.unwrap_or(("", String::new()));
        let mut source = Map::new();
        source.insert("importSource".into(), json!("douban-html"));
        source.insert(
            "doubanSubject".into(),
            json!(id.trim_start_matches("douban:")),
        );
        if !pub_line.is_empty() {
            source.insert("pub".into(), json!(pub_line));
        }
        if let Some(r) = rating {
            source.insert("rating".into(), json!(r));
        }
        if !date.is_empty() {
            source.insert("marked".into(), json!(date));
        }
        let added = out.books.len();
        map_book(
            Fields {
                row,
                id: id.clone(),
                title,
                creator: first_author(&pub_line),
                status: status.into(),
                ownership: String::new(),
                format: String::new(),
                started: if status == "reading" {
                    date.clone()
                } else {
                    String::new()
                },
                finished: if status == "finished" {
                    date
                } else {
                    String::new()
                },
                isbn: None,
                source: Value::Object(source),
            },
            &mut out,
        );
        if out.books.len() > added && !comment.is_empty() {
            out.notes.push(SourceNote {
                row,
                id: format!("{id}:comment"),
                book: id,
                text: comment,
                quote: None,
                location: None,
                source: json!({"importSource": "douban-html", "field": "comment"}),
            });
        }
    }
    if out.rows == 0 {
        return Err("no books found on this Douban page".to_string());
    }
    Ok(out)
}

fn parse_subject(text: &str) -> Result<Parsed, String> {
    let mut out = Parsed {
        format: "douban-html",
        rows: 1,
        ..Parsed::default()
    };
    let title = class_or_property(text, "v:itemreviewed").unwrap_or_default();
    let url = ["og:url\" content=\"", "rel=\"canonical\" href=\""]
        .iter()
        .find_map(|m| text.find(m).map(|i| &text[i + m.len()..]))
        .and_then(subject_id);
    let Some(id) = url else {
        return Err("this Douban page names no book".to_string());
    };
    let info = text.find("id=\"info\"").map(|i| {
        let end = text[i..].find("</div>").map_or(text.len(), |e| i + e);
        collapse(&strip_tags(&text[i..end].replace("<br", "\n<br")))
    });
    let info = info.unwrap_or_default();
    let field = |name: &str| {
        info.find(name).map(|i| {
            let rest = info[i + name.len()..].trim_start_matches([':', '：', ' ']);
            let stop = [
                " 出版社",
                " 出品方",
                " 副标题",
                " 原作名",
                " 译者",
                " 出版年",
                " 页数",
                " 定价",
                " 装帧",
                " 丛书",
                " ISBN",
            ]
            .iter()
            .filter_map(|s| rest.find(s))
            .min()
            .unwrap_or(rest.len());
            collapse(&rest[..stop])
        })
    };
    let creator = field("作者").map(|a| first_author(&a)).unwrap_or_default();
    let isbn_found = field("ISBN").and_then(|i| isbn(&i));
    let marked = text.find("id=\"interest_sect_level\"").and_then(|i| {
        let end = (i + 3000).min(text.len());
        let mut end = end;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        mark(&strip_tags(&text[i..end]))
    });
    let (status, date) = marked.unwrap_or(("want to read", String::new()));
    let id = format!("douban:{id}");
    let mut source = Map::new();
    source.insert("importSource".into(), json!("douban-html"));
    source.insert(
        "doubanSubject".into(),
        json!(id.trim_start_matches("douban:")),
    );
    map_book(
        Fields {
            row: 1,
            id,
            title,
            creator,
            status: status.into(),
            ownership: String::new(),
            format: String::new(),
            started: if status == "reading" {
                date.clone()
            } else {
                String::new()
            },
            finished: if status == "finished" {
                date
            } else {
                String::new()
            },
            isbn: isbn_found,
            source: Value::Object(source),
        },
        &mut out,
    );
    Ok(out)
}

fn class_or_property(text: &str, property: &str) -> Option<String> {
    let i = text.find(&format!("property=\"{property}\""))?;
    let open = text[i..].find('>')? + i + 1;
    let end = text[open..].find('<').map_or(text.len(), |e| open + e);
    Some(collapse(&decode(&text[open..end])))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::super::parse;

    #[test]
    fn a_collection_page_reads_marks_dates_and_comments() {
        let page = r#"<html><link rel="canonical" href="https://book.douban.com/people/someone/collect">
<ul class="interest-list">
<li class="subject-item"><div class="pic"><a class="nbg" href="https://book.douban.com/subject/25985021/"><img src="x.jpg"></a></div>
<div class="info"><h2><a href="https://book.douban.com/subject/25985021/" title="人类简史">人类简史<span style="font-size:12px;"> : 从动物到上帝 </span></a></h2>
<div class="pub">[以色列] 尤瓦尔·赫拉利 / 林俊宏 / 中信出版社 / 2014-11 / 68.00元</div>
<div class="short-note"><div><span class="rating5-t"></span><span class="date">2019-03-14 读过</span></div><p class="comment comment-item">好看。</p></div></div></li>
<li class="subject-item"><div class="info"><h2><a href="https://book.douban.com/subject/1007305/" title="红楼梦">红楼梦</a></h2>
<div class="pub">曹雪芹 / 人民文学出版社 / 1996-12</div>
<div class="short-note"><span class="date">2026-11-02 在读</span><p class="comment comment-item"></p></div></div></li>
<li class="subject-item"><div class="info"><h2><a href="https://book.douban.com/subject/1084336/" title="小王子">小王子</a></h2>
<div class="pub">[法] 圣埃克苏佩里 / 马振聘 / 人民文学出版社</div>
<div class="short-note"><span class="date">2025-01-01 想读</span></div></div></li>
</ul></html>"#;
        let p = parse(page.as_bytes()).unwrap();
        assert_eq!(p.format, "douban-html");
        assert_eq!(p.books.len(), 3);
        let b = &p.books[0];
        assert_eq!(b.id, "douban:25985021");
        assert_eq!(b.title, "人类简史");
        assert_eq!(b.creator, "尤瓦尔·赫拉利");
        let plan = b.plan.as_ref().unwrap();
        assert_eq!(
            (plan.status, plan.finished.as_deref()),
            ("finished", Some("2019-03-14"))
        );
        assert_eq!(b.source["rating"], 5);
        assert_eq!(p.books[1].plan.as_ref().unwrap().status, "reading");
        assert_eq!(
            p.books[1].plan.as_ref().unwrap().started.as_deref(),
            Some("2026-11-02")
        );
        assert_eq!(p.books[2].plan.as_ref().unwrap().status, "wantToRead");
        assert_eq!(p.books[2].creator, "圣埃克苏佩里");
        assert_eq!(p.notes.len(), 1);
        assert_eq!(p.notes[0].text, "好看。");
    }

    #[test]
    fn a_book_page_is_one_book() {
        let page = r#"<html><meta property="og:url" content="https://book.douban.com/subject/1084336/" />
<h1><span property="v:itemreviewed">小王子</span></h1>
<div id="info"><span><span class="pl"> 作者</span>: <a href="/search">[法] 圣埃克苏佩里</a></span><br/>
<span class="pl">出版社:</span> 人民文学出版社<br/><span class="pl">ISBN:</span> 9787020042494<br/></div>
</html>"#;
        let p = parse(page.as_bytes()).unwrap();
        assert_eq!(p.books.len(), 1);
        let b = &p.books[0];
        assert_eq!(b.id, "douban:1084336");
        assert_eq!(b.title, "小王子");
        assert_eq!(b.creator, "圣埃克苏佩里");
        assert_eq!(b.isbn.as_deref(), Some("9787020042494"));
        assert_eq!(b.plan.as_ref().unwrap().status, "wantToRead");
    }
}
