//! Finding a book's edition and cover in outside catalogues: one shared lookup for the apps'
//! Edit Book search, the CLI's `lookup` and agents.
//!
//! Shaped after calibre's metadata sources: each catalogue is a source with its own ID for the
//! book; one search asks every source, results that share an ISBN merge into one edition, and
//! the editions are ranked (shared ISBN, then a title and author that match, then has a cover,
//! then the same script as the book, then more complete, then source order). A person picks;
//! an automatic fill takes only what is `sure` or `likely` and only fills blanks.
//!
//! - **Only title, author and ISBN leave the library.** `requests` builds every URL from a
//!   `Query` and nothing else; a source's API key is the host's, passed in, never stored.
//! - **No scraping.** Sources are catalogues whose terms allow lookups by an app: Open Library
//!   (no key) and Google Books (an API key; results shown with Google's attribution and a link
//!   to the book's Google Books page, covers referenced by URL, never kept as copies).
//! - **Tooling, not the record.** App-side work in the books module; the home depends on no
//!   data module, so it never carries this.
//! - **Pure.** Building requests and reading answers are pure; `fill` does its library reads
//!   and writes through `exports::Host` and its fetches through `Fetch`, so the CLI and the
//!   apps' FFI hosts share one copy.
use crate::exports::{Host, HostError};
use colophon_core::v05::account::CallResult;
use serde_json::{json, Map, Value};
use unicode_normalization::UnicodeNormalization;

const BOOKS: &str = "reading.books";
/// Results asked of each source.
const LIMIT: usize = 20;

/// What a lookup sends: the only book details that leave the library.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    /// The title as the library has it.
    pub title: String,
    /// The author(s) as the library has them.
    pub creator: String,
    /// An ISBN-10 or ISBN-13, if known.
    pub isbn: Option<String>,
}

impl Query {
    /// The query for a library row or book (`title`, `creator`, `isbn`).
    pub fn from_book(book: &Value) -> Self {
        Self {
            title: book["title"].as_str().unwrap_or("").to_string(),
            creator: book["creator"].as_str().unwrap_or("").to_string(),
            isbn: book["isbn"].as_str().and_then(isbn13),
        }
    }
}

/// A catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// openlibrary.org: no key; covers by cover ID.
    OpenLibrary,
    /// Google Books API v1: an API key; covers by image link.
    GoogleBooks,
    /// WeRead's store search, through the person's own access (a skill or proxy that holds
    /// their key, named by `Sources::weread_search`). Title keyword only, no ISBN, so a WeRead
    /// result is at best `likely`.
    WeRead,
}

impl Source {
    /// Its stable name, also the key of its ID in an edition's `ids`.
    pub fn name(self) -> &'static str {
        match self {
            Source::OpenLibrary => "openlibrary",
            Source::GoogleBooks => "google",
            Source::WeRead => "weread",
        }
    }
    /// The source by name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "openlibrary" => Some(Source::OpenLibrary),
            "google" => Some(Source::GoogleBooks),
            "weread" => Some(Source::WeRead),
            _ => None,
        }
    }
}

/// One GET to make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Which source answers it.
    pub source: Source,
    /// The URL, query string included (and the key, for a source that needs one).
    pub url: String,
}

/// Which sources to ask, and their keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sources {
    /// In order of preference: an edition's fields come from the first source that has them.
    pub order: Vec<Source>,
    /// The Google Books API key; without one Google Books is skipped.
    pub google_key: Option<String>,
    /// The person's WeRead search, an https URL with `{q}` where the keyword goes (their own
    /// skill or proxy, which holds their key); without one WeRead is skipped.
    pub weread_search: Option<String>,
}

impl Default for Sources {
    fn default() -> Self {
        Self {
            order: vec![Source::OpenLibrary, Source::WeRead, Source::GoogleBooks],
            google_key: None,
            weread_search: None,
        }
    }
}

impl Sources {
    /// The sources that will actually be asked (Google Books only with a key, WeRead only with
    /// the person's search).
    pub fn active(&self) -> Vec<Source> {
        self.order
            .iter()
            .copied()
            .filter(|s| match s {
                Source::OpenLibrary => true,
                Source::GoogleBooks => self.google_key.as_deref().is_some_and(|k| !k.is_empty()),
                Source::WeRead => self
                    .weread_search
                    .as_deref()
                    .is_some_and(|u| u.starts_with("https://") && u.contains("{q}")),
            })
            .collect()
    }
}

fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The requests for `q`: by ISBN when there is one, and by title and author.
pub fn requests(q: &Query, sources: &Sources) -> Vec<Request> {
    let title = query_title(&q.title);
    let author = query_author(&q.creator);
    let isbn = q.isbn.as_deref().and_then(isbn13);
    let mut out = Vec::new();
    for source in sources.active() {
        match source {
            Source::OpenLibrary => {
                const FIELDS: &str = "key,title,subtitle,author_name,cover_i,isbn,publisher,first_publish_year,number_of_pages_median,language";
                if let Some(i) = &isbn {
                    out.push(Request { source, url: format!("https://openlibrary.org/search.json?isbn={i}&fields={FIELDS}&limit={LIMIT}") });
                }
                if !title.is_empty() {
                    // `title=` and `author=`: the free-text `q=` finds nothing for Chinese titles.
                    let mut url =
                        format!("https://openlibrary.org/search.json?title={}", enc(&title));
                    if !author.is_empty() {
                        url.push_str(&format!("&author={}", enc(&author)));
                    }
                    url.push_str(&format!("&fields={FIELDS}&limit={LIMIT}"));
                    out.push(Request { source, url });
                }
            }
            Source::WeRead => {
                if !title.is_empty() {
                    let template = sources.weread_search.as_deref().unwrap_or("");
                    out.push(Request {
                        source,
                        url: template.replace("{q}", &enc(&title)),
                    });
                }
            }
            Source::GoogleBooks => {
                let key = sources.google_key.as_deref().unwrap_or("");
                const FIELDS: &str = "items(id,volumeInfo(title,subtitle,authors,publisher,publishedDate,pageCount,language,industryIdentifiers,imageLinks))";
                let tail = format!(
                    "&printType=books&maxResults={LIMIT}&fields={}&key={}",
                    enc(FIELDS),
                    enc(key)
                );
                if let Some(i) = &isbn {
                    out.push(Request {
                        source,
                        url: format!(
                            "https://www.googleapis.com/books/v1/volumes?q=isbn:{i}{tail}"
                        ),
                    });
                }
                if !title.is_empty() {
                    let mut terms = format!("intitle:{}", title);
                    if !author.is_empty() {
                        terms.push_str(&format!(" inauthor:{author}"));
                    }
                    out.push(Request {
                        source,
                        url: format!(
                            "https://www.googleapis.com/books/v1/volumes?q={}{tail}",
                            enc(&terms)
                        ),
                    });
                }
            }
        }
    }
    out
}

/// A cover a source offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cover {
    /// The source.
    pub source: Source,
    /// An `https` image URL, largest the source serves.
    pub url: String,
    /// Open Library's cover ID, which `reading.books` stores as `coverID`.
    pub cover_id: Option<i64>,
}

/// One result from one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The source.
    pub source: Source,
    /// The source's ID: an Open Library work key (`/works/OL…W`) or a Google volume ID.
    pub id: String,
    /// Title (and subtitle, after a colon).
    pub title: String,
    /// Authors, joined with ", ".
    pub creator: String,
    /// ISBN-13s (ISBN-10s converted).
    pub isbns: Vec<String>,
    /// Publisher.
    pub publisher: Option<String>,
    /// Year first published (Open Library) or of this edition (Google).
    pub year: Option<i64>,
    /// Pages.
    pub pages: Option<i64>,
    /// Language code(s) as the source gives them.
    pub language: Option<String>,
    /// The cover, if the source has one.
    pub cover: Option<Cover>,
    /// The source's own order, from 0.
    pub rank: usize,
}

/// Read one source's answer. A body that isn't the source's shape is an error sentence.
pub fn parse(source: Source, body: &[u8]) -> Result<Vec<Candidate>, String> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|_| format!("{} answered with something other than JSON", source.name()))?;
    if let Some(e) = v.get("error") {
        return Err(format!(
            "{} refused: {}",
            source.name(),
            e["message"].as_str().unwrap_or("error")
        ));
    }
    let text = |v: &Value| {
        v.as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let mut out = Vec::new();
    match source {
        Source::OpenLibrary => {
            for (rank, d) in v["docs"].as_array().into_iter().flatten().enumerate() {
                let (Some(id), Some(title)) = (text(&d["key"]), text(&d["title"])) else {
                    continue;
                };
                let cover_id = d["cover_i"].as_i64().filter(|i| *i > 0);
                out.push(Candidate {
                    source,
                    id,
                    title: with_subtitle(&title, text(&d["subtitle"])),
                    creator: strings(&d["author_name"]).join(", "),
                    isbns: dedup(
                        strings(&d["isbn"])
                            .iter()
                            .filter_map(|s| isbn13(s))
                            .collect(),
                    ),
                    publisher: strings(&d["publisher"]).into_iter().next(),
                    year: d["first_publish_year"].as_i64(),
                    pages: d["number_of_pages_median"].as_i64().filter(|p| *p > 0),
                    language: Some(strings(&d["language"]).join(",")).filter(|s| !s.is_empty()),
                    cover: cover_id.map(|id| Cover {
                        source,
                        url: format!("https://covers.openlibrary.org/b/id/{id}-L.jpg"),
                        cover_id: Some(id),
                    }),
                    rank,
                });
            }
        }
        Source::GoogleBooks => {
            for (rank, item) in v["items"].as_array().into_iter().flatten().enumerate() {
                let i = &item["volumeInfo"];
                let (Some(id), Some(title)) = (text(&item["id"]), text(&i["title"])) else {
                    continue;
                };
                let isbns = i["industryIdentifiers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|x| x["identifier"].as_str().and_then(isbn13))
                    .collect();
                let links = &i["imageLinks"];
                let image = [
                    "extraLarge",
                    "large",
                    "medium",
                    "thumbnail",
                    "smallThumbnail",
                ]
                .iter()
                .find_map(|k| text(&links[*k]));
                out.push(Candidate {
                    source,
                    id,
                    title: with_subtitle(&title, text(&i["subtitle"])),
                    creator: strings(&i["authors"]).join(", "),
                    isbns: dedup(isbns),
                    publisher: text(&i["publisher"]),
                    year: i["publishedDate"]
                        .as_str()
                        .and_then(|d| d.get(..4))
                        .and_then(|y| y.parse().ok()),
                    pages: i["pageCount"].as_i64().filter(|p| *p > 0),
                    language: text(&i["language"]),
                    cover: image.and_then(|u| google_image(&u)).map(|url| Cover {
                        source,
                        url,
                        cover_id: None,
                    }),
                    rank,
                });
            }
        }
        Source::WeRead => {
            let mut books = Vec::new();
            weread_books(&v, &mut books, 0);
            for (rank, b) in books.into_iter().enumerate() {
                let id = text(&b["bookId"]).or_else(|| b["bookId"].as_i64().map(|n| n.to_string()));
                let (Some(id), Some(title)) = (id, text(&b["title"])) else {
                    continue;
                };
                out.push(Candidate {
                    source,
                    id,
                    title,
                    creator: text(&b["author"]).unwrap_or_default(),
                    isbns: b["isbn"].as_str().and_then(isbn13).into_iter().collect(),
                    publisher: text(&b["publisher"]),
                    year: b["publishTime"]
                        .as_str()
                        .and_then(|d| d.get(..4))
                        .and_then(|y| y.parse().ok()),
                    pages: None,
                    language: Some("zh".into()),
                    cover: text(&b["cover"])
                        .and_then(|u| weread_cover(&u))
                        .map(|url| Cover {
                            source,
                            url,
                            cover_id: None,
                        }),
                    rank,
                });
            }
        }
    }
    Ok(out)
}

/// Every object in a WeRead answer that names a book (`bookId` and `title`), in order, however
/// deep the answer nests them (`books[].bookInfo`, `results[].books[]`, a skill's flat list).
fn weread_books<'a>(v: &'a Value, out: &mut Vec<&'a Value>, depth: usize) {
    if depth > 6 || out.len() >= LIMIT {
        return;
    }
    match v {
        Value::Object(o) if o.contains_key("bookId") && o.contains_key("title") => out.push(v),
        Value::Object(o) => o.values().for_each(|x| weread_books(x, out, depth + 1)),
        Value::Array(a) => a.iter().for_each(|x| weread_books(x, out, depth + 1)),
        _ => {}
    }
}

/// A catalogue's image address over https (`http://` becomes `https://`); `None` for anything else.
fn https(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    Some(format!("https://{rest}"))
}

/// WeRead's cover over https, at its larger size (`t9_` rather than the list's `s_`).
fn weread_cover(url: &str) -> Option<String> {
    Some(https(url)?.replace("/s_", "/t9_"))
}

fn with_subtitle(title: &str, subtitle: Option<String>) -> String {
    match subtitle {
        Some(s) => format!("{title}: {s}"),
        None => title.to_string(),
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| {
            s.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .collect()
}

fn dedup(mut v: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    v.retain(|s| seen.insert(s.clone()));
    v
}

/// Google's image link over https, without the page-curl effect.
fn google_image(url: &str) -> Option<String> {
    Some(https(url)?.replace("&edge=curl", ""))
}

/// How sure a match is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// Neither the ISBN nor the title and author agree: a person decides.
    Unsure,
    /// Same title (subtitle aside) and an author in common.
    Likely,
    /// Shares the book's ISBN.
    Sure,
}

impl Confidence {
    /// `sure`, `likely` or `unsure`.
    pub fn name(self) -> &'static str {
        match self {
            Confidence::Sure => "sure",
            Confidence::Likely => "likely",
            Confidence::Unsure => "unsure",
        }
    }
}

/// One edition: candidates from any sources that share an ISBN, merged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edition {
    /// The candidates, in source preference order.
    pub from: Vec<Candidate>,
    /// How well it matches the query.
    pub confidence: Confidence,
}

impl Edition {
    fn first<T>(&self, f: impl Fn(&Candidate) -> Option<T>) -> Option<T> {
        self.from.iter().find_map(f)
    }
    /// Title from the preferred source.
    pub fn title(&self) -> String {
        self.from
            .first()
            .map(|c| c.title.clone())
            .unwrap_or_default()
    }
    /// Every cover offered, preferred source first.
    pub fn covers(&self) -> Vec<&Cover> {
        self.from.iter().filter_map(|c| c.cover.as_ref()).collect()
    }
    /// The source's ID for `source`, if it is among them.
    pub fn id(&self, source: Source) -> Option<&str> {
        self.from
            .iter()
            .find(|c| c.source == source)
            .map(|c| c.id.as_str())
    }
    /// Open Library's cover ID, the one `reading.books` stores today.
    pub fn open_library_cover(&self) -> Option<i64> {
        self.first(|c| c.cover.as_ref().and_then(|v| v.cover_id))
    }
    /// The edition as JSON (what the FFI, the CLI's `--json` and agents see).
    pub fn to_json(&self) -> Value {
        let mut ids = Map::new();
        for c in &self.from {
            ids.entry(c.source.name()).or_insert(json!(c.id));
        }
        let isbns: Vec<String> = dedup(self.from.iter().flat_map(|c| c.isbns.clone()).collect());
        json!({
            "title": self.title(),
            "creator": self.first(|c| Some(c.creator.clone()).filter(|s| !s.is_empty())),
            "isbn": isbns.first(),
            "isbns": isbns,
            "publisher": self.first(|c| c.publisher.clone()),
            "year": self.first(|c| c.year),
            "pages": self.first(|c| c.pages),
            "language": self.first(|c| c.language.clone()),
            "ids": ids,
            "covers": self.covers().iter().map(|c| json!({"source": c.source.name(), "url": c.url, "coverID": c.cover_id})).collect::<Vec<_>>(),
            "confidence": self.confidence.name(),
            "attribution": self.from.iter().map(attribution).collect::<Vec<_>>(),
        })
    }
}

/// The source's credit and link back, which Google Books' terms require beside its results.
fn attribution(c: &Candidate) -> Value {
    match c.source {
        Source::OpenLibrary => {
            json!({"source": "openlibrary", "label": "Open Library", "link": format!("https://openlibrary.org{}", c.id)})
        }
        Source::GoogleBooks => {
            json!({"source": "google", "label": "Powered by Google", "link": format!("https://books.google.com/books?id={}", enc(&c.id))})
        }
        Source::WeRead => json!({"source": "weread", "label": "WeRead", "link": Value::Null}),
    }
}

/// Merge candidates that share an ISBN (Open Library's work keys stay separate from each other)
/// and rank the editions for `q`, best first.
pub fn rank(q: &Query, candidates: Vec<Candidate>, sources: &Sources) -> Vec<Edition> {
    let pref = |s: Source| {
        sources
            .order
            .iter()
            .position(|o| *o == s)
            .unwrap_or(usize::MAX)
    };
    let mut candidates = candidates;
    candidates.sort_by_key(|c| (pref(c.source), c.rank));
    let mut editions: Vec<Edition> = Vec::new();
    for c in candidates {
        // The same source's ID twice (asked by ISBN and by title): keep the first.
        if editions
            .iter()
            .any(|e| e.from.iter().any(|x| x.source == c.source && x.id == c.id))
        {
            continue;
        }
        let joins = editions.iter_mut().find(|e| {
            !e.from.iter().any(|x| x.source == c.source)
                && e.from
                    .iter()
                    .any(|x| x.isbns.iter().any(|i| c.isbns.contains(i)))
        });
        match joins {
            Some(e) => e.from.push(c),
            None => editions.push(Edition {
                from: vec![c],
                confidence: Confidence::Unsure,
            }),
        }
    }
    let want_isbn = q.isbn.as_deref().and_then(isbn13);
    let want_title = norm_title(&q.title);
    let want_authors = authors(&q.creator);
    let cjk_book = has_cjk(&q.title);
    for e in &mut editions {
        e.confidence = if want_isbn
            .as_ref()
            .is_some_and(|i| e.from.iter().any(|c| c.isbns.contains(i)))
        {
            Confidence::Sure
        } else if !want_title.is_empty()
            && e.from.iter().any(|c| {
                norm_title(&c.title) == want_title
                    && shares_author(&want_authors, &authors(&c.creator))
            })
        {
            Confidence::Likely
        } else {
            Confidence::Unsure
        };
    }
    editions.sort_by_key(|e| {
        let best = e.from.first();
        (
            std::cmp::Reverse(e.confidence),
            e.covers().is_empty(),
            best.is_some_and(|c| has_cjk(&c.title) != cjk_book),
            std::cmp::Reverse(e.from.iter().map(completeness).max().unwrap_or(0)),
            best.map_or(usize::MAX, |c| pref(c.source)),
            best.map_or(usize::MAX, |c| c.rank),
        )
    });
    editions
}

fn completeness(c: &Candidate) -> usize {
    [
        !c.isbns.is_empty(),
        c.publisher.is_some(),
        c.year.is_some(),
        c.pages.is_some(),
        c.cover.is_some(),
    ]
    .iter()
    .filter(|b| **b)
    .count()
}

/// The edition an automatic fill may take: the best one, if it is `sure` or `likely` and has a
/// cover. Anything weaker is left for a person to pick.
pub fn automatic(editions: &[Edition]) -> Option<&Edition> {
    editions
        .first()
        .filter(|e| e.confidence >= Confidence::Likely && !e.covers().is_empty())
}

// ---- Matching text --------------------------------------------------------------------------

fn has_cjk(s: &str) -> bool {
    s.chars().any(|c| matches!(c as u32, 0x3040..=0x30FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0xAC00..=0xD7AF))
}

/// The title as sent: book-title marks and a subtitle removed.
fn query_title(title: &str) -> String {
    let t: String = title.nfkc().collect();
    let t = t.trim().trim_start_matches('《').trim_end_matches('》');
    main_title(t).trim().to_string()
}

fn main_title(t: &str) -> &str {
    // A subtitle after a colon, a dash or an opening bracket, when something comes before it.
    let cut = t
        .char_indices()
        .find(|(i, c)| *i > 0 && matches!(c, ':' | '：' | '(' | '（' | '—' | '–' | '['))
        .map(|(i, _)| i);
    cut.map_or(t, |i| &t[..i])
}

/// The title compared: main title, case and punctuation folded.
pub fn norm_title(title: &str) -> String {
    let t: String = title.nfkc().collect::<String>().to_lowercase();
    let t = t.trim().trim_start_matches('《').trim_end_matches('》');
    let main = main_title(t);
    let folded: String = main.chars().filter(|c| c.is_alphanumeric()).collect();
    folded
        .strip_prefix("the")
        .filter(|r| !r.is_empty() && !has_cjk(r))
        .map_or(folded.clone(), str::to_string)
}

/// The author as sent: the first named author, without a nationality mark or a role.
fn query_author(creator: &str) -> String {
    authors(creator)
        .into_iter()
        .next()
        .map(|a| a.display)
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
struct Author {
    display: String,
    /// Latin words of three letters or more, lower-cased; or the whole CJK name.
    keys: Vec<String>,
}

/// Roles that follow a name in Chinese and Japanese catalogues.
const ROLES: [&str; 10] = [
    "主编", "编著", "编译", "原著", "著", "编", "译", "绘", "等", "撰",
];

fn authors(creator: &str) -> Vec<Author> {
    let c: String = creator.nfkc().collect();
    let mut out = Vec::new();
    for part in c
        .split([',', ';', '、', '&', '，', '；', '/'])
        .flat_map(|p| p.split(" and "))
    {
        let mut name = part.trim().to_string();
        // A nationality or dynasty mark before the name: [美] 〔英〕 (日) 【清】
        while let Some(rest) = strip_mark(&name) {
            name = rest;
        }
        let mut changed = true;
        while changed {
            changed = false;
            for r in ROLES {
                if let Some(rest) = name.trim_end().strip_suffix(r) {
                    if !rest.trim().is_empty() {
                        name = rest.trim_end().to_string();
                        changed = true;
                    }
                }
            }
        }
        let name = name.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let keys = if has_cjk(&name) {
            vec![name.chars().filter(|c| c.is_alphanumeric()).collect()]
        } else {
            name.to_lowercase()
                .split(|c: char| !c.is_alphanumeric())
                .filter(|w| w.chars().count() >= 3)
                .map(str::to_string)
                .collect()
        };
        out.push(Author {
            display: name,
            keys,
        });
    }
    out
}

fn strip_mark(name: &str) -> Option<String> {
    let pairs = [
        ('[', ']'),
        ('〔', '〕'),
        ('(', ')'),
        ('【', '】'),
        ('<', '>'),
    ];
    let first = name.chars().next()?;
    let (_, close) = pairs.iter().find(|(o, _)| *o == first)?;
    let end = name.find(*close)?;
    let rest = name[end + close.len_utf8()..].trim().to_string();
    (!rest.is_empty()).then_some(rest)
}

fn shares_author(want: &[Author], got: &[Author]) -> bool {
    if want.is_empty() {
        return false;
    }
    want.iter().any(|w| {
        got.iter().any(|g| {
            w.keys.iter().any(|k| {
                g.keys.iter().any(|h| {
                    if has_cjk(k) || has_cjk(h) {
                        !k.is_empty()
                            && !h.is_empty()
                            && (k.contains(h.as_str()) || h.contains(k.as_str()))
                    } else {
                        k == h
                    }
                })
            })
        })
    })
}

/// An ISBN-10 or ISBN-13 (hyphens and spaces allowed) as a checked ISBN-13.
pub fn isbn13(raw: &str) -> Option<String> {
    let s: String = raw
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .collect::<String>()
        .to_uppercase();
    let digit = |c: char| c.to_digit(10);
    match s.len() {
        13 if s.chars().all(|c| c.is_ascii_digit()) => {
            let sum: u32 = s
                .chars()
                .enumerate()
                .map(|(i, c)| digit(c).unwrap_or(0) * if i % 2 == 0 { 1 } else { 3 })
                .sum();
            (sum % 10 == 0).then_some(s)
        }
        10 if s[..9].chars().all(|c| c.is_ascii_digit())
            && s[9..].chars().all(|c| c.is_ascii_digit() || c == 'X') =>
        {
            let sum: u32 = s
                .chars()
                .enumerate()
                .map(|(i, c)| (10 - i as u32) * if c == 'X' { 10 } else { digit(c).unwrap_or(0) })
                .sum();
            if sum % 11 != 0 {
                return None;
            }
            let body = format!("978{}", &s[..9]);
            let check: u32 = body
                .chars()
                .enumerate()
                .map(|(i, c)| digit(c).unwrap_or(0) * if i % 2 == 0 { 1 } else { 3 })
                .sum();
            Some(format!("{body}{}", (10 - check % 10) % 10))
        }
        _ => None,
    }
}

// ---- Filling a library ----------------------------------------------------------------------

/// Fetches one URL for a lookup. An error is a sentence (the source wasn't reached).
pub trait Fetch {
    /// GET `url`: status and body.
    fn get(&mut self, url: &str) -> Result<(u16, Vec<u8>), String>;
}

/// Ask every source for `q` and rank what they answer. A source that fails is reported in the
/// second value, and the others still count.
pub fn search(fetch: &mut dyn Fetch, q: &Query, sources: &Sources) -> (Vec<Edition>, Vec<String>) {
    let mut found = Vec::new();
    let mut failures = Vec::new();
    for r in requests(q, sources) {
        match fetch.get(&r.url) {
            Ok((200, body)) => match parse(r.source, &body) {
                Ok(c) => found.extend(c),
                Err(e) => failures.push(e),
            },
            Ok((status, _)) => failures.push(format!("{} answered {status}", r.source.name())),
            Err(e) => failures.push(e),
        }
    }
    let mut failures = dedup(failures);
    failures.truncate(8);
    (rank(q, found, sources), failures)
}

/// How to run `fill`.
#[derive(Debug, Clone, Default)]
pub struct FillOptions {
    /// Look and report; write nothing.
    pub dry_run: bool,
    /// Also check books that already have a cover: is the filled edition still the best `sure`
    /// or `likely` match? Never rewrites one; it lists the doubtful ones for a person.
    pub check_filled: bool,
    /// At most this many books looked up (0: all).
    pub limit: usize,
    /// The sources.
    pub sources: Sources,
}

fn has_cover(book: &Value) -> bool {
    book["coverID"].as_i64().is_some_and(|c| c > 0) || book["cover"].is_object()
}

/// Whether an automatic pass looks this book up (`detail` is the `book` query's value): it has a
/// title and no cover yet, or `check_filled` asks about the covers already there.
pub fn wants_lookup(detail: &Value, check_filled: bool) -> bool {
    let book = &detail["book"];
    (check_filled || !has_cover(book))
        && book["title"].as_str().is_some_and(|t| !t.trim().is_empty())
}

/// What an automatic pass does with one book.
#[derive(Debug, Clone, PartialEq)]
pub enum Fill {
    /// Write `input` with `editBook`; `entry` is its line in the report.
    Write {
        /// The `editBook` payload: blanks only, against the head it was decided on.
        input: Value,
        /// The write's request ID.
        request: String,
        /// The report's line.
        entry: Value,
    },
    /// No edition is sure enough: a person decides.
    NeedsALook(Value),
    /// The cover already there matches none of the sure or likely editions.
    Doubtful(Value),
    /// The cover already there still matches.
    Settled,
}

/// Decide one book from its detail and its ranked editions (`Edition::to_json`, best first).
/// Only blanks are filled, and only from a `sure` or `likely` edition that has a cover.
pub fn fill_book(detail: &Value, editions: &[Value]) -> Fill {
    let book = &detail["book"];
    let id = &book["id"];
    let trusted = |e: &Value| e["confidence"] == "sure" || e["confidence"] == "likely";
    let covers = |e: &Value| e["covers"].as_array().cloned().unwrap_or_default();
    let open_library = Source::OpenLibrary.name();
    if has_cover(book) {
        // Is the edition behind this cover still a sure or likely match?
        let (key, cover, linked) = (&book["catalogKey"], &book["coverID"], &book["cover"]);
        let ok = editions.iter().any(|e| {
            trusted(e)
                && ((key.is_string() && e["ids"][open_library] == *key)
                    || covers(e).iter().any(|c| {
                        (cover.is_i64() && c["coverID"] == *cover)
                            || (linked["url"].is_string() && c["url"] == linked["url"])
                    })
                    || linked["source"].as_str().is_some_and(|s| {
                        linked["id"].is_string() && e["ids"][s] == linked["id"]
                    }))
        });
        return if ok {
            Fill::Settled
        } else {
            Fill::Doubtful(json!({"id": id, "title": book["title"], "creator": book["creator"], "coverID": cover, "catalogKey": key, "best": editions.first()}))
        };
    }
    let Some(e) = editions
        .first()
        .filter(|e| trusted(e) && !covers(e).is_empty())
    else {
        return Fill::NeedsALook(
            json!({"id": id, "title": book["title"], "creator": book["creator"], "options": editions.iter().take(3).collect::<Vec<_>>()}),
        );
    };
    let mut patch = edition_fields(e, None);
    // The book has no cover (checked above); every other field is written only where it is blank.
    patch.retain(|field, value| {
        !value.is_null()
            && (matches!(field.as_str(), "coverID" | "cover") || book[field.as_str()].is_null())
    });
    if e["confidence"] == "sure" {
        // A sure match already shares the book's ISBN.
        patch.remove("isbn");
    }
    let mut input = Value::Object(patch.clone());
    input["id"] = id.clone();
    let head = detail["heads"]["metadata"].as_str();
    if let Some(head) = head {
        input["expect"] = json!(head);
    }
    Fill::Write {
        input,
        request: format!(
            "lookup-fill-{}-{}",
            id.as_str().unwrap_or(""),
            head.unwrap_or("")
        ),
        entry: json!({"id": id, "title": book["title"], "set": patch, "confidence": e["confidence"], "edition": e["ids"][open_library]}),
    }
}

/// The `editBook` payload for the edition a person picked: its cover (`cover_url` when they chose
/// among several), catalogue key, ISBN, year and pages replace the book's. What the edition does
/// not say stays, and the title and author are always the person's own.
pub fn pick_edition(detail: &Value, edition: &Value, cover_url: Option<&str>) -> Value {
    let mut fields = edition_fields(edition, cover_url);
    let own = detail["book"]["isbn"].as_str().and_then(isbn13);
    if own.is_some_and(|i| strings(&edition["isbns"]).contains(&i)) {
        // The edition carries the book's own ISBN among others: that one stays.
        fields.remove("isbn");
    }
    let mut input = Value::Object(fields);
    input["id"] = detail["book"]["id"].clone();
    if let Some(head) = detail["heads"]["metadata"].as_str() {
        input["expect"] = json!(head);
    }
    input
}

/// The book fields an edition gives. A cover is Open Library's `coverID`, or another source's by
/// address (`cover`, never a copy); the one not used is null, so a book has one cover.
fn edition_fields(e: &Value, cover_url: Option<&str>) -> Map<String, Value> {
    let mut out = Map::new();
    let covers = e["covers"].as_array().map_or(&[][..], Vec::as_slice);
    let cover = match cover_url {
        Some(url) => covers.iter().find(|c| c["url"] == url),
        None => covers
            .iter()
            .find(|c| c["coverID"].is_i64())
            .or(covers.first()),
    };
    if let Some(c) = cover {
        let mut linked = Value::Null;
        if !c["coverID"].is_i64() {
            linked = json!({"url": c["url"], "source": c["source"]});
            if let Some(id) = c["source"].as_str().and_then(|s| e["ids"][s].as_str()) {
                linked["id"] = json!(id);
            }
        }
        out.insert("coverID".into(), c["coverID"].clone());
        out.insert("cover".into(), linked);
    }
    let key = &e["ids"][Source::OpenLibrary.name()];
    for (field, value) in [
        ("catalogKey", key),
        ("isbn", &e["isbn"]),
        ("publicationYear", &e["year"]),
        ("pages", &e["pages"]),
    ] {
        if !value.is_null() {
            out.insert(field.into(), value.clone());
        }
    }
    out
}

/// Fill blank cover, ISBN, catalogue key, year and pages from the automatic edition, for books
/// with no cover. A value the library already has is never replaced. Returns the report: every
/// write (so it can be undone), every book left for a person (`needsALook`) and, with
/// `check_filled`, filled covers that look wrong (`doubtful`).
pub fn fill(
    host: &mut dyn Host,
    fetch: &mut dyn Fetch,
    options: &FillOptions,
) -> Result<Value, HostError> {
    let mut ids = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut input = json!({"limit": 100});
        if let Some(c) = &cursor {
            input["cursor"] = json!(c);
        }
        let page = read(host, "books", input)?;
        for row in page["rows"].as_array().into_iter().flatten() {
            if let Some(id) = row["id"].as_str() {
                ids.push(id.to_string());
            }
        }
        match page["next"].as_str() {
            Some(n) => cursor = Some(n.to_string()),
            None => break,
        }
    }
    let (mut looked, mut writes, mut looks, mut doubtful, mut failures) =
        (0usize, Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut wrote = false;
    for id in ids {
        if options.limit > 0 && looked >= options.limit {
            break;
        }
        let detail = read(host, "book", json!({"id": id}))?;
        let book = &detail["book"];
        if !wants_lookup(&detail, options.check_filled) {
            continue;
        }
        let q = Query::from_book(book);
        looked += 1;
        let (editions, failed) = search(fetch, &q, &options.sources);
        failures.extend(failed.into_iter().map(|f| json!({"id": id, "detail": f})));
        let editions: Vec<Value> = editions.iter().map(Edition::to_json).collect();
        let (input, request, mut entry) = match fill_book(&detail, &editions) {
            Fill::Write {
                input,
                request,
                entry,
            } => (input, request, entry),
            Fill::NeedsALook(row) => {
                looks.push(row);
                continue;
            }
            Fill::Doubtful(row) => {
                doubtful.push(row);
                continue;
            }
            Fill::Settled => continue,
        };
        if options.dry_run {
            writes.push(entry);
            continue;
        }
        match host.call(&format!("{BOOKS}__editBook"), input, Some(&request)) {
            Ok(CallResult::Written { operation, .. }) => {
                wrote = true;
                entry["operation"] = json!(operation);
                writes.push(entry);
            }
            Ok(_) => failures.push(json!({"id": id, "detail": "editBook was not written"})),
            Err(err) => failures
                .push(json!({"id": id, "detail": format!("{}: {}", err.reason, err.detail)})),
        }
        if writes.len() % 50 == 0 {
            host.checkpoint()?;
        }
    }
    if wrote {
        host.checkpoint()?;
    }
    Ok(json!({
        "ok": true,
        "dryRun": options.dry_run,
        "wrote": wrote,
        "sources": options.sources.active().iter().map(|s| s.name()).collect::<Vec<_>>(),
        "looked": looked,
        "filled": writes,
        "needsALook": looks,
        "doubtful": doubtful,
        "failures": failures,
    }))
}

fn read(host: &mut dyn Host, query: &str, input: Value) -> Result<Value, HostError> {
    match host.call(&format!("{BOOKS}__{query}"), input, None)? {
        CallResult::Read { value } if value.get("value").is_some() => Ok(value["value"].clone()),
        CallResult::Read { value } => Err(HostError {
            reason: value["reason"].as_str().unwrap_or("refused").to_string(),
            detail: format!("`{query}` was refused"),
        }),
        _ => Err(HostError {
            reason: "notAQuery".into(),
            detail: format!("`{query}` did not answer as a query"),
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn q(title: &str, creator: &str, isbn: Option<&str>) -> Query {
        Query {
            title: title.into(),
            creator: creator.into(),
            isbn: isbn.map(str::to_string),
        }
    }

    #[test]
    fn isbn10_becomes_13() {
        assert_eq!(isbn13("0-14-032872-6").as_deref(), Some("9780140328721"));
        assert_eq!(isbn13("9787506365437").as_deref(), Some("9787506365437"));
        assert_eq!(isbn13("9787506365438"), None);
    }

    #[test]
    fn requests_carry_only_title_author_isbn() {
        let mut s = Sources::default();
        assert_eq!(
            requests(&q("活着", "余华 著", None), &s).len(),
            1,
            "Google Books is skipped without a key"
        );
        s.google_key = Some("K".into());
        let r = requests(
            &q("《活着》", "[美] 余华 著", Some("978-7-5063-6543-7")),
            &s,
        );
        assert_eq!(r.len(), 4);
        assert!(
            r[1].url.contains(&format!("title={}", enc("活着")))
                && r[1].url.contains(&format!("author={}", enc("余华")))
        );
        assert!(r[2].url.contains("isbn:9787506365437") && r[2].url.ends_with("&key=K"));
        assert!(r.iter().all(|r| r.url.starts_with("https://")));
    }

    #[test]
    fn chinese_names_and_titles_fold() {
        assert_eq!(
            norm_title("置身事内：中国政府与经济发展"),
            norm_title("置身事内")
        );
        assert_eq!(
            norm_title("The Power Broker: Robert Moses"),
            norm_title("Power Broker")
        );
        let a = authors("[美] 黄仁宇 著, 某某 译");
        assert_eq!(a[0].display, "黄仁宇");
        assert!(shares_author(&authors("黄仁宇"), &authors("(美)黄仁宇")));
        assert!(!shares_author(&authors("余华"), &authors("莫言")));
        assert!(shares_author(
            &authors("Robert A. Caro"),
            &authors("Robert Caro")
        ));
    }

    fn ol(body: Value) -> Vec<Candidate> {
        parse(Source::OpenLibrary, body.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn ranks_sure_then_likely_and_merges_by_isbn() {
        let mut c = ol(json!({"docs": [
            {"key": "/works/OL2W", "title": "活着", "author_name": ["余华"], "cover_i": 2, "isbn": ["9787506365437"]},
            {"key": "/works/OL1W", "title": "To Live", "author_name": ["Yu Hua"], "cover_i": 1},
        ]}));
        c.extend(parse(Source::GoogleBooks, json!({"items": [
            {"id": "g1", "volumeInfo": {"title": "活着", "authors": ["余华"], "industryIdentifiers": [{"type": "ISBN_13", "identifier": "9787506365437"}], "imageLinks": {"thumbnail": "http://books.google.com/x?id=g1&edge=curl"}}},
        ]}).to_string().as_bytes()).unwrap());
        let s = Sources {
            google_key: Some("K".into()),
            ..Sources::default()
        };
        let e = rank(&q("活着", "余华", Some("9787506365437")), c.clone(), &s);
        assert_eq!(e[0].confidence, Confidence::Sure);
        assert_eq!(e[0].from.len(), 2, "Open Library and Google merged by ISBN");
        assert_eq!(e[0].covers()[1].url, "https://books.google.com/x?id=g1");
        assert_eq!(e[1].confidence, Confidence::Unsure);
        let e = rank(&q("活着", "余华 著", None), c, &s);
        assert_eq!(e[0].confidence, Confidence::Likely);
        assert_eq!(automatic(&e).and_then(Edition::open_library_cover), Some(2));
    }

    #[test]
    fn a_wrong_book_is_never_automatic() {
        let c = ol(
            json!({"docs": [{"key": "/works/OL9W", "title": "Atomic Habits Workbook", "author_name": ["Someone Else"], "cover_i": 9}]}),
        );
        let e = rank(
            &q("Atomic Habits", "James Clear", None),
            c,
            &Sources::default(),
        );
        assert!(automatic(&e).is_none());
    }

    #[test]
    fn weread_is_likely_at_best_and_only_with_the_persons_search() {
        let mut s = Sources::default();
        assert!(!s.active().contains(&Source::WeRead));
        s.weread_search = Some("https://skill.example/search?keyword={q}".into());
        let r = requests(&q("活着", "余华", Some("9787506365437")), &s);
        let want = format!("https://skill.example/search?keyword={}", enc("活着"));
        assert!(r
            .iter()
            .any(|r| r.source == Source::WeRead && r.url == want));
        let body = json!({"books": [{"bookInfo": {"bookId": "123", "title": "活着", "author": "余华", "cover": "http://cdn.example/cover/s_x.jpg"}}]}).to_string();
        let c = parse(Source::WeRead, body.as_bytes()).unwrap();
        assert_eq!(
            c[0].cover.as_ref().map(|c| c.url.as_str()),
            Some("https://cdn.example/cover/t9_x.jpg")
        );
        let e = rank(&q("活着", "余华 著", Some("9787506365437")), c, &s);
        assert_eq!(e[0].confidence, Confidence::Likely);
    }

    #[test]
    fn a_cover_is_an_https_address_or_none() {
        let cover = |source, url: &str| {
            let body = match source {
                Source::WeRead => json!({"books": [{"bookId": "1", "title": "T", "cover": url}]}),
                _ => {
                    json!({"items": [{"id": "1", "volumeInfo": {"title": "T", "imageLinks": {"thumbnail": url}}}]})
                }
            };
            let mut found = parse(source, body.to_string().as_bytes()).unwrap();
            found.remove(0).cover.map(|c| c.url)
        };
        for source in [Source::GoogleBooks, Source::WeRead] {
            let kept = Some("https://cdn.example/a.jpg".to_string());
            assert_eq!(cover(source, "http://cdn.example/a.jpg"), kept);
            assert_eq!(cover(source, "https://cdn.example/a.jpg"), kept);
            for url in [
                "//cdn.example/a.jpg",
                "data:image/png;base64,AA",
                "ftp://cdn.example/a.jpg",
                "a.jpg",
            ] {
                assert_eq!(cover(source, url), None, "{url}");
            }
        }
    }

    struct WeReadOnly;
    impl Fetch for WeReadOnly {
        fn get(&mut self, url: &str) -> Result<(u16, Vec<u8>), String> {
            let body = if url.starts_with("https://skill.example/") {
                json!({"books": [{"bookId": "w1", "title": "我与地坛", "author": "史铁生", "cover": "https://cdn.example/s_w1.jpg"}]})
            } else {
                json!({"docs": []})
            };
            Ok((200, body.to_string().into_bytes()))
        }
    }

    #[test]
    fn a_weread_cover_is_written_as_a_link() {
        let mut shelf = Shelf {
            books: vec![json!({"id": "a", "title": "我与地坛", "creator": "史铁生 著"})],
            written: vec![],
        };
        let sources = Sources {
            weread_search: Some("https://skill.example/s?k={q}".into()),
            ..Sources::default()
        };
        fill(
            &mut shelf,
            &mut WeReadOnly,
            &FillOptions {
                sources,
                ..FillOptions::default()
            },
        )
        .unwrap();
        let want = json!({"id": "a", "cover": {"url": "https://cdn.example/t9_w1.jpg", "source": "weread", "id": "w1"}, "expect": "h1"});
        assert_eq!(shelf.written, vec![want]);
    }

    #[test]
    fn refused_answer_is_an_error() {
        let body = json!({"error": {"code": 429, "message": "Quota exceeded"}}).to_string();
        assert!(parse(Source::GoogleBooks, body.as_bytes())
            .unwrap_err()
            .contains("Quota"));
    }

    struct Shelf {
        books: Vec<Value>,
        written: Vec<Value>,
    }
    impl Host for Shelf {
        fn call(
            &mut self,
            tool: &str,
            input: Value,
            _: Option<&str>,
        ) -> Result<CallResult, HostError> {
            let value = match tool {
                "reading.books__books" => {
                    json!({"value": {"rows": self.books.iter().map(|b| json!({"id": b["id"]})).collect::<Vec<_>>()}})
                }
                "reading.books__book" => {
                    let b = self
                        .books
                        .iter()
                        .find(|b| b["id"] == input["id"])
                        .cloned()
                        .unwrap_or(Value::Null);
                    json!({"value": {"book": b, "heads": {"metadata": "h1"}}})
                }
                "reading.books__editBook" => {
                    self.written.push(input);
                    return Ok(CallResult::Written {
                        namespace: BOOKS.into(),
                        operation: "op".into(),
                        id: None,
                    });
                }
                _ => unreachable!(),
            };
            Ok(CallResult::Read { value })
        }
    }
    struct Canned;
    impl Fetch for Canned {
        fn get(&mut self, url: &str) -> Result<(u16, Vec<u8>), String> {
            let body = if url.contains(&enc("活着")) {
                json!({"docs": [{"key": "/works/OL2W", "title": "活着", "author_name": ["余华"], "cover_i": 2, "first_publish_year": 1993}]})
            } else {
                json!({"docs": [{"key": "/works/OL9W", "title": "Something Else", "author_name": ["Nobody"], "cover_i": 9}]})
            };
            Ok((200, body.to_string().into_bytes()))
        }
    }

    #[test]
    fn fill_writes_blanks_only_and_lists_the_rest() {
        let mut shelf = Shelf {
            books: vec![
                json!({"id": "a", "title": "活着", "creator": "余华", "publicationYear": 2012}),
                json!({"id": "b", "title": "Unknown Book", "creator": "Someone"}),
                json!({"id": "c", "title": "Has Cover", "creator": "X", "coverID": 5, "catalogKey": "/works/OL5W"}),
            ],
            written: vec![],
        };
        let options = FillOptions {
            check_filled: true,
            ..FillOptions::default()
        };
        let report = fill(&mut shelf, &mut Canned, &options).unwrap();
        assert_eq!(
            shelf.written,
            vec![json!({"id": "a", "coverID": 2, "catalogKey": "/works/OL2W", "expect": "h1"})]
        );
        assert_eq!(report["needsALook"][0]["id"], "b");
        assert_eq!(report["doubtful"][0]["id"], "c");
        let dry = fill(
            &mut Shelf {
                written: vec![],
                ..shelf
            },
            &mut Canned,
            &FillOptions {
                dry_run: true,
                ..FillOptions::default()
            },
        )
        .unwrap();
        assert_eq!(dry["filled"].as_array().map(Vec::len), Some(1));
    }
}
