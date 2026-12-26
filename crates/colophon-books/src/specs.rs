use super::*;

pub(super) const STATUSES: [&str; 7] = [
    "unplanned",
    "wantToRead",
    "reading",
    "paused",
    "finished",
    "doneEnough",
    "abandoned",
];
pub(super) const OWNERSHIPS: [&str; 5] = ["owned", "borrowed", "library", "service", "none"];
const FORMATS: [&str; 3] = ["print", "ebook", "audiobook"];
pub(super) fn fields(kind: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    Some(match kind {
        "addBook" => (
            &["id", "title", "creator"],
            &[
                "id",
                "title",
                "creator",
                "isbn",
                "pages",
                "coverID",
                "cover",
                "publicationYear",
                "catalogKey",
            ],
        ),
        "editBook" => (
            &["id"],
            &[
                "id",
                "title",
                "creator",
                "isbn",
                "pages",
                "coverID",
                "cover",
                "publicationYear",
                "catalogKey",
                "expect",
            ],
        ),
        "deleteBook" | "deleteNote" => (&["id"], &["id", "expect"]),
        "setPlan" => (
            &["id", "status"],
            &["id", "status", "started", "finished", "reread", "expect"],
        ),
        "setHolding" => (
            &["id", "ownership"],
            &["id", "ownership", "format", "via", "place", "expect"],
        ),
        "position" => (&["id", "fraction"], &["id", "fraction", "page"]),
        "addNote" => (
            &["id", "book", "text"],
            &["id", "book", "text", "quote", "location"],
        ),
        "editNote" => (&["id", "text"], &["id", "text", "expect"]),
        "resolveNote" => (
            &["id", "text", "expect", "resolves"],
            &["id", "text", "expect", "resolves"],
        ),
        // Keep one plan of a book whose plan changed on two devices: the plan kept, the plan
        // head the person saw and exactly the alternatives they were shown.
        "resolvePlan" => (
            &["id", "status", "expect", "resolves"],
            &["id", "status", "started", "finished", "expect", "resolves"],
        ),
        "setCopyLoan" => (
            &["id", "status", "requestID"],
            &[
                "id",
                "status",
                "requestID",
                "reflection",
                "proposal",
                "expect",
            ],
        ),
        _ => return None,
    })
}
pub(crate) fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control)
}
/// A reading date at the precision the reader knows it: a year (`2019`), a month (`2019-03`) or
/// a day (`2019-03-14`). An imported "read in 2019" stays a year; no day is invented.
pub(super) fn reading_date(s: &str) -> bool {
    let year = |y: &str| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()) && y != "0000";
    if !s.is_ascii() {
        return false;
    }
    match s.len() {
        4 => year(s),
        7 => {
            year(&s[..4])
                && s.as_bytes()[4] == b'-'
                && s[5..].bytes().all(|b| b.is_ascii_digit())
                && s[5..].parse::<u32>().is_ok_and(|m| (1..=12).contains(&m))
        }
        _ => day(s),
    }
}
pub(super) fn day(s: &str) -> bool {
    if s.len() != 10
        || s.as_bytes()[4] != b'-'
        || s.as_bytes()[7] != b'-'
        || !s
            .bytes()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
    {
        return false;
    }
    let y = s[..4].parse::<u32>().unwrap_or(0);
    let m = s[5..7].parse::<usize>().unwrap_or(0);
    let d = s[8..].parse::<u32>().unwrap_or(0);
    let days = [
        0,
        31,
        if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
            29
        } else {
            28
        },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    y > 0 && m > 0 && m <= 12 && d > 0 && d <= days[m]
}
fn integer(v: &Value) -> bool {
    v.as_i64()
        .is_some_and(|n| n.unsigned_abs() <= 9_007_199_254_740_991)
}
/// Validate a books command, including UTF-8 byte limits and Gregorian calendar days.
/// Unknown properties are accepted and retained as extensions.
pub fn validate(kind: &str, payload: &Value) -> bool {
    validate_with_optional_id(kind, payload, false)
}
pub(crate) fn validate_with_optional_id(kind: &str, payload: &Value, optional_id: bool) -> bool {
    let Some((required, defined)) = fields(kind) else {
        return false;
    };
    let Some(p) = payload.as_object() else {
        return false;
    };
    let optional_id = optional_id && matches!(kind, "addBook" | "addNote");
    if required
        .iter()
        .any(|k| !(p.contains_key(*k) || (optional_id && *k == "id")))
    {
        return false;
    }
    p.iter().all(|(k, v)| {
        if !defined.contains(&k.as_str()) {
            return true;
        }
        if v.is_null() {
            return match k.as_str() {
                "expect" => !matches!(kind, "resolveNote" | "resolvePlan"),
                "isbn" | "pages" | "coverID" | "cover" | "publicationYear" | "catalogKey" | "started"
                | "finished" | "page" | "quote" | "location" | "reflection" | "proposal"
                | "format" | "via" | "place" => true,
                _ => false,
            };
        }
        match k.as_str() {
            "id" | "book" | "requestID" | "expect" => v.as_str().is_some_and(valid_id),
            "title" => v
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && s.len() <= 16384),
            "creator" | "location" | "via" => v.as_str().is_some_and(|s| s.len() <= 4096),
            // Where a copy is kept: a short word or a place name, independent of the reading plan.
            "place" => v
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && s.len() <= 256),
            "ownership" => v.as_str().is_some_and(|s| OWNERSHIPS.contains(&s)),
            "format" => v.as_str().is_some_and(|s| FORMATS.contains(&s)),
            "text" | "quote" | "reflection" => v.as_str().is_some_and(|s| s.len() <= 262144),
            "isbn" | "catalogKey" => v.as_str().is_some_and(|s| s.len() <= 4096),
            "pages" => integer(v) && v.as_i64().is_some_and(|n| n > 0),
            "page" => integer(v) && v.as_i64().is_some_and(|n| n >= 0),
            "coverID" | "publicationYear" => integer(v),
            "cover" => cover(v),
            "fraction" => v
                .as_f64()
                .is_some_and(|n| n.is_finite() && (0.0..=1.0).contains(&n)),
            "status" => v.as_str().is_some_and(|s| {
                if kind == "setCopyLoan" {
                    ["needsReturn", "returned"].contains(&s)
                } else {
                    STATUSES.contains(&s)
                }
            }),
            "started" | "finished" => v.as_str().is_some_and(reading_date),
            "reread" => v.is_boolean(),
            "resolves" => v.as_array().is_some_and(|a| {
                a.iter().all(|v| v.as_str().is_some_and(valid_id))
                    && a.windows(2).all(|w| w[0].as_str() < w[1].as_str())
            }),
            _ => true,
        }
    })
}
/// An HTTPS cover image reference with a source and optional source ID.
fn cover(v: &Value) -> bool {
    let Some(o) = v.as_object() else { return false };
    let url = o.get("url").and_then(Value::as_str);
    let source = o.get("source").and_then(Value::as_str);
    o.keys().all(|k| matches!(k.as_str(), "url" | "source" | "id"))
        && url.is_some_and(|u| u.starts_with("https://") && u.len() > 8 && u.len() <= 2048 && !u.chars().any(char::is_whitespace))
        && source.is_some_and(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'))
        && o.get("id").is_none_or(|id| id.as_str().is_some_and(|id| !id.is_empty() && id.len() <= 1024))
}

/// Whether a new write is one this version makes: [`validate`], and a `suggestedBy` it can show. A record from the
/// library is judged by [`validate`] alone, as every build judges it: to refuse a malformed `suggestedBy` there would
/// leave this build with other heads than one that doesn't know the field.
pub fn validate_new(kind: &str, payload: &Value) -> bool {
    validate_input(kind, payload, false)
}
pub(crate) fn validate_input(kind: &str, payload: &Value, optional_id: bool) -> bool {
    validate_with_optional_id(kind, payload, optional_id)
        && payload.get("suggestedBy").is_none_or(|v| match kind {
            "addBook" => suggested_by(v),
            // Null takes it away.
            "editBook" => v.is_null() || suggested_by(v),
            _ => false,
        })
}

/// What suggested a book, as its author says: a `ref` to the record (an episode in `listening.podcasts`, an item in
/// `reading.saved`, ...), a short label a person can read (the show and episode title, or the article title) and, when
/// there is one, its http(s) address. Lengths are in characters, as the schema counts them.
pub(super) fn suggested_by(v: &Value) -> bool {
    let Some(o) = v.as_object() else { return false };
    let text = |k: &str, most: usize| o.get(k).and_then(Value::as_str).filter(|t| t.chars().count() <= most);
    o.keys().all(|k| matches!(k.as_str(), "ref" | "label" | "url"))
        && o.get("ref").is_some_and(|r| colophon_core::v05::kinds::valid_ref(r) && r.get("anchor").is_none())
        && text("label", 1024).is_some_and(|l| !l.trim().is_empty())
        && (!o.contains_key("url")
            || text("url", 2048).is_some_and(|u| {
                let rest = u.strip_prefix("https://").or_else(|| u.strip_prefix("http://"));
                rest.is_some_and(|rest| !rest.is_empty() && !rest.chars().any(char::is_whitespace))
            }))
}
fn suggested_by_schema() -> Value {
    json!({"type":"object","required":["ref","label"],"additionalProperties":false,"properties":{
        "ref":{"type":"object","required":["namespace","kind","id"],"additionalProperties":false,"properties":{
            "namespace":{"type":"string","minLength":1},"kind":{"type":"string","minLength":1},"id":{"type":"string","minLength":1,"maxLength":1024}}},
        "label":{"type":"string","minLength":1,"maxLength":1024,"pattern":"\\S"},
        "url":{"type":"string","maxLength":2048,"pattern":"^https?://\\S+$"}},
        "description":"The record that suggested this book: ref {namespace, kind, id} (an episode in listening.podcasts, an item in reading.saved), a short label (show and episode title, or article title) and its address. It is shown as the word of whoever writes it. An unplanned book added with it is a candidate: keep it with setPlan wantToRead or dismiss it with deleteBook. editBook on a book someone else added makes no candidate of it; null takes it away there"})
}

pub(super) fn operations() -> Vec<Spec> {
    ["addBook","editBook","deleteBook","setPlan","setHolding","position","addNote","editNote","resolveNote","deleteNote","setCopyLoan","resolvePlan"].into_iter().map(|kind| {
        let (required,defined)=fields(kind).unwrap_or((&[],&[]));
        let mut properties=Map::new();
        for k in defined {
            let mut schema=match *k {
                "id"|"book"|"requestID"|"expect"=>json!({"type":"string","minLength":1,"maxLength":1024,"x-maxUtf8Bytes":1024,"pattern":"^[^\\u0000-\\u001f\\u007f-\\u009f]+$"}),
                "cover"=>json!({"type":"object","required":["url","source"],"additionalProperties":false,"properties":{
                    "url":{"type":"string","maxLength":2048,"pattern":"^https://"},
                    "source":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[a-z0-9.-]+$"},
                    "id":{"type":"string","minLength":1,"maxLength":1024}},
                    "description":"A catalogue cover image by address: url (https), source (openlibrary, weread, google, page, ...), the source's book id"}),
                "pages"|"page"|"coverID"|"publicationYear"=>json!({"type":"integer","minimum":-9007199254740991i64,"maximum":9007199254740991i64}),
                "fraction"=>json!({"type":"number","minimum":0,"maximum":1}),
                "status"=>if kind=="setCopyLoan" {json!({"type":"string","enum":["needsReturn","returned"]})} else {json!({"type":"string","enum":STATUSES})},
                "ownership"=>json!({"type":"string","enum":OWNERSHIPS}),
                "format"=>json!({"type":"string","enum":FORMATS}),
                "started"|"finished"=>json!({"type":"string","pattern":"^[0-9]{4}(-[0-9]{2}(-[0-9]{2})?)?$","description":"A year, month or calendar day (YYYY, YYYY-MM or YYYY-MM-DD) at the precision the reader knows it"}),
                "reread"=>json!({"type":"boolean","default":false}),
                "resolves"=>json!({"type":"array","items":{"type":"string","minLength":1,"maxLength":1024},"uniqueItems":true,"description":"Exact sorted set of observed alternative revisions"}),
                "proposal"=>json!({}),
                _=> {let max=match *k {"title"=>16384,"text"|"quote"|"reflection"=>262144,"place"=>256,_=>4096}; json!({"type":"string","maxLength":max,"x-maxUtf8Bytes":max})},
            };
            if *k=="pages" {schema["minimum"]=json!(1);}
            if *k=="page" {schema["minimum"]=json!(0);}
            if *k=="title" || *k=="place" {schema["minLength"]=json!(1);schema["pattern"]=json!("\\S");}
            if ["expect","isbn","pages","coverID","cover","publicationYear","catalogKey","started","finished","page","quote","location","reflection","format","via","place"].contains(k) && !(*k=="expect" && (kind=="resolveNote" || kind=="resolvePlan")) {schema=json!({"anyOf":[schema,{"type":"null"}]});}
            properties.insert((*k).into(),schema);
        }
        // Not among `fields`: the fold gives it no meaning of its own.
        match kind {
            "addBook"=>{properties.insert("suggestedBy".into(),suggested_by_schema());}
            "editBook"=>{properties.insert("suggestedBy".into(),json!({"anyOf":[suggested_by_schema(),{"type":"null"}]}));}
            _=>{}
        }
        Spec{name:kind.into(),description:match kind {
            "addBook"=>"Add a book once with an unplanned reading",
            "editBook"=>"Patch metadata against the metadata head; null clears nullable fields",
            "deleteBook"=>"Permanently tombstone a book and hide its notes; compare activity head",
            "setPlan"=>"Update the current reading or append a reread; compare plan head",
            "setHolding"=>"Set copy ownership, optionally patch format, source and where the copy is kept, and compare the holding head",
            "position"=>"Report a reading position, including backwards movement",
            "addNote"=>"Add a note to a live book",
            "editNote"=>"Replace note text; stale text remains an attributed alternative",
            "resolveNote"=>"Resolve exactly the observed head and sorted alternative revisions",
            "resolvePlan"=>"Keep one reading plan of a book whose plan changed on two devices: the plan kept, the plan head shown and exactly the sorted alternative revisions shown",
            "deleteNote"=>"Permanently tombstone a note",
            _=>"App/device confirmed copy-loan action with a signer-scoped request receipt",
        }.into(),input_schema:json!({"type":"object","required":required,"properties":properties,"additionalProperties":true,"x-colophon-books-kind":kind,"x-colophon-member-kinds":if kind=="setCopyLoan" {json!(["app","device"])}else{json!(["app","device","agent","server"])}}),effect:None}
    }).collect()
}
