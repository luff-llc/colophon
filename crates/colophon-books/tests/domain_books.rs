#![allow(clippy::unwrap_used)]
use colophon_books::{
    import::{transform, ImportState, SourceOperation},
    validate, validate_new, BooksState, ReadingBooks,
};
use colophon_core::{
    domain::{DomainModule, Reducer},
    model::{MemberKind, OperationView},
};
use serde_json::{json, Value};
fn op(n: u64, kind: &str, payload: Value) -> OperationView {
    OperationView {
        id: format!("op-{n:05}"),
        kind: kind.into(),
        author: "signer".into(),
        author_label: "Reader".into(),
        origin: "person".into(),
        clock: n,
        authority: None,
        created: "2026-11-06T00:00:00Z".into(),
        payload,
    }
}
fn apply(s: &mut BooksState, n: u64, k: &str, p: Value) {
    ReadingBooks.apply(s, &op(n, k, p));
}
fn q(s: &BooksState, n: &str, a: Value) -> Value {
    ReadingBooks.query(s, n, &a).unwrap()
}
fn add(s: &mut BooksState) {
    apply(
        s,
        1,
        "addBook",
        json!({"id":"b","title":"Book","creator":"Writer","catalogKey":"OL1","extra":{"a":1},"author":"forged","extensions":{"a":2}}),
    );
}
#[test]
fn components_extensions_readings_and_ordered_backwards_progress() {
    let mut s = BooksState::default();
    add(&mut s);
    apply(
        &mut s,
        2,
        "editBook",
        json!({"id":"b","title":"Revised","expect":"op-00001","isbn":null}),
    );
    apply(
        &mut s,
        3,
        "setPlan",
        json!({"id":"b","status":"reading","expect":"op-00001","started":"2024-02-29"}),
    );
    apply(
        &mut s,
        4,
        "position",
        json!({"id":"b","fraction":0.7,"page":70}),
    );
    apply(&mut s, 5, "position", json!({"id":"b","fraction":0.2}));
    let b = q(&s, "book", json!({"id":"b"}))["value"].clone();
    assert_eq!(
        b["heads"],
        json!({"metadata":"op-00002","plan":"op-00003","progress":"op-00005","loan":null,"activity":"op-00005"})
    );
    assert_eq!(b["book"]["page"], 70);
    assert_eq!(b["book"]["fraction"], 0.2);
    assert_eq!(b["book"]["author"], "signer");
    assert_eq!(b["extensions"]["author"], "forged");
    assert_eq!(b["extensions"]["extensions"], json!({"a":2}));
    apply(
        &mut s,
        6,
        "setPlan",
        json!({"id":"b","status":"finished","finished":"2024-03-01"}),
    );
    assert_eq!(
        q(&s, "book", json!({"id":"b"}))["value"]["currentReading"]["started"],
        "2024-02-29"
    );
    assert_eq!(
        q(
            &s,
            "books",
            json!({"finishedYear":2024,"status":"finished"})
        )["value"]["total"],
        1
    );
    apply(
        &mut s,
        7,
        "setPlan",
        json!({"id":"b","status":"reading","reread":true}),
    );
    let readings = q(&s, "readings", json!({"book":"b"}));
    assert_eq!(readings["value"]["total"], 2);
    assert_eq!(readings["value"]["rows"][0]["started"], Value::Null);
    assert_eq!(readings["value"]["rows"][1]["finished"], "2024-03-01");
    apply(
        &mut s,
        8,
        "position",
        json!({"id":"b","fraction":0.1,"page":null}),
    );
    assert_eq!(
        q(&s, "books", json!({}))["value"]["rows"][0]["page"],
        Value::Null
    );
}
#[test]
fn conflicts_exact_resolution_tombstones_and_child_activity() {
    let mut s = BooksState::default();
    add(&mut s);
    apply(
        &mut s,
        2,
        "addNote",
        json!({"id":"n","book":"b","text":"first"}),
    );
    apply(
        &mut s,
        3,
        "editNote",
        json!({"id":"n","text":"loser","expect":null,"unknown":1}),
    );
    apply(
        &mut s,
        4,
        "resolveNote",
        json!({"id":"n","text":"wrong","expect":"op-00002","resolves":[]}),
    );
    assert_eq!(
        q(&s, "note", json!({"id":"n"}))["value"]["alternativeCount"],
        2
    );
    apply(
        &mut s,
        5,
        "resolveNote",
        json!({"id":"n","text":"reviewed","expect":"op-00002","resolves":["op-00003","op-00004"]}),
    );
    assert_eq!(
        q(&s, "note", json!({"id":"n"}))["value"]["alternativeCount"],
        0
    );
    assert_eq!(
        q(&s, "book", json!({"id":"b"}))["value"]["heads"]["activity"],
        "op-00005"
    );
    let c = q(&s, "conflicts", json!({"object":"n"}));
    assert_eq!(c["value"]["rows"][0]["candidate"]["unknown"], 1);
    assert_eq!(c["value"]["rows"][0]["authorLabel"], "Reader");
    assert_eq!(c["value"]["rows"][0]["historical"], false);
    apply(
        &mut s,
        6,
        "deleteBook",
        json!({"id":"b","expect":"op-00001"}),
    );
    assert!(q(&s, "book", json!({"id":"b"})).get("value").is_some());
    apply(
        &mut s,
        7,
        "deleteBook",
        json!({"id":"b","expect":"op-00005"}),
    );
    assert_eq!(q(&s, "book", json!({"id":"b"}))["reason"], "deleted");
    assert_eq!(q(&s, "note", json!({"id":"n"}))["reason"], "deleted");
    assert_eq!(q(&s, "bookNotes", json!({"book":"b"}))["reason"], "deleted");
    assert_eq!(q(&s, "books", json!({}))["value"]["total"], 0);
    apply(
        &mut s,
        8,
        "addBook",
        json!({"id":"b","title":"resurrect","creator":""}),
    );
    apply(&mut s, 9, "editNote", json!({"id":"n","text":"late"}));
    assert_eq!(q(&s, "book", json!({"id":"b"}))["reason"], "deleted");
    assert_eq!(
        q(&s, "conflicts", json!({"object":"n"}))["value"]["total"],
        3
    );
    let mut s = BooksState::default();
    add(&mut s);
    apply(
        &mut s,
        2,
        "addNote",
        json!({"id":"n","book":"b","text":"t"}),
    );
    apply(&mut s, 3, "deleteNote", json!({"id":"n"}));
    apply(
        &mut s,
        4,
        "addNote",
        json!({"id":"n","book":"b","text":"t"}),
    );
    assert_eq!(q(&s, "note", json!({"id":"n"}))["reason"], "deleted");
    assert_eq!(
        q(&s, "books", json!({}))["value"]["rows"][0]["noteCount"],
        0
    );
}
#[test]
fn exact_retries_and_signer_scoped_loan_receipts() {
    let mut s = BooksState::default();
    add(&mut s);
    let b = q(&s, "book", json!({"id":"b"}))["value"].clone();
    add(&mut s);
    assert_eq!(q(&s, "book", json!({"id":"b"}))["value"], b);
    let loan = op(
        2,
        "setCopyLoan",
        json!({"id":"b","status":"returned","requestID":"r","expect":null,"proposal":{"acceptedBy":"untrusted"}}),
    );
    ReadingBooks.apply(&mut s, &loan);
    assert_eq!(q(&s, "invalid", json!({}))["value"]["total"], 1);
    ReadingBooks.apply_with_member_kind(&mut s, &loan, Some(MemberKind::Server));
    assert_eq!(
        q(&s, "book", json!({"id":"b"}))["value"]["loan"],
        Value::Null
    );
    ReadingBooks.apply_with_member_kind(&mut s, &loan, Some(MemberKind::Device));
    assert_eq!(
        q(&s, "book", json!({"id":"b"}))["value"]["loan"]["author"],
        "signer"
    );
    let mut retry = loan.clone();
    retry.id = "retry".into();
    retry.clock = 3;
    ReadingBooks.apply_with_member_kind(&mut s, &retry, Some(MemberKind::App));
    assert_eq!(
        q(&s, "book", json!({"id":"b"}))["value"]["heads"]["loan"],
        "op-00002"
    );
    retry.payload["status"] = json!("needsReturn");
    ReadingBooks.apply_with_member_kind(&mut s, &retry, Some(MemberKind::Device));
    assert_eq!(
        q(&s, "conflicts", json!({"object":"b"}))["value"]["total"],
        1
    );
    retry.author = "another".into();
    retry.payload.as_object_mut().unwrap().remove("expect");
    ReadingBooks.apply_with_member_kind(&mut s, &retry, Some(MemberKind::Device));
    assert_eq!(
        q(&s, "book", json!({"id":"b"}))["value"]["loan"]["author"],
        "another"
    );
}
#[test]
fn holding_has_its_own_head_and_preserves_omitted_fields() {
    let mut s = BooksState::default();
    add(&mut s);
    let detail = |s: &BooksState| q(s, "book", json!({"id":"b"}))["value"].clone();
    assert_eq!(detail(&s)["holding"], Value::Null);
    assert_eq!(
        q(&s, "books", json!({"ownership":"none"}))["value"]["total"],
        0,
        "an undeclared holding differs from an explicit declaration"
    );
    apply(
        &mut s,
        2,
        "setHolding",
        json!({"id":"b","ownership":"borrowed","format":"print","via":"Lender","expect":null}),
    );
    apply(
        &mut s,
        3,
        "setPlan",
        json!({"id":"b","status":"wantToRead","expect":"op-00001"}),
    );
    apply(
        &mut s,
        4,
        "setHolding",
        json!({"id":"b","ownership":"owned","via":null,"expect":"op-00002"}),
    );
    apply(
        &mut s,
        5,
        "setHolding",
        json!({"id":"b","ownership":"library","format":"ebook","expect":"op-00002"}),
    );
    let b = detail(&s);
    assert_eq!(b["holding"], json!({"ownership":"owned","format":"print","via":null}));
    assert_eq!(b["heads"]["holding"], "op-00004");
    assert_eq!(b["heads"]["activity"], "op-00004");
    assert_eq!(b["heads"]["plan"], "op-00003");
    assert_eq!(b["heads"]["metadata"], "op-00001");
    assert_eq!(q(&s, "conflicts", json!({"object":"b"}))["value"]["rows"][0]["component"], "holding");
    let filtered = q(&s, "books", json!({"status":"wantToRead","ownership":"owned","search":"BOOK"}));
    assert_eq!(filtered["value"]["total"], 1);
    assert_eq!(filtered["value"]["rows"][0]["holding"], b["holding"]);

    let snapshot = serde_json::to_value(&s).unwrap();
    let mut resumed = serde_json::from_value(snapshot).unwrap();
    assert_eq!(detail(&resumed), b);
    apply(
        &mut resumed,
        6,
        "setHolding",
        json!({"id":"b","ownership":"none","format":null}),
    );
    assert_eq!(detail(&resumed)["holding"], json!({"ownership":"none","format":null,"via":null}));
    assert_eq!(q(&resumed, "books", json!({"ownership":"none"}))["value"]["total"], 1);
    apply(&mut resumed, 7, "deleteBook", json!({"id":"b","expect":"op-00006"}));
    assert_eq!(q(&resumed, "books", json!({"ownership":"none"}))["value"]["total"], 0);
}

#[test]
fn validation_boundaries_and_generated_specs() {
    for (kind, payload) in [
        ("addBook", json!({"id":"","title":"T","creator":""})),
        ("addBook", json!({"id":"b","title":"  ","creator":""})),
        ("editBook", json!({"id":"b","pages":0})),
        ("position", json!({"id":"b","fraction":1.1})),
        ("position", json!({"id":"b","fraction":0,"page":-1})),
        ("setPlan", json!({"id":"b","status":"unknown"})),
        ("setHolding", json!({"id":"b"})),
        ("setHolding", json!({"id":"b","ownership":"wanted"})),
        ("setHolding", json!({"id":"b","ownership":null})),
        ("setHolding", json!({"id":"b","ownership":"library","format":"audio"})),
        ("setHolding", json!({"id":"b","ownership":"service","via":"é".repeat(2049)})),
        (
            "setPlan",
            json!({"id":"b","status":"reading","started":"1900-02-29"}),
        ),
        (
            "resolveNote",
            json!({"id":"n","text":"t","expect":null,"resolves":[]}),
        ),
        (
            "resolveNote",
            json!({"id":"n","text":"t","expect":"r","resolves":["z","a"]}),
        ),
        (
            "addNote",
            json!({"id":"n","book":"b","text":"é".repeat(131073)}),
        ),
        (
            "editBook",
            json!({"id":"b","publicationYear":9007199254740992u64}),
        ),
    ] {
        assert!(!validate(kind, &payload), "{kind}");
        let spec = ReadingBooks
            .operations()
            .into_iter()
            .find(|s| s.name == kind)
            .unwrap();
        assert!(!ReadingBooks.validate_input(&spec.input_schema, &payload));
    }
    assert!(validate(
        "setPlan",
        &json!({"id":"b","status":"reading","started":"2000-02-29"})
    ));
    assert!(validate(
        "editBook",
        &json!({"id":"legacy:b","pages":null,"publicationYear":-1})
    ));
    // Where a copy is kept: a short word or name, or null to clear it; never blank or long.
    let place = |p: Value| validate("setHolding", &json!({"id":"b","ownership":"owned","place":p}));
    assert!(place(json!("atHand")));
    assert!(place(Value::Null));
    assert!(!place(json!(" ")));
    assert!(!place(json!("x".repeat(257))));
    assert_eq!(ReadingBooks.operations().len(), 12);
    assert_eq!(ReadingBooks.queries().len(), 14);
    let mut s = BooksState::default();
    apply(&mut s, 1, "unknown", json!({}));
    assert_eq!(q(&s, "invalid", json!({}))["value"]["total"], 0);
    apply(&mut s, 2, "addBook", json!({}));
    assert_eq!(q(&s, "invalid", json!({}))["value"]["total"], 1);
}
#[test]
fn compact_book_rows_keep_only_shelf_fields() {
    let mut s = BooksState::default();
    add(&mut s);
    apply(
        &mut s,
        2,
        "setHolding",
        json!({"id":"b","ownership":"owned","format":"print","place":"away"}),
    );
    apply(
        &mut s,
        3,
        "setPlan",
        json!({"id":"b","status":"finished","finished":"2026-11-06"}),
    );
    apply(&mut s, 4, "addNote", json!({"id":"n","book":"b","text":"Note"}));
    let compact = q(&s, "books", json!({"fields":"compact","ownership":"owned"}));
    let mut rows = compact["value"]["rows"].clone();
    // The book's component heads, as its detail gives them: a sync compares these.
    let heads = rows[0].as_object_mut().unwrap().remove("heads").unwrap();
    assert_eq!(heads, q(&s, "book", json!({"id":"b"}))["value"]["heads"]);
    assert_eq!(heads["holding"], "op-00002");
    assert_eq!(
        rows,
        json!([{"id":"b","title":"Book","creator":"Writer","status":"finished",
            "ownership":"owned","place":"away","finished":"2026-11-06","finishedYear":2026,"noteCount":1}])
    );
    let full = q(&s, "books", json!({}));
    let row = &full["value"]["rows"][0];
    assert_eq!(row["fraction"], 0);
    assert_eq!(row["revision"], "op-00004");
    assert_eq!(row["holding"], json!({"ownership":"owned","format":"print","place":"away"}));
    assert!(row.get("finishedYear").is_none());
}

#[test]
fn note_search_pages_live_current_text_across_books() {
    let mut s = BooksState::default();
    add(&mut s);
    apply(&mut s, 2, "addBook", json!({"id":"b2","title":"Another Book","creator":""}));
    apply(&mut s, 3, "addBook", json!({"id":"b3","title":"Removed Book","creator":""}));
    for (n, id, book, text) in [
        (4, "first", "b", "A café in winter"),
        (5, "second", "b2", "The CAFÉ closes"),
        (6, "quote", "b", "Unrelated"),
        (7, "removed-note", "b", "A café"),
        (8, "removed-book", "b3", "A café"),
    ] {
        apply(&mut s, n, "addNote", json!({"id":id,"book":book,"text":text,"quote":"café"}));
    }
    apply(&mut s, 9, "deleteNote", json!({"id":"removed-note"}));
    apply(&mut s, 10, "deleteBook", json!({"id":"b3"}));
    apply(&mut s, 11, "editNote", json!({"id":"quote","text":"A café","expect":"stale"}));
    let first = q(&s, "searchNotes", json!({"search":"CaFÉ","limit":1}));
    assert_eq!(first["value"]["total"], 2);
    assert_eq!(first["value"]["rows"], json!([
        {"id":"second","book":"b2","bookTitle":"Another Book","textPreview":"The CAFÉ closes"}
    ]));
    let cursor = &first["value"]["next"];
    let second = q(&s, "searchNotes", json!({"search":"CaFÉ","limit":1,"cursor":cursor}));
    assert_eq!(second["value"]["total"], 2);
    assert_eq!(second["value"]["rows"][0]["id"], "first");
    assert!(second["value"]["next"].is_null());
    let mismatch = q(&s, "searchNotes", json!({"search":"other","limit":1,"cursor":cursor}));
    assert_eq!(mismatch["reason"], "invalidArgument");
}

#[test]
fn reading_dates_keep_the_precision_the_reader_knows() {
    for date in ["2019", "2019-03", "2019-03-14", "2000-02-29"] {
        let payload = json!({"id":"b","status":"finished","finished":date});
        assert!(validate("setPlan", &payload), "{date}");
    }
    let spec = ReadingBooks
        .operations()
        .into_iter()
        .find(|s| s.name == "setPlan")
        .unwrap();
    for date in [
        "0000",
        "2019-00",
        "2019-13",
        "2019-3",
        "19",
        "2019-03-1",
        "1900-02-29",
        "2019 ",
        "201é",
        "2019-é",
        "20é9-03",
    ] {
        let payload = json!({"id":"b","status":"finished","finished":date});
        assert!(!validate("setPlan", &payload), "{date}");
    }
    for date in ["2019-3", "19", "2019-03-1", "2019 ", "201é", "2019-é"] {
        let payload = json!({"id":"b","status":"finished","finished":date});
        assert!(
            !ReadingBooks.validate_input(&spec.input_schema, &payload),
            "{date}"
        );
    }
    let mut s = BooksState::default();
    add(&mut s);
    apply(
        &mut s,
        10,
        "setPlan",
        json!({"id":"b","status":"finished","finished":"2019"}),
    );
    assert_eq!(
        q(&s, "books", json!({"finishedYear":2019}))["value"]["total"],
        1
    );
    assert_eq!(
        q(&s, "bookCounts", json!({}))["value"]["byStatus"]["finished"],
        1
    );
    assert_eq!(
        q(&s, "book", json!({"id":"b"}))["value"]["currentReading"]["finished"],
        "2019"
    );
}
#[test]
fn paging_filters_counts_membership_and_bounded_previews() {
    let mut s = BooksState::default();
    for i in 1..=123 {
        apply(
            &mut s,
            i,
            "addBook",
            json!({"id":format!("b{i}"),"title":format!("Book {i}"),"creator":"A","catalogKey":"OL1"}),
        );
    }
    let first = q(&s, "books", json!({"limit":50}));
    assert_eq!(first["value"]["rows"].as_array().unwrap().len(), 50);
    assert_eq!(first["value"]["rows"][0]["id"], "b123");
    let next = q(
        &s,
        "books",
        json!({"cursor":first["value"]["next"],"limit":50}),
    );
    assert_eq!(next["value"]["rows"][0]["id"], "b73");
    let end = q(&s, "books", json!({"cursor":next["value"]["next"]}));
    assert_eq!(end["value"]["rows"].as_array().unwrap().len(), 23);
    assert_eq!(end["value"]["next"], Value::Null);
    assert_eq!(
        q(
            &s,
            "books",
            json!({"cursor":first["value"]["next"],"status":"reading"})
        )["reason"],
        "invalidArgument"
    );
    apply(
        &mut s,
        124,
        "setPlan",
        json!({"id":"b1","status":"finished","finished":"2025-01-01"}),
    );
    assert_eq!(
        q(&s, "books", json!({"cursor":first["value"]["next"]}))["reason"],
        "staleCursor"
    );
    assert_eq!(
        q(&s, "books", json!({"finishedYear":null}))["value"]["total"],
        122
    );
    assert_eq!(
        q(&s, "books", json!({"finishedYear":2025}))["value"]["total"],
        1
    );
    assert_eq!(
        q(&s, "bookCounts", json!({}))["value"]["byStatus"]["finished"],
        1
    );
    let membership = q(&s, "catalogMembership", json!({"keys":["OL1","missing"]}));
    assert_eq!(membership["value"][0]["total"], 123);
    assert_eq!(
        membership["value"][0]["bookIDs"].as_array().unwrap().len(),
        100
    );
    for i in 125..128 {
        apply(
            &mut s,
            i,
            "addNote",
            json!({"id":format!("n{i}"),"book":"b1","text":"é".repeat(2000)}),
        );
    }
    let notes = q(
        &s,
        "bookNotes",
        json!({"book":"b1","order":"oldest","limit":1}),
    );
    assert_eq!(notes["value"]["rows"][0]["id"], "n125");
    assert_eq!(notes["value"]["rows"][0]["truncated"], true);
    assert!(
        notes["value"]["rows"][0]["textPreview"]
            .as_str()
            .unwrap()
            .len()
            <= 512
    );
    assert_eq!(
        q(
            &s,
            "bookNotes",
            json!({"book":"b1","order":"oldest","limit":1,"cursor":notes["value"]["next"]})
        )["value"]["rows"][0]["id"],
        "n126"
    );
    for args in [
        json!({"limit":0}),
        json!({"limit":101}),
        json!({"cursor":"garbage"}),
        json!({"status":"no"}),
        json!({"finishedYear":0}),
        json!({"offset":1}),
    ] {
        assert_eq!(q(&s, "books", args)["reason"], "invalidArgument");
    }
    assert_eq!(q(&s, "book", json!({"id":"missing"}))["reason"], "notFound");
    assert_eq!(
        q(&s, "catalogMembership", json!({"keys":vec!["key";101]}))["reason"],
        "invalidArgument"
    );
}
fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}
#[test]
fn randomized_incremental_and_checkpoint_replay_equal_full_fold() {
    let mut seed = 0x23abcdef_u64;
    let mut ops = vec![];
    for n in 1..150 {
        let id = format!("b{}", rng(&mut seed) % 8);
        let (kind, p) = match rng(&mut seed) % 9 {
            0 => ("addBook", json!({"id":id,"title":"Book","creator":"A"})),
            1 => (
                "editBook",
                json!({"id":id,"title":"Changed","expect":if n%2==0 {Value::Null}else{json!("old")}}),
            ),
            2 => ("setPlan", json!({"id":id,"status":"reading","reread":true})),
            3 => ("position", json!({"id":id,"fraction":0.25})),
            4 => ("deleteBook", json!({"id":id})),
            5 => (
                "addNote",
                json!({"id":format!("n{}",rng(&mut seed)%8),"book":id,"text":"note"}),
            ),
            6 => (
                "editNote",
                json!({"id":format!("n{}",rng(&mut seed)%8),"text":"changed"}),
            ),
            7 => ("deleteNote", json!({"id":format!("n{}",rng(&mut seed)%8)})),
            _ => (
                "resolveNote",
                json!({"id":"n0","text":"resolved","expect":"bad","resolves":[]}),
            ),
        };
        ops.push(op(n, kind, p));
    }
    for _ in 0..5 {
        for i in (1..ops.len()).rev() {
            let j = rng(&mut seed) as usize % (i + 1);
            ops.swap(i, j);
        }
        let mut state = BooksState::default();
        for (i, o) in ops.iter().enumerate() {
            ReadingBooks.apply(&mut state, o);
            assert_eq!(q(&state, "read", json!({})), ReadingBooks.fold(&ops[..=i]));
            if i % 19 == 0 {
                state = serde_json::from_value(serde_json::to_value(&state).unwrap()).unwrap();
            }
        }
    }
}
fn src(n: u64, k: &str, payload: Value) -> SourceOperation {
    SourceOperation {
        source_library: "old-library".into(),
        author_id: "old-author".into(),
        author_label: "Historical reader".into(),
        operation_id: format!("old-{n}"),
        signed_body_digest: format!("{n:064x}"),
        kind: k.into(),
        version: 1,
        payload,
        admitted_order: n,
        claimed_date: json!("original date"),
        admission: "admitted".into(),
    }
}
#[test]
fn every_import_kind_heads_alternatives_and_lifecycles() {
    let mut state = ImportState::default();
    let cases = [
        src(
            1,
            "book.add",
            json!({"book":"b","title":"Book","author":"Writer","year":2020,"openLibraryKey":"OL1","rawBooklist":{"x":1}}),
        ),
        src(
            2,
            "book.edit",
            json!({"book":"b","title":"Edited","isbn":"ignored"}),
        ),
        src(
            3,
            "book.setPlan",
            json!({"book":"b","status":"reading","expect":"old-1"}),
        ),
        src(4, "book.progress", json!({"book":"b","fraction":0.5})),
        src(
            5,
            "note.add",
            json!({"note":"n","book":"b","text":"original"}),
        ),
        src(
            6,
            "note.edit",
            json!({"note":"n","text":"loser","expect":"wrong"}),
        ),
        src(
            7,
            "note.edit",
            json!({"note":"n","text":"edited","expect":"old-5"}),
        ),
        src(
            8,
            "note.resolve",
            json!({"note":"n","text":"resolved","expect":"old-7"}),
        ),
        src(9, "note.delete", json!({"note":"n"})),
        src(10, "book.remove", json!({"book":"b"})),
        src(11, "book.add", json!({"book":"b","title":"Recreated"})),
        src(
            12,
            "note.add",
            json!({"note":"n","book":"b","text":"new occurrence"}),
        ),
    ];
    let mut kinds = vec![];
    let mut clean = BooksState::default();
    for source in cases {
        let result = transform(&state, &source);
        assert_eq!(result.evidence.len(), 1);
        assert_eq!(
            result.evidence[0].source["authorLabel"],
            "Historical reader"
        );
        if source.admitted_order == 2 {
            assert!(result.commands[0].payload.get("isbn").is_none());
        }
        if source.admitted_order == 3 {
            assert_eq!(result.commands[0].payload["expect"], "destination-1");
            assert_eq!(result.commands[0].payload["started"], Value::Null);
        }
        if source.admitted_order == 4 {
            assert_eq!(result.commands[0].payload["page"], Value::Null);
        }
        if source.admitted_order == 6 {
            assert!(result.commands.is_empty());
            assert_eq!(result.evidence[0].disposition["component"], "text");
        }
        if source.admitted_order == 8 {
            assert_eq!(
                result.evidence[0].disposition["resolvesEvidence"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
        }
        if source.admitted_order == 11 {
            assert_ne!(result.commands[0].payload["id"], "b");
        }
        state = result.state;
        for command in result.commands {
            kinds.push(command.kind.clone());
            let mut o = op(source.admitted_order, &command.kind, command.payload);
            o.id = format!("destination-{}", source.admitted_order);
            ReadingBooks.apply(&mut clean, &o);
            state.bind_output(&command.output_key, &o.id);
        }
    }
    for k in [
        "addBook",
        "editBook",
        "setPlan",
        "position",
        "addNote",
        "editNote",
        "resolveNote",
        "deleteNote",
        "deleteBook",
    ] {
        assert!(kinds.contains(&k.into()));
    }
    assert_eq!(q(&clean, "books", json!({}))["value"]["total"], 1);
    assert_eq!(
        q(&clean, "conflicts", json!({"object":"b"}))["value"]["total"],
        0
    );
}
#[test]
fn import_legacy_malformed_rejected_unknown_and_invalid_history() {
    let start = transform(
        &ImportState::default(),
        &src(1, "book.add", json!({"book":"b","title":"B"})),
    );
    let state = start.state;
    for source in [
        src(2, "book.add", json!({"book":"b","title":"Duplicate"})),
        src(
            3,
            "book.setPlan",
            json!({"book":"b","status":"historic-unknown"}),
        ),
        src(4, "book.progress", json!({"book":"b","fraction":2})),
        src(
            5,
            "book.progress",
            json!({"book":"b","fraction":0.2,"page":-1}),
        ),
        src(6, "legacy.plan", json!({"book":"b"})),
        src(
            7,
            "note.add",
            json!({"note":"orphan","book":"missing","text":"keep"}),
        ),
        src(8, "book.add", json!({"book":"bad"})),
        src(
            9,
            "book.setPlan",
            json!({"book":"b","status":"reading","expect":"stale"}),
        ),
    ] {
        let result = transform(&state, &source);
        assert!(result.commands.is_empty(), "{}", source.kind);
        assert_eq!(result.evidence[0].source["payload"], source.payload);
    }
    for admission in ["refused", "held", "invalidSignature", "unavailable"] {
        let mut source = src(10, "book.add", json!({"book":"x","title":"Never"}));
        source.admission = admission.into();
        let r = transform(&state, &source);
        assert!(r.commands.is_empty());
        assert_eq!(r.evidence[0].disposition["outcome"], "unresolved");
    }
    let repeated = transform(&state, &src(1, "book.add", json!({"book":"b","title":"B"})));
    assert!(repeated.commands.is_empty());
    assert!(repeated.evidence.is_empty());
    let mut legacy = src(
        11,
        "book.add",
        json!({"book":"legacy","title":"Version not tested by old fold"}),
    );
    legacy.version = 42;
    assert_eq!(transform(&state, &legacy).commands.len(), 1);
    let typed = src(
        12,
        "book.edit",
        json!({"book":"b","copyLoan":{"version":1,"status":"returned","requestID":"return-1","provenance":{"producerID":"p","acceptingUserID":"u","confirmedByUser":true}}}),
    );
    let r = transform(&state, &typed);
    assert_eq!(r.commands.len(), 2);
    assert_eq!(r.commands[1].kind, "setCopyLoan");
    assert_eq!(r.commands[1].child_index, 1);
    let bad = src(
        13,
        "book.edit",
        json!({"book":"b","copyLoan":{"version":1,"status":"returned","requestID":"r","provenance":{"confirmedByUser":false}}}),
    );
    let r = transform(&state, &bad);
    assert!(r.commands.iter().all(|c| c.kind != "setCopyLoan"));
}
#[test]
fn orphan_import_materialization_and_output_binding_preserve_attribution() {
    let first = src(
        1,
        "note.add",
        json!({"note":"n","book":"b","text":"orphan","quote":"quoted"}),
    );
    let pending = transform(&ImportState::default(), &first);
    assert_eq!(pending.evidence[0].disposition["outcome"], "pending");
    let edited = transform(
        &pending.state,
        &src(
            2,
            "note.edit",
            json!({"note":"n","text":"edited before parent","expect":"old-1"}),
        ),
    );
    let mut materialized = transform(
        &edited.state,
        &src(3, "book.add", json!({"book":"b","title":"Parent"})),
    );
    assert_eq!(
        materialized
            .commands
            .iter()
            .map(|c| c.kind.as_str())
            .collect::<Vec<_>>(),
        vec!["addBook", "addNote", "editNote"]
    );
    let mut state = BooksState::default();
    for i in 0..materialized.commands.len() {
        let command = materialized.commands[i].clone();
        let mut operation = op(i as u64 + 1, &command.kind, command.payload);
        operation.id = format!("dest-{i}");
        ReadingBooks.apply(&mut state, &operation);
        materialized.bind_output(&command.output_key, &operation.id);
    }
    assert_eq!(
        q(&state, "note", json!({"id":"n"}))["value"]["text"],
        "edited before parent"
    );
    assert_eq!(
        q(&state, "conflicts", json!({"object":"n"}))["value"]["total"],
        0
    );
    assert_eq!(materialized.evidence.len(), 3);
    assert!(materialized
        .evidence
        .iter()
        .all(|e| !e.output_operation_ids.is_empty()));
    assert_eq!(
        materialized.commands[1].payload["importSource"]["operationID"],
        "old-1"
    );
    let removed = transform(&pending.state, &src(4, "book.remove", json!({"book":"b"})));
    let later = transform(
        &removed.state,
        &src(5, "book.add", json!({"book":"b","title":"Parent"})),
    );
    assert_eq!(later.commands.len(), 1);
}

#[test]
fn unknown_import_fields_merge_without_clean_field_collisions() {
    let initial = transform(
        &ImportState::default(),
        &src(
            1,
            "book.add",
            json!({"book":"b","title":"Title","creator":"old extra","rawBooklist":{"raw":1},"other":2}),
        ),
    );
    let first = &initial.commands[0];
    assert_eq!(first.payload["creator"], "");
    assert_eq!(first.payload["legacyExtras"]["creator"], "old extra");
    assert_eq!(first.payload["rawBooklist"], json!({"raw":1}));
    let changed = transform(
        &initial.state,
        &src(
            2,
            "book.edit",
            json!({"book":"b","newExtra":3,"expect":"ignored by old edit"}),
        ),
    );
    assert_eq!(changed.commands[0].payload["rawBooklist"], json!({"raw":1}));
    assert_eq!(
        changed.commands[0].payload["legacyExtras"]["expect"],
        "ignored by old edit"
    );
    assert_ne!(changed.commands[0].payload["expect"], "ignored by old edit");
}

#[test]
fn response_budget_and_complete_note_editor_value() {
    let mut state = BooksState::default();
    add(&mut state);
    apply(
        &mut state,
        2,
        "addNote",
        json!({"id":"n","book":"b","text":"x".repeat(262144),"quote":"q".repeat(262144)}),
    );
    let note = q(&state, "note", json!({"id":"n"}));
    assert_eq!(note["value"]["text"].as_str().unwrap().len(), 262144);
    assert!(serde_json::to_vec(&note).unwrap().len() <= 1024 * 1024);
    apply(
        &mut state,
        3,
        "editBook",
        json!({"id":"b","huge":"x".repeat(1024*1024)}),
    );
    assert_eq!(
        q(&state, "book", json!({"id":"b"}))["reason"],
        "unavailable"
    );
    assert_eq!(q(&state, "books", json!({}))["value"]["total"], 1);
    // Keep the exact current plan available even if the full book cannot fit.
    apply(&mut state, 4, "setPlan", json!({"id":"b","status":"reading"}));
    apply(&mut state, 5, "setPlan", json!({"id":"b","status":"paused","expect":"stale"}));
    let review = q(&state, "openConflicts", json!({}));
    assert_eq!(review["value"]["rows"][0]["current"]["status"], "reading");
    apply(
        &mut state,
        6,
        "editBook",
        json!({"id":"b","expect":"stale","huge":"x".repeat(1024*1024)}),
    );
    let conflicts = q(&state, "conflicts", json!({"object":"b"}));
    // The single-conflict view can show a preview. A group that cannot fit
    // must refuse the whole review rather than hand back an unusable cursor.
    assert_eq!(q(&state, "openConflicts", json!({}))["reason"], "unavailable");
    assert_eq!(conflicts["value"]["rows"][1]["authorLabel"], "Reader");
    assert_eq!(
        conflicts["value"]["rows"][1]["candidate"]["truncated"],
        true
    );
}

#[test]
fn all_nine_source_kinds_retain_malformed_and_rejected_history() {
    for (i, kind) in [
        "book.add",
        "book.edit",
        "book.remove",
        "book.setPlan",
        "book.progress",
        "note.add",
        "note.edit",
        "note.resolve",
        "note.delete",
    ]
    .into_iter()
    .enumerate()
    {
        let source = src(i as u64 + 1, kind, json!({"unrecognized":"retain"}));
        let malformed = transform(&ImportState::default(), &source);
        assert!(malformed.commands.is_empty());
        assert_eq!(malformed.evidence[0].source["payload"], source.payload);
        let mut rejected = source.clone();
        rejected.admission = "refused".into();
        let result = transform(&ImportState::default(), &rejected);
        assert!(result.commands.is_empty());
        assert_eq!(result.evidence[0].disposition["outcome"], "unresolved");
    }
}

#[test]
fn stale_source_resolution_stays_historical_and_notes_count_toward_book_conflicts() {
    let initial = transform(
        &ImportState::default(),
        &src(1, "book.add", json!({"book":"b","title":"Book"})),
    );
    let note = transform(
        &initial.state,
        &src(
            2,
            "note.add",
            json!({"note":"n","book":"b","text":"original"}),
        ),
    );
    let stale = transform(
        &note.state,
        &src(
            3,
            "note.resolve",
            json!({"note":"n","text":"stale resolution","expect":"wrong"}),
        ),
    );
    assert!(stale.commands.is_empty());
    assert_eq!(stale.evidence[0].disposition["component"], "text");
    let mut state = BooksState::default();
    add(&mut state);
    apply(
        &mut state,
        2,
        "addNote",
        json!({"id":"b","book":"b","text":"Category-scoped ID"}),
    );
    apply(
        &mut state,
        3,
        "editNote",
        json!({"id":"b","text":"alternative","expect":null}),
    );
    assert_eq!(
        q(&state, "books", json!({}))["value"]["rows"][0]["conflictCount"],
        1
    );
    apply(
        &mut state,
        4,
        "resolveNote",
        json!({"id":"b","text":"reviewed","expect":"op-00002","resolves":["op-00003"]}),
    );
    assert_eq!(
        q(&state, "books", json!({}))["value"]["rows"][0]["conflictCount"],
        0
    );
    assert_eq!(
        q(&state, "conflicts", json!({"object":"b"}))["value"]["rows"][0]["resolved"],
        true
    );
}

#[test]
fn source_progress_does_not_read_metadata_extras_as_progress() {
    let initial = transform(
        &ImportState::default(),
        &src(
            1,
            "book.add",
            json!({"book":"b","title":"Book","fraction":0.8}),
        ),
    );
    let edited = transform(
        &initial.state,
        &src(2, "book.edit", json!({"book":"b","fraction":0.9,"page":90})),
    );
    let report = transform(&edited.state, &src(3, "book.progress", json!({"book":"b"})));
    assert_eq!(report.commands[0].payload["fraction"], 0);
    assert_eq!(report.commands[0].payload["page"], Value::Null);
    assert_eq!(edited.commands[0].payload["fraction"], 0.9);
    let mut state = BooksState::default();
    for command in &initial.commands {
        ReadingBooks.apply(&mut state, &op(1, &command.kind, command.payload.clone()));
    }
    assert_eq!(
        q(&state, "book", json!({"id":"b"}))["value"]["book"]["fraction"],
        0
    );
    assert_eq!(
        q(&state, "book", json!({"id":"b"}))["value"]["extensions"]["fraction"],
        0.8
    );
}

#[test]
fn hundred_thousand_reports_keep_hot_pages_bounded() {
    let mut state = BooksState::default();
    for i in 0..100 {
        apply(
            &mut state,
            i + 1,
            "addBook",
            json!({"id":format!("book-{i}"),"title":"Synthetic scale test","creator":"Example"}),
        );
    }
    for i in 100..100000 {
        apply(
            &mut state,
            i + 1,
            "position",
            json!({"id":format!("book-{}",i%100),"fraction":(i%100) as f64/100.0}),
        );
    }
    let page = q(&state, "books", json!({"limit":10}));
    assert_eq!(page["value"]["total"], 100);
    assert_eq!(page["value"]["rows"].as_array().unwrap().len(), 10);
    assert!(serde_json::to_vec(&page).unwrap().len() < 10000);
    assert!(serde_json::to_vec(&state).unwrap().len() < 300000);
    assert_eq!(q(&state, "bookCounts", json!({}))["value"]["total"], 100);
}

#[test]
fn stale_import_note_does_not_regress_parent_activity_head() {
    let mut state = ImportState::default();
    for source in [
        src(1, "book.add", json!({"book":"b","title":"B"})),
        src(2, "note.add", json!({"note":"n","book":"b","text":"N"})),
        src(3, "book.edit", json!({"book":"b","title":"Updated"})),
        src(
            4,
            "note.edit",
            json!({"note":"n","text":"stale","expect":"wrong"}),
        ),
    ] {
        let mut result = transform(&state, &source);
        for i in 0..result.commands.len() {
            let output = result.commands[i].output_key.clone();
            result.bind_output(&output, &format!("dest-{}", source.admitted_order));
        }
        state = result.state;
    }
    let delete = transform(&state, &src(5, "book.remove", json!({"book":"b"})));
    assert_eq!(delete.commands[0].payload["expect"], "dest-3");
}

#[test]
fn import_identity_collisions_use_framed_source_identity() {
    let mut initial = ImportState::default();
    initial.reserve_destination_ids(["b".into()], std::iter::empty());
    let source = src(1, "book.add", json!({"book":"b","title":"Source"}));
    let result = transform(&initial, &source);
    assert_ne!(result.commands[0].payload["id"], "b");
    assert_eq!(
        result.commands[0].payload,
        transform(&initial, &source).commands[0].payload
    );
    let mut other = source.clone();
    other.source_library = "another source".into();
    assert_ne!(
        transform(&initial, &other).commands[0].payload["id"],
        result.commands[0].payload["id"]
    );
}

#[test]
fn marks_lists_live_notes_with_their_book_and_location() {
    let mut s = BooksState::default();
    add(&mut s);
    apply(&mut s, 2, "addNote", json!({"id":"n","book":"b","text":"why","quote":"a line","location":"page 41"}));
    apply(&mut s, 3, "addNote", json!({"id":"m","book":"b","text":"later"}));
    let page = ReadingBooks.query(&s, "marks", &json!({"limit": 1})).unwrap();
    let first = &page["items"][0];
    assert_eq!(first["mark"], "m");
    assert_eq!(first["ref"], json!({"namespace":"reading.books","kind":"book","id":"b","anchor":{"note":"m"}}));
    assert!(first["place"].is_null());
    assert_eq!(page["nextOffset"], 1);
    let rest = ReadingBooks.query(&s, "marks", &json!({"offset": 1})).unwrap();
    let n = &rest["items"][0];
    assert_eq!(n["ref"]["anchor"], json!({"note":"n"}));
    assert_eq!((n["quote"].as_str(), n["note"].as_str(), n["place"].as_str()), (Some("a line"), Some("why"), Some("page 41")));
    assert_eq!((n["authorKind"].as_str(), n["at"].as_str()), (Some("person"), Some("2026-11-06T00:00:00Z")));
    assert!(rest["nextOffset"].is_null());
    let names: Vec<String> = ReadingBooks.queries().into_iter().map(|s| s.name).collect();
    assert!(names.contains(&"marks".to_string()));
}
/// A cover image by address (WeRead, Open Library, a page): set at add or edit, shown in rows and
/// the book, cleared with null; only https, a known shape and short fields.
#[test]
fn a_cover_by_address_is_kept_shown_and_cleared() {
    let cover = json!({"url":"https://img.example/cover.jpg","source":"weread","id":"123"});
    assert!(validate("addBook", &json!({"id":"b","title":"T","creator":"C","cover":cover})));
    assert!(validate("editBook", &json!({"id":"b","cover":null})));
    let bad = [
        json!({"url":"http://img.example/c.jpg","source":"weread"}),
        json!({"url":"https://img.example/c.jpg"}),
        json!({"url":"https://img.example/c.jpg","source":"WeRead"}),
        json!({"url":"https://img.example/c.jpg","source":"page","extra":1}),
        json!({"url":format!("https://img.example/{}", "x".repeat(2048)),"source":"page"}),
    ];
    for c in bad {
        let ok = validate("editBook", &json!({"id":"b","cover":c}));
        assert!(!ok, "{c}");
    }
    let mut s = BooksState::default();
    add(&mut s);
    apply(&mut s, 2, "editBook", json!({"id":"b","cover":cover}));
    let rows = q(&s, "books", json!({}));
    assert_eq!(rows["value"]["rows"][0]["cover"], cover);
    let book = q(&s, "book", json!({"id":"b"}));
    assert_eq!(book["value"]["book"]["cover"], cover);
    apply(&mut s, 3, "editBook", json!({"id":"b","cover":null}));
    let rows = q(&s, "books", json!({}));
    assert!(rows["value"]["rows"][0]["cover"].is_null());
}
/// A book suggested by an episode or a saved article: `suggestedBy` names the record (a `ref`), a
/// label and an optional address. It shows in rows and the book with who said it; the unplanned book is a
/// candidate until it is kept (`setPlan` wantToRead) or dismissed (`deleteBook`).
#[test]
fn a_suggested_book_carries_its_source_until_kept_or_dismissed() {
    let from = json!({"ref":{"namespace":"listening.podcasts","kind":"episode","id":"ep1"},
        "label":"The Show: Episode 12","url":"https://pod.example/12"});
    let add = json!({"id":"s","title":"Dune","creator":"Frank Herbert","suggestedBy":from});
    let spec = |kind: &str| ReadingBooks.operations().into_iter().find(|s| s.name == kind).unwrap().input_schema;
    let new = |kind: &str, p: &Value| {
        let ours = validate_new(kind, p);
        assert_eq!(ReadingBooks.validate_input(&spec(kind), p), ours, "{p}");
        ours
    };
    assert!(new("addBook", &add));
    assert!(new("editBook", &json!({"id":"s","suggestedBy":from})));
    assert!(new("editBook", &json!({"id":"s","suggestedBy":null})));
    let saved = json!({"ref":{"namespace":"reading.saved","kind":"item","id":"reader:9"},"label":"An article"});
    assert!(new("addBook", &json!({"id":"t","title":"T","creator":"C","suggestedBy":saved})));
    // Lengths are characters, as the schema counts them.
    let mut long = saved.clone();
    long["label"] = json!("猫".repeat(1024));
    assert!(new("addBook", &json!({"id":"t","title":"T","creator":"C","suggestedBy":long})));
    long["label"] = json!("猫".repeat(1025));
    let episode = json!({"namespace":"listening.podcasts","kind":"episode","id":"e"});
    let bad = [
        json!(null),
        json!({"label":"No ref"}),
        json!({"ref":episode}),
        json!({"ref":episode,"label":"  "}),
        json!({"ref":episode,"label":"L","url":"ftp://x"}),
        json!({"ref":episode,"label":"L","url":"https://"}),
        json!({"ref":episode,"label":"L","url":"https://x.example/a b"}),
        json!({"ref":episode,"label":"L","url":null}),
        json!({"ref":episode,"label":"L","extra":1}),
        json!({"ref":{"namespace":"listening.podcasts","id":"e"},"label":"L"}),
        json!({"ref":{"namespace":"listening.podcasts","kind":"episode","id":"e","anchor":{"ms":1}},"label":"L"}),
        json!("listening.podcasts:e"),
        long,
    ];
    let mut s = BooksState::default();
    for (n, b) in bad.iter().enumerate() {
        let p = json!({"id":format!("b{n}"),"title":"T","creator":"C","suggestedBy":b});
        assert!(!new("addBook", &p), "{b}");
        // One already in the library is a book all the same, as an older build has it, without a source to show.
        apply(&mut s, n as u64 + 1, "addBook", p);
        assert!(q(&s, "book", json!({"id":format!("b{n}")}))["value"]["book"].get("suggestedBy").is_none(), "{b}");
    }
    assert_eq!(q(&s, "bookCounts", json!({}))["value"]["total"], bad.len());

    let mut s = BooksState::default();
    apply(&mut s, 1, "addBook", add.clone());
    let rows = q(&s, "books", json!({}));
    assert_eq!(rows["value"]["rows"][0]["suggestedBy"], from);
    assert_eq!(rows["value"]["rows"][0]["suggestion"]["candidate"], true);
    assert_eq!(rows["value"]["rows"][0]["status"], "unplanned");
    let book = q(&s, "book", json!({"id":"s"}));
    assert_eq!(book["value"]["book"]["suggestedBy"], from);
    assert!(book["value"]["extensions"].get("suggestedBy").is_none());
    // The same suggestion again changes nothing.
    apply(&mut s, 2, "addBook", add);
    assert_eq!(q(&s, "openConflicts", json!({}))["value"]["rows"], json!([]));
    // Kept: planned as want to read, still saying where it came from.
    apply(&mut s, 3, "setPlan", json!({"id":"s","status":"wantToRead","expect":"op-00001"}));
    let rows = q(&s, "books", json!({}));
    assert_eq!(rows["value"]["rows"][0]["status"], "wantToRead");
    assert_eq!(rows["value"]["rows"][0]["suggestedBy"], from);
    assert_eq!(rows["value"]["rows"][0]["suggestion"]["candidate"], false);
}
/// A build from before `suggestedBy` keeps any field it doesn't know under `extensions`, takes the write and moves the
/// head, whatever the value is. This one does the same with every value, so both always have the same heads.
#[test]
fn an_older_build_and_this_one_have_the_same_heads() {
    let good = json!({"ref":{"namespace":"reading.saved","kind":"item","id":"a"},"label":"An article"});
    for value in [good, json!(null), json!("text"), json!({"label":"No ref"}), json!(7)] {
        let run = |field: &str| {
            let mut s = BooksState::default();
            let mut add = json!({"id":"b","title":"T","creator":"C"});
            add[field] = value.clone();
            apply(&mut s, 1, "addBook", add);
            let mut edit = json!({"id":"b","expect":"op-00001"});
            edit[field] = value.clone();
            apply(&mut s, 2, "editBook", edit);
            apply(&mut s, 3, "editBook", json!({"id":"b","title":"New","expect":"op-00002"}));
            assert_eq!(q(&s, "invalid", json!({}))["value"]["total"], 0);
            assert_eq!(q(&s, "openConflicts", json!({}))["value"]["rows"], json!([]));
            let mut all = q(&s, "read", json!({}));
            let kept = all["books"]["b"]["book"]["extensions"].as_object_mut().unwrap().remove(field);
            assert_eq!(kept.as_ref(), Some(&value));
            all
        };
        // `anUnknownField` is to this build what `suggestedBy` is to an older one.
        assert_eq!(run("suggestedBy"), run("anUnknownField"), "{value}");
    }
}
/// The field is its author's word. Someone else's on a book the person added makes no candidate of it, so no screen
/// offers to dismiss the person's own book.
#[test]
fn a_source_someone_else_adds_makes_no_candidate() {
    let from = json!({"ref":{"namespace":"reading.saved","kind":"item","id":"a"},"label":"An article"});
    let by = |n: u64, author: &str, kind: &str, p: Value| {
        let mut o = op(n, kind, p);
        o.author = author.into();
        o.author_label = format!("{author}'s name");
        o.origin = if author == "agent" { "ai" } else { "human" }.into();
        o
    };
    let mut s = BooksState::default();
    for o in [
        by(1, "person", "addBook", json!({"id":"own","title":"T","creator":"C"})),
        by(2, "agent", "editBook", json!({"id":"own","suggestedBy":from})),
        by(3, "agent", "addBook", json!({"id":"new","title":"T","creator":"C"})),
        by(4, "agent", "editBook", json!({"id":"new","suggestedBy":from})),
        by(5, "person", "editBook", json!({"id":"new","title":"Title"})),
    ] {
        ReadingBooks.apply_with_member_kind(&mut s, &o, None);
    }
    let shown = |s: &BooksState, id: &str| q(s, "book", json!({"id":id}))["value"]["book"].clone();
    let own = shown(&s, "own");
    assert_eq!(own["suggestedBy"], from);
    assert_eq!(own["suggestion"], json!({"author":"agent","authorLabel":"agent's name","origin":"ai","candidate":false}));
    // The later edit is the person's; the source is still the agent's word.
    // Added without a source, it is a book the agent put on the shelf, not a candidate, also when it names one later.
    assert_eq!(shown(&s, "new")["suggestion"], json!({"author":"agent","authorLabel":"agent's name","origin":"ai","candidate":false}));
    // Added with one, it stays a candidate when the same agent corrects the source, and not once someone else names one.
    ReadingBooks.apply_with_member_kind(&mut s, &by(6, "agent", "addBook", json!({"id":"with","title":"T","creator":"C","suggestedBy":from})), None);
    ReadingBooks.apply_with_member_kind(&mut s, &by(7, "agent", "editBook", json!({"id":"with","suggestedBy":from})), None);
    assert_eq!(shown(&s, "with")["suggestion"]["candidate"], true);
    ReadingBooks.apply_with_member_kind(&mut s, &by(8, "person", "editBook", json!({"id":"with","suggestedBy":from})), None);
    assert_eq!(shown(&s, "with")["suggestion"]["candidate"], false);

    // A projection an older build stored has the field, but not who said it: the records are folded again, once.
    let stored: Value = serde_json::to_value(&s).unwrap();
    assert!(ReadingBooks.restore_state(&stored.to_string()).is_ok());
    let mut older = stored.clone();
    for id in ["own", "new"] {
        older["books"][id].as_object_mut().unwrap().remove("suggested").unwrap();
    }
    assert!(ReadingBooks.restore_state(&older.to_string()).is_err());
    // Taken away: nothing to show, and nothing to fold again for.
    ReadingBooks.apply_with_member_kind(&mut s, &by(6, "person", "editBook", json!({"id":"own","suggestedBy":null})), None);
    assert!(shown(&s, "own").get("suggestedBy").is_none() && shown(&s, "own").get("suggestion").is_none());
    let mut older: Value = serde_json::to_value(&s).unwrap();
    older["books"]["own"].as_object_mut().unwrap().remove("suggested").unwrap();
    assert!(ReadingBooks.restore_state(&older.to_string()).is_ok());
}
/// A plan changed on two devices: the stale change is kept as an alternative, and "Keep this
/// plan" (`resolvePlan`) settles it only when it names the plan head shown and exactly the
/// alternatives shown. A set that has changed since is kept aside too, never applied unseen.
#[test]
fn keep_this_plan_names_exactly_the_alternatives_shown() {
    let mut s = BooksState::default();
    add(&mut s);
    apply(&mut s, 2, "setPlan", json!({"id":"b","status":"reading","expect":"op-00001"}));
    // Another device, still on the first plan head, says "paused": kept as an alternative.
    apply(&mut s, 3, "setPlan", json!({"id":"b","status":"paused","expect":"op-00001"}));
    let open = q(&s, "conflicts", json!({"object":"b"}));
    assert!(open.to_string().contains("op-00003"), "{open}");
    assert_eq!(q(&s, "bookCounts", json!({}))["value"]["conflicts"], 1);

    // The library-wide list names the plan head and the alternatives to keep or settle.
    let open = &q(&s, "openConflicts", json!({}))["value"]["rows"][0];
    assert_eq!(open["component"], "plan", "{open}");
    assert_eq!(open["head"], "op-00002", "{open}");
    assert_eq!(open["resolves"], json!(["op-00003"]), "{open}");
    assert_eq!(open["resolve"], "resolvePlan", "{open}");
    assert_eq!(open["title"], "Book", "{open}");
    // Wrong set (an alternative that isn't there): kept aside, nothing settled.
    apply(&mut s, 4, "resolvePlan",
        json!({"id":"b","status":"paused","expect":"op-00002","resolves":["op-00003","op-09999"]}));
    assert_eq!(q(&s, "bookCounts", json!({}))["value"]["conflicts"], 2);
    // Wrong head (not the plan shown): kept aside too.
    apply(&mut s, 5, "resolvePlan",
        json!({"id":"b","status":"paused","expect":"op-00001","resolves":["op-00003"]}));
    assert_eq!(q(&s, "bookCounts", json!({}))["value"]["conflicts"], 3);
    // Exactly what was shown before those: the plan head and the alternatives (now three).
    let alternatives = json!(["op-00003", "op-00004", "op-00005"]);
    apply(&mut s, 6, "resolvePlan",
        json!({"id":"b","status":"paused","expect":"op-00002","resolves":alternatives}));
    assert_eq!(q(&s, "bookCounts", json!({}))["value"]["conflicts"], 0);
    assert_eq!(q(&s, "openConflicts", json!({}))["value"]["rows"], json!([]));
    let book = q(&s, "book", json!({"id":"b"}));
    assert!(book.to_string().contains("\"paused\""), "{book}");
    // Nothing left to settle: a second keep is kept aside.
    apply(&mut s, 7, "resolvePlan",
        json!({"id":"b","status":"reading","expect":"op-00006","resolves":[]}));
    assert_eq!(q(&s, "bookCounts", json!({}))["value"]["conflicts"], 1);
    // A bring-in's preview counts without building the read view: the same number.
    let listed = colophon_core::domain::conflicts_in(&q(&s, "read", json!({})));
    assert_eq!(colophon_core::domain::ModuleState::conflict_count(&s), listed);
    assert!(listed > 0);
    assert!(!validate("resolvePlan", &json!({"id":"b","status":"reading","expect":null,"resolves":[]})));
    assert!(!validate("resolvePlan", &json!({"id":"b","status":"reading","expect":"x","resolves":["b","a"]})));
}

/// A library an import runs against; `meanwhile` is what another device wrote after it was read.
struct Shelf {
    state: BooksState,
    n: u64,
    meanwhile: Vec<(&'static str, Value)>,
}
impl colophon_books::exports::Host for Shelf {
    fn call(
        &mut self,
        tool: &str,
        input: Value,
        request: Option<&str>,
    ) -> Result<colophon_core::v05::account::CallResult, colophon_books::exports::HostError> {
        use colophon_core::v05::account::CallResult;
        let kind = tool.split_once("__").unwrap().1;
        if request.is_none() {
            let value = q(&self.state, kind, input);
            return Ok(CallResult::Read { value });
        }
        for (kind, payload) in std::mem::take(&mut self.meanwhile) {
            self.n += 1;
            apply(&mut self.state, self.n, kind, payload);
        }
        self.n += 1;
        apply(&mut self.state, self.n, kind, input);
        Ok(CallResult::Written {
            namespace: "reading.books".into(),
            operation: format!("op-{:05}", self.n),
            id: None,
        })
    }
}

#[test]
fn an_import_brings_back_no_removed_book_and_overwrites_nothing_written_meanwhile() {
    use colophon_books::exports::{apply as import, parse, Options};
    let csv = "index,Title,Author,Format,Status,Ownership\n1,Emma,Jane Austen,Print,Reading,Owned\n2,Walden,Henry Thoreau,Print,Reading,Owned\n";
    let parsed = parse(csv.as_bytes()).unwrap();
    let mut shelf = Shelf {
        state: BooksState::default(),
        n: 0,
        meanwhile: vec![],
    };
    for (id, title, by) in [("mine", "Emma", "Austen, Jane"), ("booklist:2", "Walden", "Henry Thoreau")] {
        shelf.n += 1;
        let n = shelf.n;
        apply(&mut shelf.state, n, "addBook", json!({"id": id, "title": title, "creator": by}));
    }
    // The matched book and the one already added get what they lack, unless it came meanwhile.
    shelf.meanwhile = vec![
        ("setPlan", json!({"id": "booklist:2", "status": "paused"})),
        ("setHolding", json!({"id": "booklist:2", "ownership": "borrowed"})),
    ];
    import(&mut shelf, &parsed, &Options::default()).unwrap();
    let walden = q(&shelf.state, "book", json!({"id": "booklist:2"}))["value"].clone();
    assert_eq!(walden["currentReading"]["status"], "paused");
    assert_eq!(walden["holding"]["ownership"], "borrowed");
    let emma = q(&shelf.state, "book", json!({"id": "mine"}))["value"].clone();
    assert_eq!(emma["currentReading"]["status"], "reading");

    // Matched under the person's own ID, then removed there: it stays removed.
    shelf.n += 1;
    let n = shelf.n;
    apply(&mut shelf.state, n, "deleteBook", json!({"id": "mine"}));
    let gone = q(&shelf.state, "books", json!({"removed": true, "limit": 1}));
    assert_eq!(gone["value"]["rows"][0]["id"], "mine");
    assert!(gone["value"]["next"].is_null());
    let report = import(&mut shelf, &parsed, &Options::default()).unwrap();
    assert_eq!(report["books"]["removedLeftAlone"], 1);
    assert_eq!(report["wrote"], false);
    assert_eq!(q(&shelf.state, "books", json!({}))["value"]["total"], 1);
}

#[test]
fn rows_are_records_other_apps_can_translate() {
    let mut s = BooksState::default();
    add(&mut s);
    apply(&mut s, 2, "setPlan", json!({"id":"b","status":"finished","started":"2024","finished":"2024-03","expect":"op-00001"}));
    apply(&mut s, 3, "position", json!({"id":"b","fraction":0.7,"page":70}));
    apply(&mut s, 4, "setHolding", json!({"id":"b","ownership":"owned","format":"print","place":"Shelf"}));
    apply(&mut s, 5, "addNote", json!({"id":"n","book":"b","text":"Good","quote":"Once","location":"p. 3"}));
    apply(&mut s, 6, "addBook", json!({"id":"c","title":"Second","creator":"Ann"}));
    let mut read = vec![];
    for part in colophon_translate::parts().iter().filter(|p| p.name.namespace == "reading.books") {
        let answer = q(&s, &part.query, json!({}));
        for row in part.rows(&answer) {
            let (id, value) = part.record(row).unwrap_or_else(|| panic!("{row}"));
            read.push(json!([part.name.kind, id, value]));
        }
    }
    assert_eq!(json!(read), json!([
        ["book","c",{"title":"Second","creator":"Ann","status":"unplanned","noteCount":0}],
        ["book","b",{"title":"Book","creator":"Writer","status":"finished","started":"2024","finished":"2024-03",
            "page":70,"ownership":"owned","noteCount":1}],
        ["mark","n",{"on":"b","quote":"Once","note":"Good","place":"p. 3",
            "authorLabel":"Reader","authorKind":"person","at":"2026-11-06T00:00:00Z"}],
    ]));
}

#[test]
fn find_books_answers_questions_about_reading() {
    let mut s = BooksState::default();
    let books = [
        ("now", "reading", None, Some("atHand")),
        ("read25", "finished", Some("2025-03-01"), Some("away")),
        ("read26", "doneEnough", Some("2026-02-01"), Some("atHand")),
        ("paused", "paused", None, None),
        ("dropped", "abandoned", None, Some("Studio")),
    ];
    let mut n = 0;
    for (id, status, finished, place) in books {
        n += 1;
        apply(
            &mut s,
            n,
            "addBook",
            json!({"id":id,"title":format!("Title {id}"),"creator":"Writer"}),
        );
        n += 1;
        apply(
            &mut s,
            n,
            "setPlan",
            json!({"id":id,"status":status,"finished":finished}),
        );
        if let Some(place) = place {
            n += 1;
            apply(&mut s, n, "setHolding", json!({"id":id,"ownership":"owned","place":place}));
        }
    }
    apply(
        &mut s,
        50,
        "addNote",
        json!({"id":"n1","book":"read25","text":"The Lighthouse scene"}),
    );
    apply(
        &mut s,
        51,
        "addNote",
        json!({"id":"n2","book":"read25","text":"lighthouse again"}),
    );
    apply(
        &mut s,
        52,
        "addNote",
        json!({"id":"n3","book":"now","text":"Nothing here"}),
    );
    let ids = |a: Value| -> Vec<String> {
        let r = q(&s, "findBooks", a);
        r["value"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(ids(json!({"statuses":["reading"]})), ["now"]);
    assert_eq!(
        ids(json!({"statuses":["finished","doneEnough"]})),
        ["read26", "read25"]
    );
    assert_eq!(
        ids(json!({"statuses":["finished","doneEnough"],"finishedYear":2025})),
        ["read25"]
    );
    assert_eq!(ids(json!({"place":"atHand"})), ["read26", "now"]);
    assert_eq!(ids(json!({"place":"away"})), ["read25"]);
    assert_eq!(
        ids(json!({"statuses":["paused","abandoned"]})),
        ["dropped", "paused"]
    );
    let found = q(&s, "findBooks", json!({"notes":"LIGHTHOUSE"}));
    let row = &found["value"]["rows"][0];
    assert_eq!(found["value"]["total"], 1);
    assert_eq!(row["id"], "read25");
    assert_eq!(row["place"], "away");
    assert_eq!(
        row["matchedNotes"],
        json!({"count":2,"newest":{"id":"n2","textPreview":"lighthouse again"}})
    );
    // Paging keeps its filters, and bad filters are refused.
    let first = q(&s, "findBooks", json!({"place":"atHand","limit":1}));
    let cursor = first["value"]["next"].as_str().unwrap().to_owned();
    assert_eq!(
        ids(json!({"place":"atHand","limit":1,"cursor":cursor})),
        ["now"]
    );
    for bad in [
        json!({"statuses":[]}),
        json!({"statuses":["reading","reading"]}),
        json!({"statuses":["someday"]}),
        json!({"place":""}),
        json!({"notes":""}),
        json!({"shelf":"x"}),
    ] {
        assert_eq!(q(&s, "findBooks", bad)["reason"], "invalidArgument");
    }
}
