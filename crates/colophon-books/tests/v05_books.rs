//! Books tool calls and request-ledger journeys.
#![allow(clippy::unwrap_used, clippy::cloned_ref_to_slice_refs)]
use colophon_books::ReadingBooks;
use colophon_core::domain::{DomainModule, ModuleRegistry};
use colophon_core::v05::account::*;
use colophon_core::v05::encoding::{canonical, digest};
use colophon_core::v05::history::Objects;
use colophon_core::v05::records::{HeldRecord, Level};
use colophon_core::v05::{Failure, Reason};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[allow(dead_code)]
#[path = "../../colophon-core/tests/v05_account_support/mod.rs"]
mod v05_account_support;
use v05_account_support::*;

fn create(namespaces: &[&str]) -> Fixture {
    create_with_modules(
        namespaces,
        0,
        ModuleRegistry::default()
            .with(&colophon_saved::ReadingSaved)
            .with(&colophon_notes::Notes)
            .with(&ReadingBooks),
    )
}

fn books_terms(access: &str, kinds: Option<&[&str]>) -> Value {
    let mut entry = json!({"namespace": "reading.books", "access": access});
    if let Some(k) = kinds {
        entry["kinds"] = json!(k);
    }
    json!({"records": [entry],
           "expires": colophon_core::v05::write::format_date(T0 + 7 * 24 * HOUR)})
}

/// A books account with one member of `kind` holding `terms`, and that member's session.
fn books_member(kind: &str, terms: Value) -> (Fixture, Account) {
    let mut f = create(&["reading.books"]);
    let member = f.host.identity(33);
    admit(&mut f, &member, "Member", kind, terms.clone(), terms);
    let s = member_session(&f, &member);
    (f, s)
}

/// `name → effect` for the operation tools of `reading.books`.
fn book_effects(a: &Account) -> BTreeMap<String, String> {
    a.tools()
        .into_iter()
        .filter_map(|t| {
            let wire = serde_json::to_value(&t).unwrap();
            let effect = wire["effect"].as_str().unwrap().to_string();
            let name = t.name.strip_prefix("reading.books__")?.to_string();
            (effect != "read").then_some((name, effect))
        })
        .collect()
}

fn effects(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn answered(o: colophon_core::model::Outcome<CallResult>) -> CallResult {
    match o {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("expected an answer: {other:?}"),
    }
}

const ADD_BOOK: &str = "reading.books__addBook";

#[test]
fn tool_effects_follow_access_kinds_and_the_domain_policy() {
    // Read: queries only, each with effect read.
    let (_f, a) = books_member("agent", books_terms("read", None));
    let tools = a.tools();
    assert!(!tools.is_empty());
    assert!(tools
        .iter()
        .all(|t| serde_json::to_value(t).unwrap()["effect"] == "read"));
    assert!(book_effects(&a).is_empty());
    // Propose: every offered kind proposes; withheld kinds are absent.
    let (_f, a) = books_member("agent", books_terms("propose", None));
    let proposed = effects(&[
        ("addBook", "propose"),
        ("editBook", "propose"),
        ("setPlan", "propose"),
        ("setHolding", "propose"),
        ("position", "propose"),
        ("addNote", "propose"),
        ("editNote", "propose"),
        ("resolveNote", "propose"),
        ("resolvePlan", "propose"),
    ]);
    assert_eq!(book_effects(&a), proposed);
    // Write: allowed kinds write, a person's words are only proposed, deletions are withheld.
    let (_f, a) = books_member("agent", books_terms("write", None));
    let written = effects(&[
        ("addBook", "write"),
        ("editBook", "write"),
        ("setPlan", "write"),
        ("setHolding", "write"),
        ("position", "write"),
        ("addNote", "write"),
        ("editNote", "propose"),
        ("resolveNote", "propose"),
        ("resolvePlan", "propose"),
    ]);
    assert_eq!(book_effects(&a), written);
    // Write restricted by kinds: kinds the grant excludes are not listed.
    let (_f, a) = books_member(
        "agent",
        books_terms("write", Some(&["addBook", "editNote", "deleteBook"])),
    );
    let narrowed = effects(&[("addBook", "write"), ("editNote", "propose")]);
    assert_eq!(book_effects(&a), narrowed);
    // A device is governed by its grant alone.
    let (_f, d) = books_member("device", books_terms("write", None));
    let all = book_effects(&d);
    assert_eq!(all.len(), 12, "{all:?}");
    assert!(all.values().all(|e| e == "write"));
    let (_f, d) = books_member("device", books_terms("propose", None));
    assert!(book_effects(&d).values().all(|e| e == "propose"));
    assert_eq!(book_effects(&d).len(), 12);
}

#[test]
fn a_tool_call_reads_writes_and_proposes() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let read = answered(call_tool(
        &mut a,
        &mut f.host,
        "reading.books__books",
        json!({}),
        None,
    ));
    assert!(matches!(read, CallResult::Read { .. }), "{read:?}");
    let book = json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert"});
    let CallResult::Written { operation, .. } =
        answered(call_tool(&mut a, &mut f.host, ADD_BOOK, book, None))
    else {
        panic!("a write under write access")
    };
    let view = match a.view("reading.books").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    assert!(view
        .admitted
        .iter()
        .any(|o| o.id == operation && o.origin == "ai"));
    // A propose-only kind becomes a pending proposal, even under a write grant.
    let edit = json!({"id": "n1", "text": "A better line"});
    let CallResult::Proposed { proposal, .. } = answered(call_tool(
        &mut a,
        &mut f.host,
        "reading.books__editNote",
        edit,
        None,
    )) else {
        panic!("editNote is propose-only for agents")
    };
    let props = a.proposals("reading.books");
    assert!(props
        .iter()
        .any(|p| p.id == proposal && p.state == "pending"));
    // Under propose access every write is a proposal.
    let (mut f, mut p) = books_member("agent", books_terms("propose", None));
    let book = json!({"id": "b2", "title": "Emma", "creator": "Jane Austen"});
    let r = answered(call_tool(&mut p, &mut f.host, ADD_BOOK, book, None));
    assert!(matches!(r, CallResult::Proposed { .. }), "{r:?}");
    assert_eq!(p.proposals("reading.books").len(), 1);
}

#[test]
fn create_tools_generate_and_reuse_object_ids() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    for (name, mut input) in [
        (ADD_BOOK, json!({"title":"Book","creator":"Writer"})),
        ("reading.books__addNote", json!({"book":"b","text":"Note"})),
    ] {
        let schema = a
            .tools()
            .into_iter()
            .find(|s| s.name == name)
            .unwrap()
            .input_schema;
        assert!(!schema["required"]
            .as_array()
            .unwrap()
            .contains(&json!("id")));
        assert!(ReadingBooks.validate_input(&schema, &input));
        input["id"] = Value::Null;
        assert!(!ReadingBooks.validate_input(&schema, &input));
    }
    let book = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        json!({"title":"Book","creator":"Writer"}),
        Some("create-book"),
    ));
    let CallResult::Written { id: Some(id), .. } = book else {
        panic!("expected the written book ID");
    };
    assert_eq!(id.len(), 36);
    let tool = "reading.books__addNote";
    let input = json!({"book":id,"text":"Note"});
    let first = answered(call_tool(
        &mut a,
        &mut f.host,
        tool,
        input.clone(),
        Some("create-note"),
    ));
    let CallResult::Written {
        id: Some(ref note), ..
    } = first
    else {
        panic!("expected the written note ID");
    };
    assert_ne!(&id, note);
    let records = a.records().len();
    assert_eq!(
        answered(call_tool(
            &mut a,
            &mut f.host,
            tool,
            input,
            Some("create-note")
        )),
        first
    );
    assert_eq!(a.records().len(), records);

    let (mut f, mut p) = books_member("agent", books_terms("propose", None));
    let proposed = answered(call_tool(
        &mut p,
        &mut f.host,
        ADD_BOOK,
        json!({"title":"Book","creator":"Writer"}),
        Some("propose-book"),
    ));
    assert!(matches!(proposed, CallResult::Proposed { id: Some(_), .. }));
}

#[test]
fn a_tool_call_is_refused_before_signing_with_the_merge_reason() {
    let (mut f, mut a) = books_member("agent", books_terms("write", Some(&["addBook"])));
    let mut reason = |tool: &str, input: Value| {
        let seed = f.host.fresh();
        match a.begin_tool_call(tool, input, None, seed).unwrap() {
            colophon_core::model::Outcome::Failure { reason, .. } => reason,
            other => panic!("{tool}: {other:?}"),
        }
    };
    assert_eq!(reason(ADD_BOOK, json!({"id": "b1"})), "invalidPayload");
    assert_eq!(reason(ADD_BOOK, json!("not an object")), "invalidPayload");
    assert_eq!(
        reason(
            "reading.books__setPlan",
            json!({"id": "b1", "status": "reading"})
        ),
        "outOfScope",
        "a kind the grant excludes"
    );
    assert_eq!(reason("reading.books__nothing", json!({})), "unavailable");
    assert_eq!(reason("notatool", json!({})), "unavailable");
    assert_eq!(
        reason("notes__notebooks", json!({})),
        "notGranted",
        "a namespace outside the grant"
    );
    let (mut f, mut w) = books_member("agent", books_terms("write", None));
    assert_eq!(
        refused(call_tool(
            &mut w,
            &mut f.host,
            "reading.books__deleteBook",
            json!({"id": "b1"}),
            None
        )),
        "outOfScope",
        "a kind withheld from agents under a full write grant"
    );
    let (mut f, mut r) = books_member("agent", books_terms("read", None));
    let book = json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert"});
    assert_eq!(
        refused(call_tool(&mut r, &mut f.host, ADD_BOOK, book, None)),
        "notGranted"
    );
}

#[test]
fn a_repeated_request_returns_its_first_outcome() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let book = json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert"});
    let first = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book.clone(),
        Some("req-1"),
    ));
    let records = a.records().len();
    // The same request again: the first outcome, and nothing signed.
    let seed = f.host.fresh();
    match a
        .begin_tool_call(ADD_BOOK, book.clone(), Some("req-1"), seed)
        .unwrap()
    {
        colophon_core::model::Outcome::Success {
            value: ToolCall::Done(r),
            ..
        } => assert_eq!(r, first),
        other => panic!("{other:?}"),
    }
    assert_eq!(a.records().len(), records);
    // The same request ID with other input, or for another tool, is a conflict.
    let other = json!({"id": "b2", "title": "Emma", "creator": "Jane Austen"});
    assert_eq!(
        refused(call_tool(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            other,
            Some("req-1")
        )),
        "conflict"
    );
    assert_eq!(
        refused(call_tool(
            &mut a,
            &mut f.host,
            "reading.books__editBook",
            book.clone(),
            Some("req-1")
        )),
        "conflict"
    );
    // A new request ID writes again.
    let again = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        json!({"id": "b3", "title": "Ulysses", "creator": "James Joyce"}),
        Some("req-2"),
    ));
    assert_ne!(again, first);
    // The receipts survive a reopen when the host keeps them with its replica.
    let receipts = a.tool_ledger();
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipt_of(&receipts[0]), Some(&first));
    let mut b = reopen(&f, &a, a.records().to_vec());
    let settled = b.restore_tool_ledger(receipts).unwrap();
    assert!(settled.is_empty(), "nothing was in flight");
    let seed = f.host.fresh();
    match b
        .begin_tool_call(ADD_BOOK, book, Some("req-1"), seed)
        .unwrap()
    {
        colophon_core::model::Outcome::Success {
            value: ToolCall::Done(r),
            ..
        } => assert_eq!(r, first),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        refused(call_tool(
            &mut b,
            &mut f.host,
            ADD_BOOK,
            json!({"id": "b4", "title": "Mrs Dalloway", "creator": "Virginia Woolf"}),
            Some("bad id")
        )),
        "invalidPayload",
        "a request ID is printable ASCII without spaces"
    );
}

/// The member's session reopened over `records` (the host's replica after a restart).
fn reopen(f: &Fixture, a: &Account, records: Vec<HeldRecord>) -> Account {
    let mut b = Account::open_with_modules(
        a.objects().clone(),
        records,
        None,
        a.identity().clone(),
        a.now_ms(),
        a.modules(),
    )
    .unwrap();
    let steps = b.begin_unlock_epochs();
    let results = f.host.answer_epochs(a.identity().id(), steps);
    b.finish_unlock_epochs(results).unwrap();
    b
}

fn receipt_of(e: &ToolLedgerEntry) -> Option<&CallResult> {
    match &e.state {
        ToolLedgerState::Finished { result, .. } => Some(result),
        ToolLedgerState::InFlight { .. } => None,
    }
}

fn begin(
    a: &mut Account,
    host: &mut Host,
    tool: &str,
    input: Value,
    request_id: Option<&str>,
) -> colophon_core::model::Outcome<ToolCall> {
    let seed = host.fresh();
    a.begin_tool_call(tool, input, request_id, seed).unwrap()
}

fn to_sign(o: colophon_core::model::Outcome<ToolCall>) -> PendingToolCall {
    match o {
        colophon_core::model::Outcome::Success {
            value: ToolCall::Sign(p),
            ..
        } => p,
        other => panic!("expected a record to sign: {other:?}"),
    }
}

fn book(id: &str) -> Value {
    json!({"id": id, "title": "Dune", "creator": "Frank Herbert"})
}

#[test]
fn a_request_in_flight_is_not_prepared_twice() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let p = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("req-1"),
    ));
    // The reservation is in the ledger before anything is signed.
    let ledger = a.tool_ledger();
    assert_eq!(ledger.len(), 1);
    assert!(
        matches!(&ledger[0].state, ToolLedgerState::InFlight { operation, .. } if operation == p.operation()),
        "{ledger:?}"
    );
    // The same request again while the first is in flight: nothing is prepared.
    match begin(&mut a, &mut f.host, ADD_BOOK, book("b1"), Some("req-1")) {
        colophon_core::model::Outcome::Success {
            value: ToolCall::InFlight { operation },
            ..
        } => assert_eq!(operation, p.operation()),
        other => panic!("{other:?}"),
    }
    // The same ID with other input is a conflict, in flight or not.
    match begin(&mut a, &mut f.host, ADD_BOOK, book("b2"), Some("req-1")) {
        colophon_core::model::Outcome::Failure { reason, .. } => assert_eq!(reason, "conflict"),
        other => panic!("{other:?}"),
    }
    let records = a.records().len();
    let sigs = f.host.sign(p.steps());
    let done = a.finish_tool_call(p, sigs).unwrap();
    assert_eq!(done.finished.records.len(), 1);
    assert_eq!(a.records().len(), records + 1);
    // The reservation became the receipt in the same change.
    let ledger = a.tool_ledger();
    assert_eq!(receipt_of(&ledger[0]), Some(&done.result));
    match begin(&mut a, &mut f.host, ADD_BOOK, book("b1"), Some("req-1")) {
        colophon_core::model::Outcome::Success {
            value: ToolCall::Done(r),
            ..
        } => assert_eq!(r, done.result),
        other => panic!("{other:?}"),
    }
    assert_eq!(a.records().len(), records + 1, "the repeat signs nothing");
}

#[test]
fn a_tool_call_prepared_on_a_moved_chain_tip_is_refused_at_finish() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    // Two calls prepared before either finishes share the member's chain tip.
    let first = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("req-a"),
    ));
    let second = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b2"),
        Some("req-b"),
    ));
    let unnamed = to_sign(begin(&mut a, &mut f.host, ADD_BOOK, book("b3"), None));
    let sigs = f.host.sign(first.steps());
    a.finish_tool_call(first, sigs).unwrap();
    let records = a.records().len();
    for p in [second, unnamed] {
        let sigs = f.host.sign(p.steps());
        let refused = a.finish_tool_call(p, sigs).unwrap_err();
        assert_eq!(refused, Failure::Refused(Reason::Fork));
    }
    assert_eq!(a.records().len(), records, "no record forks the chain");
    // The refused call kept no receipt and no reservation: it can be asked again.
    let ledger = a.tool_ledger();
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0].request_id, "req-a");
    let again = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b2"),
        Some("req-b"),
    ));
    let sigs = f.host.sign(again.steps());
    a.finish_tool_call(again, sigs).unwrap();
    assert_eq!(a.records().len(), records + 1);
}

#[test]
fn plain_writes_on_one_tip_refuse_the_stale_finish_in_both_orders() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let prepare = |a: &Account, id: &str, seed| {
        a.begin_write("reading.books", "addBook", book(id), Level::Write, seed)
            .unwrap()
            .unwrap()
    };
    // Start at the empty tip, then repeat on a populated chain advanced by a replica.
    for (first, second, synced) in [("b1", "b2", false), ("b3", "b4", true)] {
        let records = a.records().len();
        let one = prepare(&a, first, f.host.fresh());
        let two = prepare(&a, second, f.host.fresh());
        let (stale, retry) = if synced {
            let mut replica = reopen(&f, &a, a.records().to_vec());
            let done = run(&mut replica, &f.host, two);
            a.merge(
                Incoming {
                    records: done.records,
                    ..Default::default()
                },
                a.now_ms(),
            )
            .unwrap();
            (one, first)
        } else {
            run(&mut a, &f.host, one);
            (two, second)
        };
        let sigs = f.host.sign(stale.steps());
        assert_eq!(
            a.finish(stale, sigs).unwrap_err(),
            Failure::Refused(Reason::Fork)
        );
        assert_eq!(a.records().len(), records + 1);
        let fresh = prepare(&a, retry, f.host.fresh());
        run(&mut a, &f.host, fresh);
        assert_eq!(a.records().len(), records + 2);
    }
}

#[test]
fn a_reservation_restored_without_its_receipt_is_settled_or_released() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let before = a.records().to_vec();
    let p = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("req-c"),
    ));
    // What the host saved before signing.
    let saved = a.tool_ledger();
    let sigs = f.host.sign(p.steps());
    let done = a.finish_tool_call(p, sigs).unwrap();
    // The host crashed after storing the record but before saving the ledger again: the
    // record is in the replica, so the reservation is settled into the receipt.
    let mut b = reopen(&f, &a, a.records().to_vec());
    assert_eq!(
        b.restore_tool_ledger(saved.clone()).unwrap(),
        vec!["req-c".to_string()]
    );
    match begin(&mut b, &mut f.host, ADD_BOOK, book("b1"), Some("req-c")) {
        colophon_core::model::Outcome::Success {
            value: ToolCall::Done(r),
            ..
        } => assert_eq!(r, done.result),
        other => panic!("{other:?}"),
    }
    // The host crashed after signing and before storing: the record is absent.
    let mut c = reopen(&f, &a, before.clone());
    assert!(c.restore_tool_ledger(saved.clone()).unwrap().is_empty());
    assert!(matches!(
        begin(&mut c, &mut f.host, ADD_BOOK, book("b1"), Some("req-c")),
        colophon_core::model::Outcome::Success {
            value: ToolCall::InFlight { .. },
            ..
        }
    ));
    // Once the host has synced its own records and still lacks it, it releases the
    // reservation, and the call is prepared again with a new operation ID.
    assert_eq!(c.release_tool_call("req-c"), ToolRelease::Released);
    assert_eq!(c.release_tool_call("req-c"), ToolRelease::NotInFlight);
    let again = to_sign(begin(
        &mut c,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("req-c"),
    ));
    let sigs = f.host.sign(again.steps());
    let redone = c.finish_tool_call(again, sigs).unwrap();
    assert_ne!(redone.result, done.result);
    // A release of a reservation whose record is held settles it instead.
    let mut d = reopen(&f, &a, before);
    d.restore_tool_ledger(saved).unwrap();
    d.merge(
        Incoming {
            objects: Objects::default(),
            records: done.finished.records.clone(),
        },
        d.now_ms(),
    )
    .unwrap();
    assert_eq!(
        d.release_tool_call("req-c"),
        ToolRelease::Finished(done.result.clone())
    );
}

/// A well-formed receipt for `request_id` (the operation ID is synthetic).
fn synthetic_receipt(request_id: &str, n: usize, finished_ms: i64) -> ToolLedgerEntry {
    ToolLedgerEntry {
        request_id: request_id.to_string(),
        digest: digest(request_id.as_bytes()),
        state: ToolLedgerState::Finished {
            result: CallResult::Written {
                namespace: "reading.books".into(),
                operation: format!("{n:032x}"),
                id: None,
            },
            finished_ms,
        },
    }
}

#[test]
fn a_full_ledger_refuses_new_request_ids_until_the_host_prunes() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let first = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("real-1"),
    ));
    let old: Vec<ToolLedgerEntry> = (1..MAX_LEDGER_ENTRIES)
        .map(|n| synthetic_receipt(&format!("old-{n}"), n, 0))
        .collect();
    a.restore_tool_ledger(old).unwrap();
    assert_eq!(a.tool_ledger().len(), MAX_LEDGER_ENTRIES);
    // Nothing is evicted: a new request ID is refused, and every held ID still answers.
    assert_eq!(
        refused(call_tool(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            book("b2"),
            Some("new-1")
        )),
        "unavailable"
    );
    assert_eq!(
        answered(call_tool(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            book("b1"),
            Some("real-1")
        )),
        first
    );
    assert_eq!(a.tool_ledger().len(), MAX_LEDGER_ENTRIES);
    // A call without a request ID needs no room.
    let r = answered(call_tool(&mut a, &mut f.host, ADD_BOOK, book("b3"), None));
    assert!(matches!(r, CallResult::Written { .. }));
    // A restore past the bound is refused whole.
    let more = vec![synthetic_receipt("over", 0, 0)];
    assert!(a.restore_tool_ledger(more).is_err());
    // The host prunes what it no longer needs; receipts kept since are not touched.
    assert_eq!(a.prune_tool_receipts_where(|id, _| id == "old-1"), 1);
    assert_eq!(a.prune_tool_receipts(1), MAX_LEDGER_ENTRIES - 2);
    assert_eq!(a.tool_ledger().len(), 1);
    let r = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b2"),
        Some("new-1"),
    ));
    assert!(matches!(r, CallResult::Written { .. }));
    assert_eq!(
        answered(call_tool(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            book("b1"),
            Some("real-1")
        )),
        first
    );
}

#[test]
fn a_forged_or_garbled_ledger_is_refused_whole() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let first = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("real-1"),
    ));
    let good = synthetic_receipt("fine", 1, 0);
    let me = a.identity().id().to_string();
    let in_flight = |path: String, operation: &str| ToolLedgerEntry {
        request_id: "flight".into(),
        digest: digest(b"flight"),
        state: ToolLedgerState::InFlight {
            namespace: "reading.books".into(),
            effect: colophon_core::domain::Effect::Write,
            operation: operation.into(),
            id: None,
            path,
        },
    };
    let op = format!("{:032x}", 7);
    let mut bad: Vec<ToolLedgerEntry> = Vec::new();
    let mut e = good.clone();
    e.request_id = "bad id".into();
    bad.push(e);
    let mut e = good.clone();
    e.digest = "ABC".into();
    bad.push(e);
    let mut e = good.clone();
    e.state = ToolLedgerState::Finished {
        result: CallResult::Read { value: json!({}) },
        finished_ms: 0,
    };
    bad.push(e);
    let mut e = good.clone();
    e.state = ToolLedgerState::Finished {
        result: CallResult::Written {
            namespace: "nowhere".into(),
            operation: op.clone(),
            id: None,
        },
        finished_ms: 0,
    };
    bad.push(e);
    // A reservation for another member's chain, or with a path that is not its operation's.
    bad.push(in_flight(
        format!(
            "ops/{}/reading.books/000000000001-{op}.json",
            "0".repeat(32)
        ),
        &op,
    ));
    bad.push(in_flight(
        format!(
            "ops/{me}/reading.books/000000000001-{}.json",
            "1".repeat(32)
        ),
        &op,
    ));
    bad.push(in_flight(
        format!("ops/{me}/reading.books/1-{op}.json"),
        &op,
    ));
    let mut e = in_flight(
        format!("ops/{me}/reading.books/000000000001-{op}.json"),
        &op,
    );
    e.state = match e.state {
        ToolLedgerState::InFlight {
            namespace,
            operation,
            path,
            ..
        } => ToolLedgerState::InFlight {
            namespace,
            effect: colophon_core::domain::Effect::Read,
            operation,
            id: None,
            path,
        },
        other => other,
    };
    bad.push(e);
    let before = a.tool_ledger();
    for e in bad {
        assert!(
            a.restore_tool_ledger(vec![good.clone(), e.clone()])
                .is_err(),
            "{e:?}"
        );
        assert_eq!(
            a.tool_ledger(),
            before,
            "nothing is taken from a refused ledger"
        );
    }
    assert!(a
        .restore_tool_ledger(vec![good.clone(), good.clone()])
        .is_err());
    assert_eq!(a.tool_ledger(), before);
    // Garbled stored bytes do not parse into an entry at all.
    let garbled: std::result::Result<ToolLedgerEntry, _> = serde_json::from_value(json!({
        "requestId": "x", "digest": "0".repeat(64), "state": "nothing"
    }));
    assert!(garbled.is_err());
    // A receipt naming a record in a namespace other than books restores (Booklist sync,
    // 7 December: one such entry refused the whole ledger, and every later call with it).
    let mut other = synthetic_receipt("saved-1", 11, 0);
    other.state = ToolLedgerState::Finished {
        result: CallResult::Written {
            namespace: "reading.saved".into(),
            operation: format!("{:032x}", 11),
            id: Some("harvard-classics".into()),
        },
        finished_ms: 0,
    };
    a.restore_tool_ledger(vec![other]).unwrap();
    // A well-formed entry for a request ID already held does not replace it.
    let mut shadow = synthetic_receipt("real-1", 9, 0);
    shadow.digest = before[0].digest.clone();
    a.restore_tool_ledger(vec![shadow]).unwrap();
    assert_eq!(
        answered(call_tool(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            book("b1"),
            Some("real-1")
        )),
        first
    );
    // The ledger's stored form round-trips.
    let wire = serde_json::to_value(a.tool_ledger()).unwrap();
    let back: Vec<ToolLedgerEntry> = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(back, a.tool_ledger());
    assert_eq!(wire[0]["state"], "finished", "{wire}");
}

/// An object nested `depth` containers deep (the outer object counts).
fn nested(depth: usize) -> Value {
    let mut v = json!([]);
    for _ in 2..depth {
        v = json!([v]);
    }
    json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert", "extra": v})
}

#[test]
fn an_oversized_or_deep_input_is_refused_before_anything_is_reserved() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let records = a.records().len();
    let huge = json!({
        "id": "b1", "title": "x".repeat(MAX_TOOL_INPUT_BYTES), "creator": "Frank Herbert"
    });
    for (input, why) in [
        (nested(64), "64 deep: 65 inside the plaintext"),
        (nested(65), "65 deep"),
        (nested(1_000), "1,000 deep"),
        (huge, "too large"),
    ] {
        for tool in [ADD_BOOK, "reading.books__books"] {
            let seed = f.host.fresh();
            match a
                .begin_tool_call(tool, input.clone(), Some("deep"), seed)
                .unwrap()
            {
                colophon_core::model::Outcome::Failure { reason, .. } => {
                    assert_eq!(reason, "invalidPayload", "{tool}: {why}")
                }
                other => panic!("{tool}: {why}: {other:?}"),
            }
        }
    }
    assert!(a.tool_ledger().is_empty());
    assert_eq!(a.records().len(), records);
    // Depth 63 is the deepest input, and it is written and read back: the record it becomes
    // nests 64 deep, the §2.3 bound.
    let written = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        nested(63),
        Some("d-63"),
    ));
    assert!(matches!(written, CallResult::Written { .. }), "{written:?}");
    assert_eq!(a.records().len(), records + 1);
}

/// `input` with an `extra` string padded so the input's canonical encoding is exactly `size`
/// bytes; each `unit` of the padding encodes as `unit_len` bytes.
fn sized(id: &str, size: usize, unit: char, unit_len: usize) -> Value {
    let base = json!({"id": id, "title": "Dune", "creator": "Frank Herbert", "extra": ""});
    let empty = canonical(&base).unwrap().len();
    let room = size - empty;
    let mut s: String = std::iter::repeat_n(unit, room / unit_len).collect();
    s.extend(std::iter::repeat_n('a', room % unit_len));
    let mut v = base;
    v["extra"] = json!(s);
    assert_eq!(canonical(&v).unwrap().len(), size);
    v
}

#[test]
fn an_input_at_the_byte_bound_becomes_a_record_that_fits() {
    use colophon_core::domain::{AdmittedOperation, ModuleState, Spec};
    use colophon_core::model::Outcome;

    // No built-in operation fills both 128-byte fields. Reuse the books projection:
    // admission is visible in the namespace view even for kinds the projection ignores.
    struct Wide;
    impl DomainModule for Wide {
        fn namespace(&self) -> &'static str {
            std::str::from_utf8(&[b'n'; 128]).unwrap()
        }
        fn display_name(&self) -> &'static str {
            "Wide"
        }
        fn write_phrase(&self, _: &str) -> Option<&'static str> {
            None
        }
        fn contribution_names(&self, _: &str) -> (&'static str, &'static str) {
            ("item", "items")
        }
        fn operations(&self) -> Vec<Spec> {
            vec![Spec {
                name: "k".repeat(128),
                description: String::new(),
                input_schema: json!({"type":"object"}),
                effect: None,
            }]
        }
        fn queries(&self) -> Vec<Spec> {
            vec![]
        }
        fn new_state(&self) -> Box<dyn ModuleState> {
            ReadingBooks.new_state()
        }
        fn restore_state(&self, checkpoint: Value) -> colophon_core::Result<Box<dyn ModuleState>> {
            ReadingBooks.restore_state(checkpoint)
        }
        fn fold(&self, ops: &[AdmittedOperation]) -> Value {
            ReadingBooks.fold(ops)
        }
    }

    fn check((mut f, mut a): (Fixture, Account), tool: &str, id: &str, unit: char, len: usize) {
        let records = a.records().len();
        let over = sized(id, MAX_TOOL_INPUT_BYTES + 1, unit, len);
        assert_eq!(
            refused(call_tool(&mut a, &mut f.host, tool, over, Some(id))),
            "invalidPayload"
        );
        let at = sized(id, MAX_TOOL_INPUT_BYTES, unit, len);
        let r = answered(call_tool(&mut a, &mut f.host, tool, at, Some(id)));
        let CallResult::Written {
            operation,
            namespace,
            ..
        } = r
        else {
            panic!("expected a write: {r:?}");
        };
        assert_eq!(a.records().len(), records + 1);
        assert!(a.records().last().unwrap().bytes.len() <= MAX_RECORD_BYTES);
        let Outcome::Success { value, .. } = a.view(&namespace).unwrap() else {
            panic!("could not read the written namespace");
        };
        let [op] = value.admitted.as_slice() else {
            panic!("expected one admitted operation");
        };
        assert_eq!(op.id, operation);
        assert_eq!(format!("{namespace}__{}", op.kind), tool);
        assert_eq!(canonical(&op.payload).unwrap().len(), MAX_TOOL_INPUT_BYTES);
    }

    let books = books_member("agent", books_terms("write", None));
    check(books, ADD_BOOK, "p1", 'x', 1);

    // Each escaped U+0001 consumes six bytes in the canonical plaintext.
    let ns = Wide.namespace();
    let kind = &Wide.operations()[0].name;
    let mut f = create_with_modules(&[ns], 0, ModuleRegistry::default().with(&Wide));
    let member = f.host.identity(33);
    let terms = json!({"records":[{"namespace":ns,"access":"write","kinds":[kind]}]});
    admit(&mut f, &member, "Member", "device", terms.clone(), terms);
    let a = member_session(&f, &member);
    check((f, a), &format!("{ns}__{kind}"), "p2", '\u{1}', 6);
}

#[test]
fn every_listed_tool_name_resolves_to_one_tool() {
    let (_f, d) = books_member("device", books_terms("write", None));
    let names: Vec<String> = d.tools().into_iter().map(|t| t.name).collect();
    let unique: BTreeSet<&String> = names.iter().collect();
    assert_eq!(unique.len(), names.len(), "{names:?}");
}

fn book_with_notes() -> (Fixture, Account, Account) {
    let (mut f, mut agent) = books_member("agent", books_terms("write", None));
    let device = f.host.identity(34);
    let terms = books_terms("write", None);
    admit(&mut f, &device, "Device", "device", terms.clone(), terms);
    let mut writer = member_session(&f, &device);
    for (kind, payload) in [
        ("addBook", book("b")),
        ("addNote", json!({"book":"b","id":"n1","text":"A line"})),
        (
            "addNote",
            json!({"book":"b","id":"session","text":"90 seconds","example.session":{"seconds":90}}),
        ),
    ] {
        let write = writer
            .begin_write("reading.books", kind, payload, Level::Write, f.host.fresh())
            .unwrap()
            .unwrap();
        run(&mut writer, &f.host, write);
    }
    agent
        .merge(
            Incoming {
                objects: writer.objects().clone(),
                records: writer.records().to_vec(),
            },
            writer.now_ms(),
        )
        .unwrap();
    (f, agent, writer)
}

#[test]
fn accepting_suggested_edits_preserves_structured_notes() {
    let (mut f, mut agent, mut writer) = book_with_notes();
    let ns = "reading.books";
    let mut suggest = |payload| {
        let CallResult::Proposed { proposal, .. } = answered(call_tool(
            &mut agent,
            &mut f.host,
            "reading.books__editNote",
            payload,
            None,
        )) else {
            panic!("expected a suggested edit")
        };
        proposal
    };
    let plain = suggest(json!({"id":"n1","text":"A better line"}));
    let session = suggest(json!({"id":"session","text":"Changed"}));
    let extra = suggest(json!({"id":"n1","text":"New","example.session":{"seconds":20}}));
    writer
        .merge(
            Incoming {
                objects: Objects::default(),
                records: agent.records().to_vec(),
            },
            agent.now_ms(),
        )
        .unwrap();
    let held = writer.records().len();
    for ids in [
        vec![session.clone()],
        vec![plain.clone(), session.clone()],
        vec![extra.clone()],
    ] {
        assert!(
            matches!(writer.begin_resolution(ns, true, &ids, f.host.fresh()),
            Err(Failure::Malformed(reason)) if reason.contains("original app"))
        );
        assert!(
            matches!(writer.begin_write(ns, "colophon.accept", json!({"proposals":ids}), Level::Write, f.host.fresh()),
            Err(Failure::Malformed(reason)) if reason.contains("original app"))
        );
    }
    assert_eq!(writer.records().len(), held);
    assert_eq!(writer.proposals(ns).len(), 3);
    assert!(writer.proposals(ns).iter().all(|p| p.state == "pending"));
    let decline = writer
        .begin_resolution(ns, false, &[session, extra], f.host.fresh())
        .unwrap();
    run(&mut writer, &f.host, decline);
    let accept = writer
        .begin_resolution(ns, true, &[plain], f.host.fresh())
        .unwrap();
    run(&mut writer, &f.host, accept);
    let note = |id| match writer.query(ns, "note", json!({"id":id})).unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    assert_eq!(note("n1")["value"]["text"], "A better line");
    assert_eq!(note("session")["value"]["text"], "90 seconds");
    assert_eq!(
        note("session")["value"]["extensions"]["example.session"]["seconds"],
        90
    );
}

#[test]
fn characterise_an_agent_accepting_its_own_proposal_through_begin_resolution() {
    // Characterisation only: the tool surface does not offer `colophon.accept` to agents, but
    // the lower-level `begin_resolution` lets an agent with `write` access accept a proposal it
    // made itself, including one of a kind the domain keeps propose-only for agents. Whether
    // that should change is an open decision; this test pins today's behaviour.
    let (mut f, mut a, _) = book_with_notes();
    let note = json!({"id": "n1", "text": "A better line"});
    let CallResult::Proposed { proposal, .. } = answered(call_tool(
        &mut a,
        &mut f.host,
        "reading.books__editNote",
        note,
        None,
    )) else {
        panic!("editNote is propose-only for agents")
    };
    let seed = f.host.fresh();
    let action = a
        .begin_resolution("reading.books", true, &[proposal.clone()], seed)
        .unwrap();
    run(&mut a, &f.host, action);
    let state = a
        .proposals("reading.books")
        .into_iter()
        .find(|p| p.id == proposal)
        .map(|p| p.state);
    assert_eq!(state.as_deref(), Some("accepted"));
}

#[test]
fn a_tool_call_and_a_plain_write_prepared_together_in_both_orders() {
    for tool_first in [true, false] {
        let (mut f, mut a) = books_member("agent", books_terms("write", None));
        let tool = to_sign(begin(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            book("b1"),
            Some("t-1"),
        ));
        let seed = f.host.fresh();
        let write = a
            .begin_write("reading.books", "addBook", book("b2"), Level::Write, seed)
            .unwrap()
            .unwrap();
        let records = a.records().len();
        let tool_sigs = f.host.sign(tool.steps());
        let write_sigs = f.host.sign(write.steps());
        let refused = if tool_first {
            a.finish_tool_call(tool, tool_sigs).unwrap();
            a.finish(write, write_sigs).unwrap_err()
        } else {
            a.finish(write, write_sigs).unwrap();
            a.finish_tool_call(tool, tool_sigs).unwrap_err()
        };
        assert_eq!(refused, Failure::Refused(Reason::Fork));
        assert_eq!(a.records().len(), records + 1);
        if !tool_first {
            // Refused at finish, it keeps no reservation: the ID can be used again.
            assert!(a.tool_ledger().is_empty());
        }
    }
}

#[test]
fn a_ledger_full_of_abandoned_reservations_recovers_by_release() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let p = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("tmpl"),
    ));
    let template = a.tool_ledger().remove(0);
    drop(p);
    let ToolLedgerState::InFlight {
        namespace,
        effect,
        operation,
        path,
        ..
    } = template.state
    else {
        panic!()
    };
    let abandoned: Vec<ToolLedgerEntry> = (1..MAX_LEDGER_ENTRIES)
        .map(|n| {
            let op = format!("{n:032x}");
            ToolLedgerEntry {
                request_id: format!("gone-{n}"),
                digest: digest(format!("gone-{n}").as_bytes()),
                state: ToolLedgerState::InFlight {
                    namespace: namespace.clone(),
                    effect,
                    operation: op.clone(),
                    id: None,
                    path: path.replace(&operation, &op),
                },
            }
        })
        .collect();
    a.restore_tool_ledger(abandoned).unwrap();
    assert_eq!(a.tool_ledger().len(), MAX_LEDGER_ENTRIES);
    assert_eq!(
        refused(call_tool(
            &mut a,
            &mut f.host,
            ADD_BOOK,
            book("b2"),
            Some("new")
        )),
        "unavailable"
    );
    assert_eq!(
        a.prune_tool_receipts(i64::MAX),
        0,
        "reservations are never pruned"
    );
    for n in 1..MAX_LEDGER_ENTRIES {
        assert_eq!(
            a.release_tool_call(&format!("gone-{n}")),
            ToolRelease::Released
        );
    }
    assert_eq!(a.release_tool_call("tmpl"), ToolRelease::Released);
    let r = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b2"),
        Some("new"),
    ));
    assert!(matches!(r, CallResult::Written { .. }));
}

#[test]
fn a_restore_checks_shape_not_authenticity() {
    // These are the host-trust risks docs/agent-access.md §3.2 states, shown as they are.
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let first = answered(call_tool(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("real"),
    ));
    let records = a.records().to_vec();
    // A forged receipt with the right digest is returned as the call's outcome.
    let mut b = reopen(&f, &a, records.clone());
    let forged = ToolLedgerEntry {
        request_id: "forged".into(),
        digest: digest(&canonical(&json!({"input": book("b9"), "tool": ADD_BOOK})).unwrap()),
        state: ToolLedgerState::Finished {
            result: first.clone(),
            finished_ms: b.now_ms(),
        },
    };
    b.restore_tool_ledger(vec![forged]).unwrap();
    let r = answered(call_tool(
        &mut b,
        &mut f.host,
        ADD_BOOK,
        book("b9"),
        Some("forged"),
    ));
    assert_eq!(r, first, "never ran, yet answered");
    assert_eq!(b.records().len(), records.len());
    // A rolled-back ledger (here: none) forgets the receipt, and the call runs again.
    let mut c = reopen(&f, &a, records.clone());
    let again = answered(call_tool(
        &mut c,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("real"),
    ));
    assert_ne!(again, first);
    assert_eq!(c.records().len(), records.len() + 1);
}

#[test]
fn a_release_before_a_late_record_lets_the_call_run_twice() {
    let (mut f, mut a) = books_member("agent", books_terms("write", None));
    let before = a.records().to_vec();
    let p = to_sign(begin(
        &mut a,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("late"),
    ));
    // The host saved the reservation, then the first attempt finished and was published
    // elsewhere; this copy holds the reservation and not the record.
    let reserved = a.tool_ledger();
    let sigs = f.host.sign(p.steps());
    let late = a.finish_tool_call(p, sigs).unwrap();
    let mut b = reopen(&f, &a, before);
    b.restore_tool_ledger(reserved).unwrap();
    assert_eq!(b.release_tool_call("late"), ToolRelease::Released);
    let second = answered(call_tool(
        &mut b,
        &mut f.host,
        ADD_BOOK,
        book("b1"),
        Some("late"),
    ));
    assert_ne!(second, late.result, "two records for one request ID");
}
