//! The shipping CLI runs both sides of an approval against the core's simulated home.
//! The owner creates a library and approves an agent. The agent writes, the owner reads
//! the book, and a second agent proposes another book for the owner to accept.
#![allow(clippy::unwrap_used, clippy::cloned_ref_to_slice_refs)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;

use colophon_cli::args;
use colophon_cli::commands::Reply;
use colophon_cli::error::CliResult;
use colophon_cli::host::Env;
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::account::{finish_request, prepare_request, Account, Identity};
use colophon_core::v05::engine::exchange::{Method, Request, Response};
use colophon_core::v05::history::Objects;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::write::calls::RequestSpec;
use colophon_core::v05::write::{format_date, SignatureResult};
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use support::{Host, SimHome, Wire, SEC, T0};

include!("rehearsal_support/rig.rs");

#[test]
fn copy_resumes_after_a_lost_upload_ack_and_head_ahead() {
    let origin = LOOPBACK_ORIGIN;
    let rig = Rig::at(origin);
    let source = rig.owner_ok(&["create", "--home", origin, "--namespaces", "notes"]);
    let member = format!("{}/device", source["account"].as_str().unwrap());
    rig.owner_ok(&[
        "--as",
        &member,
        "write",
        "notes",
        "createNotebook",
        r#"{"id":"one","title":"One"}"#,
    ]);

    rig.world.borrow_mut().lose_copy_ack = true;
    let error = rig
        .owner(&["copy", "--from", &member, "--expires", "1d"])
        .unwrap_err();
    assert_eq!(error.reason(), "unavailable");
    assert!(error
        .detail()
        .contains("Copy library: The library's home has changes this computer can't check yet"));
    let copy = {
        let mut world = rig.world.borrow_mut();
        assert!(world.copy_heads_ahead.take().unwrap() >= 2);
        assert_eq!(world.sims.len(), 2);
        // Let the home sign at the real response time, more than a minute after sync began.
        world.slow_head = true;
        world
            .sims
            .values()
            .find(|sim| source["account"] != sim.account)
            .unwrap()
            .account
            .clone()
    };
    assert!(error.detail().contains(&format!("copy --resume {copy}")));
    let resumed = rig.owner_ok(&["copy", "--resume", &copy]);
    assert_eq!(resumed["copy"], copy);
    assert_eq!(rig.world.borrow().sims.len(), 2);
    assert_eq!(rig.home_ops(), 2);
    let view = rig.owner_ok(&[
        "--as",
        &format!("{copy}/device"),
        "read",
        "notes",
        "notebooks",
    ]);
    assert!(view.to_string().contains("One"), "{view}");
}

fn approve_copy_reader(rig: &Rig) -> Value {
    let invite = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let joined = rig
        .agent(&[
            "join",
            &invite.to_string(),
            "--label",
            "Reader",
            "--ask",
            "notes:read",
            "--as",
            "reader",
        ])
        .unwrap();
    assert_eq!(joined.exit, 3);
    rig.owner_ok(&[
        "approve",
        joined.value["request"].as_str().unwrap(),
        "--read",
        "notes",
        "--yes",
    ]);
    invite
}

#[test]
fn long_copy_refreshes_source_and_copy_heads_mid_pass() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let invite = approve_copy_reader(&rig);
    let member = format!("{}/device", invite["account"].as_str().unwrap());
    rig.owner_ok(&[
        "--as",
        &member,
        "write",
        "notes",
        "createNotebook",
        r#"{"id":"one","title":"One"}"#,
    ]);
    rig.agent_ok(&["--as", "reader", "sync"]);

    for sim in rig.world.borrow_mut().sims.values_mut() {
        sim.requests.clear();
    }
    rig.world.borrow_mut().slow_pending = true;
    let copied = rig.agent_ok(&["copy", "--from", "reader"]);
    assert_eq!(copied["counts"]["notes"]["createNotebook"], 1);
    {
        let world = rig.world.borrow();
        for home in [&invite["home"], &copied["home"]] {
            let requests = &world.sims[home.as_str().unwrap()].requests;
            assert!(
                requests.windows(3).any(|steps| steps == [
                    "Get /pending",
                    "Get /head",
                    "Get /changes",
                ]),
                "{requests:?}"
            );
        }
    }
    let view = rig.agent_ok(&[
        "--as",
        &format!("{}/device", copied["copy"].as_str().unwrap()),
        "read",
        "notes",
        "notebooks",
    ]);
    assert!(view.to_string().contains("One"), "{view}");
}

#[test]
fn copy_picks_up_a_pending_source_approval() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    approve_copy_reader(&rig);
    // Approved at the home, not yet seen here (status would look and let it in).
    let reader = colophon_cli::dir::select_member(&rig.agent_root, Some("reader")).unwrap();
    assert!(!colophon_cli::state::MemberFile::load(&reader).unwrap().joined);
    let copied = rig.agent_ok(&["copy", "--from", "reader"]);
    assert!(copied["counts"]["notes"].is_object(), "{copied}");
}

/// A place in a transcript.
fn anchor() -> Value {
    json!({"reference": {"transcript": "t", "revision": "r", "episode": "e",
        "blob": {"digest": "a".repeat(64), "size": 5, "mediaType": "text/plain"}},
        "startUTF16": 0, "lengthUTF16": 5, "quote": "hello"})
}

/// Let an agent, `helper`, into the library and have it answer a question of `device`'s. Its ID.
fn ask_and_answer(rig: &Rig, library: &str, home: &str, device: &str, proposes: &str) -> String {
    let anchor = &anchor();
    let write = |who: &str, kind: &str, payload: Value| {
        rig.owner_ok(&["--as", who, "write", "listening.podcasts", kind, &payload.to_string()]);
    };
    let asked = rig.owner_ok(&["--as", "helper", "request", "--account", library, "--home", home,
        "--role", "agent", "--label", "Helper", "--write", "listening.podcasts",
        "--propose", proposes]);
    let approved = rig.owner_ok(&["--as", &format!("{library}/owner"), "approve", asked["request"].as_str().unwrap(), "--yes"]);
    let agent = approved["approved"].as_str().unwrap().to_owned();
    write(device, "askQuestion", json!({"id": "q", "question": "Why?", "scope": [anchor], "worker": agent,
        "expires": format_date(rig.clock.get() + 86_400 * SEC)}));
    let jobs = rig.owner_ok(&["--as", device, "read", "listening.podcasts", "jobs", r#"{"kind":"question"}"#]);
    let question = jobs["value"]["value"]["rows"][0]["requestRevision"].as_str().unwrap_or_else(|| panic!("{jobs:#}"));
    let scope = colophon_core::records::digest(&colophon_core::records::canonical(&json!([anchor])).unwrap());
    write("helper", "answerQuestion", json!({"id": "q", "request": question, "scopeDigest": scope,
        "claims": [{"text": "Because", "citations": [anchor]}]}));
    rig.owner_ok(&["--as", device, "sync"]);
    agent
}

/// A copy names what it leaves out, and nobody who wrote what it holds, also when the library was
/// itself moved before.
#[test]
fn a_copy_of_a_moved_library_names_no_writer_and_says_what_it_leaves_out() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces",
        "listening.podcasts,notes"]);
    let (old, writer) = (made["account"].as_str().unwrap(), made["device"].as_str().unwrap());
    let kinds = rig.owner_root.with_extension("signed.json");
    std::fs::write(&kinds, json!([{"name": "card", "version": 2, "merge": "fields", "maxBytes": 400,
        "required": ["text"], "fields": {"text": {"type": "string"}, "sealed": {"type": "string"}},
        "rules": {"writers": {"sealed": [writer]}}}]).to_string()).unwrap();
    rig.owner_ok(&["namespace", "add", "work", "--kinds", kinds.to_str().unwrap()]);
    std::fs::remove_file(&kinds).unwrap();
    let card = |payload: Value| rig.owner_ok(&["--as", &format!("{old}/device"), "write", "work", "card", &payload.to_string()]);
    card(json!({"id": "open", "text": "Anyone's"}));
    card(json!({"id": "mine", "text": "Signed", "sealed": "yes"}));
    // An answer only an agent may give, which the podcasts set aside when a device gives it.
    ask_and_answer(&rig, old, made["home"].as_str().unwrap(), &format!("{old}/device"), "notes");
    let preview = rig.owner_ok(&["upgrade", "--from", old]);
    let moved = rig.owner(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()]).unwrap();
    assert_eq!((moved.exit, &moved.value["ok"]), (0, &json!(true)), "{:#}", moved.value);
    let new = moved.value["into"].as_str().unwrap();
    let copied = rig.owner(&["copy", "--from", &format!("{new}/device"), "--expires", "1d"]).unwrap();
    assert!(copied.text.unwrap().contains("Left out: 2 changes that only their writer may make, or that need a record this key can't read."));
    let copied = copied.value;
    let left_out: Vec<_> = copied["notices"].as_array().unwrap().iter()
        .map(|n| (n["kind"].as_str().unwrap(), n["count"].as_u64().unwrap(), n["reasons"][0].as_str().unwrap()))
        .collect();
    let why = colophon_core::v05::account::imports::WRITER_ONLY;
    assert_eq!(left_out, [("answerQuestion", 1, why), ("card", 1, why)], "{copied:#}");
    let copy = copied["copy"].as_str().unwrap();
    let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, copy, "device").unwrap();
    let session = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), dir).unwrap();
    let held = format!("{:?}", session.engine.account().admitted_operations().unwrap());
    assert!(held.contains("Anyone's") && !held.contains("Signed"), "{held}");
    assert!(!held.contains(writer) && !held.contains(old) && !held.contains(new), "{held}");
}

#[test]
fn an_owner_creates_an_account_approves_an_agent_and_reads_what_it_wrote() {
    let rig = Rig::new();

    // 1. Create: the invite names the slot the door provisioned and the head after the first
    //    upload.
    let base = format!("{ORIGIN}/v1/libraries/{SLOT}");
    let invite = rig.owner_ok(&["create", "--home", &base, "--namespaces", "reading.books,reading.saved"]);
    assert_eq!(invite["home"], base);
    // The library also declares the shared catalog, as an app's first open would.
    assert_eq!(
        invite["namespaces"],
        json!(["connections", "library", "library.devices", "library.purchases", "reading.books", "reading.projects", "reading.saved"])
    );
    assert_eq!(
        invite["address"],
        format!("{} {base}", invite["account"].as_str().unwrap())
    );
    assert!(invite["device"].is_string());
    assert!(invite["head"].is_string());
    {
        let w = rig.world.borrow();
        let sim = w.sims.get(&base).expect("the owner reached the home");
        assert_eq!(sim.account, invite["account"]);
        assert_eq!(sim.head_seq(), invite["seq"].as_u64().unwrap());
    }
    let refused = rig.owner(&["create", "--home", ORIGIN]).unwrap_err();
    assert!(
        refused.detail().contains("already holds a library"),
        "{refused}"
    );

    // 2. An agent joins with the invite: pinned, awaiting approval.
    let join = [
        "join",
        &invite.to_string(),
        "--label",
        "Assistant",
        "--ask",
        "reading.books:write",
        "--ask",
        "reading.saved:read",
        "--as",
        "helper",
    ];
    let r = rig.agent(&join).unwrap();
    assert_eq!(r.exit, 3, "{}", r.value);
    assert_eq!(r.value["pinned"], true);
    let request = r.value["request"].as_str().unwrap().to_string();
    let asked = r.value["terms"]["records"][0]["kinds"].clone();

    // An existing request cannot be resumed on a different home.
    let mut changed = join;
    changed[1] = "https://other.example";
    let refused = rig.agent(&changed).unwrap_err();
    assert!(refused.detail().contains("another request"), "{refused}");

    // 3. The owner cannot turn an agent into an importer, grant an unrequested
    // namespace, or skip confirmation.
    let refused = rig
        .owner(&["--as", "owner", "approve", &request, "--import-for", "device"])
        .unwrap_err();
    assert_eq!(refused.reason(), "notGranted");
    let refused = rig
        .owner(&["approve", &request, "--read", "notes", "--yes"])
        .unwrap_err();
    assert!(refused.detail().contains("never widens"), "{refused}");
    let refused = rig
        .owner(&["approve", &request, "--write", "reading.books"])
        .unwrap_err();
    assert!(refused.detail().contains("--yes"), "{refused}");
    let approved = rig.owner_ok(&[
        "approve",
        &request,
        "--write",
        "reading.books",
        "--read",
        "reading.saved",
        "--expires",
        "3d",
        "--yes",
    ]);
    assert_eq!(approved["role"], "agent");
    assert_eq!(approved["approved"], r.value["memberId"]);
    assert_eq!(approved["granted"]["records"][0]["kinds"], asked);

    // 4. The agent is joined and writes; the owner's device reads it as the person.
    let joined = rig.agent_ok(&join);
    assert_eq!(joined["joined"], true, "{joined}");
    let wrote = rig.agent_ok(&[
        "--as",
        "helper",
        "call",
        "reading.books__addBook",
        "--input",
        r#"{"id":"b1","title":"Dune","creator":"Frank Herbert"}"#,
        "--request-id",
        "req-1",
    ]);
    assert_eq!(wrote["result"]["effect"], "written", "{wrote}");
    assert_eq!(wrote["published"], true);
    assert_eq!(rig.home_ops(), 1);
    let books = rig.owner_ok(&["query", "reading.books__books"]);
    assert!(books.to_string().contains("Dune"), "{books}");
    let members = rig.owner_ok(&["members"]);
    let agent = members["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m.to_string().contains("Assistant"))
        .unwrap_or_else(|| panic!("{members}"))
        .clone();
    assert!(agent["expires_ms"].is_i64(), "{agent}");

    // 5. A second agent proposes; the owner sees the proposal and accepts it.
    let join2 = [
        "join",
        &invite.to_string(),
        "--label",
        "Suggester",
        "--ask",
        "reading.books:propose",
        "--ask",
        "reading.saved:read",
        "--as",
        "suggester",
    ];
    let r = rig.agent(&join2).unwrap();
    assert_eq!(r.exit, 3);
    let request = r.value["request"].as_str().unwrap().to_string();
    // The grant is capped at the proposal access the agent asked for.
    let capped = rig.owner_ok(&[
        "approve", &request, "--write", "reading.books", "--read", "reading.saved", "--yes",
    ]);
    assert_eq!(capped["granted"]["records"], r.value["terms"]["records"]);
    assert_eq!(capped["granted"]["records"][0]["access"], "propose");
    rig.agent_ok(&join2);

    // A suggestion is not a direct write. Both interfaces must also name the read-only collection.
    let member = capped["approved"].as_str().unwrap();
    // The default suggestion list includes edits which require approval. Increasing
    // the level cannot turn those into writes or discard the operation list.
    let denied = rig.owner(&["access", member, "--write", "reading.books", "--yes"]);
    assert!(denied.err().is_some_and(|e| e.to_string().contains("operation limits")));
    let limited = rig.owner_ok(&["access", member, "--until", "1d", "--yes"]);
    assert_eq!(limited["narrowed"], true);
    rig.agent_ok(&["--as", "suggester", "sync"]);
    let status = rig.agent(&["status"]).unwrap();
    let rows = status.value["members"].as_array().unwrap();
    let row = rows.iter().find(|r| r["memberId"] == member).unwrap();
    let status = status.text.unwrap();
    let replies = rig.mcp(&rig.agent_root, "suggester", &[json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "library_status", "arguments": {}}
    })]);
    let detail = replies[0]["result"]["structuredContent"]["detail"].as_str().unwrap();
    let access = "\"Suggester\" can suggest changes to books and read saved articles";
    assert!(status.contains(access) && detail.starts_with(access), "{status}\n{detail}");

    let end = row["expiresMs"].as_i64().unwrap();
    let expires = colophon_core::v05::write::format_date(end);
    assert_eq!(limited["expires"], expires);
    assert_eq!(replies[0]["result"]["structuredContent"]["expiresAt"], expires);

    // A batch cannot report a refusal after silently proposing a book.
    let csv = rig.agent_root.join("proposal.csv");
    std::fs::write(&csv, "index,Title,Author,Format,Status,Ownership,Added date,Started date,Finished date,Archived\n1,Example,Author,,,,,,,\n").unwrap();
    let path = csv.to_str().unwrap();
    let preview = ["--as", "suggester", "import", "books", path, "--dry-run"];
    // A directory with an owner must still respect the selected member.
    assert_eq!(rig.owner(&preview).unwrap_err().reason(), "notJoined");
    rig.agent_ok(&preview);
    let refused = rig.agent(&["--as", "suggester", "import", "books", path]).unwrap();
    assert_eq!(refused.exit, 1, "{}", refused.value);
    assert_eq!(refused.value["refusals"][0]["reason"], "outOfScope");
    let proposed = rig.agent_ok(&[
        "--as",
        "suggester",
        "call",
        "reading.books__addBook",
        "--input",
        r#"{"id":"b3","title":"Ulysses","creator":"James Joyce"}"#,
        "--request-id",
        "p-1",
    ]);
    assert_eq!(proposed["result"]["effect"], "proposed", "{proposed}");
    // Whoever suggested it sees it wait, without the library's key.
    let own = rig.agent_ok(&["--as", "suggester", "proposals"]);
    assert!(own["proposals"].as_array().unwrap().iter().any(|p| p["kind"] == "addBook" && p["state"] == "pending"), "{own}");
    let listed = rig.owner_ok(&["proposals", "--namespace", "reading.books"]);
    let pending: Vec<&Value> = listed["proposals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["state"] == "pending")
        .collect();
    assert_eq!(pending.len(), 1, "{listed}");
    let id = pending[0]["id"].as_str().unwrap().to_string();
    let accept = ["accept", "--namespace", "reading.books", &id];
    assert_eq!(rig.owner_ok(&accept)["resolution"], "accepted");
    let resolved = rig.home_ops();
    assert_eq!(rig.owner_ok(&accept)["resolution"], "accepted");
    let conflict = rig
        .owner(&["decline", "--namespace", "reading.books", &id])
        .unwrap_err();
    assert_eq!(conflict.reason(), "conflict");
    assert!(conflict.detail().contains("accepted"));
    assert_eq!(rig.home_ops(), resolved);
    let books = rig.owner_ok(&["query", "reading.books__books"]);
    assert!(books.to_string().contains("Ulysses"), "{books}");

    // A book an episode suggested is a candidate that names the episode, and is added once.
    let suggest = ["books", "suggest", "--title", "Persuasion", "--author", "Jane Austen", "--from",
        "listening.podcasts:ep1", "--label", "The Show: Episode 12"];
    let shown = rig.owner_ok(&[&suggest[..], &["--dry-run"]].concat());
    let ours = shown["payload"]["id"].as_str().unwrap();
    for _ in 0..2 {
        assert_eq!(rig.owner_ok(&suggest)["id"], ours);
    }
    let found = rig.owner_ok(&["query", "reading.books__books", "--input", r#"{"search":"persuasion"}"#]);
    let found = &found["result"]["value"]["value"];
    assert_eq!(found["total"], 1, "{found}");
    assert_eq!(found["rows"][0]["status"], "unplanned");
    assert_eq!(found["rows"][0]["suggestedBy"]["ref"], json!({"namespace": "listening.podcasts", "kind": "episode", "id": "ep1"}));

    // 6. The first agent's signed term expires. Renewal must retain the later library limit.
    let helper = approved["approved"].as_str().unwrap();
    let limit = rig.owner_ok(&["access", helper, "--propose", "reading.books", "--yes"]);
    assert_eq!(limit["narrowed"], true);
    rig.clock.set(agent["expires_ms"].as_i64().unwrap() + SEC);
    let current = || {
        let rows = rig.owner_ok(&["members"]);
        rows["members"].as_array().unwrap().iter()
            .find(|m| m["member"]["id"] == helper).unwrap().clone()
    };
    let expired = current();
    assert_eq!(expired["readable"], json!([]));
    // Nothing newer than its end is at the home: the agent is told that its access ended.
    let synced = |who: &str| rig.agent(&["sync", "--as", who]);
    assert_eq!(synced("helper").unwrap_err().reason(), "expired");
    rig.diag.borrow_mut().clear();
    let dry = rig.owner_ok(&["access", helper, "--until", "30d", "--dry-run"]);
    let preview = rig.diag.borrow().join("\n");
    assert!(preview.contains("suggest changes to books and read saved articles"), "{preview}");
    assert!(preview.contains("addBook"), "{preview}");
    assert_eq!(dry["dryRun"], true);
    assert_eq!(current(), expired);
    assert!(rig.owner(&["access", helper, "--until", "30d", "--read", "reading.books", "--yes"]).is_err());
    assert_eq!(current(), expired);
    let renewed = rig.owner_ok(&["access", helper, "--until", "30d", "--yes"]);
    assert_eq!(renewed["access"], json!([
        {"namespace":"reading.books", "access":"propose"},
        {"namespace":"reading.saved", "access":"read"}
    ]));
    let restored = current();
    assert_eq!(restored["proposal_only"], json!(["reading.books"]));
    assert_eq!(restored["readable"], json!(["reading.books", "reading.saved"]));
    assert_eq!(restored["writable"], json!([]));
    assert_eq!(renewed["expires"], format_date(restored["expires_ms"].as_i64().unwrap()));
    // The agent asked only after its old end. It finds the renewal and goes on; one that wasn't renewed doesn't.
    rig.agent_ok(&["sync", "--as", "helper"]);
    let books = rig.agent_ok(&["query", "reading.books__books", "--as", "helper"]);
    assert!(books.to_string().contains("Dune"), "{books}");
    assert_eq!(synced("suggester").unwrap_err().reason(), "expired");
    // Its end was set by `access --until`, so by the library's rules. Asked to let it in again, the owner is told that
    // it ended, and what brings it back.
    let again = rig.owner(&["approve", &request, "--yes"]).unwrap_err();
    assert_eq!(again.reason(), "conflict");
    assert!(again.detail().contains("its access ended") && again.detail().contains("colophon access "), "{again}");

    // An end in the library's rules counts in whole seconds; renewing that, or with no end, is confirmed all the same.
    rig.clock.set(rig.clock.get() + 700);
    rig.owner_ok(&["access", helper, "--until", "1d", "--yes"]);
    rig.clock.set(rig.clock.get() + 25 * 3_600 * SEC + 100);
    assert_eq!(current()["readable"], json!([]));
    rig.owner_ok(&["access", helper, "--until", "2d", "--yes"]);
    assert_eq!(current()["readable"], json!(["reading.books", "reading.saved"]));
    rig.clock.set(rig.clock.get() + 49 * 3_600 * SEC);
    assert_eq!(current()["readable"], json!([]));
    assert_eq!(rig.owner_ok(&["access", helper, "--until", "never", "--yes"])["expires"], json!(null));
    assert_eq!(current()["readable"], json!(["reading.books", "reading.saved"]));
}

#[test]
fn narrowing_to_read_preserves_kind_limits_and_drops_unselected_namespaces() {
    let rig = Rig::new();
    let invite = rig.owner_ok(&[
        "create",
        "--home",
        ORIGIN,
        "--namespaces",
        "reading.books,notes",
    ]);
    let invite = invite.to_string();
    let repeated = rig
        .agent(&[
            "join",
            &invite,
            "--label",
            "Reader",
            "--ask",
            "notes:read",
            "--ask",
            "notes:read",
        ])
        .unwrap_err();
    assert!(repeated.detail().contains("asked for twice"), "{repeated}");

    let join = [
        "join",
        &invite,
        "--label",
        "Reader",
        "--ask",
        "reading.books:write",
        "--kinds",
        "addBook,deleteBook",
        "--ask",
        "notes:read",
        "--allow-extra-kinds",
    ];
    let refused = rig.agent(&join[..join.len() - 1]).unwrap_err();
    assert!(
        refused.detail().contains("--allow-extra-kinds"),
        "{refused}"
    );
    let pending = rig.agent(&join).unwrap();
    assert_eq!(pending.exit, 3, "{}", pending.value);
    assert_eq!(
        pending.value["terms"]["records"][0]["kinds"],
        json!(["addBook", "deleteBook"])
    );
    let request = pending.value["request"].as_str().unwrap();
    let approved = rig.owner_ok(&[
        "approve",
        request,
        "--read",
        "reading.books",
        "--expires",
        "1d",
        "--yes",
    ]);
    assert_eq!(
        approved["granted"]["records"],
        json!([{"namespace": "reading.books", "access": "read", "kinds": ["addBook", "deleteBook"]}])
    );
    assert_eq!(
        approved["granted"]["expires"],
        format_date(rig.clock.get() + 86_400 * SEC)
    );

    rig.agent_ok(&join);
    let tools = rig.agent_ok(&["tools"]);
    let tools = tools["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "reading.books__books"));
    assert!(!tools.iter().any(|t| t["name"] == "reading.books__addBook"));
    assert!(!tools.iter().any(|t| t["name"] == "notes__notebooks"));
}

#[test]
fn create_and_combine_refuse_expiry_on_an_ordinary_home() {
    let rig = Rig::new();
    let mut env = rig.env(&rig.owner_root);
    let cli = |env: &mut Env, argv: &[&str]| {
        colophon_cli::commands::run(env, &args::parse(&strs(argv)).unwrap())
    };
    let refused = cli(&mut env, &["create", "--home", ORIGIN, "--expires", "1m"]).err().unwrap();
    assert!(refused.detail().contains("library expiry requires a loopback home"));
    assert!(rig.world.borrow().provisioned.is_empty());
    let made = cli(&mut env, &["create", "--home", ORIGIN, "--namespaces", "notes"]).unwrap().value;
    let left = made["account"].as_str().unwrap();
    let refused = cli(&mut env, &["combine", "--from", left, "--into-new", "--expires", "1m"]).err().unwrap();
    assert!(refused.detail().contains("library expiry requires a loopback home"));
    assert_eq!(rig.world.borrow().provisioned.len(), 1);

    // Even on a test home, an ordinary library must never receive generated records.
    let test = Rig::at(LOOPBACK_ORIGIN);
    let create = ["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "reading.saved"];
    let ordinary = test.owner_ok(&create);
    let member = format!("{}/device", ordinary["account"].as_str().unwrap());
    let before = test.home_ops();
    let denied = test.owner(&["--as", &member, "fill", "reading.saved", "--count", "1"]).err().unwrap();
    assert!(denied.detail().contains("test library"), "{}", denied.detail());
    assert_eq!(test.home_ops(), before);

    let expiring = Rig::at(LOOPBACK_ORIGIN);
    let temporary = expiring.owner_ok(&[&create[..], &["--expires", "1d"]].concat());
    let member = format!("{}/device", temporary["account"].as_str().unwrap());
    let before = expiring.home_ops();
    let filled = expiring.owner_ok(&["--as", &member, "fill", "reading.saved", "--count", "1"]);
    assert_eq!(filled["published"], true);
    assert_eq!(filled["operations"], 1);
    assert!(expiring.home_ops() > before);
}

#[test]
fn combine_reviews_an_existing_library_before_import_undo_and_close() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let cli = |argv: &[&str]| rig.owner_ok(argv);
    let kept_reply = cli(&[
        "create",
        "--home",
        LOOPBACK_ORIGIN,
        "--namespaces",
        "notes",
        "--expires",
        "14d",
    ]);
    let kept = kept_reply["account"].as_str().unwrap();
    let member = format!("{kept}/device");
    let owner = format!("{kept}/owner");
    let apply = |args: &[&str], plan: &Value| {
        let approval = ["--yes", "--review", plan["review"].as_str().unwrap()];
        rig.owner(&[args, &approval[..]].concat())
    };
    // The ordinary library is the destination. Give only the other library
    // an importer at creation, so this journey cannot rely on a prior grant.
    let prepare = [
        "combine",
        "--from",
        kept,
        "--into-new",
        "--label",
        "Earlier",
        "--expires",
        "7d",
    ];
    let setup = cli(&prepare);
    assert_eq!(rig.world.borrow().provisioned.len(), 1);
    let created = apply(&prepare, &setup).unwrap().value;
    let left_expiry = rig.clock.get() + 7 * 86_400 * SEC;
    assert_eq!(created["expiresAt"], format_date(left_expiry));
    let left = created["account"].as_str().unwrap();
    let device = format!("{left}/device");
    let source_url = format!("{LOOPBACK_ORIGIN}/v1/libraries/{left}");
    let source_home = source_url.as_str();
    assert_ne!(kept, left);
    assert_eq!(rig.world.borrow().provisioned.len(), 2);
    assert_eq!(
        cli(&[
            "--as",
            &device,
            "write",
            "notes",
            "createNotebook",
            r#"{"id":"one","title":"One"}"#
        ])["published"],
        true
    );
    let before_close = rig.world.borrow().sims[source_home].head_seq();

    let blocked = cli(&["combine", "--from", left, "--into", &member, "--bring-in"]);
    assert!(!blocked["blockers"].as_array().unwrap().is_empty());
    let request_device = |name: &str| {
        cli(&[
            "--as",
            name,
            "request",
            "--account",
            kept,
            "--home",
            kept_reply["home"].as_str().unwrap(),
            "--role",
            "device",
            "--label",
            name,
            "--write",
            "notes",
        ])
    };
    let importer = "temporary-import";
    let request = request_device(importer);
    let request = request["request"].as_str().unwrap();
    let permission = [
        "--as",
        owner.as_str(),
        "approve",
        request,
        "--import-for",
        member.as_str(),
    ];
    assert!(rig
        .owner(&["--as", &member, "approve", request, "--import-for", &member])
        .is_err());
    // The owner just admitted the phone. The writer is still one change behind.
    let phone = request_device("phone");
    cli(&[
        "--as",
        &owner,
        "approve",
        phone["request"].as_str().unwrap(),
        "--yes",
    ]);
    let stale = rig.owner(&permission).unwrap_err();
    assert_eq!(stale.reason(), "conflict");
    // Preview did not synchronize the writer on the person's behalf.
    assert_eq!(rig.owner(&permission).unwrap_err().reason(), "conflict");
    cli(&["--as", &member, "sync"]);
    let preview = cli(&permission);
    assert_eq!(
        preview["records"],
        json!([{"namespace":"notes","access":"write"}])
    );
    assert!(rig.owner(&["--as", importer, "sync"]).is_err());
    assert_eq!(apply(&permission, &preview).unwrap().value["ok"], true);
    cli(&["--as", importer, "sync"]);
    let bring = ["combine", "--from", left, "--into", importer, "--bring-in"];
    let close = ["combine", "--from", left, "--into", importer, "--close"];
    let undo = ["combine", "--into", importer, "--take-back", left];
    assert!(rig.owner(&bring[..5]).is_err());
    assert!(rig.owner(&[&bring[..], &["--yes"]].concat()).is_err());
    assert!(rig
        .owner(&[&["--as", member.as_str()][..], &bring[..]].concat())
        .is_err());
    assert!(rig.owner(&close).is_err());

    // The local server returns the same review a CLI caller can use. There is no
    // single command to bring in records and close a library.
    let mcp = |calls: &[Value]| rig.mcp(&rig.owner_root, importer, calls);
    let bring_in = |id: u32, arguments: Value| {
        json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
            "name":"combine_bring_in","arguments":arguments}})
    };
    let replies = mcp(&[
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        bring_in(3, json!({"from": left})),
    ]);
    let tools = replies[0]["result"]["tools"].as_array().unwrap();
    assert!(!tools.iter().any(|t| t["name"] == "combine"));
    let steps: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).filter(|n| n.starts_with("combine")).collect();
    assert_eq!(steps, ["combine_bring_in", "combine_take_back"]);
    let first = &replies[1]["result"]["structuredContent"];
    assert_eq!(first["operations"]["notes"]["createNotebook"], 1);
    // Records, not changes: one notebook arrives, and the kept library has none yet.
    assert_eq!(first["items"], json!({"notes": {"notebook": 1}}));
    assert_eq!(first.get("keptItems"), None);
    assert_eq!(first["review"], cli(&bring)["review"]);
    cli(&[
        "--as",
        importer,
        "write",
        "notes",
        "createNotebook",
        r#"{"id":"local","title":"Local"}"#,
    ]);
    assert_eq!(apply(&bring, first).unwrap_err().reason(), "conflict");
    assert_eq!(rig.home_ops(), 2);

    // Lose the upload acknowledgement. A fresh preview sees the durable publication.
    let plan = cli(&bring);
    assert_eq!(plan["keptItems"], json!({"notes": {"notebook": 1}}));
    rig.world.borrow_mut().lose_copy_ack = true;
    assert_eq!(apply(&bring, &plan).unwrap_err().reason(), "unavailable");
    assert!(rig.world.borrow_mut().copy_heads_ahead.take().is_some());
    let resume = cli(&bring);
    assert_eq!(resume["alreadyImported"], 1);
    assert_eq!(apply(&bring, &resume).unwrap().value["ok"], true);
    assert_eq!(rig.home_ops(), 3);
    assert_eq!(
        rig.world.borrow().sims[source_home].head_seq(),
        before_close
    );
    let read = || cli(&["--as", &member, "read", "notes", "notebooks"]).to_string();
    let both = read();
    assert!(both.contains("One") && both.contains("Local"), "{both}");

    let old = cli(&undo);
    assert_eq!(old["counts"]["notes"], 1);
    cli(&[
        "--as",
        importer,
        "write",
        "notes",
        "createNotebook",
        r#"{"id":"later","title":"Later"}"#,
    ]);
    assert_eq!(apply(&undo, &old).unwrap_err().reason(), "conflict");
    apply(&undo, &cli(&undo)).unwrap();
    let after = read();
    assert!(
        after.contains("Local") && after.contains("Later") && !after.contains("One"),
        "{after}"
    );
    assert_eq!(cli(&undo)["counts"], json!({}));
    assert!(rig.owner(&close).is_err());
    // Bring the records back through the local server: the preview names both
    // libraries and matches the CLI's; yes without that review applies nothing.
    let again = mcp(&[bring_in(4, json!({"from": left}))]).remove(0);
    let again = &again["result"]["structuredContent"];
    assert_eq!(
        (again["from"].as_str(), again["into"].as_str()),
        (Some(left), Some(kept))
    );
    assert_eq!(again["review"], cli(&bring)["review"]);
    let refused = mcp(&[bring_in(5, json!({"from": left, "yes": true}))]).remove(0);
    let refused = &refused["result"];
    assert_eq!(refused["isError"], true, "{refused}");
    assert_eq!(refused["structuredContent"]["reason"], "usage", "{refused}");
    assert!(
        !read().contains("One"),
        "a refused call must not bring records in"
    );
    let approve = bring_in(
        6,
        json!({"from": left, "yes": true, "review": again["review"]}),
    );
    let applied = mcp(&[approve]).remove(0);
    assert_eq!(
        applied["result"]["structuredContent"]["ok"], true,
        "{applied}"
    );
    assert!(read().contains("One"));
    // A library is closed for good, so a person does it: an agent can't, also with the review.
    let review = cli(&close)["review"].clone();
    for arguments in [json!({"from": left}), json!({"from": left, "yes": true, "review": review})] {
        let asked = mcp(&[json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{
            "name":"combine_close","arguments":arguments}})]).remove(0);
        assert!(asked["error"].is_object() || asked["result"]["isError"] == true, "{asked}");
        assert!(asked["result"]["structuredContent"].get("review").is_none(), "{asked}");
    }
    assert_eq!(rig.world.borrow().sims[source_home].head_seq(), before_close);
    let combined = apply(&close, &cli(&close)).unwrap().value;
    assert_eq!(combined["combinedInto"]["into"], kept);
    let world = rig.world.borrow();
    let state = |base: &str| {
        let objects = Objects {
            entries: world.sims[base].entries.values().cloned().collect(),
            ..Objects::default()
        };
        colophon_core::v05::history::verify_history(&objects, &Default::default(), rig.clock.get())
            .state
            .unwrap()
    };
    let source = state(source_home);
    assert!(source.is_closed_test_copy());
    assert!(!source.vault_retiring());
    assert!(!source.keyring().slots.is_empty());
    assert!(!source.test_copy_expired(left_expiry - 1));
    assert!(source.test_copy_expired(left_expiry));
    let destination = state(
        combined["combinedInto"]["address"]
            .as_str()
            .unwrap()
            .trim_end_matches('/'),
    );
    assert!(destination.test_copy_expiry().is_some());
    drop(world);
    assert_eq!(
        rig.world.borrow().sims[source_home].head_seq(),
        before_close + 2
    );
    let refusal = rig
        .owner(&[
            "--as",
            &device,
            "write",
            "notes",
            "createNotebook",
            r#"{"id":"closed","title":"Closed"}"#,
        ])
        .unwrap_err();
    assert_eq!(refusal.reason(), "notGranted");
    assert_eq!(cli(&close)["alreadyClosed"], true);

    assert!(rig.owner(&undo).is_err(), "a closed source is no longer recoverable");
}

/// A library made without the catalog (as `mike-library` was) gets it, and the phone's device
/// write on it, in the same one command that approves the phone's Bring In code.
#[test]
fn a_phones_bring_in_code_is_approved_in_one_command() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let cli = |argv: &[&str]| rig.owner_ok(argv);
    let made = cli(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes", "--expires", "14d", "--no-catalog"]);
    let kept = made["account"].as_str().unwrap().to_string();
    let owner = format!("{kept}/owner");
    let device = made["device"].as_str().unwrap().to_string();
    let spaces = made["namespaces"].to_string();
    assert!(!spaces.contains("library"), "{spaces}");

    // The phone's own key becomes a second key of the library.
    let key = colophon_cli::state::KeyFile::generate().unwrap();
    let phone = Rc::new(colophon_cli::host::identity_of(&key).unwrap());
    let pk = phone.public();
    let controller = json!({
        "key": {"form": "raw", "signing": STANDARD.encode(&pk.signing),
                "agreement": STANDARD.encode(&pk.agreement)},
        "label": "Phone", "roles": ["approve", "control", "recover"],
    });
    let proof = STANDARD.encode(phone.sign(&colophon_core::v05::account::new_key_statement(&kept, &controller).unwrap()));
    let line = URL_SAFE_NO_PAD.encode(
        json!({"keyRequest": 1, "account": kept, "controller": controller, "proof": proof}).to_string(),
    );
    rig.clock.set(rig.clock.get() + 5 * SEC);
    let added = cli(&["--as", &owner, "keys", "add", &line, "--yes"]);
    assert_eq!(added["waiting"], false, "{added}");

    // The phone's temporary importer asks; the owner approves for the phone's device by ID.
    let home = made["home"].as_str().unwrap();
    let request = rig.agent_ok(&[
        "--as", "temporary-import", "request", "--account", &kept, "--home", home,
        "--role", "device", "--label", "Temporary import", "--write", "notes",
    ]);
    let request = request["request"].as_str().unwrap();
    let code = URL_SAFE_NO_PAD.encode(
        json!({"bringIn": 1, "request": request, "for": device}).to_string(),
    );
    // Without --dir, the CLI finds the folder holding this library's key from the code alone.
    assert_eq!(colophon_cli::owner::approve_library(&strs(&[&code, "--yes"])).as_deref(), Some(kept.as_str()));
    assert_eq!(colophon_cli::owner::approve_library(&strs(&[request])).as_deref(), Some(kept.as_str()));
    assert_eq!(colophon_cli::owner::approve_library(&strs(&["not-a-code"])), None);
    rig.clock.set(rig.clock.get() + 5 * SEC);
    let declared_before = cli(&["--as", &owner, "namespaces"]);
    assert_eq!(cli(&["approve", &code, "--dry-run"])["dryRun"], true);
    let review = cli(&["--as", &owner, "approve", request, "--import-for", &device]);
    let token = review["review"].as_str().unwrap();
    for flags in [vec!["--review", token], vec!["--dry-run", "--review", token], vec!["--dry-run", "--yes", "--review", token]] {
        let mut args = vec!["approve", &code];
        args.extend(flags);
        let err = rig.owner(&args).expect_err("a review cannot replace confirmation");
        assert!(err.detail().contains("--yes"), "{err}");
    }
    assert_eq!(cli(&["--as", &owner, "namespaces"]), declared_before);
    let approved = cli(&["approve", &code, "--yes"]);
    assert_eq!(approved["ok"], true, "{approved}");
    assert_eq!(approved["import"], true, "{approved}");
    let declared = cli(&["--as", &owner, "namespaces"]).to_string();
    for ns in ["connections", "library", "library.purchases", "reading.projects"] {
        assert!(declared.contains(&format!("\"{ns}\"")), "{ns}: {declared}");
    }
    let members = cli(&["--as", &owner, "members"]);
    let writer = members["members"].as_array().unwrap().iter()
        .find(|m| m["member"]["id"] == device).expect("the phone's device");
    for ns in ["connections", "library", "library.purchases", "reading.projects"] {
        assert!(writer["writable"].as_array().unwrap().iter().any(|value| value == ns), "{writer}");
    }
}

/// Under a law that makes changes wait, the same command run again after the wait puts the permission in force.
#[test]
fn a_bring_in_code_approved_again_after_the_wait_finishes_at_once() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&[
        "create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes", "--expires", "1d",
    ]);
    let kept = made["account"].as_str().unwrap().to_string();
    rig.owner_ok(&["law", "do", "delay.set", r#"{"seconds":3600,"veto":"nobody"}"#, "--yes"]);
    let device = made["device"].as_str().unwrap().to_string();
    let home = made["home"].as_str().unwrap();
    let request = rig.agent_ok(&[
        "--as", "temporary-import", "request", "--account", &kept, "--home", home,
        "--role", "device", "--label", "Temporary import", "--write", "notes",
    ]);
    let request = request["request"].as_str().unwrap();
    let code = URL_SAFE_NO_PAD.encode(json!({"bringIn": 1, "request": request, "for": device}).to_string());
    rig.clock.set(rig.clock.get() + 5 * SEC);
    let first = rig.owner(&["approve", &code, "--yes"]).expect("the approval starts").value;
    assert_eq!(first["reason"], "importPending", "{first}");
    let due = first["dueMs"].as_i64().expect("the wait's end");
    rig.clock.set(due + 60 * SEC);
    // Meanwhile another device of the library wrote: the owner's copy on this machine is behind the home.
    rig.owner_ok(&["--as", &format!("{kept}/device"), "write", "notes", "createNotebook", r#"{"id":"one","title":"One"}"#]);
    let again = rig.owner(&["approve", &code, "--yes"]);
    let again = match again { Ok(reply) => reply.value, Err(e) => panic!("the rerun after the wait: {e}") };
    assert_eq!(again["ok"], true, "the rerun after the wait finishes it: {again}");
}

/// A library whose shared collections another device already declared still gives them to the phone that brings its
/// data in: the bring-in widens the phone's access to every catalog collection it can't write yet, so its app points at
/// other apps' data in the kept library as it did in its own.
#[test]
fn a_bring_in_reaches_the_shared_collections_already_declared() {
    phone_catalog_access(false);
    phone_catalog_access(true);
}

fn phone_catalog_access(limited: bool) {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&[
        "create", "--home", LOOPBACK_ORIGIN, "--namespaces", "listening.podcasts,notes", "--expires", "1d",
    ]);
    let kept = made["account"].as_str().unwrap().to_string();
    let spaces = made["namespaces"].to_string();
    assert!(spaces.contains("\"library\""), "the catalog is declared at create: {spaces}");
    let home = made["home"].as_str().unwrap();
    // The phone joined the kept library as a device that writes only its app's collection.
    let joined = rig.agent_ok(&[
        "--as", "phone", "request", "--account", &kept, "--home", home,
        "--role", "device", "--label", "Phone", "--write", if limited { "listening.podcasts,notes" } else { "listening.podcasts" },
    ]);
    let let_in = rig.owner_ok(&["approve", joined["request"].as_str().unwrap(), "--yes"]);
    let device = let_in["approved"].as_str().expect("the phone's member").to_string();
    if limited {
        rig.clock.set(rig.clock.get() + 5 * SEC);
        rig.owner_ok(&["access", &device, "--read", "notes", "--yes"]);
        let denied = rig.agent_ok(&[
            "--as", "notes-import", "request", "--account", &kept, "--home", home,
            "--role", "device", "--label", "Notes import", "--write", "notes",
        ]);
        let code = URL_SAFE_NO_PAD.encode(json!({"bringIn": 1, "request": denied["request"], "for": device}).to_string());
        for flag in ["--dry-run", "--yes"] {
            let error = rig.owner(&["approve", &code, flag]).expect_err("read-only notes cannot authorize a writer");
            assert_eq!(error.reason(), "notGranted");
        }
    }
    let request = rig.agent_ok(&[
        "--as", "phone-import", "request", "--account", &kept, "--home", home,
        "--role", "device", "--label", "Phone import", "--write", "listening.podcasts",
    ]);
    let request = request["request"].as_str().unwrap();
    let code = URL_SAFE_NO_PAD.encode(json!({"bringIn": 1, "request": request, "for": device}).to_string());
    rig.clock.set(rig.clock.get() + 5 * SEC);
    let approved = rig.owner_ok(&["approve", &code, "--yes"]);
    assert_eq!(approved["import"], true);
    let member = colophon_cli::dir::select_member(&rig.owner_root, Some(&format!("{kept}/owner"))).unwrap();
    let session = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), member).unwrap();
    let members = session.engine.members();
    let importer = members.iter().find(|m| Some(m.member.id.as_str()) == approved["member"].as_str()).unwrap();
    assert_eq!(importer.writable, ["listening.podcasts"]);
    let phone = members.iter().find(|m| m.member.id == device).expect("the bringing device");
    if limited {
        assert!(phone.limited);
        assert_eq!(phone.writable, ["listening.podcasts"]);
        assert_eq!(session.engine.account().combine_import_scope_of(&device), ["listening.podcasts"]);
        return;
    }
    for namespace in colophon_core::catalog::default_namespaces().map(|n| n.namespace) {
        assert!(phone.writable.iter().any(|w| w == namespace), "the phone writes {namespace}: {:?}", phone.writable);
    }
}

/// A test library can have a short safety period, so a walk on a loopback home reaches what comes after a
/// single-key wait (a bring-in's copy) in an hour instead of three days. Only for a library that ends, and never
/// below the hour a library with a home needs.
#[test]
fn a_test_library_can_have_a_short_safety_period() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let refused = rig.owner(&["create", "--home", LOOPBACK_ORIGIN, "--recovery-delay", "1h"]).err().unwrap();
    assert!(refused.detail().contains("--expires"), "{refused}");
    let refused = rig
        .owner(&["create", "--home", LOOPBACK_ORIGIN, "--expires", "1d", "--recovery-delay", "30m"])
        .err()
        .unwrap();
    assert!(refused.detail().contains("1h"), "{refused}");
    let made = rig.owner_ok(&[
        "create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes", "--expires", "1d", "--recovery-delay", "1h",
    ]);
    let account = made["account"].as_str().unwrap().to_string();
    let member = colophon_cli::dir::select_member(&rig.owner_root, Some(&format!("{account}/owner"))).unwrap();
    let session = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), member).unwrap();
    assert_eq!(session.engine.account().policy().recovery_delay, 3_600);
}

/// A key request proves the device holds the key it asks to add: a proof by that key verifies, one by another key
/// or over other bytes is refused, and a request from an app made before proofs carries none.
#[test]
fn a_key_request_proves_the_device_holds_its_key() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    use colophon_cli::owner::key_request_proven;
    use colophon_core::v05::account::new_key_statement;
    let key = colophon_cli::state::KeyFile::generate().unwrap();
    let phone = colophon_cli::host::identity_of(&key).unwrap();
    let other = colophon_cli::host::identity_of(&colophon_cli::state::KeyFile::generate().unwrap()).unwrap();
    let pk = phone.public();
    let account = "a".repeat(64);
    let controller = json!({
        "key": {"form": "raw", "signing": STANDARD.encode(&pk.signing), "agreement": STANDARD.encode(&pk.agreement)},
        "label": "Phone", "roles": ["approve", "control", "recover"],
    });
    let body = new_key_statement(&account, &controller).unwrap();
    let line = |proof: Option<[u8; 64]>| {
        let mut v = json!({"keyRequest": 1, "account": account, "controller": controller});
        if let Some(p) = proof { v["proof"] = json!(STANDARD.encode(p)); }
        URL_SAFE_NO_PAD.encode(v.to_string())
    };
    let offered = key_request_proven(&line(Some(phone.sign(&body)))).unwrap().unwrap();
    assert_eq!(offered["proof"], STANDARD.encode(phone.sign(&body)));
    assert!(key_request_proven(&line(None)).unwrap().is_none());
    let wrong = key_request_proven(&line(Some(other.sign(&body)))).unwrap_err();
    assert_eq!(wrong.reason(), "notGranted");
    // A proof over another library's request does not carry over.
    let elsewhere = new_key_statement(&"b".repeat(64), &controller).unwrap();
    assert!(key_request_proven(&line(Some(phone.sign(&elsewhere)))).is_err());
    // The check two people compare is of the whole request, its proof with it.
    let check = |line: &str| colophon_core::v05::pairing::request_check(&URL_SAFE_NO_PAD.decode(line).unwrap());
    assert_ne!(check(&line(Some(phone.sign(&body)))), check(&line(None)));
    assert_ne!(check(&line(Some(phone.sign(&body)))), check(&line(Some(phone.sign(&elsewhere)))));
    // Roles changed after signing are refused.
    let mut wider = controller.clone();
    wider["roles"] = json!(["approve"]);
    let mut v = json!({"keyRequest": 1, "account": account, "controller": wider});
    v["proof"] = json!(STANDARD.encode(phone.sign(&body)));
    assert!(key_request_proven(&URL_SAFE_NO_PAD.encode(v.to_string())).is_err());
}

#[test]
fn fill_grows_a_test_library_and_publishes_once() {
    const PODCASTS: &str = "listening.podcasts";
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let library = rig.owner_ok(&[
        "create", "--home", LOOPBACK_ORIGIN, "--namespaces", PODCASTS, "--expires", "1d",
    ]);
    let member = format!("{}/device", library["account"].as_str().unwrap());
    let before = rig.home_ops();
    let feeds = std::env::temp_dir().join(format!("colophon-fill-feeds-{}", std::process::id()));
    let filled = rig.owner_ok(&["--as", &member, "fill", PODCASTS, "--count", "120",
        "--feed-base", "https://localhost:18444/", "--write-feeds", feeds.to_str().unwrap()]);
    assert_eq!(filled["items"], 120, "{filled}");
    assert_eq!(filled["feeds"], 3, "{filled}");
    assert_eq!(filled["published"], true, "{filled}");
    let written = filled["operations"].as_u64().unwrap() as usize;
    assert!(written > 240, "shows, episodes, progress, finished and queues: {written}");
    assert_eq!(rig.home_ops() - before, written);
    let read = rig.owner_ok(&["--as", &member, "read", PODCASTS]);
    // The apps' identity rule: show = SHA-256(feed URL), episode = SHA-256("<feed URL>\n<guid>"), 32 hex.
    let hex = |v: &str| -> String {
        use sha2::Digest;
        sha2::Sha256::digest(v.as_bytes()).iter().take(16).map(|b| format!("{b:02x}")).collect()
    };
    let feed = "https://localhost:18444/2.xml";
    let text = read.to_string();
    assert!(text.contains(&hex(feed)), "show ID from its feed");
    assert!(text.contains(&hex(&format!("{feed}\nfill-guid-119"))), "episode 119 is on show 2");
    // The feed the app fetches lists the same episode by guid, with an enclosure.
    let xml = std::fs::read_to_string(feeds.join("2.xml")).unwrap();
    assert!(xml.contains("<guid isPermaLink=\"false\">fill-guid-119</guid>"), "{xml}");
    assert!(xml.contains("<enclosure url=\"https://localhost:18444/audio/119.mp3\""), "{xml}");
    assert_eq!(xml.matches("<item>").count(), 40);
    let _ = std::fs::remove_dir_all(&feeds);
    // fill knows the apps' namespaces only.
    assert!(rig.owner(&["--as", &member, "fill", "reading.books", "--count", "3"]).is_err());
}

/// Every file under `dir` with its bytes: a rehearsal must leave the library's folder as it was.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(tree(&path));
        } else {
            out.insert(path.clone(), std::fs::read(&path).unwrap());
        }
    }
    out
}

/// The records on a computer.
fn records_on(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    tree(dir).into_iter().filter(|(path, _)| path.components().any(|part| part.as_os_str() == "ops")).collect()
}

/// A library as a person has it: every app's records, an agent's writes and answer, a kind of
/// their own, a private name and a file. It is rehearsed, moved through two interruptions,
/// compared, picked up again after a late change, and then closed.
#[test]
fn upgrade_moves_a_whole_library_and_shows_that_nothing_is_lost() {
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--label", "First label", "--history", "public",
        "--namespaces", "listening.podcasts,notes,reading.books,reading.saved"]);
    let old = made["account"].as_str().unwrap();
    let device = format!("{old}/device");
    let this = made["device"].as_str().unwrap();
    let kinds = rig.owner_root.with_extension("kinds.json");
    std::fs::write(&kinds, json!([{"name": "task", "version": 1, "merge": "fields", "maxBytes": 400,
        "required": ["status"], "fields": {"status": {"type": "string"}, "summary": {"type": "string"}}},
        {"name": "seal", "version": 2, "merge": "fields", "maxBytes": 400, "required": ["text"],
            "fields": {"text": {"type": "string"}, "sealed": {"type": "string"}}, "rules": {"writers": {"sealed": [this]}}}]).to_string()).unwrap();
    rig.owner_ok(&["namespace", "add", "work", "--kinds", kinds.to_str().unwrap()]);
    std::fs::remove_file(&kinds).unwrap();
    rig.owner_ok(&["namespace", "add", "library.names", "--kinds",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../kinds/library.names.kinds.json")]);
    let proof = rig.owner_ok(&["members", "link", this, "--project", old]);
    rig.owner_ok(&["members", "link", this, "--proof", proof["proof"].as_str().unwrap()]);
    rig.owner_ok(&["--as", &device, "rename", old, "Private name"]);

    let write = |who: &str, ns: &str, kind: &str, payload: Value| {
        rig.owner_ok(&["--as", who, "write", ns, kind, &payload.to_string()])
    };
    write(&device, "notes", "createNotebook", json!({"id": "one", "title": "One"}));
    write(&device, "reading.books", "addBook", json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert"}));
    write(&device, "work", "task", json!({"id": "t1", "status": "open", "summary": "First"}));
    write(&device, "work", "task", json!({"id": "t1", "status": "done"}));
    let podcast = |kind: &str, payload: Value| write(&device, "listening.podcasts", kind, payload);
    podcast("follow", json!({"id": "show", "url": "https://example.org/feed", "title": "Show"}));
    podcast("episode", json!({"id": "e", "show": "show", "feed": "https://example.org/feed", "guid": "g",
        "title": "Episode", "audioURL": "https://example.org/e.mp3", "duration": 1200.0}));
    podcast("position", json!({"id": "e", "show": "show", "seconds": 300.0, "duration": 1200.0}));
    podcast("addNote", json!({"id": "said", "episode": "e", "show": "show", "text": "Here", "seconds": 61.0}));
    podcast("setState", json!({"id": "e", "show": "show", "consumption": "completed"}));
    let speed = |value: f64, expect: Value| podcast("setPreferences", json!({"id": "speed",
        "changes": [{"scope": "global", "field": "speed", "value": value, "expect": expect}]}));
    speed(1.5, Value::Null);
    let set = rig.owner_ok(&["--as", &device, "read", "listening.podcasts", "preferences", "{}"]);
    let head = set["value"]["value"]["rows"][0]["revision"].clone();
    assert!(head.is_string(), "{set:#}");
    speed(2.0, head.clone());
    // A person's words that happen to be an operation's ID stay those words.
    write(&device, "notes", "createNotebook", json!({"id": "quoted", "title": head}));
    write(&device, "reading.saved", "capture", json!({"id": "link", "url": "https://example.org/a", "title": "Article"}));

    // Material that points at a record of this library, and at one of a library elsewhere.
    let saved = rig.owner_ok(&["--as", &device, "read", "reading.saved"]);
    let revision = saved["value"]["state"].pointer("/items/0/revision").or(saved["value"]["state"].pointer("/items/link/revision"))
        .and_then(Value::as_str).unwrap_or_else(|| panic!("{saved:#}")).to_owned();
    for (id, library) in [("ours", old), ("theirs", &"e".repeat(64))] {
        write(&device, "notes", "addAttachment", json!({"id": id, "notebook": "one", "role": "reading", "name": id,
            "source": {"kind": "library", "library": library, "namespace": "reading.saved", "artifact": "link", "revision": revision}}));
    }

    // An agent on the same computer writes, and answers a question only an agent may answer.
    let helper = "helper";
    let agent = ask_and_answer(&rig, old, made["home"].as_str().unwrap(), &device, "reading.books");
    // Another question that it has not answered.
    podcast("askQuestion", json!({"id": "later", "question": "And then?", "scope": [anchor()], "worker": agent,
        "expires": format_date(rig.clock.get() + 86_400 * SEC)}));

    // A file, and the private name.
    publish_file(&rig, old, "one", &vec![7_u8; 100_000], false);
    rig.owner_ok(&["--as", helper, "write", "reading.books", "addBook",
        r#"{"id":"b2","title":"Emma","creator":"Jane Austen"}"#, "--propose"]);
    rig.owner_ok(&["--as", &device, "sync"]);
    rig.owner_ok(&["--as", "owner", "sync"]);

    // The rehearsal: the same result, nothing sent, the folder as it was.
    let (before, sent) = (tree(&rig.owner_root), rig.home_ops());
    rig.world.borrow_mut().provisioned.retain(|_, a| a == old);
    let abandoned = std::env::temp_dir().join(format!("colophon-upgrade-{:032x}", std::process::id()));
    let other = abandoned.with_extension("other");
    for folder in [&abandoned, &other] {
        std::fs::create_dir(folder).unwrap();
        assert!(std::process::Command::new("chmod").arg("700").arg(folder).status().unwrap().success());
    }
    // Its lock went with the program that made it.
    std::fs::write(abandoned.join("rehearsal"), "").unwrap();
    assert!(std::process::Command::new("chmod").arg("600").arg(abandoned.join("rehearsal")).status().unwrap().success());
    rig.world.borrow_mut().silent = true;
    let rehearsed = rig.owner(&["upgrade", "--from", old, "--rehearse"]).unwrap();
    let (rehearsal, said) = (rehearsed.value, rehearsed.text.unwrap());
    rig.world.borrow_mut().silent = false;
    assert!(!abandoned.exists(), "what a stopped rehearsal left is deleted");
    assert!(other.exists(), "a folder no rehearsal made is left alone");
    std::fs::remove_dir(&other).unwrap();
    assert_eq!((&rehearsal["ok"], &rehearsal["check"]["same"]), (&json!(false), &json!(true)), "a suggestion waits: {rehearsal:#}");
    assert_eq!(rehearsal["filesNotHere"], 0);
    assert_eq!(rehearsal["files"], json!({"count": 1, "bytes": 100_000}));
    assert_eq!(rehearsal["unansweredSuggestions"], 1);
    assert_eq!(rehearsal["check"]["namespaces"]["listening.podcasts"]["operations"], 10);
    // What a new library can't take over is named, in words too.
    let again = &rehearsal["toDoAgain"];
    assert_eq!(again["kinds"], json!([{"namespace": "work", "kind": "seal", "fields": ["sealed"]}]));
    assert_eq!((&again["podcastJobs"], &again["deviceDecisions"]), (&json!([{"kind": "question", "id": "later"}]), &json!(true)));
    for words in ["join the new library again: Helper", "work: the kind seal names the keys that may write sealed.",
        "1 podcast requests wait for a worker", "Each device asks again"] {
        assert!(said.contains(words), "{words}: {said}");
    }
    assert!(before == tree(&rig.owner_root), "a rehearsal changed the library's folder");
    assert_eq!((sent, 1), (rig.home_ops(), rig.world.borrow().provisioned.len()));

    // The move itself: previewed, blocked on the open suggestion, then interrupted twice.
    let apply = || {
        let preview = rig.owner_ok(&["upgrade", "--from", old]);
        rig.owner(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()])
    };
    rig.clock.set(rig.clock.get() + 30 * 86_400 * SEC);
    let blocked = apply().unwrap_err();
    assert!(blocked.detail().contains("unanswered"), "{blocked}");
    let suggested = rig.owner_ok(&["--as", &device, "proposals", "--namespace", "reading.books"]);
    rig.owner_ok(&["--as", &device, "decline", "--namespace", "reading.books",
        suggested["proposals"][0]["id"].as_str().unwrap()]);
    rig.world.borrow_mut().lose_copy_ack = true;
    let lost = apply().unwrap_err();
    assert_eq!(lost.reason(), "unavailable", "{lost}");
    rig.world.borrow_mut().copy_heads_ahead = None;
    assert_eq!(rig.world.borrow().provisioned.len(), 2);
    let moved = apply().unwrap();
    assert_eq!((moved.exit, &moved.value["ok"]), (0, &json!(true)), "{:#}", moved.value);
    assert_eq!(rig.world.borrow().provisioned.len(), 2, "the second run went on with the same library");
    let new = moved.value["into"].as_str().unwrap();
    assert_ne!(old, new);

    // Read as a person reads it: the same records with their own dates and writers.
    let there = format!("{new}/device");
    let read = |who: &str, ns: &str| rig.owner_ok(&["--as", who, "read", ns]);
    let state = |who: &str, ns: &str| read(who, ns)["value"]["state"].clone();
    let book = |who: &str| state(who, "reading.books")["books"]["b1"]["book"].clone();
    for field in ["title", "author", "authorLabel", "origin"] {
        assert_eq!(book(&there)[field], book(&device)[field], "{field}");
    }
    let (written, moved_on) = ("2026-11-11T", format_date(rig.clock.get())[..11].to_owned());
    let saved = state(&there, "reading.saved").to_string();
    assert!(saved.contains(written) && !saved.contains(&moved_on), "a record keeps its day: {saved}");
    assert!(read(&there, "notes").to_string().contains(head.as_str().unwrap()));
    // What points at a record that moved points at it where it is now, and what points elsewhere stays.
    let pointer = |who: &str, id: &str| {
        let all = state(who, "notes")["attachments"].clone();
        all.as_array().unwrap().iter().find(|a| a["id"] == id).unwrap()["source"].clone()
    };
    assert_eq!((&pointer(&device, "ours")["library"], &pointer(&there, "ours")["library"]), (&json!(old), &json!(new)));
    assert_ne!(pointer(&there, "ours")["revision"], json!(revision));
    assert_eq!(pointer(&there, "theirs"), pointer(&device, "theirs"));
    let text = read(&there, "listening.podcasts").to_string();
    assert!(text.contains("Because") && text.contains(&agent), "{text}");
    let members = rig.owner_ok(&["--as", &format!("{new}/owner"), "members"]).to_string();
    assert!(!members.contains("Helper"), "a member asks to join again");

    let label = |id: &str| {
        let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, id, "device").unwrap();
        colophon_cli::host::Session::open(&rig.env(&rig.owner_root), dir).unwrap()
            .engine.account().names_to_carry()
    };
    assert_eq!(label(new), (Some("First label".into()), Some("Private name".into())));
    assert_eq!(label(new), label(old));

    // Once compared, the move is over: the new library's own changes are not differences, and a
    // change made to the old one since is refused, not put after what the new one has.
    write(&there, "notes", "createNotebook", json!({"id": "new", "title": "New"}));
    rig.owner_ok(&["--as", &there, "rename", new, "Its own name"]);
    assert_eq!(apply().unwrap().value["movedEarlier"], true);
    write(&device, "notes", "createNotebook", json!({"id": "two", "title": "Two"}));
    let sent = rig.home_ops();
    assert_eq!(rig.owner_ok(&["upgrade", "--from", old])["changedSince"], true);
    let late = apply().unwrap_err();
    assert!(late.reason() == "conflict" && late.detail().contains("combine --bring-in"), "{late}");
    assert_eq!((rig.home_ops(), label(new).1), (sent, Some("Its own name".into())));

    // Bringing it in is its own step.
    let importer = format!("{new}/importer");
    rig.owner_ok(&["--as", &importer, "sync"]);
    let bring = ["combine", "--from", &device, "--into", &importer, "--bring-in"];
    let preview = rig.owner_ok(&bring);
    assert_eq!((&preview["blockers"], &preview["keysLeftOut"]), (&json!([]), &Value::Null), "{preview:#}");
    // The same on a computer whose copy went back to an older position, and where another key lost a file.
    let damaged = rig.owner_root.with_extension("damaged");
    assert!(std::process::Command::new("cp").arg("-a").args([&rig.owner_root, &damaged]).status().unwrap().success());
    {
        let dir = colophon_cli::dir::MemberDir::new(&damaged, old, "device").unwrap();
        let identity = colophon_cli::host::identity_of(&colophon_cli::state::KeyFile::load(&dir).unwrap()).unwrap();
        let mut s = colophon_cli::host::Session::open(&rig.env(&damaged), dir).unwrap();
        let mut listened = |seconds: f64| {
            let live = s.engine.begin_live_write("listening.podcasts", "position",
                json!({"id": "e", "show": "show", "seconds": seconds}), colophon_cli::host::fresh().unwrap()).unwrap().unwrap();
            let signed = colophon_cli::host::sign_steps(&identity, std::slice::from_ref(live.step())).unwrap().remove(0);
            let mut stores = s.engine.finish_live_write(live, signed).unwrap().stores;
            s.store_chunks(&stores).unwrap();
            s.persist().unwrap();
            stores.pop().unwrap()
        };
        let (path, older) = listened(400.0);
        listened(500.0);
        std::fs::write(damaged.join(old).join("device/replica").join(path), older).unwrap();
    }
    let lost = tree(&damaged.join(old).join(helper)).into_keys().find(|path| path.to_string_lossy().contains("/replica/ops/")).unwrap();
    std::fs::remove_file(lost).unwrap();
    let stopped = rig.run(&damaged, &bring).unwrap();
    assert!(stopped.value["blockers"].to_string().contains("older than one it had before"), "{:#}", stopped.value);
    assert_eq!(stopped.value["keysLeftOut"], json!([helper]));
    assert!(stopped.text.unwrap().starts_with("Nothing can be brought in as things are."));
    std::fs::remove_dir_all(&damaged).unwrap();
    rig.owner_ok(&[&bring[..], &["--yes", "--review", preview["review"].as_str().unwrap()]].concat());
    rig.owner_ok(&["--as", &there, "sync"]);
    let books = read(&there, "notes").to_string();
    assert!(books.contains("One") && books.contains("Two") && books.contains("New"), "{books}");

    // Beside a library that has none of it, all of it is whole, and so is what was there. Parts
    // the first one lacks are named.
    let small = rig.ok(&rig.agent_root, &["create", "--home", ORIGIN, "--namespaces", "listening.podcasts,notes,reading.books,reading.saved"]);
    let small = small["account"].as_str().unwrap();
    std::fs::rename(rig.agent_root.join(small), rig.owner_root.join(small)).unwrap();
    let here = format!("{small}/device");
    write(&here, "notes", "createNotebook", json!({"id": "here", "title": "Here first"}));
    write(&here, "reading.books", "addBook", json!({"id": "b9", "title": "Persuasion", "creator": "Jane Austen"}));
    write(&here, "reading.saved", "capture", json!({"id": "other", "url": "https://example.org/b", "title": "Another"}));
    write(&here, "listening.podcasts", "follow", json!({"id": "else", "url": "https://example.org/else", "title": "Else"}));
    let both = || rig.owner(&["upgrade", "--from", small, "--rehearse", "--with", old]).unwrap().value["with"].clone();
    let with = both();
    assert_eq!(with["cantBringHere"].as_object().unwrap().keys().collect::<Vec<_>>(), ["library.names", "work"], "{:#}", with["cantBringHere"]);
    for field in ["changedRecords", "differsFromSource", "newConflicts", "refused"] {
        assert_eq!(with[field], json!({}), "{field}: {with:#}");
    }
    // One setting made in both: the first library's stays, and the other one is not lost quietly.
    write(&here, "listening.podcasts", "setPreferences", json!({"id": "slow",
        "changes": [{"scope": "global", "field": "speed", "value": 0.8, "expect": null}]}));
    let with = both();
    assert_eq!((&with["ok"], &with["changedRecords"]), (&json!(false), &json!({})), "{with:#}");
    assert!(with["newConflicts"]["listening.podcasts"].as_u64() >= Some(1), "{with:#}");
    assert!(with["differsFromSource"]["listening.podcasts"].as_u64() >= Some(1), "{with:#}");

    // The old library closes only in its own step.
    rig.owner_ok(&["--as", &importer, "sync"]);
    let close = ["combine", "--from", old, "--into", &importer, "--close"];
    let preview = rig.owner_ok(&close);
    let closed = rig.owner(&[&close[..], &["--yes", "--review", preview["review"].as_str().unwrap()]].concat()).unwrap();
    assert_eq!(closed.value["combinedInto"]["into"], new);
}

#[test]
fn a_rehearsal_can_bring_a_second_library_in() {
    let rig = Rig::new();
    let library = |root: &Path, spaces: &str, notes: &[&str]| {
        let made = rig.ok(root, &["create", "--home", ORIGIN, "--namespaces", spaces]);
        let id = made["account"].as_str().unwrap().to_owned();
        for note in notes {
            rig.ok(root, &["--as", &format!("{id}/device"), "write", "notes", "createNotebook",
                &json!({"id": note, "title": note}).to_string()]);
        }
        id
    };
    let first = library(&rig.owner_root, "notes", &["one", "both"]);
    let second = library(&rig.agent_root, "notes,reading.books", &["two", "three"]);
    std::fs::rename(rig.agent_root.join(&second), rig.owner_root.join(&second)).unwrap();
    let rehearse = || rig.owner(&["upgrade", "--from", &first, "--rehearse", "--with", &second]).unwrap();
    let (before, sent) = (tree(&rig.owner_root), rig.home_ops());
    let done = rehearse();
    let with = &done.value["with"];
    assert_eq!((done.exit, &with["ok"]), (0, &json!(true)), "{:#}", done.value);
    assert_eq!(with["operations"]["notes"]["createNotebook"], 2, "{with:#}");
    assert_eq!((&with["left"], &with["missingAfter"]), (&json!(0), &json!(0)));
    assert!(before == tree(&rig.owner_root) && sent == rig.home_ops(), "a rehearsal changed something");

    // A record both have, that reads differently once the second one's arrives, is counted.
    rig.owner_ok(&["--as", &format!("{second}/device"), "write", "notes", "createNotebook",
        r#"{"id":"both","title":"Another"}"#]);
    let done = rehearse();
    let with = &done.value["with"];
    assert_eq!((done.exit, &with["ok"], &with["changedRecords"]), (1, &json!(false), &json!({})), "{with:#}");
    assert_eq!(with["newConflicts"], json!({"notes": 1}));
    assert_ne!(with["differsFromSource"], json!({}), "the second one's title is not the one in effect");
    assert!(done.text.unwrap().contains("1 changes conflict with one in the other library"));

    // Records the first library has no place for are named, and the answer is not "the same".
    rig.owner_ok(&["--as", &format!("{second}/device"), "write", "reading.books", "addBook",
        r#"{"id":"b","title":"Dune","creator":"Frank Herbert"}"#]);
    let done = rehearse();
    assert_eq!((done.exit, &done.value["with"]["ok"]), (1, &json!(false)));
    assert_eq!(done.value["with"]["cantBringHere"]["reading.books"]["addBook"], 1);

    // Through a key that reads only some of it, the rest is named and never counts as arrived.
    let limited = |id: &str| {
        let key = |name: &str| rig.owner_root.join(id).join(name);
        let name = format!("reader-{}", &id[..4]);
        let asked = rig.owner_ok(&["--as", &name, "request", "--account", id, "--home",
            &format!("{ORIGIN}/v1/libraries/{id}"), "--role", "device", "--label", "Reader", "--read", "notes"]);
        let kept = rig.agent_root.join(id);
        std::fs::create_dir_all(&rig.agent_root).unwrap();
        assert!(std::process::Command::new("cp").arg("-a").args([&key("owner"), &kept]).status().unwrap().success());
        rig.owner_ok(&["--as", &format!("{id}/owner"), "namespace", "add", "reading.saved"]);
        rig.owner_ok(&["--as", &format!("{id}/owner"), "approve", asked["request"].as_str().unwrap(), "--yes"]);
        rig.owner_ok(&["--as", &name, "sync"]);
        std::fs::remove_dir_all(key("device")).unwrap();
        // The owner's copy goes back to before the change, so it cannot answer for the library now.
        std::fs::remove_dir_all(key("owner")).unwrap();
        std::fs::rename(kept, key("owner")).unwrap();
    };
    limited(&second);
    let done = rehearse();
    assert_eq!(done.value["unread"], json!([]));
    let with = &done.value["with"];
    let unread = with["unread"].to_string();
    assert!(done.exit == 1 && unread.contains("reading.books") && !unread.contains("notes"), "{with:#}");
    assert_eq!(with["operations"]["notes"]["createNotebook"], 3);

    // Parts of the first library that no key here reads: rehearsed without them, never moved so.
    limited(&first);
    let part = rig.owner(&["upgrade", "--from", &first, "--rehearse"]).unwrap();
    assert_eq!((part.exit, &part.value["check"]["same"]), (1, &json!(true)), "{:#}", part.value);
    assert_eq!(part.value["check"]["namespaces"]["notes"]["operations"], 2);
    assert!(part.value["unread"].to_string().contains("library.purchases"));
}

/// What a bring-in would do to the records of both libraries is tried first and said in the preview,
/// so it is known before anything is signed, and a second run can't take the damage for how it was.
#[test]
fn a_bring_in_says_what_it_changes_before_it_is_approved() {
    let rig = Rig::new();
    let kinds = rig.owner_root.with_extension("tasks.json");
    std::fs::write(&kinds, json!([{"name": "task", "version": 1, "merge": "fields", "maxBytes": 400,
        "required": ["status"], "fields": {"status": {"type": "string"}, "archived": {"type": "boolean"},
            "tags": {"type": "list", "of": "string", "max": 3}}}]).to_string()).unwrap();
    let library = || {
        let made = rig.ok(&rig.agent_root, &["create", "--home", ORIGIN, "--namespaces", "notes,reading.saved"]);
        let id = made["account"].as_str().unwrap().to_owned();
        colophon_cli::dir::Dir::root(&rig.owner_root).unwrap();
        std::fs::rename(rig.agent_root.join(&id), rig.owner_root.join(&id)).unwrap();
        let owner = format!("{id}/owner");
        rig.owner_ok(&["--as", &owner, "namespace", "add", "work", "--kinds", kinds.to_str().unwrap()]);
        rig.owner_ok(&["--as", &owner, "namespace", "add", "library.tiers", "--kinds",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../kinds/library.tiers.kinds.json")]);
        id
    };
    // The kept one was itself moved, so it has a key that may import.
    let first = library();
    let preview = rig.owner_ok(&["upgrade", "--from", &first]);
    let kept = rig.owner_ok(&["upgrade", "--from", &first, "--yes", "--review", preview["review"].as_str().unwrap()])["into"]
        .as_str().unwrap().to_owned();
    let other = library();
    std::fs::remove_file(&kinds).unwrap();
    let (here, there) = (format!("{kept}/device"), format!("{other}/device"));
    let write = |who: &str, ns: &str, kind: &str, payload: Value| {
        rig.owner_ok(&["--as", who, "write", ns, kind, &payload.to_string()])
    };
    write(&here, "work", "task", json!({"id": "t", "status": "open"}));
    write(&here, "work", "task", json!({"id": "u", "tags": ["a"]}));
    write(&here, "notes", "createNotebook", json!({"id": "n", "title": "Here"}));
    write(&there, "notes", "createNotebook", json!({"id": "m", "title": "There"}));
    let with = || rig.owner(&["upgrade", "--from", &kept, "--rehearse", "--with", &other]).unwrap().value["with"].clone();
    assert_eq!(with()["ok"], true, "{:#}", with());

    // An entry more in a list of a record that both have is a change to it.
    write(&there, "work", "task", json!({"id": "u", "tags": ["a", "b"]}));
    let done = with();
    assert!(done["changedRecords"]["work"].as_u64() >= Some(1), "{done:#}");
    assert!(done["firstDifferences"].to_string().contains("tags"), "{done:#}");

    // A field more on a record that both have, a file every device must fetch now, and settings.
    write(&there, "work", "task", json!({"id": "t", "archived": true}));
    publish_file(&rig, &kept, "one", b"a picture", false);
    publish_file(&rig, &other, "one", b"a picture", true);
    write(&there, "reading.saved", "changeReview", json!({"id": "on", "action": "enable"}));
    let done = with();
    assert_eq!((&done["ok"], &done["changedRecords"]), (&json!(false), &json!({"notes": 1, "work": 6})), "{done:#}");
    assert_eq!(done["sharedSettings"], json!({"reading.saved": ["review_enabled"]}), "{done:#}");
    let first = done["firstDifferences"].to_string();
    assert!(first.contains("archived: added") && first.contains("required: changed"), "{first}");

    // Without the file's bytes here, who keeps it still counts.
    let write_file = |who: &str, retain: bool| {
        write(who, "notes", "colophon.blobReference", json!({"reference": "one", "required": false, "retain": retain,
            "digest": colophon_core::records::digest(b"a picture")}));
    };
    let (blobs, aside) = (rig.owner_root.join(&there).join("replica/blobs"), rig.owner_root.with_extension("aside"));
    write_file(&there, false);
    std::fs::rename(&blobs, &aside).unwrap();
    let done = with();
    assert_eq!((&done["filesNotHere"], &done["changedRecords"]), (&json!(1), &json!({"notes": 1, "work": 6})), "{done:#}");
    assert!(done["firstDifferences"].to_string().contains("references"), "{done:#}");
    let _ = std::fs::remove_dir_all(&blobs);
    std::fs::rename(&aside, &blobs).unwrap();

    // Who may open a part of the kept library is not for the other one to say.
    rig.owner_ok(&["--as", &format!("{other}/owner"), "tier", "notes", "public", "--yes"]);
    assert_eq!(with()["cantBringHere"], json!({"library.tiers": {"tier": 1}}));

    // The same from the preview of the real step, which changes nothing.
    let importer = format!("{kept}/importer");
    rig.owner_ok(&["--as", &importer, "sync"]);
    let bring = ["combine", "--from", &there, "--into", &importer, "--bring-in"];
    let (before, sent) = (tree(&rig.owner_root), rig.home_ops());
    let preview = rig.owner(&bring).unwrap();
    assert!(preview.text.unwrap().contains("values the kept library had read differently now"));
    assert_eq!(preview.value["changedRecords"], json!({"notes": 1, "work": 6}), "{:#}", preview.value);
    assert!(before == tree(&rig.owner_root) && sent == rig.home_ops(), "a preview changed something");
    let approve = |preview: &Value| rig.owner(&[&bring[..], &["--yes", "--review", preview["review"].as_str().unwrap()]].concat()).unwrap();
    let done = approve(&rig.owner_ok(&bring));
    assert_eq!((done.exit, &done.value["ok"]), (0, &json!(true)), "as approved: {:#}", done.value);

    // An older change that arrives after a newer one was brought in can't take its place, and it is said.
    let home = format!("{ORIGIN}/v1/libraries/{other}");
    let asked = rig.owner_ok(&["--as", "phone", "request", "--account", &other, "--home", &home,
        "--role", "device", "--label", "Phone", "--write", "notes"]);
    rig.owner_ok(&["--as", &format!("{other}/owner"), "approve", asked["request"].as_str().unwrap(), "--yes"]);
    rig.owner_ok(&["--as", "phone", "sync"]);
    {
        let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, &other, "phone").unwrap();
        let mut s = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), dir).unwrap();
        let offline = s.engine.account().begin_write("notes", "createNotebook", json!({"id": "early", "title": "Early"}),
            colophon_core::v05::records::Level::Write, colophon_cli::host::fresh().unwrap()).unwrap().unwrap();
        s.act(offline).unwrap();
    }
    rig.owner_ok(&["--as", &there, "sync"]);
    for id in ["later", "latest"] {
        write(&there, "notes", "createNotebook", json!({"id": id, "title": id}));
    }
    // What only another key kept here holds is named.
    let preview = rig.owner(&bring).unwrap();
    assert_eq!(preview.value["held"], json!({"otherCopy": 1}), "{:#}", preview.value);
    assert!(preview.text.unwrap().contains("1 records are stored here, not in effect"));
    let done = approve(&preview.value);
    assert!(done.exit == 0 && done.text.unwrap().contains("stay behind (otherCopy)"));
    for who in ["phone", &there] {
        rig.owner_ok(&["--as", who, "sync"]);
    }
    let preview = rig.owner(&bring).unwrap();
    assert_eq!(preview.value["late"], json!({"notes": 1}), "{:#}", preview.value);
    assert!(preview.text.unwrap().contains("1 changes are older than some brought in before"));

    // Through a key that reads one part only, the others are named.
    let limited = ["combine", "--from", "phone", "--into", &importer, "--bring-in"].map(|arg| if arg == "phone" { format!("{other}/phone") } else { arg.into() });
    let preview = rig.owner(&limited.iter().map(String::as_str).collect::<Vec<_>>()).unwrap();
    assert!(preview.value["unread"].to_string().contains("reading.saved"), "{:#}", preview.value);
    assert!(preview.text.unwrap().contains("Its key can't read all of work, so that part is left out."));
}

/// Both libraries say something about one thing: the newest change stands, field by field, in either direction. A text
/// changed in both keeps both versions, and a thing removed in one and used in the other stays.
#[test]
fn the_newest_change_stands_whichever_library_it_came_from() {
    let rig = Rig::new();
    let kinds = rig.owner_root.with_extension("newest.json");
    std::fs::write(&kinds, json!([{"name": "task", "version": 1, "merge": "fields", "maxBytes": 400,
        "required": [], "fields": {"status": {"type": "string"}, "title": {"type": "string"}, "note": {"type": "string"}}},
        {"name": "card", "version": 1, "merge": "replace", "maxBytes": 400,
        "required": [], "fields": {"front": {"type": "string"}, "back": {"type": "string"}}}]).to_string()).unwrap();
    let library = || {
        let made = rig.ok(&rig.agent_root, &["create", "--home", ORIGIN, "--namespaces",
            "notes,reading.saved,reading.books,listening.podcasts"]);
        let id = made["account"].as_str().unwrap().to_owned();
        colophon_cli::dir::Dir::root(&rig.owner_root).unwrap();
        std::fs::rename(rig.agent_root.join(&id), rig.owner_root.join(&id)).unwrap();
        rig.owner_ok(&["--as", &format!("{id}/owner"), "namespace", "add", "work", "--kinds", kinds.to_str().unwrap()]);
        id
    };
    let first = library();
    let preview = rig.owner_ok(&["upgrade", "--from", &first]);
    let kept = rig.owner_ok(&["upgrade", "--from", &first, "--yes", "--review", preview["review"].as_str().unwrap()])["into"]
        .as_str().unwrap().to_owned();
    let other = library();
    std::fs::remove_file(&kinds).unwrap();
    let (here, there) = (format!("{kept}/device"), format!("{other}/device"));
    let write = |who: &str, ns: &str, kind: &str, payload: Value| {
        rig.clock.set(rig.clock.get() + 60_000);
        rig.owner_ok(&["--as", who, "write", ns, kind, &payload.to_string()])
    };
    let read = |ns: &str, query: &str, args: Value| {
        rig.owner_ok(&["--as", &here, "read", ns, query, &args.to_string()])
    };

    // The older words first, some in each library.
    let podcast = json!({"id": "show", "url": "https://pod.example/feed", "title": "A show"});
    for who in [&here, &there] {
        write(who, "listening.podcasts", "follow", podcast.clone());
        write(who, "reading.saved", "capture", json!({"id": "link", "url": "https://read.example/a", "title": "A link"}));
        write(who, "notes", "createNotebook", json!({"id": "nb", "title": "Notes"}));
    }
    for who in [&here, &there] {
        write(who, "reading.books", "addBook", json!({"id": "book", "title": "A book", "creator": "Someone"}));
        write(who, "reading.books", "addBook", json!({"id": "gone", "title": "Removed there", "creator": "Someone"}));
    }
    write(&there, "work", "task", json!({"id": "t", "status": "older there", "title": "older there"}));
    write(&there, "work", "card", json!({"id": "c", "front": "older there", "back": "older there"}));
    write(&there, "listening.podcasts", "setState", json!({"id": "e1", "show": "show", "consumption": "inProgress"}));
    write(&there, "listening.podcasts", "position", json!({"id": "e1", "show": "show", "seconds": 900}));
    write(&there, "listening.podcasts", "queue", json!({"episodes": ["e1", "e2", "e3"], "expect": null}));
    write(&there, "listening.podcasts", "editShow", json!({"id": "show", "skipIntro": 30}));
    write(&there, "reading.books", "position", json!({"id": "book", "fraction": 0.9}));
    write(&there, "reading.books", "editBook", json!({"id": "book", "creator": "Older there"}));
    write(&there, "reading.saved", "setState", json!({"id": "link", "consumption": "notStarted"}));
    write(&here, "listening.podcasts", "position", json!({"id": "e2", "show": "show", "seconds": 600}));
    write(&here, "work", "task", json!({"id": "t", "note": "older here"}));

    // Then the newer ones.
    write(&here, "work", "task", json!({"id": "t", "status": "newer here"}));
    write(&here, "work", "card", json!({"id": "c", "front": "newer here"}));
    write(&here, "listening.podcasts", "setState", json!({"id": "e1", "show": "show", "consumption": "completed"}));
    write(&here, "listening.podcasts", "position", json!({"id": "e1", "show": "show", "seconds": 100}));
    write(&here, "listening.podcasts", "queue", json!({"episodes": ["e4", "e2"], "expect": null}));
    write(&here, "listening.podcasts", "editShow", json!({"id": "show", "skipIntro": 10}));
    write(&here, "reading.books", "position", json!({"id": "book", "fraction": 0.2}));
    write(&here, "reading.books", "editBook", json!({"id": "book", "creator": "Newer here"}));
    write(&here, "reading.saved", "setState", json!({"id": "link", "consumption": "completed"}));
    write(&there, "work", "task", json!({"id": "t", "note": "newer there"}));
    write(&there, "listening.podcasts", "position", json!({"id": "e2", "show": "show", "seconds": 30, "seek": true}));
    write(&there, "reading.saved", "editMetadata", json!({"id": "link", "title": "Newer there"}));
    write(&there, "reading.books", "deleteBook", json!({"id": "gone"}));

    let importer = format!("{kept}/importer");
    rig.owner_ok(&["--as", &importer, "sync"]);
    let all = || {
        [("work", "read", json!({})), ("listening.podcasts", "shelf", json!({})), ("reading.books", "book", json!({"id": "book"})),
            ("reading.saved", "item", json!({"id": "link"}))]
            .map(|(ns, query, args)| read(ns, query, args)["value"]["value"].clone())
    };
    let before = all();
    let bring = ["combine", "--from", &there, "--into", &importer, "--bring-in"];
    let preview = rig.owner(&bring).unwrap();
    assert_eq!(preview.value["merge"], json!({"inBoth": 9, "newestHere": 5, "newestThere": 1, "fromEach": 1,
        "queuesJoined": 1, "toPick": 0}), "{:#}", preview.value);
    assert_eq!(preview.value["stillInUse"], json!({"reading.books": {"deleteBook": 1}}));
    assert!(preview.text.unwrap().contains("9 things are in both libraries. The newest change of each stands"));
    let done = rig.owner(&[&bring[..], &["--yes", "--review", preview.value["review"].as_str().unwrap()]].concat()).unwrap();
    assert_eq!((done.exit, &done.value["ok"]), (0, &json!(true)), "as approved: {:#}", done.value);
    rig.owner_ok(&["--as", &here, "sync"]);

    assert_eq!(read("work", "get", json!({"kind": "task", "id": "t"}))["value"]["value"],
        json!({"status": "newer here", "title": "older there", "note": "newer there"}));
    assert_eq!(read("work", "get", json!({"kind": "card", "id": "c"}))["value"]["value"], json!({"front": "newer here"}));
    let episode = |id: &str| read("listening.podcasts", "episode", json!({"id": id}))["value"]["value"]["row"].clone();
    assert_eq!((&episode("e1")["consumption"], &episode("e1")["seconds"]), (&json!("completed"), &json!(100.0)));
    assert_eq!(episode("e2")["seconds"], 30.0);
    // The newer queue, then what only the other has and nobody finished.
    let queue = read("listening.podcasts", "queue", json!({}));
    let queue: Vec<_> = queue["value"]["value"]["page"]["rows"].as_array().unwrap().iter().map(|r| r["id"].clone()).collect();
    assert_eq!(queue, ["e4", "e2", "e3"]);
    let book = read("reading.books", "book", json!({"id": "book"}))["value"]["value"]["book"].clone();
    assert_eq!((&book["creator"], &book["fraction"]), (&json!("Newer here"), &json!(0.2)));
    assert_eq!(read("reading.books", "book", json!({"id": "gone"}))["value"]["value"]["book"]["title"], "Removed there");
    // It has the date and the writer it had, not today's.
    let made = read("work", "get", json!({"kind": "card", "id": "c"}))["value"]["updated"].clone();
    assert_eq!(made["authorLabel"], "Owner's device", "{made:#}");
    assert!(made["created"].as_str() < Some(&*format_date(rig.clock.get() - 5 * 60_000)), "{made:#}");
    let link = read("reading.saved", "item", json!({"id": "link"}))["value"]["value"]["item"].clone();
    assert_eq!((&link["title"], &link["consumption"]), (&json!("Newer there"), &json!("completed")));

    // Once done there is nothing left to do, and a later change there comes in as the newest.
    write(&there, "work", "task", json!({"id": "t", "status": "last there"}));
    let again = rig.owner_ok(&bring);
    assert_eq!(again["settled"], 0, "{again:#}");
    rig.owner_ok(&[&bring[..], &["--yes", "--review", again["review"].as_str().unwrap()]].concat());
    rig.owner_ok(&["--as", &here, "sync"]);
    assert_eq!(read("work", "get", json!({"kind": "task", "id": "t"}))["value"]["value"]["status"], "last there");

    // Undone, the kept library is as it was before any of it.
    let undo = ["combine", "--into", &importer, "--take-back", &other];
    let preview = rig.owner_ok(&undo);
    rig.owner_ok(&[&undo[..], &["--yes", "--review", preview["review"].as_str().unwrap()]].concat());
    rig.owner_ok(&["--as", &here, "sync"]);
    assert_eq!(all(), before);
}

/// A library can't be opened again once it is closed: a change that arrived in the kept one and lost
/// its effect there since, by an older change of another device, stops the close.
#[test]
fn a_close_stops_at_a_change_that_no_longer_takes_effect() {
    let rig = Rig::new();
    let kinds = rig.owner_root.with_extension("once.json");
    std::fs::write(&kinds, json!([{"name": "task", "version": 2, "merge": "fields", "maxBytes": 400,
        "required": [], "fields": {"state": {"type": "string"}}, "rules": {"transitions": {"state": {"": ["open", "shut"]}}}}]).to_string()).unwrap();
    let library = || {
        let made = rig.ok(&rig.agent_root, &["create", "--home", ORIGIN, "--namespaces", "notes"]);
        let id = made["account"].as_str().unwrap().to_owned();
        colophon_cli::dir::Dir::root(&rig.owner_root).unwrap();
        std::fs::rename(rig.agent_root.join(&id), rig.owner_root.join(&id)).unwrap();
        rig.owner_ok(&["--as", &format!("{id}/owner"), "namespace", "add", "work", "--kinds", kinds.to_str().unwrap()]);
        id
    };
    let first = library();
    let preview = rig.owner_ok(&["upgrade", "--from", &first]);
    let kept = rig.owner_ok(&["upgrade", "--from", &first, "--yes", "--review", preview["review"].as_str().unwrap()])["into"]
        .as_str().unwrap().to_owned();
    let other = library();
    std::fs::remove_file(&kinds).unwrap();
    let (there, importer) = (format!("{other}/device"), format!("{kept}/importer"));
    let act_offline = || {
        let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, &kept, "device").unwrap();
        let mut s = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), dir).unwrap();
        let offline = s.engine.account().begin_write("work", "task", json!({"id": "t", "state": "shut"}),
            colophon_core::v05::records::Level::Write, colophon_cli::host::fresh().unwrap()).unwrap().unwrap();
        s.act(offline).unwrap();
    };
    act_offline();
    for id in ["s", "t"] {
        rig.owner_ok(&["--as", &there, "write", "work", "task", &json!({"id": id, "state": "open"}).to_string()]);
    }
    rig.owner_ok(&["--as", &importer, "sync"]);
    let step = |what: &str| ["combine", "--from", &there, "--into", &importer, what].map(str::to_owned);
    let run = |args: &[String]| rig.owner(&args.iter().map(String::as_str).collect::<Vec<_>>());
    let bring = step("--bring-in");
    let preview = run(&bring).unwrap().value;
    let done = run(&[&bring[..], &["--yes".into(), "--review".into(), preview["review"].as_str().unwrap().into()]].concat()).unwrap();
    assert_eq!((done.exit, &done.value["operations"]["work"]["task"]), (0, &json!(2)), "{:#}", done.value);

    let close = ["combine", "--from", &other, "--into", &importer, "--close"];
    rig.owner_ok(&close);
    for who in [&format!("{kept}/device"), &importer] {
        rig.owner_ok(&["--as", who, "sync"]);
    }
    let error = rig.owner(&close).unwrap_err();
    assert!(error.detail().contains("no longer takes effect"), "{}", error.detail());
}

/// A close cut off before the home has it closes nothing: what another device sent since is found by
/// the next run, and is not left in a library nobody opens again. A bring-in is never stuck on what can't
/// come in yet: a change that would have no effect, one that names a change its key can't read, and a
/// file nobody has are left out by name, stop the close, and come in once they can.
#[test]
fn a_close_that_was_cut_off_looks_again() {
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let (old, home) = (made["account"].as_str().unwrap(), made["home"].as_str().unwrap());
    let asked = rig.agent_ok(&["--as", "phone", "request", "--account", old, "--home", home,
        "--role", "device", "--label", "Phone", "--write", "notes"]);
    rig.owner_ok(&["--as", &format!("{old}/owner"), "approve", asked["request"].as_str().unwrap(), "--yes"]);
    let phone = |id: &str| rig.agent_ok(&["--as", "phone", "write", "notes", "createNotebook", &json!({"id": id, "title": id}).to_string()]);
    phone("first");
    let preview = rig.owner_ok(&["upgrade", "--from", old]);
    let new = rig.owner_ok(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()])["into"]
        .as_str().unwrap().to_owned();
    let importer = format!("{new}/importer");
    rig.owner_ok(&["--as", &importer, "sync"]);
    let step = |what: &str| {
        let args = ["combine", "--from", old, "--into", &importer, what];
        let preview = rig.owner(&args)?;
        let review = preview.value["review"].as_str().unwrap().to_owned();
        rig.owner(&[&args[..], &["--yes", "--review", &review]].concat())
    };
    let preview = rig.owner(&["combine", "--from", old, "--into", &importer, "--close"]).unwrap();
    assert_eq!(preview.value["otherWriters"], json!(["Phone"]));
    assert!(preview.text.unwrap().contains("What they have not sent"));

    phone("second");
    let error = step("--close").unwrap_err();
    assert!(error.detail().contains("missing a source operation"), "{}", error.detail());

    let device = format!("{old}/device");
    let bring = ["combine", "--from", &device, "--into", &importer, "--bring-in"];
    let approve = |args: &[&str], preview: &Value| {
        rig.owner(&[args, &["--yes", "--review", preview["review"].as_str().unwrap()]].concat())
    };
    let whole = |args: &[&str]| {
        let done = approve(args, &rig.owner_ok(args)).unwrap();
        assert_eq!((done.exit, &done.value["ok"]), (0, &json!(true)), "{:#}", done.value);
        done
    };
    whole(&bring);

    // Through a key that can't read cells, an edit that names one waits for a key that can.
    let there = format!("{new}/device");
    let write = |who: &str, kind: &str, payload: Value| rig.owner_ok(&["--as", who, "write", "notes", kind, &payload.to_string()]);
    let cell = |who: &str, id: &str| {
        let read = rig.owner_ok(&["--as", who, "read", "notes"]);
        let cells = read["value"]["state"]["cells"].as_array().unwrap().clone();
        cells.into_iter().find(|c| c["id"] == id).unwrap_or_default()
    };
    write(&device, "putEntry", json!({"id": "week", "notebook": "first"}));
    write(&device, "putCell", json!({"id": "theirs", "notebook": "first", "entry": "week", "kind": "markdown", "source": "Draft"}));
    let base = cell(&device, "theirs")["revision"].clone();
    write(&device, "editNote", json!({"id": "theirs", "notebook": "first", "text": "Better", "expect": base}));
    let address = colophon_cli::join::address(old, home);
    let asked = rig.owner(&["--as", "reader", "join", &address, "--label", "Reader", "--ask", "notes:read",
        "--kinds", "createNotebook,putEntry,editNote"]).unwrap();
    rig.owner_ok(&["--as", &format!("{old}/owner"), "approve", asked.value["request"].as_str().unwrap(), "--yes"]);
    let reader = format!("{old}/reader");
    rig.owner_ok(&["--as", &reader, "sync"]);
    let done = whole(&["combine", "--from", &reader, "--into", &importer, "--bring-in"]).value;
    assert_eq!((&done["unreadKinds"], &done["cantBringHere"], &done["operations"]), (&json!({"notes": {"putCell": 1}}),
        &json!({"notes": {"editNote": 1}}), &json!({"notes": {"createNotebook": 2, "putEntry": 1}})), "{done:#}");
    std::fs::remove_dir_all(rig.owner_root.join(&reader)).unwrap();

    // A suggestion made for the cells of an entry has no effect beside another cell, nor has its answer.
    rig.owner_ok(&["--as", &there, "sync"]);
    write(&there, "putCell", json!({"id": "ours", "notebook": "first", "entry": "week", "kind": "markdown", "source": "Ours"}));
    rig.owner_ok(&["--as", &importer, "sync"]);
    let inputs = json!({"theirs": cell(&device, "theirs")["revision"]});
    write(&device, "proposeEntry", json!({"id": "p", "notebook": "first", "entry": "week", "markdown": "Tidy", "inputs": inputs}));
    write(&device, "reviewProposal", json!({"id": "p", "notebook": "first", "keep": true}));
    let idle = json!({"notes": {"proposeEntry": 1, "reviewProposal": 1}});
    let preview = rig.owner(&bring).unwrap();
    assert_eq!((&preview.value["noEffectHere"], &preview.value["refused"]), (&idle, &json!({})), "{:#}", preview.value);
    assert!(preview.text.unwrap().contains("1 proposeEntry changes stay behind"));
    let done = whole(&bring);
    assert_eq!(done.value["noEffectHere"], idle);
    assert!(done.text.unwrap().contains("1 reviewProposal changes stay behind"));
    rig.owner_ok(&["--as", &there, "sync"]);
    assert_eq!(cell(&there, "theirs")["source"], "Better", "the edit came in with the cell it names");
    let error = step("--close").unwrap_err();
    assert!(error.detail().contains("missing a source operation"), "{}", error.detail());

    // A file that neither this computer nor its home has waits too. No answer is not that answer.
    publish_file(&rig, old, "cover", b"a cover", true);
    std::fs::remove_dir_all(rig.owner_root.join(&device).join("replica/blobs")).unwrap();
    let preview = rig.owner(&bring).unwrap();
    assert_eq!((&preview.value["filesNotHere"], &preview.value["missingFiles"][0]["digest"]),
        (&json!(1), &json!(colophon_core::records::digest(b"a cover"))), "{:#}", preview.value);
    assert!(preview.text.unwrap().contains("is not on this computer"));
    rig.world.borrow_mut().cut = true;
    assert_eq!(approve(&bring, &preview.value).unwrap_err().reason(), "transport");
    (rig.world.borrow_mut().cut, rig.world.borrow_mut().lost_files) = (false, true);
    let done = approve(&bring, &preview.value).unwrap();
    assert_eq!((done.exit, done.value["filesLeftBehind"].as_array().unwrap().len()), (0, 1), "{:#}", done.value);
    assert!(done.text.unwrap().contains("neither this computer nor its home has it"));
    rig.world.borrow_mut().lost_files = false;
    let preview = rig.owner_ok(&bring);
    assert_eq!(approve(&bring, &preview).unwrap_err().reason(), "conflict", "the home has it again");
    assert_eq!(whole(&bring).value["filesNotHere"], 0);

    // Once the entry's cells are those the suggestion names, it comes in, and the close goes on.
    rig.owner_ok(&["--as", &there, "sync"]);
    write(&there, "deleteCell", json!({"id": "ours", "notebook": "first"}));
    rig.owner_ok(&["--as", &importer, "sync"]);
    let done = whole(&bring).value;
    assert_eq!((&done["noEffectHere"], &done["operations"]["notes"]["reviewProposal"]), (&Value::Null, &json!(1)), "{done:#}");

    // The successor arrives, and the connection goes before the close itself does. From then on the home
    // takes nothing more, so nobody's change can end up in a library that closes without being seen.
    let entries = rig.world.borrow().sims[home.trim_end_matches('/')].head_seq();
    rig.world.borrow_mut().cut_at_entry = Some(entries + 1);
    assert_eq!(step("--close").unwrap_err().reason(), "transport");
    rig.world.borrow_mut().cut_at_entry = None;
    let sent = rig.home_ops();
    // The phone hears of it as it syncs, and keeps no change that could go nowhere.
    let late = rig.agent(&["--as", "phone", "write", "notes", "createNotebook", r#"{"id": "late", "title": "late"}"#]).unwrap_err();
    assert!(late.detail().contains("is closing and takes no more changes"), "{}", late.detail());
    assert_eq!(rig.home_ops(), sent);
    let on_phone = records_on(&rig.agent_root);
    let at_home = |path: &Path| rig.world.borrow().sims[home.trim_end_matches('/')].files.keys().any(|file| path.ends_with(file));
    assert!(on_phone.keys().all(|path| at_home(path)));
    assert_eq!(whole(&bring).value["left"], 0, "it can still be read");
    // Nor can it keep what another library brings.
    for (from, what) in [(&there, "--bring-in"), (&new, "--close")] {
        let refused = rig.owner(&["combine", "--from", from, "--into", &device, what]).unwrap_err();
        assert!(refused.detail().contains("is closing itself"), "{what}: {}", refused.detail());
    }
    // Nor can the library it names close before it has: it would never finish.
    let made = rig.ok(&rig.agent_root, &["create", "--home", ORIGIN, "--namespaces", "notes,reading.saved"]);
    let third = made["account"].as_str().unwrap();
    std::fs::rename(rig.agent_root.join(third), rig.owner_root.join(third)).unwrap();
    let refused = rig.owner(&["combine", "--from", &new, "--into", &format!("{third}/device"), "--close"]).unwrap_err();
    assert!(refused.detail().contains("has not finished closing into this one"), "{}", refused.detail());
    // An answer to a suggestion is refused each time, not only the first.
    let answer = rig.owner(&["--as", &device, "accept", "--namespace", "notes", &"0".repeat(64)]).unwrap_err();
    assert_eq!(answer.reason(), "notGranted", "{}", answer.detail());
    assert_eq!(step("--close").unwrap().value["combinedInto"]["into"], new);
    let synced = rig.agent(&["--as", "phone", "sync"]).unwrap();
    assert!(synced.text.unwrap().contains("was closed into"));
    assert!(records_on(&rig.agent_root) == on_phone);
}

/// A notebook's article may be in a part that can't come in. The attachment then waits with it, and
/// never names a record that the kept library does not have.
#[test]
fn an_attachment_waits_for_the_article_it_names() {
    let rig = Rig::new();
    let library = |spaces: &str| {
        // One folder makes one library, so each is made elsewhere and moved here.
        let made = rig.ok(&rig.agent_root, &["create", "--home", ORIGIN, "--namespaces", spaces]);
        let id = made["account"].as_str().unwrap();
        colophon_cli::dir::Dir::root(&rig.owner_root).unwrap();
        std::fs::rename(rig.agent_root.join(id), rig.owner_root.join(id)).unwrap();
        (made["account"].as_str().unwrap().to_owned(), made["home"].as_str().unwrap().to_owned())
    };
    let move_it = |id: &str| {
        let preview = rig.owner_ok(&["upgrade", "--from", id]);
        rig.owner_ok(&["upgrade", "--from", id, "--yes", "--review", preview["review"].as_str().unwrap()])["into"].as_str().unwrap().to_owned()
    };
    let (from, home) = library("notes,reading.saved");
    let device = format!("{from}/device");
    let write = |ns: &str, kind: &str, payload: Value| rig.owner_ok(&["--as", &device, "write", ns, kind, &payload.to_string()]);
    write("reading.saved", "capture", json!({"id": "link", "url": "https://example.org/a", "title": "Article"}));
    write("notes", "createNotebook", json!({"id": "one", "title": "One"}));
    let saved = rig.owner_ok(&["--as", &device, "read", "reading.saved"]);
    let revision = saved["value"]["state"].pointer("/items/0/revision").or(saved["value"]["state"].pointer("/items/link/revision")).unwrap().clone();
    write("notes", "addAttachment", json!({"id": "page", "notebook": "one", "role": "reading", "name": "Page",
        "source": {"kind": "library", "library": from, "namespace": "reading.saved", "artifact": "link", "revision": revision}}));
    let address = colophon_cli::join::address(&from, &home);
    let asked = rig.owner(&["--as", "reader", "join", &address, "--label", "Reader", "--ask", "notes:read"]).unwrap();
    rig.owner_ok(&["--as", &format!("{from}/owner"), "approve", asked.value["request"].as_str().unwrap(), "--yes"]);
    let reader = format!("{from}/reader");
    let bring = |key: &str, into: &str| {
        for key in [key, &format!("{into}/importer")] {
            rig.owner_ok(&["--as", key, "sync"]);
        }
        let importer = format!("{into}/importer");
        let args = ["combine", "--from", key, "--into", &importer, "--bring-in"];
        let preview = rig.owner_ok(&args);
        let done = rig.owner(&[&args[..], &["--yes", "--review", preview["review"].as_str().unwrap()]].concat()).unwrap();
        assert_eq!(done.exit, 0, "{:#}", done.value);
        rig.owner_ok(&["--as", &format!("{into}/device"), "sync"]);
        done.value
    };
    let attached = |id: &str| rig.owner_ok(&["--as", &format!("{id}/device"), "read", "notes"])["value"]["state"]["attachments"].clone();

    // The kept library has no saved articles at all.
    let notes = move_it(&library("notes").0);
    let done = bring(&device, &notes);
    assert_eq!((&done["cantBringHere"]["notes"], &done["cantBringHere"]["reading.saved"]),
        (&json!({"addAttachment": 1}), &json!({"capture": 1})), "{done:#}");
    assert_eq!(attached(&notes), json!([]));

    // It has them, but the first key can't read them. The next one can, and then the source can close.
    let both = move_it(&library("notes,reading.saved").0);
    let done = bring(&reader, &both);
    assert_eq!((&done["cantBringHere"], attached(&both)), (&json!({"notes": {"addAttachment": 1}}), json!([])), "{done:#}");
    bring(&device, &both);
    assert_eq!(attached(&both)[0]["source"]["library"], both.as_str());
    let importer = format!("{both}/importer");
    let close = ["combine", "--from", &from, "--into", &importer, "--close"];
    let preview = rig.owner_ok(&close);
    rig.owner_ok(&[&close[..], &["--yes", "--review", preview["review"].as_str().unwrap()]].concat());
}

/// Two libraries that each brought in the other hold one of each thing, and a kind only an owner's
/// device may write moves too.
#[test]
fn a_library_brought_back_does_not_double_its_own_records() {
    let rig = Rig::new();
    let kinds = rig.owner_root.with_extension("messages.json");
    std::fs::write(&kinds, json!([
        {"name": "message", "version": 1, "merge": "append", "maxBytes": 400, "required": ["text"],
            "fields": {"text": {"type": "string"}, "re": {"type": "ref"}}},
        {"name": "task", "version": 2, "merge": "fields", "maxBytes": 400, "required": [],
            "fields": {"state": {"type": "string"}}, "rules": {"writers": {"state": ["controllers"]}}},
        {"name": "step", "version": 1, "merge": "fields", "maxBytes": 400, "required": [],
            "fields": {"state": {"type": "string"}}},
    ]).to_string()).unwrap();
    let library = |text: &str| {
        let made = rig.ok(&rig.agent_root, &["create", "--home", ORIGIN, "--namespaces", "notes"]);
        let id = made["account"].as_str().unwrap().to_owned();
        colophon_cli::dir::Dir::root(&rig.owner_root).unwrap();
        std::fs::rename(rig.agent_root.join(&id), rig.owner_root.join(&id)).unwrap();
        let owner = format!("{id}/owner");
        rig.owner_ok(&["--as", &owner, "namespace", "add", "work", "--kinds", kinds.to_str().unwrap()]);
        let this = made["device"].as_str().unwrap();
        let proof = rig.owner_ok(&["--as", &owner, "members", "link", this, "--project", &id]);
        rig.owner_ok(&["--as", &owner, "members", "link", this, "--proof", proof["proof"].as_str().unwrap()]);
        let write = |kind: &str, payload: Value| rig.owner_ok(&["--as", &format!("{id}/device"), "write", "work", kind, &payload.to_string()]);
        write("message", json!({"text": text}));
        write("task", json!({"id": text, "state": "open"}));
        let preview = rig.owner_ok(&["upgrade", "--from", &id]);
        rig.owner_ok(&["upgrade", "--from", &id, "--yes", "--review", preview["review"].as_str().unwrap()])["into"]
            .as_str().unwrap().to_owned()
    };
    let (one, two) = (library("one"), library("two"));
    std::fs::remove_file(&kinds).unwrap();
    // Written there itself, and not itself brought from elsewhere.
    let write = |id: &str, kind: &str, payload: Value| {
        rig.owner_ok(&["--as", &format!("{id}/device"), "write", "work", kind, &payload.to_string()])
    };
    write(&one, "message", json!({"text": "own"}));
    write(&one, "step", json!({"id": "own", "state": "open"}));
    let bring = |from: &str, into: &str| {
        for id in [from, into] {
            for key in ["device", "importer"] {
                rig.owner_ok(&["--as", &format!("{id}/{key}"), "sync"]);
            }
        }
        let args = ["combine", "--from", &format!("{from}/device"), "--into", &format!("{into}/importer"), "--bring-in"].map(str::to_owned);
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        let preview = rig.owner_ok(&args);
        let done = rig.owner(&[&args[..], &["--yes", "--review", preview["review"].as_str().unwrap()]].concat()).unwrap();
        assert_eq!((done.exit, &done.value["ok"]), (0, &json!(true)), "{:#}", done.value);
        rig.owner_ok(&["--as", &format!("{into}/device"), "sync"]);
        done.value
    };
    bring(&one, &two);
    write(&one, "step", json!({"id": "own", "state": "done"}));
    let back = bring(&two, &one);
    assert_eq!((&back["alreadyImported"], &back["operations"]["work"]), (&json!(4), &json!({"message": 3, "step": 1, "task": 2})), "{back:#}");
    let read = rig.owner_ok(&["--as", &format!("{one}/device"), "read", "work"])["value"]["state"].to_string();
    for text in ["one", "two", "own"] {
        assert_eq!(read.matches(&format!(r#""text":"{text}""#)).count(), 1, "{text}: {read}");
    }
    assert!(read.contains(r#""state":"done""#), "a change made here since stays: {read}");
}

/// A write names the operation it was based on, and that has another ID once it has moved.
#[test]
fn a_write_that_names_its_basis_moves() {
    let rig = Rig::new();
    let kinds = rig.owner_root.with_extension("requests.json");
    std::fs::write(&kinds, json!([
        {"name": "request", "version": 2, "merge": "fields", "maxBytes": 400, "required": ["state"],
            "fields": {"state": {"type": "string"}, "basis": {"type": "id"}}, "rules": {"basis": "basis"}},
    ]).to_string()).unwrap();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let old = made["account"].as_str().unwrap();
    // This home keeps no list of who follows, so what the device beside the key reads is not known.
    rig.owner_ok(&["--as", &format!("{old}/owner"), "namespace", "add", "work", "--kinds", kinds.to_str().unwrap(), "--leave-behind"]);
    std::fs::remove_file(&kinds).unwrap();
    let write = |id: &str, payload: Value| {
        let wrote = rig.owner_ok(&["--as", &format!("{id}/device"), "write", "work", "request", &payload.to_string()]);
        wrote["operation"].as_str().unwrap_or_else(|| panic!("{wrote:#}")).to_owned()
    };
    let open = write(old, json!({"id": "a", "state": "open"}));
    let taken = write(old, json!({"id": "a", "state": "taken", "basis": open}));
    write(old, json!({"id": "a", "state": "done", "basis": taken}));
    let preview = rig.owner_ok(&["upgrade", "--from", old]);
    let moved = rig.owner_ok(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()]);
    let new = moved["into"].as_str().unwrap();
    let state = rig.owner_ok(&["--as", &format!("{new}/device"), "read", "work"])["value"]["state"].clone();
    assert!(state.to_string().contains(r#""state":"done""#), "{state:#}");
    assert!(!state.to_string().contains(&taken), "it names the write that is here: {state:#}");
}

/// A book names what suggested it. An item without an ID of its own is named by the operation that made it, which
/// has another ID once it has moved; an episode's or an article's ID stays.
#[test]
fn what_suggested_a_book_is_still_named_after_a_move() {
    let rig = Rig::new();
    let kinds = rig.owner_root.with_extension("talks.json");
    std::fs::write(&kinds, json!([
        {"name": "talk", "version": 1, "merge": "append", "maxBytes": 400, "required": ["text"], "fields": {"text": {"type": "string"}}},
    ]).to_string()).unwrap();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "reading.books,reading.saved"]);
    let old = made["account"].as_str().unwrap();
    rig.owner_ok(&["--as", &format!("{old}/owner"), "namespace", "add", "work", "--kinds", kinds.to_str().unwrap()]);
    std::fs::remove_file(&kinds).unwrap();
    let write = |ns: &str, kind: &str, payload: Value| {
        let wrote = rig.owner_ok(&["--as", &format!("{old}/device"), "write", ns, kind, &payload.to_string()]);
        wrote["operation"].as_str().unwrap_or_else(|| panic!("{wrote:#}")).to_owned()
    };
    let talk = write("work", "talk", json!({"text": "A talk about books"}));
    let article = write("reading.saved", "capture", json!({"id": "a", "url": "https://example.org/a", "title": "Article"}));
    let book = |id: &str, namespace: &str, kind: &str, record: &str| write("reading.books", "addBook", json!({"id": id, "title": id,
        "creator": "Someone", "suggestedBy": {"ref": {"namespace": namespace, "kind": kind, "id": record}, "label": "Heard here"}}));
    book("heard", "work", "talk", &talk);
    book("read", "reading.saved", "item", "a");
    // Another kind's record that has the ID of an operation is not that operation.
    book("other", "reading.saved", "item", &article);
    let preview = rig.owner_ok(&["upgrade", "--from", old]);
    let moved = rig.owner_ok(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()]);
    let new = moved["into"].as_str().unwrap();
    let read = |ns: &str, rest: &[&str]| rig.owner_ok(&[&["--as", &format!("{new}/device"), "read", ns], rest].concat())["value"].clone();
    let named = |id: &str| {
        let detail = read("reading.books", &["book", &json!({"id": id}).to_string()]);
        let book = &detail["value"]["book"];
        assert_eq!(book["suggestion"]["candidate"], true, "{detail:#}");
        book["suggestedBy"]["ref"]["id"].as_str().unwrap_or_else(|| panic!("{detail:#}")).to_owned()
    };
    let talks = read("work", &[])["state"].to_string();
    let heard = named("heard");
    assert_ne!(heard, talk);
    assert!(talks.contains(&heard) && !talks.contains(&talk), "{heard}: {talks}");
    assert_eq!((named("read"), named("other")), ("a".to_owned(), article));
}

/// The new library gets its private name once it was found the same. A run that stopped with the name
/// written goes on with that library, and does not call the name a difference.
#[test]
fn an_upgrade_stopped_as_it_gives_the_name_goes_on() {
    let run = |rig: &Rig, old: &str| {
        let preview = rig.owner_ok(&["upgrade", "--from", old]);
        rig.owner(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()]).unwrap()
    };
    let named = || {
        let rig = Rig::new();
        let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes"]);
        let old = made["account"].as_str().unwrap().to_owned();
        let (device, this) = (format!("{old}/device"), made["device"].as_str().unwrap());
        rig.owner_ok(&["namespace", "add", "library.names", "--kinds",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../kinds/library.names.kinds.json")]);
        let proof = rig.owner_ok(&["members", "link", this, "--project", &old]);
        rig.owner_ok(&["members", "link", this, "--proof", proof["proof"].as_str().unwrap()]);
        rig.owner_ok(&["--as", &device, "rename", &old, "Private name"]);
        rig.owner_ok(&["--as", &device, "write", "notes", "createNotebook", r#"{"id":"one","title":"One"}"#]);
        (rig, old)
    };
    let names = |rig: &Rig, id: &str| rig.owner_ok(&["--as", &format!("{id}/device"), "read", "library.names"]).to_string();
    // The name is the last record that a move sends.
    let (rig, old) = named();
    let moved = run(&rig, &old).value;
    assert!(names(&rig, moved["into"].as_str().unwrap()).contains("Private name"));
    let last = rig.home_ops() - 1;

    let (rig, old) = named();
    rig.world.borrow_mut().stop_at_ops = Some(last);
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&rig, &old)));
    assert!(stopped.is_err() && rig.home_ops() == last, "it stopped as the name was sent");
    rig.world.borrow_mut().stop_at_ops = None;
    let into = rig.owner_ok(&["upgrade", "--from", &old])["into"].as_str().unwrap().to_owned();
    let again = run(&rig, &old);
    assert_eq!((again.exit, &again.value["into"]), (0, &json!(into)), "{:#}", again.value);
    assert!(names(&rig, &into).contains(&format!(r#""{into}":"Private name""#)), "{}", names(&rig, &into));
    assert_eq!(rig.home_ops(), last + 1);
}

/// Two devices that were offline both take the one step a kind allows. The later one was refused,
/// and stays behind: the move is whole without it.
#[test]
fn an_upgrade_is_whole_without_a_change_that_a_kind_refused() {
    let rig = Rig::new();
    let kinds = rig.owner_root.with_extension("steps.json");
    std::fs::write(&kinds, json!([{"name": "task", "version": 2, "merge": "fields", "maxBytes": 400,
        "required": [], "fields": {"state": {"type": "string"}}, "rules": {"transitions": {"state": {"": ["open", "shut"]}}}}]).to_string()).unwrap();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let old = made["account"].as_str().unwrap();
    let owner = format!("{old}/owner");
    rig.owner_ok(&["--as", &owner, "namespace", "add", "work", "--kinds", kinds.to_str().unwrap()]);
    std::fs::remove_file(&kinds).unwrap();
    let asked = rig.owner_ok(&["--as", "phone", "request", "--account", old, "--home", made["home"].as_str().unwrap(),
        "--role", "device", "--label", "Phone", "--write", "work"]);
    rig.owner_ok(&["--as", &owner, "approve", asked["request"].as_str().unwrap(), "--yes"]);
    let device = format!("{old}/device");
    for who in ["phone", &device] {
        rig.owner_ok(&["--as", who, "sync"]);
    }
    for (who, state) in [("device", "open"), ("phone", "shut")] {
        rig.clock.set(rig.clock.get() + SEC);
        let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, old, who).unwrap();
        let mut s = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), dir).unwrap();
        let offline = s.engine.account().begin_write("work", "task", json!({"id": "t", "state": state}),
            colophon_core::v05::records::Level::Write, colophon_cli::host::fresh().unwrap()).unwrap().unwrap();
        s.act(offline).unwrap();
    }
    for who in ["phone", &device, "phone", &device] {
        rig.owner_ok(&["--as", who, "sync"]);
    }
    let state = |id: &str| rig.owner_ok(&["--as", &format!("{id}/device"), "read", "work"])["value"]["state"].clone();
    let before = state(old);
    assert_eq!(before["invalid"], 1, "one of the two was refused: {before:#}");

    let rehearsed = rig.owner(&["upgrade", "--from", old, "--rehearse"]).unwrap();
    assert_eq!((rehearsed.exit, &rehearsed.value["ok"]), (0, &json!(true)), "{:#}", rehearsed.value);
    let preview = rig.owner_ok(&["upgrade", "--from", old]);
    let moved = rig.owner(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()]).unwrap();
    assert_eq!((moved.exit, &moved.value["ok"]), (0, &json!(true)), "{:#}", moved.value);
    let after = state(moved.value["into"].as_str().unwrap());
    assert_eq!(after["records"]["task"][0]["value"], before["records"]["task"][0]["value"], "{after:#}");
    assert!(after["invalid"].is_null() || after["invalid"] == 0, "{after:#}");
}

/// A key that was asked for here and approved since is not taken up by a rehearsal, which asks no
/// home and leaves the folder as it is.
#[test]
fn a_rehearsal_leaves_a_key_that_was_let_in_as_it_is() {
    fn files(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap()) {
            if entry.file_type().unwrap().is_dir() {
                files(&entry.path(), out);
            } else {
                out.insert(entry.path(), std::fs::read(entry.path()).unwrap());
            }
        }
    }
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let old = made["account"].as_str().unwrap();
    let asked = rig.agent_ok(&["keys", "request", &format!("{old} {LOOPBACK_ORIGIN}"), "--label", "Second"]);
    rig.owner_ok(&["keys", "add", asked["request"].as_str().unwrap(), "--yes"]);
    let folder = || {
        let mut all = BTreeMap::new();
        files(&rig.agent_root, &mut all);
        all
    };
    let before = folder();
    let entries = rig.world.borrow().sims.values().map(|s| s.head_seq()).collect::<Vec<_>>();
    rig.world.borrow_mut().silent = true;
    // The only key here can read nothing yet, so there is nothing to rehearse with.
    let _ = rig.agent(&["upgrade", "--from", old, "--rehearse"]);
    rig.world.borrow_mut().silent = false;
    assert!(folder() == before, "the folder changed");
    assert_eq!(rig.world.borrow().sims.values().map(|s| s.head_seq()).collect::<Vec<_>>(), entries);
    // Nor does a command that only shows something. A sync takes it up.
    rig.agent_ok(&["status"]);
    assert!(folder() == before, "status changed the folder");
    rig.agent_ok(&["sync"]);
    assert!(folder() != before);
}

/// Lines for a server that is running. Something may happen elsewhere before each of them.
struct Between<'a>(std::collections::VecDeque<(Box<dyn FnOnce() + 'a>, Value)>);
impl std::io::Read for Between<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some((happens, line)) = self.0.pop_front() else { return Ok(0) };
        happens();
        let line = format!("{line}\n");
        buf[..line.len()].copy_from_slice(line.as_bytes());
        Ok(line.len())
    }
}

/// An agent's server keeps running when the owner takes something from it or time runs out. From then
/// on it answers from no copy it kept, neither through a part's tools nor the library's.
#[test]
fn a_running_server_answers_nothing_that_was_taken_from_it() {
    const DAY: i64 = 86_400 * SEC;
    type Happens<'a> = Box<dyn FnOnce() + 'a>;
    for how in ["revoked", "narrowed", "ended", "unreachable"] {
        let rig = Rig::new();
        let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes,reading.books"]);
        let (library, device) = (made["account"].as_str().unwrap(), format!("{}/device", made["account"].as_str().unwrap()));
        rig.owner_ok(&["--as", &device, "write", "reading.books", "addBook", r#"{"id":"b","title":"Emma","creator":"Jane Austen"}"#]);
        rig.owner_ok(&["--as", &device, "write", "notes", "createNotebook", r#"{"id":"n","title":"Garden"}"#]);
        rig.owner_ok(&["--as", &device, "write", "reading.books", "addBook", r#"{"id":"p","title":"Persuasion","creator":"Jane Austen"}"#, "--propose"]);
        rig.owner_ok(&["--as", &device, "write", "notes", "createNotebook", r#"{"id":"k","title":"Kitchen"}"#, "--propose"]);
        let asked = rig.agent_ok(&["--as", "reader", "request", "--account", library, "--home", made["home"].as_str().unwrap(),
            "--role", "agent", "--label", "Reader", "--read", "reading.books,notes"]);
        let let_in = rig.owner_ok(&["approve", asked["request"].as_str().unwrap(), "--expires", "1d", "--yes"]);
        let member = let_in["approved"].as_str().unwrap();
        rig.agent_ok(&["--as", "reader", "sync"]);

        // Each tool, what it shows, and what of that a key that still reads the books goes on seeing.
        let calls: [(&str, &[&str], &[&str]); 4] = [
            ("reading.books__books", &["Emma"], &["Emma"]),
            ("notes__notebooks", &["Garden"], &[]),
            ("library_proposals", &["Persuasion", "Kitchen"], &["Persuasion"]),
            ("library_homes", &[ORIGIN], &[ORIGIN]),
        ];
        let line = |id: usize| {
            let name = calls[id % calls.len()].0;
            json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": {}}})
        };
        let nothing = || -> Happens { Box::new(|| {}) };
        let mut lines: std::collections::VecDeque<_> = [(nothing(), json!({"jsonrpc": "2.0", "id": "i", "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "journey", "version": "1"}}}))].into();
        for id in 0..calls.len() {
            lines.push_back((nothing(), line(id)));
        }
        let rig = &rig;
        let taken: Happens = Box::new(move || match how {
            "revoked" => drop(rig.owner_ok(&["revoke", member])),
            "narrowed" => drop(rig.owner_ok(&["access", member, "--none", "notes", "--yes"])),
            "ended" => rig.clock.set(rig.clock.get() + 2 * DAY),
            _ => {
                rig.clock.set(rig.clock.get() + 2 * DAY);
                rig.world.borrow_mut().cut = true;
            }
        });
        lines.push_back((taken, line(calls.len())));
        for id in calls.len() + 1..2 * calls.len() {
            lines.push_back((nothing(), line(id)));
        }
        let mut out = Vec::new();
        colophon_cli::mcp::serve(&mut rig.env(&rig.agent_root), Some("reader"),
            std::io::BufReader::new(Between(lines)), &mut out).unwrap();
        let replies: Vec<Value> = serde_json::Deserializer::from_slice(&out).into_iter().map(Result::unwrap).skip(1).collect();
        assert_eq!(replies.len(), 2 * calls.len(), "{replies:#?}");
        for (id, reply) in replies.iter().enumerate() {
            let text = reply.to_string();
            let (_, shows, kept) = calls[id % calls.len()];
            let expected: &[&str] = if id < calls.len() { shows } else if how == "narrowed" { kept } else { &[] };
            let seen: Vec<_> = shows.iter().copied().filter(|word| text.contains(word)).collect();
            assert_eq!(seen, expected, "{how}, {}: {text}", line(id));
        }
    }
}

/// A move gives every record a new ID. The queue goes on naming the articles it named, each order the one it was made
/// from, and an order set aside before is set aside still, unless a later one had answered it.
#[test]
fn the_listening_queue_is_the_same_after_a_move() {
    let rig = Rig::new();
    rig.world.borrow_mut().readers_since = Some(rig.clock.get());
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "reading.saved"]);
    let old = made["account"].as_str().unwrap();
    let write = |library: &str, kind: &str, payload: Value| {
        let wrote = rig.owner_ok(&["--as", &format!("{library}/device"), "write", "reading.saved", kind, &payload.to_string()]);
        wrote["operation"].as_str().unwrap_or_else(|| panic!("{wrote:#}")).to_owned()
    };
    for id in ["a", "b"] {
        write(old, "capture", json!({"id": id, "title": id}));
    }
    let first = write(old, "setQueue", json!({"items": ["b", "a"], "expect": null}));
    let answered = write(old, "setQueue", json!({"items": ["a"], "expect": null}));
    let second = write(old, "setQueue", json!({"items": ["a", "b"], "expect": first, "resolves": [answered]}));
    let aside = write(old, "setQueue", json!({"items": [], "expect": first}));
    let preview = rig.owner_ok(&["upgrade", "--from", old]);
    let moved = rig.owner_ok(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()]);
    let new = moved["into"].as_str().unwrap();
    let read = |library: &str, query: &str, args: Value| {
        rig.owner_ok(&["--as", &format!("{library}/device"), "read", "reading.saved", query, &args.to_string()])["value"]["value"].clone()
    };
    let (before, after) = (read(old, "queue", json!({})), read(new, "queue", json!({})));
    assert_eq!(before["revision"], json!(second));
    assert_eq!(after["items"], before["items"]);
    assert_eq!(after["items"][0]["id"], "a", "{after:#}");
    assert_ne!(after["revision"], before["revision"]);
    let set_aside = |library: &str| read(library, "conflicts", json!({"object": "queue"}))["rows"].clone();
    let (was, is) = (set_aside(old), set_aside(new));
    assert_eq!((was.as_array().unwrap().len(), is.as_array().unwrap().len()), (1, 1), "{was:#} {is:#}");
    assert_eq!(was[0]["operation"], json!(aside));
    // It was made from the first order and met the second: both by the names they have now.
    assert_eq!((&is[0]["found"], &was[0]["found"]), (&after["revision"], &before["revision"]));
    assert_eq!(was[0]["expected"], json!(first));
    assert!(is[0]["expected"].is_string() && is[0]["expected"] != json!(first), "{is:#}");
    // The person goes on from there.
    write(new, "setQueue", json!({"items": ["b"], "expect": after["revision"], "resolves": [is[0]["operation"]]}));
    assert_eq!(read(new, "queue", json!({}))["items"][0]["id"], "b");
    assert_eq!(set_aside(new), json!([]));
}

/// The new library exists from the moment it is whole here: a run cut off before its home has any
/// of it goes on with that library, and does not make another.
#[test]
fn an_upgrade_cut_off_at_the_start_goes_on_with_the_same_library() {
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let old = made["account"].as_str().unwrap();
    rig.owner_ok(&["--as", &format!("{old}/device"), "write", "notes", "createNotebook", r#"{"id":"one","title":"One"}"#]);
    let apply = || {
        let preview = rig.owner_ok(&["upgrade", "--from", old]);
        rig.owner(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()])
    };
    rig.world.borrow_mut().cut_after_provision = true;
    apply().unwrap_err();
    (rig.world.borrow_mut().cut_after_provision, rig.world.borrow_mut().cut) = (false, false);
    let preview = rig.owner_ok(&["upgrade", "--from", old]);
    assert!(preview["into"].is_string() && preview["importUntil"].is_string(), "{preview:#}");
    let moved = apply().unwrap();
    assert_eq!((moved.exit, &moved.value["into"]), (0, &preview["into"]), "{:#}", moved.value);
    assert_eq!(rig.world.borrow().provisioned.len(), 2);
}

/// A library keeps the kinds it declared, so which apps open it is the owner's to say from the move on.
#[test]
fn an_upgrade_takes_the_shared_kinds_as_they_are_now() {
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes", "--no-catalog"]);
    let old = made["account"].as_str().unwrap();
    let mut kinds = colophon_core::catalog::namespace("library").unwrap().kinds();
    for kind in &mut kinds {
        kind["version"] = json!(1);
        kind.as_object_mut().unwrap().remove("rules").unwrap();
    }
    let file = rig.owner_root.with_extension("library.json");
    std::fs::write(&file, json!(kinds).to_string()).unwrap();
    rig.owner_ok(&["namespace", "add", "library", "--kinds", file.to_str().unwrap()]);
    std::fs::remove_file(&file).unwrap();
    let ask = |library: &str, who: &str, home: &str| {
        let asked = rig.owner_ok(&["--as", who, "request", "--account", library, "--home", home,
            "--role", "agent", "--label", "App", "--write", "library"]);
        rig.owner_ok(&["--as", &format!("{library}/owner"), "approve", asked["request"].as_str().unwrap(), "--yes"]);
        rig.owner_ok(&["--as", who, "sync"]);
    };
    let app = |id: &str| json!({"id": id, "name": "App", "publisher": "P", "link": "app://{id}"}).to_string();
    ask(old, "app", made["home"].as_str().unwrap());
    rig.owner_ok(&["--as", "app", "write", "library", "app", &app("one")]);
    rig.owner_ok(&["--as", "app", "write", "library", "default", r#"{"id":"notes","app":"one"}"#]);
    rig.owner_ok(&["--as", &format!("{old}/device"), "sync"]);

    let preview = rig.owner_ok(&["upgrade", "--from", old]);
    let moved = rig.owner(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()]).unwrap();
    assert_eq!((moved.exit, &moved.value["ok"]), (0, &json!(true)), "{:#}", moved.value);
    let new = moved.value["into"].as_str().unwrap();
    let shown = |library: &str| {
        let read = rig.owner_ok(&["--as", &format!("{library}/device"), "read", "library"]);
        let records = &read["value"]["state"]["records"];
        (records["app"][0]["value"].clone(), records["default"][0]["value"].clone(), read["value"]["state"]["invalid"].clone())
    };
    assert_eq!(shown(new), shown(old));
    assert_eq!(shown(new).1, json!({"app": "one"}));

    // The same app, let in again, now asks where it wrote before.
    ask(new, "app-again", &made["home"].as_str().unwrap().replace(old, new));
    let refused = rig.owner(&["--as", "app-again", "write", "library", "app", &app("two")]).unwrap_err();
    assert!(refused.to_string().contains("writers"), "{refused}");
    rig.owner_ok(&["--as", "app-again", "write", "library", "app", &app("two"), "--propose"]);
}

/// An accepted suggestion stands where it was accepted, whatever version its kind has.
#[test]
fn an_upgrade_keeps_the_place_of_an_accepted_suggestion() {
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes,reading.books"]);
    let old = made["account"].as_str().unwrap();
    let device = format!("{old}/device");
    let kinds = rig.owner_root.with_extension("log.json");
    let text = |name: &str, merge: &str| json!({"name": name, "version": 1, "merge": merge, "maxBytes": 400,
        "required": ["text"], "fields": {"text": {"type": "string"}}});
    std::fs::write(&kinds, json!([text("line", "append"), text("card", "fields")]).to_string()).unwrap();
    rig.owner_ok(&["namespace", "add", "work", "--kinds", kinds.to_str().unwrap()]);
    std::fs::write(&kinds, json!([{"name": "link", "version": 1, "merge": "fields", "maxBytes": 400,
        "required": ["to"], "fields": {"to": {"type": "ref"}}}]).to_string()).unwrap();
    rig.owner_ok(&["namespace", "add", "about", "--kinds", kinds.to_str().unwrap()]);
    std::fs::remove_file(&kinds).unwrap();
    let asked = rig.owner_ok(&["--as", "helper", "request", "--account", old, "--home", made["home"].as_str().unwrap(),
        "--role", "agent", "--label", "Helper", "--propose", "work,reading.books"]);
    rig.owner_ok(&["--as", &format!("{old}/owner"), "approve", asked["request"].as_str().unwrap(), "--yes"]);
    // Notes let in by one answer have one clock, and are listed in the same order after the move.
    rig.owner_ok(&["--as", &device, "write", "reading.books", "addBook", r#"{"id":"b","title":"Emma","creator":"Jane Austen"}"#]);
    rig.owner_ok(&["--as", "helper", "sync"]);
    for id in ["e", "b", "d", "a", "f", "c"] {
        rig.owner_ok(&["--as", "helper", "write", "reading.books", "addNote",
            &json!({"id": id, "book": "b", "text": id}).to_string(), "--propose"]);
    }
    rig.owner_ok(&["--as", &device, "sync"]);
    let asked = rig.owner_ok(&["--as", &device, "proposals", "--namespace", "reading.books"]);
    let notes: Vec<_> = asked["proposals"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
    rig.owner_ok(&[&["--as", &device, "accept", "--namespace", "reading.books"], &notes[..]].concat());
    rig.owner_ok(&["--as", "helper", "write", "work", "line", r#"{"text":"suggested first"}"#, "--propose"]);
    rig.owner_ok(&["--as", &device, "sync"]);
    rig.owner_ok(&["--as", &device, "write", "work", "line", r#"{"text":"written second"}"#]);
    let read = rig.owner_ok(&["--as", &device, "read", "work"]);
    // A card that a person named as that line is named stays itself.
    let line = read["value"]["state"]["records"]["line"][0]["id"].clone();
    rig.owner_ok(&["--as", &device, "write", "work", "card", &json!({"id": line, "text": "Named so"}).to_string()]);
    for kind in ["line", "card"] {
        rig.owner_ok(&["--as", &device, "write", "about", "link",
            &json!({"id": kind, "to": {"namespace": "work", "kind": kind, "id": line}}).to_string()]);
    }
    let asked = rig.owner_ok(&["--as", &device, "proposals", "--namespace", "work"]);
    rig.owner_ok(&["--as", &device, "accept", "--namespace", "work", asked["proposals"][0]["id"].as_str().unwrap()]);
    let preview = rig.owner_ok(&["upgrade", "--from", old]);
    let moved = rig.owner(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()]).unwrap();
    assert_eq!((moved.exit, &moved.value["ok"]), (0, &json!(true)), "{:#}", moved.value);
    let marks = |id: &str| {
        let read = rig.owner_ok(&["--as", &format!("{id}/device"), "read", "reading.books", "marks", "{}"]);
        read["value"]["items"].as_array().unwrap().iter().map(|m| m["mark"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
    };
    assert_eq!(marks(old), marks(moved.value["into"].as_str().unwrap()));
    assert_eq!(marks(old).len(), 6);
    for id in [old, moved.value["into"].as_str().unwrap()] {
        let state = |ns: &str| rig.owner_ok(&["--as", &format!("{id}/device"), "read", ns])["value"]["state"].clone();
        let lines = state("work")["records"]["line"].clone();
        assert_eq!((&lines[0]["value"]["text"], &lines[1]["value"]["text"]), (&json!("written second"), &json!("suggested first")));
        // A link in another part, read before this one, names the item by the ID it has here.
        let links = state("about")["records"]["link"].clone();
        assert_eq!((&links[0]["value"]["to"]["id"], &links[1]["value"]["to"]["id"]), (&line, &lines[0]["id"]), "{links:#}");
    }

    // A second library's links, through a key that can't read the lines they name: a line has
    // another ID elsewhere, so that link stays behind and is counted.
    let first = moved.value["into"].as_str().unwrap();
    let home = made["home"].as_str().unwrap();
    let asked = rig.owner_ok(&["--as", "partly", "request", "--account", old, "--home", home,
        "--role", "device", "--label", "Partly", "--read", "about"]);
    rig.owner_ok(&["--as", &format!("{old}/owner"), "approve", asked["request"].as_str().unwrap(), "--yes"]);
    rig.owner_ok(&["--as", "partly", "sync"]);
    for key in std::fs::read_dir(rig.owner_root.join(old)).unwrap().map(|e| e.unwrap()).filter(|e| e.file_name() != "partly") {
        std::fs::remove_dir_all(key.path()).unwrap();
    }
    // Nothing of it was brought in before.
    let other = rig.owner(&["upgrade", "--from", first, "--rehearse", "--with", old]).unwrap();
    assert_eq!(other.value["with"]["cantBringHere"]["about"], json!({"link": 1}), "{:#}", other.value["with"]);
}

/// A key kept here whose copy can't be read may hold changes no other key has.
#[test]
fn an_upgrade_does_not_pass_over_a_key_it_cannot_read() {
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes", "--label", &"é".repeat(100)]);
    let old = made["account"].as_str().unwrap();

    // What only one copy here holds is counted, when another copy has the newest history.
    {
        let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, old, "device").unwrap();
        let mut s = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), dir).unwrap();
        let never_sent = s.engine.account().begin_write("notes", "createNotebook", json!({"id": "n", "title": "Here only"}),
            colophon_core::v05::records::Level::Write, colophon_cli::host::fresh().unwrap()).unwrap().unwrap();
        s.act(never_sent).unwrap();
    }
    let kept = rig.owner_root.with_extension("kept");
    let device = rig.owner_root.join(old).join("device");
    let copy = |from: &Path, to: &Path| assert!(std::process::Command::new("cp").arg("-a").args([from, to]).status().unwrap().success());
    copy(&device, &kept);
    rig.owner_ok(&["--as", &format!("{old}/owner"), "namespace", "add", "reading.saved"]);
    std::fs::remove_dir_all(&device).unwrap();
    copy(&kept, &device);
    std::fs::remove_dir_all(&kept).unwrap();
    let rehearsed = rig.owner(&["upgrade", "--from", old, "--rehearse"]).unwrap();
    assert_eq!((rehearsed.exit, &rehearsed.value["held"]), (1, &json!({"otherCopy": 1})), "{:#}", rehearsed.value);

    let member = rig.owner_root.join(old).join("device").join("member.json");
    std::fs::write(&member, "{").unwrap();
    let rehearsed = rig.owner(&["upgrade", "--from", old, "--rehearse"]).unwrap();
    assert_eq!((rehearsed.exit, &rehearsed.value["keysLeftOut"]), (1, &json!(["device"])), "{:#}", rehearsed.value);
    let preview = rig.owner_ok(&["upgrade", "--from", old]);
    let refused = rig.owner(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()]).unwrap_err();
    assert!(refused.reason() == "unavailable" && refused.detail().contains("device"), "{refused}");
    assert_eq!(rig.world.borrow().provisioned.len(), 1);

    // A folder others can look into is not used as a key, and one without its member file is not
    // a key at all to any other command. Both may hold changes.
    std::fs::remove_file(&member).unwrap();
    let left_out = || rig.owner(&["upgrade", "--from", old, "--rehearse"]).unwrap().value["keysLeftOut"].clone();
    assert_eq!(left_out(), json!(["device"]));
    assert!(std::process::Command::new("chmod").arg("755").arg(member.parent().unwrap()).status().unwrap().success());
    assert_eq!(left_out(), json!(["device"]));
}

/// The comparison is what stands between a person and a quiet loss, so it must say no.
#[test]
fn upgrade_does_not_call_a_different_library_the_same() {
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let old = made["account"].as_str().unwrap();
    let note = |who: &str, id: &str| rig.owner_ok(&["--as", who, "write", "notes", "createNotebook",
        &json!({"id": id, "title": id}).to_string()]);
    // Another device, offline when the move starts, has a note older than that one.
    let asked = rig.owner_ok(&["--as", "phone", "request", "--account", old, "--home", made["home"].as_str().unwrap(),
        "--role", "device", "--label", "Phone", "--write", "notes"]);
    rig.owner_ok(&["--as", &format!("{old}/owner"), "approve", asked["request"].as_str().unwrap(), "--yes"]);
    rig.owner_ok(&["--as", "phone", "sync"]);
    let phone = rig.agent_root.with_extension("phone");
    {
        let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, old, "phone").unwrap();
        let mut s = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), dir).unwrap();
        let offline = s.engine.account().begin_write("notes", "createNotebook", json!({"id": "early", "title": "Early"}),
            colophon_core::v05::records::Level::Write, colophon_cli::host::fresh().unwrap()).unwrap().unwrap();
        s.act(offline).unwrap();
    }
    std::fs::rename(rig.owner_root.join(old).join("phone"), &phone).unwrap();
    rig.owner_ok(&["--as", &format!("{old}/device"), "sync"]);
    note(&format!("{old}/device"), "zero");
    note(&format!("{old}/device"), "one");
    let apply = || {
        let preview = rig.owner_ok(&["upgrade", "--from", old]);
        rig.owner(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()])
    };
    rig.world.borrow_mut().lose_copy_ack = true;
    apply().unwrap_err();
    rig.world.borrow_mut().copy_heads_ahead = None;
    let new = rig.owner_ok(&["upgrade", "--from", old])["into"].as_str().unwrap().to_owned();
    note(&format!("{new}/device"), "stray");
    for _ in 0..2 {
        let refused = apply().unwrap();
        assert_eq!((refused.exit, &refused.value["ok"]), (1, &json!(false)));
        let notes = &refused.value["check"]["namespaces"]["notes"];
        assert_eq!(notes["missing"], 0);
        assert!(notes["firstDifferences"].to_string().contains("books.stray: added"), "{notes:#}");
        assert!(refused.text.unwrap().contains("NOT the same"));
    }
    // What the phone has can't go in at its place, so the move does not go on with this library.
    std::fs::rename(&phone, rig.owner_root.join(old).join("phone")).unwrap();
    rig.owner_ok(&["--as", "phone", "sync"]);
    let late = apply().unwrap_err();
    assert!(late.detail().contains("start again with another new library"), "{late}");
    // The key that fills it ends after a week, and the way out is named.
    rig.clock.set(rig.clock.get() + 8 * 86_400 * SEC);
    let over = apply().unwrap_err();
    assert!(over.reason() == "expired" && over.detail().contains(&new), "{over}");
    // A wrong review, or none, changes nothing.
    assert!(rig.owner(&["upgrade", "--from", old, "--yes"]).is_err());
    assert_eq!(rig.owner(&["upgrade", "--from", old, "--yes", "--review", &"0".repeat(64)])
        .unwrap_err().reason(), "conflict");
}

/// Under a law that makes changes wait: an edit that gives more in one part and less in another is one change, a
/// renewal of access that ended is told as waiting, a waiting key is listed, and `law enact` takes its option.
#[test]
fn access_and_keys_that_wait_are_one_change_each_and_are_told_as_waiting() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    const HOUR: i64 = 3_600 * SEC;
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "reading.books,notes"]);
    let account = made["account"].as_str().unwrap().to_string();
    let joined = rig.agent_ok(&[
        "--as", "tablet", "request", "--account", &account, "--home", made["home"].as_str().unwrap(),
        "--role", "device", "--label", "Tablet", "--write", "reading.books,notes",
    ]);
    let request = joined["request"].as_str().unwrap();
    let let_in = rig.owner_ok(&["approve", request, "--read", "reading.books,notes", "--expires", "1d", "--yes"]);
    let tablet = let_in["approved"].as_str().unwrap().to_string();
    rig.owner_ok(&["law", "do", "delay.set", r#"{"seconds":3600,"veto":"nobody"}"#, "--yes"]);
    let access = || {
        let members = rig.owner_ok(&["members"]);
        let all = members["members"].as_array().unwrap();
        let row = all.iter().find(|m| m["member"]["id"] == tablet.as_str()).expect("the tablet");
        (row["readable"].clone(), row["writable"].clone())
    };
    // This home hands a recording only to a device that asks soon after.
    let listens = || drop(rig.agent(&["--as", "tablet", "sync"]));
    listens();
    let waiting = || rig.owner_ok(&["changes"])["rules"].as_array().map_or(0, Vec::len);

    let held = rig.owner_ok(&["access", &tablet, "--write", "notes", "--none", "reading.books", "--yes"]);
    assert_eq!(held["held"], true, "{held}");
    listens();
    assert_eq!(waiting(), 1, "one change, not two that compete");
    assert_eq!(access(), (json!(["notes", "reading.books"]), json!([])));
    rig.clock.set(rig.clock.get() + HOUR + 60 * SEC);
    let misplaced = rig.owner(&["law", "cancel", "--drop-late-writes"]).unwrap_err();
    assert!(misplaced.detail().contains("goes with `law enact"), "{misplaced}");
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--drop-late-writes", "--yes"]);
    assert_eq!(access(), (json!(["notes"]), json!(["notes"])));

    let later = |held: &Value| {
        assert_eq!(held["held"], true, "{held}");
        listens();
        rig.clock.set(rig.clock.get() + HOUR + 60 * SEC);
    };
    // A change that ends its writing goes through as signed, without what it wrote while the change waited.
    let write = |id: &str| {
        rig.clock.set(rig.clock.get() + 60 * SEC);
        let payload = json!({"id": id, "title": id}).to_string();
        rig.agent_ok(&["--as", "tablet", "write", "notes", "createNotebook", &payload]);
        rig.clock.set(rig.clock.get() + 60 * SEC);
        let _ = rig.owner(&["sync"]);
    };
    write("before");
    let held = rig.owner_ok(&["access", &tablet, "--read", "notes", "--yes"]);
    write("late");
    later(&held);
    let proposal = held["proposal"].as_str().unwrap();
    assert!(rig.owner(&["law", "enact", proposal, "--yes"]).is_err(), "later writing needs a word from the owner");
    // As it was signed, but never unasked, nor on an answer that comes after a long pause.
    let late = ["law", "enact", proposal, "--drop-late-writes"];
    rig.diag.borrow_mut().clear();
    assert!(rig.owner(&late).is_err());
    assert!(rig.diag.borrow().iter().any(|line| line.contains("can be left out")));
    let mut env = rig.env(&rig.owner_root);
    let clock = rig.clock.clone();
    env.confirm = Some(Rc::new(RefCell::new(move |_: &str| {
        clock.set(clock.get() + 5 * 60 * SEC);
        true
    })));
    let slow = colophon_cli::commands::run(&mut env, &args::parse(&strs(&late)).unwrap()).unwrap_err();
    assert!(slow.exit_code() == 1 && slow.detail().contains("four minutes"), "{slow:?}");
    rig.owner_ok(&["law", "enact", proposal, "--drop-late-writes", "--yes"]);
    let kept = rig.owner_ok(&["read", "notes"]).to_string();
    assert!(kept.contains("before") && !kept.contains("late"), "{kept}");
    let held = rig.owner_ok(&["access", &tablet, "--write", "notes", "--yes"]);
    later(&held);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    assert_eq!(access(), (json!(["notes"]), json!(["notes"])));

    // Its access ends, and is given again: that waits too, which is no failure.
    rig.clock.set(rig.clock.get() + 25 * HOUR);
    let held = rig.owner_ok(&["access", &tablet, "--until", "5d", "--yes"]);
    assert_eq!(held["held"], true, "{held}");
    listens();
    rig.clock.set(rig.clock.get() + HOUR + 60 * SEC);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    assert_eq!(access(), (json!(["notes"]), json!(["notes"])));

    // The rules end it before its own terms do: it is listed as ended all the same, and can be given again.
    let held = rig.owner_ok(&["access", &tablet, "--until", "1d", "--yes"]);
    later(&held);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    rig.clock.set(rig.clock.get() + 25 * HOUR);
    assert_eq!(access(), (json!([]), json!([])));
    let held = rig.owner_ok(&["access", &tablet, "--until", "20d", "--yes"]);
    later(&held);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    assert_eq!(access(), (json!(["notes"]), json!(["notes"])));

    let asks = |label: &str, roles: &[&str]| {
        let key = colophon_cli::state::KeyFile::generate().unwrap();
        let device = colophon_cli::host::identity_of(&key).unwrap();
        let public = device.public();
        let controller = json!({
            "key": {"form": "raw", "signing": STANDARD.encode(&public.signing),
                    "agreement": STANDARD.encode(&public.agreement)},
            "label": label, "roles": roles, "holder": tablet,
        });
        let proof = device.sign(&colophon_core::v05::account::new_key_statement(&account, &controller).unwrap());
        let request = json!({"keyRequest": 1, "account": account, "controller": controller, "proof": STANDARD.encode(proof)});
        (device.id().to_owned(), URL_SAFE_NO_PAD.encode(request.to_string()))
    };
    let key_row = |id: &str| {
        let keys = rig.owner_ok(&["keys"]);
        keys["keys"].as_array().unwrap().iter().find(|k| k["key"] == id).cloned()
    };
    let everything = ["approve", "control", "recover"];
    let (phone, request) = asks("Phone", &everything);
    let held = rig.owner_ok(&["keys", "add", &request, "--yes"]);
    assert_eq!(held["held"], true, "{held}");
    let row = key_row(&phone).expect("the waiting key is listed");
    assert_eq!((&row["willChangeKeys"], &row["changesKeys"]), (&json!(true), &json!(false)), "{row}");
    assert!(row["waitingUntil"].is_string(), "{row}");
    // Asked again, the same change waits. Once it is due, the same command makes it a key that opens the library itself.
    assert_eq!(rig.owner_ok(&["keys", "add", &request, "--yes"])["proposal"], held["proposal"]);
    later(&held);
    assert_eq!(rig.owner_ok(&["keys", "add", &request, "--yes"])["done"], true);
    assert_eq!(key_row(&phone).unwrap()["hasSlot"], true);
    // So does putting the change in force.
    let (desk, request) = asks("Desk", &everything);
    let held = rig.owner_ok(&["keys", "add", &request, "--yes"]);
    assert_eq!(key_row(&desk).unwrap()["recorded"], held["recorded"]);
    later(&held);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    assert_eq!(key_row(&desk).unwrap()["hasSlot"], true);

    // A key that waits with limits is not the same as one without, or with others.
    let (_, request) = asks("Lead", &["approve"]);
    let add = |more: &[&str]| rig.owner(&[&["keys", "add", &request, "--yes"], more].concat());
    let limits = ["--service", "https://relay.example", "--purposes", "chat", "--expires"];
    let held = add(&[&limits[..], &["30d"]].concat()).unwrap().value;
    assert_eq!(held["held"], true, "{held}");
    rig.clock.set(rig.clock.get() + 60 * SEC);
    let again = add(&[&limits[..], &["30d"]].concat()).unwrap().value;
    assert_eq!((&again["proposal"], &again["limits"]), (&held["proposal"], &held["limits"]));
    for other in [vec!["--unlimited"], [&limits[..], &["60d"]].concat(), [&limits[..], &["10d"]].concat()] {
        assert_eq!(add(&other).unwrap_err().reason(), "conflict", "{other:?}");
    }
    // Days later it is still that request; one that only happens to end at the same time is another. Its wait is over by
    // then, so the same command puts it in force.
    rig.clock.set(rig.clock.get() + 24 * HOUR);
    assert_eq!(add(&[&limits[..], &["29d"]].concat()).unwrap_err().reason(), "conflict");
    let done = add(&[&limits[..], &["30d"]].concat()).unwrap().value;
    assert_eq!((&done["waiting"], &done["limits"]), (&json!(false), &held["limits"]), "{done}");
    // Other limits for it wait and are finished the same way.
    let held = add(&[&limits[..], &["20d"]].concat()).unwrap().value;
    assert_eq!(held["held"], true, "{held}");
    assert_eq!(add(&[&limits[..], &["20d"]].concat()).unwrap().value["proposal"], held["proposal"]);
    later(&held);
    let done = add(&[&limits[..], &["20d"]].concat()).unwrap().value;
    assert_eq!(done["waiting"], false, "{done}");
    // The home's head may name the change a moment before the home hands its recording out.
    let _ = rig.owner(&["sync"]);
    // The very limits it has, to the second, change nothing: nobody it let in is out, so nothing says so.
    let law = rig.owner_ok(&["law", "show"])["law"].clone();
    let grants = law["grants"].as_array().unwrap();
    let grant = grants.iter().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap();
    rig.clock.set((grant["expires"].as_i64().unwrap() - 19 * 24 * 3_600) * SEC - 5 * SEC);
    rig.diag.borrow_mut().clear();
    let same = add(&[&limits[..], &["19d"]].concat()).unwrap().value;
    assert_eq!((&same["waiting"], &same["held"]), (&json!(false), &Value::Null), "{same}");
    assert!(!rig.diag.borrow().iter().any(|line| line.contains("loses access")));
    assert_eq!(rig.owner_ok(&["law", "show"])["law"]["revision"], law["revision"]);
    // Rules without the level of letting someone in: new limits would put it back for every approver, so they are refused.
    let (_, deputy) = asks("Deputy", &["approve"]);
    let held = rig.owner_ok(&["keys", "add", &deputy, "--unlimited", "--yes"]);
    later(&held);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    let _ = rig.owner(&["sync"]);
    let mut draft = rig.owner_ok(&["law", "show"])["law"].clone();
    draft["levels"].as_object_mut().unwrap().remove("member.add");
    let file = rig.owner_root.with_extension("bare.json");
    std::fs::write(&file, draft.to_string()).unwrap();
    let held = rig.owner_ok(&["law", "propose", file.to_str().unwrap(), "--yes"]);
    later(&json!({"held": true}));
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    let _ = rig.owner(&["sync"]);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.reason() == "conflict" && refused.detail().contains("member.add"), "{refused:?}");
    // So are limits for what the rules keep for the owners, and for a purpose that would then leave another grant's reach.
    let enacts = |draft: &Value| {
        let _ = rig.owner(&["sync"]);
        std::fs::write(&file, draft.to_string()).unwrap();
        let held = rig.owner_ok(&["law", "propose", file.to_str().unwrap(), "--yes"]);
        later(&json!({"held": true}));
        rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
        let _ = rig.owner(&["sync"]);
    };
    draft["levels"]["member.add"] = json!("sensitive");
    let plain = draft.clone();
    let chat = "https://relay.example#chat";
    draft["levels"][chat] = json!("amend");
    enacts(&draft);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.detail().contains(chat) && refused.detail().contains("hand out"), "{refused:?}");
    draft["levels"].as_object_mut().unwrap().remove(chat);
    draft["levels"]["https://relay.example#*"] = json!("use");
    let grants = draft["grants"].as_array_mut().unwrap();
    let mut whole = grants.iter().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap().clone();
    whole["id"] = json!("whole");
    whole["reach"] = json!("use");
    whole["acts"] = json!(["https://relay.example#*"]);
    grants.push(whole);
    enacts(&draft);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.detail().contains(chat) && refused.detail().contains("no level"), "{refused:?}");
    // Nor do new limits take a shared grant from the other key; removing the approver says who else loses by it.
    let mut draft = plain.clone();
    let grants = draft["grants"].as_array_mut().unwrap();
    let shared = grants.iter_mut().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap();
    let lead = shared["holder"]["key"].as_str().unwrap().to_owned();
    shared["holder"] = json!({"atLeast": 1, "of": [{"key": lead}, {"key": desk}]});
    enacts(&draft);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.detail().contains("another key"), "{refused:?}");
    rig.diag.borrow_mut().clear();
    rig.owner(&["keys", "remove", &lead, "--dry-run"]).unwrap();
    let said = rig.diag.borrow().join("\n");
    assert!(said.contains("shares its limits with \"Desk\""), "{said}");
    // Nor are they said to hold a key that another grant lets further, or put in place of an act of a product's own.
    let mut draft = plain.clone();
    let grants = draft["grants"].as_array_mut().unwrap();
    let mut beside = grants.iter().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap().clone();
    beside["id"] = json!("beside");
    grants.push(beside);
    enacts(&draft);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.detail().contains("another way"), "{refused:?}");
    let mut draft = plain.clone();
    draft["levels"]["project#archive#closed"] = json!("sensitive");
    let grants = draft["grants"].as_array_mut().unwrap();
    let own = grants.iter_mut().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap();
    own["acts"].as_array_mut().unwrap().push(json!("project#archive#closed"));
    enacts(&draft);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.detail().contains("more than this command sets"), "{refused:?}");
    // With the rules as they were it goes on as before.
    let draft = plain;
    std::fs::write(&file, draft.to_string()).unwrap();
    let held = rig.owner_ok(&["law", "propose", file.to_str().unwrap(), "--yes"]);
    later(&json!({"held": true}));
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    std::fs::remove_file(&file).unwrap();
    let _ = rig.owner(&["sync"]);
    // A waiting change that gives it those limits and does something else too is never finished by this command.
    let mut draft = rig.owner_ok(&["law", "show"])["law"].clone();
    // As the command would count it from the proposal, which is made five seconds from here.
    let end = (rig.clock.get() + 5 * SEC + 10 * 24 * HOUR).div_euclid(SEC);
    let grants = draft["grants"].as_array_mut().unwrap();
    let grant = grants.iter_mut().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap();
    grant["expires"] = json!(end);
    draft["levels"]["notes:wipe"] = json!("amend");
    let file = rig.owner_root.with_extension("draft.json");
    std::fs::write(&file, draft.to_string()).unwrap();
    let more = rig.owner_ok(&["law", "propose", file.to_str().unwrap(), "--yes"]);
    later(&json!({"held": true}));
    let own = add(&[&limits[..], &["10d"]].concat()).unwrap().value;
    assert_eq!(own["held"], true, "it asks for its own change: {own}");
    assert_ne!(own["proposal"], more["proposal"], "{own}");
    std::fs::remove_file(&file).unwrap();
    let law = rig.owner_ok(&["law", "show"])["law"].clone();
    assert!(law["levels"].get("notes:wipe").is_none(), "{law}");
}

/// What a person was shown is what is signed, dated when they answered: a question may stay open for minutes, and
/// another owner's computer may change the library meanwhile.
#[test]
fn an_answer_signs_what_was_shown_and_is_dated_when_it_came() {
    const HOUR: i64 = 3_600 * SEC;
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let address = format!("{} {LOOPBACK_ORIGIN}", made["account"].as_str().unwrap());
    let asked = rig.agent_ok(&["keys", "request", &address, "--label", "Second"]);
    rig.owner_ok(&["keys", "add", asked["request"].as_str().unwrap(), "--yes"]);
    rig.agent_ok(&["sync"]);
    let agent = |name: &str| {
        let asked = rig.ok(&rig.agent_root.join(name), &[
            "request", "--account", made["account"].as_str().unwrap(), "--home", made["home"].as_str().unwrap(),
            "--label", name, "--read", "notes",
        ]);
        asked["request"].as_str().unwrap().to_owned()
    };
    let (first, second) = (agent("First"), agent("Second agent"));
    rig.owner_ok(&["approve", &first, "--yes"]);
    let slow = |argv: &[&str], minutes: i64, meanwhile: Option<&[&str]>| {
        let mut env = rig.env(&rig.owner_root);
        let mut other = rig.env(&rig.agent_root);
        let meanwhile = meanwhile.map(strs);
        let clock = rig.clock.clone();
        env.confirm = Some(Rc::new(RefCell::new(move |_: &str| {
            clock.set(clock.get() + minutes * 60 * SEC);
            if let Some(argv) = &meanwhile {
                colophon_cli::commands::run(&mut other, &args::parse(argv).unwrap()).unwrap();
            }
            true
        })));
        colophon_cli::commands::run(&mut env, &args::parse(&strs(argv)).unwrap())
    };
    let revision = || rig.owner_ok(&["law", "show"])["law"]["revision"].clone();

    // The other computer changes the rules while this one is asked: nothing more is signed.
    let key = rig.agent_ok(&["keys"])["keys"].as_array().unwrap().iter()
        .find(|k| k["label"] == "Second").unwrap()["key"].as_str().unwrap().to_owned();
    let delay = |seconds: u64| json!({"seconds": seconds, "veto": "nobody"}).to_string();
    let lines: [&[&str]; 3] = [
        &["approve", &second],
        &["access", "First", "--until", "5d"],
        &["keys", "remove", &key],
    ];
    for (n, argv) in lines.into_iter().enumerate() {
        let before = revision().as_u64().unwrap();
        let other = delay(60 * (n as u64 + 1));
        let refused = slow(argv, 1, Some(&["law", "do", "delay.set", &other, "--yes"])).unwrap_err();
        assert_eq!(refused.reason(), "conflict", "{argv:?}: {refused}");
        let now = revision().as_u64().unwrap();
        // The first change is at once; the ones after it wait for the delay it set.
        assert_eq!(now, before + u64::from(n == 0), "{argv:?} signed nothing");
        let waiting = rig.owner_ok(&["changes"])["rules"].as_array().unwrap().len();
        assert_eq!(waiting, n, "{argv:?} signed nothing");
    }
    rig.owner_ok(&["law", "cancel"]);

    // The entry is dated by the answer, not by when the question was prepared.
    let asked_at = rig.clock.get();
    let held = slow(&["approve", &second], 3, None).unwrap().value;
    assert_eq!(held["held"], true, "{held}");
    let due = colophon_core::v05::encoding::parse_date(held["dueAt"].as_str().unwrap()).unwrap();
    assert!(due >= asked_at + 3 * 60 * SEC + 60 * SEC, "{held}");
    assert!(due < asked_at + HOUR, "{held}");
}

/// What the library owes once access ran out is made by one owner's device. The other says so, and does it at
/// its own turn if that one is gone.
#[test]
fn an_owners_device_makes_the_key_that_is_owed_when_the_other_is_gone() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let account = made["account"].as_str().unwrap();
    let asked = rig.agent_ok(&["keys", "request", &format!("{account} {LOOPBACK_ORIGIN}"), "--label", "Second desk"]);
    rig.owner_ok(&["keys", "add", asked["request"].as_str().unwrap(), "--yes"]);
    rig.agent_ok(&["status"]);
    let agent = rig.ok(&rig.agent_root.join("agent"), &[
        "request", "--account", account, "--home", made["home"].as_str().unwrap(), "--label", "Agent", "--read", "notes",
    ]);
    // The second desk makes the latest change, and the access it gives ends in a day.
    rig.agent_ok(&["approve", agent["request"].as_str().unwrap(), "--expires", "1d", "--yes"]);
    // A command that only reads leaves it: `sync` does it.
    let owner = format!("{account}/owner");
    let sync = |root: &Path| {
        rig.diag.borrow_mut().clear();
        rig.ok(root, &["--as", &owner, "sync"]);
        rig.diag.borrow().join("\n")
    };
    // Turns are by the clock, and no order repeats. This starts in one of the second desk's, which is gone.
    let turn = 300 * SEC;
    let next = || rig.clock.set((rig.clock.get() / turn + 1) * turn);
    rig.clock.set(rig.clock.get() + 25 * 3_600 * SEC);
    let dir = colophon_cli::dir::select_member(&rig.owner_root, Some(&format!("{account}/owner"))).unwrap();
    let session = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), dir).unwrap();
    let starts = session.engine.account().upkeep_turn_ms(asked["key"].as_str().unwrap()).unwrap();
    drop(session);
    rig.clock.set(starts);
    let mut waited = 0;
    loop {
        let said = sync(&rig.owner_root);
        if !said.contains("still owes new keys") {
            break;
        }
        assert!(said.contains("next turn starts at") && waited < 40, "{said}");
        waited += 1;
        next();
    }
    assert!(waited > 0, "the first turn was the other's");
    // It made them at its own turn: nothing is owed at the next ones, whoever has them.
    for _ in 0..6 {
        next();
        let said = sync(&rig.owner_root);
        assert!(!said.contains("still owes"), "{said}");
    }
}

/// Refuses every change of the library, and counts them.
struct RefusesChanges(Box<dyn Transport>, Rc<Cell<usize>>);
impl Transport for RefusesChanges {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        if req.method == Method::Post && req.url.ends_with("/authority") {
            self.1.set(self.1.get() + 1);
            return Ok(Response { status: 422, headers: vec![], body: br#"{"result":"malformed"}"#.to_vec() });
        }
        self.0.send(req)
    }
}

/// A home that refuses the key the library owes gets it once, not with every sync.
#[test]
fn a_key_that_is_owed_and_refused_is_not_made_again_on_every_sync() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let account = made["account"].as_str().unwrap();
    let agent = rig.ok(&rig.agent_root.join("agent"), &[
        "request", "--account", account, "--home", made["home"].as_str().unwrap(), "--label", "Agent", "--read", "notes",
    ]);
    rig.owner_ok(&["approve", agent["request"].as_str().unwrap(), "--expires", "1d", "--yes"]);
    let day = 25 * 3_600 * SEC;
    rig.clock.set(rig.clock.get() + day);
    let sent = Rc::new(Cell::new(0));
    // A command that only reads makes no key: `sync` does it.
    let argv = strs(&["--as", &format!("{account}/owner"), "sync"]);
    let sync = || {
        let mut env = rig.env(&rig.owner_root);
        env.transport = Box::new(RefusesChanges(env.transport, sent.clone()));
        rig.diag.borrow_mut().clear();
        colophon_cli::commands::run(&mut env, &colophon_cli::args::parse(&argv).unwrap()).unwrap();
        rig.diag.borrow().join("\n").contains("wait for a later sync")
    };
    assert_eq!([sync(), sync(), sync()], [true, false, false], "said once");
    assert_eq!(sent.get(), 1);
    rig.clock.set(rig.clock.get() + day);
    assert!(sync() && !sync());
    assert_eq!(sent.get(), 2, "tried again a day later");
    let dir = colophon_cli::dir::select_member(&rig.owner_root, Some(&format!("{account}/owner"))).unwrap();
    assert!(colophon_cli::state::refused_changes(&dir).unwrap().is_empty(), "nobody asked for it");
    // A change of the library ends the wait.
    rig.owner_ok(&["namespace", "add", "listening.podcasts"]);
    rig.owner_ok(&["--as", &format!("{account}/owner"), "sync"]);
    let session = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), dir).unwrap();
    let me = [session.id().to_owned()];
    assert!(matches!(session.engine.account().begin_upkeep(&me, [0; 32]), Ok(None)));
}

/// A change that two owners sign carries the first one's date, and a home takes none that is five minutes old.
#[test]
fn a_change_two_owners_sign_is_completed_in_time_or_made_again() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let address = format!("{} {LOOPBACK_ORIGIN}", made["account"].as_str().unwrap());
    let asked = rig.agent_ok(&["keys", "request", &address, "--label", "Robin", "--owner"]);
    rig.owner_ok(&["keys", "add", asked["request"].as_str().unwrap(), "--yes"]);
    rig.agent_ok(&["status"]);
    let agent = rig.ok(&rig.agent_root.join("agent"), &[
        "request", "--account", made["account"].as_str().unwrap(), "--home", made["home"].as_str().unwrap(),
        "--label", "Agent", "--read", "notes",
    ]);
    let request = agent["request"].as_str().unwrap();
    let half = |rig: &Rig| rig.owner(&["approve", request, "--yes"]).map(|r| r.value["cosign"].clone()).unwrap();
    let line = half(&rig);
    let line = line.as_str().unwrap();
    let answer = rig.agent_ok(&["cosign", line, "--yes"]);
    let answer = answer["answer"].as_str().unwrap();
    rig.clock.set(rig.clock.get() + 6 * 60 * SEC);
    for late in [rig.agent(&["cosign", line, "--yes"]), rig.owner(&["cosign", answer])] {
        let late = late.unwrap_err();
        assert!(late.reason() == "expired" && late.detail().contains("five minutes"), "{late}");
    }
    // Nothing was kept of it: made again, it goes through.
    let line = half(&rig);
    let answer = rig.agent_ok(&["cosign", line.as_str().unwrap(), "--yes"]);
    assert_eq!(rig.owner_ok(&["cosign", answer["answer"].as_str().unwrap()])["done"], true);
}

/// Access given after a waiting change was signed is not taken back unsaid: `changes` and `law enact` say whose.
#[test]
fn a_waiting_change_names_whom_it_takes_newer_access_from() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let address = format!("{} {LOOPBACK_ORIGIN}", made["account"].as_str().unwrap());
    let service = ["--service", "https://relay.example", "--purposes", "chat"];
    let asked = rig.agent_ok(&["keys", "request", &address, "--label", "Lead", "--approver"]);
    rig.owner_ok(&[&["keys", "add", asked["request"].as_str().unwrap()], &service[..], &["--expires", "60d", "--yes"]].concat());
    rig.agent_ok(&["status"]);
    let agent = rig.ok(&rig.agent_root.join("agent"), &[&[
        "request", "--account", made["account"].as_str().unwrap(), "--home", made["home"].as_str().unwrap(),
        "--label", "Helper",
    ], &service[..]].concat());
    let kept = rig.agent_root.join("agent").join(made["account"].as_str().unwrap())
        .join(agent["member"].as_str().unwrap()).join("member.json");
    let kept: Value = serde_json::from_slice(&std::fs::read(kept).unwrap()).unwrap();
    let id = kept["member"].as_str().unwrap().to_owned();

    // A law file that holds the helper to five days, signed before it is let in for twenty.
    let mut law = rig.owner_ok(&["law", "show"])["law"].clone();
    let mut grant = law["grants"].as_array().unwrap().iter()
        .find(|g| g["id"] == g["holder"]["key"]).unwrap_or_else(|| panic!("{law}")).clone();
    grant["id"] = json!(id);
    grant["holder"] = json!({"key": id});
    grant["expires"] = json!(rig.clock.get() / SEC + 5 * 86_400);
    law["grants"].as_array_mut().unwrap().push(grant);
    let file = rig.owner_root.join("law.json");
    std::fs::write(&file, law.to_string()).unwrap();
    let held = rig.owner_ok(&["law", "propose", file.to_str().unwrap(), "--yes"]);
    let proposal = held["proposal"].as_str().unwrap();
    rig.agent_ok(&[&["approve", agent["request"].as_str().unwrap()], &service[..], &["--expires", "20d", "--yes"]].concat());

    let told = rig.owner(&["changes"]).unwrap();
    assert_eq!(told.value["rules"][0]["cutsNewer"], json!([id]), "{}", told.value);
    assert!(told.text.unwrap().contains("access given to \"Helper\" since it was signed"));
    let refused = rig.owner(&["law", "enact", proposal, "--yes"]).unwrap_err();
    assert!(refused.detail().contains("Helper") && refused.detail().contains("while it waited"), "{refused}");
    assert_eq!(rig.owner_ok(&["changes"])["rules"].as_array().unwrap().len(), 1, "it stays waiting");
    rig.diag.borrow_mut().clear();
    rig.owner_ok(&["law", "enact", proposal, "--drop-late-writes", "--yes"]);
    assert!(rig.diag.borrow().iter().any(|l| l.contains("\"Helper\" was given access after this change was signed")));
}

/// A security key's request for `library`: registered, then touched once, with its PIN, over that library's ID.
fn security_key_request(library: &str, signs_for: &str, scalar: u8, label: &str) -> String {
    security_key_asks(library, signs_for, scalar, 0x05, &json!({"label": label}))
}

/// The same with the authenticator's `flags`, and `more` in the descriptor.
fn security_key_asks(library: &str, signs_for: &str, scalar: u8, flags: u8, more: &Value) -> String {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    use colophon_core::v05::account::{new_key_statement, proven_key};
    let secret = p256::ecdsa::SigningKey::from_slice(&[scalar; 32]).unwrap();
    let point = secret.verifying_key().to_encoded_point(false);
    let mut controller = json!({"key": {"form": "webauthn", "signing": STANDARD.encode(point.as_bytes()), "rp": support::RP,
        "credential": STANDARD.encode([scalar])}, "roles": ["approve", "control", "recover"]});
    for (name, v) in more.as_object().unwrap() {
        match name.as_str() {
            "authorityOrigins" => controller["key"][name] = v.clone(),
            _ => controller[name] = v.clone(),
        }
    }
    let statement = new_key_statement(signs_for, &controller).unwrap();
    let touch = colophon_core::keys::testing::SyntheticAuthenticator::from_scalar(&[scalar; 32]).unwrap()
        .assertion(&statement, support::RP, support::ORIGIN, flags, false).unwrap();
    let proven = proven_key(signs_for, &controller, &SignatureResult {
        signature: touch.signature,
        assertion: Some((touch.assertion.authenticator_data, touch.assertion.client_data)),
    }).unwrap();
    let line = json!({"keyRequest": 1, "account": library, "controller": controller, "proof": proven["proof"]});
    URL_SAFE_NO_PAD.encode(line.to_string())
}

/// After a move: new keys in place of the one the tool made, two security keys, and a second key
/// that has to agree. The first key goes last, and every step is previewed.
#[test]
fn a_moved_library_gets_new_keys_two_security_keys_and_a_cosigner() {
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let old = made["account"].as_str().unwrap();
    rig.owner_ok(&["--as", &format!("{old}/device"), "write", "notes", "createNotebook", r#"{"id":"one","title":"One"}"#]);
    let preview = rig.owner_ok(&["upgrade", "--from", old]);
    assert!(preview["updateFirst"].as_str().unwrap().contains("every home and app"));
    let moved = rig.owner_ok(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()]);
    let new = moved["into"].as_str().unwrap();
    let (first, device) = (format!("{new}/owner"), format!("{new}/device"));
    let first_ok = |argv: &[&str]| rig.owner_ok(&[&["--as", &first][..], argv].concat());
    let text = |v: &Value, name: &str| v[name].as_str().unwrap_or_else(|| panic!("{v:#}")).to_owned();
    let refused = |root: &Path, argv: &[&str]| match rig.run(root, argv) {
        Err(e) => e.detail().to_owned(),
        Ok(r) => panic!("{argv:?}: {}", r.value),
    };
    let place = first_ok(&["address"]);
    let (address, home) = (text(&place, "address"), text(&place, "home"));

    // a. A key made in another folder joins, and opens the library on its own.
    let asked = rig.agent_ok(&["keys", "request", &address, "--label", "New key"]);
    let request = text(&asked, "request");
    first_ok(&["keys", "add", &request, "--dry-run"]);
    assert_eq!(first_ok(&["keys"])["keys"].as_array().unwrap().len(), 1, "a preview adds nothing");
    first_ok(&["keys", "add", &request, "--check", &text(&asked, "check"), "--yes"]);
    rig.agent_ok(&["sync"]);
    assert!(rig.agent_ok(&["read", "notes"]).to_string().contains("One"));
    let founder = text(&first_ok(&["keys"])["keys"].as_array().unwrap().iter().find(|k| k["thisComputer"] == true).unwrap().clone(), "key");
    // With no security key or passkey left to fall back on, removing a key says so.
    let warned = |argv: &[&str]| {
        rig.diag.borrow_mut().clear();
        rig.agent_ok(argv);
        let said = rig.diag.borrow().join("\n");
        assert!(said.contains("\"New key\" (device key, opens the library)"), "{said}");
        assert!(said.contains("only \"New key\" opens it by itself then"), "{said}");
        said.contains("None of them is a security key")
    };
    assert!(warned(&["keys", "remove", &founder, "--dry-run"]));

    // b. Two security keys. An app registers them; what it hands over is checked and shown here.
    let how = rig.agent_ok(&["keys", "request", &address, "--label", "Blue", "--security-key"]);
    assert_eq!((&how["registered"], how["steps"].as_array().unwrap().len()), (&json!(false), 4));
    let (blue, green) = (security_key_request(new, new, 21, "Blue"), security_key_request(new, new, 22, "Green"));
    // A touch meant for the old library is not one for this one.
    let elsewhere = security_key_request(new, old, 21, "Blue");
    assert!(refused(&rig.agent_root, &["keys", "add", &elsewhere, "--yes"]).contains("isn't signed by the key"));
    rig.agent_ok(&["keys", "add", &blue, "--dry-run"]);
    assert_eq!(rig.agent_ok(&["keys"])["keys"].as_array().unwrap().len(), 2, "a preview adds nothing");
    // One that was only touched could sign no change, and what the preview wouldn't show is not taken.
    let no_pin = security_key_asks(new, new, 21, 0x01, &json!({"label": "Blue"}));
    assert!(refused(&rig.agent_root, &["keys", "add", &no_pin, "--yes"]).contains("without its PIN"));
    // Nor does one get in without its signature.
    let unsigned = {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let mut line: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&blue).unwrap()).unwrap();
        line.as_object_mut().unwrap().remove("proof");
        URL_SAFE_NO_PAD.encode(line.to_string())
    };
    assert!(refused(&rig.agent_root, &["keys", "add", &unsigned, "--yes"]).contains("no proof that the device holds the key"));
    for more in [json!({"label": "Blue", "roles": ["control", "other"]}), json!({"label": "Blue", "holder": "me"})] {
        let line = security_key_asks(new, new, 21, 0x05, &more);
        assert!(refused(&rig.agent_root, &["keys", "add", &line, "--yes"]).contains("nothing else can be asked"));
    }
    assert!(refused(&rig.agent_root, &["keys", "add", &blue, "--unlimited", "--yes"]).contains("nothing else can be asked"));
    let elsewhere = security_key_asks(new, new, 21, 0x05, &json!({"label": "Blue", "authorityOrigins": [support::ORIGIN, format!("https://keys.{}", support::RP)]}));
    rig.diag.borrow_mut().clear();
    rig.agent_ok(&["keys", "add", &elsewhere, "--dry-run"]);
    assert!(rig.diag.borrow().join("\n").contains("https://keys."), "{:?}", rig.diag.borrow());
    for line in [&blue, &green] {
        rig.agent_ok(&["keys", "add", line, "--yes"]);
    }

    // Now the first key goes, signed by the new one. The old folder's device goes on.
    assert!(!warned(&["keys", "remove", &founder, "--yes"]));
    let keys = rig.agent_ok(&["keys"]);
    let mut labels: Vec<_> = keys["keys"].as_array().unwrap().iter()
        .map(|k| (text(k, "label"), text(k, "form"), k["hasSlot"] == true, k["changesKeys"] == true)).collect();
    labels.sort();
    assert_eq!(labels, [("Blue".into(), "webauthn".into(), false, true), ("Green".into(), "webauthn".into(), false, true),
        ("New key".into(), "raw".into(), true, true)]);
    assert!(rig.owner(&["--as", &first, "keys", "remove", "Blue", "--yes"]).is_err(), "the first key signs nothing now");
    rig.owner_ok(&["--as", &device, "write", "notes", "createNotebook", r#"{"id":"two","title":"Two"}"#]);
    assert!(rig.agent_ok(&["read", "notes"]).to_string().contains("Two"));

    // c. A second key that has to agree, in a folder of its own.
    let cosigner = rig.agent_root.with_extension("cosigner");
    let asked = rig.ok(&cosigner, &["keys", "request", &address, "--label", "Cosigner", "--owner"]);
    let request = text(&asked, "request");
    rig.agent_ok(&["keys", "add", &request, "--check", &text(&asked, "check"), "--yes"]);
    rig.ok(&cosigner, &["sync"]);
    assert_eq!(rig.ok(&cosigner, &["keys"])["together"], true);
    let its_device = text(&rig.ok(&cosigner, &["cosign"])["waiting"][0], "cosign");
    let answer = rig.agent_ok(&["cosign", &its_device, "--yes"]);
    rig.ok(&cosigner, &["cosign", &text(&answer, "answer")]);

    let helpers = rig.agent_root.with_extension("helpers");
    let ask = |label: &str| {
        let asked = rig.ok(&helpers.join(label), &["request", "--account", new, "--home", &home,
            "--label", label, "--read", "notes"]);
        text(&rig.agent_ok(&["approve", &text(&asked, "request"), "--yes"]), "cosign")
    };
    let waiting = |root: &Path| rig.ok(root, &["cosign"])["waiting"].as_array().unwrap().len();
    // One waits, is shown, and is approved.
    let change = ask("Yes");
    assert_eq!(waiting(&rig.agent_root), 1);
    assert!(rig.run(&helpers.join("Yes"), &["read", "notes"]).is_err(), "it waits for the other key");
    let shown = rig.ok(&cosigner, &["cosign", &change, "--dry-run"]);
    assert_eq!(shown["shows"]["carries"]["members"][0]["label"], "Yes");
    let answer = rig.ok(&cosigner, &["cosign", &change, "--yes"]);
    assert_eq!(rig.agent_ok(&["cosign", &text(&answer, "answer")])["done"], true);
    assert!(rig.ok(&helpers.join("Yes"), &["read", "notes"]).to_string().contains("Two"));
    // One is called off where it was made, and nowhere else. An answer that comes later completes nothing.
    let change = ask("No");
    let answer = rig.ok(&cosigner, &["cosign", &change, "--yes"]);
    assert!(refused(&cosigner, &["cosign", &change, "--call-off"]).contains("only the one that made it"));
    assert_eq!(waiting(&rig.agent_root), 1);
    rig.agent_ok(&["cosign", &change, "--call-off"]);
    assert_eq!(waiting(&rig.agent_root), 0);
    assert!(refused(&rig.agent_root, &["cosign", &text(&answer, "answer")]).contains("no change made here waits"));
    assert!(rig.run(&helpers.join("No"), &["read", "notes"]).is_err());
    let members = rig.agent_ok(&["members"]).to_string();
    assert!(members.contains("\"Yes\"") && !members.contains("\"No\""), "{members}");
    // A third security key still joins, as this owner's, once both agree.
    let red = security_key_request(new, new, 23, "Red");
    let half = rig.agent_ok(&["keys", "add", &red, "--yes"]);
    let answer = rig.ok(&cosigner, &["cosign", &text(&half, "cosign"), "--yes"]);
    rig.agent_ok(&["cosign", &text(&answer, "answer")]);
    assert_eq!(rig.agent_ok(&["keys"])["keys"].as_array().unwrap().len(), 5);
    for folder in [cosigner, helpers] {
        std::fs::remove_dir_all(folder).unwrap();
    }
}

/// An agent let in to saved items finds an article by its words and reads its text in passages; one that was
/// not can do neither.
#[test]
fn an_agent_searches_and_reads_saved_articles() {
    use colophon_core::v05::records::Level;
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes,reading.saved"]);
    let library = made["account"].as_str().unwrap();
    let device = format!("{library}/device");
    let write = |kind: &str, payload: Value| {
        rig.owner_ok(&["--as", &device, "write", "reading.saved", kind, &payload.to_string()])
    };
    write("capture", json!({"id": "owl", "url": "https://example.com/owl", "title": "A quiet hunter"}));
    write("capture", json!({"id": "link", "url": "https://example.net/tide", "title": "Reading a tide table"}));
    // What an app keeps beside a page: the extraction it shows, and the page's own bytes.
    let metadata = json!({"format": "tawny.article", "version": 1, "item": "owl", "capturedAt": "2026-03-14T12:00:00Z",
        "charset": "utf-8", "requestedURL": "https://example.com/owl", "redirects": [], "images": [],
        "finalURL": "https://example.com/2026/owl",
        "metadata": {"title": "城市里的猫头鹰", "author": "李明", "siteName": "Night Notes", "language": "zh-CN"},
        "body": {"passages": [{"id": "a1", "text": "夜晚的声音"}, {"id": "b2", "text": "猫头鹰在城市公园里安静地捕猎。Près du café."}],
            "sections": [{"id": "a1", "level": 2, "passageRange": [0, 2], "title": "夜晚的声音"}]}});
    {
        let mut env = rig.env(&rig.owner_root);
        let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, library, "device").unwrap();
        let mut s = colophon_cli::host::Session::open(&env, dir).unwrap();
        let fresh = || colophon_cli::host::fresh().unwrap();
        let mut blobs = Vec::new();
        for (bytes, media) in [(b"<html></html>".to_vec(), "text/html"), (metadata.to_string().into_bytes(), "application/json")] {
            let mut writer = match s.engine.begin_blob("reading.saved", media.into(), fresh()).unwrap() {
                colophon_core::model::Outcome::Success { value, .. } => value,
                colophon_core::model::Outcome::Failure { reason, .. } => panic!("{reason}"),
            };
            let chunk = writer.push(&bytes).unwrap();
            s.store_chunks(&[chunk]).unwrap();
            let manifest = writer.finish().unwrap();
            blobs.push(json!(manifest.descriptor));
            let action = s.engine.account().begin_write("reading.saved", "colophon.blobPublish",
                json!({"manifest": manifest, "reference": media, "required": true}), Level::Write, fresh()).unwrap().unwrap();
            s.act(action).unwrap();
        }
        let id = colophon_saved::source_id(&json!({"original": blobs[0], "metadata": blobs[1]})).unwrap();
        let manifest = json!({"id": id, "original": blobs[0], "metadata": blobs[1], "mediaType": "text/html",
            "origin": {"kind": "web"}, "capturedAt": "2026-03-14T12:00:00Z", "extractionVersion": 1, "coverage": "complete"});
        let action = s.engine.account().begin_write("reading.saved", "retainSource",
            json!({"id": id, "item": "owl", "manifest": manifest, "select": true, "expect": null}), Level::Write, fresh()).unwrap().unwrap();
        s.act(action).unwrap();
        s.sync(&mut env).unwrap();
    }
    let join = |key: &str, access: [&str; 2]| {
        let asked = rig.agent_ok(&["--as", key, "request", "--account", library, "--home", made["home"].as_str().unwrap(),
            "--role", "agent", "--label", key, access[0], access[1]]);
        rig.owner_ok(&["approve", asked["request"].as_str().unwrap(), "--yes"]);
    };
    join("reader", ["--write", "reading.saved"]);
    join("other", ["--read", "notes"]);
    let ask = |key: &str, tool: &str, input: Value| rig.agent(&["--as", key, "query", tool, "--input", &input.to_string()]);
    let answer = |tool: &str, input: Value| ask("reader", tool, input).unwrap().value["result"]["value"]["value"].clone();

    let text = answer("reading.saved__text", json!({"item": "owl", "limit": 1}));
    assert_eq!((&text["title"], &text["byline"], &text["site"]), (&json!("A quiet hunter"), &json!("李明"), &json!("Night Notes")));
    assert_eq!(text["address"], "https://example.com/2026/owl");
    assert_eq!(text["passages"], json!([{"id": "a1", "text": "夜晚的声音", "heading": 2}]));
    let rest = answer("reading.saved__text", json!({"item": "owl", "cursor": text["next"]}));
    assert_eq!((&rest["passages"][0]["id"], &rest["next"]), (&json!("b2"), &Value::Null));
    assert_eq!(answer("reading.saved__text", json!({"item": "link"}))["reason"], "noTextSaved");
    assert_eq!(answer("reading.saved__text", json!({"item": "none"}))["outcome"], "notFound");

    let find = |search: &str| answer("reading.saved__items", json!({"query": {"search": search}}));
    for (search, id, place) in [("猫头鹰 CAFE", "owl", "text"), ("night", "owl", "site"), ("tide", "link", "title")] {
        let found = find(search);
        assert_eq!((&found["rows"][0]["id"], &found["total"]), (&json!(id), &json!(1)), "{search}: {found:#}");
        assert!(found["rows"][0]["match"]["in"].as_array().unwrap().contains(&json!(place)), "{found:#}");
    }
    assert_eq!(find("tide")["searched"], json!({"items": 2, "withText": 1, "textNotOnThisDevice": 0, "textUnreadable": 0}));
    assert_eq!(find("arctic")["rows"], json!([]));
    // One match a page: the second page goes on, and both together are every match.
    let first = answer("reading.saved__items", json!({"query": {"search": "example"}, "limit": 1}));
    let second = answer("reading.saved__items", json!({"query": {"search": "example"}, "limit": 1, "cursor": first["next"]}));
    assert_eq!((&second["total"], &second["next"]), (&json!(2), &Value::Null), "{second:#}");
    assert_ne!(first["rows"][0]["id"], second["rows"][0]["id"]);

    for (tool, input) in [("reading.saved__text", json!({"item": "owl"})), ("reading.saved__items", json!({"query": {"search": "owl"}}))] {
        assert_eq!(ask("other", tool, input).unwrap_err().reason(), "outOfScope");
    }
}

/// A record's size for its text is its writer's word. A page of a search counts what it reads, so records that say
/// one byte and point at a large copy end it as soon as as many bytes were read, and the next page goes on.
#[test]
fn a_page_of_a_search_counts_the_text_it_reads() {
    use colophon_core::v05::records::Level;
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "reading.saved"]);
    let library = made["account"].as_str().unwrap();
    let env = rig.env(&rig.owner_root);
    let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, library, "device").unwrap();
    let mut s = colophon_cli::host::Session::open(&env, dir).unwrap();
    let fresh = || colophon_cli::host::fresh().unwrap();
    let filler = "tide ".repeat(1_200_000);
    let article = json!({"format": "tawny.article", "version": 1, "finalURL": "https://example.com/a", "metadata": {"title": "Tides"},
        "body": {"passages": [{"id": "p", "text": filler}]}}).to_string();
    let mut act = |kind: &str, payload: Value| {
        let action = s.engine.account().begin_write("reading.saved", kind, payload, Level::Write, fresh()).unwrap().unwrap();
        s.act(action).unwrap();
    };
    let items = 6;
    for i in 0..items {
        act("capture", json!({"id": format!("i{i}"), "url": format!("https://example.com/{i}"), "title": "An article"}));
    }
    let colophon_core::model::Outcome::Success { value: mut writer, .. } =
        s.engine.begin_blob("reading.saved", "application/json".into(), fresh()).unwrap() else { panic!("no blob") };
    for part in article.as_bytes().chunks(colophon_core::blobs::CHUNK_BYTES) {
        let chunk = writer.push(part).unwrap();
        s.store_chunks(&[chunk]).unwrap();
    }
    let blob = writer.finish().unwrap();
    let mut act = |kind: &str, payload: Value| {
        let action = s.engine.account().begin_write("reading.saved", kind, payload, Level::Write, fresh()).unwrap().unwrap();
        s.act(action).unwrap();
    };
    act("colophon.blobPublish", json!({"manifest": blob, "reference": "text", "required": true}));
    let mut said = json!(blob.descriptor);
    said["size"] = json!(1);
    for i in 0..items {
        let mut original = said.clone();
        original["digest"] = json!(format!("{i:064x}"));
        let id = colophon_saved::source_id(&json!({"original": original, "metadata": said})).unwrap();
        let manifest = json!({"id": id, "original": original, "metadata": said, "mediaType": "text/html", "origin": {"kind": "web"},
            "capturedAt": "2026-03-14T12:00:00Z", "extractionVersion": 1, "coverage": "complete"});
        act("retainSource", json!({"id": id, "item": format!("i{i}"), "manifest": manifest, "select": true, "expect": null}));
    }
    let page = |cursor: &Value| {
        let mut args = json!({"query": {"search": "tide"}});
        if !cursor.is_null() {
            args["cursor"] = cursor.clone();
        }
        match colophon_saved::host::answer(&s.engine, "items", &args).unwrap() {
            colophon_core::model::Outcome::Success { value, .. } => value["value"].clone(),
            colophon_core::model::Outcome::Failure { detail, .. } => panic!("{detail:?}"),
        }
    };
    let first = page(&Value::Null);
    // 6 MB each, and 16 MiB a page.
    assert_eq!(first["searched"], json!({"items": 3, "withText": 3, "textNotOnThisDevice": 0, "textUnreadable": 0}));
    let second = page(&first["next"]);
    assert_eq!((&second["total"], &second["next"]), (&json!(items), &Value::Null), "{}", second["searched"]);
}
