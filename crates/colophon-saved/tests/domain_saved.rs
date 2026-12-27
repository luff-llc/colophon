#![allow(clippy::unwrap_used)]
use colophon_core::{
    domain::{DomainModule, Reducer},
    model::OperationView,
};
use colophon_saved::{import::*, source_id, ReadingSaved, SavedState};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
fn blob(n: u8, media: &str) -> Value {
    json!({"digest":format!("{n:064x}"),"size":128,"mediaType":media})
}
fn manifest(n: u8, browser: bool) -> Value {
    let mut m = json!({"id":"pending","metadata":blob(n,"application/json"),"mediaType":"text/plain","origin":{"kind":if browser{"browserExtraction"}else{"file"}},"capturedAt":"2026-11-06T00:00:00Z","extractionVersion":1,"coverage":"complete"});
    if !browser {
        m["original"] = blob(n + 1, "text/plain");
    }
    m["id"] = json!(source_id(&m).unwrap());
    m
}
fn annotation(id: &str, parents: Value, action: &str, s: &Value) -> Value {
    json!({"id":id,"thread":"thread","item":"item","source":s["id"],"parents":parents,"action":action,"anchor":{"kind":"text","passageID":"p","startUTF16":0,"lengthUTF16":4,"quote":"text"},"text":format!("note {id}")})
}
fn op(n: usize, kind: &str, payload: Value) -> OperationView {
    OperationView {
        id: format!("op{n}"),
        kind: kind.into(),
        author: "owner".into(),
        author_label: "Owner".into(),
        origin: "person".into(),
        clock: n as u64,
        authority: None,
        created: "2026-11-06T00:00:00Z".into(),
        payload,
    }
}
fn q(s: &SavedState, name: &str, args: Value) -> Value {
    ReadingSaved.query(s, name, &args).unwrap()["value"].clone()
}
fn add(s: &mut SavedState, n: usize, kind: &str, p: Value) {
    ReadingSaved.apply(s, &op(n, kind, p));
}
fn populated() -> (SavedState, Value) {
    let mut s = SavedState::default();
    let m = manifest(1, false);
    add(
        &mut s,
        1,
        "capture",
        json!({"id":"item","title":"Document","extensions":{"x":1},"origin":"spoof"}),
    );
    add(
        &mut s,
        2,
        "retainSource",
        json!({"id":m["id"],"item":"item","manifest":m,"select":true,"expect":null}),
    );
    (s, m)
}

#[test]
fn item_connections_resolve_after_capture_and_keep_full_revisions() {
    let mut s = SavedState::default();
    let mut connection = json!({
        "id":"edge-1", "connection":"edge", "parents":[],
        "source":{"kind":"item","item":"note"},
        "target":{"kind":"item","item":"article"},
        "relation":"related", "reason":"Follow up", "retracted":false,
        "toolspersonLink":{"type":"response-to","note":"Follow up"}
    });
    add(&mut s, 1, "reviseConnection", connection.clone());
    assert_eq!(q(&s, "connections", json!({}))["total"], 0);
    add(&mut s, 2, "capture", json!({"id":"note","title":"Draft"}));
    assert_eq!(q(&s, "connections", json!({}))["total"], 0);
    add(
        &mut s,
        3,
        "capture",
        json!({"id":"article","url":"https://example.org/story"}),
    );
    let edge = q(&s, "connection", json!({"id":"edge"}));
    assert_eq!(edge["current"]["source"], connection["source"]);
    assert_eq!(
        edge["current"]["extensions"]["toolspersonLink"],
        connection["toolspersonLink"]
    );
    assert_eq!(q(&s, "connections", json!({"item":"article"}))["total"], 1);

    connection["id"] = json!("edge-2");
    connection["parents"] = json!(["edge-1"]);
    connection["retracted"] = json!(true);
    add(&mut s, 4, "reviseConnection", connection.clone());
    assert_eq!(q(&s, "connections", json!({"item":"note"}))["total"], 0);
    assert_eq!(
        q(&s, "connection", json!({"id":"edge","revision":"op1"}))["current"]["reason"],
        "Follow up"
    );

    connection["id"] = json!("edge-3");
    connection["parents"] = json!(["edge-2"]);
    connection["target"] = json!({"kind":"item","item":"note"});
    connection["source"] = json!({"kind":"item","item":"article"});
    add(&mut s, 5, "reviseConnection", connection.clone());
    connection["target"] = json!({"kind":"item","item":"note","annotation":"a"});
    add(&mut s, 6, "reviseConnection", connection);
    let projection = ReadingSaved.query(&s, "read", &json!({})).unwrap();
    assert_eq!(projection["pendingCount"], 0);
    assert_eq!(
        projection["diagnostics"],
        json!([
            {"operation":"op5","reason":"immutableEndpoints"},
            {"operation":"op6","reason":"invalidPayload"}
        ])
    );
}

#[test]
fn saved_connection_history_survives_the_new_write_checks() {
    let manifest = manifest(1, false);
    let item = json!({"kind":"item","item":"item"});
    let other = json!({"kind":"item","item":"other"});
    let evidence = json!({"item":"item","source":manifest["id"]});
    let ambiguous = json!({"kind":"item","item":"item","source":manifest["id"]});
    let connection = |id: &str, source: &Value, target: &Value| {
        json!({
            "id":id, "connection":id, "parents":[], "source":source, "target":target,
            "relation":"related", "reason":"Context", "retracted":false
        })
    };
    let mut concurrent = op(7, "reviseConnection", connection("concurrent", &item, &other));
    concurrent.clock = 6;
    concurrent.author = "other-device".into();
    let mut history = vec![
        op(1, "capture", json!({"id":"item","title":"Document"})),
        op(2, "retainSource", json!({"id":manifest["id"],"item":"item","manifest":manifest})),
        op(3, "capture", json!({"id":"other","title":"Other"})),
        op(4, "reviseConnection", connection("ambiguous", &ambiguous, &other)),
        op(5, "reviseConnection", connection("same-item", &item, &evidence)),
        op(6, "delete", json!({"id":"item","expectActivity":"op2"})),
        concurrent,
        op(8, "reviseConnection", connection("after-delete", &other, &item)),
        op(9, "reviseConnection", connection("after-delete-evidence", &evidence, &other)),
    ];
    let mut retraction = connection("retraction", &item, &evidence);
    retraction["connection"] = json!("same-item");
    retraction["parents"] = json!(["same-item"]);
    retraction["retracted"] = json!(true);
    history.push(op(10, "reviseConnection", retraction));
    let projection = ReadingSaved.fold(&history);
    assert_eq!(projection["pendingCount"], 0);
    assert_eq!(projection["diagnostics"], json!([]));
    assert_eq!(projection["connections"].as_object().unwrap().len(), 5);
    assert_eq!(
        projection["connections"]["ambiguous"]["nodes"]["ambiguous"]["source"],
        json!({"item":"item","source":manifest["id"],"extensions":{"kind":"item"}})
    );
    assert_eq!(projection["connections"]["same-item"]["nodes"]["retraction"]["retracted"], true);
    assert!(projection["items"].as_array().unwrap().iter().any(|item| item["deleted"] == true));
    history.swap(5, 6);
    assert_eq!(ReadingSaved.fold(&history), projection, "a concurrent delete and connection commute");
}

#[test]
fn independent_heads_conflicts_tombstones_and_extensions() {
    let (mut s, m) = populated();
    add(
        &mut s,
        3,
        "setState",
        json!({"id":"item","consumption":"inProgress","expect":"op1"}),
    );
    add(
        &mut s,
        4,
        "editMetadata",
        json!({"id":"item","title":"New","expect":"op1","tags":[" b ","a","a",""]}),
    );
    add(
        &mut s,
        5,
        "position",
        json!({"item":"item","source":m["id"],"position":{"kind":"passage","id":"p","offsetUTF16":30},"expect":null}),
    );
    add(
        &mut s,
        6,
        "position",
        json!({"item":"item","source":m["id"],"position":{"kind":"passage","id":"p","offsetUTF16":1},"expect":"op5"}),
    );
    add(
        &mut s,
        7,
        "setState",
        json!({"id":"item","retention":"released","expect":"op1","extra":4}),
    );
    let item = q(&s, "item", json!({"id":"item"}));
    assert_eq!(
        item["heads"],
        json!({"state":"op3","metadata":"op4","source":"op2","position":"op6","activity":"op6"})
    );
    assert_eq!(item["extensions"]["extensions"]["x"], 1);
    assert_eq!(item["item"]["origin"], "person");
    assert_eq!(item["item"]["tags"], json!(["a", "b"]));
    assert_eq!(
        q(&s, "position", json!({"item":"item"}))["position"]["offsetUTF16"],
        1
    );
    add(
        &mut s,
        8,
        "delete",
        json!({"id":"item","expectActivity":"op4"}),
    );
    assert!(q(&s, "item", json!({"id":"item"}))["outcome"].is_null());
    add(
        &mut s,
        9,
        "delete",
        json!({"id":"item","expectActivity":"op6"}),
    );
    add(
        &mut s,
        10,
        "editMetadata",
        json!({"id":"item","title":"Late"}),
    );
    add(
        &mut s,
        11,
        "capture",
        json!({"id":"item","title":"No resurrection"}),
    );
    assert_eq!(q(&s, "item", json!({"id":"item"}))["outcome"], "deleted");
    assert_eq!(
        q(&s, "item", json!({"id":"item","includeDeleted":true}))["item"]["title"],
        "New"
    );
    assert_eq!(q(&s, "conflicts", json!({"object":"item"}))["total"], 4);
    // A bring-in's preview counts without building the read view: the same number.
    let listed = colophon_core::domain::conflicts_in(&ReadingSaved.query(&s, "read", &json!({})).unwrap());
    assert_eq!(colophon_core::domain::ModuleState::conflict_count(&s), listed);
    assert!(listed >= 4);
    assert_eq!(q(&s, "items", json!({}))["total"], 0);
    assert_eq!(q(&s, "readingCounts", json!({}))["deleted"], 1);
}
#[test]
fn graph_branches_resolution_terminal_delete_and_missing_parents() {
    let (mut s, m) = populated();
    add(
        &mut s,
        3,
        "reviseAnnotation",
        annotation("a", json!([]), "create", &m),
    );
    add(
        &mut s,
        4,
        "reviseAnnotation",
        annotation("b", json!(["a"]), "edit", &m),
    );
    add(
        &mut s,
        5,
        "reviseAnnotation",
        annotation("c", json!(["a"]), "edit", &m),
    );
    assert_eq!(
        q(&s, "annotation", json!({"thread":"thread"}))["headCount"],
        2
    );
    assert!(q(&s, "annotation", json!({"thread":"thread"}))["current"].is_null());
    add(
        &mut s,
        6,
        "reviseAnnotation",
        annotation("stale", json!(["b"]), "resolve", &m),
    );
    assert_eq!(
        q(&s, "annotation", json!({"thread":"thread"}))["headCount"],
        2
    );
    add(
        &mut s,
        7,
        "reviseAnnotation",
        annotation("d", json!(["b", "c"]), "resolve", &m),
    );
    add(
        &mut s,
        8,
        "tagAnnotations",
        json!({"id":"tag","threads":["thread"],"tag":"insight","included":true,"expect":null}),
    );
    assert_eq!(q(&s, "annotations", json!({"tag":"insight"}))["total"], 1);
    add(
        &mut s,
        9,
        "reviseAnnotation",
        annotation("e", json!(["d"]), "delete", &m),
    );
    add(
        &mut s,
        10,
        "reviseAnnotation",
        annotation("f", json!(["d"]), "edit", &m),
    );
    assert_eq!(
        q(&s, "annotation", json!({"thread":"thread"}))["deleted"],
        true
    );
    assert_eq!(
        q(&s, "annotationHistory", json!({"thread":"thread"}))["total"],
        5
    );
    let (mut pending, m) = populated();
    add(
        &mut pending,
        3,
        "reviseAnnotation",
        annotation("child", json!(["parent"]), "edit", &m),
    );
    assert_eq!(
        q(&pending, "conflicts", json!({"object":"item"}))["rows"][0]["reason"],
        "missingParents"
    );
    add(
        &mut pending,
        4,
        "reviseAnnotation",
        annotation("parent", json!([]), "create", &m),
    );
    assert_eq!(
        q(&pending, "annotationHistory", json!({"thread":"thread"}))["total"],
        2
    );
}
#[test]
fn atomic_invalid_commands_sources_and_browser_checkpoints() {
    let (mut s, m) = populated();
    let before = q(&s, "item", json!({"id":"item"}));
    let b = manifest(3, true);
    add(
        &mut s,
        3,
        "captureReading",
        json!({"id":"bad","item":"item","source":b,"position":{"kind":"page","index":1},"notes":[],"expect":"op2"}),
    );
    assert_eq!(q(&s, "item", json!({"id":"item"})), before);
    assert_eq!(
        q(&s, "sources", json!({"item":"item","kind":"versions"}))["total"],
        1
    );
    add(
        &mut s,
        4,
        "captureReading",
        json!({"id":"checkpoint","item":"item","source":b,"position":{"kind":"passage","id":"p","offsetUTF16":0},"notes":[{"id":"seed","anchor":{"kind":"item"},"text":"hello"}],"expect":"op2"}),
    );
    add(
        &mut s,
        5,
        "selectSource",
        json!({"item":"item","source":m["id"],"expect":"op4"}),
    );
    add(
        &mut s,
        6,
        "selectReadingCheckpoint",
        json!({"item":"item","checkpoint":"checkpoint","expect":"op5"}),
    );
    assert_eq!(q(&s, "position", json!({"item":"item"}))["source"], b["id"]);
    let mut changed = m.clone();
    changed["coverage"] = json!("changed");
    add(
        &mut s,
        7,
        "retainSource",
        json!({"id":m["id"],"item":"item","manifest":changed}),
    );
    assert_eq!(q(&s, "invalid", json!({}))["total"], 2);
}
#[test]
fn feeds_review_answers_connections_views_and_subscriptions() {
    let (mut s, m) = populated();
    add(
        &mut s,
        3,
        "reviseAnnotation",
        annotation("a", json!([]), "create", &m),
    );
    add(
        &mut s,
        4,
        "followFeed",
        json!({"id":"feed","url":"https://example.org/feed","title":"Feed","folders":[["News"]],"expect":null}),
    );
    let entry = json!({"id":"entry","title":"Entry","author":"Writer","summary":"Summary","publisherIdentity":"publisher"});
    add(
        &mut s,
        5,
        "refreshFeed",
        json!({"id":"feed","response":blob(10,"application/xml"),"entries":[entry],"expect":"op4"}),
    );
    add(
        &mut s,
        6,
        "organizeFeed",
        json!({"id":"feed","folders":[],"expect":"op5"}),
    );
    add(
        &mut s,
        7,
        "unfollowFeed",
        json!({"id":"feed","expect":"op6"}),
    );
    add(
        &mut s,
        8,
        "followFeed",
        json!({"id":"feed","url":"https://example.org/feed","title":"Feed","folders":[],"expect":"op7"}),
    );
    assert_eq!(q(&s, "feedEntries", json!({"feed":"feed"}))["total"], 1);
    add(
        &mut s,
        9,
        "reviseView",
        json!({"id":"v1","view":"view","parents":[],"name":"Unread","query":{"consumption":"notStarted"},"deleted":false}),
    );
    for (n, action) in [
        (10, "enable"),
        (11, "revisited"),
        (12, "undo"),
        (13, "exclude"),
        (14, "include"),
        (15, "disable"),
    ] {
        let mut p = json!({"id":format!("r{n}"),"action":action});
        if !["enable", "disable"].contains(&action) {
            p["thread"] = json!("thread");
        }
        if action == "revisited" {
            p["annotation"] = json!("a");
        }
        if action == "undo" {
            p["undoing"] = json!("r11");
        }
        add(&mut s, n, "changeReview", p);
    }
    assert_eq!(q(&s, "reviewQueue", json!({}))["enabled"], false);
    assert_eq!(q(&s, "reviewHistory", json!({}))["total"], 6);
    let evidence = json!({"source":m["id"],"annotation":"a","anchor":{"kind":"unresolved","quote":"text","location":"source","reason":"historical"}});
    add(
        &mut s,
        16,
        "keepAnswer",
        json!({"id":"answer","question":"Why?","claims":[{"text":"Because","citations":[evidence]}],"evidence":[evidence],"engine":"test","runtime":"test","promptRevision":"1"}),
    );
    add(
        &mut s,
        17,
        "setAnswerVisibility",
        json!({"id":"hide","answer":"answer","parents":[],"hidden":true}),
    );
    add(
        &mut s,
        18,
        "setAnswerVisibility",
        json!({"id":"reveal","answer":"answer","parents":["hide"],"hidden":false}),
    );
    assert_eq!(q(&s, "answers", json!({}))["total"], 1);
    let endpoint = json!({"item":"item","source":m["id"],"annotation":"a"});
    add(
        &mut s,
        19,
        "reviseConnection",
        json!({"id":"c1","connection":"c","parents":[],"source":endpoint,"target":{"item":"item","source":m["id"]},"relation":"related","reason":"Context","retracted":false}),
    );
    assert_eq!(q(&s, "connections", json!({}))["total"], 1);
    add(
        &mut s,
        20,
        "setMagazineSubscription",
        json!({"id":"sub1","publication":"wired","status":"active","plan":"digital","expect":null}),
    );
    add(
        &mut s,
        21,
        "setMagazineSubscription",
        json!({"id":"sub2","publication":"wired","status":"expired","plan":"digital","expect":null}),
    );
    assert_eq!(
        q(&s, "subscriptions", json!({}))["rows"][0]["alternativeCount"],
        1
    );
    assert_eq!(q(&s, "invalid", json!({}))["total"], 0);
}
#[test]
fn queue_replaces_at_its_revision_and_keeps_a_stale_order_aside() {
    let mut s = SavedState::default();
    assert_eq!(
        q(&s, "queue", json!({})),
        json!({"revision":null,"items":[]})
    );
    add(
        &mut s,
        1,
        "capture",
        json!({"id":"a","title":"One","url":"https://example.org/a"}),
    );
    add(&mut s, 2, "capture", json!({"id":"b","title":"Two"}));
    add(
        &mut s,
        3,
        "setQueue",
        json!({"items":["b","unknown","a"],"expect":null}),
    );
    let listed = json!([
        {"id":"b","title":"Two","url":null},
        {"id":"a","title":"One","url":"https://example.org/a"}
    ]);
    assert_eq!(
        q(&s, "queue", json!({})),
        json!({"revision":"op3","items":listed})
    );

    add(&mut s, 4, "setQueue", json!({"items":["a"],"expect":null}));
    assert_eq!(q(&s, "queue", json!({}))["revision"], "op3");
    let aside = q(&s, "conflicts", json!({"object":"queue"}));
    assert_eq!(aside["rows"][0]["operation"], "op4");
    assert_eq!(aside["rows"][0]["candidate"]["items"], json!(["a"]));

    add(
        &mut s,
        5,
        "delete",
        json!({"id":"b","expectActivity":"op2"}),
    );
    assert_eq!(q(&s, "queue", json!({}))["items"], json!([listed[1]]));
    let mut agent = op(6, "setQueue", json!({"items":[],"expect":"op3"}));
    agent.origin = "ai".into();
    ReadingSaved.apply(&mut s, &agent);
    assert_eq!(
        q(&s, "queue", json!({})),
        json!({"revision":"op6","items":[]})
    );

    add(
        &mut s,
        7,
        "setQueue",
        json!({"items":["a","a"],"expect":"op6"}),
    );
    add(&mut s, 8, "setQueue", json!({"items":["a"]}));
    let many: Vec<_> = (0..201).map(|n| format!("i{n}")).collect();
    add(&mut s, 9, "setQueue", json!({"items":many,"expect":"op6"}));
    assert_eq!(q(&s, "invalid", json!({}))["total"], 3);
    assert_eq!(q(&s, "queue", json!({}))["revision"], "op6");
}
/// Devices that were offline each send an order made from one that is gone. The newest twenty are kept, and the next
/// order answers those it names.
#[test]
fn stale_orders_are_bounded_and_answered_by_name() {
    let mut s = SavedState::default();
    add(&mut s, 1, "capture", json!({"id":"a","title":"One"}));
    // A conflict of something else stays where it is, whatever happens to the queue's.
    add(&mut s, 2, "capture", json!({"id":"a","title":"Another"}));
    let other = q(&s, "conflicts", json!({"object":"a"}))["rows"].clone();
    assert_eq!(other.as_array().unwrap().len(), 1);
    add(&mut s, 3, "setQueue", json!({"items":["a"],"expect":null,"note":"kept"}));
    for n in 4..34 {
        add(&mut s, n, "setQueue", json!({"items":[format!("i{n}")],"expect":null}));
    }
    let aside = |s: &SavedState| -> Vec<String> {
        let page = q(s, "conflicts", json!({"object":"queue","limit":100}));
        page["rows"].as_array().unwrap().iter().map(|r| r["operation"].as_str().unwrap().to_owned()).collect()
    };
    let mut kept = aside(&s);
    kept.sort();
    let mut newest: Vec<_> = (14..34).map(|n| format!("op{n}")).collect();
    newest.sort();
    assert_eq!(kept, newest);
    assert_eq!(q(&s, "queue", json!({}))["revision"], "op3");

    // An order that is itself stale answers nothing.
    add(&mut s, 34, "setQueue", json!({"items":[],"expect":null,"resolves":["op20"]}));
    assert!(aside(&s).contains(&"op20".to_owned()));
    add(&mut s, 35, "setQueue", json!({"items":["i20","a"],"expect":"op3","resolves":["op20","op21","gone"]}));
    let left = aside(&s);
    assert_eq!(left.len(), 18);
    assert!(!left.contains(&"op20".to_owned()) && !left.contains(&"op21".to_owned()) && left.contains(&"op34".to_owned()));
    assert_eq!(q(&s, "conflicts", json!({"object":"a"}))["rows"], other);
    // Nothing of the order before stays beside the new one.
    let queue = ReadingSaved.query(&s, "read", &json!({})).unwrap()["queue"].clone();
    assert_eq!((&queue["revision"], &queue["items"]), (&json!("op35"), &json!(["i20","a"])));
    assert!(queue.get("extensions").is_none() && queue.get("resolves").is_none(), "{queue}");
    // It survives a restore: the index of conflicts still names the right ones.
    let stored = serde_json::to_string(&s).unwrap();
    let restored: SavedState = serde_json::from_str(&stored).unwrap();
    assert_eq!(aside(&restored), left);

    add(&mut s, 36, "setQueue", json!({"items":[],"expect":"op35","resolves":["op22","op22"]}));
    let many: Vec<_> = (0..21).map(|n| format!("op{n}")).collect();
    add(&mut s, 37, "setQueue", json!({"items":[],"expect":"op35","resolves":many}));
    add(&mut s, 38, "setQueue", json!({"items":["i".repeat(1025)],"expect":"op35"}));
    assert_eq!(q(&s, "invalid", json!({}))["total"], 3);
    assert_eq!(q(&s, "queue", json!({}))["revision"], "op35");

    // What an agent suggested says nothing of the orders set aside, and takes none away.
    let mut agent = op(39, "setQueue", json!({"items":[],"expect":"op35","resolves":["op22"]}));
    agent.origin = "ai".into();
    ReadingSaved.apply(&mut s, &agent);
    assert_eq!(q(&s, "queue", json!({}))["revision"], "op39");
    assert!(aside(&s).contains(&"op22".to_owned()));
    // Nor does a server, whose records look like a person's; the same from a device does.
    use colophon_core::{domain::{AuthorContext, ModuleState}, model::MemberKind};
    for (n, kind, stays) in [(40, MemberKind::Server, true), (41, MemberKind::Device, false)] {
        let by = AuthorContext { kind, library: String::new(), grant: None };
        let order = op(n, "setQueue", json!({"items":[],"expect":format!("op{}", n - 1),"resolves":["op22"]}));
        ModuleState::apply(&mut s, &order, &by, false);
        assert_eq!(q(&s, "queue", json!({}))["revision"], format!("op{n}"));
        assert_eq!(aside(&s).contains(&"op22".to_owned()), stays);
    }
}
#[test]
fn an_agent_suggests_a_queue_and_never_replaces_it() {
    use colophon_core::domain::AgentPolicy;
    assert_eq!(ReadingSaved.agent_policy("setQueue"), AgentPolicy::ProposeOnly);
    assert_eq!(ReadingSaved.read_since("setQueue"), colophon_core::v05::readers::QUEUES);
    for spec in ReadingSaved.operations().iter().filter(|spec| spec.name != "setQueue") {
        assert_eq!(ReadingSaved.read_since(&spec.name), 0, "{}", spec.name);
    }
}
#[test]
fn a_projection_stored_before_the_queue_loads_or_is_folded_again() {
    let (s, _) = populated();
    let mut stored = serde_json::to_value(&s).unwrap();
    stored.as_object_mut().unwrap().remove("queue");
    let restored = ReadingSaved.restore_state(&stored.to_string()).unwrap();
    let queue = restored.query("queue", &json!({})).unwrap();
    assert_eq!(queue["value"], json!({"revision":null,"items":[]}));
    // A kind still unknown changes nothing; one the older build passed over needs a fold from the records.
    stored["unsupported"] = json!(["future.graph"]);
    assert!(ReadingSaved.restore_state(&stored.to_string()).is_ok());
    stored["unsupported"] = json!(["setQueue"]);
    assert!(ReadingSaved.restore_state(&stored.to_string()).is_err());
}
#[test]
fn source_only_attach_images_and_unknown_fields() {
    let mut s = SavedState::default();
    add(
        &mut s,
        1,
        "capture",
        json!({"id":"item","title":"Imported"}),
    );
    let raw = blob(20, "application/json");
    let value = json!({"version":1,"provenance":{"version":1,"documentID":"doc","sourceRecordDigest":"a".repeat(64),"rawExport":raw,"importedAt":"2026-11-06T00:00:00Z"},"values":{"title":"Imported","author":"Writer","summary":"","sourceName":"Reader","tags":[],"suppliedFraction":0.5}});
    add(
        &mut s,
        2,
        "retainSourceMetadata",
        json!({"id":"metadata","item":"item","kind":"readerMetadata","value":value,"raw":raw}),
    );
    assert_eq!(q(&s, "item", json!({"id":"item"}))["metadataOnly"], true);
    let mut m = manifest(21, false);
    m["origin"] = json!({"kind":"reader","documentID":"doc","sourceRecordDigest":"a".repeat(64),"rawDigest":raw["digest"]});
    add(
        &mut s,
        3,
        "attachOriginal",
        json!({"item":"item","metadata":"metadata","manifest":m,"expect":"op2","expectActivity":"op2"}),
    );
    let mut asset = json!({"candidate":{"id":"image","itemID":"item","source":m["id"],"index":0,"sourceURL":"https://example.org/image.png","alt":"image"},"blob":blob(22,"image/png"),"mime":"image/png","width":100,"height":100,"observedURLs":["https://example.org/image.png"],"capturedAt":"2026-11-06T00:00:00Z"});
    asset["candidate"]["id"] =
        json!(colophon_saved::image_candidate_id(&asset["candidate"]).unwrap());
    let candidate_id = asset["candidate"]["id"].clone();
    add(
        &mut s,
        4,
        "retainImages",
        json!({"item":"item","source":m["id"],"assets":[asset],"coverage":{"results":[{"candidate":candidate_id,"outcome":"retained"}]},"expect":"op3"}),
    );
    assert_eq!(
        q(&s, "sources", json!({"item":"item","kind":"images"}))["total"],
        1
    );
    assert_eq!(q(&s, "invalid", json!({}))["total"], 0);
}
#[test]
fn query_paging_binding_bounds_and_tool_specs() {
    let mut s = SavedState::default();
    for n in 1..=120 {
        add(
            &mut s,
            n,
            "capture",
            json!({"id":format!("item{n:03}"),"title":"Same"}),
        );
    }
    let first = q(&s, "items", json!({"limit":50,"query":{"sort":"title"}}));
    assert_eq!(first["rows"].as_array().unwrap().len(), 50);
    assert_eq!(first["total"], 120);
    let second = q(
        &s,
        "items",
        json!({"cursor":first["next"],"query":{"sort":"title"},"limit":50}),
    );
    assert_eq!(second["rows"][0]["id"], "item051");
    assert_eq!(
        q(
            &s,
            "items",
            json!({"cursor":first["next"],"query":{"sort":"added"}})
        )["outcome"],
        "staleCursor"
    );
    add(&mut s, 121, "future.graph", json!({"id":"future"}));
    assert_eq!(
        q(
            &s,
            "items",
            json!({"cursor":first["next"],"query":{"sort":"title"}})
        )["outcome"],
        "staleCursor"
    );
    assert!(ReadingSaved
        .query(&s, "items", &json!({"limit":101}))
        .is_err());
    assert!(ReadingSaved
        .query(&s, "items", &json!({"query":{"unknown":true}}))
        .is_err());
    assert_eq!(ReadingSaved.operations().len(), 25);
    let names: Vec<_> = ReadingSaved
        .operations()
        .into_iter()
        .chain(ReadingSaved.queries())
        .map(|s| s.name)
        .collect();
    assert_eq!(names.len(), names.iter().collect::<BTreeSet<_>>().len());
}
#[test]
fn fixed_seed_replay_and_serialized_prefixes() {
    let mut seed = 0x3141592653589793u64;
    let mut operations = vec![];
    for n in 1..=180 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let id = format!("item{}", seed % 9);
        let (kind, p) = match seed % 6 {
            0 => ("capture", json!({"id":id,"title":"Item"})),
            1 => (
                "editMetadata",
                json!({"id":id,"title":format!("Title{n}"),"extensions":{"kept":n}}),
            ),
            2 => (
                "setState",
                json!({"id":id,"consumption":"completed","expect":"stale"}),
            ),
            3 => ("delete", json!({"id":id,"expectActivity":"stale"})),
            4 => ("capture", json!({"id":id,"title":7})),
            _ => ("future", json!({})),
        };
        operations.push(op(n, kind, p));
    }
    for _ in 0..8 {
        for i in (1..operations.len()).rev() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            operations.swap(i, seed as usize % (i + 1));
        }
        // The engine sorts deliveries; reducers receive that admitted prefix.
        let mut admitted: Vec<OperationView> = vec![];
        for chunk in operations.chunks(19) {
            admitted.extend_from_slice(chunk);
            admitted.sort_by(|a, b| (a.clock, &a.author, &a.id).cmp(&(b.clock, &b.author, &b.id)));
            let mut state = SavedState::default();
            for o in &admitted {
                ReadingSaved.apply(&mut state, o);
            }
            assert_eq!(
                ReadingSaved.query(&state, "read", &json!({})).unwrap(),
                ReadingSaved.fold(&admitted)
            );
            let restored: SavedState =
                serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
            assert_eq!(
                q(&state, "items", json!({})),
                q(&restored, "items", json!({}))
            );
        }
    }
}
fn legacy(kind: &str) -> VerifiedLegacyOperation {
    VerifiedLegacyOperation {
        source_library: "source".into(),
        author_id: "old-writer".into(),
        author_label: "Historical writer".into(),
        operation_id: "legacy-op".into(),
        signed_body_digest: "a".repeat(64),
        kind: kind.into(),
        version: 1,
        payload: json!({}),
        admitted_order: 1,
        outcome: LegacyOutcome::Effective,
    }
}
#[test]
fn every_legacy_kind_retains_malformed_rejected_and_conflicting_history() {
    assert_eq!(LEGACY_KINDS.len(), 36);
    for kind in LEGACY_KINDS {
        let mut op = legacy(kind);
        op.payload = json!({"unknown":{"must":"survive"}});
        let result = translate(&op, &ImportContext::default());
        assert!(result.commands.is_empty(), "{kind}");
        assert_eq!(result.evidence[0].source.payload, op.payload);
        for disposition in [
            LegacyOutcome::Conflict,
            LegacyOutcome::Rejected,
            LegacyOutcome::Invalid,
            LegacyOutcome::Unresolved,
            LegacyOutcome::Historical,
        ] {
            op.outcome = disposition;
            let result = translate(&op, &ImportContext::default());
            assert!(result.commands.is_empty());
            assert_eq!(result.evidence.len(), 1);
        }
    }
    for kind in [
        "legacy.capture",
        "source.native/nativeSource.preserve",
        "future.unknown",
    ] {
        let op = legacy(kind);
        let result = translate(&op, &ImportContext::default());
        assert_eq!(result.evidence[0].disposition, "unresolved");
        assert!(result.commands.is_empty());
    }
}
#[test]
fn import_effects_head_rebase_and_no_presence_or_enablement() {
    let mut op = legacy("capture.link");
    op.payload = json!({"item":"old","url":"https://example.org/a","title":"Imported","author":"Writer","tags":["one"],"added":42,"unknown":true});
    let c = ImportContext {
        identities: BTreeMap::from([("item/old".into(), "new".into())]),
        ..Default::default()
    };
    let r = translate(&op, &c);
    assert_eq!(r.commands.len(), 2);
    assert!(r.publication_barrier);
    assert_eq!(r.commands[0].payload["id"], "new");
    assert_eq!(r.commands[1].payload["creator"], "Writer");
    assert_eq!(r.commands[1].expect_from_child, Some(0));
    assert_eq!(
        resolve_payload(&r.commands[1], &["signed-output".into()]).unwrap()["expect"],
        "signed-output"
    );
    assert!(resolve_payload(&r.commands[1], &[]).is_err());
    assert_eq!(r.evidence[0].source.payload, op.payload);
    let again = translate(&op, &c);
    assert_eq!(r.commands, again.commands);
    op.signed_body_digest = "b".repeat(64);
    assert_ne!(r.evidence[0].key, translate(&op, &c).evidence[0].key);
    op.kind = "item.setState".into();
    op.payload = json!({"item":"old","consumption":"completed","expect":"old-component"});
    let mut c = c;
    c.heads
        .insert("new/state".into(), json!("destination-component"));
    let r = translate(&op, &c);
    assert_eq!(r.commands[0].payload["expect"], "destination-component");
    op.outcome = LegacyOutcome::Conflict;
    assert!(translate(&op, &c).commands.is_empty());
    let mut activity = legacy("safari.activity");
    activity.payload = json!({"active":true});
    assert!(translate(&activity, &c).commands.is_empty());
    let review = legacy("review.change");
    c.decoded = Some(json!({"change":{"id":"enable","action":"enable"}}));
    assert!(translate(&review, &c).commands.is_empty());
    let mut malformed = legacy("capture.link");
    malformed.payload = json!({"item":"x","url":"file:///private/x"});
    assert_eq!(
        translate(&malformed, &c).evidence[0].disposition,
        "unresolved"
    );
}

#[test]
fn every_legacy_kind_has_a_verified_effect_mapping() {
    let m = manifest(31, false);
    let browser = manifest(33, true);
    let note = annotation("a", json!([]), "create", &m);
    let view = json!({"id":"v1","view":"v","parents":[],"name":"View","query":{"shelf":"unread","sort":"newest"},"deleted":false});
    let evidence = json!({"source":m["id"],"annotation":"a"});
    let answer = json!({"id":"answer","question":"Why?","claims":[{"text":"Claim","citations":[evidence]}],"evidence":[evidence],"engine":"model","runtime":"runtime","promptRevision":"1"});
    let visibility = json!({"id":"vis","answer":"answer","parents":[],"hidden":true});
    let connection = json!({"id":"c1","connection":"c","parents":[],"source":{"item":"item","source":m["id"],"annotation":"a"},"target":{"item":"item","source":m["id"]},"relation":"related","reason":"Relation","retracted":false});
    let subscription =
        json!({"id":"sub","publication":"wired","status":"active","plan":"digital","expect":null});
    let raw_blob = blob(35, "application/json");
    let metadata = json!({"version":1,"provenance":{"version":1,"documentID":"doc","sourceRecordDigest":"c".repeat(64),"rawExport":raw_blob,"importedAt":"2026-11-06T00:00:00Z"},"values":{"title":"Imported","author":"Writer","summary":"","sourceName":"Reader","tags":[]}});
    let excerpt = json!({"version":1,"format":"readwiseCSV","workKey":"d".repeat(64),"sourceRecordDigest":"e".repeat(64),"title":"Excerpt","author":"Writer","rawExport":raw_blob,"importedAt":"2026-11-06T00:00:00Z"});
    let position = json!({"kind":"passage","id":"p","offsetUTF16":0});
    let change = json!({"id":"review","action":"passed","thread":"thread","annotation":"a"});
    let tags = json!({"id":"tag","threads":["thread"],"tag":"topic","included":true});
    let entry = json!({"id":"entry","title":"Entry","publisherIdentity":"publisher","author":"Writer","summary":"Summary"});
    for kind in LEGACY_KINDS {
        let mut legacy = legacy(kind);
        legacy.payload = json!({"item":"item","feed":"feed","version":m["id"],"checkpoint":"checkpoint","title":"Imported","url":"https://example.org/a","folders":[],"consumption":"inProgress","create":true});
        let mut c = ImportContext {
            closure_verified: true,
            advanced_reading: true,
            existing_items: BTreeSet::from(["item".into()]),
            ..Default::default()
        };
        for (object, component) in [
            ("item", "state"),
            ("item", "metadata"),
            ("item", "source"),
            ("item", "position"),
            ("item", "activity"),
            ("feed", "feed"),
            ("wired", "subscription"),
        ] {
            c.heads
                .insert(format!("{object}/{component}"), json!("destination-head"));
        }
        let decoded = match kind {
            "content.install" | "content.attachReaderOriginal" => {
                json!({"manifest":m,"metadataID":"metadata"})
            }
            "content.position" => json!({"position":position}),
            "content.note" => json!({"revision":note}),
            "content.removeNote" => {
                let mut n = note.clone();
                n["action"] = json!("delete");
                n["parents"] = json!(["previous"]);
                json!({"revision":n})
            }
            "content.images" => json!({"assets":[],"coverage":{"results":[]}}),
            "content.readerMetadata" => json!({"id":"metadata","value":metadata,"raw":raw_blob}),
            "content.externalExcerpt" => json!({"id":"excerpt","value":excerpt,"raw":raw_blob}),
            "content.restore" | "content.restoreDeleted" => {
                c.existing_items.clear();
                json!({"record":{"title":"Imported","selectedSource":m["id"],"position":{"source":m["id"],"position":position}},"manifests":[m],"annotations":[note],"metadata":[],"images":[]})
            }
            "safari.checkpoint" => {
                json!({"id":"checkpoint","title":"Browser","url":"https://example.org/a","source":browser,"position":position,"notes":[]})
            }
            "feed.follow" | "feed.organize" => legacy.payload.clone(),
            "feed.refresh" => json!({"response":blob(40,"application/xml"),"entries":[entry]}),
            "feed.restore" => {
                json!({"record":{"title":"Feed","url":"https://example.org/feed","folders":[],"followed":false},"responses":[{"response":blob(40,"application/xml"),"entries":[entry]}]})
            }
            "annotation.revision" => json!({"revision":note}),
            "annotation.tags" => json!({"change":tags}),
            "annotation.restore" => json!({"sources":[],"revisions":[note],"tags":[tags]}),
            "view.revision" => json!({"revision":view}),
            "view.restore" => json!({"revisions":[view]}),
            "review.change" => json!({"change":change}),
            "review.restore" => json!({"changes":[{"id":"old-enable","action":"enable"},change]}),
            "answer.keep" => json!({"answer":answer}),
            "answer.visibility" => json!({"revision":visibility}),
            "connection.change" => json!({"revision":connection}),
            "question.restore" => {
                json!({"sources":[],"answers":[answer],"visibility":[visibility],"connections":[connection]})
            }
            "magazine.subscription" => json!({"winner":subscription}),
            "magazine.subscriptionRestore" => json!({"winners":[subscription]}),
            _ => legacy.payload.clone(),
        };
        c.decoded = Some(decoded);
        let result = translate(&legacy, &c);
        if kind == "safari.activity" {
            assert!(result.commands.is_empty());
            continue;
        }
        assert!(
            !result.commands.is_empty(),
            "{kind}: {:?}",
            result.evidence[0].reason
        );
        assert_eq!(result.evidence[0].disposition, "mapped", "{kind}");
        assert!(result
            .commands
            .iter()
            .all(|c| c.payload["importSource"]["authorLabel"] == "Historical writer"));
    }
}

#[test]
fn every_command_rejects_missing_payload_without_partial_mutation() {
    for spec in ReadingSaved.operations() {
        let (mut s, _) = populated();
        let before = q(&s, "item", json!({"id":"item"}));
        add(
            &mut s,
            3,
            &spec.name,
            json!({"unknown":{"preserved":"in authenticated history"}}),
        );
        assert_eq!(q(&s, "invalid", json!({}))["total"], 1, "{}", spec.name);
        assert_eq!(q(&s, "item", json!({"id":"item"})), before, "{}", spec.name);
    }
    let (mut s, m) = populated();
    let mut operation = op(
        3,
        "position",
        json!({"item":"item","source":m["id"],"position":{"kind":"passage","id":"p","offsetUTF16":0}}),
    );
    operation.origin = "ai".into();
    ReadingSaved.apply(&mut s, &operation);
    assert_eq!(
        q(&s, "invalid", json!({}))["rows"][0]["reason"],
        "roleRequired"
    );
    for id in ["".to_owned(), "bad\nidentifier".into(), "a".repeat(1025)] {
        add(&mut s, 4, "capture", json!({"id":id,"title":"Invalid"}));
    }
    assert_eq!(q(&s, "items", json!({}))["total"], 1);
}

#[test]
fn preview_utf16_limits_host_search_and_missing_source_dependency() {
    let (mut s, m) = populated();
    let mut node = annotation("long", json!([]), "create", &m);
    node["text"] = json!("😀".repeat(400));
    add(&mut s, 3, "reviseAnnotation", node);
    let row = &q(&s, "annotations", json!({}))["rows"][0];
    assert_eq!(row["textPreview"]["truncated"], true);
    assert_eq!(
        row["textPreview"]["text"]
            .as_str()
            .unwrap()
            .encode_utf16()
            .count(),
        512
    );
    assert_eq!(
        q(&s, "items", json!({"query":{"availability":"savedText"}}))["outcome"],
        "unavailable"
    );
    assert!(ReadingSaved
        .query(
            &s,
            "items",
            &json!({"query":{"shelf":"readingNow","retention":"released"}})
        )
        .is_err());
    let mut delayed = SavedState::default();
    add(
        &mut delayed,
        1,
        "capture",
        json!({"id":"item","title":"Item"}),
    );
    add(
        &mut delayed,
        2,
        "reviseAnnotation",
        annotation("wait", json!([]), "create", &m),
    );
    assert_eq!(
        ReadingSaved.query(&delayed, "read", &json!({})).unwrap()["exportBlocked"],
        true
    );
    add(
        &mut delayed,
        3,
        "retainSource",
        json!({"id":m["id"],"item":"item","manifest":m}),
    );
    assert_eq!(
        q(&delayed, "annotation", json!({"thread":"thread"}))["current"]["id"],
        "wait"
    );
    assert_eq!(
        q(&delayed, "item", json!({"id":"item"}))["heads"]["activity"],
        "op3"
    );
}

#[test]
fn feed_browse_window_does_not_delete_kept_items() {
    let (mut s, _) = populated();
    add(
        &mut s,
        3,
        "followFeed",
        json!({"id":"feed","title":"Feed","url":"https://example.org/feed","folders":[],"expect":null}),
    );
    for n in 4..=104 {
        add(
            &mut s,
            n,
            "refreshFeed",
            json!({"id":"feed","response":blob(n as u8,"application/xml"),"entries":[{"id":format!("entry{n}"),"title":"Entry","publisherIdentity":"publisher","author":"Writer","summary":"Summary"}],"expect":format!("op{}",n-1)}),
        );
    }
    assert_eq!(q(&s, "feedEntries", json!({"feed":"feed"}))["total"], 100);
    assert_eq!(q(&s, "items", json!({}))["total"], 1);
    assert_eq!(q(&s, "invalid", json!({}))["total"], 0);
}

#[test]
fn content_identity_can_be_shared_without_merging_occurrences() {
    let (mut s, m) = populated();
    add(
        &mut s,
        3,
        "capture",
        json!({"id":"copy","title":"Independent occurrence"}),
    );
    add(
        &mut s,
        4,
        "retainSource",
        json!({"id":m["id"],"item":"copy","manifest":m,"select":true,"expect":null}),
    );
    assert_eq!(
        q(&s, "sources", json!({"item":"copy","kind":"versions"}))["total"],
        1
    );
    assert_eq!(q(&s, "items", json!({}))["total"], 2);
    add(
        &mut s,
        5,
        "reviseAnnotation",
        annotation("a", json!([]), "create", &m),
    );
    let mut collision = annotation("a", json!([]), "create", &m);
    collision["thread"] = json!("different-thread");
    collision["item"] = json!("copy");
    add(&mut s, 6, "reviseAnnotation", collision);
    assert_eq!(
        q(&s, "annotation", json!({"thread":"different-thread"}))["outcome"],
        "notFound"
    );
    assert_eq!(
        q(&s, "conflicts", json!({"object":"different-thread"}))["total"],
        1
    );
    assert_eq!(q(&s, "invalid", json!({}))["total"], 0);
}

#[test]
fn shelf_ties_use_admitted_order_and_ignore_claimed_dates() {
    let mut s = SavedState::default();
    let mut a = op(1, "capture", json!({"id":"z","title":"A"}));
    a.author = "a".into();
    a.created = "2099-01-01T00:00:00Z".into();
    let mut b = op(1, "capture", json!({"id":"a","title":"B"}));
    b.author = "z".into();
    b.id = "other-operation".into();
    b.created = "2000-01-01T00:00:00Z".into();
    ReadingSaved.apply(&mut s, &a);
    ReadingSaved.apply(&mut s, &b);
    assert_eq!(q(&s, "items", json!({}))["rows"][0]["id"], "a");
    assert_eq!(
        q(&s, "items", json!({"query":{"sort":"oldest"}}))["rows"][0]["id"],
        "z"
    );
}

#[test]
fn marks_lists_the_current_head_of_each_live_thread_at_its_passage() {
    let (mut s, m) = populated();
    add(&mut s, 3, "reviseAnnotation", annotation("a", json!([]), "create", &m));
    let page = ReadingSaved.query(&s, "marks", &json!({})).unwrap();
    let n = &page["items"][0];
    assert_eq!(n["mark"], "thread");
    assert_eq!(n["ref"]["namespace"], "reading.saved");
    assert_eq!(n["ref"]["id"], "item");
    assert_eq!(n["ref"]["anchor"]["passageID"], "p");
    assert_eq!((n["quote"].as_str(), n["note"].as_str()), (Some("text"), Some("note a")));
    assert_eq!(n["at"], "2026-11-06T00:00:00Z");
}

/// Every row these queries answer with is a record that a translation can start from.
fn records(s: &SavedState, query: &str, args: Value) -> Vec<Value> {
    let parts = colophon_translate::parts().iter();
    let part = parts
        .filter(|p| p.name.namespace == "reading.saved" && p.query == query)
        .collect::<Vec<_>>()[0];
    let answer = ReadingSaved.query(s, query, &args).unwrap();
    let rows = part.rows(&answer);
    assert!(!rows.is_empty(), "{answer}");
    let read = rows.iter().map(|row| part.record(row).unwrap_or_else(|| panic!("{row}")));
    read.map(|(id, value)| json!({"id": id, "value": value})).collect()
}

#[test]
fn rows_are_records_other_apps_can_translate() {
    let (mut s, m) = populated();
    add(&mut s, 3, "capture", json!({"id":"link","url":"https://example.org/a"}));
    add(&mut s, 5, "editMetadata", json!({"id":"item","title":"Renamed","creator":"Ann","tags":["a"],"expect":"op1"}));
    add(&mut s, 6, "setState", json!({"id":"item","consumption":"inProgress","retention":"released","expect":"op1"}));
    add(&mut s, 7, "reviseAnnotation", annotation("n1", json!([]), "create", &m));
    let items = records(&s, "items", json!({"query":{"includeDeleted":true}}));
    assert_eq!(items.len(), 2);
    let item = |id: &str| items.iter().find(|i| i["id"] == id).unwrap()["value"].clone();
    let at = "2026-11-06T00:00:00Z";
    assert_eq!(item("item"), json!({"title":"Renamed","creator":"Ann","kind":"text",
        "consumption":"inProgress","retention":"released","added":at,"noteCount":1,"deleted":false}));
    let url = "https://example.org/a";
    assert_eq!(item("link"), json!({"title":url,"url":url,"kind":"web","retention":"saved","added":at,"noteCount":0,"deleted":false}));
    assert_eq!(records(&s, "marks", json!({})), [json!({"id":"thread","value":{"on":"item","quote":"text","note":"note n1",
        "authorLabel":"Owner","authorKind":"person","at":at}})]);
}

/// Two devices each keep and select their own copy of one page while neither has heard of the other. The first in fold
/// order is selected; the second is a stale change on the item. This is fold output every build must agree on, so apps
/// work with it as it is: the row says enough to tell this race from a real conflict, and one more write of the same
/// copy without `select` brings it, and whatever waited on it, back.
#[test]
fn two_first_captures_of_one_page_leave_one_recognizable_conflict() {
    let page = |n: u8| {
        let mut m = manifest(n, false);
        m["origin"] = json!({"kind":"web","url":"https://example.org/a"});
        m
    };
    let (first, second) = (page(20), page(30));
    let mut s = SavedState::default();
    add(&mut s, 1, "capture", json!({"id":"item","url":"https://example.org/a"}));
    let keep = |m: &Value| json!({"id":m["id"],"item":"item","manifest":m,"select":true,"expect":null});
    add(&mut s, 2, "retainSource", keep(&first));
    add(&mut s, 3, "retainSource", keep(&second));

    let detail = q(&s, "item", json!({"id":"item"}));
    assert_eq!(detail["selectedSource"], first["id"]);
    assert_eq!(detail["heads"]["source"], "op2");
    let versions = |s: &SavedState| q(s, "sources", json!({"item":"item","kind":"versions"}))["total"].clone();
    assert_eq!(versions(&s), 1);
    let rows = q(&s, "conflicts", json!({"object":"item"}));
    assert_eq!(rows["total"], 1);
    let row = &rows["rows"][0];
    assert_eq!((&row["component"], &row["reason"]), (&json!("source"), &json!("stale")));
    assert_eq!((&row["expected"], &row["found"]), (&Value::Null, &json!("op2")));
    assert_eq!(row["candidate"]["manifest"]["origin"]["url"], "https://example.org/a");

    // A highlight made on the second copy waits: its text is not in the library.
    let mut mark = annotation("a", json!([]), "create", &second);
    mark["thread"] = json!("on-second");
    add(&mut s, 4, "reviseAnnotation", mark);
    assert_eq!(q(&s, "annotations", json!({"item":"item"}))["total"], 0);
    let waiting = q(&s, "conflicts", json!({"object":"item"}));
    assert_eq!(waiting["rows"][1]["reason"], "missingParents");

    add(&mut s, 5, "retainSource", json!({"id":second["id"],"item":"item","manifest":second}));
    assert_eq!(versions(&s), 2);
    assert_eq!(q(&s, "annotations", json!({"item":"item"}))["total"], 1);
    assert_eq!(q(&s, "item", json!({"id":"item"}))["selectedSource"], first["id"]);
    assert_eq!(q(&s, "conflicts", json!({"object":"item"}))["total"], 1);
}
