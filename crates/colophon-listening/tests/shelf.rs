//! The compact `shelf` says the same of every episode as the whole `read` view.
#![allow(clippy::unwrap_used)]
use colophon_core::{
    domain::Reducer,
    model::{MemberKind, OperationView},
};
use colophon_listening::{ApplyContext, ListeningPodcasts, PodcastsState};
use serde_json::{json, Value};

fn apply(s: &mut PodcastsState, n: u64, kind: &str, payload: Value) {
    let op = OperationView {
        id: format!("op-{n:04}"),
        kind: kind.into(),
        author: "device".into(),
        author_label: "Listener".into(),
        origin: "person".into(),
        clock: n,
        authority: None,
        created: format!("2026-11-06T12:00:{:02}Z", n % 60),
        payload,
    };
    let context = ApplyContext {
        member_kind: Some(MemberKind::Device),
        ..Default::default()
    };
    ListeningPodcasts.apply_with_context(s, &op, context);
}
fn ask(s: &PodcastsState, name: &str) -> Value {
    ListeningPodcasts.query(s, name, &json!({})).unwrap()
}
fn named(e: &Value, column: &str, names: &str, i: usize) -> Value {
    e[column][i]
        .as_u64()
        .map_or(Value::Null, |at| e[names][at as usize].clone())
}

/// Every episode of `shelf` as the row `read` gives, and everything else the two share.
fn same(read: &Value, shelf: &Value) {
    let rows = read["episodes"].as_array().unwrap();
    let e = &shelf["episodes"];
    let ids = e["ids"].as_array().unwrap();
    assert_eq!(rows.len(), ids.len());
    for column in [
        "show",
        "consumption",
        "seconds",
        "duration",
        "positionRevision",
        "stateRevision",
        "updated",
    ] {
        assert_eq!(e[column].as_array().unwrap().len(), ids.len(), "{column}");
    }
    let at: std::collections::HashMap<_, _> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str().unwrap(), i))
        .collect();
    let mut queued = shelf["queued"].as_array().unwrap().iter();
    for row in rows {
        let i = at[row["id"].as_str().unwrap()];
        assert_eq!(named(e, "show", "shows", i), row["show"]);
        assert_eq!(
            named(e, "consumption", "consumptions", i),
            row["consumption"]
        );
        for column in [
            "seconds",
            "duration",
            "positionRevision",
            "stateRevision",
            "updated",
        ] {
            assert_eq!(e[column][i], row[column], "{column} of {}", row["id"]);
        }
    }
    for id in read["queue"]["episodes"].as_array().unwrap() {
        let Some(row) = rows.iter().find(|r| r["id"] == *id) else {
            continue;
        };
        for (field, value) in queued.next().unwrap().as_object().unwrap() {
            assert_eq!(*value, row[field], "{field} of queued {id}");
        }
    }
    assert!(queued.next().is_none());
    for part in [
        "shows",
        "queue",
        "notes",
        "playlists",
        "transcripts",
        "preferences",
        "recordings",
    ] {
        assert_eq!(read[part], shelf[part], "{part}");
    }
    let texts: Vec<_> = read["conflicts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["component"] == "text")
        .collect();
    assert_eq!(json!(texts), shelf["conflicts"]);
}

#[test]
fn every_shelf_row_is_the_read_row() {
    let empty = PodcastsState::default();
    same(&ask(&empty, "read"), &ask(&empty, "shelf"));

    let id = |p: &str, n: u64| format!("{p}{n:0>63}");
    let mut s = PodcastsState::default();
    let mut n = 0;
    let mut add = |s: &mut PodcastsState, kind: &str, payload: Value| {
        n += 1;
        apply(s, n, kind, payload);
    };
    for i in 0..3 {
        add(
            &mut s,
            "follow",
            json!({"id":id("c", i),"url":format!("https://example.org/{i}.xml"),"title":"A show"}),
        );
    }
    for i in 0..60 {
        let (episode, show) = (id("d", i), id("c", i % 3));
        if i % 2 == 0 {
            add(
                &mut s,
                "position",
                json!({"id":episode,"show":show,"seconds":i as f64 + 0.5}),
            );
        }
        if i % 3 == 0 {
            let state = ["completed", "inProgress", "abandoned"][(i / 3 % 3) as usize];
            add(
                &mut s,
                "setState",
                json!({"id":episode,"show":show,"consumption":state}),
            );
        }
    }
    add(
        &mut s,
        "queue",
        json!({"episodes":[id("d", 2), id("e", 1), id("d", 4)]}),
    );
    add(
        &mut s,
        "addNote",
        json!({"id":id("f", 1),"episode":id("d", 2),"show":id("c", 2),"text":"A note"}),
    );
    let read = ask(&s, "read");
    assert!(read["episodes"].as_array().unwrap().len() >= 40);
    assert_eq!(read["queue"]["episodes"].as_array().unwrap().len(), 3);
    assert_eq!(read["notes"].as_array().unwrap().len(), 1);
    same(&read, &ask(&s, "shelf"));
}

/// The same comparison on a real library's two answers: `COLOPHON_SHELF_READ` and `COLOPHON_SHELF` name the files.
#[test]
#[ignore]
fn every_row_of_a_given_library_is_the_read_row() {
    let file = |name: &str| -> Value {
        serde_json::from_slice(&std::fs::read(std::env::var(name).unwrap()).unwrap()).unwrap()
    };
    same(&file("COLOPHON_SHELF_READ"), &file("COLOPHON_SHELF"));
}
