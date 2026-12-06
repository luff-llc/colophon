#![allow(clippy::unwrap_used)]

use super::*;
use crate::support::{self, MemSource};
use crate::support_relay::{provide_call, HomeKeys, BASE_A, BASE_B};
use crate::v05::account::{AddController, AddMode};
use crate::v05::engine::exchange::{Fault, Response, Step};
use crate::v05::history::V1_NAMESPACE_READER;
use crate::v05::records::Level;
use crate::v05::write::records::{NamespaceDeclaration, NamespaceGrant};
use crate::v05::write::format_date;
use crate::v05_stopped_support::{body, fixture, head, signed, value, NOW};

fn v1_only<T>(run: impl FnOnce() -> T) -> T {
    V1_NAMESPACE_READER.set(true);
    let result = run();
    V1_NAMESPACE_READER.set(false);
    result
}

#[test]
fn unreadable_entry_never_widens() {
    let keys = HomeKeys::new(0x77);
    let peer = HomeKeys::new(0x78);
    let mut f = fixture("public", &[(&keys, BASE_A), (&peer, BASE_B)]);
    f.account.advance(NOW).unwrap();
    let device = f.host.identity(30);
    support::admit(&mut f, &device, "Owner device", "app", support::terms("write"), support::terms("write"));
    let approver = f.host.identity(31);
    let add = f.account.begin_add_controller(&AddController {
        controller: f.host.raw_controller(&approver, "Approver", &["approve"]),
        mode: AddMode::Immediate { signers: vec![f.d.clone()] },
    }).unwrap();
    support::run(&mut f.account, &f.host, add);

    let prefix = f.account.objects().clone();
    let (seq, digest) = f.account.head();
    let home = HomeState::new(keys.id.clone(), &prefix, vec![], NOW).unwrap();
    let src = MemSource::new();
    src.store_account(&f.account);
    let mut client = support::member_engine(&f, &f.host, &src, &device, NOW);
    let note = json!({"id":"before", "text":"verified note"});
    support::engine_write(&mut client, &mut f.host, &src, "notes", "note.put", note.clone());
    let before = serde_json::to_value(client.view("notes").unwrap()).unwrap();
    assert_eq!(before["value"]["admitted"].as_array().unwrap().len(), 1);
    let members = serde_json::to_value(client.members()).unwrap();
    assert!(client.access("wb.docs").unwrap().is_some());
    assert!(client.account().write_denial("wb.docs").is_some());

    // 6 Dec: declareApp granted the existing owner device access and sealed epoch 1 to it.
    let add = f.account.begin_add_namespaces(&[NamespaceDeclaration {
        namespace: "wb.docs".into(),
        kinds: vec![],
        members: vec![NamespaceGrant { member: device.clone(), access: "write".into() }],
    }], &[f.d.clone()], f.host.fresh()).unwrap();
    let done = support::run(&mut f.account, &f.host, add);
    let entry = &done.entries[0].1;
    let declaration = body(entry);
    assert_eq!(declaration["kind"], "namespace.add.v2");
    assert_eq!(declaration["namespaces"][0]["members"][0]["member"], device);
    assert!(declaration["epochs"][0]["seals"][&device].is_object());

    v1_only(|| {
        for (signer, code) in [(&f.d, "newerFormat"), (&approver, "badSignature"), (&device, "badSignature")] {
            let mut offered = declaration.clone();
            offered["by"] = json!(signer);
            offered["signers"] = json!([signer]);
            let offered = if signer == &f.d { entry.clone() } else { signed(&f, offered) };
            let admission = admit(&home, &offered, &format_date(NOW));
            assert_eq!(admission.result.unwrap_err().code(), code);
            assert_eq!(admission.state.to_bytes().unwrap(), home.to_bytes().unwrap());
            let reopened = HomeState::from_bytes(&admission.state.to_bytes().unwrap()).unwrap();
            assert!(!reopened.is_stopped(NOW).unwrap());
            reopened.guard_head(seq, &digest, &format_date(NOW), &format_date(NOW)).unwrap();
            let verdict = verify_history(&Objects { entries: vec![offered], ..Objects::default() }, &home.persisted().unwrap(), NOW);
            assert_eq!(verdict.is_stopped(), signer == &f.d);
            assert!(!verdict.state.unwrap().namespaces().iter().any(|ns| ns == "wb.docs"));
        }

        // A newer home has the owner-signed entry. The v1 client learns of it on pull.
        for (path, bytes) in [
            ("/head", head(&keys, f.account.objects(), NOW)),
            ("/authority?", canonical(&json!({"entries":[value(entry)], "receipts":[], "more":false})).unwrap()),
        ] {
            let Step::Request(request) = client.exchange_next(&keys.id).unwrap() else { panic!("expected {path}") };
            assert!(request.url.starts_with(&format!("{BASE_A}{path}")), "{}", request.url);
            client.exchange_answer(&keys.id, request.ticket, Response { status: 200, headers: vec![], body: bytes }).unwrap();
        }
        assert_eq!(client.status().code, "newerFormat");
        assert_eq!(serde_json::to_value(client.view("notes").unwrap()).unwrap(), before);
        assert_eq!(serde_json::to_value(client.members()).unwrap(), members);
        assert!(client.access("wb.docs").unwrap().is_some());
        assert!(client.account().write_denial("wb.docs").is_some());
        let error = client.begin_write("notes", "note.put", note, Level::Write, [0x29; 32]).err().unwrap();
        assert_eq!(error.code(), "newerFormat");
        assert_eq!(error.detail(), concat!("Update to Colophon ", env!("CARGO_PKG_VERSION"), " to keep writing to this library"));
    });

    // With the supported handler, a refused upload can be sent again. A stop based on an
    // entry already held by the home clears on open and applies it without a new upload.
    let upgraded = admit(&home, entry, &format_date(NOW));
    assert_eq!(upgraded.result, Ok(()));
    let mut held = home.clone();
    let older = v1_only(|| Persisted::checkpoint(f.account.objects(), &Persisted::default(), NOW));
    assert_eq!(older.stopped(), Some(seq + 1));
    held.set_checkpoint(older.with_stop_floor(seq + 1, None).to_bytes().unwrap());
    let reopened = HomeState::from_bytes(&held.to_bytes().unwrap()).unwrap();
    assert_eq!(reopened.persisted().unwrap().stop_floor(), None);
    assert!(reopened.verified_history(NOW).unwrap().1.state.unwrap().namespaces().iter().any(|ns| ns == "wb.docs"));

    // The sender can still complete the domain phase with this home and the next one.
    src.store_account(&f.account);
    let mut sender = support::member_engine(&f, &f.host, &src, &device, NOW);
    for (home_key, old) in [(&keys, true), (&peer, false)] {
        let mut saw_changes = false;
        let mut saw_upload = false;
        let mut saw_record = false;
        loop {
            let request = match sender.exchange_next(&home_key.id).unwrap() {
                Step::Request(request) => request,
                Step::NeedCall(need) => {
                    provide_call(&mut sender, &f.host, &home_key.id, &need);
                    continue;
                }
                Step::Done => break,
                other => panic!("unexpected {other:?}"),
            };
            let base = if old { BASE_A } else { BASE_B };
            let path = request.url.strip_prefix(base).unwrap();
            let (status, bytes) = if path == "/head" {
                (200, head(home_key, if old { &prefix } else { f.account.objects() }, NOW))
            } else if path == "/authority" {
                saw_upload = true;
                (422, canonical(&json!({"result":"newerFormat"})).unwrap())
            } else if path.starts_with("/changes?") {
                saw_changes = true;
                (200, canonical(&json!({"entries":[], "more":false})).unwrap())
            } else if path.starts_with("/records/ops/") {
                saw_record = true;
                (201, vec![])
            } else {
                (404, vec![])
            };
            let report = sender.exchange_answer(&home_key.id, request.ticket, Response { status, body: bytes, headers: vec![] }).unwrap();
            if status == 422 {
                assert!(matches!(report.faults.as_slice(), [Fault::Refused { code, detail: Some(text), .. }]
                    if code == "newerFormat" && text.contains(BASE_A) && text.contains("namespace.add.v2")
                    && text.contains(env!("CARGO_PKG_VERSION")) && text.contains("Upload the entry again")));
            }
        }
        assert_eq!(saw_upload, old);
        assert!(saw_changes);
        assert!(saw_record);
    }
}
