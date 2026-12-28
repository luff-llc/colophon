//! The guard at the place where records are handed in, asked by itself: it holds whatever chose the record.
#![allow(clippy::unwrap_used)]

use super::super::{Engine, EngineOptions};
use crate::model::Records;
use crate::v05::account::{EpochSecret, HeldRecords, Identity};
use crate::v05::vault::SoftwareIdentity;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::json;
use std::collections::BTreeSet;
use crate::v05::history::stage1_tests::support::{admit, appoint_home, b64, create, run, terms_for, MemSource, DEVICE_KEY, HOUR, T0};

#[test]
fn a_record_of_a_writer_who_is_out_is_never_handed_in() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let [old, new, other] = [31, 32, 33].map(|seed| f.host.identity(seed));
    for id in [&old, &new, &other] {
        admit(&mut f, id, "Device", "device", terms_for(&[("notes", "write")]), terms_for(&[("notes", "write")]));
    }
    let src = MemSource::new();
    let [left, theirs] = [&old, &other].map(|by| {
        let id = "a".repeat(32);
        let body = crate::v05::encoding::canonical(&json!({
            "protocol": "colophon/operation/5", "account": f.account.id().as_str(), "namespace": "notes", "author": by,
            "epoch": 1, "id": id, "clock": 1, "authority": f.account.status().seq,
            "created": crate::v05::write::format_date(T0 + HOUR), "level": "write", "previous": null,
            "nonce": STANDARD.encode([0; 12]), "ciphertext": STANDARD.encode([0; 16]),
        }))
        .unwrap();
        let signed = json!({"body": b64(&body), "signature": b64(&f.host.ids[by].sign(&body))});
        let path = format!("ops/{by}/notes/000000000001-{id}.json");
        src.put(&path, crate::v05::encoding::canonical(&signed).unwrap());
        path
    });
    let owner = f.d.clone();
    let removal = f.account.begin_end_member(&old, std::slice::from_ref(&owner)).unwrap();
    run(&mut f.account, &f.host, removal);
    src.store_account(&f.account);
    let files: Records = src.listing().into_iter().map(|path| (path.clone(), src.get(&path).unwrap())).collect();
    let options = EngineOptions::new(f.account.id().as_str(), DEVICE_KEY);
    let listing = files.keys().cloned().collect();
    let mut e = Engine::open(files, listing, Identity::Member(new), options, None, T0 + 2 * HOUR).unwrap();
    let steps = e.begin_unlock_epochs().into_iter();
    let key = SoftwareIdentity::from_seed(&[32; 32]).unwrap();
    let secrets = steps.map(|step| EpochSecret { shared: key.agree(&step.peer).unwrap(), step }).collect();
    e.finish_unlock_epochs(secrets).unwrap();

    let endpoint = e.exchange_homes()[0].endpoints[0].clone();
    e.home_mut(&home);
    let (held, chunks) = (HeldRecords::default(), BTreeSet::new());
    let goes = |e: &mut Engine<Records>, path: &str| e.plan_push_path(&home, &endpoint, path.into(), false, (None, &held, &chunks));
    assert!(goes(&mut e, &theirs), "someone's who is still in");
    assert!(!goes(&mut e, &left));
    // A home that names the place but holds another file there doesn't have it.
    e.home_mut(&home).remote.insert(left.clone(), "0".repeat(64));
    assert!(!goes(&mut e, &left));
    // Nor does it go once it was written again.
    e.note_written_again([left.clone()]);
    assert!(!goes(&mut e, &left));
    let have = e.ix.have[&left].sha;
    e.home_mut(&home).remote.insert(left.clone(), super::super::hex(&have));
    assert!(goes(&mut e, &left), "a home has it already");
}
