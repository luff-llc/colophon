//! What a device hands in although another signed it: the fewest records its own there are measured from on the bound on
//! clocks (`recordClocks` in `conformance/1.0/format.json`).
#![allow(clippy::unwrap_used)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::v05::encoding::canonical;
use colophon_core::v05::write::format_date;
use serde_json::json;
use support::*;

const NOW: i64 = T0 + 3 * HOUR;

fn record(f: &Fixture, by: &str, clock: u64) -> (String, Vec<u8>) {
    let id = format!("{clock:032x}");
    let body = canonical(&json!({
        "protocol": "colophon/operation/5", "account": f.account.id().as_str(), "namespace": "notes", "author": by,
        "epoch": 1, "id": id, "clock": clock, "authority": f.account.status().seq, "created": format_date(NOW),
        "level": "write", "previous": null, "nonce": STANDARD.encode([0; 12]), "ciphertext": STANDARD.encode([0; 16]),
    }))
    .unwrap();
    let signed = json!({"body": STANDARD.encode(&body), "signature": STANDARD.encode(f.host.ids[by].sign(&body))});
    (format!("ops/{by}/notes/{clock:012}-{id}.json"), canonical(&signed).unwrap())
}

/// The highest one in reach can't be read any more, and the home lists a file in between that is no record.
#[test]
fn the_next_one_goes_where_the_nearest_cannot_and_no_junk_takes_its_place() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let [gone, phone] = [31, 32].map(|seed| f.host.identity(seed));
    for id in [&gone, &phone] {
        admit(&mut f, id, "Device", "device", terms_for(&[("notes", "write")]), terms_for(&[("notes", "write")]));
    }
    let src = MemSource::new();
    src.store_account(&f.account);
    let [low, high, own] = [(&gone, 900), (&gone, 1_000), (&phone, 1_900)].map(|(by, clock)| record(&f, by, clock));
    for (path, bytes) in [&low, &high, &own] {
        src.put(path, bytes.clone());
    }
    let mut writer = member_engine(&f, &f.host, &src, &phone, NOW);
    let mut sim = SimHome::new(&f, &home, "https://home.example", NOW);
    let junk = low.0.replace("000000000900-", "000000000950-");
    sim.files.insert(junk.clone(), b"{}".to_vec());
    sim.log.push(junk);
    src.put(&high.0, b"{}".to_vec());
    for pass in 1..=2 {
        sync_pass(&mut writer, &src, &home, &mut sim, &f.host, NOW + pass * 1_000);
    }
    let there: Vec<bool> = [&low, &high, &own].map(|(path, _)| sim.files.contains_key(path)).to_vec();
    assert_eq!(there, [true, false, true]);
}

/// Files that travel by a shared folder: every device judges them alike, whoever wrote what rests on the record of someone
/// who is out. With a home, a member hands none of that person's in: what it wrote on top has no effect for anyone until a
/// device of the owner's hands in all it holds.
#[test]
fn devices_with_the_same_files_count_the_same() {
    for with_home in [false, true] {
        let mut f = create(&["notes"]);
        let home = with_home.then(|| appoint_home(&mut f));
        let ids = [31, 32, 33].map(|seed| f.host.identity(seed));
        for id in &ids {
            admit(&mut f, id, "Device", "device", terms_for(&[("notes", "write")]), terms_for(&[("notes", "write")]));
        }
        let [gone, phone, third] = &ids;
        let files = [record(&f, gone, 1_000), record(&f, phone, 1_900)];
        let d = f.d.clone();
        let removal = f.account.begin_end_member(gone, std::slice::from_ref(&d)).unwrap();
        run(&mut f.account, &f.host, removal);
        let mut sim = home.as_ref().map(|home| SimHome::new(&f, home, "https://home.example", NOW));
        let verdicts = [phone, third].map(|me| {
            let src = MemSource::new();
            src.store_account(&f.account);
            for (path, bytes) in &files {
                src.put(path, bytes.clone());
            }
            let mut e = member_engine(&f, &f.host, &src, me, NOW);
            if let (Some(home), Some(sim)) = (&home, &mut sim) {
                for pass in 1..=2 {
                    sync_pass(&mut e, &src, home, sim, &f.host, NOW + pass * 1_000);
                }
            }
            e.account().verify_derivation().unwrap();
            files.each_ref().map(|(path, _)| e.record_verdict(path).unwrap())
        });
        assert_eq!(verdicts[0], verdicts[1], "with a home: {with_home}");
        assert_eq!(verdicts[0][1] == "refused:clockJump", with_home);
        let (Some(home), Some(sim)) = (&home, &mut sim) else { continue };
        assert_eq!(files.each_ref().map(|(path, _)| sim.files.contains_key(path)), [false, true]);
        let src = MemSource::new();
        src.store_account(&f.account);
        for (path, bytes) in &files {
            src.put(path, bytes.clone());
        }
        let mut owner = controller_engine(&f, &f.host, &src, &d, NOW + 3_000);
        // Its host says that no earlier key of this device is among them.
        owner.keep_unsent_of([]);
        sync_pass(&mut owner, &src, home, sim, &f.host, NOW + 3_000);
        let src = MemSource::new();
        src.store_account(&f.account);
        let mut e = member_engine(&f, &f.host, &src, third, NOW + 4_000);
        sync_pass(&mut e, &src, home, sim, &f.host, NOW + 4_000);
        assert_ne!(e.record_verdict(&files[1].0).unwrap(), "refused:clockJump");
    }
}
