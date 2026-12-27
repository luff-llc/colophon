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
