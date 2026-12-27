//! Histories that builds before level 7 stop reading (`docs/older-builds.md`): a home, and an app that may call a
//! service, at an address with a port, and the same without one, in a 1.0 library (`v1-true`) and one from before it.
#![allow(clippy::unwrap_used)]
use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::v05::encoding::parse_date;
use colophon_core::v05::history::{verify_history, Objects, Persisted};
use colophon_core::v05::readers::needs;
use serde_json::Value;

#[test]
fn an_entry_with_a_port_asks_for_7_and_the_same_without_one_asks_for_no_more_than_before() {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/older_builds");
    let mut seen = 0;
    for file in std::fs::read_dir(folder).unwrap() {
        let file = file.unwrap().path();
        let name = file.file_stem().unwrap().to_str().unwrap().to_string();
        let case: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        let entries: Vec<Vec<u8>> = case["entries"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().into()).collect();
        let asks: Vec<u32> = entries
            .iter()
            .map(|e| {
                let envelope: Value = serde_json::from_slice(e).unwrap();
                needs(&serde_json::from_slice(&STANDARD.decode(envelope["body"].as_str().unwrap()).unwrap()).unwrap())
            })
            .collect();
        assert_eq!(asks.len(), 3, "{name}");
        // The address is in the last one.
        assert!(asks[..2].iter().all(|a| *a <= 2), "{name}: {asks:?}");
        if name.contains("port") {
            assert_eq!(asks[2], 7, "{name}");
        } else {
            assert!(asks[2] <= 2, "{name}: {asks:?}");
        }
        let objects = Objects { entries, ..Objects::default() };
        let read = verify_history(&objects, &Persisted::default(), parse_date("2026-11-12T08:00:00Z").unwrap());
        assert_eq!(read.branch.len(), 3, "{name}: {:?}", read.stop);
        seen += 1;
    }
    assert_eq!(seen, 8);
}
