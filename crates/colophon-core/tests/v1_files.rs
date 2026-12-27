//! Files in a 1.0 library, in `conformance/1.0/second/files.json`: how a chunk is sealed, and when
//! a reader may say it has the file. The core makes the library through its own interface and
//! answers here; `conformance/1.0/second/files.mjs` gets the same bytes from the recovery kit, the
//! library's entries and records, and the rule the file states.
//!
//! ```sh
//! COLOPHON_WRITE_V1=vectors cargo test -p colophon-core --test v1_files   # rewrite the file
//! ```
#![allow(clippy::unwrap_used)]
#[path = "v05_engine_support/mod.rs"]
mod support;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::blobs::{BlobManifest, BlobRead};
use colophon_core::model::Outcome;
use colophon_core::v05::engine::Engine;
use serde_json::{json, Value};
use support::*;

const NOTES: &str = "notes";
const RULE: &str = "A colophon.blobPublish record lists a file's chunks in order. A chunk is stored at blobs/ and the SHA-256 of its ciphertext. It is AES-256-GCM under the key of the section's epoch that the manifest names, with the 12 octets of its nonce; the additional data is the canonical JSON of the list of colophon/blob/1, the first 32 hex digits of the library's ID, the section, the epoch, the upload and the chunk's place from 0. The writer takes the nonce from the first 12 octets of the SHA-256 over the canonical JSON of the list of upload and place, so no two chunks share one. A chunk is good only if its address, its seal, its size and its digest are; the file only if every chunk is and the whole has the size and digest of the descriptor. A chunk that is not there is missing, which is not the same as a bad one.";

/// A file in chunks of these bytes, and what is changed in its manifest before it is published.
fn put(e: &mut Engine<MemSource>, host: &mut Host, src: &MemSource, chunks: &[&[u8]], lie: impl Fn(&mut BlobManifest)) -> BlobManifest {
    let Outcome::Success { value: mut writer, .. } = e.begin_blob(NOTES, "text/plain".into(), host.fresh()).unwrap() else { panic!("no writer") };
    for chunk in chunks {
        let (path, sealed) = writer.push(chunk).unwrap();
        src.put(&path, sealed);
    }
    let mut manifest = writer.finish().unwrap();
    lie(&mut manifest);
    engine_write(e, host, src, NOTES, "colophon.blobPublish", json!({"manifest": manifest, "reference": "note"}));
    manifest
}

fn build() -> Value {
    let mut f = create(&[NOTES]);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let src = MemSource::new();
    src.store_account(&f.account);
    let writer = host.identity(31);
    std::mem::swap(&mut f.host, &mut host);
    let terms = terms_for(&[(NOTES, "write")]);
    admit(&mut f, &writer, "Phone", "device", terms.clone(), terms);
    std::mem::swap(&mut f.host, &mut host);
    src.store_account(&f.account);
    let mut e = member_engine(&f, &host, &src, &writer, T0 + 3 * HOUR);

    let as_it_is = |_: &mut BlobManifest| {};
    let parts: [&[u8]; 3] = [b"The first part, ", b"the second", b" and the last."];
    let mut put = |chunks: &[&[u8]], lie: &dyn Fn(&mut BlobManifest)| put(&mut e, &mut host, &src, chunks, lie);
    let whole = put(&parts, &as_it_is);
    let long = [7u8; 1_000];
    let one = put(&[&long], &as_it_is);
    let empty = put(&[], &as_it_is);
    let gone = put(&[b"kept", b"lost"], &as_it_is);
    src.remove(&gone.chunks[1].path);
    let bent = put(&[b"these bytes were changed where they lie"], &as_it_is);
    let mut bytes = src.get(&bent.chunks[0].path).unwrap();
    bytes[5] ^= 1;
    src.put(&bent.chunks[0].path, bytes);
    let swapped = put(&[b"first ", b"second"], &|m| m.chunks.swap(0, 1));
    let another = put(&[b"of another upload"], &|m| m.upload = "0".repeat(64));
    let digest = put(&[b"a chunk with another digest"], &|m| m.chunks[0].digest = "0".repeat(64));
    let total = put(&[b"a file with another digest"], &|m| m.descriptor.digest = "1".repeat(64));
    let nonce = put(&[b"a chunk with another nonce"], &|m| m.chunks[0].nonce[0] ^= 1);
    let own = std::cell::RefCell::new(String::new());
    let elsewhere = put(&[b"a chunk at another address"], &|m| {
        own.replace(std::mem::replace(&mut m.chunks[0].path, format!("blobs/{}", "2".repeat(64))));
    });
    src.put(&elsewhere.chunks[0].path, src.get(&own.borrow()).unwrap());
    let short = put(&[b"four", b"seven"], &|m| {
        // Another size for each of two chunks, and the same for both together.
        m.chunks[0].size += 1;
        m.chunks[1].size -= 1;
    });
    let reads = [
        ("in three chunks", &whole), ("in one", &one), ("an empty one", &empty), ("a chunk is not there", &gone),
        ("a chunk whose bytes were changed", &bent), ("two chunks in the other order", &swapped), ("a chunk of another upload", &another),
        ("a chunk whose digest is another", &digest), ("a file whose digest is another", &total), ("a chunk under another nonce", &nonce),
        ("chunks of other sizes", &short), ("a good chunk at an address that isn't its own", &elsewhere),
    ];
    // The files as the engine reads them.
    let files: Vec<Value> = reads.iter().map(|(why, m)| {
        let says = match e.read_blob(NOTES, &m.descriptor.digest).unwrap() {
            BlobRead::Available(bytes) => json!({"bytes": STANDARD.encode(bytes)}),
            BlobRead::Missing => json!("missing"),
            BlobRead::Invalid(_) => json!("invalid"),
            BlobRead::Inaccessible(why) => panic!("{why}"),
        };
        json!({"why": why, "digest": m.descriptor.digest, "says": says})
    }).collect();
    let listed = |folder: &str| src.listing().into_iter().filter(|p| p.starts_with(folder)).collect::<Vec<_>>();
    let records: Vec<Value> = listed("ops/").iter().map(|p| serde_json::from_slice(&src.get(p).unwrap()).unwrap()).collect();
    let entries: Vec<Value> = e.account().objects().entries.iter().map(|x| serde_json::from_slice(x).unwrap()).collect();
    let mut chunks = serde_json::Map::new();
    for path in reads.iter().flat_map(|(_, m)| &m.chunks).map(|c| &c.path) {
        if let Some(bytes) = src.get(path) {
            chunks.insert(path.clone(), json!(STANDARD.encode(bytes)));
        }
    }
    json!({"title": "What a file is, and when a reader has it", "rule": RULE, "namespace": NOTES,
        "kit": {"key": f.k, "seed": "14".repeat(32)}, "entries": entries, "records": records, "chunks": chunks, "files": files})
}

#[test]
fn the_files_of_a_library_are_what_the_case_says() {
    let built = build();
    let bytes = |b: &[u8]| json!({"bytes": STANDARD.encode(b)});
    let good = [("in three chunks", bytes(b"The first part, the second and the last.")), ("in one", bytes(&[7; 1_000])), ("an empty one", bytes(b"")),
        ("a chunk is not there", json!("missing"))];
    for f in built["files"].as_array().unwrap() {
        let why = f["why"].as_str().unwrap();
        let says = good.iter().find(|(w, _)| *w == why).map_or(json!("invalid"), |(_, says)| says.clone());
        assert_eq!(f["says"], says, "{why}");
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/1.0/second/files.json");
    let text = serde_json::to_string_pretty(&built).unwrap() + "\n";
    if std::env::var("COLOPHON_WRITE_V1").as_deref() == Ok("vectors") {
        std::fs::write(&path, &text).unwrap();
    }
    assert!(std::fs::read_to_string(&path).unwrap() == text, "files.json is not what is built: COLOPHON_WRITE_V1=vectors");
}
