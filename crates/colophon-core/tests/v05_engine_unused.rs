//! Freeing the space of files nothing uses: a chunk leaves a device only if the device has loaded
//! everything, nothing it knows uses the file, and every current home said in its latest pass that
//! it holds the chunk. One test per way that could go wrong.
#![allow(clippy::unwrap_used, clippy::too_many_arguments)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use colophon_core::blobs::{BlobDescriptor, BlobRead, CHUNK_BYTES};
use colophon_core::model::Outcome;
use colophon_core::v05::account::Identity;
use colophon_core::v05::encoding::decode_base64;
use colophon_core::v05::engine::exchange::{Fault, Response, Step};
use colophon_core::v05::engine::{Engine, EngineOptions};
use colophon_core::v05::records::Level;
use serde_json::{json, Value};
use support::*;

fn sha_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}
const NOW: i64 = T0 + 3 * HOUR;
const SAVED: &str = "reading.saved";

struct World {
    s: Setup,
    host: Host,
    phone: String,
    other: String,
    src: MemSource,
    e: Engine<MemSource>,
}

/// A phone in step with its home.
fn world() -> World {
    let (mut s, ids) = setup(SAVED, &[("Phone", 41, "write"), ("Tablet", 42, "write")]);
    let src = device_source(&s);
    let e = member_engine(&s.f, &s.f.host, &src, &ids[0], NOW);
    let host = std::mem::replace(&mut s.f.host, Host::new());
    World {
        s,
        host,
        phone: ids[0].clone(),
        other: ids[1].clone(),
        src,
        e,
    }
}
impl World {
    fn write(&mut self, kind: &str, payload: Value) {
        engine_write(&mut self.e, &mut self.host, &self.src, SAVED, kind, payload);
    }
    fn put(&mut self, bytes: &[u8], reference: &str, required: bool) -> BlobDescriptor {
        engine_blob(
            &mut self.e,
            &mut self.host,
            &self.src,
            SAVED,
            "application/octet-stream",
            bytes,
            reference,
            required,
        )
    }
    fn release(&mut self, file: &BlobDescriptor, reference: &str) {
        self.write(
            "colophon.blobReference",
            json!({"digest": file.digest, "reference": reference, "retain": false}),
        );
    }
    /// A file of two chunks that was used once and is no longer.
    fn unused(&mut self) -> BlobDescriptor {
        let file = self.put(&[0x89; 70_000], "image", false);
        self.release(&file, "image");
        file
    }
    fn pass(&mut self) -> Vec<Fault> {
        let home = self.s.home.clone();
        sync_pass(
            &mut self.e,
            &self.src,
            &home,
            &mut self.s.sim,
            &self.host,
            NOW,
        )
    }
    fn checking_pass(&mut self) -> Vec<Fault> {
        self.e.exchange_check_unused(&self.s.home).unwrap();
        self.pass()
    }
    fn removable(&mut self) -> Vec<String> {
        self.e
            .removable_blob_chunks(&self.src.listing(), NOW)
            .unwrap()
    }
    fn chunks(&self) -> Vec<String> {
        let mut all = self.src.listing();
        all.retain(|p| p.starts_with("blobs/"));
        all
    }
    fn options(&self) -> EngineOptions {
        EngineOptions::new(self.s.f.account.id().as_str(), DEVICE_KEY)
            .with_modules(support::data_modules::registry())
    }
    fn reopen(&mut self, options: EngineOptions, listing: Vec<String>) {
        let me = Identity::Member(self.phone.clone());
        let mut e = Engine::open(self.src.clone(), listing, me, options, None, NOW).unwrap();
        let steps = e.begin_unlock_epochs();
        e.finish_unlock_epochs(self.host.answer_epochs(&self.phone, steps))
            .unwrap();
        self.e = e;
    }
}

#[test]
fn an_unused_file_leaves_once_the_home_says_it_holds_it() {
    let mut w = world();
    let file = w.put(&[0x89; 70_000], "image", true);
    assert!(w.checking_pass().is_empty());
    assert!(w.removable().is_empty(), "in use");
    w.release(&file, "image");
    assert!(w.pass().is_empty());
    assert!(w.removable().is_empty(), "the pass was not asked to check");
    assert!(w.checking_pass().is_empty());
    let gone = w.removable();
    assert_eq!(gone, w.chunks());
    assert_eq!(gone.len(), 2);
    for path in &gone {
        w.src.remove(path);
    }
    // Released, it is not downloaded again though it was marked required; used again, it is.
    assert!(w.checking_pass().is_empty());
    assert!(w.chunks().is_empty());
    assert!(w.removable().is_empty());
    w.write(
        "colophon.blobReference",
        json!({"digest": file.digest, "reference": "again", "retain": true}),
    );
    assert!(w.pass().is_empty());
    assert!(
        matches!(w.e.read_blob(SAVED, &file.digest).unwrap(), BlobRead::Available(b) if b == [0x89; 70_000])
    );
}

/// A feed read for some namespaces lists no chunk, and an app's session always reads some.
#[test]
fn a_session_that_reads_some_namespaces_frees_space_too() {
    let mut w = world();
    let mut options = w.options();
    options.namespaces = vec![SAVED.into()];
    w.reopen(options, w.src.listing());
    w.unused();
    assert!(w.checking_pass().is_empty());
    assert_eq!(w.removable().len(), 2);
}

#[test]
fn a_kept_source_keeps_every_file_its_manifest_names() {
    let mut w = world();
    w.write("capture", json!({"id": "item", "title": "A long read"}));
    let original = w.put(b"%PDF-1.7 synthetic", "source", true);
    let metadata = w.put(b"{\"pages\":1}", "source", true);
    let named = |d: &BlobDescriptor| json!({"digest": d.digest, "size": d.size, "mediaType": d.media_type});
    let mut manifest = json!({"id": "pending", "metadata": named(&metadata), "original": named(&original),
        "mediaType": "text/plain", "origin": {"kind": "file"},
        "capturedAt": "2026-11-06T00:00:00Z", "extractionVersion": 1, "coverage": "complete"});
    manifest["id"] = json!(colophon_saved::source_id(&manifest).unwrap());
    w.write(
        "retainSource",
        json!({"id": manifest["id"], "item": "item", "manifest": manifest, "select": true, "expect": null}),
    );
    w.unused();
    w.release(&original, "source");
    w.release(&metadata, "source");
    assert!(w.checking_pass().is_empty());
    let gone = w.removable();
    assert_eq!(gone.len(), 2, "only the image's chunks");
    for path in &gone {
        w.src.remove(path);
    }
    for file in [&original, &metadata] {
        assert!(matches!(
            w.e.read_blob(SAVED, &file.digest).unwrap(),
            BlobRead::Available(_)
        ));
    }
    // Needed and missing, a required one is still downloaded.
    for path in w.chunks() {
        w.src.remove(&path);
    }
    assert!(w.pass().is_empty());
    assert_eq!(w.chunks().len(), 2);
}

/// What was proposed and not answered may still be accepted.
#[test]
fn a_waiting_proposal_keeps_the_file_it_names() {
    let mut w = world();
    let file = w.unused();
    let seed = w.host.fresh();
    let payload = json!({"id": "item", "title": file.digest});
    let action =
        w.e.begin_write(SAVED, "capture", payload, Level::Propose, seed)
            .unwrap()
            .unwrap();
    let sigs = w.host.sign(action.steps());
    let written = w.e.finish_write(action, sigs).unwrap();
    w.src.publish_stores(&written.stores);
    assert!(w.checking_pass().is_empty());
    assert!(w.removable().is_empty());
}

/// A build without the module cannot tell what the records use.
#[test]
fn records_this_build_cannot_read_keep_every_file() {
    let mut w = world();
    w.unused();
    let mut options = w.options();
    options.modules = Default::default();
    w.reopen(options, w.src.listing());
    assert!(w.checking_pass().is_empty());
    assert!(w.removable().is_empty());
}

#[test]
fn only_the_home_s_word_in_the_latest_pass_counts() {
    let mut w = world();
    w.unused();
    assert!(w.checking_pass().is_empty());
    assert_eq!(w.removable().len(), 2);

    // A pass that fails takes back what the one before it proved.
    w.s.sim.require_calls = true;
    let home = w.s.home.clone();
    let failed = loop {
        match w.e.exchange_next(&home).unwrap() {
            Step::Done => panic!("the pass should fail"),
            Step::Request(r) if r.url.contains("/changes") => break r,
            Step::Request(r) => {
                let a = w.s.sim.call(&w.host, &r, NOW);
                w.e.exchange_answer(&home, r.ticket, a).unwrap();
            }
            Step::NeedCall(n) => w.e.exchange_provide_call(&home, n.ticket, b"call").unwrap(),
            Step::Waiting => panic!("every request is answered"),
        }
    };
    assert!(w.removable().is_empty(), "a pass is under way");
    let offline = Response {
        status: 503,
        headers: vec![],
        body: vec![],
    };
    w.e.exchange_answer(&home, failed.ticket, offline).unwrap();
    w.e.exchange_abort(&home).unwrap();
    assert!(w.removable().is_empty(), "the pass failed");

    // Nor does a pass given up while the home was still answering.
    w.e.exchange_check_unused(&home).unwrap();
    loop {
        match w.e.exchange_next(&home).unwrap() {
            Step::Request(r) => {
                let a = w.s.sim.call(&w.host, &r, NOW);
                let said = a.status;
                w.e.exchange_answer(&home, r.ticket, a).unwrap();
                if said == 304 {
                    break;
                }
            }
            Step::NeedCall(n) => w.e.exchange_provide_call(&home, n.ticket, b"call").unwrap(),
            _ => panic!("the pass should check"),
        }
    }
    assert!(w.removable().is_empty(), "the pass is not done");
    w.e.exchange_abort(&home).unwrap();
    assert!(w.removable().is_empty(), "the pass was given up");

    // A later pass that did not check takes the proof away too.
    assert!(w.checking_pass().is_empty());
    assert_eq!(w.removable().len(), 2);
    assert!(w.pass().is_empty());
    assert!(w.removable().is_empty());

    // What the home listed before a relaunch is remembered, and proves nothing.
    assert!(w.checking_pass().is_empty());
    assert_eq!(w.removable().len(), 2);
    let saved = w.e.save([21; 32]).unwrap();
    let me = Identity::Member(w.phone.clone());
    let listing = w.src.listing();
    let mut e = Engine::open(w.src.clone(), listing, me, w.options(), Some(&saved), NOW).unwrap();
    let steps = e.begin_unlock_epochs();
    e.finish_unlock_epochs(w.host.answer_epochs(&w.phone, steps))
        .unwrap();
    w.e = e;
    assert!(w.removable().is_empty(), "no pass since the relaunch");
}

#[test]
fn a_fault_anywhere_in_the_pass_keeps_everything() {
    let mut w = world();
    w.unused();
    assert!(w.pass().is_empty());
    w.e.exchange_check_unused(&w.s.home).unwrap();
    let home = w.s.home.clone();
    let mut failed = false;
    loop {
        match w.e.exchange_next(&home).unwrap() {
            Step::Done => break,
            Step::Request(r) => {
                let mut a = w.s.sim.call(&w.host, &r, NOW);
                if r.url.contains("/pending") {
                    a.status = 500;
                    failed = true;
                }
                w.e.exchange_answer(&home, r.ticket, a).unwrap();
            }
            _ => panic!("no call is needed"),
        }
    }
    assert!(failed);
    assert!(w.removable().is_empty());
}

#[test]
fn a_proof_does_not_outlive_the_age_a_head_may_have() {
    let mut w = world();
    w.unused();
    assert!(w.checking_pass().is_empty());
    let age = w.e.account().policy().head_max_age as i64 * SEC;
    let held = w.src.listing();
    assert_eq!(
        w.e.removable_blob_chunks(&held, NOW + age).unwrap().len(),
        2
    );
    assert!(w
        .e
        .removable_blob_chunks(&held, NOW + age + 1)
        .unwrap()
        .is_empty());
}

#[test]
fn a_home_that_lost_a_chunk_is_given_it_again() {
    let mut w = world();
    w.unused();
    assert!(w.pass().is_empty());
    let lost = w.chunks().remove(0);
    w.s.sim.files.remove(&lost);
    w.s.sim.log.retain(|p| *p != lost);
    assert!(w.checking_pass().is_empty());
    let gone = w.removable();
    assert_eq!(gone.len(), 1);
    assert!(!gone.contains(&lost), "this is the last copy");
    assert!(w.checking_pass().is_empty());
    assert!(w.s.sim.files.contains_key(&lost), "uploaded again");
    assert_eq!(w.removable().len(), 2);
}

#[test]
fn a_home_let_go_proves_nothing() {
    let mut w = world();
    w.unused();
    assert!(w.checking_pass().is_empty());
    assert_eq!(w.removable().len(), 2);
    let owner = w.s.f.d.clone();
    let mut ctl = controller_engine(&w.s.f, &w.host, &device_source(&w.s), &owner, NOW);
    let seed = w.host.fresh();
    let removal = ctl
        .account()
        .begin_act(
            "home.remove",
            &json!({"home": w.s.home}),
            vec![],
            std::slice::from_ref(&owner),
            Some(seed),
        )
        .unwrap();
    engine_finish(&mut ctl, &w.host, &w.src, removal);
    assert!(w.removable().is_empty(), "the change is in the store, not loaded");
    w.e.refresh(w.src.listing()).unwrap();
    assert!(w.e.account().homes().iter().all(|h| h.status != "home"));
    assert!(w.removable().is_empty(), "no home of the library holds it");
}

/// Once it let a chunk go, the device can't give it to a home that lacks it.
#[test]
fn a_file_stays_until_every_home_says_it_holds_it() {
    let mut w = world();
    w.unused();
    assert!(w.checking_pass().is_empty());
    assert_eq!(w.removable().len(), 2);
    let base = "https://second.example/v1";
    let (second, request) = home_request(&mut w.host, w.e.account(), 77, base);
    let owner = w.s.f.d.clone();
    let mut ctl = controller_engine(&w.s.f, &w.host, &device_source(&w.s), &owner, NOW);
    let seed = w.host.fresh();
    let raw = decode_base64(&request, 1 << 16).unwrap();
    let (acts, admissions) = home_acts(ctl.account(), &[(base, &raw)]);
    let adding = ctl
        .account()
        .begin_acts_admitting(
            &acts,
            admissions,
            vec![],
            std::slice::from_ref(&owner),
            Some(seed),
        )
        .unwrap();
    engine_finish(&mut ctl, &w.host, &w.src, adding);
    w.e.refresh(w.src.listing()).unwrap();
    assert_eq!(w.e.account().homes().len(), 2);
    let mut sim = SimHome::of_account(ctl.account(), &second, base, NOW);
    assert!(w.checking_pass().is_empty());
    assert!(w.removable().is_empty(), "the second home has not said so");

    // The first pass gives it the chunks, and the next one asks.
    for _ in 0..2 {
        w.e.exchange_check_unused(&second).unwrap();
        let faults = sync_pass(&mut w.e, &w.src, &second, &mut sim, &w.host, NOW);
        assert!(faults.is_empty(), "{faults:?}");
    }
    assert_eq!(w.removable().len(), 2);
}

/// Whoever may publish a file writes its chunks' paths, and could write those of another file.
#[test]
fn a_manifest_that_names_a_chunk_of_something_else_does_not_free_it() {
    let mut w = world();
    let own = w.put(&[0x55; 100], "image", false);
    let mut manifest = match w.e.blob_manifest(SAVED, &own.digest).unwrap() {
        Outcome::Success { value, .. } => serde_json::to_value(value).unwrap(),
        Outcome::Failure { reason, .. } => panic!("{reason}"),
    };
    w.release(&own, "image");
    // What another library in the same store holds, or a namespace this session doesn't read.
    let theirs = b"sealed for something else".to_vec();
    let path = format!("blobs/{}", sha_hex(&theirs));
    w.src.put(&path, theirs.clone());
    w.s.sim.files.insert(path.clone(), theirs);
    manifest["chunks"][0]["path"] = json!(path);
    manifest["descriptor"]["digest"] = json!(sha_hex(b"no such content"));
    let digest = manifest["descriptor"]["digest"].clone();
    w.write("colophon.blobPublish", json!({"manifest": manifest, "reference": "image"}));
    w.write(
        "colophon.blobReference",
        json!({"digest": digest, "reference": "image", "retain": false}),
    );
    w.e.refresh(w.src.listing()).unwrap();
    let forged = w.e.blob_manifest(SAVED, digest.as_str().unwrap()).unwrap();
    assert!(
        matches!(forged, Outcome::Success { value, .. } if value.chunks[0].path == path),
        "the library took the manifest"
    );
    assert!(w.checking_pass().is_empty());
    let gone = w.removable();
    assert_eq!(gone.len(), 1, "only the file's own chunk");
    assert!(!gone.contains(&path));
}

#[test]
fn a_record_that_could_not_be_read_keeps_everything() {
    let mut w = world();
    let file = w.unused();
    w.write(
        "colophon.blobReference",
        json!({"digest": file.digest, "reference": "again", "retain": true}),
    );
    assert!(w.pass().is_empty());
    // The one record that uses the file is listed and cannot be read at the open.
    let again = w
        .src
        .listing()
        .into_iter()
        .filter(|p| p.starts_with("ops/"))
        .max_by_key(|p| p.split('/').next_back().map(str::to_string))
        .unwrap();
    let bytes = w.src.get(&again).unwrap();
    let listing = w.src.listing();
    w.src.remove(&again);
    w.reopen(w.options(), listing);
    w.src.put(&again, bytes);
    w.checking_pass();
    assert!(w.removable().is_empty());
}

/// Even when it was read later: this open skipped something, and only a fresh one is complete.
#[test]
fn after_a_failed_read_only_a_fresh_open_frees_space() {
    let mut w = world();
    w.unused();
    let listing = w.src.listing();
    let one = listing.iter().find(|p| p.starts_with("ops/")).unwrap();
    let bytes = w.src.get(one).unwrap();
    w.src.remove(one);
    w.reopen(w.options(), listing.clone());
    w.src.put(one, bytes);
    assert!(w.checking_pass().is_empty());
    assert!(w.removable().is_empty());
    w.reopen(w.options(), w.src.listing());
    assert!(w.checking_pass().is_empty());
    assert_eq!(w.removable().len(), 2);
}

#[test]
fn a_reference_another_app_stored_meanwhile_keeps_the_file() {
    let mut w = world();
    let file = w.unused();
    assert!(w.checking_pass().is_empty());
    assert_eq!(w.removable().len(), 2);
    // Another app on the same folder uses the file again: this engine has not read that yet.
    let mut app = member_engine(&w.s.f, &w.host, &w.src, &w.other, NOW);
    engine_write(
        &mut app,
        &mut w.host,
        &w.src,
        SAVED,
        "colophon.blobReference",
        json!({"digest": file.digest, "reference": "again", "retain": true}),
    );
    assert!(w.removable().is_empty(), "the store holds more than was loaded");
    w.e.refresh(w.src.listing()).unwrap();
    assert!(w.removable().is_empty(), "in use");
}

/// The release is in the engine and not in the store: a crash now would bring the reference back.
#[test]
fn a_release_that_is_not_stored_yet_keeps_the_file() {
    let mut w = world();
    let file = w.put(&[0x89; 70_000], "image", false);
    assert!(w.pass().is_empty());
    let before = w.src.listing();
    w.release(&file, "image");
    assert!(w.checking_pass().is_empty());
    assert_eq!(w.removable().len(), 2);
    assert!(w.e.removable_blob_chunks(&before, NOW).unwrap().is_empty());
}

#[test]
fn a_file_put_again_gets_back_exactly_the_chunks_its_manifest_names() {
    let mut w = world();
    let content: Vec<u8> = (0..70_000u32).map(|n| (n % 251) as u8).collect();
    let file = w.put(&content, "image", false);
    let before: Vec<_> = w
        .chunks()
        .into_iter()
        .map(|p| (p.clone(), w.src.get(&p).unwrap()))
        .collect();
    for (path, _) in &before {
        w.src.remove(path);
    }
    for (index, piece) in content.chunks(CHUNK_BYTES).enumerate() {
        match w.e.reseal_blob_chunk(SAVED, &file.digest, index, piece).unwrap() {
            Outcome::Success { value: (path, bytes), .. } => w.src.put(&path, bytes),
            Outcome::Failure { reason, .. } => panic!("{reason}"),
        }
    }
    for (path, bytes) in &before {
        assert_eq!(w.src.get(path).as_ref(), Some(bytes));
    }
    assert!(w
        .e
        .reseal_blob_chunk(SAVED, &file.digest, 0, b"other content")
        .is_err());
    assert!(w
        .e
        .reseal_blob_chunk(SAVED, &file.digest, 2, &content[..10])
        .is_err());
}
