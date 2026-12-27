//! The 1.0 format, held to `conformance/1.0/format.json` and its signed law cases.
//!
//! * the list and the source name the same version markers, both ways;
//! * the reader knows exactly the authority entry kinds the list names;
//! * the law cases on disk are the ones the generator builds, and the core answers each as it
//!   says;
//! * the format can be frozen only when nothing is open and nothing is retiring, and once it is,
//!   every pinned file is locked.
//!
//! ```sh
//! COLOPHON_WRITE_V1=vectors cargo test -p colophon-core --test v1_format   # rewrite the cases
//! COLOPHON_WRITE_V1=lock cargo test -p colophon-core --test v1_format      # after the freeze
//! ```
#![allow(clippy::unwrap_used)]
#[allow(dead_code)]
#[macro_use]
#[path = "v5_candidate/kit.rs"]
mod kit;
#[path = "v1_format/cases.rs"]
mod cases;
#[path = "v1_format/damage.rs"]
mod damage;

use colophon_core::imports::{read_batch, Written};
use colophon_core::v05::encoding::{bounds, parse_date};
use colophon_core::v05::history::home::{admit, authority_receipts, HomeState};
use colophon_core::v05::history::law::{enact_body, always_recorded, VerifiedLibraries, OPERATIONS};
use colophon_core::v05::history::{verify_history, Objects, Persisted, Stop};
use colophon_core::model::Outcome;
use colophon_core::v05::account::{Account, Incoming, EpochSecret, Identity};
use colophon_core::v05::records::{judge_records, operation_path, EpochKeys, HeldRecord, ProposalState, RecordAuthority};
use colophon_core::v05::vault::EcdhOutput;
use colophon_core::v05::Failure;
use colophon_law::file;
use colophon_law::rules::{self, Answer};
use kit::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn home() -> PathBuf {
    conformance().join("1.0")
}
fn format() -> Value {
    serde_json::from_slice(&std::fs::read(home().join("format.json")).unwrap()).unwrap()
}
fn writes(what: &str) -> bool {
    std::env::var("COLOPHON_WRITE_V1").as_deref() == Ok(what)
}
fn strings(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_owned())
        .collect()
}
fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, out);
        } else {
            out.push(path);
        }
    }
    out.sort();
}
/// Every shipped Rust source file of the workspace.
fn sources() -> Vec<String> {
    let mut found = Vec::new();
    for krate in std::fs::read_dir(repo().join("crates")).unwrap() {
        let src = krate.unwrap().path().join("src");
        if src.is_dir() {
            files(&src, &mut found);
        }
    }
    found
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .map(|p| std::fs::read_to_string(p).unwrap())
        .collect()
}

/// The shipped sources in other languages: the SDKs' own, and the relay's. What is generated from Rust says nothing new.
fn other_sources() -> Vec<String> {
    let mut found = Vec::new();
    for folder in ["relay", "js/src", "swift/Sources", "sdk/kotlin/src/main"] {
        let out = std::process::Command::new("git")
            .args(["ls-files", "-z", "--", folder])
            .current_dir(repo())
            .output()
            .expect("git lists the sources");
        found.extend(String::from_utf8(out.stdout).unwrap().split('\0').map(|p| repo().join(p)));
    }
    let shipped = |p: &PathBuf| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        p.extension().is_some_and(|e| ["js", "mjs", "ts", "swift", "kt"].iter().any(|x| e == *x))
            && !name.contains(".test.")
            && !["test", "tests", "Generated"].iter().any(|dir| p.iter().any(|part| part == *dir))
    };
    let sources: Vec<_> = found.iter().filter(|p| shipped(p)).map(|p| std::fs::read_to_string(p).unwrap()).collect();
    assert!(sources.len() > 50, "the other sources were not found");
    sources
}

/// `colophon…/name/N` or `colophon-law/…/vN` as it stands anywhere in a source file.
fn markers_in(text: &str, out: &mut BTreeSet<String>) {
    for (at, _) in text.match_indices("colophon") {
        let rest = &text[at..];
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || "./-_".contains(c)))
            .unwrap_or(rest.len());
        let mut parts: Vec<&str> = rest[..end]
            .trim_end_matches(['.', '/'])
            .split('/')
            .collect();
        if parts.len() < 2 || parts[0].contains(['.', '_']) {
            continue;
        }
        let last = parts.pop().unwrap();
        let number = last.strip_prefix('v').unwrap_or(last);
        if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) {
            out.insert(format!("{}/{last}", parts.join("/")));
        }
    }
}

/// The other libraries a case has, each verified.
fn held_libraries(held: &Value, now: i64) -> VerifiedLibraries {
    let mut libraries = VerifiedLibraries::default();
    for (id, entries) in held.as_object().into_iter().flatten() {
        let objects = Objects {
            entries: envelopes(Some(entries)),
            ..Objects::default()
        };
        let verdict = verify_history(&objects, &Persisted::default(), now);
        assert!(verdict.stop.is_none(), "library {id}: {:?}", verdict.stop);
        libraries
            .include(&objects, &Persisted::default(), now)
            .unwrap_or_else(|e| panic!("library {id}: {e}"));
    }
    libraries
}

#[test]
fn the_list_names_every_version_marker_the_source_has() {
    let mut found = BTreeSet::new();
    for text in sources().into_iter().chain(other_sources()) {
        markers_in(&text, &mut found);
    }
    let format = format();
    let listed: BTreeSet<String> = format["markers"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let missing: Vec<_> = found.difference(&listed).collect();
    // A marker of libraries from before 1.0 is read only to upgrade them. That reader may leave
    // the source without any change to 1.0.
    let earlier = |name: &str| format["markers"][name] == "earlier";
    let gone: Vec<_> = listed.difference(&found).filter(|name| !earlier(name)).collect();
    assert!(
        missing.is_empty() && gone.is_empty(),
        "conformance/1.0/format.json and the source differ.\n  in the source, not listed: {missing:?}\n  listed, not in the source: {gone:?}"
    );
    for (name, class) in format["markers"].as_object().unwrap() {
        assert!(
            ["signed", "derived", "carried", "local", "earlier"]
                .contains(&class.as_str().unwrap()),
            "{name}: unknown class {class}"
        );
    }
}

/// Whether the reader has a rule for this entry kind. An unknown kind signed by the owner is
/// `newerFormat`; a known one without its fields is something else.
fn reads_kind(genesis: &Chain, kind: &str) -> bool {
    let mut chain = genesis.clone();
    let marker = json!({"protocol": "colophon/authority/6"});
    chain.add(kind, &*A, &ts(60), &*A, Opt::default(), marker);
    let objects = Objects {
        entries: chain.envs.iter().map(env_bytes).collect(),
        ..Objects::default()
    };
    let verdict = verify_history(
        &objects,
        &Persisted::default(),
        parse_date(&ts(120)).unwrap(),
    );
    // A kind only an earlier library may hold is refused by name.
    let left = verdict
        .set_aside
        .values()
        .any(|why| why.detail().contains("a 1.0 library does this"));
    !left
        && !matches!(
            verdict.stop,
            Some(Stop::Failed {
                failure: Failure::NewerFormat(_),
                ..
            })
        )
}

#[test]
fn an_imported_record_names_its_first_writer_as_the_cases_say() {
    let file = std::fs::read(home().join("import/written.json")).unwrap();
    let file: Value = serde_json::from_slice(&file).unwrap();
    let batches: Value = serde_json::from_slice(&std::fs::read(home().join("import/batch.json")).unwrap()).unwrap();
    for case in file["cases"].as_array().unwrap() {
        let mut batch = batches["cases"][0]["payload"].clone();
        batch["evidence"]["written"] = case["written"].clone();
        let read = read_batch("notes", false, &batch);
        let got = if read.is_ok() { "ok" } else { "malformed" };
        assert_eq!(got, case["expect"], "{}", case["why"]);
    }
    assert_eq!(Written::of(&json!({})).unwrap(), None);
    // The same four values as a list are not the closed object.
    let list = json!(["a".repeat(32), "Phone", "device", "2026-12-24T00:00:00.000Z"]);
    assert!(Written::of(&json!({"written": list})).is_err());
}

#[test]
fn an_import_batch_is_read_as_the_cases_say() {
    let file = std::fs::read(home().join("import/batch.json")).unwrap();
    let file: Value = serde_json::from_slice(&file).unwrap();
    for case in file["cases"].as_array().unwrap() {
        let read = read_batch(file["namespace"].as_str().unwrap(), case["suggested"] == true, &case["payload"]);
        let got = if read.is_ok() { "ok" } else { "malformed" };
        assert_eq!(got, case["expect"], "{}", case["why"]);
        // Written again it is the same, so nothing a reader drops was in it.
        if let Ok(batch) = read {
            assert_eq!(json!(batch), case["payload"], "{}", case["why"]);
        }
    }
}

/// A record nobody can read yet keeps what an import brought from being taken back, except where an
/// agent wrote it in a form of its own making: whoever may only suggest would stop the owner.
/// A request, a head and a member link have the fields `signed` lists: without any one of them it is none.
#[test]
fn what_is_signed_beside_the_history_has_the_fields_listed() {
    use colophon_core::v05::heads::{verify_head, HeadContext};
    use colophon_core::v05::{ids::AccountId, member_link::MemberLink, members::Request};
    let account = "ab".repeat(32);
    let (day, id) = ("2026-11-11T08:00:00Z", AccountId::parse(&account).unwrap());
    let homes = [(A.id.clone(), A.point.clone())];
    let history = [account.clone()];
    let context = HeadContext { account: &id, history: &history, homes: &homes, now_ms: parse_date(day).unwrap() };
    let request = json!({"protocol": "colophon/request/5", "account": account, "label": "Phone", "kind": "server", "created": day,
        "member": {"signing": b64(&A.point), "agreement": b64(&B.point)}, "terms": {"serves": ["home"]},
        "custody": "hardware", "operator": "me", "service": {"endpoints": ["https://home.example/v1"]}});
    let head = json!({"protocol": "colophon/head/5", "account": account, "authority": {"seq": 1, "digest": account}, "issued": day, "by": A.id});
    let link = json!({"protocol": "colophon/member.link/1", "person": account, "project": account, "member": B.id, "home": "",
        "by": A.id, "seq": 1, "head": account});
    let canon = |v: &Value| colophon_core::v05::encoding::canonical(v).unwrap();
    let read = |body: &Value| {
        let signed = envelope(body, &A);
        match body.get("protocol").and_then(Value::as_str).unwrap_or_default() {
            "colophon/request/5" => Request::parse(&canon(&signed), false).map(drop),
            "colophon/head/5" => verify_head(&canon(&signed), context).map(drop),
            _ => MemberLink::parse(&signed).map(drop),
        }
    };
    let listed = &format()["signed"]["fields"];
    for whole in [request, head, link] {
        let marker = whole["protocol"].as_str().unwrap();
        let (required, optional) = (strings(&listed[marker]["required"]), strings(&listed[marker]["optional"]));
        let fields: BTreeSet<String> = whole.as_object().unwrap().keys().cloned().collect();
        assert_eq!(fields, required.union(&optional).cloned().collect(), "{marker}");
        read(&whole).unwrap_or_else(|e| panic!("{marker}: {e:?}"));
        for field in fields {
            let mut without = whole.clone();
            without.as_object_mut().unwrap().remove(&field);
            // Who serves says where, so of the optional ones this request needs that.
            let needed = required.contains(&field) || field == "service";
            assert_eq!(read(&without).is_err(), needed, "{marker} without {field}");
        }
    }
}

#[test]
fn a_file_has_the_sizes_listed() {
    use colophon_core::blobs::BlobManifest;
    let listed = &format()["files"];
    let (bytes, most) = (listed["chunkBytes"].as_u64().unwrap(), listed["mostChunks"].as_u64().unwrap());
    let digest = "ab".repeat(32);
    let manifest = |chunks: u64, size: u64| {
        let chunk = json!({"path": format!("blobs/{digest}"), "digest": digest, "size": size, "nonce": vec![7; 12]});
        let whole = json!({"descriptor": {"digest": digest, "size": chunks * size, "mediaType": "text/plain"},
            "epoch": 1, "upload": digest, "chunks": vec![chunk; chunks as usize]});
        serde_json::from_value::<BlobManifest>(whole).unwrap().validate().is_ok()
    };
    assert!(manifest(most, bytes) && manifest(1, 1) && manifest(0, bytes));
    assert!(!manifest(most + 1, bytes) && !manifest(1, bytes + 1) && !manifest(1, 0));
}

#[test]
fn an_agents_record_in_a_later_form_holds_up_nothing() {
    let case: Value = serde_json::from_slice(&std::fs::read(home().join("law/record-later.json")).unwrap()).unwrap();
    let objects = Objects { entries: envelopes(case.get("entries")), ..Objects::default() };
    let device = case["reader"]["member"].as_str().unwrap();
    let verdicts = case["expect"]["records"]["verdicts"].as_array().unwrap();
    let mut held_up = Vec::new();
    for (i, record) in held_records(&case).into_iter().enumerate().filter(|(i, _)| verdicts[*i] == "newerFormat") {
        let header = body_json(&case["records"][i]);
        if opened(&case, &objects, vec![record]).take_back_plan(&"5".repeat(64)).is_err() {
            held_up.push((header["author"] == device, header["clock"].clone()));
        }
    }
    // What the section declares in a later language, written and suggested, and the device's own two.
    assert_eq!(held_up, [(false, json!(7)), (false, json!(8)), (true, json!(10)), (true, json!(12))]);
}

#[test]
fn the_reader_knows_exactly_the_entry_kinds_listed() {
    let format = format();
    let entries = &format["entries"];
    let listed: BTreeSet<String> = strings(&entries["staying"])
        .union(&strings(&entries["retiring"]))
        .cloned()
        .collect();
    for part in entries["retiringInPart"].as_object().unwrap().keys() {
        assert!(
            strings(&entries["staying"]).contains(part),
            "{part} stays in part"
        );
    }
    // Every word the source quotes is tried as a kind, so a kind the list forgot is found.
    let mut words = listed.clone();
    for text in sources() {
        for word in text.split('"') {
            let plain = word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.');
            if plain && word.len() <= 40 && word.starts_with(|c: char| c.is_ascii_lowercase()) {
                words.insert(word.to_owned());
            }
        }
    }
    let mut genesis_chain = Chain::new();
    let ring = keyring(
        vec![ctrl(&*A, &["approve", "control"], None, json!({}))],
        Kr::default(),
    );
    cases::found(&mut genesis_chain, &ring, &A);
    let read: BTreeSet<String> = words
        .into_iter()
        .filter(|w| reads_kind(&genesis_chain, w))
        .collect();
    assert_eq!(
        read, listed,
        "left: kinds the reader has a rule for; right: kinds listed"
    );
}

/// The marker says which fields the known kinds have, so more of them stops nobody.
#[test]
fn a_known_kind_with_a_field_nobody_has_is_set_aside() {
    let mut chain = Chain::new();
    let controllers = vec![ctrl(&*A, &["approve", "control"], None, json!({}))];
    let mut ring = keyring(controllers, Kr::default());
    cases::found(&mut chain, &ring, &A);
    ring["note"] = json!("more");
    let fields = json!({"protocol": "colophon/authority/6", "keyring": ring});
    chain.add("keyring", &*A, &ts(60), &*A, Opt::default(), fields);
    let entries = chain.envs.iter().map(env_bytes).collect();
    let objects = Objects { entries, ..Objects::default() };
    let verdict = verify_history(&objects, &Persisted::default(), parse_date(&ts(120)).unwrap());
    assert!(verdict.stop.is_none(), "{:?}", verdict.stop);
    let why: Vec<_> = verdict.set_aside.values().map(Failure::code).collect();
    assert_eq!(why, ["malformed"]);
}

#[test]
fn a_request_that_someone_carried_has_the_check_listed() {
    use colophon_core::v05::pairing;
    let listed = &format()["requestCheck"];
    assert_eq!(listed["label"].as_str().unwrap().as_bytes(), pairing::CHECK_LABEL);
    assert_eq!(listed["alphabet"].as_str().unwrap().as_bytes(), pairing::CHECK_ALPHABET);
    assert_eq!(listed["rounds"], pairing::CHECK_ROUNDS);
    let mut read = 0;
    for v in listed["values"].as_array().unwrap() {
        use base64::Engine as _;
        let request = base64::engine::general_purpose::STANDARD.decode(v["request"].as_str().unwrap()).unwrap();
        assert_eq!(pairing::request_check(&request), v["check"], "{v}");
        // A request to join is really signed, so its check is what the approving device shows too.
        let Ok(joins) = colophon_core::v05::members::Request::parse(&request, true) else { continue };
        let now = joins.created_ms;
        let permit = pairing::FailureLimiter::new().permit(now).unwrap();
        assert_eq!(pairing::relayed_request(&joins.account, &request, permit).unwrap().digits(), v["check"], "{v}");
        read += 1;
    }
    assert_eq!((read, listed["values"].as_array().unwrap().len()), (2, 4));
}

#[test]
fn the_bounds_listed_are_the_bounds_read() {
    let b = &format()["bounds"];
    for (name, value) in [
        ("authorityBody", bounds::AUTHORITY_BODY as u64),
        ("importBatch", colophon_core::imports::MAX_BATCH_BYTES as u64),
        ("receiptBody", bounds::RECEIPT_BODY as u64),
        ("receiptEnvelope", bounds::RECEIPT_ENVELOPE as u64),
        ("foundingNonce", colophon_core::v05::history::law::MAX_NONCE_BYTES as u64),
        ("retainedHeads", colophon_core::v05::history::law::MAX_RETAINED_HEADS as u64),
        ("largestInteger", bounds::MAX_INTEGER),
        ("nesting", colophon_core::v05::encoding::MAX_NESTING as u64),
        ("namespaces", colophon_core::v05::history::MAX_NAMESPACES as u64),
        ("foundingKeys", colophon_core::v05::history::keyring::MAX_CONTROLLERS as u64),
        ("forkSides", colophon_core::v05::history::MAX_FORK_SIDES as u64),
        ("slots", colophon_core::v05::history::keyring::MAX_SLOTS as u64),
    ] {
        assert_eq!(b[name], value, "{name}");
    }
    use colophon_core::v05::history::law::{DAY_EIGHTHS, IDLE_CANCEL, OWN_SESSIONS, OWN_SESSIONS_A_DAY, RENEW};
    let mut shares = json!({"cancelNothing": IDLE_CANCEL, "ownSessions": OWN_SESSIONS, "renew": RENEW});
    for (operation, eighths) in DAY_EIGHTHS {
        shares[*operation] = json!(eighths);
    }
    assert_eq!(format()["founding"]["rateEighths"], shares);
    assert_eq!(format()["founding"]["ownSessionsADay"], OWN_SESSIONS_A_DAY);
    use colophon_law::model::{LATER_KIND, STRUCTURAL};
    assert_eq!(format()["law"]["unnamed"], json!({"sensitive": STRUCTURAL, "laterKind": LATER_KIND}));
    assert_eq!(format()["law"]["version"], file::LANGUAGE_VERSION);
    assert_eq!(format()["fork"]["act"], colophon_core::v05::history::law::LAW_SETTLE);
    // What a library of this format asks of its readers. What a build reads goes on rising.
    assert_eq!(format()["reads"], colophon_core::v05::readers::V1_ASKS);
    use colophon_core::v05::suggest;
    let suggestion = &format()["suggestion"];
    assert_eq!(suggestion["kind"], suggest::KIND);
    assert_eq!([&suggestion["most"], &suggestion["largest"], &suggestion["longestText"]], [suggest::MAX_CHILDREN, suggest::MAX_BYTES, suggest::MAX_TEXT]);
    let rule = &format()["rule"];
    assert_eq!(rule["format"], rules::RULE_FORMAT);
    assert_eq!(rule["documentBytes"], rules::MAX_DOCUMENT);
    assert_eq!(rule["mostInOneLaw"], colophon_core::v05::history::law::RULES);
    assert_eq!(rule["mostAsked"], colophon_core::v05::history::law::MOST_ASKED);
    assert_eq!(rule["engines"].as_object().unwrap().keys().collect::<Vec<_>>(), [rules::CEDAR]);
    let operations: serde_json::Map<String, Value> = OPERATIONS
        .iter()
        .map(|(name, required, optional)| ((*name).into(), json!({"required": required, "optional": optional})))
        .collect();
    assert_eq!(format()["lawEntry"]["operations"], Value::Object(operations));
}

#[test]
fn the_law_cases_are_the_ones_the_generator_builds() {
    on_disk_as_built("law", &cases::build(&format()));
    on_disk_as_built("second/cases", &cases::second::build());
}
fn on_disk_as_built(folder: &str, built: &BTreeMap<String, Vec<u8>>) {
    let dir = home().join(folder);
    let mut on_disk = Vec::new();
    files(&dir, &mut on_disk);
    if writes("vectors") {
        on_disk
            .iter()
            .for_each(|p| std::fs::remove_file(p).unwrap());
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in built {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        return;
    }
    let on_disk: BTreeMap<String, Vec<u8>> = on_disk
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_owned(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();
    let names = |m: &BTreeMap<String, Vec<u8>>| m.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(&on_disk), names(built));
    // As values: the order of fields in the text depends on what else is in the build. What is
    // signed or digested is text inside them, and that is compared as it is.
    let read = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
    for (name, bytes) in built {
        assert!(
            read(&on_disk[name]) == read(bytes),
            "{name} differs from what the generator builds"
        );
    }
}

fn envelopes(v: Option<&Value>) -> Vec<Vec<u8>> {
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(env_bytes)
        .collect()
}

/// The core's answer to a case, in the form the case states it.
fn answer(case: &Value) -> Value {
    let now = parse_date(case["now"].as_str().unwrap()).unwrap();
    let libraries = held_libraries(&case["libraries"], now);
    let objects = Objects {
        entries: envelopes(case.get("entries")),
        pending: envelopes(case.get("receipts")),
        heads: envelopes(case.get("heads")),
        ..Objects::default()
    };
    let verdict = verify_history(&objects, &Persisted::from_libraries(&libraries), now);
    // The order in which entries arrive never matters.
    let mut reversed = objects.clone();
    reversed.entries.reverse();
    reversed.pending.reverse();
    let again = verify_history(&reversed, &Persisted::from_libraries(&libraries), now);
    assert_eq!(
        (&verdict.branch, &verdict.set_aside),
        (&again.branch, &again.set_aside)
    );

    let state = verdict.state.as_ref().unwrap();
    let waiting: Vec<String> = state.waiting_proposals().into_iter().map(|(id, ..)| id).collect();
    let mut members: Vec<String> = state
        .members()
        .iter()
        .map(|m| m.request.member_id())
        .filter(|id| state.member_granted_at(id, false, state.last_issued_ms()))
        .collect();
    members.sort();
    let answers: Vec<Value> = case["expect"]["answers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|q| {
            let keys: Vec<String> = strings(&q["keys"]).into_iter().collect();
            let at = parse_date(q["at"].as_str().unwrap()).unwrap();
            let mut q = q.clone();
            q["allowed"] = match state.answer_at(&keys, q["act"].as_str().unwrap(), at) {
                Answer::Unknown => json!("cannot tell"),
                answer => json!(answer == Answer::Yes),
            };
            q
        })
        .collect();
    let newer_kinds: BTreeMap<_, Vec<_>> = state
        .namespaces()
        .iter()
        .filter_map(|ns| Some((ns, state.kinds(ns)?)))
        .map(|(ns, kinds)| (ns, kinds.iter().filter(|k| !k.readable()).map(|k| &k.name).collect()))
        .filter(|(_, names): &(_, Vec<_>)| !names.is_empty())
        .collect();
    let readers = case["expect"].get("readers").map(|asked| readers(&objects, now, asked));
    let law = file::law_json(state.law_in_force());
    let mut ended: Vec<_> =
        state.ended_grants().iter().map(|e| (&e.account, &e.grant, e.since)).collect();
    ended.sort();
    json!({
        "ended": ended.into_iter().map(|(account, grant, since)| json!({"account": account, "grant": grant, "since": since})).collect::<Vec<_>>(),
        "result": match &verdict.stop {
            None => "ok".to_owned(),
            Some(Stop::Held { .. }) => "held".to_owned(),
            Some(Stop::Failed { failure, .. }) => failure.code(),
            Some(Stop::Fork { .. }) => "fork".to_owned(),
        },
        "library": state.account().as_str(),
        "branch": verdict.branch,
        "setAside": verdict.set_aside.iter().map(|(d, f)| (d.clone(), json!(f.code()))).collect::<serde_json::Map<_, _>>(),
        "lawDigest": sha(&canonical(&law)),
        "law": law,
        "waiting": waiting,
        "owned": state.owned_laws_in_force().iter().map(|(id, l)| (id.clone(), file::law_json(l))).collect::<serde_json::Map<_, _>>(),
        "members": members,
        "answers": answers,
        "epochs": epochs(&verdict.branch, &objects),
        "readers": readers,
        "newerKinds": newer_kinds,
        "records": case.get("records").map(|_| records(case, &objects)),
    })
}

/// What the member who reads a case's records gets from its key and the point of a seal.
fn agreed(case: &Value, point: &[u8]) -> EcdhOutput {
    let own = p256::SecretKey::from_slice(&unb64(case["reader"]["agreement"].as_str().unwrap())).unwrap();
    let point = p256::PublicKey::from_sec1_bytes(point).unwrap();
    let secret = p256::ecdh::diffie_hellman(own.to_nonzero_scalar(), point.as_affine());
    EcdhOutput::from_host(secret.raw_secret_bytes().as_slice()).unwrap()
}
fn held_records(case: &Value) -> Vec<HeldRecord> {
    let held = |bytes: Vec<u8>| {
        let h = body_json(&serde_json::from_slice(&bytes).unwrap());
        let text = |field: &str| h[field].as_str().unwrap_or_default().to_owned();
        let path = operation_path(&text("author"), &text("namespace"), h["clock"].as_u64().unwrap_or(0), &text("id"));
        HeldRecord { path, bytes }
    };
    envelopes(case.get("records")).into_iter().map(held).collect()
}
/// The library of a case as who reads it opens it, with these records.
fn opened(case: &Value, objects: &Objects, records: Vec<HeldRecord>) -> Account {
    let now = parse_date(case["now"].as_str().unwrap()).unwrap();
    let member = Identity::Member(case["reader"]["member"].as_str().unwrap().into());
    let mut account = Account::open(objects.clone(), records, None, member, now).unwrap();
    let steps = account.begin_unlock_epochs();
    let secrets = steps.into_iter().map(|step| EpochSecret { shared: agreed(case, &step.peer), step }).collect();
    account.finish_unlock_epochs(secrets).unwrap();
    account
}

/// What the records of a case are, one by one, and what they make together for who reads them: by
/// the judge of single records, and by an account that opens the library.
fn records(case: &Value, objects: &Objects) -> Value {
    let now = parse_date(case["now"].as_str().unwrap()).unwrap();
    let member = case["reader"]["member"].as_str().unwrap();
    let auth = RecordAuthority::from_objects(objects, now).unwrap();
    let mut keys = EpochKeys::new();
    let spaces: BTreeSet<String> = auth.state().namespaces().iter().cloned().collect();
    for space in &spaces {
        for epoch in 1..=auth.epoch_at(space, auth.authority_seq()).unwrap_or(0) {
            for request in auth.epoch_seal_requests(space, epoch, member) {
                keys.insert(auth.open_epoch(space, epoch, member, &agreed(case, &request.enc)).unwrap()).unwrap();
            }
        }
    }
    let mut held = held_records(case);
    let judged = judge_records(&auth, &keys, &held);

    // The account gets them the other way round: the order in which records arrive never matters.
    held.reverse();
    let account = opened(case, objects, held);
    let sections: serde_json::Map<String, Value> = spaces
        .iter()
        .map(|space| {
            let read = account.query(space, "read", json!({})).unwrap();
            let Outcome::Success { value, .. } = read else { panic!("{space} is not read") };
            let read = value.get("value").unwrap_or(&value);
            let mut kinds = serde_json::Map::new();
            for (kind, rows) in ["records", "items"].iter().filter_map(|of| read[of].as_object()).flatten() {
                let rows: Vec<Value> = rows.as_array().unwrap().iter()
                    .map(|r| json!({"id": r["id"], "operation": r["updated"]["operation"], "value": r["value"]}))
                    .collect();
                if !rows.is_empty() {
                    kinds.insert(kind.clone(), json!(rows));
                }
            }
            let proposals: BTreeMap<_, _> = judged.proposals.iter().filter(|p| p.namespace == *space).map(|p| (&p.id, match p.state {
                ProposalState::Pending => "pending",
                ProposalState::Accepted { .. } => "accepted",
                ProposalState::Declined { .. } => "declined",
            })).collect();
            (space.clone(), json!({"records": kinds, "proposals": proposals, "withoutEffect": read["invalid"]}))
        })
        .collect();
    let verdicts: Vec<String> = judged.records.iter().map(|r| r.outcome.code()).collect();
    json!({"verdicts": verdicts, "sections": sections})
}

/// Records and entries arrive one at a time, in several orders, and are judged as they come. In the end every
/// reader says what the case says, and on the way each says what one would that opened the library with the same.
#[test]
fn records_that_arrive_in_any_order_end_the_same() {
    let mut dice = damage::Dice::seeded(41);
    let mut asked = 0;
    for file in std::fs::read_dir(home().join("law")).unwrap() {
        let path = file.unwrap().path();
        if !path.file_name().unwrap().to_str().unwrap().starts_with("clock-") {
            continue;
        }
        asked += 1;
        let case: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let now = parse_date(case["now"].as_str().unwrap()).unwrap();
        let entries = envelopes(case.get("entries"));
        let records = held_records(&case);
        let expected: Vec<String> = serde_json::from_value(case["expect"]["records"]["verdicts"].clone()).unwrap();
        for round in 0..12 {
            // Every other time the last entry comes among the records, which is where a member is put out.
            let late = round % 2 == 1;
            let first = entries.len() - usize::from(late);
            let objects = Objects { entries: entries[..first].to_vec(), ..Objects::default() };
            let mut account = opened(&case, &objects, vec![]);
            let mut order: Vec<Option<usize>> = (0..records.len()).map(Some).collect();
            if late {
                order.push(None);
            }
            for i in (1..order.len()).rev() {
                order.swap(i, dice.below(i + 1));
            }
            for next in order {
                let incoming = match next {
                    Some(i) => Incoming { records: vec![records[i].clone()], ..Incoming::default() },
                    None => Incoming {
                        objects: Objects { entries: entries[first..].to_vec(), ..Objects::default() },
                        ..Incoming::default()
                    },
                };
                account.merge(incoming, now).unwrap();
                account.verify_derivation().unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            }
            // A record by nobody of the library waits outside it, in case an entry lets its writer in.
            let of = |r: &HeldRecord| account.verdict_of(&r.path, &r.bytes).unwrap_or_else(|| "refused:notGranted".into());
            let says: Vec<String> = records.iter().map(of).collect();
            assert_eq!(says, expected, "{} in round {round}", path.display());
        }
    }
    assert!(asked >= 6, "the cases for clocks are there");
}

#[test]
fn the_operations_a_home_records_are_the_ones_listed() {
    if writes("vectors") {
        return;
    }
    let entry = &format()["lawEntry"];
    let recorded = strings(&entry["recorded"]["operations"]);
    for operation in entry["operations"].as_object().unwrap().keys() {
        let path = home().join(format!("law/fields-{operation}.json"));
        let case: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let last = &case["expect"]["branch"].as_array().unwrap().last().unwrap().clone();
        let entries = case["entries"].as_array().unwrap();
        let env = entries.iter().find(|e| json!(sha(&body_of(e))) == *last).unwrap();
        let always = always_recorded(&env_bytes(env));
        assert_eq!(always, recorded.contains(operation), "{operation}");
    }
}

/// The case's history up to entry `n`, with the receipts beside it.
fn first(case: &Value, n: usize) -> Objects {
    let entries = envelopes(case.get("entries")).into_iter().take(n).collect();
    Objects { entries, pending: envelopes(case.get("receipts")), ..Objects::default() }
}
fn at(seconds: i64) -> i64 {
    parse_date(&ts(seconds)).unwrap()
}
fn law_case(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(home().join(format!("law/{name}.json"))).unwrap()).unwrap()
}

/// Whoever writes the enactment writes the same one: from the earliest receipt, with the low
/// form of its signature, at its one time.
#[test]
fn an_enactment_is_written_one_way() {
    if writes("vectors") {
        return;
    }
    let case = law_case("delay-enacted");
    let n = case["expect"]["branch"].as_array().unwrap().len();
    let good = &case["entries"][n - 1];
    let state = verify_history(&first(&case, n - 1), &Persisted::default(), at(86_400)).state.unwrap();
    let id = fstr(good, "proposal");
    let carried: Value = serde_json::from_slice(&unb64(&fstr(good, "receipt"))).unwrap();
    let key = derived("v1/home");
    let mut later = body_json(&carried);
    later["received"] = json!(ts(170));
    let receipts = [envelope(&later, &key), cases::form(&carried, true)].map(|r| env_bytes(&r));
    let written = |receipts: &[Vec<u8>], seconds: i64| enact_body(&state, receipts, &id, at(seconds));
    assert_eq!(written(&receipts, 86_400).unwrap(), body_of(good));
    assert_eq!(written(&receipts, 250).unwrap(), body_of(good));
    assert!(written(&receipts, 249).is_err(), "the wait is not over");
    assert!(written(&[], 86_400).is_err(), "nobody recorded it");
}

/// An act is read only with its receipt, so a home keeps it, serves it with the entry, and a
/// home that starts from what a reader was served has it too.
#[test]
fn a_home_takes_an_enactment_long_after_its_time_and_passes_receipts_on() {
    if writes("vectors") {
        return;
    }
    let case = law_case("enactment-beside-a-signed-entry");
    let n = case["expect"]["branch"].as_array().unwrap().len();
    let entries = envelopes(case.get("entries"));
    let act = sha(&body_of(&case["entries"][n - 2]));
    let now = ts(86_400);
    let mut held = first(&case, n - 1);
    for _ in 0..2 {
        let state = HomeState::new(derived("v1/home").id, &held, vec![], at(86_400)).unwrap();
        let taken = admit(&state, &entries[n - 1], &now);
        assert!(taken.result.is_ok(), "{:?}", taken.result);
        let kept = taken.state.persisted().unwrap().objects().unwrap().clone();
        let page = authority_receipts(&entries[n - 2..n], &kept.pending);
        assert!(page.iter().any(|r| fstr(&serde_json::from_slice(r).unwrap(), "object") == act));
        // A new device has the entries and the receipts served with them, and nothing else.
        let served = authority_receipts(&entries[..n], &kept.pending).into_iter().cloned().collect();
        let device = Objects { entries: entries[..n].to_vec(), pending: served, ..Objects::default() };
        let read = verify_history(&device, &Persisted::default(), at(86_400));
        assert_eq!(json!(read.branch), case["expect"]["branch"]);
        held = Objects { entries: entries[..n - 1].to_vec(), ..device };
    }
}

/// A home that holds another receipt of the last entry than the next one was built on, as after it
/// was put back from a backup, takes that one all the same.
#[test]
fn a_home_takes_an_entry_built_on_a_receipt_it_does_not_hold() {
    if writes("vectors") {
        return;
    }
    for (name, now) in [
        ("recorded-named-and-not-held", 620),
        ("recorded-named-second-changes-what-it-did-earlier-held", 595),
        ("recorded-named-first-changes-what-it-did-later-held", 595),
    ] {
        let case = law_case(name);
        let n = case["entries"].as_array().unwrap().len();
        let state = HomeState::new(derived("v1/home").id, &first(&case, n - 1), vec![], at(now)).unwrap();
        let next = &case["entries"][n - 1];
        let taken = admit(&state, &env_bytes(next), &ts(now));
        assert!(taken.result.is_ok(), "{name}: {:?}", taken.result);
        let kept = taken.state.persisted().unwrap().objects().unwrap().clone();
        let read = verify_history(&kept, &Persisted::default(), at(now));
        assert_eq!(json!(read.branch), case["expect"]["branch"], "{name}");
        assert_eq!(file::law_json(read.state.unwrap().law_in_force()), case["expect"]["law"], "{name}");
    }
}

/// Each epoch the branch makes, by what its entry calls its key.
fn epochs(branch: &[String], objects: &Objects) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let bodies: BTreeMap<String, Value> = objects
        .entries
        .iter()
        .map(|e| body_of(&serde_json::from_slice(e).unwrap()))
        .filter_map(|body| Some((sha(&body), serde_json::from_slice(&body).ok()?)))
        .collect();
    for made in branch.iter().filter_map(|id| bodies[id]["epochs"].as_array()).flatten() {
        let name = made["check"].as_str().unwrap().to_owned();
        out.entry(made["namespace"].as_str().unwrap().to_owned()).or_default().push(name);
    }
    out
}

/// Whether each reader opens the epoch with one of the shares it was sent.
fn readers(objects: &Objects, now: i64, asked: &Value) -> Vec<Value> {
    let asked = asked.as_array().unwrap();
    // A history that stops is not asked who reads.
    if asked.is_empty() {
        return Vec::new();
    }
    let auth = RecordAuthority::from_objects(objects, now).unwrap();
    let opens = |q: &Value| {
        let text = |field: &str| q[field].as_str().unwrap().to_owned();
        let (namespace, epoch, member) = (text("namespace"), q["epoch"].as_u64().unwrap(), text("member"));
        let agreement = p256::SecretKey::from_slice(&unb64(&text("agreement"))).unwrap();
        auth.epoch_seal_requests(&namespace, epoch, &member).iter().any(|request| {
            let peer = p256::PublicKey::from_sec1_bytes(&request.enc).unwrap();
            let dh = p256::ecdh::diffie_hellman(agreement.to_nonzero_scalar(), peer.as_affine());
            let dh = EcdhOutput::from_host(dh.raw_secret_bytes().as_slice()).unwrap();
            auth.open_epoch(&namespace, epoch, &member, &dh).is_ok()
        })
    };
    asked.iter().map(|q| { let mut q = q.clone(); q["opens"] = json!(opens(&q)); q }).collect()
}

#[test]
fn the_core_answers_every_law_case() {
    if writes("vectors") {
        return;
    }
    let mut paths = Vec::new();
    files(&home().join("law"), &mut paths);
    let results = strings(&format()["results"]);
    let (mut seen, mut verdicts) = (BTreeSet::new(), BTreeSet::new());
    let mut wrong = Vec::new();
    for path in &paths {
        let name = path.file_stem().unwrap().to_str().unwrap();
        let case: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let (got, want) = (answer(&case), &case["expect"]);
        if want.get("ended").is_none() && got["ended"] != json!([]) {
            wrong.push(format!("{name}: ended: {}, not none", got["ended"]));
        }
        if want.get("newerKinds").is_none() && got["newerKinds"] != json!({}) {
            wrong.push(format!("{name}: newerKinds: {}, not none", got["newerKinds"]));
        }
        for (field, want) in want.as_object().unwrap() {
            if &got[field] == want {
                continue;
            }
            if field == "setAside" {
                let (g, w) = (got[field].as_object().unwrap(), want.as_object().unwrap());
                for id in g.keys().chain(w.keys()).collect::<BTreeSet<_>>() {
                    if g.get(id) != w.get(id) {
                        let at = case["entries"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .position(|e| sha(&env_bytes(e)) == *id);
                        wrong.push(format!(
                            "{name}: entry {at:?}: {:?}, not {:?}",
                            g.get(id),
                            w.get(id)
                        ));
                    }
                }
                continue;
            }
            wrong.push(format!("{name}: {field}: {}\n    not {want}", got[field]));
        }
        assert!(
            want["setAside"].as_object().unwrap().len() < 60,
            "{name}: split it"
        );
        verdicts.extend(got["records"]["verdicts"].as_array().into_iter().flatten().map(|v| v.as_str().unwrap().to_owned()));
        seen.insert(want["result"].as_str().unwrap().to_owned());
        seen.extend(
            want["setAside"]
                .as_object()
                .unwrap()
                .values()
                .map(|v| v.as_str().unwrap().to_owned()),
        );
    }
    assert!(
        wrong.is_empty(),
        "{} differences:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(seen, results, "every listed result has a case");
    assert_eq!(verdicts, strings(&format()["recordResults"]), "every listed verdict on a record has a case");
}

/// The cases that conformance/1.0/second answers beside the core.
#[test]
fn the_core_answers_the_cases_of_the_second_reader() {
    if writes("vectors") {
        return;
    }
    let mut paths = Vec::new();
    files(&home().join("second/cases"), &mut paths);
    assert!(!paths.is_empty());
    let mut wrong = Vec::new();
    for path in &paths {
        let name = path.file_stem().unwrap().to_str().unwrap();
        let case: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let expect = &case["expect"];
        // Without a library there is only what became of its start.
        let got = if expect.get("library").is_some() { answer(&case) } else {
            let objects = Objects { entries: envelopes(case.get("entries")), ..Objects::default() };
            let now = parse_date(case["now"].as_str().unwrap()).unwrap();
            let verdict = verify_history(&objects, &Persisted::default(), now);
            assert!(verdict.state.is_none(), "{name}");
            json!({"result": if matches!(verdict.stop, Some(Stop::Fork { seq: 1 })) { "fork" } else { "nothing" }})
        };
        for (field, want) in expect.as_object().unwrap() {
            if &got[field] != want {
                wrong.push(format!("{name}: {field}: {}\n    not {want}", got[field]));
            }
        }
    }
    assert!(wrong.is_empty(), "{} differences:\n{}", wrong.len(), wrong.join("\n"));
}

/// A reader that kept what it made of a part of the history, and gets the rest later, ends where
/// one that reads the whole at once does: each entry in turn arrives last, and so does each half.
#[test]
fn what_arrives_late_changes_nothing() {
    if writes("vectors") {
        return;
    }
    let mut paths = Vec::new();
    files(&home().join("law"), &mut paths);
    let wrong: Vec<String> = std::thread::scope(|threads| {
        let parts = paths.chunks(paths.len().div_ceil(8)).map(|part| threads.spawn(|| part.iter().flat_map(|p| read_in_parts(p)).collect::<Vec<_>>()));
        parts.collect::<Vec<_>>().into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    assert!(wrong.is_empty(), "{} differences:\n{}", wrong.len(), wrong.join("\n"));
}
/// Where a case ends otherwise when a part of its entries comes late.
fn read_in_parts(path: &std::path::Path) -> Vec<String> {
    let mut wrong = Vec::new();
    let name = path.file_stem().unwrap().to_str().unwrap();
    let case: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let now = parse_date(case["now"].as_str().unwrap()).unwrap();
    let fresh = Persisted::from_libraries(&held_libraries(&case["libraries"], now));
    let all = Objects {
        entries: envelopes(case.get("entries")),
        pending: envelopes(case.get("receipts")),
        heads: envelopes(case.get("heads")),
        ..Objects::default()
    };
    let read = |previous: &Persisted| {
        let v = verify_history(&all, previous, now);
        let law = v.state.as_ref().map(|s| canonical(&file::law_json(s.law_in_force())));
        let stop = v.stop.as_ref().map(|s| match s {
            Stop::Held { .. } => "held".to_owned(),
            Stop::Failed { failure, .. } => failure.code(),
            Stop::Fork { .. } => "fork".to_owned(),
        });
        (v.branch, v.set_aside, law, stop)
    };
    let whole = read(&fresh);
    let n = all.entries.len();
    let mut parts: Vec<(String, Vec<Vec<u8>>)> = (1..n)
        .map(|late| {
            let mut kept = all.entries.clone();
            kept.remove(late);
            (format!("entry {late} late"), kept)
        })
        .collect();
    parts.push(("the second half late".into(), all.entries[..n.div_ceil(2)].to_vec()));
    for (why, entries) in parts {
        for with in [true, false].into_iter().filter(|with| *with || why.contains("half")) {
            let (pending, heads) = if with { (all.pending.clone(), all.heads.clone()) } else { Default::default() };
            let part = Objects { entries: entries.clone(), pending, heads, ..Objects::default() };
            let kept = Persisted::checkpoint(&part, &fresh, now);
            let got = read(&kept);
            if got != whole {
                wrong.push(format!("{name}: {why}, receipts and heads first: {with}: {:?} {:?}, not {:?} {:?}", got.0.len(), got.3, whole.0.len(), whole.3));
            }
        }
    }
    wrong
}

#[test]
fn a_library_starts_with_the_entries_the_cases_say() {
    let path = home().join("founding/genesis.json");
    let built = cases::limits::founding(&format());
    if writes("vectors") {
        return std::fs::write(path, built).unwrap();
    }
    assert!(std::fs::read(path).unwrap() == built, "founding/genesis.json differs from what the generator builds");
    let file: Value = serde_json::from_slice(&built).unwrap();
    let now = parse_date(file["now"].as_str().unwrap()).unwrap();
    for case in file["cases"].as_array().unwrap() {
        let got = founds(&case["entry"], now);
        // The core drops what is no entry at all; the cases say why it is none.
        let got = if got == "nothing read" { "malformed" } else { &got };
        assert_eq!(got, case["expect"], "{}", case["why"]);
    }
}

/// Whether a library may start with this entry: "ok", or what stops it.
fn founds(entry: &Value, now: i64) -> String {
    let objects = Objects { entries: vec![env_bytes(entry)], ..Objects::default() };
    let verdict = verify_history(&objects, &Persisted::default(), now);
    match verdict.stop {
        None if verdict.state.is_none() => "nothing read".to_owned(),
        None => "ok".to_owned(),
        Some(Stop::Held { .. }) => "held".to_owned(),
        Some(Stop::Failed { failure, .. }) => failure.code(),
        Some(Stop::Fork { .. }) => "fork".to_owned(),
    }
}

/// Every file of every pinned suite, and the list itself, by SHA-256.
fn digests(format: &Value) -> BTreeMap<String, String> {
    let root = repo();
    let mut paths = vec![home().join("format.json")];
    for suite in strings(&format["suites"]) {
        match root.join(suite) {
            file if file.is_file() => paths.push(file),
            folder => files(&folder, &mut paths),
        }
    }
    paths
        .iter()
        .map(|p| {
            let rel = p.strip_prefix(&root).unwrap().to_str().unwrap().to_owned();
            (rel, sha(&std::fs::read(p).unwrap()))
        })
        .collect()
}

/// What still stands between this list and a freeze.
fn blockers(format: &Value) -> Vec<String> {
    let mut out: Vec<String> = format["open"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| format!("open: {} (waits for {})", o["id"], o["waitsFor"]))
        .collect();
    let entries = &format["entries"];
    out.extend(
        strings(&entries["retiring"])
            .iter()
            .map(|k| format!("retiring entry: {k}")),
    );
    for (kind, what) in entries["retiringInPart"].as_object().unwrap() {
        out.push(format!("retiring part of {kind}: {what}"));
    }
    out
}

/// The files that changed or went since the lock was written, and those that joined.
fn since_the_lock<'a>(locked: &'a BTreeMap<String, String>, now: &'a BTreeMap<String, String>) -> (Vec<&'a str>, Vec<&'a str>) {
    let moved = locked.iter().filter(|(p, digest)| now.get(*p) != Some(digest)).map(|(p, _)| p.as_str());
    let joined = now.keys().filter(|p| !locked.contains_key(*p)).map(String::as_str);
    (moved.collect(), joined.collect())
}

#[test]
fn a_lock_takes_a_new_case_and_no_change() {
    let files = |all: &[(&str, &str)]| all.iter().map(|(p, d)| (p.to_string(), d.to_string())).collect::<BTreeMap<_, _>>();
    let locked = files(&[("a", "1"), ("b", "2")]);
    assert_eq!(since_the_lock(&locked, &locked), (vec![], vec![]));
    assert_eq!(since_the_lock(&locked, &files(&[("a", "1"), ("b", "2"), ("c", "3")])), (vec![], vec!["c"]));
    assert_eq!(since_the_lock(&locked, &files(&[("a", "1"), ("b", "3")])), (vec!["b"], vec![]));
    assert_eq!(since_the_lock(&locked, &files(&[("a", "1")])), (vec!["b"], vec![]));
    // Everything the format names as part of itself is there, the cases of each rule engine among them.
    let format = format();
    let now = digests(&format);
    for engine in format["ruleEngines"].as_object().unwrap().values() {
        assert!(now.contains_key(engine["cases"].as_str().unwrap()), "{engine}");
    }
    assert!(now.contains_key("conformance/chat-sign-in.json"));
}

#[test]
fn a_frozen_format_has_nothing_open_and_does_not_move() {
    let format = format();
    let lock = home().join("lock.json");
    match format["state"].as_str().unwrap() {
        "candidate" => {
            assert!(!lock.exists(), "a candidate has no lock.json");
            assert!(
                !writes("lock"),
                "set state to \"frozen\" before writing the lock"
            );
            println!("not frozen yet:\n  {}", blockers(&format).join("\n  "));
        }
        "frozen" => {
            let left = blockers(&format);
            assert!(
                left.is_empty(),
                "the format cannot be frozen:\n  {}",
                left.join("\n  ")
            );
            let now = digests(&format);
            let locked: BTreeMap<String, String> = match std::fs::read(&lock) {
                Ok(bytes) => serde_json::from_slice(&bytes).unwrap(),
                Err(_) => {
                    assert!(writes("lock"), "a frozen format has a lock.json");
                    BTreeMap::new()
                }
            };
            let (moved, unlocked) = since_the_lock(&locked, &now);
            assert!(moved.is_empty(), "1.0 is frozen; these files changed or are gone: {moved:?}");
            // A case may join, and is locked from then on like the others.
            if writes("lock") {
                std::fs::write(&lock, serde_json::to_vec_pretty(&now).unwrap()).unwrap();
            } else {
                assert!(unlocked.is_empty(), "lock the cases that joined, with COLOPHON_WRITE_V1=lock: {unlocked:?}");
            }
        }
        other => panic!("unknown state {other}"),
    }
}
