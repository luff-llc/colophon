//! The device machine: launch paths, journey steps and the closed list of reasons
//! (Concordance `foundation.reasons`, `foundation.device-state`).
use colophon_core::device::*;

const NOW: u64 = 1_800_000_000_000;

fn note(library: &str, home: bool) -> DeviceNote {
    DeviceNote {
        library: library.into(),
        member: Some("k1".into()),
        has_home: home,
        joining_kept_from: None,
        owner_passkey: false,
    }
}

fn facts(records: Option<&str>, note: Option<DeviceNote>) -> DeviceFacts {
    DeviceFacts {
        records: RecordsOnDevice {
            present: records.is_some(),
            library: records.map(Into::into),
            damaged: false,
        },
        member_key: note.as_ref().map(|_| "k1".into()),
        note,
        has_owner_key: true,
        test_library: false,
        unfinished_library: false,
        other_apps: OtherApps::default(),
        quiet_passkey_check: true,
    }
}

fn opened(library: &str) -> OpenedLibrary {
    OpenedLibrary {
        library: library.into(),
        member: Some("k1".into()),
        usable: true,
        phase: OpenPhase::Ready,
        removed: None,
        combined_into: false,
        test_ends_ms: None,
        sync: SyncResult {
            finished: true,
            ..Default::default()
        },
        other_apps: vec![],
        first_open_here: false,
    }
}

fn launch(machine: &mut Device, facts: DeviceFacts) -> Step {
    machine.step(DeviceEvent::Launch { facts }, NOW)
}

#[test]
fn first_open_tries_a_passkey_once_then_always_makes_a_library() {
    let mut m = Device::default();
    let s = launch(&mut m, facts(None, None));
    assert_eq!(s.state, DeviceState::SigningIn);
    assert_eq!(s.effects, vec![Effect::TryQuietPasskey]);
    let s = m.step(
        DeviceEvent::PasskeyDone {
            outcome: PasskeyOutcome::Cancelled,
        },
        NOW,
    );
    assert_eq!(s.effects, vec![Effect::MakeLibrary { with_home: false }]);
    assert_eq!(s.notice, Some(Reason::PasskeyCancelledMadeLibrary));
    let s = m.step(
        DeviceEvent::Created {
            library: "L".into(),
        },
        NOW,
    );
    assert_eq!(
        s.state,
        DeviceState::Open {
            library: "L".into(),
            arrival: Arrival::Created
        }
    );
    // Try Again never raises the sheet again.
    let s = launch(&mut m, facts(None, None));
    assert_eq!(s.effects, vec![Effect::MakeLibrary { with_home: false }]);
}

#[test]
fn a_known_library_opens_with_a_short_sync_only_when_it_has_a_home() {
    let mut m = Device::default();
    let s = launch(&mut m, facts(Some("L"), Some(note("L", true))));
    assert_eq!(
        s.effects,
        vec![Effect::OpenLibrary {
            library: "L".into(),
            owner: Owner::OwnerKey,
            sync_briefly_ms: Some(2_000),
            sync_first_ms: Some(10_000),
            switching_from: None
        }]
    );
    let mut behind = opened("L");
    behind.sync = SyncResult {
        behind: true,
        ..Default::default()
    };
    let s = m.step(DeviceEvent::Opened { opened: behind }, NOW);
    assert!(matches!(s.state, DeviceState::Open { .. }));
    assert_eq!(s.notice, Some(Reason::NotSyncing));
    let s = m.step(
        DeviceEvent::LaunchSyncFinished {
            sync: SyncResult {
                finished: true,
                ..Default::default()
            },
            removed: None,
        },
        NOW,
    );
    assert_eq!(s.notice, None);

    let mut m = Device::default();
    let s = launch(&mut m, facts(Some("L"), Some(note("L", false))));
    assert!(matches!(
        &s.effects[0],
        Effect::OpenLibrary {
            sync_briefly_ms: None,
            sync_first_ms: None,
            ..
        }
    ));
    let mut unsynced = opened("L");
    unsynced.sync = SyncResult::default();
    let s = m.step(DeviceEvent::Opened { opened: unsynced }, NOW);
    assert_eq!(
        s.notice, None,
        "a library with no home is never Not Syncing"
    );
}

#[test]
fn another_librarys_records_start_the_journey() {
    let mut m = Device::default();
    let s = launch(&mut m, facts(Some("E"), Some(note("K", true))));
    assert_eq!(
        s.state,
        DeviceState::OtherLibrary {
            earlier: "E".into(),
            kept: "K".into()
        }
    );
    assert_eq!(
        s.effects,
        vec![Effect::ArriveAtPair {
            earlier: "E".into(),
            kept: "K".into()
        }]
    );
}

#[test]
fn records_without_a_key_are_found_records() {
    let mut m = Device::default();
    let s = launch(&mut m, facts(Some("L"), None));
    assert_eq!(s.state, DeviceState::FoundRecords);
}

#[test]
fn offline_waits_by_itself_with_a_backoff_and_retries_on_return() {
    let mut m = Device::default();
    launch(&mut m, facts(Some("L"), Some(note("L", true))));
    let s = m.step(
        DeviceEvent::Failed {
            fault: Fault::Offline,
        },
        NOW,
    );
    assert_eq!(
        s.state,
        DeviceState::CannotOpen {
            reason: Reason::Offline {
                retry_at_ms: Some(NOW + 30_000)
            }
        }
    );
    assert_eq!(
        s.effects,
        vec![Effect::Wake {
            trigger: Trigger::AtOrNetwork {
                at_ms: NOW + 30_000
            }
        }]
    );
    let s = m.step(DeviceEvent::Foreground, NOW);
    assert_eq!(s.effects, vec![Effect::GatherFacts]);
    launch(&mut m, facts(Some("L"), Some(note("L", true))));
    let s = m.step(
        DeviceEvent::Failed {
            fault: Fault::Offline,
        },
        NOW,
    );
    assert!(
        matches!(s.effects[0], Effect::Wake { trigger: Trigger::AtOrNetwork { at_ms } } if at_ms == NOW + 60_000)
    );
}

#[test]
fn removal_locks_and_says_so() {
    let mut m = Device::default();
    launch(&mut m, facts(Some("L"), Some(note("L", true))));
    let mut gone = opened("L");
    gone.removed = Some(Removal {
        since_ms: Some(NOW - 1),
    });
    let s = m.step(DeviceEvent::Opened { opened: gone }, NOW);
    assert_eq!(
        s.state,
        DeviceState::Removed {
            since_ms: Some(NOW - 1),
            can_still_read: true
        }
    );
    assert_eq!(s.effects, vec![Effect::Lock]);
}

#[test]
fn a_failure_behind_an_open_library_is_a_notice_not_a_screen() {
    let mut m = Device::default();
    launch(&mut m, facts(Some("L"), Some(note("L", true))));
    m.step(
        DeviceEvent::Opened {
            opened: opened("L"),
        },
        NOW,
    );
    let s = m.step(
        DeviceEvent::Failed {
            fault: Fault::HomeRefused {
                refusal: HomeRefusal::Full,
            },
        },
        NOW,
    );
    assert!(matches!(s.state, DeviceState::Open { .. }));
    assert_eq!(
        s.notice,
        Some(Reason::HomeRefusedChanges {
            refusal: HomeRefusal::Full
        })
    );
}

#[test]
fn an_unnamed_error_is_shown_honestly_and_logged_as_a_bug() {
    let mut m = Device::default();
    launch(&mut m, facts(Some("L"), Some(note("L", true))));
    let s = m.step(
        DeviceEvent::Failed {
            fault: Fault::Unexpected {
                type_name: "Foo".into(),
            },
        },
        NOW,
    );
    assert_eq!(
        s.effects,
        vec![Effect::LogBug {
            type_name: "Foo".into()
        }]
    );
    let DeviceState::CannotOpen { reason } = s.state else {
        panic!("{:?}", s.state)
    };
    assert!(reason.is_sdk_bug());
    assert_eq!(reason.way_on(), WayOn::TryAgain);
}

#[test]
fn a_test_library_past_its_end_cannot_open() {
    let mut m = Device::default();
    launch(&mut m, facts(Some("L"), Some(note("L", true))));
    let mut ended = opened("L");
    ended.test_ends_ms = Some(NOW - 5);
    let s = m.step(DeviceEvent::Opened { opened: ended }, NOW);
    assert_eq!(
        s.state,
        DeviceState::CannotOpen {
            reason: Reason::TestLibraryEnded { ended_ms: NOW - 5 }
        }
    );
}

#[test]
fn every_reason_has_what_still_works_and_a_way_on() {
    let all = [
        Reason::Offline { retry_at_ms: None },
        Reason::HomeBusy {
            retry_at_ms: Some(1),
        },
        Reason::NotSyncing,
        Reason::HomeRefusedChanges {
            refusal: HomeRefusal::Unnamed,
        },
        Reason::UpdateRequired,
        Reason::CannotFollow { since_ms: 1 },
        Reason::AppAccessEnded {
            since_ms: None,
            removed: false,
        },
        Reason::KeysUnavailable,
        Reason::DeviceFull,
        Reason::StorageUnavailable,
        Reason::HomeGone,
        Reason::HomeShowsLess { retry_at_ms: None },
        Reason::CopyDamaged { home_has_it: true },
        Reason::CopyDamaged { home_has_it: false },
        Reason::TestLibraryEnded { ended_ms: 1 },
        Reason::Removed {
            since_ms: None,
            can_still_read: false,
        },
        Reason::LibraryChanged,
        Reason::PasskeyCancelledMadeLibrary,
        Reason::PasskeyLibraryNotReached,
        Reason::PasskeyNotForLibrary,
        Reason::PasskeyForAnotherLibrary,
        Reason::EarlierHomeUnreachable,
        Reason::KeptHomeUnreachable,
        Reason::BringInStopped,
        Reason::Unexpected {
            type_name: "T".into(),
        },
    ];
    for reason in &all {
        let json = serde_json::to_value(reason).expect("encodes");
        assert!(json["code"].is_string(), "{reason:?} has a code");
        let _ = (reason.still_works(), reason.way_on());
    }
    // Only Not Syncing is a pill.
    assert_eq!(all.iter().filter(|r| r.is_quiet()).count(), 1);
}

#[test]
fn journey_follows_the_librarys_decisions_not_app_files() {
    let keys = JourneyFacts {
        key_devices: vec!["MacBook".into()],
        ..Default::default()
    };
    let none = Decisions::default();
    assert_eq!(
        journey_step(&none, &PlanFacts::default(), &keys, NOW),
        JourneyStep::Found
    );
    let bring = Decisions {
        choice: Some(PairChoice::BringIn),
        ..Default::default()
    };
    let waiting = PlanFacts {
        import_request: Some(ImportRequest {
            state: ImportRequestState::Pending,
            due_ms: Some(NOW + 10),
        }),
        ..Default::default()
    };
    let step = journey_step(&bring, &waiting, &keys, NOW);
    assert_eq!(
        step,
        JourneyStep::Waiting {
            due_ms: NOW + 10,
            finish_on: vec!["MacBook".into()]
        }
    );
    assert_eq!(
        step.next_check(),
        Some(Trigger::AtOrNetwork { at_ms: NOW + 10 }),
        "no 30 s poll"
    );
    let due = journey_step(&bring, &waiting, &keys, NOW + 11);
    assert!(matches!(due, JourneyStep::Approval { expired: false, .. }));
    let done = PlanFacts {
        already_imported: 3,
        everything_in: true,
        ..Default::default()
    };
    assert_eq!(
        journey_step(&bring, &done, &keys, NOW),
        JourneyStep::BroughtIn
    );
    let finished = Decisions {
        brought_in: true,
        ..bring
    };
    assert_eq!(
        journey_step(&finished, &PlanFacts::default(), &keys, NOW),
        JourneyStep::BroughtIn
    );
    assert_eq!(JourneyStep::BroughtIn.next_check(), None);
}

/// The journey over JSON, from a plan as the engine writes it: approval, then bringing in once the
/// device may, then everything in.
#[test]
fn the_journey_steps_from_the_engines_plan() {
    let step = |plan: serde_json::Value| -> serde_json::Value {
        let input = serde_json::json!({
            "decisions": {"choice": "bringIn", "bringing": false, "broughtIn": false},
            "plan": plan, "keys": {"keyDevices": ["MacBook"]}, "nowMs": NOW});
        let out = colophon_core::device::journey_step_json(&serde_json::to_vec(&input).expect("json"))
            .expect("steps");
        serde_json::from_slice(&out).expect("json")
    };
    let operations = serde_json::json!({"notes": {"item": 2}, "reading.books": {"item": 1}});
    let asks = step(serde_json::json!({"operations": operations, "blockers": ["needs access"]}));
    assert_eq!(asks["step"]["kind"], "approval");
    assert_eq!(asks["step"]["route"]["names"][0], "MacBook");
    let may = step(serde_json::json!({"operations": operations, "review": "r", "alreadyImported": 1}));
    assert_eq!((&may["step"]["kind"], &may["canBringIn"]), (&"bringing".into(), &true.into()));
    let done = step(serde_json::json!({"operations": operations, "review": "r", "alreadyImported": 3}));
    assert_eq!(done["step"]["kind"], "broughtIn");
}

#[test]
fn the_json_surface_round_trips_the_machine() {
    let input = serde_json::json!({"event": {"kind": "launch", "facts": {"records": {"present": false}}}, "nowMs": NOW});
    let out = step_json(&serde_json::to_vec(&input).expect("json")).expect("steps");
    let step: serde_json::Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(step["state"]["kind"], "signingIn");
    let again = serde_json::json!({"machine": step["machine"], "event": {"kind": "passkeyDone", "outcome": {"kind": "noPasskey"}}, "nowMs": NOW});
    let out = step_json(&serde_json::to_vec(&again).expect("json")).expect("steps");
    let step: serde_json::Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(step["effects"][0]["kind"], "makeLibrary");
}

/// `conformance/device/reasons.json`: every reason with what still works and its way on, for the
/// Swift and Kotlin acceptance tests (each must give words for every code). `UPDATE_VECTORS=1`
/// rewrites it from the core.
#[test]
fn the_reason_vectors_match_the_core() {
    let reasons = [
        Reason::Offline {
            retry_at_ms: Some(NOW),
        },
        Reason::HomeBusy {
            retry_at_ms: Some(NOW),
        },
        Reason::NotSyncing,
        Reason::HomeRefusedChanges {
            refusal: HomeRefusal::Full,
        },
        Reason::HomeRefusedChanges {
            refusal: HomeRefusal::AccessEnded,
        },
        Reason::HomeRefusedChanges {
            refusal: HomeRefusal::NeedsAccess,
        },
        Reason::HomeRefusedChanges {
            refusal: HomeRefusal::Unnamed,
        },
        Reason::UpdateRequired,
        Reason::CannotFollow {
            since_ms: NOW as i64,
        },
        Reason::AppAccessEnded {
            since_ms: Some(NOW as i64),
            removed: true,
        },
        Reason::AppAccessEnded {
            since_ms: None,
            removed: false,
        },
        Reason::KeysUnavailable,
        Reason::DeviceFull,
        Reason::StorageUnavailable,
        Reason::HomeGone,
        Reason::HomeShowsLess { retry_at_ms: None },
        Reason::CopyDamaged { home_has_it: true },
        Reason::CopyDamaged { home_has_it: false },
        Reason::TestLibraryEnded { ended_ms: NOW },
        Reason::Removed {
            since_ms: Some(NOW),
            can_still_read: true,
        },
        Reason::Removed {
            since_ms: None,
            can_still_read: false,
        },
        Reason::LibraryChanged,
        Reason::PasskeyCancelledMadeLibrary,
        Reason::PasskeyLibraryNotReached,
        Reason::PasskeyNotForLibrary,
        Reason::PasskeyForAnotherLibrary,
        Reason::EarlierHomeUnreachable,
        Reason::KeptHomeUnreachable,
        Reason::BringInStopped,
        Reason::WriteRefused,
        Reason::ChangedSinceSeen,
        Reason::ForAnotherLibrary,
        Reason::InvalidChange,
        Reason::TooManyWaiting,
        Reason::Unexpected {
            type_name: "SomeError".into(),
        },
    ];
    let vectors: Vec<serde_json::Value> = reasons
        .iter()
        .map(|r| {
            serde_json::json!({
                "reason": r,
                "stillWorks": r.still_works(),
                "wayOn": r.way_on(),
                "quiet": r.is_quiet(),
                "bug": r.is_bug(),
            })
        })
        .collect();
    let text = serde_json::to_string_pretty(&vectors).expect("json") + "\n";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/device/reasons.json");
    if std::env::var("UPDATE_VECTORS").is_ok() {
        std::fs::create_dir_all(path.parent().expect("dir")).expect("dir");
        std::fs::write(&path, &text).expect("write");
        return;
    }
    let held = std::fs::read_to_string(&path).expect("conformance/device/reasons.json exists");
    // As values: the order of fields in the text depends on what else is in the build.
    let read = |text: &str| serde_json::from_str::<serde_json::Value>(text).expect("json");
    assert_eq!(
        read(&held),
        read(&text),
        "reasons changed: run with UPDATE_VECTORS=1 and give every platform words for them"
    );
}

#[test]
fn decisions_are_read_only_from_records_this_device_signed() {
    use colophon_core::device::records::*;
    let mine = Decisions {
        choice: Some(PairChoice::Separate),
        bringing: false,
        brought_in: false,
        working: Some(LibrarySide::Earlier),
        closed: None,
    };
    let write = pair_write("me", "E", "K", &mine);
    assert_eq!(write.kind, "pair");
    let held = DeviceRecord {
        id: write.id.clone(),
        author: "me".into(),
        fields: write.fields.clone(),
    };
    assert_eq!(decisions(std::slice::from_ref(&held), "me", "E", "K"), mine);
    assert_eq!(
        decisions(std::slice::from_ref(&held), "me", "E", "another"),
        Decisions::default()
    );
    assert_eq!(
        decisions(std::slice::from_ref(&held), "me", "K", "E"),
        Decisions::default()
    );
    let forged = DeviceRecord {
        author: "someone".into(),
        ..held
    };
    assert_eq!(
        decisions(&[forged], "me", "E", "K"),
        Decisions::default(),
        "another member's record is ignored"
    );
    let closed = Decisions {
        brought_in: true,
        working: Some(LibrarySide::Kept),
        closed: Some("head".into()),
        ..Decisions::default()
    };
    let write = pair_write("me", "E", "K", &closed);
    let held = DeviceRecord {
        id: write.id,
        author: "me".into(),
        fields: write.fields,
    };
    assert_eq!(
        decisions(&[held], "me", "E", "K"),
        closed,
        "the published close's head is kept"
    );
    let n = nudge_write(
        "me",
        &Nudge {
            count: 2,
            last_ms: Some(NOW),
        },
    );
    let n = DeviceRecord {
        id: n.id,
        author: "me".into(),
        fields: n.fields,
    };
    assert_eq!(
        nudge(&[n], "me"),
        Nudge {
            count: 2,
            last_ms: Some(NOW)
        }
    );
}

#[test]
fn the_device_decisions_kinds_are_in_the_catalog() {
    let ns = colophon_core::catalog::namespace("library.devices").expect("declared");
    let names: Vec<String> = ns
        .kinds()
        .iter()
        .map(|k| k["name"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(names, vec!["nudge".to_owned(), "pair".to_owned()]);
    assert!(colophon_core::catalog::default_namespaces().any(|n| n.namespace == "library.devices"));
}

#[test]
fn a_join_that_kept_the_earlier_records_still_waits_after_a_relaunch() {
    for (records, waits) in [("E", true), ("X", false)] {
        let mut m = Device::default();
        let mut joining = note("L", true);
        joining.joining_kept_from = Some("E".into());
        launch(&mut m, facts(Some(records), Some(joining)));
        let s = m.step(DeviceEvent::WaitingForApproval, NOW);
        assert_eq!(
            matches!(s.state, DeviceState::WaitingForDevice { .. }),
            waits,
            "{:?}",
            s.state
        );
    }
}

#[test]
fn a_library_that_lacks_what_its_home_may_have_is_tried_again() {
    let unread = |sync: SyncResult| OpenedLibrary { usable: false, phase: OpenPhase::Other, sync, ..opened("L") };
    let step = |sync: SyncResult| {
        let mut m = Device::default();
        launch(&mut m, facts(Some("L"), Some(note("L", true))));
        m.step(DeviceEvent::Opened { opened: unread(sync) }, NOW)
    };
    let s = step(SyncResult { behind: true, ..Default::default() });
    let DeviceState::CannotOpen { reason: Reason::Offline { retry_at_ms: Some(at) } } = s.state else {
        panic!("{:?}", s.state)
    };
    assert_eq!(s.effects, vec![Effect::Wake { trigger: Trigger::AtOrNetwork { at_ms: at } }]);
    // The sync ended, whatever it brought: asking again brings nothing.
    for sync in [SyncResult { finished: true, ..Default::default() }, SyncResult { unauthorized: true, ..Default::default() }, SyncResult::default()] {
        let mut s = step(sync);
        assert_eq!(s.state, DeviceState::CannotOpen { reason: Reason::LibraryChanged });
        for event in [DeviceEvent::Foreground, DeviceEvent::Wake] {
            assert_eq!(s.machine.step(event, NOW).effects, vec![]);
        }
    }
}

#[test]
fn a_device_that_is_owed_the_librarys_keys_goes_on_asking() {
    let step = |sync: SyncResult| {
        let mut m = Device::default();
        launch(&mut m, facts(Some("L"), Some(note("L", true))));
        let opened = OpenedLibrary { usable: false, phase: OpenPhase::Other, sync, ..opened("L") };
        m.step(DeviceEvent::Opened { opened }, NOW)
    };
    let owed = || SyncResult { keys_owed: true, ..Default::default() };
    // The home wasn't reached: by itself.
    let s = step(owed());
    let DeviceState::CannotOpen { reason: Reason::Offline { retry_at_ms: Some(at) } } = s.state else {
        panic!("{:?}", s.state)
    };
    assert_eq!(s.effects, vec![Effect::Wake { trigger: Trigger::AtOrNetwork { at_ms: at } }]);
    // It answered, and nobody handed them on yet: by itself too, less and less often, and at a return to the app.
    for sync in [SyncResult { finished: true, ..owed() }, SyncResult { unauthorized: true, ..owed() }, SyncResult { refused: Some(HomeRefusal::Full), ..owed() }] {
        for event in [DeviceEvent::Foreground, DeviceEvent::Wake] {
            let mut s = step(sync);
            let at = |s: u64| vec![Effect::Wake { trigger: Trigger::AtOrNetwork { at_ms: NOW + s * 1_000 } }];
            assert_eq!(s.state, DeviceState::CannotOpen { reason: Reason::LibraryChanged });
            assert_eq!(s.effects, at(30));
            assert_eq!(s.machine.step(event, NOW).effects, vec![Effect::GatherFacts]);
            launch(&mut s.machine, facts(Some("L"), Some(note("L", true))));
            let opened = OpenedLibrary { usable: false, phase: OpenPhase::Other, sync, ..opened("L") };
            assert_eq!(s.machine.step(DeviceEvent::Opened { opened }, NOW).effects, at(60));
        }
        // Not once it rests for another cause.
        let mut m = step(sync).machine;
        launch(&mut m, facts(Some("L"), Some(note("L", true))));
        let gone = OpenedLibrary { usable: false, phase: OpenPhase::Other, sync: SyncResult { finished: true, ..Default::default() }, ..opened("L") };
        assert_eq!(m.step(DeviceEvent::Opened { opened: gone }, NOW).effects, vec![]);
        assert_eq!(m.step(DeviceEvent::Foreground, NOW).effects, vec![]);
    }
}

#[test]
fn a_home_that_shows_less_is_said_and_tried_again() {
    let mut m = Device::default();
    launch(&mut m, facts(None, Some(note("L", true))));
    let s = m.step(DeviceEvent::Failed { fault: Fault::HomeShowsLess }, NOW);
    let DeviceState::CannotOpen { reason: Reason::HomeShowsLess { retry_at_ms: Some(at) } } = s.state else {
        panic!("{:?}", s.state)
    };
    assert_eq!(s.effects, vec![Effect::Wake { trigger: Trigger::AtOrNetwork { at_ms: at } }]);
    // The wake, and a return to the app, look at the library again.
    for event in [DeviceEvent::Wake, DeviceEvent::Foreground] {
        let mut m = m.clone();
        assert!(m.step(event, at).effects.contains(&Effect::GatherFacts));
    }
}

#[test]
fn a_copy_that_does_not_check_out_is_said_and_waits_for_the_person() {
    let damaged = |note: Option<DeviceNote>| {
        let mut facts = facts(None, note);
        facts.records = RecordsOnDevice { present: true, library: None, damaged: true };
        facts
    };
    for (known, home_has_it) in [(Some(note("L", true)), true), (Some(note("L", false)), false), (None, false)] {
        let mut m = Device::default();
        let s = launch(&mut m, damaged(known.clone()));
        let reason = Reason::CopyDamaged { home_has_it };
        assert_eq!(s.state, DeviceState::CannotOpen { reason });
        assert_eq!((s.effects, s.notice), (vec![], None));
        // Nothing goes on by itself.
        for event in [DeviceEvent::Wake, DeviceEvent::Foreground] {
            assert_eq!(m.step(event, NOW).effects, vec![]);
        }
        // Once it was set aside, the library opens from its home.
        if home_has_it {
            let s = launch(&mut m, facts(None, known));
            assert!(matches!(s.effects[..], [Effect::OpenLibrary { .. }]), "{:?}", s.effects);
        }
    }
    // A note of a key this device no longer holds gets no copy from the home.
    let mut stale = damaged(Some(note("L", true)));
    stale.member_key = Some("another".into());
    let s = launch(&mut Device::default(), stale);
    assert_eq!(s.state, DeviceState::CannotOpen { reason: Reason::CopyDamaged { home_has_it: false } });
}

#[test]
fn records_from_before_the_devices_key_open_once_the_home_was_heard() {
    let unread = || OpenedLibrary {
        usable: false,
        phase: OpenPhase::WaitingForApproval,
        sync: SyncResult { behind: true, ..Default::default() },
        ..opened("L")
    };
    for event in [DeviceEvent::Wake, DeviceEvent::Foreground] {
        let mut m = Device::default();
        launch(&mut m, facts(Some("L"), Some(note("L", true))));
        let s = m.step(DeviceEvent::Opened { opened: unread() }, NOW);
        assert_eq!(s.state, DeviceState::FoundRecords);
        let at = |s: u64| vec![Effect::Wake { trigger: Trigger::AtOrNetwork { at_ms: NOW + s * 1_000 } }];
        assert_eq!(s.effects, at(30));
        let s = m.step(event, NOW);
        assert_eq!((s.state, s.effects), (DeviceState::FoundRecords, vec![Effect::GatherFacts]));
        // Behind the found records it waits no longer than any other launch, and asks less and less often.
        let s = launch(&mut m, facts(Some("L"), Some(note("L", true))));
        assert!(matches!(s.effects[..], [Effect::OpenLibrary { sync_first_ms: Some(2_000), .. }]), "{:?}", s.effects);
        assert_eq!(m.step(DeviceEvent::Opened { opened: unread() }, NOW).effects, at(60));
        // One that the host starts itself, as after setting the records aside, waits like the first.
        let mut own = m.clone();
        let s = launch(&mut own, facts(Some("L"), Some(note("L", true))));
        assert!(matches!(s.effects[..], [Effect::OpenLibrary { sync_first_ms: Some(10_000), .. }]), "{:?}", s.effects);
        assert_eq!(m.step(DeviceEvent::Wake, NOW).effects, vec![Effect::GatherFacts]);
        launch(&mut m, facts(Some("L"), Some(note("L", true))));
        let s = m.step(DeviceEvent::Opened { opened: opened("L") }, NOW);
        assert!(matches!(s.state, DeviceState::Open { .. }), "{:?}", s.state);
    }
    // A home that answered and doesn't know the device isn't asked again by itself.
    for sync in [
        SyncResult { finished: true, ..Default::default() },
        SyncResult { unauthorized: true, ..Default::default() },
    ] {
        let mut m = Device::default();
        launch(&mut m, facts(Some("L"), Some(note("L", true))));
        let s = m.step(DeviceEvent::Opened { opened: OpenedLibrary { sync, ..unread() } }, NOW);
        assert_eq!(s.effects, vec![Effect::Wake { trigger: Trigger::HomeEventOrForeground }]);
    }
    // A host that finds the device not let in yet says so without opening.
    let mut m = Device::default();
    launch(&mut m, facts(Some("L"), Some(note("L", true))));
    let s = m.step(DeviceEvent::WaitingForApproval, NOW);
    assert_eq!(s.state, DeviceState::FoundRecords);
    assert_eq!(m.step(DeviceEvent::Foreground, NOW).effects, vec![Effect::GatherFacts]);
    // Records that the device has no note for wait for the person, and those of a library with no home for nobody.
    let mut m = Device::default();
    launch(&mut m, facts(Some("L"), Some(note("L", true))));
    m.step(DeviceEvent::Opened { opened: unread() }, NOW);
    assert_eq!(launch(&mut m, facts(Some("L"), None)).state, DeviceState::FoundRecords);
    assert!(m.step(DeviceEvent::Foreground, NOW).effects.is_empty());
    launch(&mut m, facts(Some("L"), Some(note("L", false))));
    let s = m.step(DeviceEvent::Opened { opened: unread() }, NOW);
    assert_eq!((s.state, s.effects), (DeviceState::FoundRecords, vec![]));
    assert!(m.step(DeviceEvent::Wake, NOW).effects.is_empty());
}

#[test]
fn found_records_stay_when_a_try_behind_them_cannot_read_the_device() {
    let unread = || OpenedLibrary {
        usable: false,
        phase: OpenPhase::WaitingForApproval,
        sync: SyncResult { behind: true, ..Default::default() },
        ..opened("L")
    };
    let known = || facts(Some("L"), Some(note("L", true)));
    let found = || {
        let mut m = Device::default();
        launch(&mut m, known());
        m.step(DeviceEvent::Opened { opened: unread() }, NOW);
        m
    };
    let failed = |m: &mut Device, fault: &Fault| m.step(DeviceEvent::Failed { fault: fault.clone() }, NOW);
    for fault in [Fault::KeysUnavailable, Fault::DeviceFull, Fault::StorageUnavailable, Fault::Offline] {
        for launched in [false, true] {
            let mut m = found();
            assert_eq!(m.step(DeviceEvent::Wake, NOW).effects, vec![Effect::GatherFacts]);
            if launched {
                launch(&mut m, known());
            }
            let s = failed(&mut m, &fault);
            assert_eq!((s.state, s.notice), (DeviceState::FoundRecords, None), "{fault:?} {launched}");
            assert_eq!(s.effects, vec![Effect::Wake { trigger: Trigger::AtOrNetwork { at_ms: NOW + 60_000 } }]);
            // It goes on trying, and opens when it can.
            assert_eq!(m.step(DeviceEvent::Wake, NOW).effects, vec![Effect::GatherFacts]);
            launch(&mut m, known());
            let s = m.step(DeviceEvent::Opened { opened: opened("L") }, NOW);
            assert!(matches!(s.state, DeviceState::Open { .. }), "{:?}", s.state);
        }
        // A launch that the person asked for says what stopped it.
        let mut m = found();
        launch(&mut m, known());
        let s = failed(&mut m, &fault);
        assert!(matches!(s.state, DeviceState::CannotOpen { .. }), "{fault:?} {:?}", s.state);
    }
    // The person who comes back hears what is wrong with the device, over the records; the network's part they see anyway.
    for (fault, said) in [(Fault::StorageUnavailable, true), (Fault::KeysUnavailable, true), (Fault::Offline, false)] {
        let mut m = found();
        assert_eq!(m.step(DeviceEvent::Foreground, NOW).effects, vec![Effect::GatherFacts]);
        let s = failed(&mut m, &fault);
        assert_eq!((s.state, s.notice), (DeviceState::FoundRecords, said.then(|| fault.reason(None))), "{fault:?}");
        assert!(matches!(s.effects[..], [Effect::Wake { .. }]));
    }
    // A try that came to rest elsewhere is over: the next launch, which the person asked for, says what stopped it.
    for rests in [facts(Some("L"), None), facts(Some("X"), Some(note("L", true)))] {
        let mut m = found();
        m.step(DeviceEvent::Wake, NOW);
        launch(&mut m, rests);
        let s = launch(&mut m, facts(None, None));
        assert!(!s.effects.is_empty());
        let s = failed(&mut m, &Fault::DeviceFull);
        assert!(matches!(s.state, DeviceState::CannotOpen { .. }), "{:?}", s.state);
        assert!(s.effects.is_empty(), "{:?}", s.effects);
    }
    // So is one whose open was never answered.
    let mut m = found();
    m.step(DeviceEvent::Wake, NOW);
    launch(&mut m, known());
    launch(&mut m, known());
    let s = failed(&mut m, &Fault::DeviceFull);
    assert!(matches!(s.state, DeviceState::CannotOpen { .. }), "{:?}", s.state);
    assert!(s.effects.is_empty(), "{:?}", s.effects);
    // One that only the person can do something about is said also then.
    let mut m = found();
    m.step(DeviceEvent::Wake, NOW);
    assert!(matches!(failed(&mut m, &Fault::NewerFormat).state, DeviceState::CannotOpen { .. }));
}

#[test]
fn a_waiting_device_keeps_its_code_up_when_the_home_is_away() {
    let mut m = Device::default();
    launch(&mut m, facts(None, Some(note("L", true))));
    let s = m.step(DeviceEvent::WaitingForApproval, NOW);
    assert_eq!(
        s.state,
        DeviceState::WaitingForDevice {
            cannot_reach_home: false
        }
    );
    let s = m.step(DeviceEvent::Wake, NOW);
    assert_eq!(s.effects, vec![Effect::GatherFacts]);
    launch(&mut m, facts(None, Some(note("L", true))));
    let s = m.step(
        DeviceEvent::Failed {
            fault: Fault::Offline,
        },
        NOW,
    );
    assert_eq!(
        s.state,
        DeviceState::WaitingForDevice {
            cannot_reach_home: true
        }
    );
    assert!(matches!(s.effects[0], Effect::Wake { .. }));
}

#[test]
fn a_waiting_device_that_launches_again_keeps_its_code_up_when_the_home_is_away() {
    let mut m = Device::default();
    launch(&mut m, facts(None, Some(note("L", true))));
    m.step(DeviceEvent::WaitingForApproval, NOW);
    // Asked to look again by the person: a launch that no wake announced.
    for fault in [Fault::Offline, Fault::HomeBusy { retry_at_ms: None }, Fault::Offline] {
        launch(&mut m, facts(None, Some(note("L", true))));
        let s = m.step(DeviceEvent::Failed { fault }, NOW);
        assert_eq!(
            s.state,
            DeviceState::WaitingForDevice {
                cannot_reach_home: true
            }
        );
    }
    // A failure before the launch got that far, and a closed prompt, leave it there too.
    for fault in [Fault::Offline, Fault::PasskeyCancelled] {
        let s = m.step(DeviceEvent::Failed { fault }, NOW);
        assert!(matches!(s.state, DeviceState::WaitingForDevice { .. }));
    }
    // What the home itself says ends the wait.
    launch(&mut m, facts(None, Some(note("L", true))));
    let s = m.step(DeviceEvent::Failed { fault: Fault::HomeGone }, NOW);
    assert_eq!(
        s.state,
        DeviceState::CannotOpen {
            reason: Reason::HomeGone
        }
    );
}

#[test]
fn a_new_library_declares_the_catalog_and_a_passkey_open_welcomes_back() {
    let mut m = Device::default();
    launch(&mut m, facts(None, None));
    m.step(
        DeviceEvent::PasskeyDone {
            outcome: PasskeyOutcome::NoPasskey,
        },
        NOW,
    );
    let s = m.step(
        DeviceEvent::Created {
            library: "L".into(),
        },
        NOW,
    );
    assert!(s.effects.contains(&Effect::DeclareCatalog));

    let mut m = Device::default();
    launch(&mut m, facts(None, None));
    m.step(
        DeviceEvent::PasskeyDone {
            outcome: PasskeyOutcome::Opened,
        },
        NOW,
    );
    let mut found = opened("L");
    found.member = None;
    let s = m.step(DeviceEvent::Opened { opened: found }, NOW);
    assert_eq!(
        s.state,
        DeviceState::Open {
            library: "L".into(),
            arrival: Arrival::WelcomedBack
        }
    );
}

#[test]
fn removal_with_no_known_time_survives_json() {
    let r = Some(Removal { since_ms: None });
    let back: Option<Removal> =
        serde_json::from_value(serde_json::to_value(r).expect("json")).expect("json");
    assert_eq!(back, r, "removed with no date is still removed");
}

#[test]
fn an_unfinished_first_open_finishes_its_note() {
    let mut m = Device::default();
    let mut f = facts(Some("L"), None);
    f.unfinished_library = true;
    let s = launch(&mut m, f);
    assert_eq!(
        s.effects,
        vec![Effect::FinishNote {
            library: "L".into()
        }]
    );
}

fn in_library(library: &str, apps: &[&str]) -> AppsInLibrary {
    AppsInLibrary {
        library: library.into(),
        apps: apps.iter().map(|a| a.to_string()).collect(),
    }
}

#[test]
fn another_apps_note_is_not_stale_and_this_app_needs_its_passkey() {
    // Android: Taupe's note names Taupe's own key; Sepia holds a different key.
    let mut f = facts(None, Some(note("lib-a", true)));
    f.member_key = Some("sepia-key".into());
    f.other_apps.in_libraries = vec![in_library("lib-a", &["Taupe"])];
    let mut m = Device::default();
    let s = launch(&mut m, f);
    assert!(
        !s.effects.contains(&Effect::DiscardStaleNote),
        "{:?}",
        s.effects
    );
    assert_eq!(s.effects, vec![Effect::TryQuietPasskey]);
    // No passkey here: the person decides, nothing is made behind their back.
    let s = m.step(
        DeviceEvent::PasskeyDone {
            outcome: PasskeyOutcome::NoPasskey,
        },
        NOW,
    );
    assert_eq!(
        s.state,
        DeviceState::NeedsPasskey {
            library: "lib-a".into(),
            apps: vec!["Taupe".into()]
        }
    );
    assert!(s.effects.is_empty());
    assert_eq!(s.notice, None);
    // A cancelled sheet keeps the choice; a passkey for another library says so over it.
    let s = m.step(
        DeviceEvent::PasskeyDone {
            outcome: PasskeyOutcome::Cancelled,
        },
        NOW,
    );
    assert!(matches!(s.state, DeviceState::NeedsPasskey { .. }));
    assert_eq!(s.notice, None);
    let s = m.step(
        DeviceEvent::PasskeyDone {
            outcome: PasskeyOutcome::ForAnotherLibrary,
        },
        NOW,
    );
    assert!(matches!(s.state, DeviceState::NeedsPasskey { .. }));
    assert_eq!(s.notice, Some(Reason::PasskeyForAnotherLibrary));
    // A separate library is the person's choice.
    let s = m.step(DeviceEvent::StartSeparate, NOW);
    assert_eq!(s.effects, vec![Effect::MakeLibrary { with_home: false }]);
}

#[test]
fn different_libraries_are_a_choice_that_leads_to_a_passkey() {
    let mut f = facts(None, None);
    f.other_apps.in_libraries = vec![
        in_library("lib-a", &["Taupe"]),
        in_library("lib-b", &["Tawny"]),
    ];
    let mut m = Device::default();
    launch(&mut m, f);
    let s = m.step(
        DeviceEvent::PasskeyDone {
            outcome: PasskeyOutcome::NoPasskey,
        },
        NOW,
    );
    let DeviceState::ChooseLibrary { choices } = &s.state else {
        panic!("{:?}", s.state)
    };
    assert_eq!(choices.len(), 2);
    let s = m.step(
        DeviceEvent::ChoseLibrary {
            library: "lib-b".into(),
        },
        NOW,
    );
    assert_eq!(
        s.state,
        DeviceState::NeedsPasskey {
            library: "lib-b".into(),
            apps: vec!["Tawny".into()]
        }
    );
    // A library that wasn't offered changes nothing.
    let s = m.step(
        DeviceEvent::ChoseLibrary {
            library: "lib-z".into(),
        },
        NOW,
    );
    assert!(matches!(s.state, DeviceState::NeedsPasskey { .. }));
}

#[test]
fn apps_not_answering_wait_and_look_again_on_return() {
    let mut f = facts(None, None);
    f.other_apps.not_answering = vec!["Fawn".into()];
    let mut m = Device::default();
    let s = launch(&mut m, f);
    assert_eq!(
        s.state,
        DeviceState::AppsNotAnswering {
            apps: vec!["Fawn".into()]
        }
    );
    assert_eq!(
        s.effects,
        vec![Effect::Wake {
            trigger: Trigger::Foreground
        }]
    );
    let s = m.step(DeviceEvent::Foreground, NOW);
    assert_eq!(s.effects, vec![Effect::GatherFacts]);
    let s = m.step(DeviceEvent::StartSeparate, NOW);
    assert_eq!(s.effects, vec![Effect::MakeLibrary { with_home: false }]);
}

#[test]
fn with_no_other_apps_the_first_open_is_silent_on_every_platform() {
    let mut m = Device::default();
    launch(&mut m, facts(None, None));
    let s = m.step(
        DeviceEvent::PasskeyDone {
            outcome: PasskeyOutcome::NoPasskey,
        },
        NOW,
    );
    assert_eq!(s.effects, vec![Effect::MakeLibrary { with_home: false }]);
    // Separate and choice events do nothing outside their states.
    let s = m.step(DeviceEvent::StartSeparate, NOW);
    assert!(s.effects.is_empty());
}

#[test]
fn without_a_quiet_passkey_check_a_first_open_asks() {
    let mut f = facts(None, None);
    f.quiet_passkey_check = false;
    let mut m = Device::default();
    let s = launch(&mut m, f.clone());
    assert_eq!(s.state, DeviceState::FirstOpen);
    assert!(s.effects.is_empty(), "{:?}", s.effects);
    // A passkey the person chose that isn't a library's keeps the question, with its words.
    let s = m.step(
        DeviceEvent::PasskeyDone {
            outcome: PasskeyOutcome::NotForLibrary,
        },
        NOW,
    );
    assert_eq!(s.state, DeviceState::FirstOpen);
    assert_eq!(s.notice, Some(Reason::PasskeyNotForLibrary));
    let s = m.step(DeviceEvent::StartSeparate, NOW);
    assert_eq!(s.effects, vec![Effect::MakeLibrary { with_home: false }]);
    // A test library is still made at once.
    f.test_library = true;
    let s = launch(&mut Device::default(), f);
    assert_eq!(s.effects, vec![Effect::MakeLibrary { with_home: true }]);
    // Facts from a host that doesn't send the field read as Apple's.
    let json: DeviceFacts = serde_json::from_str("{}").expect("default device facts");
    assert!(json.quiet_passkey_check);
}

#[test]
fn a_full_home_is_one_refusal_on_every_platform() {
    for code in ["refused:historyQuota", "overQuota"] {
        assert_eq!(
            HomeRefusal::from_code(code),
            Some(HomeRefusal::Full),
            "{code}"
        );
    }
    assert_eq!(
        HomeRefusal::from_code("refused:lapsed"),
        Some(HomeRefusal::AccessEnded)
    );
    assert_eq!(
        HomeRefusal::from_code("subscriptionLapsed"),
        Some(HomeRefusal::AccessEnded)
    );
    assert_eq!(
        HomeRefusal::from_code("refused:notSubscribed"),
        Some(HomeRefusal::NeedsAccess)
    );
    assert_eq!(
        HomeRefusal::from_code("noEntitlement"),
        Some(HomeRefusal::NeedsAccess)
    );
    assert_eq!(HomeRefusal::from_code("refused:conflict"), None);
    // Its disk is full, not the library's room: it comes with a time to try again.
    assert_eq!(HomeRefusal::from_code("refused:diskFull"), None);
    assert_eq!(home_refusal_json("refused:historyQuota"), "\"full\"");
    let info = Reason::HomeRefusedChanges {
        refusal: HomeRefusal::Full,
    }
    .info();
    assert!(!info.quiet);
}
