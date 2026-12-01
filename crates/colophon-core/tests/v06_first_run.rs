//! Appendix A fixtures. Each assertion drives the public machine as an adapter
//! would, including write acknowledgements between dependent commands.
#![allow(clippy::unwrap_used)]
use colophon_core::v06::first_run::*;

fn host() -> Host {
    Host {
        this_app: "self".into(),
        config: "cfg".into(),
        rp: "rp".into(),
        silent_get: true,
    }
}
fn empty() -> Facts {
    Facts {
        selector: Selector::Absent,
        record: JoinRecord::Absent,
        marker: Marker::Absent,
        pointer: SavedPointer::Absent,
        request: StoredRequest::Absent,
        files: HeldFiles::Absent,
        journal: Journal::Absent,
        generation: Generation::NotApplicable,
        presence: Presence::NotAsked,
        folder: CloudFolder::Absent,
    }
}
fn selected(account: &str, app: &str, home: bool) -> Selector {
    Selector::Row(SelectorRow::Selected {
        account: account.into(),
        app: app.into(),
        homes: if home { homes() } else { vec![] },
    })
}
fn homes() -> Vec<String> {
    vec!["candidate".into()]
}
fn req() -> StoredRequest {
    StoredRequest::Digest("d".into())
}
fn credential() -> Credential {
    Credential {
        id: vec![1],
        user_handle: Some(vec![2]),
    }
}
fn record(stage: Stage, format: Format) -> Record {
    Record {
        account: "a".into(),
        stage,
        format,
    }
}
fn key() -> SessionKey {
    SessionKey {
        account: "a".into(),
        session: "s".into(),
    }
}
fn choices(create: bool, unchecked: bool) -> State {
    State::Choices {
        offer_create: create,
        folder_unchecked: unchecked,
    }
}
fn joined(legacy: bool, other: bool) -> State {
    State::Joined {
        legacy,
        note: other.then(|| "b".into()),
    }
}
fn refused(action: Action) -> State {
    State::Refused { action }
}
fn opened() -> Effect {
    Effect::OpenSession("a".into())
}
fn write(stage: Stage, format: Format) -> Effect {
    Effect::WriteRecord(record(stage, format))
}
fn insert() -> Effect {
    Effect::InsertSelector {
        account: "a".into(),
        app: "self".into(),
        homes: homes(),
    }
}
fn target(account: &str) -> Confirmed {
    Confirmed {
        account: account.into(),
        candidate_home: "candidate".into(),
        source: Source::Invite,
    }
}
fn attempt() -> Effect {
    Effect::StartAttempt {
        account: "a".into(),
        candidate_home: "candidate".into(),
        credential: credential(),
    }
}
fn ok() -> Event {
    Event::Written(WriteResult::Ok)
}
fn reread(selector: Selector) -> Event {
    Event::SelectorRead {
        selector,
        request: req(),
    }
}
fn same() -> Selector {
    selected("a", "self", true)
}
fn confirmed(marking_complete: bool) -> Event {
    Event::Home {
        answer: HomeAnswer::Confirmed,
        marking_complete,
    }
}
fn answer(code: RefusalCode) -> Event {
    Event::Home {
        answer: HomeAnswer::Answer {
            code,
            retry_after: Some(10),
        },
        marking_complete: true,
    }
}
fn report(result: OpenedSession) -> SessionReport {
    SessionReport {
        result,
        session: "s".into(),
        homes: homes(),
        request: req(),
        revocation: Revocation::None,
    }
}
fn grant() -> OpenedSession {
    OpenedSession::Grant("d".into())
}
fn pass(f: Facts) -> Outcome {
    FirstRun::new(host()).dispatch_before(f)
}

fn exact(out: Outcome, state: State, mut effects: Vec<Effect>) -> FirstRun {
    effects.push(Effect::Show(state.clone()));
    assert_eq!(out.effects, effects, "row {:?}", out.row);
    assert_eq!(out.machine.state(), &state);
    out.machine
}
fn step(m: FirstRun, event: Event, state: State, effects: Vec<Effect>) -> FirstRun {
    exact(m.transition(event), state, effects)
}
fn unchanged(m: FirstRun, event: Event) {
    let out = m.clone().transition(event);
    assert!(out.effects.is_empty());
    assert_eq!(out.machine, m);
}
fn before_facts(row: u8) -> Facts {
    use Format::*;
    use Stage::*;
    let mut f = empty();
    let stage = match row {
        2 | 15 | 19..=25 => Some(Opening),
        18 | 26 | 27 => Some(Requested("d".into())),
        28 => Some(Granted("d".into())),
        16 | 17 | 29 | 30 => Some(Admitted("d".into())),
        _ => None,
    };
    if let Some(stage) = stage {
        f.record = JoinRecord::Record(record(stage, New));
    }
    if matches!(row, 13 | 16 | 17 | 19 | 24..=36) {
        f.pointer = SavedPointer::Account("a".into());
    }
    if matches!(row, 17 | 30) {
        f.generation = Generation::Live;
    }
    if matches!(row, 16 | 29) {
        f.generation = Generation::Absent;
    }
    if matches!(row, 25 | 27 | 28 | 34 | 36) {
        f.request = req();
    }
    match row {
        1 => f.files = HeldFiles::Unreadable,
        2 => f.marker = Marker::Names("b".into()),
        3 | 21 | 33 => f.selector = Selector::Unavailable,
        4 => f.selector = same(),
        5 => f.selector = selected("a", "other", false),
        6 => f.selector = selected("a", "self", false),
        7 => f.selector = Selector::Row(SelectorRow::Creating("cfg".into())),
        8 => f.selector = Selector::Row(SelectorRow::Creating("other".into())),
        9 => f.folder = CloudFolder::Unreadable,
        10 => {
            f.folder = CloudFolder::Libraries(vec![Library {
                account: "a".into(),
                name: "Library".into(),
                has_home: true,
            }])
        }
        11 => f.presence = Presence::Credential(credential()),
        12 => f.folder = CloudFolder::Unavailable,
        13 | 14 => f.marker = Marker::Empty,
        15..=17 => f.marker = Marker::Names("a".into()),
        19 | 20 | 31 => f.selector = selected("b", "other", true),
        23 => f.selector = same(),
        32 => f.journal = Journal::Unreadable,
        34 => f.journal = Journal::Admitted("a".into()),
        37 => f.files = HeldFiles::Present,
        _ => {}
    }
    f
}
fn opening(row: u8, configure: impl FnOnce(&mut Facts)) -> FirstRun {
    let mut facts = before_facts(row);
    configure(&mut facts);
    let out = pass(facts);
    assert_eq!(out.row, Some(row));
    if row == 34 {
        step(out.machine, ok(), State::Detecting, vec![opened()])
    } else {
        out.machine
    }
}

fn before_case(row: u8, state: State, effects: Vec<Effect>) {
    let out = pass(before_facts(row));
    assert_eq!(out.row, Some(row));
    exact(out, state, effects);
}
fn post(row: u8) -> Outcome {
    let origin = match row {
        38..=40 => 17,
        41..=43 => 13,
        44 => 30,
        45 => 25,
        46 => 23,
        47 => 25,
        48 => 36,
        49..=51 | 55 => 27,
        52..=54 | 56 => 28,
        _ => panic!("row {row}"),
    };
    let m = opening(origin, |f| {
        f.selector = if row == 41 {
            selected("b", "other", true)
        } else {
            same()
        };
        if row == 43 {
            f.request = req();
        }
        if matches!(row, 51 | 55) {
            f.record = JoinRecord::Record(record(Stage::Approving("d".into()), Format::Legacy));
        }
    });
    let mut r = report(match row {
        38 => OpenedSession::Failed,
        39 => OpenedSession::Unreadable,
        40..=44 | 46..=49 | 52 => OpenedSession::Waiting,
        53 => OpenedSession::Grant("x".into()),
        _ => grant(),
    });
    if matches!(row, 47 | 51) {
        r.request = StoredRequest::Digest("x".into());
    }
    if row == 54 {
        r.revocation = Revocation::Revoked;
    }
    m.dispatch_after(r)
}
fn after_case(row: u8, state: State, effects: Vec<Effect>) {
    let out = post(row);
    assert_eq!(out.row, Some(row));
    exact(out, state, effects);
}

mod first_run_dispatch {
    use super::*;
    use State::*;
    macro_rules! rows {
        ($check:ident; $( $name:ident: $row:literal, $state:expr, [$($effect:expr),*]; )+) => {
            $(#[test] fn $name() { $check($row, $state, vec![$($effect),*]); })+
        }
    }
    rows!(before_case;
        row_01: 1, Unknown, [];
        row_02: 2, Unknown, [];
        row_03: 3, JoinProblem, [];
        row_04: 4, Continue, [];
        row_05: 5, HeldByAnotherApp, [];
        row_06: 6, Unknown, [];
        row_07: 7, SettingUp, [];
        row_08: 8, ConfigurationConflict, [];
        row_09: 9, Unknown, [];
        row_10: 10, FoundLibrary, [];
        row_11: 11, NeedsLibrary, [];
        row_12: 12, choices(true, true), [];
        row_13: 13, Detecting, [opened()];
        row_14: 14, Unknown, [];
        row_15: 15, Unknown, [];
        row_16: 16, Unknown, [];
        row_17: 17, Detecting, [opened()];
        row_18: 18, Unknown, [];
        row_19: 19, OtherLibrary, [];
        row_20: 20, Continue, [];
        row_21: 21, JoinProblem, [];
        row_22: 22, choices(false, false), [];
        row_23: 23, Detecting, [opened()];
        row_24: 24, Unknown, [];
        row_25: 25, Detecting, [opened()];
        row_26: 26, Unknown, [];
        row_27: 27, Detecting, [opened()];
        row_28: 28, Detecting, [opened()];
        row_29: 29, Unknown, [];
        row_30: 30, Detecting, [opened()];
        row_31: 31, OtherLibrary, [];
        row_32: 32, PasskeyJoinOwned, [];
        row_33: 33, JoinProblem, [];
        row_34: 34, Detecting, [Effect::ConvertJournal];
        row_35: 35, Unknown, [];
        row_36: 36, Detecting, [opened()];
        row_37: 37, Unknown, [];
    );
    rows!(after_case;
        row_38: 38, JoinProblem, [];
        row_39: 39, Unknown, [];
        row_40: 40, joined(false, false), [Effect::Attach(key())];
        row_41: 41, joined(true, true), [Effect::Attach(key())];
        row_42: 42, joined(true, false), [Effect::Attach(key())];
        row_43: 43, joined(true, false), [Effect::Attach(key()), Effect::AskHome];
        row_44: 44, Detecting, [Effect::RereadSelector];
        row_45: 45, Unknown, [];
        row_46: 46, Detecting, [write(Stage::Requested("d".into()), Format::New)];
        row_47: 47, Unknown, [];
        row_48: 48, Detecting, [write(Stage::Requested("d".into()), Format::Legacy)];
        row_49: 49, Waiting, [];
        row_50: 50, Unknown, [];
        row_51: 51, Unknown, [];
        row_52: 52, Unknown, [];
        row_53: 53, Unknown, [];
        row_54: 54, refused(Action::None), [];
        row_55: 55, Detecting, [Effect::AskHome];
        row_56: 56, Detecting, [Effect::AskHome];
    );
}

fn screen(row: u8) -> FirstRun {
    pass(before_facts(row)).machine
}
fn welcome() -> FirstRun {
    let m = step(
        screen(4),
        Event::UsePasskey,
        State::Continue,
        vec![Effect::AskPresence("rp".into())],
    );
    let m = step(
        m,
        Event::Presence(Presence::Credential(credential())),
        State::WelcomeBack,
        vec![write(Stage::Opening, Format::New)],
    );
    step(m, ok(), State::WelcomeBack, vec![attempt()])
}
fn creating() -> FirstRun {
    step(
        screen(12),
        Event::StartNewLibrary,
        State::Detecting,
        vec![Effect::RunHostCreate],
    )
}
fn inserting() -> FirstRun {
    step(
        creating(),
        Event::Created(CreateResult::Created {
            account: "a".into(),
            homes: homes(),
        }),
        State::Detecting,
        vec![insert()],
    )
}
fn compare() -> FirstRun {
    step(
        post(49).machine,
        Event::Pairing(Pairing::Digits("123456".into())),
        State::Confirm,
        vec![],
    )
}

mod first_run_transitions {
    use super::*;
    use State::*;
    #[test]
    fn t01_pass() {
        for event in [Event::Launch, Event::Foreground] {
            let m = step(
                FirstRun::new(host()),
                event,
                Detecting,
                vec![Effect::ReadFacts],
            );
            let mut f = empty();
            f.folder = CloudFolder::NotAsked;
            let m = step(
                m,
                Event::FactsRead(f),
                Detecting,
                vec![Effect::AskPresence("rp".into())],
            );
            let m = step(
                m,
                Event::Presence(Presence::NoAnswer("cancelled".into())),
                Detecting,
                vec![Effect::ListFolder],
            );
            step(
                m,
                Event::Folder(CloudFolder::Absent),
                choices(true, false),
                vec![],
            );
        }
    }
    #[test]
    fn t02_reread_stops() {
        for (s, state) in [
            (selected("b", "other", true), OtherLibrary),
            (Selector::Unavailable, JoinProblem),
            (Selector::Unreadable, Unknown),
        ] {
            step(post(44).machine, reread(s), state, vec![]);
        }
    }
    #[test]
    fn t03_secondary() {
        for r in [Resolution::None, Resolution::Several] {
            unchanged(screen(12), Event::Resolve(r));
        }
        step(
            screen(4),
            Event::Resolve(Resolution::Confirmed(target("b"))),
            OtherLibrary,
            vec![],
        );
        step(
            screen(12),
            Event::Resolve(Resolution::Confirmed(target("a"))),
            Detecting,
            vec![write(Stage::Opening, Format::New)],
        );
        unchanged(
            screen(1),
            Event::Resolve(Resolution::Confirmed(target("a"))),
        );
    }
    #[test]
    fn t04_write_before_open() {
        let m = step(
            screen(4),
            Event::ContinueWithDevice,
            Detecting,
            vec![write(Stage::Opening, Format::New)],
        );
        step(
            m.clone(),
            Event::Written(WriteResult::Failed),
            JoinProblem,
            vec![],
        );
        let m = step(m, ok(), Detecting, vec![opened()]);
        assert_eq!(m.dispatch_after(report(grant())).row, Some(45));
    }
    #[test]
    fn t05_write_before_attempt() {
        assert_eq!(welcome().state(), &WelcomeBack);
        let m = screen(4).transition(Event::UsePasskey).machine;
        step(
            m,
            Event::Presence(Presence::NoAnswer("dismissed".into())),
            Continue,
            vec![],
        );
    }
    #[test]
    fn t06_presence() {
        let m = step(
            screen(12),
            Event::UsePasskey,
            choices(true, true),
            vec![Effect::AskPresence("rp".into())],
        );
        step(
            m.clone(),
            Event::Presence(Presence::Credential(credential())),
            NeedsLibrary,
            vec![],
        );
        step(
            m,
            Event::Presence(Presence::NoAnswer(String::new())),
            choices(true, true),
            vec![],
        );
    }
    #[test]
    fn t07_create() {
        assert_eq!(creating().state(), &Detecting);
        unchanged(screen(22), Event::StartNewLibrary);
    }
    #[test]
    fn t08_insert() {
        step(
            inserting(),
            Event::Inserted(InsertResult::Inserted),
            Detecting,
            vec![Effect::ReadFacts],
        );
    }
    #[test]
    fn t09_folder_changed() {
        step(
            screen(10),
            Event::FolderChanged,
            Detecting,
            vec![Effect::ReadFacts],
        );
    }
    #[test]
    fn t10_choose_library() {
        step(
            screen(10),
            Event::ChooseLibrary {
                account: "a".into(),
                candidate_home: None,
            },
            UnsupportedLibrary,
            vec![],
        );
        let m = step(
            screen(11),
            Event::ChooseLibrary {
                account: "a".into(),
                candidate_home: Some("candidate".into()),
            },
            NeedsLibrary,
            vec![Effect::ListFolder],
        );
        step(
            m,
            Event::FolderVerified(true),
            WelcomeBack,
            vec![write(Stage::Opening, Format::New)],
        );
    }
    #[test]
    fn t11_declined() {
        step(
            welcome(),
            Event::Attempt(Attempt::NoAnswer),
            Continue,
            vec![],
        );
    }
    #[test]
    fn t11_declined_after_a_second_confirmation() {
        // T3 during B1 restarts the attempt for the same account. Declining it still
        // returns to the screen B1 first started from, never to a `welcomeBack` with
        // no attempt running.
        let m = step(
            welcome(),
            Event::Resolve(Resolution::Confirmed(target("a"))),
            WelcomeBack,
            vec![write(Stage::Opening, Format::New)],
        );
        let m = step(m, ok(), WelcomeBack, vec![attempt()]);
        step(m, Event::Attempt(Attempt::NoAnswer), Continue, vec![]);
    }
    #[test]
    fn t12_namespaces() {
        step(
            welcome(),
            Event::VerifiedHistory {
                controllers: vec![],
                namespaces: Namespaces::Lacks(vec!["n".into()]),
            },
            CannotHold,
            vec![],
        );
    }
    #[test]
    fn t13_device_fallback() {
        let m = step(
            welcome(),
            Event::VerifiedHistory {
                controllers: vec![],
                namespaces: Namespaces::Covers,
            },
            Detecting,
            vec![opened()],
        );
        assert_eq!(
            m.dispatch_after(report(OpenedSession::Waiting)).row,
            Some(46)
        );
    }
    #[test]
    fn t14_unverified() {
        assert!(step(
            welcome(),
            Event::Attempt(Attempt::NotVerified),
            Continue,
            vec![]
        )
        .words()
        .is_some());
    }
    #[test]
    fn t15_attempt_stops() {
        for a in [Attempt::NoQuorum, Attempt::Retryable] {
            step(welcome(), Event::Attempt(a), JoinProblem, vec![]);
        }
        let m = step(
            welcome(),
            Event::Attempt(Attempt::Refused("reason".into())),
            refused(Action::None),
            vec![],
        );
        assert_eq!(m.words(), Some("reason"));
    }
    #[test]
    fn t16_promoted() {
        let m = step(
            welcome(),
            Event::Attempt(Attempt::Promoted {
                session: "s".into(),
                homes: homes(),
                digest: "d".into(),
            }),
            Detecting,
            vec![Effect::RereadSelector],
        );
        let m = step(
            m,
            reread(same()),
            Detecting,
            vec![write(Stage::Admitted("d".into()), Format::New)],
        );
        let m = step(
            m,
            ok(),
            Detecting,
            vec![Effect::WriteJoinedFlag("a".into())],
        );
        step(m, ok(), joined(false, false), vec![Effect::Attach(key())]);
    }
    #[test]
    fn t17_digits() {
        assert_eq!(compare().digits(), Some("123456"));
    }
    #[test]
    fn t18_matched() {
        step(compare(), Event::Pairing(Pairing::Matched), Waiting, vec![]);
    }
    #[test]
    fn t19_differed() {
        for available in [true, false] {
            let m = step(
                compare(),
                Event::Pairing(Pairing::Differed {
                    new_comparison: available,
                }),
                Waiting,
                vec![],
            );
            assert_eq!(m.comparison_available(), available);
            if available {
                step(m, Event::StartPairing, Waiting, vec![Effect::StartPairing]);
            } else {
                unchanged(m, Event::StartPairing);
            }
        }
    }
    #[test]
    fn t20_grant_arrived() {
        step(
            post(49).machine,
            Event::GrantArrived,
            Detecting,
            vec![Effect::ReadFacts],
        );
    }
    #[test]
    fn t21_four_rereads() {
        let mut m = step(
            post(49).machine,
            Event::Approve,
            Detecting,
            vec![Effect::RereadSelector],
        );
        let stop = reread(selected("b", "other", true));
        step(m.clone(), stop.clone(), OtherLibrary, vec![]);
        m = step(
            m,
            reread(same()),
            Detecting,
            vec![write(Stage::Approving("d".into()), Format::New)],
        );
        m = step(m, ok(), Detecting, vec![Effect::RereadSelector]);
        step(m.clone(), stop.clone(), OtherLibrary, vec![]);
        m = step(m, reread(same()), Detecting, vec![Effect::SignGrant]);
        m = step(m, ok(), Detecting, vec![Effect::RereadSelector]);
        step(m.clone(), stop.clone(), OtherLibrary, vec![]);
        m = step(m, reread(same()), Detecting, vec![Effect::RereadSelector]);
        step(m.clone(), stop, OtherLibrary, vec![]);
        m = step(m, reread(same()), Detecting, vec![Effect::Publish]);
        step(m, ok(), Detecting, vec![Effect::AskHome]);
    }
    #[test]
    fn t22_durable_flag() {
        let m = step(
            post(55).machine,
            confirmed(true),
            Detecting,
            vec![Effect::RereadSelector],
        );
        let m = step(m, reread(same()), Detecting, vec![Effect::AdoptLegacy]);
        let m = step(
            m,
            ok(),
            Detecting,
            vec![write(Stage::Admitted("d".into()), Format::New)],
        );
        let m = step(
            m,
            ok(),
            Detecting,
            vec![Effect::WriteJoinedFlag("a".into())],
        );
        step(m, ok(), joined(false, false), vec![Effect::Attach(key())]);
    }
    #[test]
    fn t23_failed_marker() {
        let m = step(
            post(44).machine,
            reread(same()),
            Detecting,
            vec![Effect::WriteJoinedFlag("a".into())],
        );
        step(m, Event::Written(WriteResult::Failed), JoinProblem, vec![]);
    }
    #[test]
    fn t24_refusal() {
        let m = step(
            post(56).machine,
            answer(RefusalCode::Window),
            JoinProblem,
            vec![],
        );
        assert_eq!(m.retry_after(), Some(10));
        unchanged(m.clone(), Event::Retry { now: 9 });
        step(
            m,
            Event::Retry { now: 10 },
            Detecting,
            vec![Effect::ReadFacts],
        );
    }
    #[test]
    fn t25_attach_after_insert() {
        let m = opening(17, |_| {}).dispatch_after(report(grant())).machine;
        step(
            m,
            Event::Inserted(InsertResult::Inserted),
            joined(false, false),
            vec![Effect::Attach(key())],
        );
    }
    #[test]
    fn t26_detach() {
        let m = post(40).machine;
        exact(
            m.clone().dispatch_before(before_facts(1)),
            Unknown,
            vec![Effect::Detach],
        );
        let mut f = before_facts(17);
        f.selector = same();
        let mut r = report(grant());
        r.session = "next".into();
        let attached = SessionKey {
            session: "next".into(),
            ..key()
        };
        exact(
            m.dispatch_before(f).machine.dispatch_after(r),
            joined(false, false),
            vec![Effect::Detach, Effect::Attach(attached)],
        );
    }
    #[test]
    fn t27_selector_changed() {
        for row in [7, 8] {
            step(
                screen(row),
                Event::SelectorChanged,
                Detecting,
                vec![Effect::ReadFacts],
            );
        }
    }
    #[test]
    fn t28_terminal() {
        for row in [5, 19] {
            unchanged(screen(row), Event::CheckAgain);
            unchanged(screen(row), Event::ContinueWithDevice);
        }
    }
    #[test]
    fn t29_journal_returned() {
        step(
            screen(32),
            Event::PasskeyJoinFinished,
            Detecting,
            vec![Effect::ReadFacts],
        );
    }
    #[test]
    fn t30_check_again() {
        for code in [RefusalCode::NotGranted, RefusalCode::Expired] {
            let m = post(56).machine.transition(answer(code)).machine;
            step(m, Event::CheckAgain, Detecting, vec![Effect::ReadFacts]);
        }
        unchanged(post(54).machine, Event::CheckAgain);
    }
}

mod first_run_queue {
    use super::*;
    fn item(item: Item, durable: bool) -> QueueInput {
        QueueInput::Item { item, durable }
    }
    fn bound() -> Item {
        Item::Bound("a".into())
    }
    fn check(
        row: u8,
        m: FirstRun,
        input: QueueInput,
        effects: Vec<Effect>,
        counted: bool,
        stop: bool,
    ) {
        assert_eq!(
            m.queue(&key(), input),
            QueueOutcome {
                row,
                effects,
                counted,
                stop
            }
        );
    }
    #[test]
    fn d1_unsettled() {
        check(
            1,
            screen(1),
            item(Item::Undecodable, false),
            vec![],
            false,
            true,
        );
    }
    #[test]
    fn d2_undecodable() {
        check(
            2,
            post(40).machine,
            item(Item::Undecodable, false),
            vec![Effect::DiscardItem],
            false,
            false,
        );
    }
    #[test]
    fn d3_mark_and_reevaluate() {
        for durable in [false, true] {
            let m = post(42).machine;
            check(
                3,
                m.clone(),
                item(Item::Unbound, durable),
                vec![Effect::MarkLegacyItems("a".into())],
                false,
                false,
            );
            let (row, effect) = if durable {
                (6, Effect::RemoveItem)
            } else {
                (7, Effect::DrainItem(key()))
            };
            check(row, m, item(bound(), durable), vec![effect], false, false);
        }
    }
    #[test]
    fn d4_unbound() {
        check(
            4,
            post(40).machine,
            item(Item::Unbound, true),
            vec![],
            true,
            false,
        );
    }
    #[test]
    fn d5_other_account() {
        check(
            5,
            post(40).machine,
            item(Item::Bound("b".into()), true),
            vec![],
            true,
            false,
        );
    }
    #[test]
    fn d6_durable() {
        check(
            6,
            post(40).machine,
            item(bound(), true),
            vec![Effect::RemoveItem],
            false,
            false,
        );
    }
    #[test]
    fn d7_atomic_write() {
        let m = post(40).machine;
        check(
            7,
            m.clone(),
            item(bound(), false),
            vec![Effect::DrainItem(key())],
            false,
            false,
        );
        let stale = SessionKey {
            session: "old".into(),
            ..key()
        };
        let out = m.queue(&stale, item(bound(), false));
        assert!(out.stop && out.effects.is_empty());
    }
    #[test]
    fn d8_final_check() {
        let m = post(40).machine;
        check(
            8,
            m.clone(),
            QueueInput::End,
            vec![Effect::RequestSync(key())],
            false,
            false,
        );
        let stale = SessionKey {
            account: "old".into(),
            ..key()
        };
        assert!(m.queue(&stale, QueueInput::End).effects.is_empty());
    }
}

fn codes() -> Vec<RefusalCode> {
    use RefusalCode::*;
    vec![
        Revoked,
        NotGranted,
        Unavailable,
        NoAnswer,
        Window,
        Replay,
        Conflict,
        Fork,
        Expired,
        Rollback,
        OutOfScope,
        Audience,
        Origin,
        Ended,
        NotNarrower,
        Malformed,
        BadSignature,
        NewerFormat,
        OverQuota,
        NoEntitlement,
        Closed,
        NotProvisioned,
        SubscriptionLapsed,
        Other("future".into()),
    ]
}
mod first_run_dispositions {
    use super::*;
    macro_rules! cases {
        ($($name:ident: $index:literal, $state:expr, $action:ident;)+) => {
            $(#[test] fn $name() {
                let code = codes()[$index-1].clone();
                assert_eq!(disposition(&code), ($state, Action::$action));
                let m = step(post(56).machine, answer(code.clone()), $state, vec![]);
                assert_eq!(m.refusal(), Some(&code));
            })+
        }
    }
    cases! {
        home_01: 1, State::PendingAdmission, CheckAgain;
        home_02: 2, State::PendingAdmission, CheckAgain;
        home_03: 3, State::PendingAdmission, CheckAgain;
        home_04: 4, State::PendingAdmission, CheckAgain;
        home_05: 5, State::JoinProblem, Retry;
        home_06: 6, State::JoinProblem, Retry;
        home_07: 7, State::JoinProblem, Retry;
        home_08: 8, refused(Action::CheckAgain), CheckAgain;
        home_09: 9, refused(Action::CheckAgain), CheckAgain;
        home_10: 10, refused(Action::CheckAgain), CheckAgain;
        home_11: 11, refused(Action::None), None;
        home_12: 12, refused(Action::None), None;
        home_13: 13, refused(Action::None), None;
        home_14: 14, refused(Action::None), None;
        home_15: 15, refused(Action::None), None;
        home_16: 16, refused(Action::None), None;
        home_17: 17, refused(Action::None), None;
        home_18: 18, refused(Action::None), None;
        home_19: 19, refused(Action::CheckAgain), CheckAgain;
        home_20: 20, refused(Action::CheckAgain), CheckAgain;
        home_21: 21, refused(Action::CheckAgain), CheckAgain;
        home_22: 22, refused(Action::CheckAgain), CheckAgain;
        home_23: 23, refused(Action::CheckAgain), CheckAgain;
        home_24: 24, refused(Action::CheckAgain), CheckAgain;
    }
}

mod first_run_resolutions {
    use super::*;
    use State::*;
    #[test]
    fn a7_01_confirmation_before_write() {
        for row in 4..=6 {
            assert!(matches!(
                pass(before_facts(row)).effects.as_slice(),
                [Effect::Show(_)]
            ));
        }
        step(
            screen(4),
            Event::ContinueWithDevice,
            Detecting,
            vec![write(Stage::Opening, Format::New)],
        );
    }
    #[test]
    fn a7_02_orphaned_files_or_request() {
        for f in [
            Facts {
                files: HeldFiles::Present,
                ..empty()
            },
            Facts {
                request: req(),
                ..empty()
            },
        ] {
            assert_eq!(pass(f).row, Some(37));
        }
    }
    #[test]
    fn a7_03_journal_precedence() {
        for journal in [
            Journal::Unreadable,
            Journal::Unfinished,
            Journal::Admitted("b".into()),
        ] {
            let mut f = before_facts(27);
            f.journal = journal.clone();
            assert_eq!(pass(f).row, Some(27));
            let mut f = before_facts(13);
            f.journal = journal;
            // Row 2 still rejects a different admitted account before row 13.
            let row = if matches!(f.journal, Journal::Admitted(_)) {
                2
            } else {
                13
            };
            assert_eq!(pass(f).row, Some(row));
        }
    }
    #[test]
    fn a7_04_interrupted_upgrade() {
        let mut f = before_facts(13);
        f.record = JoinRecord::Record(record(Stage::Admitted("d".into()), Format::New));
        assert_eq!(pass(f).row, Some(13));
    }
    #[test]
    fn a7_05_selector_without_account() {
        for s in [
            Selector::Absent,
            Selector::Unsupported,
            Selector::Row(SelectorRow::Creating("different".into())),
        ] {
            let mut f = before_facts(22);
            f.selector = s;
            exact(pass(f), choices(false, false), vec![]);
        }
    }
    #[test]
    fn a7_06_unavailable_selector() {
        for row in [3, 21, 33] {
            exact(pass(before_facts(row)), JoinProblem, vec![]);
        }
        for (row, legacy) in [(13, true), (17, false)] {
            let out = opening(row, |f| f.selector = Selector::Unavailable)
                .dispatch_after(report(grant()));
            assert_eq!(out.machine.state(), &joined(legacy, false));
        }
        let mut f = before_facts(32);
        f.selector = Selector::Unavailable;
        exact(pass(f), PasskeyJoinOwned, vec![]);
    }
    #[test]
    fn a7_07_stop_precedence() {
        for (fixture, expected) in [
            (14, 14),
            (15, 15),
            (16, 16),
            (18, 18),
            (24, 19),
            (26, 19),
            (35, 31),
        ] {
            let mut f = before_facts(fixture);
            f.selector = selected("b", "other", true);
            assert_eq!(pass(f).row, Some(expected));
        }
        let mut f = before_facts(31);
        f.journal = Journal::Unfinished;
        assert_eq!(pass(f).row, Some(31));
    }
    #[test]
    fn a7_08_begin_again() {
        let m = exact(pass(before_facts(20)), Continue, vec![]);
        let r = Record {
            account: "b".into(),
            stage: Stage::Opening,
            format: Format::New,
        };
        step(
            m,
            Event::ContinueWithDevice,
            Detecting,
            vec![Effect::WriteRecord(r)],
        );
    }
    #[test]
    fn a7_09_insert_on_each_joined_pass() {
        for origin in [13, 17] {
            let f = before_facts(origin);
            let mut m = FirstRun::new(host());
            for _ in 0..2 {
                let out = m
                    .dispatch_before(f.clone())
                    .machine
                    .dispatch_after(report(grant()));
                m = exact(out, joined(origin == 13, false), vec![insert()]);
                m = step(
                    m,
                    Event::Inserted(InsertResult::Inserted),
                    joined(origin == 13, false),
                    vec![Effect::Attach(key())],
                );
            }
        }
    }
    #[test]
    fn a7_10_legacy_resume() {
        let out = post(48);
        let [Effect::WriteRecord(r), Effect::Show(_)] = out.effects.as_slice() else {
            panic!("missing requested record")
        };
        let mut f = before_facts(36);
        f.record = JoinRecord::Record(r.clone());
        let out = pass(f).machine.dispatch_after(report(grant()));
        assert_eq!(out.row, Some(55));
        let m = step(
            out.machine,
            confirmed(true),
            Detecting,
            vec![Effect::RereadSelector],
        );
        step(m, reread(same()), Detecting, vec![Effect::AdoptLegacy]);
    }
    #[test]
    fn a7_11_legacy_c8_without_generation() {
        let out = opening(17, |f| {
            f.record = JoinRecord::Record(record(Stage::Admitted("d".into()), Format::Legacy));
            f.generation = Generation::Absent;
            f.selector = same();
        })
        .dispatch_after(report(grant()));
        exact(out, joined(false, false), vec![Effect::Attach(key())]);
    }
    #[test]
    fn a7_12_local_revocation() {
        for (origin, row) in [(28, 54), (13, 42), (17, 40)] {
            let mut r = report(grant());
            r.revocation = Revocation::Revoked;
            let out = opening(origin, |f| {
                f.request = req();
                f.selector = same();
            })
            .dispatch_after(r);
            assert_eq!(out.row, Some(row));
            assert!(!out.effects.contains(&Effect::AskHome));
        }
    }
    #[test]
    fn a7_13_c9_home_answers() {
        let m = post(43).machine;
        for code in codes() {
            if matches!(code, RefusalCode::Unavailable | RefusalCode::NoAnswer) {
                step(m.clone(), answer(code), joined(true, false), vec![]);
            } else {
                step(
                    m.clone(),
                    answer(code),
                    PendingAdmission,
                    vec![Effect::Detach],
                );
            }
        }
        step(m.clone(), confirmed(false), joined(true, false), vec![]);
        let m = step(
            m,
            confirmed(true),
            joined(true, false),
            vec![Effect::RereadSelector],
        );
        let m = step(
            m,
            reread(same()),
            joined(true, false),
            vec![Effect::AdoptLegacy],
        );
        step(
            m,
            Event::Written(WriteResult::Failed),
            joined(true, false),
            vec![],
        );
    }
    #[test]
    fn a7_14_c9_other_selector() {
        let out = opening(13, |f| {
            f.request = req();
            f.selector = selected("b", "other", true);
        })
        .dispatch_after(report(grant()));
        exact(out, joined(true, true), vec![Effect::Attach(key())]);
    }
    #[test]
    fn a7_15_candidate_home_failure() {
        let m = step(
            welcome(),
            Event::Attempt(Attempt::NotVerified),
            Continue,
            vec![],
        );
        assert!(m.words().is_some());
        step(
            welcome(),
            Event::Attempt(Attempt::NoQuorum),
            JoinProblem,
            vec![],
        );
    }
    #[test]
    fn a7_16_namespace_precedence() {
        let e = Event::VerifiedHistory {
            controllers: vec![],
            namespaces: Namespaces::Lacks(vec![]),
        };
        step(welcome(), e.clone(), CannotHold, vec![]);
        unchanged(post(40).machine, e);
    }
    #[test]
    fn a7_17_create_race_then_c8() {
        let other = selected("b", "other", true);
        let Selector::Row(row) = other.clone() else {
            unreachable!()
        };
        let m = step(
            inserting(),
            Event::Inserted(InsertResult::Exists(row)),
            OtherLibrary,
            vec![],
        );
        let mut f = before_facts(17);
        f.selector = other;
        exact(
            m.dispatch_before(f).machine.dispatch_after(report(grant())),
            joined(false, true),
            vec![Effect::Attach(key())],
        );
    }
    #[test]
    fn a7_18_other_create_results() {
        step(
            creating(),
            Event::Created(CreateResult::Cancelled),
            choices(true, true),
            vec![],
        );
        step(
            creating(),
            Event::Created(CreateResult::Failed),
            JoinProblem,
            vec![],
        );
        step(
            inserting(),
            Event::Inserted(InsertResult::Failed),
            JoinProblem,
            vec![],
        );
        for r in [
            SelectorRow::Creating("x".into()),
            SelectorRow::Selected {
                account: "a".into(),
                app: "other".into(),
                homes: vec![],
            },
        ] {
            step(
                inserting(),
                Event::Inserted(InsertResult::Exists(r)),
                Detecting,
                vec![Effect::ReadFacts],
            );
        }
    }
    #[test]
    fn a7_19_folder_verification_failure() {
        let m = screen(10)
            .transition(Event::ChooseLibrary {
                account: "a".into(),
                candidate_home: Some("candidate".into()),
            })
            .machine;
        step(m, Event::FolderVerified(false), Unknown, vec![]);
    }
    #[test]
    fn a7_20_other_invite_while_joined() {
        let m = step(
            post(40).machine,
            Event::Resolve(Resolution::Confirmed(target("b"))),
            OtherLibrary,
            vec![Effect::Detach],
        );
        let mut f = before_facts(17);
        f.selector = same();
        assert_eq!(
            m.dispatch_before(f)
                .machine
                .dispatch_after(report(grant()))
                .row,
            Some(40)
        );
    }
}

/// Independent literal preconditions. Broad predicates (including the catch-all)
/// overlap deliberately. A row is effective iff it matches and every earlier
/// predicate is false. Compare that partition with the public dispatch.
fn preconditions(f: &Facts) -> [bool; 37] {
    use Stage::*;
    let r = match &f.record {
        JoinRecord::Record(r) => Some(r),
        _ => None,
    };
    let stage = r.map(|r| &r.stage);
    let p = matches!(f.pointer, SavedPointer::Account(_));
    let m = matches!(f.marker, Marker::Names(_));
    let no_marker = f.marker == Marker::Absent;
    let no_record = f.record == JoinRecord::Absent;
    let no_journal = f.journal == Journal::Absent;
    let nothing = no_marker
        && no_record
        && no_journal
        && f.pointer == SavedPointer::Absent
        && f.request == StoredRequest::Absent
        && f.files == HeldFiles::Absent;
    let named = match &f.selector {
        Selector::Row(SelectorRow::Selected {
            account,
            app,
            homes,
        }) => Some((account, app, homes)),
        _ => None,
    };
    let mut names = vec![];
    if let Some(r) = r {
        names.push(&r.account);
    }
    if let Marker::Names(a) = &f.marker {
        names.push(a);
    }
    if let SavedPointer::Account(a) = &f.pointer {
        names.push(a);
    }
    if no_record {
        if let Journal::Admitted(a) = &f.journal {
            names.push(a);
        }
    }
    let other = named.is_some_and(|(a, _, _)| names.iter().any(|own| a != *own));
    let same = named.is_some_and(|(a, _, _)| names.contains(&a));
    let no_selector = matches!(
        f.selector,
        Selector::Absent | Selector::Unsupported | Selector::Row(SelectorRow::Creating(_))
    );
    let no_selection = matches!(f.selector, Selector::Absent | Selector::Unsupported);
    let unavailable = f.selector == Selector::Unavailable;
    let opening = matches!(stage, Some(Opening));
    let admitted = matches!(stage, Some(Admitted(_)));
    let granted = matches!(stage, Some(Granted(_)));
    let approval = matches!(stage, Some(Requested(_) | Approving(_)));
    let missing = f.request == StoredRequest::Absent;
    let digest = matches!(f.request, StoredRequest::Digest(_));
    let agrees = match (stage, &f.request) {
        (Some(Requested(a) | Approving(a) | Granted(a)), StoredRequest::Digest(b)) => a == b,
        _ => false,
    };
    let missing_live =
        r.is_some_and(|r| r.format == Format::New) && f.generation == Generation::Absent;
    let begin_again = opening && !p && missing && f.files == HeldFiles::Absent;
    [
        f.selector == Selector::Unreadable
            || f.record == JoinRecord::Unreadable
            || f.marker == Marker::Unreadable
            || f.pointer == SavedPointer::Unreadable
            || f.request == StoredRequest::Unreadable
            || f.files == HeldFiles::Unreadable
            || f.generation == Generation::Unreadable,
        names.windows(2).any(|w| w[0] != w[1]),
        nothing && unavailable,
        nothing && named.is_some_and(|(_, _, h)| !h.is_empty()),
        nothing && named.is_some_and(|(_, a, h)| h.is_empty() && a != "self"),
        nothing && named.is_some_and(|(_, a, h)| h.is_empty() && a == "self"),
        nothing && matches!(&f.selector, Selector::Row(SelectorRow::Creating(d)) if d == "cfg"),
        nothing && matches!(&f.selector, Selector::Row(SelectorRow::Creating(d)) if d != "cfg"),
        nothing && f.selector == Selector::Absent && f.folder == CloudFolder::Unreadable,
        nothing
            && f.selector == Selector::Absent
            && matches!(
                f.folder,
                CloudFolder::Libraries(_) | CloudFolder::PresentNotReadable
            ),
        nothing && no_selection && matches!(f.presence, Presence::Credential(_)),
        nothing && no_selection,
        f.marker == Marker::Empty && p && (no_record || admitted),
        f.marker == Marker::Empty,
        m && (!p || !admitted),
        m && admitted && missing_live,
        m && admitted && p,
        no_marker && r.is_some() && !opening && !p,
        no_marker && r.is_some() && other && !begin_again,
        no_marker && begin_again && other,
        no_marker && r.is_some() && unavailable,
        no_marker && opening && !p && no_selector,
        no_marker && opening && !p && same,
        no_marker && opening && p && missing,
        no_marker && opening && p && digest,
        no_marker && (approval || granted) && p && !agrees,
        no_marker && approval && p && agrees,
        no_marker && granted && p && agrees,
        no_marker && admitted && p && missing_live,
        no_marker && admitted && p,
        no_marker && no_record && p && other,
        no_marker && no_record && matches!(f.journal, Journal::Unreadable | Journal::Unfinished),
        no_marker && no_record && p && unavailable,
        no_marker && no_record && p && matches!(f.journal, Journal::Admitted(_)),
        no_marker && no_record && no_journal && p && missing,
        no_marker && no_record && no_journal && p && digest,
        true,
    ]
}
fn check_partition(out: Outcome, first: u8, predicates: &[bool], seen: &mut [bool; 56]) {
    let fired = out.row.unwrap();
    let effective: Vec<_> = predicates
        .iter()
        .enumerate()
        .filter(|(i, matches)| **matches && !predicates[..*i].contains(&true))
        .map(|(i, _)| first + i as u8)
        .collect();
    assert_eq!(effective, [fired]);
    seen[usize::from(fired - 1)] = true;
    assert!(!out.effects.contains(&Effect::RunHostCreate));
    if matches!(out.machine.state(), State::Joined { .. }) {
        assert!((40..=43).contains(&fired));
    }
}

/// The only payload tests before opening are equality, presence of a Home, and
/// the creator identity. Two representatives realize every equality partition
/// that can survive row 2. Further distinct accounts already match row 2.
fn selectors() -> Vec<Selector> {
    let mut values = vec![
        Selector::Unreadable,
        Selector::Absent,
        Selector::Unsupported,
        Selector::Unavailable,
        Selector::Row(SelectorRow::Creating("cfg".into())),
        Selector::Row(SelectorRow::Creating("x".into())),
    ];
    for a in ["a", "b"] {
        for app in ["self", "other"] {
            for home in [true, false] {
                values.push(selected(a, app, home));
            }
        }
    }
    values
}

mod first_run_totality {
    use super::*;
    #[test]
    fn before_open() {
        let mut seen = [false; 56];
        let mut check =
            |f: &Facts| check_partition(pass(f.clone()), 1, &preconditions(f), &mut seen);
        let mut records = vec![JoinRecord::Absent, JoinRecord::Unreadable];
        for format in [Format::Legacy, Format::New] {
            for stage in [
                Stage::Opening,
                Stage::Requested("d".into()),
                Stage::Approving("d".into()),
                Stage::Granted("d".into()),
                Stage::Admitted("d".into()),
            ] {
                records.push(JoinRecord::Record(record(stage, format)));
            }
        }
        let mut f = empty();
        // Row 1 dominates across all other axes. K and C are only read for
        // empty own state (I13–I14), and are crossed separately below.
        for selector in selectors() {
            f.selector = selector;
            for r in &records {
                f.record = r.clone();
                for m in [
                    Marker::Absent,
                    Marker::Empty,
                    Marker::Names("a".into()),
                    Marker::Names("b".into()),
                    Marker::Unreadable,
                ] {
                    f.marker = m;
                    for p in [
                        SavedPointer::Absent,
                        SavedPointer::Account("a".into()),
                        SavedPointer::Account("b".into()),
                        SavedPointer::Unreadable,
                    ] {
                        f.pointer = p;
                        for q in [
                            StoredRequest::Absent,
                            req(),
                            StoredRequest::Digest("x".into()),
                            StoredRequest::Unreadable,
                        ] {
                            f.request = q;
                            for files in
                                [HeldFiles::Absent, HeldFiles::Present, HeldFiles::Unreadable]
                            {
                                f.files = files;
                                for j in [
                                    Journal::Absent,
                                    Journal::Admitted("a".into()),
                                    Journal::Admitted("b".into()),
                                    Journal::Unfinished,
                                    Journal::Unreadable,
                                ] {
                                    f.journal = j;
                                    for generation in [
                                        Generation::Absent,
                                        Generation::Live,
                                        Generation::Unreadable,
                                        Generation::NotApplicable,
                                    ] {
                                        f.generation = generation;
                                        check(&f);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for selector in selectors() {
            for presence in [
                Presence::NotAsked,
                Presence::Credential(credential()),
                Presence::NoAnswer(String::new()),
            ] {
                for folder in [
                    CloudFolder::Absent,
                    CloudFolder::Libraries(vec![]),
                    CloudFolder::NotAsked,
                    CloudFolder::PresentNotReadable,
                    CloudFolder::Unavailable,
                    CloudFolder::Unreadable,
                    CloudFolder::Unsupported,
                ] {
                    check(&Facts {
                        selector: selector.clone(),
                        presence: presence.clone(),
                        folder,
                        ..empty()
                    });
                }
            }
        }
        assert!(seen[..37].iter().all(|matched| *matched));
    }
    #[test]
    fn after_open() {
        let mut seen = [false; 56];
        // Each reachable opening continuation, both formats, both sides of
        // every digest comparison, each I15 report, I16, and selector relation.
        // T4 follows the same rows as 23, without the selector precondition.
        for from in [4, 13, 17, 23, 25, 27, 28, 30, 34, 36] {
            for format in [Format::Legacy, Format::New] {
                for selector in selectors() {
                    for before in [StoredRequest::Absent, req()] {
                        let mut f = before_facts(from);
                        f.selector = selector.clone();
                        f.request = before.clone();
                        if let JoinRecord::Record(r) = &mut f.record {
                            r.format = format;
                        }
                        let out = pass(f);
                        if out.row != Some(from) {
                            continue;
                        }
                        let mut m = out.machine;
                        if from == 4 {
                            m = m
                                .transition(Event::ContinueWithDevice)
                                .machine
                                .transition(ok())
                                .machine;
                        }
                        if from == 34 {
                            m = m.transition(ok()).machine;
                        }
                        if m.state() != &State::Detecting {
                            continue;
                        }
                        for n in [
                            OpenedSession::Waiting,
                            grant(),
                            OpenedSession::Grant("x".into()),
                            OpenedSession::Failed,
                            OpenedSession::Unreadable,
                        ] {
                            for reread in [
                                StoredRequest::Absent,
                                req(),
                                StoredRequest::Digest("x".into()),
                                StoredRequest::Unreadable,
                            ] {
                                for revoked in [false, true] {
                                    let mut r = report(n.clone());
                                    r.request = reread.clone();
                                    if revoked {
                                        r.revocation = Revocation::Revoked;
                                    }
                                    let waiting = n == OpenedSession::Waiting;
                                    let grant = matches!(n, OpenedSession::Grant(_));
                                    let other = matches!(&selector, Selector::Row(SelectorRow::Selected { account,.. }) if account != "a");
                                    let changed = reread != before;
                                    let predicates = [
                                        n == OpenedSession::Failed,
                                        n == OpenedSession::Unreadable
                                            || reread == StoredRequest::Unreadable,
                                        from == 17,
                                        from == 13 && other,
                                        from == 13
                                            && (before == StoredRequest::Absent
                                                || reread == StoredRequest::Absent
                                                || revoked),
                                        from == 13,
                                        matches!(from, 30 | 34),
                                        matches!(from, 4 | 23 | 25 | 36) && grant,
                                        matches!(from, 4 | 23) && waiting,
                                        matches!(from, 25 | 36) && waiting && changed,
                                        matches!(from, 25 | 36) && waiting && !changed,
                                        from == 27 && waiting,
                                        from == 27 && grant && format == Format::New,
                                        from == 27
                                            && grant
                                            && format == Format::Legacy
                                            && (reread != req() || n != super::grant()),
                                        from == 28 && waiting,
                                        from == 28 && grant && n != super::grant(),
                                        matches!(from, 27 | 28) && revoked,
                                        from == 27,
                                        from == 28,
                                    ];
                                    check_partition(
                                        m.clone().dispatch_after(r),
                                        38,
                                        &predicates,
                                        &mut seen,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(seen[37..].iter().all(|matched| *matched));
    }
}

/// A closed inventory makes an added effect require a review of the deletion
/// invariant. The only removals are queue-local D2/D6, also after D3's mark.
fn check_detection_effect(e: &Effect) {
    match e {
        Effect::Show(_)
        | Effect::ReadFacts
        | Effect::RereadSelector
        | Effect::AskPresence(_)
        | Effect::ListFolder
        | Effect::WriteRecord(_)
        | Effect::OpenSession(_)
        | Effect::StartAttempt { .. }
        | Effect::StartPairing
        | Effect::SignGrant
        | Effect::Publish
        | Effect::AskHome
        | Effect::AdoptLegacy
        | Effect::WriteJoinedFlag(_)
        | Effect::InsertSelector { .. }
        | Effect::Attach(_)
        | Effect::Detach
        | Effect::RunHostCreate
        | Effect::ConvertJournal => {}
        Effect::MarkLegacyItems(_)
        | Effect::DrainItem(_)
        | Effect::RemoveItem
        | Effect::DiscardItem
        | Effect::RequestSync(_) => panic!("queue effect outside a drain: {e:?}"),
    }
}

fn events() -> Vec<Event> {
    vec![
        Event::Launch,
        Event::Foreground,
        Event::CheckAgain,
        Event::Retry { now: 12 },
        Event::FactsRead(empty()),
        Event::SessionReported(report(grant())),
        Event::Presence(Presence::Credential(credential())),
        Event::Folder(CloudFolder::Absent),
        reread(same()),
        reread(Selector::Unreadable),
        Event::Resolve(Resolution::Confirmed(target("a"))),
        Event::ContinueWithDevice,
        Event::UsePasskey,
        Event::StartNewLibrary,
        Event::Created(CreateResult::Created {
            account: "a".into(),
            homes: homes(),
        }),
        Event::Inserted(InsertResult::Inserted),
        Event::FolderChanged,
        Event::ChooseLibrary {
            account: "a".into(),
            candidate_home: Some("candidate".into()),
        },
        Event::FolderVerified(true),
        Event::Attempt(Attempt::Promoted {
            session: "s".into(),
            homes: homes(),
            digest: "d".into(),
        }),
        Event::VerifiedHistory {
            controllers: vec![],
            namespaces: Namespaces::Covers,
        },
        Event::StartPairing,
        Event::Pairing(Pairing::Digits("123456".into())),
        Event::GrantArrived,
        Event::Approve,
        confirmed(true),
        ok(),
        Event::Written(WriteResult::Failed),
        Event::SelectorChanged,
        Event::PasskeyJoinFinished,
    ]
}
fn machines() -> Vec<FirstRun> {
    let mut cases: Vec<_> = (1..=37)
        .map(screen)
        .chain((38..=56).map(|r| post(r).machine))
        .collect();
    cases.extend([
        creating(),
        inserting(),
        welcome(),
        compare(),
        post(49).machine.transition(Event::Approve).machine,
    ]);
    cases
}

mod first_run_invariants {
    use super::*;
    #[test]
    fn creation_requires_explicit_choice() {
        for m in machines() {
            for e in events() {
                let out = m.clone().transition(e.clone());
                if out.effects.contains(&Effect::RunHostCreate) {
                    assert_eq!(e, Event::StartNewLibrary);
                    assert!(matches!(
                        m.state(),
                        State::Choices {
                            offer_create: true,
                            ..
                        }
                    ));
                }
            }
        }
    }
    #[test]
    fn detection_never_deletes() {
        for row in 1..=56 {
            let out = if row <= 37 {
                pass(before_facts(row))
            } else {
                post(row)
            };
            out.effects.iter().for_each(check_detection_effect);
        }
        for m in machines() {
            for e in events() {
                m.clone()
                    .transition(e)
                    .effects
                    .iter()
                    .for_each(check_detection_effect);
            }
        }
    }
    #[test]
    fn unreadable_stops_join_work() {
        for row in 1..=37 {
            for damage in 0..7 {
                let mut f = before_facts(row);
                match damage {
                    0 => f.selector = Selector::Unreadable,
                    1 => f.record = JoinRecord::Unreadable,
                    2 => f.marker = Marker::Unreadable,
                    3 => f.pointer = SavedPointer::Unreadable,
                    4 => f.request = StoredRequest::Unreadable,
                    5 => f.files = HeldFiles::Unreadable,
                    _ => f.generation = Generation::Unreadable,
                }
                let m = exact(pass(f), State::Unknown, vec![]);
                for e in events() {
                    assert!(m
                        .clone()
                        .transition(e)
                        .effects
                        .iter()
                        .all(|e| matches!(e, Effect::ReadFacts | Effect::Show(_))));
                }
            }
        }
        // I11 has its own ownership row; C9 can open but cannot upgrade an
        // unreadable journal. With R present the journal is never consulted.
        let m = opening(13, |f| {
            f.journal = Journal::Unreadable;
            f.request = req();
        });
        exact(m.dispatch_after(report(grant())), State::Unknown, vec![]);
        exact(pass(before_facts(32)), State::PasskeyJoinOwned, vec![]);
    }
    #[test]
    fn joined_requires_a_marker() {
        for m in machines() {
            for e in events() {
                let out = m.clone().transition(e);
                if !matches!(m.state(), State::Joined { .. }) && !matches!(out.row, Some(40..=43)) {
                    assert!(!matches!(out.machine.state(), State::Joined { .. }));
                }
            }
        }
        for from in [30, 34] {
            let m = opening(from, |_| {})
                .dispatch_after(report(grant()))
                .machine;
            let mut out = m.transition(reread(same()));
            while !out.effects.contains(&Effect::WriteJoinedFlag("a".into())) {
                assert!(out
                    .effects
                    .iter()
                    .any(|e| matches!(e, Effect::AdoptLegacy | Effect::WriteRecord(_))));
                assert!(!matches!(out.machine.state(), State::Joined { .. }));
                out = out.machine.transition(ok());
            }
            step(
                out.machine.clone(),
                Event::Written(WriteResult::Failed),
                State::JoinProblem,
                vec![],
            );
            step(
                out.machine,
                ok(),
                joined(false, false),
                vec![Effect::Attach(key())],
            );
        }
    }
}

mod first_run_spec_questions {
    use super::*;
    #[test]
    fn absent_digests() {
        let mut f = before_facts(34);
        f.request = StoredRequest::Absent;
        exact(pass(f), State::Unknown, vec![]);
        let mut r = report(OpenedSession::Waiting);
        r.request = StoredRequest::Absent;
        exact(
            opening(23, |_| {}).dispatch_after(r),
            State::Unknown,
            vec![],
        );
    }
    #[test]
    fn secondary_paths_preserve_progress() {
        step(
            post(49).machine,
            Event::Resolve(Resolution::Confirmed(target("a"))),
            State::Unknown,
            vec![],
        );
        let f = Facts {
            selector: Selector::Unsupported,
            presence: Presence::Credential(credential()),
            ..empty()
        };
        step(
            pass(f).machine,
            Event::ChooseLibrary {
                account: "a".into(),
                candidate_home: Some("candidate".into()),
            },
            State::Unknown,
            vec![],
        );
    }
}
