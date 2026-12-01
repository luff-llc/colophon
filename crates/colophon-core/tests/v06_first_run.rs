//! Appendix A fixtures. Each assertion drives the public machine as an adapter
//! would, including write acknowledgements between dependent commands.
#![allow(clippy::unwrap_used)]
use colophon_core::v06::first_run::*;

/// The instance value of every machine under test, and that of a machine it replaced.
const INSTANCE: [u8; 16] = [7; 16];
const ANOTHER: [u8; 16] = [9; 16];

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
/// A write, without its precondition: `exact` compares the record written, and
/// `write_preconditions` checks what each write must find.
fn write(stage: Stage, format: Format) -> Effect {
    Effect::WriteRecord {
        record: record(stage, format),
        prior: None,
    }
}
fn binding() -> Binding {
    Binding {
        account: "a".into(),
        session: "s".into(),
        digest: "d".into(),
    }
}
fn ask_home() -> Effect {
    Effect::AskHome(binding())
}
fn sign() -> Effect {
    Effect::SignGrant(binding())
}
fn publish() -> Effect {
    Effect::Publish(binding())
}
fn adopt() -> Effect {
    Effect::AdoptLegacy(binding())
}
fn convert() -> Effect {
    Effect::ConvertJournal {
        account: "a".into(),
        digest: "d".into(),
    }
}
fn verified() -> Event {
    Event::FolderVerified {
        account: "a".into(),
        head: Some("h".into()),
        verified: true,
    }
}
fn unverified() -> Event {
    Event::FolderVerified {
        account: "a".into(),
        head: None,
        verified: false,
    }
}
/// The effects that report a result.
fn reports(e: &Effect) -> bool {
    matches!(
        e,
        Effect::ReadFacts
            | Effect::RereadSelector
            | Effect::AskPresence(_)
            | Effect::ListFolder(_)
            | Effect::WriteRecord { .. }
            | Effect::OpenSession(_)
            | Effect::StartAttempt { .. }
            | Effect::SignGrant(_)
            | Effect::Publish(_)
            | Effect::AskHome(_)
            | Effect::AdoptLegacy(_)
            | Effect::WriteJoinedFlag(_)
            | Effect::InsertSelector { .. }
            | Effect::RunHostCreate
            | Effect::ConvertJournal { .. }
    )
}
fn promoted() -> Event {
    Event::Attempt(Attempt::Promoted {
        account: "a".into(),
        session: "s".into(),
        homes: homes(),
        digest: "d".into(),
    })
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
        credential_id: credential().id,
        sheet: false,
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
        binding: binding(),
    }
}
fn answer(code: RefusalCode) -> Event {
    Event::Home {
        answer: HomeAnswer::Answer {
            code,
            retry_after: Some(10),
        },
        marking_complete: true,
        binding: binding(),
    }
}
fn report(result: OpenedSession) -> SessionReport {
    SessionReport {
        account: "a".into(),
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
/// The events that are the result of an effect.
fn is_result(e: &Event) -> bool {
    matches!(
        e,
        Event::FactsRead(_)
            | Event::SessionReported(_)
            | Event::Presence(_)
            | Event::Folder(_)
            | Event::SelectorRead { .. }
            | Event::Created(_)
            | Event::Inserted(_)
            | Event::FolderVerified { .. }
            | Event::Abandoned
            | Event::Attempt(_)
            | Event::VerifiedHistory { .. }
            | Event::Home { .. }
            | Event::Written(_)
    )
}
/// An operation ID that no machine here waits for: the first of a machine made with
/// another instance value.
fn spent() -> OperationId {
    FirstRun::transition(FirstRun::new(host(), ANOTHER), Event::Launch)
        .operation
        .unwrap()
}

/// The adapter's side of a pass and of an opened session, as events.
trait Drive {
    /// One event, as an adapter delivers it: a result goes back under the ID of the
    /// operation that is outstanding. With none outstanding it is unsolicited, and
    /// carries an ID nothing waits for.
    fn on(self, e: Event) -> Outcome;
    /// One pass: a launch, the facts, and the answers to the get and the listing the
    /// machine asks for. A fixture that says `NotAsked` is answered with nothing found.
    fn pass_with(self, f: Facts) -> Outcome;
    /// The session the machine asked for reports.
    fn opened_with(self, r: SessionReport) -> Outcome;
}
impl Drive for FirstRun {
    fn on(self, e: Event) -> Outcome {
        let out = if is_result(&e) {
            let operation = self.operation().unwrap_or_else(spent);
            self.answer(operation, e)
        } else {
            FirstRun::transition(self, e)
        };
        // No step has two effects that report a result, and the one that does is the
        // one the step's operation ID is for. Every step of every test passes here.
        let reporting = out.effects.iter().filter(|e| reports(e)).count();
        assert!(reporting <= 1, "{:?}", out.effects);
        assert_eq!(reporting == 1, out.operation.is_some(), "{:?}", out.effects);
        out
    }
    fn pass_with(self, f: Facts) -> Outcome {
        let m = self.on(Event::Launch).machine;
        let mut out = m.on(Event::FactsRead(f));
        if out.effects.contains(&Effect::AskPresence("rp".into())) {
            out = out
                .machine
                .on(Event::Presence(Presence::NoAnswer(String::new())));
        }
        if out.effects.contains(&Effect::ListFolder(None)) {
            out = out.machine.on(Event::Folder(CloudFolder::Absent));
        }
        out
    }
    fn opened_with(self, r: SessionReport) -> Outcome {
        self.on(Event::SessionReported(r))
    }
}
fn pass(f: Facts) -> Outcome {
    FirstRun::new(host(), INSTANCE).pass_with(f)
}

fn exact(out: Outcome, state: State, mut effects: Vec<Effect>) -> FirstRun {
    effects.push(Effect::Show(state.clone()));
    let actual: Vec<Effect> = out
        .effects
        .iter()
        .cloned()
        .map(|e| match e {
            Effect::WriteRecord { record, .. } => Effect::WriteRecord {
                record,
                prior: None,
            },
            e => e,
        })
        .collect();
    assert_eq!(actual, effects, "row {:?}", out.row);
    // One effect at most reports a result, and it is the one that carries the ID.
    assert_eq!(out.operation, out.machine.operation());
    assert_eq!(out.machine.state(), &state);
    out.machine
}
fn step(m: FirstRun, event: Event, state: State, effects: Vec<Effect>) -> FirstRun {
    exact(m.on(event), state, effects)
}
fn unchanged(m: FirstRun, event: Event) {
    let out = m.clone().on(event);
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
    if matches!(row, 13 | 16 | 17 | 19 | 24..=37) {
        f.pointer = SavedPointer::Account("a".into());
    }
    if matches!(row, 17 | 30) {
        f.generation = Generation::Live;
    }
    if matches!(row, 16 | 29) {
        f.generation = Generation::Absent;
    }
    if matches!(row, 25 | 27 | 28 | 35 | 37) {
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
        34 | 35 => f.journal = Journal::Admitted("a".into()),
        38 => f.files = HeldFiles::Present,
        _ => {}
    }
    f
}
fn opening(row: u8, configure: impl FnOnce(&mut Facts)) -> FirstRun {
    let mut facts = before_facts(row);
    configure(&mut facts);
    let out = pass(facts);
    assert_eq!(out.row, Some(row));
    if row == 35 {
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
        39..=41 => 17,
        42..=44 => 13,
        45 => 30,
        46 => 25,
        47 | 48 => 23,
        49 => 25,
        50 => 37,
        51..=53 | 57 => 27,
        54..=56 | 58 => 28,
        _ => panic!("row {row}"),
    };
    let m = opening(origin, |f| {
        f.selector = if row == 42 {
            selected("b", "other", true)
        } else {
            same()
        };
        if row == 44 {
            f.request = req();
        }
        if matches!(row, 53 | 57) {
            f.record = JoinRecord::Record(record(Stage::Approving("d".into()), Format::Legacy));
        }
    });
    let mut r = report(match row {
        39 => OpenedSession::Failed,
        40 => OpenedSession::Unreadable,
        41..=45 | 47..=51 | 54 => OpenedSession::Waiting,
        55 => OpenedSession::Grant("x".into()),
        _ => grant(),
    });
    if row == 47 {
        r.request = StoredRequest::Absent;
    }
    if matches!(row, 49 | 53) {
        r.request = StoredRequest::Digest("x".into());
    }
    if row == 56 {
        r.revocation = Revocation::Revoked;
    }
    m.opened_with(r)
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
        row_34: 34, Unknown, [];
        row_35: 35, Detecting, [convert()];
        row_36: 36, Unknown, [];
        row_37: 37, Detecting, [opened()];
        row_38: 38, Unknown, [];
    );
    rows!(after_case;
        row_39: 39, JoinProblem, [];
        row_40: 40, Unknown, [];
        row_41: 41, joined(false, false), [Effect::Attach(key())];
        row_42: 42, joined(true, true), [Effect::Attach(key())];
        row_43: 43, joined(true, false), [Effect::Attach(key())];
        row_44: 44, joined(true, false), [Effect::Attach(key()), ask_home()];
        row_45: 45, Detecting, [Effect::RereadSelector];
        row_46: 46, Unknown, [];
        row_47: 47, Unknown, [];
        row_48: 48, Detecting, [write(Stage::Requested("d".into()), Format::New)];
        row_49: 49, Unknown, [];
        row_50: 50, Detecting, [write(Stage::Requested("d".into()), Format::Legacy)];
        row_51: 51, Waiting, [];
        row_52: 52, Unknown, [];
        row_53: 53, Unknown, [];
        row_54: 54, Unknown, [];
        row_55: 55, Unknown, [];
        row_56: 56, refused(Action::None), [];
        row_57: 57, Detecting, [ask_home()];
        row_58: 58, Detecting, [ask_home()];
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
        post(51).machine,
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
                FirstRun::new(host(), INSTANCE),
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
                vec![Effect::ListFolder(None)],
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
            step(post(45).machine, reread(s), state, vec![]);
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
        assert_eq!(m.opened_with(report(grant())).row, Some(46));
    }
    #[test]
    fn t05_write_before_attempt() {
        assert_eq!(welcome().state(), &WelcomeBack);
        let m = screen(4).on(Event::UsePasskey).machine;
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
        for row in [10, 11] {
            step(
                screen(row),
                Event::FolderChanged,
                Detecting,
                vec![Effect::ReadFacts],
            );
        }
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
        let choose = || Event::ChooseLibrary {
            account: "a".into(),
            candidate_home: Some("candidate".into()),
        };
        let mut f = before_facts(10);
        f.presence = Presence::Credential(credential());
        let m = step(
            pass(f).machine,
            choose(),
            FoundLibrary,
            vec![Effect::ListFolder(Some("a".into()))],
        );
        step(
            m,
            verified(),
            WelcomeBack,
            vec![write(Stage::Opening, Format::New)],
        );
        // `needsLibrary` has no listing to choose from. The person reaches a library
        // there through T3, and a library that appears is a pass (T9).
        unchanged(screen(11), choose());
        step(
            screen(11),
            Event::Resolve(Resolution::Confirmed(target("a"))),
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
        assert_eq!(m.opened_with(report(OpenedSession::Waiting)).row, Some(48));
    }
    #[test]
    fn t13_controllers_that_may_not_approve() {
        let controller = |id: u8, may_approve| Controller {
            credential_id: vec![id],
            relying_party: "rp".into(),
            may_approve,
        };
        let history = |controllers| Event::VerifiedHistory {
            controllers,
            namespaces: Namespaces::Covers,
        };
        // The credential that answered is listed, and may read but not approve.
        step(
            welcome(),
            history(vec![controller(1, false), controller(9, false)]),
            Detecting,
            vec![opened()],
        );
        // One that may approve keeps the attempt going; the machine asks for nothing.
        unchanged(
            welcome(),
            history(vec![controller(1, false), controller(9, true)]),
        );
    }
    #[test]
    fn t14_unverified() {
        let m = step(
            welcome(),
            Event::Attempt(Attempt::NotVerified),
            Continue,
            vec![],
        );
        assert_eq!(m.note(), Some(&Note::HistoryNotVerified));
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
        assert_eq!(m.note(), Some(&Note::AttemptRefused("reason".into())));
    }
    #[test]
    fn t16_promoted() {
        // A promotion is recorded by the store, not by this machine: the record is at
        // `admitted` with its live generation before the result arrives. The machine
        // rereads the selector and then the facts, and writes no record of its own.
        let promoted_machine = || {
            let m = step(
                welcome(),
                promoted(),
                Detecting,
                vec![Effect::RereadSelector],
            );
            step(m, reread(same()), Detecting, vec![Effect::ReadFacts])
        };
        let mut f = before_facts(30);
        f.selector = same();
        let out = promoted_machine().on(Event::FactsRead(f));
        assert_eq!(out.row, Some(30));
        let m = exact(out, Detecting, vec![opened()]);
        let out = m.opened_with(report(grant()));
        assert_eq!(out.row, Some(45));
        let m = exact(out, Detecting, vec![Effect::RereadSelector]);
        let m = step(
            m,
            reread(same()),
            Detecting,
            vec![Effect::WriteJoinedFlag("a".into())],
        );
        step(m, ok(), joined(false, false), vec![Effect::Attach(key())]);
        // A store or adapter that reports a promotion and leaves the record at
        // `opening` broke its contract. The facts say C18: `unknown`, nothing written.
        let out = promoted_machine().on(Event::FactsRead(before_facts(23)));
        assert_eq!(out.row, Some(23));
        let m = exact(out, Detecting, vec![opened()]);
        let out = m.opened_with(report(grant()));
        assert_eq!(out.row, Some(46));
        exact(out, Unknown, vec![]);
        // The reread still stops the step (T2).
        let m = step(
            welcome(),
            promoted(),
            Detecting,
            vec![Effect::RereadSelector],
        );
        step(
            m,
            reread(selected("b", "other", true)),
            OtherLibrary,
            vec![],
        );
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
            post(51).machine,
            Event::GrantArrived,
            Detecting,
            vec![Effect::ReadFacts],
        );
    }
    #[test]
    fn t21_four_rereads() {
        let mut m = step(
            post(51).machine,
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
        m = step(m, reread(same()), Detecting, vec![sign()]);
        m = step(m, ok(), Detecting, vec![Effect::RereadSelector]);
        step(m.clone(), stop.clone(), OtherLibrary, vec![]);
        m = step(m, reread(same()), Detecting, vec![Effect::RereadSelector]);
        step(m.clone(), stop, OtherLibrary, vec![]);
        m = step(m, reread(same()), Detecting, vec![publish()]);
        step(m, ok(), Detecting, vec![ask_home()]);
    }
    #[test]
    fn t22_durable_flag() {
        let m = step(
            post(57).machine,
            confirmed(true),
            Detecting,
            vec![Effect::RereadSelector],
        );
        let m = step(m, reread(same()), Detecting, vec![adopt()]);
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
            post(45).machine,
            reread(same()),
            Detecting,
            vec![Effect::WriteJoinedFlag("a".into())],
        );
        let m = step(m, Event::Written(WriteResult::Failed), JoinProblem, vec![]);
        assert_eq!(m.note(), Some(&Note::ProgressNotSaved));
    }
    #[test]
    fn t23_each_step_failing() {
        let fails = |m: FirstRun| {
            let m = step(m, Event::Written(WriteResult::Failed), JoinProblem, vec![]);
            assert_eq!(m.note(), Some(&Note::ProgressNotSaved));
        };
        // T21: the record at approving, the signature, the publication.
        let m = step(
            post(51).machine,
            Event::Approve,
            Detecting,
            vec![Effect::RereadSelector],
        );
        let m = step(
            m,
            reread(same()),
            Detecting,
            vec![write(Stage::Approving("d".into()), Format::New)],
        );
        fails(m.clone());
        let m = step(m, ok(), Detecting, vec![Effect::RereadSelector]);
        let m = step(m, reread(same()), Detecting, vec![sign()]);
        fails(m.clone());
        let m = step(m, ok(), Detecting, vec![Effect::RereadSelector]);
        let m = step(m, reread(same()), Detecting, vec![Effect::RereadSelector]);
        let m = step(m, reread(same()), Detecting, vec![publish()]);
        fails(m);
        // T22: adoption, the record at admitted, the joined flag.
        let m = step(
            post(57).machine,
            confirmed(true),
            Detecting,
            vec![Effect::RereadSelector],
        );
        let m = step(m, reread(same()), Detecting, vec![adopt()]);
        fails(m.clone());
        let m = step(
            m,
            ok(),
            Detecting,
            vec![write(Stage::Admitted("d".into()), Format::New)],
        );
        fails(m.clone());
        let m = step(
            m,
            ok(),
            Detecting,
            vec![Effect::WriteJoinedFlag("a".into())],
        );
        fails(m);
    }
    #[test]
    fn t22_legacy_upgrade_stops_and_failures() {
        // After row 44 the device stays joined, legacy, whatever stops the upgrade.
        let legacy = joined(true, false);
        let m = step(
            post(44).machine,
            confirmed(true),
            legacy.clone(),
            vec![Effect::RereadSelector],
        );
        for (selector, note) in [
            (selected("b", "other", true), true),
            (Selector::Unavailable, false),
            (Selector::Unreadable, false),
        ] {
            step(m.clone(), reread(selector), joined(true, note), vec![]);
        }
        let failed = || Event::Written(WriteResult::Failed);
        let m = step(m, reread(same()), legacy.clone(), vec![adopt()]);
        step(m.clone(), failed(), legacy.clone(), vec![]);
        let m = step(
            m,
            ok(),
            legacy.clone(),
            vec![write(Stage::Admitted("d".into()), Format::New)],
        );
        step(m.clone(), failed(), legacy.clone(), vec![]);
        let m = step(
            m,
            ok(),
            legacy.clone(),
            vec![Effect::WriteJoinedFlag("a".into())],
        );
        step(m.clone(), failed(), legacy, vec![]);
        // The library is attached already, so the upgrade attaches nothing.
        step(m, ok(), joined(false, false), vec![]);
    }
    #[test]
    fn t24_refusal() {
        let m = step(
            post(58).machine,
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
        let m = opening(17, |_| {}).opened_with(report(grant())).machine;
        step(
            m,
            Event::Inserted(InsertResult::Inserted),
            joined(false, false),
            vec![Effect::Attach(key())],
        );
    }
    #[test]
    fn t25_a_failed_insert_still_attaches() {
        // The selector is a hint: a joined app is not kept out of its library because
        // the row could not be written. The insert is asked again on the next pass.
        for (origin, legacy) in [(17, false), (13, true)] {
            let m = opening(origin, |_| {}).opened_with(report(grant())).machine;
            step(
                m,
                Event::Inserted(InsertResult::Failed),
                joined(legacy, false),
                vec![Effect::Attach(key())],
            );
        }
        let m = opening(17, |_| {}).opened_with(report(grant())).machine;
        let row = SelectorRow::Selected {
            account: "b".into(),
            app: "other".into(),
            homes: homes(),
        };
        step(
            m,
            Event::Inserted(InsertResult::Exists(row)),
            joined(false, true),
            vec![Effect::Attach(key())],
        );
    }
    #[test]
    fn t26_detach() {
        let m = post(41).machine;
        exact(
            m.clone().pass_with(before_facts(1)),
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
            m.pass_with(f).machine.opened_with(r),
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
            let m = post(58).machine.on(answer(code)).machine;
            step(m, Event::CheckAgain, Detecting, vec![Effect::ReadFacts]);
        }
        unchanged(post(56).machine, Event::CheckAgain);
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
            post(41).machine,
            item(Item::Undecodable, false),
            vec![Effect::DiscardItem],
            false,
            false,
        );
    }
    #[test]
    fn d3_mark_and_reevaluate() {
        for durable in [false, true] {
            let m = post(43).machine;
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
            post(41).machine,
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
            post(41).machine,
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
            post(41).machine,
            item(bound(), true),
            vec![Effect::RemoveItem],
            false,
            false,
        );
    }
    #[test]
    fn d7_atomic_write() {
        let m = post(41).machine;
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
    fn q1_q10_nothing_is_drained_or_removed_unless_joined() {
        // Accepting an item is the inbox's work and never depends on the join (Q-1,
        // Q-10). The machine's part: outside `joined` every item is kept as it is.
        for m in machines() {
            if matches!(m.state(), State::Joined { .. }) && m.session().is_some() {
                continue;
            }
            for it in [
                bound(),
                Item::Bound("b".into()),
                Item::Unbound,
                Item::Undecodable,
            ] {
                for durable in [false, true] {
                    check(1, m.clone(), item(it.clone(), durable), vec![], false, true);
                }
            }
            check(1, m, QueueInput::End, vec![], false, true);
        }
    }
    #[test]
    fn q5_q6_mismatches_never_crowd_out_a_match() {
        // 200 items for another account, more than the inbox's bound of 128, are all
        // kept and counted; the drain has no limit of its own and reaches the match.
        let m = post(41).machine;
        let mut counted = 0;
        for _ in 0..200 {
            let out = m.queue(&key(), item(Item::Bound("b".into()), false));
            assert_eq!((out.row, out.stop), (5, false));
            assert!(out.effects.is_empty());
            counted += usize::from(out.counted);
        }
        assert_eq!(counted, 200);
        check(
            7,
            m.clone(),
            item(bound(), false),
            vec![Effect::DrainItem(key())],
            false,
            false,
        );
        check(
            8,
            m,
            QueueInput::End,
            vec![Effect::RequestSync(key())],
            false,
            false,
        );
    }
    #[test]
    fn q8_q9_marking_survives_a_crash_before_the_upgrade() {
        let mark = || vec![Effect::MarkLegacyItems("a".into())];
        // The Home says yes while unbound items are left: no upgrade on this pass.
        let m = step(
            post(44).machine,
            confirmed(false),
            joined(true, false),
            vec![],
        );
        check(
            3,
            m.clone(),
            item(Item::Unbound, false),
            mark(),
            false,
            false,
        );
        // An item once marked is bound, and is never marked again.
        check(
            7,
            m.clone(),
            item(bound(), false),
            vec![Effect::DrainItem(key())],
            false,
            false,
        );
        // The next launch is still legacy, marks the rest, and asks again.
        let mut f = before_facts(13);
        f.request = req();
        f.selector = same();
        let out = m.pass_with(f).machine.opened_with(report(grant()));
        assert_eq!(out.row, Some(44));
        let m = exact(out, joined(true, false), vec![ask_home()]);
        check(
            3,
            m.clone(),
            item(Item::Unbound, true),
            mark(),
            false,
            false,
        );
        step(
            m,
            confirmed(true),
            joined(true, false),
            vec![Effect::RereadSelector],
        );
    }
    #[test]
    fn d8_final_check() {
        let m = post(41).machine;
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
                let m = step(post(58).machine, answer(code.clone()), $state, vec![]);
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
            assert_eq!(pass(f).row, Some(38));
        }
    }
    #[test]
    fn a7_03_journal_precedence() {
        for journal in [
            Journal::Unreadable,
            Journal::Unfinished,
            Journal::Admitted("b".into()),
        ] {
            for row in [27, 13] {
                // With a record the record decides; and C9 holds whatever the journal
                // says, also when it names another account.
                let mut f = before_facts(row);
                f.journal = journal.clone();
                let out = pass(f);
                assert_eq!(out.row, Some(row));
                exact(out, Detecting, vec![opened()]);
            }
        }
        // Outside C9 an admitted journal is part of the app's own account (row 2).
        let mut f = before_facts(35);
        f.journal = Journal::Admitted("b".into());
        let out = pass(f);
        assert_eq!(out.row, Some(2));
        exact(out, Unknown, vec![]);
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
            let out =
                opening(row, |f| f.selector = Selector::Unavailable).opened_with(report(grant()));
            exact(out, joined(legacy, false), vec![Effect::Attach(key())]);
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
            (34, 31),
            (36, 31),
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
            vec![Effect::WriteRecord {
                record: r,
                prior: None,
            }],
        );
    }
    #[test]
    fn a7_09_insert_on_each_joined_pass() {
        for origin in [13, 17] {
            let f = before_facts(origin);
            let mut m = FirstRun::new(host(), INSTANCE);
            for pass in 0..2 {
                let out = m.pass_with(f.clone()).machine.opened_with(report(grant()));
                m = exact(out, joined(origin == 13, false), vec![insert()]);
                // The library is attached on entry. A later pass over the same
                // session asks for the insert again and attaches nothing.
                let attach = if pass == 0 {
                    vec![Effect::Attach(key())]
                } else {
                    vec![]
                };
                m = step(
                    m,
                    Event::Inserted(InsertResult::Inserted),
                    joined(origin == 13, false),
                    attach,
                );
            }
        }
    }
    #[test]
    fn a7_10_legacy_resume() {
        let out = post(50);
        let [Effect::WriteRecord { record: r, .. }, Effect::Show(_)] = out.effects.as_slice()
        else {
            panic!("missing requested record")
        };
        let mut f = before_facts(37);
        f.record = JoinRecord::Record(r.clone());
        let out = pass(f).machine.opened_with(report(grant()));
        assert_eq!(out.row, Some(57));
        let m = step(
            out.machine,
            confirmed(true),
            Detecting,
            vec![Effect::RereadSelector],
        );
        step(m, reread(same()), Detecting, vec![adopt()]);
    }
    #[test]
    fn a7_11_legacy_c8_without_generation() {
        let out = opening(17, |f| {
            f.record = JoinRecord::Record(record(Stage::Admitted("d".into()), Format::Legacy));
            f.generation = Generation::Absent;
            f.selector = same();
        })
        .opened_with(report(grant()));
        exact(out, joined(false, false), vec![Effect::Attach(key())]);
    }
    #[test]
    fn a7_12_local_revocation() {
        for (origin, row, state, effects) in [
            (28, 56, refused(Action::None), vec![]),
            (13, 43, joined(true, false), vec![Effect::Attach(key())]),
            (17, 41, joined(false, false), vec![Effect::Attach(key())]),
        ] {
            let mut r = report(grant());
            r.revocation = Revocation::Revoked;
            let out = opening(origin, |f| {
                f.request = req();
                f.selector = same();
            })
            .opened_with(r);
            assert_eq!(out.row, Some(row));
            exact(out, state, effects);
        }
    }
    #[test]
    fn a7_13_c9_home_answers() {
        let m = post(44).machine;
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
        let m = step(m, reread(same()), joined(true, false), vec![adopt()]);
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
        .opened_with(report(grant()));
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
        assert_eq!(m.note(), Some(&Note::HistoryNotVerified));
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
        unchanged(post(41).machine, e);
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
            m.pass_with(f).machine.opened_with(report(grant())),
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
            .on(Event::ChooseLibrary {
                account: "a".into(),
                candidate_home: Some("candidate".into()),
            })
            .machine;
        step(m, unverified(), Unknown, vec![]);
    }
    #[test]
    fn a7_20_other_invite_while_joined() {
        let m = step(
            post(41).machine,
            Event::Resolve(Resolution::Confirmed(target("b"))),
            OtherLibrary,
            vec![Effect::Detach],
        );
        let mut f = before_facts(17);
        f.selector = same();
        let out = m.pass_with(f).machine.opened_with(report(grant()));
        assert_eq!(out.row, Some(41));
        exact(out, joined(false, false), vec![Effect::Attach(key())]);
    }
}

/// Independent literal preconditions. Broad predicates (including the catch-all)
/// overlap deliberately. A row is effective iff it matches and every earlier
/// predicate is false. Compare that partition with the public dispatch.
fn preconditions(f: &Facts) -> [bool; 38] {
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
    if no_record && !(f.marker == Marker::Empty && p) {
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
        no_marker && no_record && p && matches!(f.journal, Journal::Admitted(_)) && missing,
        no_marker && no_record && p && matches!(f.journal, Journal::Admitted(_)) && digest,
        no_marker && no_record && no_journal && p && missing,
        no_marker && no_record && no_journal && p && digest,
        true,
    ]
}
fn check_partition(out: Outcome, first: u8, predicates: &[bool], seen: &mut [bool; 58]) {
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
        assert!((41..=44).contains(&fired));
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
        let mut seen = [false; 58];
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
        assert!(seen[..38].iter().all(|matched| *matched));
    }
    #[test]
    fn after_open() {
        let mut seen = [false; 58];
        // Each reachable opening continuation, both formats, both sides of
        // every digest comparison, each I15 report, I16, and selector relation.
        // T4 follows the same rows as 23, without the selector precondition.
        for from in [4, 13, 17, 23, 25, 27, 28, 30, 35, 37] {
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
                            m = m.on(Event::ContinueWithDevice).machine.on(ok()).machine;
                        }
                        if from == 35 {
                            m = m.on(ok()).machine;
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
                                    // The session is the one that was asked for: after
                                    // T4 that is the selector's library, whichever it is.
                                    if let (
                                        4,
                                        Selector::Row(SelectorRow::Selected { account, .. }),
                                    ) = (from, &selector)
                                    {
                                        r.account = account.clone();
                                    }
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
                                        matches!(from, 30 | 35),
                                        matches!(from, 4 | 23 | 25 | 37) && grant,
                                        matches!(from, 4 | 23)
                                            && waiting
                                            && reread == StoredRequest::Absent,
                                        matches!(from, 4 | 23) && waiting,
                                        matches!(from, 25 | 37) && waiting && changed,
                                        matches!(from, 25 | 37) && waiting && !changed,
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
                                        m.clone().opened_with(r),
                                        39,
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
        assert!(seen[38..].iter().all(|matched| *matched));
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
        | Effect::ListFolder(_)
        | Effect::WriteRecord { .. }
        | Effect::OpenSession(_)
        | Effect::StartAttempt { .. }
        | Effect::StartPairing
        | Effect::SignGrant(_)
        | Effect::Publish(_)
        | Effect::AskHome(_)
        | Effect::AdoptLegacy(_)
        | Effect::WriteJoinedFlag(_)
        | Effect::InsertSelector { .. }
        | Effect::Attach(_)
        | Effect::Detach
        | Effect::RunHostCreate
        | Effect::ConvertJournal { .. } => {}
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
        verified(),
        promoted(),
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
    let mut cases: Vec<_> = (1..=38)
        .map(screen)
        .chain((39..=58).map(|r| post(r).machine))
        .collect();
    cases.extend([
        creating(),
        inserting(),
        welcome(),
        compare(),
        post(51).machine.on(Event::Approve).machine,
    ]);
    cases
}

mod first_run_invariants {
    use super::*;
    #[test]
    fn creation_requires_explicit_choice() {
        for m in machines() {
            for e in events() {
                let out = m.clone().on(e.clone());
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
        for row in 1..=58 {
            let out = if row <= 38 {
                pass(before_facts(row))
            } else {
                post(row)
            };
            out.effects.iter().for_each(check_detection_effect);
        }
        for m in machines() {
            for e in events() {
                m.clone()
                    .on(e)
                    .effects
                    .iter()
                    .for_each(check_detection_effect);
            }
        }
    }
    #[test]
    fn unreadable_stops_join_work() {
        for row in 1..=38 {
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
                        .on(e)
                        .effects
                        .iter()
                        .all(|e| matches!(e, Effect::ReadFacts | Effect::Show(_))));
                }
            }
        }
        // I11 has its own ownership row. With R present the journal is never consulted.
        exact(pass(before_facts(32)), State::PasskeyJoinOwned, vec![]);
    }
    #[test]
    fn joined_requires_a_marker() {
        for m in machines() {
            for e in events() {
                let out = m.clone().on(e);
                if !matches!(m.state(), State::Joined { .. }) && !matches!(out.row, Some(41..=44)) {
                    assert!(!matches!(out.machine.state(), State::Joined { .. }));
                }
            }
        }
        for from in [30, 35] {
            let m = opening(from, |_| {}).opened_with(report(grant())).machine;
            let mut out = m.on(reread(same()));
            while !out.effects.contains(&Effect::WriteJoinedFlag("a".into())) {
                assert!(out
                    .effects
                    .iter()
                    .any(|e| matches!(e, Effect::AdoptLegacy(_) | Effect::WriteRecord { .. })));
                assert!(!matches!(out.machine.state(), State::Joined { .. }));
                out = out.machine.on(ok());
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

/// C8 in steady state: the facts of a joined app whose selector names its library.
fn steady() -> Facts {
    let mut f = before_facts(17);
    f.selector = same();
    f
}
fn chosen_library() -> FirstRun {
    screen(10)
        .on(Event::ChooseLibrary {
            account: "a".into(),
            candidate_home: Some("candidate".into()),
        })
        .machine
}
/// One machine for each effect that waits for a result: its name, the machine with the
/// operation outstanding, the state and effects when the adapter abandons it, and
/// whether a launch meanwhile is remembered (it is not while a pass reads its facts).
fn awaiting() -> Vec<(&'static str, FirstRun, State, Vec<Effect>, bool)> {
    use State::*;
    let run = |m: FirstRun, events: Vec<Event>| events.into_iter().fold(m, |m, e| m.on(e).machine);
    let launched = || FirstRun::new(host(), INSTANCE).on(Event::Launch).machine;
    let mut unasked = empty();
    unasked.folder = CloudFolder::NotAsked;
    let silent = run(launched(), vec![Event::FactsRead(unasked)]);
    let listing = run(
        silent.clone(),
        vec![Event::Presence(Presence::NoAnswer(String::new()))],
    );
    let approving = || post(51).machine.on(Event::Approve).machine;
    let admitting = || post(57).machine.on(confirmed(true)).machine;
    let entering = opening(17, |_| {}).opened_with(report(grant())).machine;
    let attach = vec![Effect::Attach(key())];
    vec![
        ("readFacts", launched(), JoinProblem, vec![], false),
        (
            "readFacts while joined",
            post(41).machine.on(Event::Launch).machine,
            joined(false, false),
            vec![],
            false,
        ),
        (
            "askPresence, step B0",
            silent,
            Detecting,
            vec![Effect::ListFolder(None)],
            false,
        ),
        (
            "listFolder, step C",
            listing,
            choices(true, true),
            vec![],
            false,
        ),
        (
            "askPresence, the person's get",
            screen(12).on(Event::UsePasskey).machine,
            choices(true, true),
            vec![],
            true,
        ),
        (
            "listFolder, a chosen library",
            chosen_library(),
            FoundLibrary,
            vec![],
            true,
        ),
        (
            "openSession",
            opening(27, |f| f.selector = same()),
            JoinProblem,
            vec![],
            true,
        ),
        (
            "convertJournal",
            pass(before_facts(35)).machine,
            JoinProblem,
            vec![],
            true,
        ),
        (
            "writeRecord, opening",
            screen(4).on(Event::ContinueWithDevice).machine,
            JoinProblem,
            vec![],
            true,
        ),
        (
            "writeRecord, requested",
            post(48).machine,
            JoinProblem,
            vec![],
            true,
        ),
        // An abandoned attempt is itself a pass, so a launch meanwhile adds none.
        (
            "startAttempt",
            welcome(),
            Detecting,
            vec![Effect::ReadFacts],
            false,
        ),
        (
            "openSession while joined",
            post(41).machine.pass_with(steady()).machine,
            joined(false, false),
            vec![],
            true,
        ),
        (
            "rereadSelector, T21",
            approving(),
            JoinProblem,
            vec![],
            true,
        ),
        (
            "writeRecord, approving",
            run(approving(), vec![reread(same())]),
            JoinProblem,
            vec![],
            true,
        ),
        (
            "signGrant",
            run(approving(), vec![reread(same()), ok(), reread(same())]),
            JoinProblem,
            vec![],
            true,
        ),
        (
            "publish",
            run(
                approving(),
                vec![
                    reread(same()),
                    ok(),
                    reread(same()),
                    ok(),
                    reread(same()),
                    reread(same()),
                ],
            ),
            JoinProblem,
            vec![],
            true,
        ),
        ("askHome", post(58).machine, PendingAdmission, vec![], true),
        (
            "askHome, the legacy upgrade",
            post(44).machine,
            joined(true, false),
            vec![],
            true,
        ),
        (
            "rereadSelector, the legacy upgrade",
            post(44).machine.on(confirmed(true)).machine,
            joined(true, false),
            vec![],
            true,
        ),
        (
            "rereadSelector, T22",
            admitting(),
            JoinProblem,
            vec![],
            true,
        ),
        (
            "adoptLegacy",
            run(admitting(), vec![reread(same())]),
            JoinProblem,
            vec![],
            true,
        ),
        (
            "writeRecord, admitted",
            run(admitting(), vec![reread(same()), ok()]),
            JoinProblem,
            vec![],
            true,
        ),
        (
            "writeJoinedFlag",
            run(admitting(), vec![reread(same()), ok(), ok()]),
            JoinProblem,
            vec![],
            true,
        ),
        ("runHostCreate", creating(), JoinProblem, vec![], true),
        (
            "insertSelector, after a create",
            inserting(),
            JoinProblem,
            vec![],
            true,
        ),
        (
            "insertSelector, on entry to joined",
            entering,
            joined(false, false),
            attach,
            true,
        ),
    ]
}

/// Events that only the person causes.
fn persons(e: &Event) -> bool {
    matches!(
        e,
        Event::CheckAgain
            | Event::Retry { .. }
            | Event::Resolve(_)
            | Event::ContinueWithDevice
            | Event::UsePasskey
            | Event::StartNewLibrary
            | Event::ChooseLibrary { .. }
            | Event::StartPairing
            | Event::Approve
    )
}
fn asks_for_a_passkey(effects: &[Effect]) -> bool {
    effects
        .iter()
        .any(|e| matches!(e, Effect::AskPresence(_) | Effect::StartAttempt { .. }))
}

mod first_run_rulings {
    use super::*;
    #[test]
    fn absent_digests() {
        // Rows 34 and 47: no record is written without the request's digest.
        exact(pass(before_facts(34)), State::Unknown, vec![]);
        let mut r = report(OpenedSession::Waiting);
        r.request = StoredRequest::Absent;
        exact(opening(23, |_| {}).opened_with(r), State::Unknown, vec![]);
    }
    #[test]
    fn open_journal_keeps_c9_joined_without_the_upgrade() {
        // Row 43: an unfinished or unreadable journal belongs to the passkey join
        // screen, and one that names another account is not this library's. The device
        // stays joined; no call is built and no upgrade written.
        for journal in [
            Journal::Unfinished,
            Journal::Unreadable,
            Journal::Admitted("b".into()),
        ] {
            let out = opening(13, |f| {
                f.journal = journal.clone();
                f.request = req();
                f.selector = same();
            })
            .opened_with(report(grant()));
            assert_eq!(out.row, Some(43));
            exact(out, joined(true, false), vec![Effect::Attach(key())]);
        }
    }
    #[test]
    fn confirming_the_same_account_keeps_progress() {
        // T3: a record at requested, granted or admitted is never rewritten as
        // `opening`, and a joined app is not detached.
        let confirm = || Event::Resolve(Resolution::Confirmed(target("a")));
        let pending = post(58).machine.on(answer(RefusalCode::NotGranted)).machine;
        assert_eq!(pending.state(), &State::PendingAdmission);
        let unsaved = post(45)
            .machine
            .on(reread(same()))
            .machine
            .on(Event::Written(WriteResult::Failed))
            .machine;
        assert_eq!(unsaved.state(), &State::JoinProblem);
        let unavailable = opening(17, |f| f.selector = Selector::Unavailable)
            .opened_with(report(grant()))
            .machine;
        assert_eq!(unavailable.state(), &joined(false, false));
        for m in [
            post(51).machine,
            post(56).machine,
            pending,
            unsaved,
            post(41).machine,
            post(43).machine,
            unavailable,
            screen(32),
        ] {
            unchanged(m, confirm());
        }
    }
    #[test]
    fn passkey_is_asked_only_by_the_person() {
        // No get and no attempt starts from a launch, an answer or a report.
        for m in machines() {
            for e in events().into_iter().filter(|e| !persons(e)) {
                let out = m.clone().on(e.clone());
                assert!(
                    !asks_for_a_passkey(&out.effects),
                    "{e:?} in {:?}",
                    m.state()
                );
            }
        }
        // T11: when no eligible credential answers, the screen is shown again and
        // nothing is asked until the person presses its button.
        let m = step(
            welcome(),
            Event::Attempt(Attempt::NoAnswer),
            State::Continue,
            vec![],
        );
        for e in events().into_iter().filter(|e| !persons(e)) {
            assert!(!asks_for_a_passkey(&m.clone().on(e).effects));
        }
        step(
            m,
            Event::UsePasskey,
            State::WelcomeBack,
            vec![write(Stage::Opening, Format::New)],
        );
        // T31: the ordinary sheet is a button. Only the person's press presents it,
        // and one attempt offers it once.
        let m = step(
            welcome(),
            Event::Attempt(Attempt::NoImmediateAnswer),
            State::WelcomeBack,
            vec![],
        );
        assert!(m.passkey_sheet_offered());
        assert_eq!(m.operation(), None);
        for e in events().into_iter().filter(|e| !persons(e)) {
            assert!(!asks_for_a_passkey(&m.clone().on(e).effects));
        }
        let sheet = Effect::StartAttempt {
            account: "a".into(),
            candidate_home: "candidate".into(),
            credential_id: credential().id,
            sheet: true,
        };
        let m = step(m, Event::UsePasskey, State::WelcomeBack, vec![sheet]);
        assert!(!m.passkey_sheet_offered());
        let m = step(
            m,
            Event::Attempt(Attempt::NoImmediateAnswer),
            State::Continue,
            vec![],
        );
        assert!(!m.passkey_sheet_offered());
        // Where the platform cannot ask without a sheet, a pass asks nothing.
        let quiet = Host {
            silent_get: false,
            ..host()
        };
        let m = FirstRun::new(quiet, INSTANCE).on(Event::Launch).machine;
        let mut f = empty();
        f.folder = CloudFolder::NotAsked;
        step(
            m,
            Event::FactsRead(f),
            State::Detecting,
            vec![Effect::ListFolder(None)],
        );
    }
}

/// T1: a launch or a return to the foreground while a result is outstanding starts
/// nothing. It is one remembered pass, run when the step in progress has settled.
mod first_run_deferred_pass {
    use super::*;
    use State::*;
    /// Both events, twice over, while `m` awaits a result: nothing is requested.
    fn held(m: FirstRun) -> FirstRun {
        let mut last = m;
        for e in [Event::Launch, Event::Foreground, Event::Launch] {
            let out = last.clone().on(e);
            assert!(out.effects.is_empty(), "{:?}", out.effects);
            assert_eq!(out.machine.state(), last.state());
            assert_eq!(out.machine.operation(), last.operation());
            last = out.machine;
        }
        last
    }
    /// The answer settles the step, and the one remembered pass follows it.
    fn then_pass(m: FirstRun, answer: Event, mut effects: Vec<Effect>) -> FirstRun {
        effects.push(Effect::ReadFacts);
        let m = step(m, answer, Detecting, effects);
        // The pass was remembered once: when it ends, no other follows.
        let out = m.clone().on(Event::FactsRead(before_facts(1)));
        assert_eq!(out.machine.state(), &Unknown);
        assert!(!out.effects.contains(&Effect::ReadFacts));
        m
    }
    #[test]
    fn launch_and_foreground_at_cold_start() {
        // Both arrive as the app starts. The second is covered by the pass that is
        // reading its facts: it is dropped, not remembered, and one pass runs.
        let m = step(
            FirstRun::new(host(), INSTANCE),
            Event::Launch,
            Detecting,
            vec![Effect::ReadFacts],
        );
        let out = m.clone().on(Event::Foreground);
        assert!(out.effects.is_empty());
        assert_eq!(out.machine, m);
        exact(
            out.machine.on(Event::FactsRead(before_facts(1))),
            Unknown,
            vec![],
        );
    }
    #[test]
    fn no_pass_between_sign_and_publish() {
        // The foreground arrives while the grant is being signed. The approval goes on
        // to its rereads, the publication and the Home; only then does the pass run.
        let mut m = post(51).machine.on(Event::Approve).machine;
        for e in [reread(same()), ok(), reread(same())] {
            m = m.on(e).machine;
        }
        let m = step(held(m), ok(), Detecting, vec![Effect::RereadSelector]);
        let m = step(m, reread(same()), Detecting, vec![Effect::RereadSelector]);
        let m = step(m, reread(same()), Detecting, vec![publish()]);
        let m = step(m, ok(), Detecting, vec![ask_home()]);
        then_pass(m, answer(RefusalCode::NotGranted), vec![]);
    }
    #[test]
    fn read_facts_and_the_automatic_questions() {
        // A pass is already under way: the event is covered by it.
        let m = FirstRun::new(host(), INSTANCE).on(Event::Launch).machine;
        let m = held(m);
        let mut f = empty();
        f.folder = CloudFolder::NotAsked;
        let m = step(
            m,
            Event::FactsRead(f),
            Detecting,
            vec![Effect::AskPresence("rp".into())],
        );
        let m = step(
            held(m),
            Event::Presence(Presence::NoAnswer(String::new())),
            Detecting,
            vec![Effect::ListFolder(None)],
        );
        step(
            held(m),
            Event::Folder(CloudFolder::Absent),
            choices(true, false),
            vec![],
        );
    }
    #[test]
    fn ask_presence() {
        for row in [4, 12] {
            let m = screen(row).on(Event::UsePasskey).machine;
            then_pass(
                held(m),
                Event::Presence(Presence::NoAnswer(String::new())),
                vec![],
            );
        }
    }
    #[test]
    fn write_opening_and_open_session() {
        let m = screen(4).on(Event::ContinueWithDevice).machine;
        then_pass(held(m.clone()), Event::Written(WriteResult::Failed), vec![]);
        let m = step(held(m), ok(), Detecting, vec![opened()]);
        then_pass(
            held(m),
            Event::SessionReported(report(OpenedSession::Failed)),
            vec![],
        );
        let m = held(opening(17, |f| f.selector = same()));
        then_pass(
            m,
            Event::SessionReported(report(grant())),
            vec![Effect::Attach(key())],
        );
    }
    #[test]
    fn start_attempt() {
        then_pass(held(welcome()), Event::Attempt(Attempt::NoAnswer), vec![]);
        // A promoted attempt ends in a pass of its own, so the remembered one adds none.
        let m = step(
            held(welcome()),
            promoted(),
            Detecting,
            vec![Effect::RereadSelector],
        );
        then_pass(held(m), reread(same()), vec![]);
    }
    #[test]
    fn run_host_create_and_its_insert() {
        then_pass(
            held(creating()),
            Event::Created(CreateResult::Cancelled),
            vec![],
        );
        let m = step(
            held(creating()),
            Event::Created(CreateResult::Created {
                account: "a".into(),
                homes: homes(),
            }),
            Detecting,
            vec![insert()],
        );
        // The insert's result is a pass already: the remembered one is not added.
        then_pass(held(m), Event::Inserted(InsertResult::Inserted), vec![]);
    }
    #[test]
    fn each_step_of_the_approval() {
        let start = || post(51).machine.on(Event::Approve).machine;
        // A stop at a reread settles the step.
        then_pass(held(start()), reread(selected("b", "other", true)), vec![]);
        // Otherwise the approval runs to its end: nothing is left signed and unpublished.
        let m = step(
            held(start()),
            reread(same()),
            Detecting,
            vec![write(Stage::Approving("d".into()), Format::New)],
        );
        let m = step(held(m), ok(), Detecting, vec![Effect::RereadSelector]);
        let m = step(held(m), reread(same()), Detecting, vec![sign()]);
        let m = step(held(m), ok(), Detecting, vec![Effect::RereadSelector]);
        let m = step(
            held(m),
            reread(same()),
            Detecting,
            vec![Effect::RereadSelector],
        );
        let m = step(held(m), reread(same()), Detecting, vec![publish()]);
        let m = step(held(m), ok(), Detecting, vec![ask_home()]);
        then_pass(held(m), answer(RefusalCode::NotGranted), vec![]);
    }
    #[test]
    fn ask_home_and_the_steps_of_admission() {
        then_pass(held(post(58).machine), answer(RefusalCode::Expired), vec![]);
        let m = step(
            held(post(57).machine),
            confirmed(true),
            Detecting,
            vec![Effect::RereadSelector],
        );
        let m = step(held(m), reread(same()), Detecting, vec![adopt()]);
        let m = step(
            held(m),
            ok(),
            Detecting,
            vec![write(Stage::Admitted("d".into()), Format::New)],
        );
        let m = step(
            held(m),
            ok(),
            Detecting,
            vec![Effect::WriteJoinedFlag("a".into())],
        );
        then_pass(held(m), ok(), vec![Effect::Attach(key())]);
        // The legacy upgrade's call: the device stays joined and attached.
        then_pass(
            held(post(44).machine),
            answer(RefusalCode::NoAnswer),
            vec![],
        );
    }
    #[test]
    fn convert_journal_and_write_requested() {
        let m = held(pass(before_facts(35)).machine);
        step(m, ok(), Detecting, vec![opened()]);
        then_pass(held(post(48).machine), ok(), vec![]);
    }
    #[test]
    fn insert_selector_on_entry_to_joined() {
        let m = opening(17, |_| {}).opened_with(report(grant())).machine;
        then_pass(
            held(m),
            Event::Inserted(InsertResult::Inserted),
            vec![Effect::Attach(key())],
        );
    }
    #[test]
    fn folder_history() {
        then_pass(held(chosen_library()), unverified(), vec![]);
    }
}

/// A result is used only for the operation it answers, and only when it is about the
/// account and session that operation named. These do not go through the row tables.
mod first_run_correlation {
    use super::*;
    use State::*;
    fn same_machine(out: Outcome, m: &FirstRun) {
        assert!(out.effects.is_empty(), "{:?}", out.effects);
        assert_eq!(out.operation, None);
        assert_eq!(&out.machine, m);
    }
    #[test]
    fn a_session_of_another_account_is_not_used() {
        // Record `granted` for account a; the adapter opens b's session by mistake.
        for origin in [13, 17, 23, 25, 27, 28, 30, 37] {
            let m = opening(origin, |f| f.selector = same());
            let mut r = report(grant());
            r.account = "b".into();
            r.session = "of-b".into();
            let out = m.opened_with(r);
            assert_eq!(out.row, None);
            exact(out, Unknown, vec![]);
        }
    }
    #[test]
    fn a_home_answer_for_another_call_confirms_nothing() {
        for other in [
            Binding {
                account: "b".into(),
                ..binding()
            },
            Binding {
                session: "of-b".into(),
                ..binding()
            },
            Binding {
                digest: "x".into(),
                ..binding()
            },
        ] {
            let yes = || Event::Home {
                answer: HomeAnswer::Confirmed,
                marking_complete: true,
                binding: other.clone(),
            };
            for row in [57, 58] {
                step(post(row).machine, yes(), Unknown, vec![]);
            }
            // A legacy device stays joined; only the upgrade is given up.
            step(post(44).machine, yes(), joined(true, false), vec![]);
        }
    }
    #[test]
    fn a_promotion_in_another_account_admits_nothing() {
        let other = Event::Attempt(Attempt::Promoted {
            account: "b".into(),
            session: "of-b".into(),
            homes: homes(),
            digest: "d".into(),
        });
        step(welcome(), other, Unknown, vec![]);
    }
    #[test]
    fn a_late_acknowledgement_releases_nothing() {
        // The write for the first confirmation is outstanding when the person
        // confirms again. Its acknowledgement must not start the second attempt.
        let m = screen(4).on(Event::UsePasskey).machine;
        let m = m
            .on(Event::Presence(Presence::Credential(credential())))
            .machine;
        let first = m.operation().unwrap();
        let m = step(
            m,
            Event::Resolve(Resolution::Confirmed(target("a"))),
            WelcomeBack,
            vec![write(Stage::Opening, Format::New)],
        );
        let second = m.operation().unwrap();
        assert_ne!(first, second);
        same_machine(m.clone().answer(first, ok()), &m);
        exact(m.answer(second, ok()), WelcomeBack, vec![attempt()]);
    }
    #[test]
    fn a_result_is_accepted_only_under_its_operation() {
        let m = screen(4).on(Event::ContinueWithDevice).machine;
        let operation = m.operation().unwrap();
        // Not as a plain event, not under another ID, and no event as a result.
        same_machine(FirstRun::transition(m.clone(), ok()), &m);
        same_machine(m.clone().answer(spent(), ok()), &m);
        same_machine(m.clone().answer(operation, Event::Launch), &m);
        // A result of another kind than the one awaited releases nothing either.
        same_machine(m.clone().answer(operation, reread(same())), &m);
        exact(m.answer(operation, ok()), Detecting, vec![opened()]);
    }
    #[test]
    fn every_awaited_effect_has_an_operation_of_its_own() {
        let mut seen = vec![];
        let mut note = |m: &FirstRun| {
            let operation = m.operation().unwrap();
            assert!(!seen.contains(&operation));
            seen.push(operation);
        };
        let mut m = post(51).machine.on(Event::Approve).machine;
        note(&m);
        for e in [
            reread(same()),
            ok(),
            reread(same()),
            ok(),
            reread(same()),
            reread(same()),
            ok(),
        ] {
            let earlier = m.clone();
            m = m.on(e.clone()).machine;
            note(&m);
            // The step that was just answered cannot be answered again.
            let again = m.clone().answer(earlier.operation().unwrap(), e);
            same_machine(again, &m);
        }
        // A settled machine waits for nothing.
        let m = m.on(answer(RefusalCode::NotGranted)).machine;
        assert_eq!(m.operation(), None);
    }
    #[test]
    fn write_preconditions() {
        let prior = |out: &Outcome| match out.effects.first() {
            Some(Effect::WriteRecord { prior, .. }) => prior.clone(),
            other => panic!("not a write: {other:?}"),
        };
        // From nothing: no record may exist.
        assert_eq!(prior(&screen(4).on(Event::ContinueWithDevice)), None);
        // Row 48: `requested` over the record at `opening` that the pass read.
        assert_eq!(prior(&post(48)), Some(record(Stage::Opening, Format::New)));
        // T21: `approving` over `requested`.
        let m = post(51).machine.on(Event::Approve).machine;
        assert_eq!(
            prior(&m.on(reread(same()))),
            Some(record(Stage::Requested("d".into()), Format::New))
        );
        // T22 after an approval on this device: `admitted` over `granted`.
        let mut m = post(51).machine.on(Event::Approve).machine;
        for e in [
            reread(same()),
            ok(),
            reread(same()),
            ok(),
            reread(same()),
            reread(same()),
            ok(),
            confirmed(true),
        ] {
            m = m.on(e).machine;
        }
        assert_eq!(
            prior(&m.on(reread(same()))),
            Some(record(Stage::Granted("d".into()), Format::New))
        );
    }
    #[test]
    fn a_foreign_operation_changes_nothing() {
        // Whatever the result says, under an ID the machine does not wait for it leaves
        // the machine and its effects exactly as they were.
        for (name, m, ..) in awaiting() {
            let foreign = spent();
            let results = events().into_iter().filter(is_result).chain([
                Event::Abandoned,
                verified(),
                promoted(),
            ]);
            for e in results {
                let out = m.clone().answer(foreign, e);
                assert!(out.effects.is_empty(), "{name}");
                assert_eq!(out.machine, m, "{name}");
            }
        }
    }
    #[test]
    fn a_folder_history_of_another_library_confirms_nothing() {
        let other = Event::FolderVerified {
            account: "b".into(),
            head: Some("h".into()),
            verified: true,
        };
        let headless = Event::FolderVerified {
            account: "a".into(),
            head: None,
            verified: true,
        };
        for e in [other, headless, unverified()] {
            step(chosen_library(), e, Unknown, vec![]);
        }
        let m = step(
            chosen_library(),
            verified(),
            Detecting,
            vec![write(Stage::Opening, Format::New)],
        );
        assert_eq!(m.verified_head(), Some("h"));
    }
    #[test]
    fn a_refused_write_is_failed_and_not_tried_again() {
        // A write that does not find the record it names reports `failed`. The machine
        // stops there. It writes again only after a pass has read the record anew.
        let approving = post(51)
            .machine
            .on(Event::Approve)
            .machine
            .on(reread(same()))
            .machine;
        let admitting = [confirmed(true), reread(same()), ok()]
            .into_iter()
            .fold(post(57).machine, |m, e| m.on(e).machine);
        for m in [
            screen(4).on(Event::ContinueWithDevice).machine,
            post(48).machine,
            approving,
            admitting,
        ] {
            let m = step(m, Event::Written(WriteResult::Failed), JoinProblem, vec![]);
            assert_eq!(m.note(), Some(&Note::ProgressNotSaved));
            assert_eq!(m.operation(), None);
            for e in events().into_iter().filter(|e| !persons(e)) {
                let out = m.clone().on(e.clone());
                let writes = out
                    .effects
                    .iter()
                    .any(|x| matches!(x, Effect::WriteRecord { .. }));
                assert!(!writes, "{e:?}");
            }
            step(
                m,
                Event::Retry { now: 0 },
                Detecting,
                vec![Effect::ReadFacts],
            );
        }
    }
    #[test]
    fn an_abandoned_operation_ends_as_its_failure_does() {
        for (name, m, state, effects, remembered) in awaiting() {
            let operation = m.operation().unwrap();
            let out = m.clone().on(Event::Abandoned);
            let after = exact(out, state.clone(), effects.clone());
            // The result that never came cannot be delivered afterwards.
            let late = after.clone().answer(operation, ok());
            assert!(late.effects.is_empty(), "{name}");
            assert_eq!(late.machine, after, "{name}");
            // The machine is not left waiting: the next launch is a pass.
            if after.operation().is_none() {
                step(after, Event::Launch, Detecting, vec![Effect::ReadFacts]);
            }
            // A launch that arrived meanwhile runs as soon as the operation is given up.
            if remembered {
                let waiting = m.on(Event::Foreground).machine;
                let mut effects = effects;
                effects.push(Effect::ReadFacts);
                exact(waiting.on(Event::Abandoned), Detecting, effects);
            }
        }
    }
    #[test]
    fn one_reporting_effect_at_most_in_every_step() {
        // `Drive::on` checks each step; this takes every event to every machine.
        let all = machines()
            .into_iter()
            .chain(awaiting().into_iter().map(|(_, m, ..)| m));
        for m in all {
            for e in events().into_iter().chain([Event::Abandoned]) {
                m.clone().on(e);
            }
        }
    }
    #[test]
    fn an_abandoned_attempt_is_settled_by_the_facts() {
        // No screen is chosen from memory: the facts are read, and the note goes with
        // whatever screen they give.
        let m = step(
            welcome(),
            Event::Abandoned,
            Detecting,
            vec![Effect::ReadFacts],
        );
        // Only `opening` was written, and the selector names nothing: row 22.
        let out = m.clone().on(Event::FactsRead(before_facts(22)));
        assert_eq!(out.row, Some(22));
        let stopped = exact(out, choices(false, false), vec![]);
        assert_eq!(stopped.note(), Some(&Note::PasskeyNotFinished));
        // Only `opening` was written, and the selector names the library: row 23.
        let out = m.clone().on(Event::FactsRead(before_facts(23)));
        assert_eq!(out.row, Some(23));
        exact(out, Detecting, vec![opened()]);
        // The attempt was promoted, and the promotion left the record at `admitted`
        // with its live generation: the pass completes the join (rows 30 and 45).
        let mut f = before_facts(30);
        f.selector = same();
        let out = m.clone().on(Event::FactsRead(f));
        assert_eq!(out.row, Some(30));
        let joining = exact(out, Detecting, vec![opened()]);
        let out = joining.opened_with(report(grant()));
        assert_eq!(out.row, Some(45));
        let joining = exact(out, Detecting, vec![Effect::RereadSelector]);
        let joining = step(
            joining,
            reread(same()),
            Detecting,
            vec![Effect::WriteJoinedFlag("a".into())],
        );
        step(
            joining,
            ok(),
            joined(false, false),
            vec![Effect::Attach(key())],
        );
        // The record still reads `opening` and the session reports a grant. That is
        // what a planted grant looks like: C18, `unknown`, and nothing is written.
        let m = m.on(Event::FactsRead(before_facts(23))).machine;
        let out = m.opened_with(report(grant()));
        assert_eq!(out.row, Some(46));
        exact(out, Unknown, vec![]);
    }
    #[test]
    fn an_abandoned_write_says_only_that_the_step_did_not_finish() {
        let writing = screen(4).on(Event::ContinueWithDevice).machine;
        let failed = step(
            writing.clone(),
            Event::Written(WriteResult::Failed),
            JoinProblem,
            vec![],
        );
        assert_eq!(failed.note(), Some(&Note::ProgressNotSaved));
        let given_up = step(writing, Event::Abandoned, JoinProblem, vec![]);
        assert_eq!(given_up.note(), Some(&Note::StepNotFinished));
        // Retry is a pass, which reads the record again.
        step(
            given_up,
            Event::Retry { now: 0 },
            Detecting,
            vec![Effect::ReadFacts],
        );
    }
    #[test]
    fn an_abandoned_open_keeps_an_attached_library() {
        let reopening = || post(41).machine.pass_with(steady()).machine;
        // No report: still joined, over the same session, and nothing is asked.
        let m = step(reopening(), Event::Abandoned, joined(false, false), vec![]);
        assert_eq!(m.session(), Some(&key()));
        // The next pass opens again.
        let out = m.pass_with(steady());
        assert_eq!(out.row, Some(17));
        exact(out, Detecting, vec![opened()]);
        // A report that the session failed or cannot be read is evidence: rows 39, 40.
        for (result, state) in [
            (OpenedSession::Failed, JoinProblem),
            (OpenedSession::Unreadable, Unknown),
        ] {
            step(
                reopening(),
                Event::SessionReported(report(result)),
                state,
                vec![Effect::Detach],
            );
        }
        // With nothing attached there is nothing to keep: Retry, as for a failed open.
        step(
            opening(17, |f| f.selector = same()),
            Event::Abandoned,
            JoinProblem,
            vec![],
        );
    }
    #[test]
    fn two_machines_never_share_an_operation() {
        // The host replaces one machine with another. Both have issued one operation,
        // so their counters are equal; only the instance value tells the IDs apart.
        let old = FirstRun::new(host(), ANOTHER).on(Event::Launch).machine;
        let new = FirstRun::new(host(), INSTANCE).on(Event::Launch).machine;
        let late = old.operation().unwrap();
        assert_ne!(Some(late), new.operation());
        for result in [Event::FactsRead(before_facts(13)), Event::Abandoned] {
            same_machine(new.clone().answer(late, result), &new);
        }
        // Each still answers its own.
        let out = new
            .clone()
            .answer(new.operation().unwrap(), Event::Abandoned);
        exact(out, JoinProblem, vec![]);
        // Two machines made with the same value are one machine's two copies: the
        // host draws a new value for each.
        let copy = FirstRun::new(host(), INSTANCE).on(Event::Launch).machine;
        assert_eq!(copy.operation(), new.operation());
    }
    #[test]
    fn the_operation_counter_never_wraps() {
        // With no ID left to issue, nothing is asked for: no effect, and `unknown`.
        let mut m = FirstRun::new(host(), INSTANCE);
        m.set_operation_counter_for_tests(u64::MAX - 1);
        let last = step(m, Event::Launch, Detecting, vec![Effect::ReadFacts]);
        let out = last.on(Event::FactsRead(before_facts(13)));
        assert_eq!(out.operation, None);
        let m = exact(out, Unknown, vec![]);
        for e in [Event::Launch, Event::CheckAgain] {
            let out = m.clone().on(e);
            assert_eq!(out.operation, None);
            exact(out, Unknown, vec![]);
        }
    }
}
