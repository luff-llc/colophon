//! The numbered dispatch and transition tables of docs/first-run.md.
use super::types::*;

impl Facts {
    fn nothing_held(&self) -> bool {
        self.record == JoinRecord::Absent
            && self.marker == Marker::Absent
            && self.pointer == SavedPointer::Absent
            && self.request == StoredRequest::Absent
            && self.files == HeldFiles::Absent
            && self.journal == Journal::Absent
    }

    fn unreadable(&self) -> bool {
        self.selector == Selector::Unreadable
            || self.record == JoinRecord::Unreadable
            || self.marker == Marker::Unreadable
            || self.pointer == SavedPointer::Unreadable
            || self.request == StoredRequest::Unreadable
            || self.files == HeldFiles::Unreadable
            || self.generation == Generation::Unreadable
    }

    fn accounts(&self) -> impl Iterator<Item = &String> {
        [
            self.record().map(|r| &r.account),
            match &self.marker {
                Marker::Names(a) => Some(a),
                _ => None,
            },
            match &self.pointer {
                SavedPointer::Account(a) => Some(a),
                _ => None,
            },
            match (&self.record, &self.journal) {
                (JoinRecord::Absent, Journal::Admitted(a)) => Some(a),
                _ => None,
            },
        ]
        .into_iter()
        .flatten()
    }

    fn record(&self) -> Option<&Record> {
        match &self.record {
            JoinRecord::Record(r) => Some(r),
            _ => None,
        }
    }
}

impl Stage {
    fn digest(&self) -> Option<&String> {
        match self {
            Self::Opening => None,
            Self::Requested(d) | Self::Approving(d) | Self::Granted(d) | Self::Admitted(d) => {
                Some(d)
            }
        }
    }
}

fn other_account<'a>(s: &'a Selector, account: &str) -> Option<&'a String> {
    match s {
        Selector::Row(SelectorRow::Selected {
            account: selected, ..
        }) if selected != account => Some(selected),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opening {
    EmptyMarker,
    NamedMarker,
    NoPointer,
    WithPointer,
    Requested,
    Granted,
    Admitted,
    Journal,
    MidJoin,
    Confirmed,
}

impl Opening {
    fn row(self) -> Option<u8> {
        Some(match self {
            Self::EmptyMarker => 13,
            Self::NamedMarker => 17,
            Self::NoPointer => 23,
            Self::WithPointer => 25,
            Self::Requested => 27,
            Self::Granted => 28,
            Self::Admitted => 30,
            Self::Journal => 34,
            Self::MidJoin => 36,
            Self::Confirmed => return None,
        })
    }
}

/// The observations carried across X7 and the following write acknowledgements.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Join {
    account: String,
    format: Format,
    digest: Option<String>,
    admitted_in_new: bool,
    homes: Vec<String>,
    session: Option<String>,
    revocation: Revocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Guard {
    Approving,
    Sign,
    AfterSign,
    Publish,
    Admit,
    Promoted,
}

/// Only the reply for the current operation can release its successor.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Pending {
    Idle,
    Facts,
    SilentPresence,
    ListFolder,
    Presence,
    FolderHistory(Confirmed),
    Opening(Opening),
    Convert,
    WriteOpening(Confirmed, Option<Credential>),
    Attempt,
    WriteRequested,
    Home,
    Selector(Guard),
    WriteApproving,
    Sign,
    Publish,
    Adopt,
    WriteAdmitted,
    WriteFlag,
    Create,
    InsertCreated,
    InsertJoined,
}

/// A.2. The visible screen and the private continuation for the next adapter answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstRun {
    host: Host,
    state: State,
    facts: Option<Facts>,
    pending: Pending,
    join: Option<Join>,
    attached: Option<SessionKey>,
    origin: Option<State>,
    from_49: bool,
    legacy_upgrade: bool,
    comparison_available: bool,
    retry_after: Option<u64>,
    refusal: Option<RefusalCode>,
    words: Option<String>,
    digits: Option<String>,
}

/// The result of one pure step. A.3 decisions carry their original row number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub machine: FirstRun,
    pub effects: Vec<Effect>,
    pub row: Option<u8>,
}

impl Outcome {
    fn numbered(mut self, row: u8) -> Self {
        self.row = Some(row);
        self
    }
}

impl FirstRun {
    /// Initial state before the launch event.
    pub fn new(host: Host) -> Self {
        Self {
            host,
            state: State::Detecting,
            facts: None,
            pending: Pending::Idle,
            join: None,
            attached: None,
            origin: None,
            from_49: false,
            legacy_upgrade: false,
            comparison_available: true,
            retry_after: None,
            refusal: None,
            words: None,
            digits: None,
        }
    }
    pub fn state(&self) -> &State {
        &self.state
    }
    pub fn facts(&self) -> Option<&Facts> {
        self.facts.as_ref()
    }
    pub fn session(&self) -> Option<&SessionKey> {
        self.attached.as_ref()
    }
    pub fn retry_after(&self) -> Option<u64> {
        self.retry_after
    }
    pub fn refusal(&self) -> Option<&RefusalCode> {
        self.refusal.as_ref()
    }
    pub fn words(&self) -> Option<&str> {
        self.words.as_deref()
    }
    pub fn digits(&self) -> Option<&str> {
        self.digits.as_deref()
    }
    pub fn comparison_available(&self) -> bool {
        self.comparison_available
    }

    fn step(mut self, state: State, pending: Pending, mut effects: Vec<Effect>) -> Outcome {
        if !matches!(state, State::Joined { .. } | State::Detecting)
            && self.attached.take().is_some()
        {
            effects.insert(0, Effect::Detach);
        }
        self.state = state.clone();
        self.pending = pending;
        effects.push(Effect::Show(state));
        Outcome {
            machine: self,
            effects,
            row: None,
        }
    }

    fn screen(self, state: State) -> Outcome {
        self.step(state, Pending::Idle, vec![])
    }

    fn issue(self, state: State, pending: Pending, effect: Effect) -> Outcome {
        self.step(state, pending, vec![effect])
    }

    fn unchanged(self) -> Outcome {
        Outcome {
            machine: self,
            effects: vec![],
            row: None,
        }
    }

    fn joined(mut self, legacy: bool, ask: bool) -> Outcome {
        let (Some(j), Some(f)) = (&self.join, &self.facts) else {
            return self.screen(State::Unknown);
        };
        let Some(session) = &j.session else {
            return self.screen(State::Unknown);
        };
        let key = SessionKey {
            account: j.account.clone(),
            session: session.clone(),
        };
        let note = other_account(&f.selector, &j.account).cloned();
        let mut effects = Vec::new();
        if self.attached.as_ref().is_some_and(|old| old != &key) {
            effects.push(Effect::Detach);
        }
        self.attached = Some(key.clone());
        let insert = f.selector == Selector::Absent;
        let pending = if insert {
            effects.push(Effect::InsertSelector {
                account: j.account.clone(),
                app: self.host.this_app.clone(),
                homes: j.homes.clone(),
            });
            Pending::InsertJoined
        } else {
            Pending::Idle
        };
        self.legacy_upgrade = ask;
        if insert {
            // X15 reports before X16. The durable flag already establishes this screen.
            return self.step(State::Joined { legacy, note }, pending, effects);
        }
        effects.push(Effect::Attach(key));
        if ask {
            effects.push(Effect::AskHome);
        }
        self.step(
            State::Joined { legacy, note },
            if ask { Pending::Home } else { pending },
            effects,
        )
    }

    fn guard(self, guard: Guard) -> Outcome {
        let state = if self.legacy_upgrade {
            self.state.clone()
        } else {
            State::Detecting
        };
        self.issue(state, Pending::Selector(guard), Effect::RereadSelector)
    }
}

enum Decision {
    Screen(u8, State),
    Open(Opening, String),
}

fn selected(host: &Host, app: &str, homes: &[String]) -> (u8, State) {
    if !homes.is_empty() {
        (4, State::Continue)
    } else if app != host.this_app {
        (5, State::HeldByAnotherApp)
    } else {
        (6, State::Unknown)
    }
}

/// A.3 first-match partition. The catch-all is reached only after row 36.
fn before(host: &Host, f: &Facts) -> Decision {
    use Decision::{Open, Screen};
    use State::*;
    if f.unreadable() {
        return Screen(1, Unknown);
    }
    let mut accounts = f.accounts();
    if let Some(first) = accounts.next() {
        if accounts.any(|a| a != first) {
            return Screen(2, Unknown);
        }
    }
    if f.nothing_held() {
        return match &f.selector {
            Selector::Unavailable => Screen(3, JoinProblem),
            Selector::Row(SelectorRow::Selected { app, homes, .. }) => {
                let (row, state) = selected(host, app, homes);
                Screen(row, state)
            }
            Selector::Row(SelectorRow::Creating(d)) if d == &host.config => Screen(7, SettingUp),
            Selector::Row(SelectorRow::Creating(_)) => Screen(8, ConfigurationConflict),
            Selector::Absent if f.folder == CloudFolder::Unreadable => Screen(9, Unknown),
            Selector::Absent
                if matches!(
                    f.folder,
                    CloudFolder::PresentNotReadable | CloudFolder::Libraries(_)
                ) =>
            {
                Screen(10, FoundLibrary)
            }
            Selector::Absent | Selector::Unsupported
                if matches!(f.presence, Presence::Credential(_)) =>
            {
                Screen(11, NeedsLibrary)
            }
            Selector::Absent | Selector::Unsupported => Screen(
                12,
                Choices {
                    offer_create: f.selector == Selector::Absent,
                    folder_unchecked: f.folder == CloudFolder::Unavailable,
                },
            ),
            Selector::Unreadable => Screen(1, Unknown),
        };
    }
    let record = f.record();
    let stage = record.map(|r| &r.stage);
    let admitted = matches!(stage, Some(Stage::Admitted(_)));
    let missing_generation =
        record.is_some_and(|r| r.format == Format::New) && f.generation == Generation::Absent;
    if f.marker == Marker::Empty {
        if let SavedPointer::Account(a) = &f.pointer {
            if record.is_none() || admitted {
                return Open(Opening::EmptyMarker, a.clone());
            }
        }
        return Screen(14, Unknown);
    }
    if let Marker::Names(a) = &f.marker {
        if f.pointer == SavedPointer::Absent || !admitted {
            return Screen(15, Unknown);
        }
        if missing_generation {
            return Screen(16, Unknown);
        }
        return Open(Opening::NamedMarker, a.clone());
    }
    if let Some(r) = record {
        let no_pointer = f.pointer == SavedPointer::Absent;
        if r.stage != Stage::Opening && no_pointer {
            return Screen(18, Unknown);
        }
        if other_account(&f.selector, &r.account).is_some() {
            if !(r.stage == Stage::Opening
                && no_pointer
                && f.files == HeldFiles::Absent
                && f.request == StoredRequest::Absent)
            {
                return Screen(19, OtherLibrary);
            }
            if let Selector::Row(SelectorRow::Selected { app, homes, .. }) = &f.selector {
                return Screen(20, selected(host, app, homes).1);
            }
        }
        if f.selector == Selector::Unavailable {
            return Screen(21, JoinProblem);
        }
        return match &r.stage {
            Stage::Opening
                if no_pointer
                    && !matches!(f.selector, Selector::Row(SelectorRow::Selected { .. })) =>
            {
                Screen(
                    22,
                    Choices {
                        offer_create: false,
                        folder_unchecked: false,
                    },
                )
            }
            Stage::Opening if no_pointer => Open(Opening::NoPointer, r.account.clone()),
            Stage::Opening if f.request == StoredRequest::Absent => Screen(24, Unknown),
            Stage::Opening => Open(Opening::WithPointer, r.account.clone()),
            Stage::Requested(d) | Stage::Approving(d) | Stage::Granted(d) if !matches!(&f.request, StoredRequest::Digest(v) if v == d) => {
                Screen(26, Unknown)
            }
            Stage::Requested(_) | Stage::Approving(_) => {
                Open(Opening::Requested, r.account.clone())
            }
            Stage::Granted(_) => Open(Opening::Granted, r.account.clone()),
            Stage::Admitted(_) if missing_generation => Screen(29, Unknown),
            Stage::Admitted(_) => Open(Opening::Admitted, r.account.clone()),
        };
    }
    if matches!(&f.pointer, SavedPointer::Account(a) if other_account(&f.selector, a).is_some()) {
        return Screen(31, OtherLibrary);
    }
    if matches!(f.journal, Journal::Unfinished | Journal::Unreadable) {
        return Screen(32, PasskeyJoinOwned);
    }
    if let SavedPointer::Account(a) = &f.pointer {
        if f.selector == Selector::Unavailable {
            return Screen(33, JoinProblem);
        }
        if matches!(f.journal, Journal::Admitted(_)) {
            return Open(Opening::Journal, a.clone());
        }
        if f.request == StoredRequest::Absent {
            return Screen(35, Unknown);
        }
        return Open(Opening::MidJoin, a.clone());
    }
    Screen(37, Unknown)
}

impl FirstRun {
    /// A.3 rows 1–37, given a completed pass (I15 is implicitly notOpened).
    pub fn dispatch_before(mut self, facts: Facts) -> Outcome {
        let decision = before(&self.host, &facts);
        self.from_49 = false;
        self.legacy_upgrade = false;
        self.origin = None;
        self.join = None;
        self.retry_after = None;
        self.refusal = None;
        self.words = None;
        self.digits = None;
        self.comparison_available = true;
        self.facts = Some(facts);
        match decision {
            Decision::Screen(row, state) => self.screen(state).numbered(row),
            Decision::Open(origin, account) => {
                let f = self.facts.as_ref().expect("facts of this pass");
                let r = f.record();
                let digest =
                    r.and_then(|r| r.stage.digest())
                        .cloned()
                        .or_else(|| match &f.request {
                            StoredRequest::Digest(d) => Some(d.clone()),
                            _ => None,
                        });
                self.join = Some(Join {
                    account: account.clone(),
                    format: r.map_or(Format::Legacy, |r| r.format),
                    digest,
                    admitted_in_new: r.is_some_and(|r| {
                        r.format == Format::New && matches!(r.stage, Stage::Admitted(_))
                    }),
                    homes: vec![],
                    session: None,
                    revocation: Revocation::None,
                });
                let outcome = if origin == Opening::Journal {
                    self.issue(State::Detecting, Pending::Convert, Effect::ConvertJournal)
                } else {
                    self.issue(
                        State::Detecting,
                        Pending::Opening(origin),
                        Effect::OpenSession(account),
                    )
                };
                outcome.numbered(origin.row().expect("dispatch opening row"))
            }
        }
    }

    /// A.3 rows 38–56. Only a machine awaiting X7 accepts a session report.
    pub fn dispatch_after(mut self, report: SessionReport) -> Outcome {
        use OpenedSession::*;
        use Opening::*;
        let Pending::Opening(origin) = self.pending else {
            return self.unchanged();
        };
        let (Some(j), Some(f)) = (&mut self.join, &self.facts) else {
            return self.screen(State::Unknown);
        };
        j.homes = report.homes;
        j.session = Some(report.session);
        j.revocation = report.revocation;
        if report.result == Failed {
            return self.screen(State::JoinProblem).numbered(38);
        }
        if report.result == Unreadable || report.request == StoredRequest::Unreadable {
            return self.screen(State::Unknown).numbered(39);
        }
        if origin == NamedMarker {
            return self.joined(false, false).numbered(40);
        }
        if origin == EmptyMarker {
            if other_account(&f.selector, &j.account).is_some() {
                return self.joined(true, false).numbered(41);
            }
            if f.request == StoredRequest::Absent || report.revocation == Revocation::Revoked {
                return self.joined(true, false).numbered(42);
            }
            return self.joined(true, true).numbered(43);
        }
        if matches!(origin, Admitted | Journal) {
            return self.guard(Guard::Admit).numbered(44);
        }
        if matches!(origin, NoPointer | WithPointer | MidJoin | Confirmed)
            && matches!(report.result, Grant(_))
        {
            return self.screen(State::Unknown).numbered(45);
        }
        if matches!(origin, NoPointer | Confirmed) {
            // SPEC-QUESTION: row 46 needs a digest, but I9 can still be absent after
            // opening. Do not record a request until the adapter can read its digest.
            return self.requested(report.request).numbered(46);
        }
        if matches!(origin, WithPointer | MidJoin) {
            if report.request != f.request {
                return self.screen(State::Unknown).numbered(47);
            }
            return self.requested(report.request).numbered(48);
        }
        if origin == Requested && report.result == Waiting {
            self.from_49 = true;
            return self.screen(State::Waiting).numbered(49);
        }
        if origin == Requested && j.format == Format::New {
            return self.screen(State::Unknown).numbered(50);
        }
        if let Grant(d) = &report.result {
            if origin == Requested
                && (j.digest.as_ref() != Some(d)
                    || report.request != StoredRequest::Digest(d.clone()))
            {
                return self.screen(State::Unknown).numbered(51);
            }
        }
        if origin == Granted && report.result == Waiting {
            return self.screen(State::Unknown).numbered(52);
        }
        if matches!(&report.result, Grant(d) if origin == Granted && j.digest.as_ref() != Some(d)) {
            return self.screen(State::Unknown).numbered(53);
        }
        if report.revocation == Revocation::Revoked {
            return self
                .screen(State::Refused {
                    action: Action::None,
                })
                .numbered(54);
        }
        if origin == Requested {
            return self
                .issue(State::Detecting, Pending::Home, Effect::AskHome)
                .numbered(55);
        }
        self.issue(State::Detecting, Pending::Home, Effect::AskHome)
            .numbered(56)
    }

    fn requested(mut self, request: StoredRequest) -> Outcome {
        let (Some(j), StoredRequest::Digest(d)) = (&mut self.join, request) else {
            return self.screen(State::Unknown);
        };
        j.digest = Some(d.clone());
        let record = Record {
            account: j.account.clone(),
            stage: Stage::Requested(d),
            format: j.format,
        };
        self.issue(
            State::Detecting,
            Pending::WriteRequested,
            Effect::WriteRecord(record),
        )
    }
}
