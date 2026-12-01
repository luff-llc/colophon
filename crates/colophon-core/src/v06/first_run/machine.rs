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
    InsertCreated(String),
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
    create_conflict: Option<String>,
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
    /// The machine after the step.
    pub machine: FirstRun,
    /// What the adapter carries out, in order. The screen to show is last.
    pub effects: Vec<Effect>,
    /// The A.3 row that decided, when the step was a dispatch.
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
            create_conflict: None,
            from_49: false,
            legacy_upgrade: false,
            comparison_available: true,
            retry_after: None,
            refusal: None,
            words: None,
            digits: None,
        }
    }
    /// The state whose screen is shown.
    pub fn state(&self) -> &State {
        &self.state
    }
    /// I5–I14 from the pass, including subsequent selector and discovery answers.
    pub fn facts(&self) -> Option<&Facts> {
        self.facts.as_ref()
    }
    /// T10. X5 verifies this account from sequence one when a choice is pending.
    pub fn folder_choice(&self) -> Option<&Confirmed> {
        match &self.pending {
            Pending::FolderHistory(choice) => Some(choice),
            _ => None,
        }
    }
    /// T21. The second X3 follows a read of the stored request.
    pub fn read_request_before_selector(&self) -> bool {
        self.pending == Pending::Selector(Guard::Sign)
    }
    /// The attached session. It is kept while a pass rereads the facts and is dropped, with
    /// `Detach`, as soon as a step no longer gives `joined` for it (T26).
    pub fn session(&self) -> Option<&SessionKey> {
        self.attached.as_ref()
    }
    /// The account returned by the host when T8 lost the selector insert.
    pub fn created_account(&self) -> Option<&str> {
        self.create_conflict.as_deref()
    }
    /// The time before which Retry is not offered (§4.1 row 5).
    pub fn retry_after(&self) -> Option<u64> {
        self.retry_after
    }
    /// The Home's answer that led to the present state, when one did.
    pub fn refusal(&self) -> Option<&RefusalCode> {
        self.refusal.as_ref()
    }
    /// A plain note for the present screen: what an attempt's refusal said, or what failed.
    pub fn words(&self) -> Option<&str> {
        self.words.as_deref()
    }
    /// The digits to compare, in `confirm`.
    pub fn digits(&self) -> Option<&str> {
        self.digits.as_deref()
    }
    /// Whether a new comparison may be started from `waiting` (T19).
    pub fn comparison_available(&self) -> bool {
        self.comparison_available
    }

    fn step(mut self, state: State, pending: Pending, mut effects: Vec<Effect>) -> Outcome {
        // T26 keeps the attachment through a reread that may still return C8/C9
        // for the same account. Every other settled route stops the old session.
        let checking_attachment = match pending {
            Pending::Facts => true,
            Pending::Opening(Opening::NamedMarker | Opening::EmptyMarker) => self
                .attached
                .as_ref()
                .zip(self.join.as_ref())
                .is_some_and(|(key, j)| key.account == j.account),
            _ => false,
        };
        if !matches!(state, State::Joined { .. })
            && !checking_attachment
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
            self.attached = None;
        }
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
        self.attached = Some(key.clone());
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
    // SPEC-QUESTION: A.7.3 says C9 ignores the journal, while row 2 includes
    // an admitted journal when R is absent. Conflicting named accounts stop here.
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
        self.create_conflict = None;
        self.from_49 = false;
        self.legacy_upgrade = false;
        self.origin = None;
        self.join = None;
        self.retry_after = None;
        self.refusal = None;
        self.words = None;
        self.digits = None;
        self.comparison_available = true;
        match decision {
            Decision::Screen(row, state) => {
                self.facts = Some(facts);
                self.screen(state).numbered(row)
            }
            Decision::Open(origin, account) => {
                let r = facts.record();
                let digest =
                    r.and_then(|r| r.stage.digest())
                        .cloned()
                        .or_else(|| match &facts.request {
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
                // SPEC-QUESTION: row 34 converts J to an admitted record, but I11
                // supplies no request digest when I9 is absent. Stop before X18.
                let missing_request = facts.request == StoredRequest::Absent;
                self.facts = Some(facts);
                if origin == Opening::Journal && missing_request {
                    return self.screen(State::Unknown).numbered(34);
                }
                let mut outcome = if origin == Opening::Journal {
                    self.issue(State::Detecting, Pending::Convert, Effect::ConvertJournal)
                } else {
                    self.issue(
                        State::Detecting,
                        Pending::Opening(origin),
                        Effect::OpenSession(account),
                    )
                };
                outcome.row = origin.row();
                outcome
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
            if f.request == StoredRequest::Absent
                || report.request == StoredRequest::Absent
                || report.revocation == Revocation::Revoked
            {
                return self.joined(true, false).numbered(42);
            }
            // SPEC-QUESTION: A.7.3 lets C9 open despite an unreadable J. With
            // no record to supersede J, do not sign X12 or write an upgrade.
            if f.record == JoinRecord::Absent && f.journal == super::Journal::Unreadable {
                return self.screen(State::Unknown).numbered(43);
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

/// §4.1. The state and its single offered action. Only row 5 uses Retry-After.
pub fn disposition(code: &RefusalCode) -> (State, Action) {
    use RefusalCode::*;
    match code {
        Revoked | NotGranted | Unavailable | NoAnswer => {
            (State::PendingAdmission, Action::CheckAgain)
        }
        Window | Replay | Conflict => (State::JoinProblem, Action::Retry),
        Fork | Expired | Rollback | OverQuota | NoEntitlement | Closed | NotProvisioned
        | SubscriptionLapsed | Other(_) => (
            State::Refused {
                action: Action::CheckAgain,
            },
            Action::CheckAgain,
        ),
        OutOfScope | Audience | Origin | Ended | NotNarrower | Malformed | BadSignature
        | NewerFormat => (
            State::Refused {
                action: Action::None,
            },
            Action::None,
        ),
    }
}

impl FirstRun {
    fn pass(self) -> Outcome {
        self.issue(State::Detecting, Pending::Facts, Effect::ReadFacts)
    }

    fn folder(mut self, facts: Facts) -> Outcome {
        if facts.nothing_held()
            && !facts.unreadable()
            && facts.selector == Selector::Absent
            && facts.folder == CloudFolder::NotAsked
        {
            self.facts = Some(facts);
            return self.issue(State::Detecting, Pending::ListFolder, Effect::ListFolder);
        }
        self.dispatch_before(facts)
    }

    fn presence(self, pending: Pending) -> Outcome {
        let rp = self.host.rp.clone();
        let state = self.state.clone();
        self.issue(state, pending, Effect::AskPresence(rp))
    }

    fn credential(&self) -> Option<Credential> {
        match &self.facts.as_ref()?.presence {
            Presence::Credential(c) => Some(c.clone()),
            _ => None,
        }
    }

    fn selection(&self) -> Option<Confirmed> {
        let Selector::Row(SelectorRow::Selected { account, homes, .. }) =
            &self.facts.as_ref()?.selector
        else {
            return None;
        };
        Some(Confirmed {
            account: account.clone(),
            candidate_home: homes.first()?.clone(),
            source: Source::Selector,
        })
    }

    fn confirmed(mut self, target: Confirmed, credential: Option<Credential>) -> Outcome {
        let Some(f) = &self.facts else {
            return self.screen(State::Unknown);
        };
        let begin_again = matches!(before(&self.host, f), Decision::Screen(20, _))
            && matches!(&f.selector, Selector::Row(SelectorRow::Selected { account, .. }) if account == &target.account);
        if self
            .create_conflict
            .as_ref()
            .is_some_and(|a| a != &target.account)
            || self
                .join
                .as_ref()
                .is_some_and(|j| j.account != target.account)
            || other_account(&f.selector, &target.account).is_some()
            || (!begin_again && f.accounts().any(|a| a != &target.account))
        {
            return self.screen(State::OtherLibrary);
        }
        if f.unreadable() || (f.record == JoinRecord::Absent && f.journal == Journal::Unreadable) {
            return self.screen(State::Unknown);
        }
        if f.selector == Selector::Unavailable {
            return self.screen(State::JoinProblem);
        }
        // SPEC-QUESTION: T3 also permits confirming the current account on a screen
        // with a durable request or admission. T4 would overwrite it with opening.
        // Preserve the record until a pass reconciles it.
        if self.join.as_ref().is_some_and(|j| j.digest.is_some())
            || f.record().is_some_and(|r| r.stage != Stage::Opening)
            || matches!(self.state, State::Joined { .. } | State::PasskeyJoinOwned)
        {
            return self.screen(State::Unknown);
        }
        // T11, T14: a declined or unverified attempt returns to the screen B1 started from.
        // A confirmation made while an attempt is running keeps that first screen.
        if self.state != State::WelcomeBack {
            self.origin = Some(self.state.clone());
        }
        let format = if begin_again {
            Format::New
        } else {
            f.record().map_or(Format::New, |r| r.format)
        };
        let record = Record {
            account: target.account.clone(),
            format,
            stage: Stage::Opening,
        };
        self.join = Some(Join {
            account: target.account.clone(),
            format,
            digest: None,
            admitted_in_new: false,
            session: None,
            homes: vec![],
            revocation: Revocation::None,
        });
        let state = if credential.is_some() {
            State::WelcomeBack
        } else {
            State::Detecting
        };
        self.issue(
            state,
            Pending::WriteOpening(target, credential),
            Effect::WriteRecord(record),
        )
    }

    fn write_stage(self, stage: Stage, format: Format, next: Pending) -> Outcome {
        let Some(j) = &self.join else {
            return self.screen(State::Unknown);
        };
        let record = Record {
            account: j.account.clone(),
            format,
            stage,
        };
        let state = if self.legacy_upgrade {
            self.state.clone()
        } else {
            State::Detecting
        };
        self.issue(state, next, Effect::WriteRecord(record))
    }

    fn write_flag(self) -> Outcome {
        let Some(j) = &self.join else {
            return self.screen(State::Unknown);
        };
        let effect = Effect::WriteJoinedFlag(j.account.clone());
        let state = if self.legacy_upgrade {
            self.state.clone()
        } else {
            State::Detecting
        };
        self.issue(state, Pending::WriteFlag, effect)
    }

    fn admit(self) -> Outcome {
        let Some(j) = &self.join else {
            return self.screen(State::Unknown);
        };
        if j.admitted_in_new {
            return self.write_flag();
        }
        let Some(d) = j.digest.clone() else {
            return self.screen(State::Unknown);
        };
        self.write_stage(Stage::Admitted(d), Format::New, Pending::WriteAdmitted)
    }

    fn guarded(mut self, guard: Guard, selector: Selector, request: StoredRequest) -> Outcome {
        let (Some(j), Some(f)) = (&self.join, &mut self.facts) else {
            return self.screen(State::Unknown);
        };
        f.selector = selector;
        let other = other_account(&f.selector, &j.account).cloned();
        let stop = match (&f.selector, &other) {
            (_, Some(_)) => Some(State::OtherLibrary),
            (Selector::Unavailable, _) => Some(State::JoinProblem),
            (Selector::Unreadable, _) => Some(State::Unknown),
            _ => None,
        };
        if let Some(state) = stop {
            if self.legacy_upgrade {
                self.legacy_upgrade = false;
                return self.screen(State::Joined {
                    legacy: true,
                    note: other,
                });
            }
            return self.screen(state);
        }
        let Some(d) = j.digest.clone() else {
            return self.screen(State::Unknown);
        };
        match guard {
            Guard::Approving => {
                let format = j.format;
                self.write_stage(Stage::Approving(d), format, Pending::WriteApproving)
            }
            Guard::Sign if request != StoredRequest::Digest(d) => self.screen(State::Unknown),
            Guard::Sign => self.issue(State::Detecting, Pending::Sign, Effect::SignGrant),
            Guard::AfterSign => self.guard(Guard::Publish),
            Guard::Publish => self.issue(State::Detecting, Pending::Publish, Effect::Publish),
            Guard::Admit if j.format == Format::Legacy && !j.homes.is_empty() => {
                let state = self.state.clone();
                self.issue(state, Pending::Adopt, Effect::AdoptLegacy)
            }
            Guard::Admit | Guard::Promoted => self.admit(),
        }
    }

    fn written(mut self, result: WriteResult) -> Outcome {
        let state = self.state.clone();
        match &self.pending {
            Pending::WriteOpening(..)
            | Pending::Convert
            | Pending::WriteRequested
            | Pending::WriteApproving
            | Pending::Sign
            | Pending::Publish
            | Pending::Adopt
            | Pending::WriteAdmitted
            | Pending::WriteFlag => {}
            _ => return self.unchanged(),
        }
        if result == WriteResult::Failed {
            self.words = Some("Could not save join progress.".into());
            if self.legacy_upgrade {
                self.legacy_upgrade = false;
                return self.screen(state);
            }
            return self.screen(State::JoinProblem);
        }
        let Some(j) = &self.join else {
            return self.screen(State::Unknown);
        };
        let account = j.account.clone();
        match self.pending.clone() {
            Pending::Convert => self.issue(
                State::Detecting,
                Pending::Opening(Opening::Journal),
                Effect::OpenSession(account),
            ),
            Pending::WriteOpening(target, Some(credential)) => self.issue(
                State::WelcomeBack,
                Pending::Attempt,
                Effect::StartAttempt {
                    account,
                    candidate_home: target.candidate_home,
                    credential,
                },
            ),
            Pending::WriteOpening(_, None) => self.issue(
                State::Detecting,
                Pending::Opening(Opening::Confirmed),
                Effect::OpenSession(account),
            ),
            Pending::WriteRequested => self.screen(State::Waiting),
            Pending::WriteApproving => self.guard(Guard::Sign),
            Pending::Sign => self.guard(Guard::AfterSign),
            Pending::Publish => self.issue(State::Detecting, Pending::Home, Effect::AskHome),
            Pending::Adopt => self.admit(),
            Pending::WriteAdmitted => self.write_flag(),
            Pending::WriteFlag => self.joined(false, false),
            _ => self.unchanged(),
        }
    }

    fn home(mut self, answer: HomeAnswer, marking_complete: bool) -> Outcome {
        match answer {
            HomeAnswer::Confirmed if self.legacy_upgrade && !marking_complete => {
                self.legacy_upgrade = false;
                let state = self.state.clone();
                self.screen(state)
            }
            HomeAnswer::Confirmed => self.guard(Guard::Admit),
            HomeAnswer::Answer { code, retry_after } => {
                if self.legacy_upgrade {
                    self.legacy_upgrade = false;
                    if matches!(code, RefusalCode::Unavailable | RefusalCode::NoAnswer) {
                        let state = self.state.clone();
                        return self.screen(state);
                    }
                    return self.screen(State::PendingAdmission);
                }
                let (state, _) = disposition(&code);
                self.retry_after = retry_after.filter(|_| code == RefusalCode::Window);
                self.refusal = Some(code);
                self.screen(state)
            }
        }
    }

    fn created(mut self, result: CreateResult) -> Outcome {
        match result {
            CreateResult::Cancelled => {
                let state = self.origin.take().unwrap_or(State::Unknown);
                self.screen(state)
            }
            CreateResult::Failed => self.screen(State::JoinProblem),
            CreateResult::Created { account, homes } => {
                let effect = Effect::InsertSelector {
                    account: account.clone(),
                    app: self.host.this_app.clone(),
                    homes,
                };
                self.issue(State::Detecting, Pending::InsertCreated(account), effect)
            }
        }
    }

    fn inserted(mut self, result: InsertResult) -> Outcome {
        if let Pending::InsertCreated(account) = &self.pending {
            return match result {
                InsertResult::Failed => self.screen(State::JoinProblem),
                InsertResult::Exists(row)
                    if other_account(&Selector::Row(row.clone()), account).is_some() =>
                {
                    self.create_conflict = Some(account.clone());
                    if let Some(f) = &mut self.facts {
                        f.selector = Selector::Row(row);
                    }
                    self.screen(State::OtherLibrary)
                }
                _ => self.pass(),
            };
        }
        if self.pending != Pending::InsertJoined {
            return self.unchanged();
        }
        let Some(j) = &self.join else {
            return self.screen(State::Unknown);
        };
        let Some(session) = &j.session else {
            return self.screen(State::Unknown);
        };
        let key = SessionKey {
            account: j.account.clone(),
            session: session.clone(),
        };
        let State::Joined { legacy, .. } = self.state else {
            return self.screen(State::Unknown);
        };
        match result {
            InsertResult::Failed if !legacy => self.screen(State::JoinProblem),
            result => {
                let failed = result == InsertResult::Failed;
                let note = if let InsertResult::Exists(row) = result {
                    let selector = Selector::Row(row);
                    let note = other_account(&selector, &key.account).cloned();
                    if let Some(f) = &mut self.facts {
                        f.selector = selector;
                    }
                    note
                } else {
                    None
                };
                self.legacy_upgrade &= note.is_none() && !failed;
                self.attached = Some(key.clone());
                let mut effects = vec![Effect::Attach(key)];
                let pending = if self.legacy_upgrade {
                    effects.push(Effect::AskHome);
                    Pending::Home
                } else {
                    Pending::Idle
                };
                self.step(State::Joined { legacy, note }, pending, effects)
            }
        }
    }

    /// A.4. Apply one event. A write or selector reread releases at most the
    /// next dependent command. Unsolicited replies have no effects.
    pub fn transition(mut self, event: Event) -> Outcome {
        use Event::*;
        match event {
            Launch | Foreground => self.pass(),
            SessionReported(report) => self.dispatch_after(report),
            CheckAgain
                if matches!(
                    self.state,
                    State::PendingAdmission
                        | State::Unknown
                        | State::Refused {
                            action: Action::CheckAgain
                        }
                ) =>
            {
                self.pass()
            }
            Retry { now }
                if matches!(
                    self.state,
                    State::JoinProblem
                        | State::Choices {
                            folder_unchecked: true,
                            ..
                        }
                ) && self.retry_after.is_none_or(|t| now >= t) =>
            {
                self.pass()
            }
            FactsRead(f) if self.pending == Pending::Facts => {
                if f.nothing_held()
                    && !f.unreadable()
                    && matches!(f.selector, Selector::Absent | Selector::Unsupported)
                    && self.host.silent_get
                    && f.presence == super::Presence::NotAsked
                {
                    self.facts = Some(f);
                    return self.presence(Pending::SilentPresence);
                }
                self.folder(f)
            }
            Presence(p) if self.pending == Pending::SilentPresence => {
                let Some(mut f) = self.facts.take() else {
                    return self.screen(State::Unknown);
                };
                f.presence = p;
                self.folder(f)
            }
            Folder(c) if self.pending == Pending::ListFolder => {
                let Some(mut f) = self.facts.take() else {
                    return self.screen(State::Unknown);
                };
                f.folder = c;
                self.dispatch_before(f)
            }
            SelectorRead { selector, request } => match self.pending {
                Pending::Selector(guard) => self.guarded(guard, selector, request),
                _ => self.unchanged(),
            },
            Resolve(resolution) if !matches!(self.state, State::Unknown | State::Detecting) => {
                let Resolution::Confirmed(target) = resolution else {
                    return self.unchanged();
                };
                let credential = self.credential();
                self.confirmed(target, credential)
            }
            ContinueWithDevice
                if self.state == State::Continue && self.pending == Pending::Idle =>
            {
                let Some(target) = self.selection() else {
                    return self.screen(State::Unknown);
                };
                self.confirmed(target, None)
            }
            UsePasskey
                if matches!(self.state, State::Choices { .. } | State::Continue)
                    && self.pending == Pending::Idle =>
            {
                if self.state == State::Continue {
                    if let (Some(target), Some(credential)) = (self.selection(), self.credential())
                    {
                        return self.confirmed(target, Some(credential));
                    }
                }
                self.presence(Pending::Presence)
            }
            Presence(p) if self.pending == Pending::Presence => {
                let credential = match &p {
                    super::Presence::Credential(c) => Some(c.clone()),
                    _ => None,
                };
                if let Some(f) = &mut self.facts {
                    f.presence = p;
                }
                match (credential, &self.state) {
                    (Some(c), State::Continue) => {
                        let Some(target) = self.selection() else {
                            return self.screen(State::Unknown);
                        };
                        self.confirmed(target, Some(c))
                    }
                    (Some(_), _) => self.screen(State::NeedsLibrary),
                    _ => {
                        let state = self.state.clone();
                        self.screen(state)
                    }
                }
            }
            StartNewLibrary
                if matches!(
                    self.state,
                    State::Choices {
                        offer_create: true,
                        ..
                    }
                ) && self.pending == Pending::Idle =>
            {
                self.origin = Some(self.state.clone());
                self.issue(State::Detecting, Pending::Create, Effect::RunHostCreate)
            }
            Created(r) if self.pending == Pending::Create => self.created(r),
            Inserted(r) => self.inserted(r),
            FolderChanged if self.state == State::FoundLibrary => self.pass(),
            ChooseLibrary {
                account,
                candidate_home,
            } if matches!(self.state, State::FoundLibrary | State::NeedsLibrary) => {
                if self.state == State::FoundLibrary {
                    let Some(CloudFolder::Libraries(libraries)) =
                        self.facts.as_ref().map(|f| &f.folder)
                    else {
                        return self.unchanged();
                    };
                    let Some(chosen) = libraries.iter().find(|l| l.account == account) else {
                        return self.unchanged();
                    };
                    if !chosen.has_home {
                        return self.screen(State::UnsupportedLibrary);
                    }
                }
                let Some(candidate_home) = candidate_home else {
                    return self.screen(State::UnsupportedLibrary);
                };
                // SPEC-QUESTION: T10 names needsLibrary even where X5 cannot
                // read a folder (unsupported selector or held state). Without a
                // permitted history read, the library cannot be verified.
                if !self
                    .facts
                    .as_ref()
                    .is_some_and(|f| f.nothing_held() && f.selector == Selector::Absent)
                {
                    return self.screen(State::Unknown);
                }
                let state = self.state.clone();
                self.issue(
                    state,
                    Pending::FolderHistory(Confirmed {
                        account,
                        candidate_home,
                        source: Source::Folder,
                    }),
                    Effect::ListFolder,
                )
            }
            FolderVerified(verified) => {
                let Pending::FolderHistory(target) = self.pending.clone() else {
                    return self.unchanged();
                };
                if !verified {
                    return self.screen(State::Unknown);
                }
                let credential = self.credential();
                self.confirmed(target, credential)
            }
            Attempt(a) if self.pending == Pending::Attempt => match a {
                super::Attempt::NoAnswer | super::Attempt::NotVerified => {
                    if a == super::Attempt::NotVerified {
                        self.words = Some("The library history could not be verified.".into());
                    }
                    let state = self.origin.take().unwrap_or(State::Unknown);
                    self.screen(state)
                }
                super::Attempt::NoQuorum | super::Attempt::Retryable => {
                    self.screen(State::JoinProblem)
                }
                super::Attempt::Refused(words) => {
                    self.words = Some(words);
                    self.screen(State::Refused {
                        action: Action::None,
                    })
                }
                super::Attempt::Promoted {
                    session,
                    homes,
                    digest,
                } => {
                    let Some(j) = &mut self.join else {
                        return self.screen(State::Unknown);
                    };
                    j.session = Some(session);
                    j.homes = homes;
                    j.digest = Some(digest);
                    self.guard(Guard::Promoted)
                }
            },
            VerifiedHistory {
                controllers,
                namespaces,
            } if self.pending == Pending::Attempt => {
                if matches!(namespaces, Namespaces::Lacks(_)) {
                    return self.screen(State::CannotHold);
                }
                if controllers.iter().any(|c| c.may_approve) {
                    return self.unchanged();
                }
                let Some(j) = &self.join else {
                    return self.screen(State::Unknown);
                };
                let effect = Effect::OpenSession(j.account.clone());
                self.issue(
                    State::Detecting,
                    Pending::Opening(Opening::Confirmed),
                    effect,
                )
            }
            StartPairing if self.state == State::Waiting && self.comparison_available => {
                self.issue(State::Waiting, Pending::Idle, Effect::StartPairing)
            }
            Pairing(super::Pairing::Digits(d))
                if self.state == State::Waiting && self.comparison_available =>
            {
                self.digits = Some(d);
                self.screen(State::Confirm)
            }
            Pairing(super::Pairing::Matched) if self.state == State::Confirm => {
                self.digits = None;
                self.screen(State::Waiting)
            }
            Pairing(super::Pairing::Differed { new_comparison })
                if self.state == State::Confirm =>
            {
                self.digits = None;
                self.comparison_available = new_comparison;
                self.screen(State::Waiting)
            }
            GrantArrived if self.state == State::Waiting => self.pass(),
            Approve if self.state == State::Waiting && self.from_49 => {
                if self
                    .join
                    .as_ref()
                    .is_some_and(|j| j.revocation == Revocation::Revoked)
                {
                    return self.screen(State::Refused {
                        action: Action::None,
                    });
                }
                self.guard(Guard::Approving)
            }
            Home {
                answer,
                marking_complete,
            } if self.pending == Pending::Home => self.home(answer, marking_complete),
            Written(result) => self.written(result),
            SelectorChanged
                if matches!(self.state, State::SettingUp | State::ConfigurationConflict) =>
            {
                self.pass()
            }
            PasskeyJoinFinished if self.state == State::PasskeyJoinOwned => self.pass(),
            _ => self.unchanged(),
        }
    }
}

/// A.6. After D3, present the durably marked item again for D5–D7.
/// Stop on a failed mark. D7 checks the session and writes atomically;
/// present the durable item again for D6 after that write succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueOutcome {
    /// The A.6 rule that decided, 1 to 8.
    pub row: u8,
    /// What the adapter carries out for this item, in order.
    pub effects: Vec<Effect>,
    /// Whether the item is kept and counted in the note to the person.
    pub counted: bool,
    /// Whether the drain stops here.
    pub stop: bool,
}

impl FirstRun {
    /// Evaluate one item or the final check against the original drain's session.
    pub fn queue(&self, expected: &SessionKey, input: QueueInput) -> QueueOutcome {
        let current = self.session() == Some(expected);
        let result = |row, effects, counted| QueueOutcome {
            row,
            effects: if current { effects } else { vec![] },
            counted: current && counted,
            stop: !current,
        };
        let (State::Joined { legacy, .. }, Some(session)) = (&self.state, self.session()) else {
            return QueueOutcome {
                row: 1,
                effects: vec![],
                counted: false,
                stop: true,
            };
        };
        let QueueInput::Item { item, durable } = input else {
            return result(8, vec![Effect::RequestSync(expected.clone())], false);
        };
        match item {
            Item::Undecodable => result(2, vec![Effect::DiscardItem], false),
            Item::Unbound if *legacy => result(
                3,
                vec![Effect::MarkLegacyItems(session.account.clone())],
                false,
            ),
            Item::Unbound => result(4, vec![], true),
            Item::Bound(a) if a != session.account => result(5, vec![], true),
            Item::Bound(_) if durable => result(6, vec![Effect::RemoveItem], false),
            Item::Bound(_) => result(7, vec![Effect::DrainItem(expected.clone())], false),
        }
    }
}
