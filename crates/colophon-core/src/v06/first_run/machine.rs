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
            // A.7.3: once the C9 shape matches, the journal is not part of the app's
            // own account. It must not stop a legacy app that is joined and working.
            match (&self.record, &self.journal) {
                (JoinRecord::Absent, Journal::Admitted(a)) if !self.legacy_joined() => Some(a),
                _ => None,
            },
        ]
        .into_iter()
        .flatten()
    }

    /// C9: an empty marker and a saved pointer, with no record or one at `admitted`.
    fn legacy_joined(&self) -> bool {
        self.marker == Marker::Empty
            && matches!(self.pointer, SavedPointer::Account(_))
            && !self
                .record()
                .is_some_and(|r| !matches!(r.stage, Stage::Admitted(_)))
            && self.record != JoinRecord::Unreadable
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
            Self::Journal => 35,
            Self::MidJoin => 37,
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
    /// The join record as this app last read or wrote it: the precondition of the
    /// next write (§9 rule 5).
    recorded: Option<Record>,
    /// The record a write in progress will leave, once it reports.
    writing: Option<Record>,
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
    awaiting_approval: bool,
    legacy_upgrade: bool,
    comparison_available: bool,
    retry_after: Option<u64>,
    refusal: Option<RefusalCode>,
    note: Option<Note>,
    deferred: bool,
    digits: Option<String>,
    instance: [u8; 16],
    next_operation: u64,
    awaiting: Option<OperationId>,
    attempt: Option<(Confirmed, Vec<u8>)>,
    sheet_offered: bool,
    sheet_used: bool,
    folder_head: Option<String>,
    resume: Option<State>,
    carried: Option<Note>,
}

/// The result of one pure step. A.3 decisions carry their original row number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The machine after the step.
    pub machine: FirstRun,
    /// What the adapter carries out, in order. The screen to show is last.
    pub effects: Vec<Effect>,
    /// The operation the adapter must answer. At most one effect of a step reports a
    /// result; its result is given to [`FirstRun::answer`] with this ID, unchanged.
    pub operation: Option<OperationId>,
    /// The A.3 row that decided, when the step was a dispatch.
    pub row: Option<u8>,
}

impl Outcome {
    fn numbered(mut self, row: u8) -> Self {
        self.row = Some(row);
        self
    }

    /// T1: runs the one remembered pass when the step has settled.
    fn settled(self) -> Self {
        if !(self.machine.deferred && self.machine.pending == Pending::Idle) {
            return self;
        }
        let Outcome {
            machine,
            mut effects,
            row,
            ..
        } = self;
        // X1: one screen, last. The pass replaces the screen the step settled on.
        if matches!(effects.last(), Some(Effect::Show(_))) {
            effects.pop();
        }
        let next = machine.pass();
        effects.extend(next.effects);
        Outcome {
            machine: next.machine,
            effects,
            operation: next.operation,
            row,
        }
    }
}

/// The events that report the result of an effect.
fn is_result(event: &Event) -> bool {
    matches!(
        event,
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

impl FirstRun {
    /// Initial state before the launch event.
    ///
    /// `instance` is 16 random bytes that the host draws for this machine and uses for
    /// no other. It makes this machine's operation IDs different from those of every
    /// other machine, including the one it replaces, so a late result that was meant for
    /// that one is not accepted here.
    pub fn new(host: Host, instance: [u8; 16]) -> Self {
        Self {
            host,
            instance,
            state: State::Detecting,
            facts: None,
            pending: Pending::Idle,
            join: None,
            attached: None,
            origin: None,
            create_conflict: None,
            awaiting_approval: false,
            legacy_upgrade: false,
            comparison_available: true,
            retry_after: None,
            refusal: None,
            note: None,
            deferred: false,
            next_operation: 0,
            awaiting: None,
            attempt: None,
            sheet_offered: false,
            sheet_used: false,
            folder_head: None,
            resume: None,
            carried: None,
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
    /// A note for the present screen, for the host to word and localise.
    pub fn note(&self) -> Option<&Note> {
        self.note.as_ref()
    }
    /// The operation whose result is outstanding, if any.
    pub fn operation(&self) -> Option<OperationId> {
        self.awaiting
    }
    /// T10. The head of the history that was read from the folder and verified for the
    /// library the person chose. The adapter's later steps for that library start from
    /// a history at or after it.
    pub fn verified_head(&self) -> Option<&str> {
        self.folder_head.as_deref()
    }
    /// Whether `welcomeBack` shows the button for the ordinary passkey sheet. The sheet
    /// is presented only when the person presses it ([`Event::UsePasskey`]), once for
    /// an attempt.
    pub fn passkey_sheet_offered(&self) -> bool {
        self.state == State::WelcomeBack && self.sheet_offered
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
        // An ID is never issued twice. If the counter were ever spent, nothing more
        // could be asked for, and nothing is: no effect, and `unknown`.
        if pending != Pending::Idle && self.next_operation == u64::MAX {
            return self.step(State::Unknown, Pending::Idle, vec![]);
        }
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
        // Every continuation waits for one result, under an ID of its own. An ID is
        // never issued twice, here or by another machine, so an answer to an earlier
        // operation or to another machine's matches nothing.
        self.awaiting = if pending == Pending::Idle {
            None
        } else {
            self.next_operation = self.next_operation.saturating_add(1);
            Some(OperationId {
                instance: self.instance,
                counter: self.next_operation,
            })
        };
        let operation = self.awaiting;
        self.pending = pending;
        effects.push(Effect::Show(state));
        Outcome {
            machine: self,
            effects,
            operation,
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
            operation: None,
            row: None,
        }
    }

    /// What a signing or confirming effect is bound to. Without all three nothing
    /// is asked.
    fn binding(&self) -> Option<Binding> {
        let j = self.join.as_ref()?;
        Some(Binding {
            account: j.account.clone(),
            session: j.session.clone()?,
            digest: j.digest.clone()?,
        })
    }

    fn bound(self, state: State, pending: Pending, effect: fn(Binding) -> Effect) -> Outcome {
        let Some(binding) = self.binding() else {
            return self.screen(State::Unknown);
        };
        self.issue(state, pending, effect(binding))
    }

    fn ask_home(self) -> Outcome {
        self.bound(State::Detecting, Pending::Home, Effect::AskHome)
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
        let call = if ask { self.binding() } else { None };
        self.legacy_upgrade = call.is_some();
        if insert {
            // X15 reports before X16. The durable flag already establishes this screen.
            return self.step(State::Joined { legacy, note }, pending, effects);
        }
        if self.attached.as_ref() != Some(&key) {
            self.attached = Some(key.clone());
            effects.push(Effect::Attach(key));
        }
        let pending = match call {
            Some(binding) => {
                effects.push(Effect::AskHome(binding));
                Pending::Home
            }
            None => pending,
        };
        self.step(State::Joined { legacy, note }, pending, effects)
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

/// A.3 first-match partition. The catch-all is reached only after row 37.
fn before(host: &Host, f: &Facts) -> Decision {
    use Decision::{Open, Screen};
    use State::*;
    if f.unreadable() {
        return Screen(1, Unknown);
    }
    // Row 2 counts an admitted journal only outside C9 (A.7.3).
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
            // The admitted record carries the stored request's digest.
            if f.request == StoredRequest::Absent {
                return Screen(34, Unknown);
            }
            return Open(Opening::Journal, a.clone());
        }
        if f.request == StoredRequest::Absent {
            return Screen(36, Unknown);
        }
        return Open(Opening::MidJoin, a.clone());
    }
    Screen(38, Unknown)
}

impl FirstRun {
    /// A.3 rows 1–38, given a completed pass (I15 is implicitly notOpened).
    pub(crate) fn dispatch_before(mut self, facts: Facts) -> Outcome {
        let decision = before(&self.host, &facts);
        self.create_conflict = None;
        self.awaiting_approval = false;
        self.legacy_upgrade = false;
        self.origin = None;
        self.join = None;
        self.retry_after = None;
        self.refusal = None;
        // A note about how the last step ended goes with the screen the facts give.
        self.note = self.carried.take();
        self.digits = None;
        self.comparison_available = true;
        self.attempt = None;
        self.sheet_offered = false;
        self.sheet_used = false;
        self.folder_head = None;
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
                let convert = digest.clone();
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
                    recorded: r.cloned(),
                    writing: None,
                });
                self.facts = Some(facts);
                let mut outcome = if origin == Opening::Journal {
                    // Row 35 requires the stored request, so the digest is in hand.
                    let Some(digest) = convert else {
                        return self.screen(State::Unknown);
                    };
                    self.issue(
                        State::Detecting,
                        Pending::Convert,
                        Effect::ConvertJournal { account, digest },
                    )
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

    /// A.3 rows 39–58. Only a machine awaiting X7 accepts a session report.
    pub(crate) fn dispatch_after(mut self, report: SessionReport) -> Outcome {
        use OpenedSession::*;
        use Opening::*;
        let Pending::Opening(origin) = self.pending else {
            return self.unchanged();
        };
        let (Some(j), Some(f)) = (&mut self.join, &self.facts) else {
            return self.screen(State::Unknown);
        };
        // The report is for the account that was asked for, or it is not used at all.
        if report.account != j.account {
            return self.screen(State::Unknown);
        }
        j.homes = report.homes;
        j.session = Some(report.session);
        j.revocation = report.revocation;
        if report.result == Failed {
            return self.screen(State::JoinProblem).numbered(39);
        }
        if report.result == Unreadable || report.request == StoredRequest::Unreadable {
            return self.screen(State::Unknown).numbered(40);
        }
        if origin == NamedMarker {
            return self.joined(false, false).numbered(41);
        }
        if origin == EmptyMarker {
            if other_account(&f.selector, &j.account).is_some() {
                return self.joined(true, false).numbered(42);
            }
            // The upgrade writes a record, which would hide a journal that the passkey
            // join screen still owns or that names another account. Such a device
            // stays joined and is not upgraded.
            let journal_open = f.record == JoinRecord::Absent
                && match &f.journal {
                    super::Journal::Absent => false,
                    super::Journal::Admitted(a) => a != &j.account,
                    super::Journal::Unfinished | super::Journal::Unreadable => true,
                };
            if f.request == StoredRequest::Absent
                || report.request == StoredRequest::Absent
                || report.revocation == Revocation::Revoked
                || journal_open
            {
                return self.joined(true, false).numbered(43);
            }
            return self.joined(true, true).numbered(44);
        }
        if matches!(origin, Admitted | Journal) {
            return self.guard(Guard::Admit).numbered(45);
        }
        // C18: a grant for a record that is still at `opening` is never taken up.
        if matches!(origin, NoPointer | WithPointer | MidJoin | Confirmed)
            && matches!(report.result, Grant(_))
        {
            return self.screen(State::Unknown).numbered(46);
        }
        if matches!(origin, NoPointer | Confirmed) {
            // No request is recorded until its digest can be read.
            if report.request == StoredRequest::Absent {
                return self.screen(State::Unknown).numbered(47);
            }
            return self.requested(report.request).numbered(48);
        }
        if matches!(origin, WithPointer | MidJoin) {
            if report.request != f.request {
                return self.screen(State::Unknown).numbered(49);
            }
            return self.requested(report.request).numbered(50);
        }
        if origin == Requested && report.result == Waiting {
            self.awaiting_approval = true;
            return self.screen(State::Waiting).numbered(51);
        }
        if origin == Requested && j.format == Format::New {
            return self.screen(State::Unknown).numbered(52);
        }
        if let Grant(d) = &report.result {
            if origin == Requested
                && (j.digest.as_ref() != Some(d)
                    || report.request != StoredRequest::Digest(d.clone()))
            {
                return self.screen(State::Unknown).numbered(53);
            }
        }
        if origin == Granted && report.result == Waiting {
            return self.screen(State::Unknown).numbered(54);
        }
        if matches!(&report.result, Grant(d) if origin == Granted && j.digest.as_ref() != Some(d)) {
            return self.screen(State::Unknown).numbered(55);
        }
        if report.revocation == Revocation::Revoked {
            return self
                .screen(State::Refused {
                    action: Action::None,
                })
                .numbered(56);
        }
        if origin == Requested {
            return self.ask_home().numbered(57);
        }
        self.ask_home().numbered(58)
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
        let prior = j.recorded.clone();
        j.writing = Some(record.clone());
        self.issue(
            State::Detecting,
            Pending::WriteRequested,
            Effect::WriteRecord { record, prior },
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
    fn pass(mut self) -> Outcome {
        self.deferred = false;
        // If the pass is given up before it learns anything, a library that is attached
        // stays as it was.
        self.resume = match (&self.state, &self.attached) {
            (State::Joined { .. }, Some(_)) => Some(self.state.clone()),
            _ => None,
        };
        self.issue(State::Detecting, Pending::Facts, Effect::ReadFacts)
    }

    fn folder(mut self, facts: Facts) -> Outcome {
        if facts.nothing_held()
            && !facts.unreadable()
            && facts.selector == Selector::Absent
            && facts.folder == CloudFolder::NotAsked
        {
            self.facts = Some(facts);
            return self.issue(
                State::Detecting,
                Pending::ListFolder,
                Effect::ListFolder(None),
            );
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
        // T3: confirming the account this app already has progress for changes nothing.
        // A record past `opening` is never rewritten, and a joined app stays attached.
        if self.join.as_ref().is_some_and(|j| j.digest.is_some())
            || f.record().is_some_and(|r| r.stage != Stage::Opening)
            || matches!(self.state, State::Joined { .. } | State::PasskeyJoinOwned)
        {
            return self.unchanged();
        }
        if f.unreadable() || (f.record == JoinRecord::Absent && f.journal == Journal::Unreadable) {
            return self.screen(State::Unknown);
        }
        if f.selector == Selector::Unavailable {
            return self.screen(State::JoinProblem);
        }
        self.note = None;
        self.attempt = None;
        self.sheet_offered = false;
        self.sheet_used = false;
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
        let prior = f.record().cloned();
        self.join = Some(Join {
            account: target.account.clone(),
            format,
            digest: None,
            admitted_in_new: false,
            session: None,
            homes: vec![],
            revocation: Revocation::None,
            recorded: prior.clone(),
            writing: Some(record.clone()),
        });
        let state = if credential.is_some() {
            State::WelcomeBack
        } else {
            State::Detecting
        };
        self.issue(
            state,
            Pending::WriteOpening(target, credential),
            Effect::WriteRecord { record, prior },
        )
    }

    fn write_stage(mut self, stage: Stage, format: Format, next: Pending) -> Outcome {
        let Some(j) = &mut self.join else {
            return self.screen(State::Unknown);
        };
        let record = Record {
            account: j.account.clone(),
            format,
            stage,
        };
        let prior = j.recorded.clone();
        j.writing = Some(record.clone());
        let state = if self.legacy_upgrade {
            self.state.clone()
        } else {
            State::Detecting
        };
        self.issue(state, next, Effect::WriteRecord { record, prior })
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
            Guard::Sign => self.bound(State::Detecting, Pending::Sign, Effect::SignGrant),
            Guard::AfterSign => self.guard(Guard::Publish),
            Guard::Publish => self.bound(State::Detecting, Pending::Publish, Effect::Publish),
            Guard::Admit if j.format == Format::Legacy && !j.homes.is_empty() => {
                let state = self.state.clone();
                self.bound(state, Pending::Adopt, Effect::AdoptLegacy)
            }
            Guard::Admit => self.admit(),
            // T16: promotion wrote the record at `admitted` with its live generation.
            // The disk knows more than this machine does, so the facts are read again
            // and the tables complete the join. Nothing is written from memory here.
            Guard::Promoted => self.pass(),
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
            self.note = Some(Note::ProgressNotSaved);
            if let Some(j) = &mut self.join {
                j.writing = None;
            }
            if self.legacy_upgrade {
                self.legacy_upgrade = false;
                return self.screen(state);
            }
            return self.screen(State::JoinProblem);
        }
        let Some(j) = &mut self.join else {
            return self.screen(State::Unknown);
        };
        // What the record now says is the precondition of the next write.
        let written = j.writing.take();
        match (&self.pending, j.digest.clone()) {
            (Pending::Convert, Some(d)) => {
                j.recorded = Some(Record {
                    account: j.account.clone(),
                    stage: Stage::Admitted(d),
                    format: Format::Legacy,
                });
            }
            (Pending::Sign, Some(d)) => {
                j.recorded = Some(Record {
                    account: j.account.clone(),
                    stage: Stage::Granted(d),
                    format: j.format,
                });
            }
            _ => {
                if let Some(record) = written {
                    j.recorded = Some(record);
                }
            }
        }
        let account = j.account.clone();
        match self.pending.clone() {
            Pending::Convert => self.issue(
                State::Detecting,
                Pending::Opening(Opening::Journal),
                Effect::OpenSession(account),
            ),
            Pending::WriteOpening(target, Some(credential)) => {
                // Only the credential ID goes on. The user handle is a hint for what
                // to offer and is never part of an attempt (§6.2 rule 2).
                self.attempt = Some((target.clone(), credential.id.clone()));
                self.issue(
                    State::WelcomeBack,
                    Pending::Attempt,
                    Effect::StartAttempt {
                        account,
                        candidate_home: target.candidate_home,
                        credential_id: credential.id,
                        sheet: false,
                    },
                )
            }
            Pending::WriteOpening(_, None) => self.issue(
                State::Detecting,
                Pending::Opening(Opening::Confirmed),
                Effect::OpenSession(account),
            ),
            Pending::WriteRequested => self.screen(State::Waiting),
            Pending::WriteApproving => self.guard(Guard::Sign),
            Pending::Sign => self.guard(Guard::AfterSign),
            Pending::Publish => self.ask_home(),
            Pending::Adopt => self.admit(),
            Pending::WriteAdmitted => self.write_flag(),
            Pending::WriteFlag => self.joined(false, false),
            _ => self.unchanged(),
        }
    }

    fn home(mut self, answer: HomeAnswer, marking_complete: bool, binding: Binding) -> Outcome {
        // An answer about another account, session or request confirms nothing here.
        if self.binding().as_ref() != Some(&binding) {
            if self.legacy_upgrade {
                self.legacy_upgrade = false;
                let state = self.state.clone();
                return self.screen(state);
            }
            return self.screen(State::Unknown);
        }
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

    /// T32. The adapter gave the outstanding operation up. That says nothing about what
    /// happened, so nothing that depended on its result is released, nothing is taken
    /// as having failed, and a library that is attached stays attached.
    fn abandoned(mut self) -> Outcome {
        match self.pending.clone() {
            Pending::Idle => self.unchanged(),
            // No facts, no decision: an attached library stays attached, and anything
            // else waits for Retry.
            Pending::Facts => match self.resume.take() {
                Some(state) if self.attached.is_some() => self.screen(state),
                _ => self.screen(State::JoinProblem),
            },
            // B0 and a get the person started: `noAnswer`.
            Pending::SilentPresence | Pending::Presence => {
                self.apply(Event::Presence(Presence::NoAnswer(String::new())))
            }
            // Step C: the folder could not be checked.
            Pending::ListFolder => self.apply(Event::Folder(CloudFolder::Unavailable)),
            // T10: nothing was verified and nothing was found wrong. The listing stays.
            Pending::FolderHistory(_) => {
                let state = self.state.clone();
                self.screen(state)
            }
            // No report is not a failed open. A library that is attached stays attached,
            // and the next pass opens again; otherwise there is nothing to show but Retry.
            Pending::Opening(_) => match self.resume.take() {
                Some(state) if self.attached.is_some() => self.screen(state),
                _ => self.screen(State::JoinProblem),
            },
            // As T23: nothing is claimed, and the next pass rereads the disk.
            Pending::Convert
            | Pending::WriteOpening(..)
            | Pending::WriteRequested
            | Pending::WriteApproving
            | Pending::Sign
            | Pending::Publish
            | Pending::Adopt
            | Pending::WriteAdmitted
            | Pending::WriteFlag => {
                // Nothing is known about the write, so the note does not say it failed.
                let mut out = self.written(WriteResult::Failed);
                out.machine.note = Some(Note::StepNotFinished);
                out
            }
            // How far the attempt went is not known, and no screen can be chosen from
            // memory. The facts decide: a pass, with a note for the screen it gives.
            Pending::Attempt => {
                self.carried = Some(Note::PasskeyNotFinished);
                self.pass()
            }
            // §4.1 answer 4: a Home that did not answer has not confirmed.
            Pending::Home => {
                let Some(binding) = self.binding() else {
                    return self.screen(State::Unknown);
                };
                let unanswered = HomeAnswer::Answer {
                    code: RefusalCode::NoAnswer,
                    retry_after: None,
                };
                self.home(unanswered, false, binding)
            }
            // T2: a selector that could not be reread. Nothing more is signed or written.
            Pending::Selector(_) => {
                if self.legacy_upgrade {
                    self.legacy_upgrade = false;
                    let state = self.state.clone();
                    return self.screen(state);
                }
                self.screen(State::JoinProblem)
            }
            Pending::Create => self.created(CreateResult::Failed),
            Pending::InsertCreated(_) | Pending::InsertJoined => {
                self.inserted(InsertResult::Failed)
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
        // T25: the selector is a hint. A failed insert keeps no joined app out of its
        // library; the insert is requested again on the next pass that finds no row.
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
        let mut effects = Vec::new();
        if self.attached.as_ref() != Some(&key) {
            self.attached = Some(key.clone());
            effects.push(Effect::Attach(key));
        }
        let call = if self.legacy_upgrade {
            self.binding()
        } else {
            None
        };
        self.legacy_upgrade = call.is_some();
        let pending = match call {
            Some(binding) => {
                effects.push(Effect::AskHome(binding));
                Pending::Home
            }
            None => Pending::Idle,
        };
        self.step(State::Joined { legacy, note }, pending, effects)
    }

    /// A.4. Apply one event. A write or selector reread releases at most the
    /// next dependent command. Unsolicited replies have no effects.
    ///
    /// A launch or a return to the foreground while a result is outstanding starts
    /// nothing. It is remembered as one pass, which runs once the step in progress has
    /// been answered and nothing more is outstanding (T1).
    ///
    /// This takes what the person and the platform do. The result of an effect is not
    /// accepted here: it goes to [`FirstRun::answer`] with its operation ID.
    pub fn transition(self, event: Event) -> Outcome {
        if is_result(&event) {
            return self.unchanged();
        }
        self.apply(event).settled()
    }

    /// The result of the effect issued as `operation`. A result for any other
    /// operation, including one this machine issued earlier and no longer waits for,
    /// has no effect and releases nothing.
    pub fn answer(self, operation: OperationId, result: Event) -> Outcome {
        if self.awaiting != Some(operation) || !is_result(&result) {
            return self.unchanged();
        }
        self.apply(result).settled()
    }

    fn apply(mut self, event: Event) -> Outcome {
        use Event::*;
        match event {
            Launch | Foreground => match self.pending {
                Pending::Idle => self.pass(),
                // A pass is already reading its facts.
                Pending::Facts | Pending::SilentPresence | Pending::ListFolder => self.unchanged(),
                _ => {
                    self.deferred = true;
                    self.unchanged()
                }
            },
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
            // T31: the ordinary sheet, on the person's press, once for an attempt.
            UsePasskey
                if self.state == State::WelcomeBack
                    && self.pending == Pending::Idle
                    && self.sheet_offered =>
            {
                self.sheet_offered = false;
                self.sheet_used = true;
                let Some((target, credential_id)) = self.attempt.clone() else {
                    return self.screen(State::Unknown);
                };
                self.issue(
                    State::WelcomeBack,
                    Pending::Attempt,
                    Effect::StartAttempt {
                        account: target.account,
                        candidate_home: target.candidate_home,
                        credential_id,
                        sheet: true,
                    },
                )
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
            FolderChanged if matches!(self.state, State::FoundLibrary | State::NeedsLibrary) => {
                self.pass()
            }
            ChooseLibrary {
                account,
                candidate_home,
            } if self.state == State::FoundLibrary => {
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
                let Some(candidate_home) = candidate_home else {
                    return self.screen(State::UnsupportedLibrary);
                };
                // X5: the folder is read only when S is absent and nothing is held,
                // which row 10 already required of this screen.
                if !self
                    .facts
                    .as_ref()
                    .is_some_and(|f| f.nothing_held() && f.selector == Selector::Absent)
                {
                    return self.screen(State::Unknown);
                }
                let state = self.state.clone();
                let read = Effect::ListFolder(Some(account.clone()));
                self.issue(
                    state,
                    Pending::FolderHistory(Confirmed {
                        account,
                        candidate_home,
                        source: Source::Folder,
                    }),
                    read,
                )
            }
            FolderVerified {
                account,
                head,
                verified,
            } => {
                let Pending::FolderHistory(target) = self.pending.clone() else {
                    return self.unchanged();
                };
                // The history that verified is the chosen library's, up to a head the
                // adapter can name. Anything else confirms no account.
                if !verified || account != target.account || head.is_none() {
                    return self.screen(State::Unknown);
                }
                self.folder_head = head;
                let credential = self.credential();
                self.confirmed(target, credential)
            }
            Abandoned => self.abandoned(),
            Attempt(a) if self.pending == Pending::Attempt => match a {
                super::Attempt::NoAnswer | super::Attempt::NotVerified => {
                    if a == super::Attempt::NotVerified {
                        self.note = Some(Note::HistoryNotVerified);
                    }
                    let state = self.origin.take().unwrap_or(State::Unknown);
                    self.screen(state)
                }
                // No eligible credential answered an immediate-only get. Nothing was
                // shown, and nothing is: the screen offers the sheet as a button.
                super::Attempt::NoImmediateAnswer if !self.sheet_used && self.attempt.is_some() => {
                    self.sheet_offered = true;
                    self.screen(State::WelcomeBack)
                }
                super::Attempt::NoImmediateAnswer => {
                    let state = self.origin.take().unwrap_or(State::Unknown);
                    self.screen(state)
                }
                super::Attempt::NoQuorum | super::Attempt::Retryable => {
                    self.screen(State::JoinProblem)
                }
                super::Attempt::Refused(words) => {
                    self.note = Some(Note::AttemptRefused(words));
                    self.screen(State::Refused {
                        action: Action::None,
                    })
                }
                super::Attempt::Promoted {
                    account,
                    session,
                    homes,
                    digest,
                } => {
                    let Some(j) = &mut self.join else {
                        return self.screen(State::Unknown);
                    };
                    // A promotion for another account admits nothing here.
                    if account != j.account {
                        return self.screen(State::Unknown);
                    }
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
            Approve if self.state == State::Waiting && self.awaiting_approval => {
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
                binding,
            } if self.pending == Pending::Home => self.home(answer, marking_complete, binding),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// C9 on disk: a pass that goes on to open a session, which needs a second ID.
    fn legacy_joined_facts() -> Facts {
        Facts {
            selector: Selector::Absent,
            record: JoinRecord::Absent,
            marker: Marker::Empty,
            pointer: SavedPointer::Account("a".into()),
            request: StoredRequest::Absent,
            files: HeldFiles::Absent,
            journal: Journal::Absent,
            generation: Generation::NotApplicable,
            presence: Presence::NotAsked,
            folder: CloudFolder::Absent,
        }
    }

    /// The counter can be moved only from inside this module. Nothing public does it:
    /// an ID that a host could wind back would be an ID issued twice.
    #[test]
    fn the_operation_counter_never_wraps() {
        let host = Host {
            this_app: "self".into(),
            config: "cfg".into(),
            rp: "rp".into(),
            silent_get: true,
        };
        let mut machine = FirstRun::new(host, [7; 16]);
        machine.next_operation = u64::MAX - 1;
        // One ID is left, and the pass takes it.
        let out = machine.transition(Event::Launch);
        assert_eq!(
            out.effects,
            vec![Effect::ReadFacts, Effect::Show(State::Detecting)]
        );
        let Some(last) = out.operation else {
            panic!("the last operation was not issued");
        };
        // Opening the session would need another. Nothing is asked for: `unknown`.
        let out = out
            .machine
            .answer(last, Event::FactsRead(legacy_joined_facts()));
        assert_eq!(out.operation, None);
        assert_eq!(out.effects, vec![Effect::Show(State::Unknown)]);
        let spent = out.machine;
        assert_eq!(spent.operation(), None);
        // And nothing is asked for afterwards either.
        for event in [Event::Launch, Event::CheckAgain] {
            let out = spent.clone().transition(event);
            assert_eq!(out.operation, None);
            assert_eq!(out.effects, vec![Effect::Show(State::Unknown)]);
            assert_eq!(out.machine.state(), &State::Unknown);
        }
    }
}
