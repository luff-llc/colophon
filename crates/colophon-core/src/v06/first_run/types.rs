//! Inputs, screens and commands of docs/first-run.md, Appendix A.
use serde::Serialize;

/// I1–I4. Configuration fixed by the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    pub this_app: String,
    pub config: String,
    pub rp: String,
    pub silent_get: bool,
}

/// I5, I23. A row that actually exists in the device selector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SelectorRow {
    Selected {
        account: String,
        app: String,
        homes: Vec<String>,
    },
    Creating(String),
}

/// I5. Only a completed empty read yields Absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    Absent,
    Row(SelectorRow),
    Unreadable,
    Unavailable,
    Unsupported,
}

/// I6. The store that owns the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Format {
    Legacy,
    New,
}

/// I6. The request digest is absent at opening and bound to each later stage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    Opening,
    Requested(String),
    Approving(String),
    Granted(String),
    Admitted(String),
}

/// I6, X6. A readable join record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub account: String,
    pub stage: Stage,
    pub format: Format,
}

/// I6. Result of reading the join record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinRecord {
    Absent,
    Record(Record),
    Unreadable,
}
/// I7. Empty identifies the legacy marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Marker {
    Absent,
    Empty,
    Names(String),
    Unreadable,
}
/// I8. The saved account pointer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SavedPointer {
    Absent,
    Account(String),
    Unreadable,
}
/// I9. Both reads of the stored request use these same three answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredRequest {
    Absent,
    Digest(String),
    Unreadable,
}
/// I10. Contents of the app's record and session folders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldFiles {
    Absent,
    Present,
    Unreadable,
}
/// I11. Consulted only without a join record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Journal {
    Absent,
    Admitted(String),
    Unfinished,
    Unreadable,
}
/// I12. The admission store's live generation for this member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Generation {
    Live,
    Absent,
    Unreadable,
    NotApplicable,
}

/// I13. Evidence from one relying party.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Credential {
    pub id: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
}
/// I13. The diagnostic reason has no bearing on detection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Presence {
    NotAsked,
    Credential(Credential),
    NoAnswer(String),
}

/// I14. A library listed by the cloud adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Library {
    pub account: String,
    pub name: String,
    pub has_home: bool,
}
/// I14. A placeholder is a positive result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloudFolder {
    NotAsked,
    Absent,
    Libraries(Vec<Library>),
    PresentNotReadable,
    Unavailable,
    Unreadable,
    Unsupported,
}

/// I5–I14. No default: a caller must account for each read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub selector: Selector,
    pub record: JoinRecord,
    pub marker: Marker,
    pub pointer: SavedPointer,
    pub request: StoredRequest,
    pub files: HeldFiles,
    pub journal: Journal,
    pub generation: Generation,
    pub presence: Presence,
    pub folder: CloudFolder,
}

/// I15. Before X7 the session is not opened. Only these answers can follow X7.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenedSession {
    Waiting,
    Grant(String),
    Unreadable,
    Failed,
}
/// I16. Verified locally, independent of a Home's refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revocation {
    None,
    Revoked,
}

/// A.6 Q-3. Opaque identity of the opened session, scoped to its account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionKey {
    pub account: String,
    pub session: String,
}

/// I15, I16 and associated observations. The session identifier is stable across a
/// reread of the same session. Homes come from the opened library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionReport {
    pub result: OpenedSession,
    pub session: String,
    pub homes: Vec<String>,
    pub request: StoredRequest,
    pub revocation: Revocation,
}

/// I17, §4.1 rows 1–24, in table order. Other retains the received name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RefusalCode {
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
    Other(String),
}

/// I17. Retry-After is supplied as a deadline in the adapter's time base.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HomeAnswer {
    Confirmed,
    Answer {
        code: RefusalCode,
        retry_after: Option<u64>,
    },
}

/// I18. How the person identified the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Invite,
    Address,
    Folder,
    Selector,
}
/// I18. A single explicit choice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirmed {
    pub account: String,
    pub candidate_home: String,
    pub source: Source,
}
/// I18. Account resolution for a secondary path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    Confirmed(Confirmed),
    None,
    Several,
}

/// I19. Promotion includes the session and request the admission adapter committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attempt {
    Promoted {
        session: String,
        homes: Vec<String>,
        digest: String,
    },
    NoAnswer,
    NotVerified,
    NoQuorum,
    Retryable,
    Refused(String),
}
/// I20. Only controllers from verified history enter this list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Controller {
    pub credential_id: Vec<u8>,
    pub relying_party: String,
    pub may_approve: bool,
}
/// I21. Verified namespace compatibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Namespaces {
    Covers,
    Lacks(Vec<String>),
}
/// I22. A pairing-layer notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pairing {
    Digits(String),
    Matched,
    Differed { new_comparison: bool },
}
/// I23. Ok includes durable read-back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteResult {
    Ok,
    Failed,
}
/// I23. Result of an atomic insert if absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InsertResult {
    Inserted,
    Exists(SelectorRow),
    Failed,
}
/// I24. Result of the host's existing create operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreateResult {
    Created { account: String, homes: Vec<String> },
    Failed,
    Cancelled,
}
/// I25. Account binding persisted with an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Bound(String),
    Unbound,
    Undecodable,
}
/// A.6 D1–D8. End is the final check after scanning the whole staging area.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueInput {
    Item { item: Item, durable: bool },
    End,
}

/// §4.1. The one control offered for an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    None,
    CheckAgain,
    Retry,
}
/// A.2 states 1–20. Joined.legacy identifies C9 specifically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum State {
    Detecting,
    Choices {
        offer_create: bool,
        folder_unchecked: bool,
    },
    FoundLibrary,
    NeedsLibrary,
    Continue,
    WelcomeBack,
    Waiting,
    Confirm,
    PendingAdmission,
    PasskeyJoinOwned,
    OtherLibrary,
    HeldByAnotherApp,
    SettingUp,
    ConfigurationConflict,
    UnsupportedLibrary,
    CannotHold,
    JoinProblem,
    Refused {
        action: Action,
    },
    Unknown,
    Joined {
        legacy: bool,
        note: Option<String>,
    },
}

/// X1–X20, in appendix order. Attach includes saving the share address and
/// beginning the whole-area drain (T25). Queue effects apply to the current item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    Show(State),
    ReadFacts,
    RereadSelector,
    AskPresence(String),
    ListFolder,
    WriteRecord(Record),
    OpenSession(String),
    StartAttempt {
        account: String,
        candidate_home: String,
        credential: Credential,
    },
    StartPairing,
    SignGrant,
    Publish,
    AskHome,
    AdoptLegacy,
    WriteJoinedFlag(String),
    InsertSelector {
        account: String,
        app: String,
        homes: Vec<String>,
    },
    Attach(SessionKey),
    Detach,
    RunHostCreate,
    ConvertJournal,
    MarkLegacyItems(String),
    DrainItem(SessionKey),
    RemoveItem,
    DiscardItem,
    RequestSync(SessionKey),
}

/// A.4. Replies belong to the machine snapshot that requested the effect.
/// An adapter discards late replies from an abandoned pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// T1, T30. Times are observations in the Retry-After time base.
    Launch,
    Foreground,
    CheckAgain,
    Retry {
        now: u64,
    },
    /// X2, X4, X5 answers for a pass.
    FactsRead(Facts),
    /// X7. I15 was notOpened until the opening session reports.
    SessionReported(SessionReport),
    Presence(Presence),
    Folder(CloudFolder),
    /// T2. At T21's second reread the adapter also returns the request it just read.
    SelectorRead {
        selector: Selector,
        request: StoredRequest,
    },
    /// T3. Includes invite, scan and entered address.
    Resolve(Resolution),
    /// T4, T5. Confirm the library currently offered by the selector.
    ContinueWithDevice,
    UsePasskey,
    /// T7, T8.
    StartNewLibrary,
    Created(CreateResult),
    Inserted(InsertResult),
    /// T9, T10. A choice can carry no candidate Home.
    FolderChanged,
    ChooseLibrary {
        account: String,
        candidate_home: Option<String>,
    },
    FolderVerified(bool),
    /// T11–T16.
    Attempt(Attempt),
    VerifiedHistory {
        controllers: Vec<Controller>,
        namespaces: Namespaces,
    },
    /// T17–T21.
    StartPairing,
    Pairing(Pairing),
    GrantArrived,
    Approve,
    /// T22–T24. Marking complete means no unbound legacy items remain under the queue lock.
    Home {
        answer: HomeAnswer,
        marking_complete: bool,
    },
    Written(WriteResult),
    /// T27, T29.
    SelectorChanged,
    PasskeyJoinFinished,
}
