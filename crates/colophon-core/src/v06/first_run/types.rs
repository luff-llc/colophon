//! Inputs, screens and commands of docs/first-run.md, Appendix A.
use serde::Serialize;

/// I1–I4. Configuration fixed by the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    /// I1. This app's identifier, as the device selector records it.
    pub this_app: String,
    /// I2. This app's configuration digest (§7.3).
    pub config: String,
    /// I3. The one relying party step B0 asks under (§2.3).
    pub rp: String,
    /// I4. Whether the platform can ask B0 without a sheet when nothing is there.
    pub silent_get: bool,
}

/// I5, I23. A row that actually exists in the device selector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SelectorRow {
    /// This device uses a library. Every field is a hint (§7.2).
    Selected {
        /// The library's account ID.
        account: String,
        /// The app that wrote the row.
        app: String,
        /// The library's Home bases as that app knew them, possibly none.
        homes: Vec<String>,
    },
    /// Another app's creation is under way, with its configuration digest.
    Creating(String),
}

/// I5. Only a completed empty read yields Absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    /// The store opened and holds no row.
    Absent,
    /// The store holds this row.
    Row(SelectorRow),
    /// The store or its row exists and cannot be read.
    Unreadable,
    /// The store cannot be reached now.
    Unavailable,
    /// The platform has no device selector.
    Unsupported,
}

/// I6. The store that owns the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Format {
    /// State written by an earlier host release, or a record written while resuming it.
    Legacy,
    /// A row of the admission store.
    New,
}

/// I6. The request digest is absent at opening and bound to each later stage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    /// The account is confirmed; no request is recorded yet.
    Opening,
    /// This device's request is recorded, with its digest.
    Requested(String),
    /// An approval of the request with that digest has begun on this device.
    Approving(String),
    /// The grant for the request with that digest is signed and stored.
    Granted(String),
    /// A Home confirmed the member, or promotion committed.
    Admitted(String),
}

/// I6, X6. A readable join record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    /// The account the join is for.
    pub account: String,
    /// How far the join has gone.
    pub stage: Stage,
    /// The store that holds the record.
    pub format: Format,
}

/// I6. Result of reading the join record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinRecord {
    /// No join record exists.
    Absent,
    /// The record, as read.
    Record(Record),
    /// A record exists and cannot be read.
    Unreadable,
}
/// I7. Empty identifies the legacy marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Marker {
    /// No marker and no joined flag.
    Absent,
    /// The legacy marker, which names no account.
    Empty,
    /// The marker or joined flag names this account.
    Names(String),
    /// A marker exists and cannot be read.
    Unreadable,
}
/// I8. The saved account pointer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SavedPointer {
    /// No saved pointer.
    Absent,
    /// The account the app joined or is joining.
    Account(String),
    /// A saved pointer exists and cannot be read.
    Unreadable,
}
/// I9. Both reads of the stored request use these same three answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredRequest {
    /// No stored request.
    Absent,
    /// The digest of the stored request.
    Digest(String),
    /// A stored request exists and cannot be read.
    Unreadable,
}
/// I10. Contents of the app's record and session folders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldFiles {
    /// Neither folder holds a file.
    Absent,
    /// At least one file is held.
    Present,
    /// The folders cannot be listed.
    Unreadable,
}
/// I11. Consulted only without a join record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Journal {
    /// No passkey journal.
    Absent,
    /// The passkey join reached `admitted` for this account.
    Admitted(String),
    /// A passkey join is under way.
    Unfinished,
    /// A journal exists and cannot be read.
    Unreadable,
}
/// I12. The admission store's live generation for this member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Generation {
    /// A live generation exists and its manifest names this member.
    Live,
    /// No live generation for the account.
    Absent,
    /// The admission store cannot be read.
    Unreadable,
    /// An account with no Home, or a build without the admission store.
    NotApplicable,
}

/// I13. Evidence from one relying party.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Credential {
    /// The credential ID.
    pub id: Vec<u8>,
    /// The user handle, where the platform returns one. A hint only (§6.2 rule 2).
    pub user_handle: Option<Vec<u8>>,
}
/// I13. The diagnostic reason has no bearing on detection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Presence {
    /// The get was not run on this pass.
    NotAsked,
    /// A credential answered. It names no account and no Home.
    Credential(Credential),
    /// Dismissed, declined, none available, timed out or failed. Never evidence of absence.
    NoAnswer(String),
}

/// I14. A library listed by the cloud adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Library {
    /// The library's account ID.
    pub account: String,
    /// The name shown to the person.
    pub name: String,
    /// Whether the library has a Home.
    pub has_home: bool,
}
/// I14. A placeholder is a positive result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloudFolder {
    /// The folder was not listed on this pass.
    NotAsked,
    /// Cloud storage was reachable and listed, and holds no library.
    Absent,
    /// The libraries found. The person chooses; the machine never picks.
    Libraries(Vec<Library>),
    /// A placeholder that has not downloaded.
    PresentNotReadable,
    /// Cloud storage is signed out, disabled or unreachable.
    Unavailable,
    /// The folder holds something that cannot be read.
    Unreadable,
    /// The platform has no cloud folder.
    Unsupported,
}

/// I5–I14. No default: a caller must account for each read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// I5. The device selector.
    pub selector: Selector,
    /// I6. The join record.
    pub record: JoinRecord,
    /// I7. The marker or joined flag.
    pub marker: Marker,
    /// I8. The saved pointer.
    pub pointer: SavedPointer,
    /// I9. The stored request, read before any session opens.
    pub request: StoredRequest,
    /// I10. Held files.
    pub files: HeldFiles,
    /// I11. The passkey journal.
    pub journal: Journal,
    /// I12. The live generation for the record's account.
    pub generation: Generation,
    /// I13. Passkey presence, step B0.
    pub presence: Presence,
    /// I14. The cloud folder, step C.
    pub folder: CloudFolder,
}

/// I15. Before X7 the session is not opened. Only these answers can follow X7.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenedSession {
    /// The library holds no grant for this device.
    Waiting,
    /// The library holds this device's grant, with the digest of the request it embeds.
    Grant(String),
    /// The session opened and its state cannot be read.
    Unreadable,
    /// The session did not open.
    Failed,
}
/// I16. Verified locally, independent of a Home's refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revocation {
    /// The verified history does not revoke this device.
    None,
    /// The verified history revokes this device.
    Revoked,
}

/// A.6 Q-3. Opaque identity of the opened session, scoped to its account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionKey {
    /// The account the session belongs to.
    pub account: String,
    /// The adapter's identifier for the opened session.
    pub session: String,
}

/// The name of one effect that reports a result. The machine issues it with the effect
/// ([`super::Outcome::operation`]) and the adapter hands it back, unchanged, with the
/// result ([`super::FirstRun::answer`]). It has no other meaning and cannot be made up:
/// a result under any other ID releases nothing.
///
/// An ID is the machine's instance value and a counter within it. No machine issues one
/// twice, and two machines never issue the same one, so a result meant for a machine the
/// host has since replaced is foreign to its successor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct OperationId {
    pub(super) instance: [u8; 16],
    pub(super) counter: u64,
}

/// What a signing or confirming effect is for. The adapter carries the effect out for
/// exactly this account, session and request, never for whatever it has open, and
/// echoes the three with a Home's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    /// The account.
    pub account: String,
    /// The adapter's identifier for the opened session.
    pub session: String,
    /// The digest of the stored request.
    pub digest: String,
}

/// I15, I16 and associated observations. The session identifier is stable across a
/// reread of the same session. Homes come from the opened library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionReport {
    /// The account of the session the adapter opened. A report for any other account
    /// than the one asked for is `unknown`.
    pub account: String,
    /// I15. What the opened session reports.
    pub result: OpenedSession,
    /// The adapter's identifier for this session.
    pub session: String,
    /// The library's Home bases, read from the opened library.
    pub homes: Vec<String>,
    /// I9, read again after the session opened.
    pub request: StoredRequest,
    /// I16. This device's own revocation in the verified history.
    pub revocation: Revocation,
}

/// I17, §4.1 rows 1–24, in table order. Other retains the received name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RefusalCode {
    /// 1. `refused:revoked`.
    Revoked,
    /// 2. `refused:notGranted`.
    NotGranted,
    /// 3. `unavailable`.
    Unavailable,
    /// 4. No answer (transport).
    NoAnswer,
    /// 5. `refused:window`.
    Window,
    /// 6. `refused:replay`.
    Replay,
    /// 7. `refused:conflict`.
    Conflict,
    /// 8. `refused:fork`.
    Fork,
    /// 9. `refused:expired`.
    Expired,
    /// 10. `refused:rollback`.
    Rollback,
    /// 11. `refused:outOfScope`.
    OutOfScope,
    /// 12. `refused:audience`.
    Audience,
    /// 13. `refused:origin`.
    Origin,
    /// 14. `refused:ended`.
    Ended,
    /// 15. `refused:notNarrower`.
    NotNarrower,
    /// 16. `malformed`.
    Malformed,
    /// 17. `badSignature`.
    BadSignature,
    /// 18. `newerFormat`.
    NewerFormat,
    /// 19. `refused:overQuota`.
    OverQuota,
    /// 20. `refused:noEntitlement`.
    NoEntitlement,
    /// 21. `refused:closed`.
    Closed,
    /// 22. `refused:notProvisioned`.
    NotProvisioned,
    /// 23. `refused:subscriptionLapsed`.
    SubscriptionLapsed,
    /// 24. Any other `refused:<name>`, kept as received.
    Other(String),
}

/// I17. Retry-After is supplied as a deadline in the adapter's time base.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HomeAnswer {
    /// The Home confirmed the member.
    Confirmed,
    /// One of answers 1 to 24 of §4.1.
    Answer {
        /// The answer.
        code: RefusalCode,
        /// The Home's `Retry-After`, as a deadline, when one was given.
        retry_after: Option<u64>,
    },
}

/// I18. How the person identified the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// An invite the person opened.
    Invite,
    /// A library address the person entered or scanned.
    Address,
    /// A library the person chose from the cloud folder.
    Folder,
    /// The selector's library, chosen on "Continue".
    Selector,
}
/// I18. A single explicit choice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirmed {
    /// The account the person confirmed.
    pub account: String,
    /// A Home base from the same source. A candidate until its history verifies (§6.2 rule 4).
    pub candidate_home: String,
    /// Where the account came from.
    pub source: Source,
}
/// I18. Account resolution for a secondary path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Exactly one account, confirmed by the person.
    Confirmed(Confirmed),
    /// No account.
    None,
    /// More than one candidate account.
    Several,
}

/// I19. Promotion includes the session and request the admission adapter committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attempt {
    /// The attempt was promoted: this device is a member.
    Promoted {
        /// The account the attempt was promoted in.
        account: String,
        /// The adapter's identifier for the promoted session.
        session: String,
        /// The library's Home bases, from the verified history.
        homes: Vec<String>,
        /// The digest of the request the attempt committed.
        digest: String,
    },
    /// A get was dismissed, declined or unanswered.
    NoAnswer,
    /// The history verified and no eligible credential answered an immediate-only get.
    /// Nothing was shown to the person.
    NoImmediateAnswer,
    /// The history from the candidate Home did not verify.
    NotVerified,
    /// Too few current Homes gave fresh heads.
    NoQuorum,
    /// A failure that a retry can fix.
    Retryable,
    /// The attempt was refused, with the words to show.
    Refused(String),
}
/// I20. Only controllers from verified history enter this list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Controller {
    /// The controller's credential ID.
    pub credential_id: Vec<u8>,
    /// The relying party its key descriptor names.
    pub relying_party: String,
    /// Whether its roles and slot allow it to approve.
    pub may_approve: bool,
}
/// I21. Verified namespace compatibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Namespaces {
    /// The library's namespaces cover what this app declares.
    Covers,
    /// The namespaces the library lacks.
    Lacks(Vec<String>),
}
/// I22. A pairing-layer notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pairing {
    /// A comparison began; the digits to show.
    Digits(String),
    /// The person said the digits match.
    Matched,
    /// The digits differed and the pairing ended. `new_comparison` is false once the failure limit is reached.
    Differed {
        /// Whether another comparison may be started.
        new_comparison: bool,
    },
}
/// I23. Ok includes durable read-back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteResult {
    /// Written and read back.
    Ok,
    /// The write did not land.
    Failed,
}
/// I23. Result of an atomic insert if absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InsertResult {
    /// The store held no row and now holds this app's.
    Inserted,
    /// A row already existed; nothing was written.
    Exists(SelectorRow),
    /// The insert could not be attempted or did not land.
    Failed,
}
/// I24. Result of the host's existing create operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreateResult {
    /// The create succeeded, for this account and these Home bases.
    Created {
        /// The created library's account ID.
        account: String,
        /// Its Home bases, possibly none.
        homes: Vec<String>,
    },
    /// The create failed.
    Failed,
    /// The person left the create path.
    Cancelled,
}
/// I25. Account binding persisted with an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    /// The item records the account it was queued for.
    Bound(String),
    /// A legacy item that records no account.
    Unbound,
    /// The item does not decode.
    Undecodable,
}
/// A.6 D1–D8. End is the final check after scanning the whole staging area.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueInput {
    /// One staged item, and whether it is already durably in the library.
    Item {
        /// The item's account binding.
        item: Item,
        /// Whether the item is already durably in the library.
        durable: bool,
    },
    /// The whole staging area has been scanned.
    End,
}

/// §4.1. The one control offered for an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    /// No control.
    None,
    /// Check Again: one pass per press.
    CheckAgain,
    /// Retry: one pass per press.
    Retry,
}
/// A note that goes with the present screen. The host words and localises it; the machine
/// holds no copy of its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Note {
    /// T23. A write did not land: the app could not save its progress.
    ProgressNotSaved,
    /// T14. The candidate Home's history did not verify, and that Home was not used.
    HistoryNotVerified,
    /// T15. The admission attempt was refused, with what it said, as received.
    AttemptRefused(String),
    /// T32. The passkey step did not finish. The screen is the one the facts gave.
    PasskeyNotFinished,
    /// T32. A step was given up before it reported: it did not finish, and can be tried
    /// again. Nothing is known about what it wrote.
    StepNotFinished,
}
/// A.2 states 1–20. Joined.legacy identifies C9 specifically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum State {
    /// 1. A pass is being evaluated, or a step of a join is in progress.
    Detecting,
    /// 2. The choices of §2.6.
    Choices {
        /// Whether "Start a new library" is offered.
        offer_create: bool,
        /// Whether the cloud folder could not be checked; Retry is offered.
        folder_unchecked: bool,
    },
    /// 3. The cloud folder holds a library, or one is downloading.
    FoundLibrary,
    /// 4. A credential is in hand and no single account is confirmed.
    NeedsLibrary,
    /// 5. The selector names a library with a Home hint and this app holds nothing.
    Continue,
    /// 6. Step B1 is running as a passkey admission attempt.
    WelcomeBack,
    /// 7. The request is recorded and no grant has arrived.
    Waiting,
    /// 8. Two devices or apps compare six digits.
    Confirm,
    /// 9. A Home has not confirmed this member, or cannot be reached.
    PendingAdmission,
    /// 10. The host's passkey join screen owns the state.
    PasskeyJoinOwned,
    /// 11. This device has another library.
    OtherLibrary,
    /// 12. Another app holds a library with no Home.
    HeldByAnotherApp,
    /// 13. Another app is creating a library with this app's configuration.
    SettingUp,
    /// 14. Another app is creating a library with a different configuration.
    ConfigurationConflict,
    /// 15. The chosen library has no Home.
    UnsupportedLibrary,
    /// 16. The library's namespaces do not cover what this app declares.
    CannotHold,
    /// 17. A step failed in a way a retry can fix.
    JoinProblem,
    /// 18. A Home or an attempt refused, or this device is revoked.
    Refused {
        /// The one control offered.
        action: Action,
    },
    /// 19. The saved details do not agree. Nothing is written, signed or asked.
    Unknown,
    /// 20. The library is attached to the app.
    Joined {
        /// The legacy joined state of C9.
        legacy: bool,
        /// Another account the selector names (C8).
        note: Option<String>,
    },
}

/// X1–X20, in appendix order. Attach includes saving the share address and
/// beginning the whole-area drain (T25); it is requested on entry to `joined` and when
/// the session changes, not on every pass. Queue effects apply to the current item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// X1. Show the state's screen.
    Show(State),
    /// X2. Read I5 to I12 for a pass.
    ReadFacts,
    /// X3. Read I5 again.
    RereadSelector,
    /// X4. Run the get of step B0 under this relying party.
    AskPresence(String),
    /// X5. With no account: list the cloud folder (step C). With an account: read that
    /// library's history from the folder and verify it from sequence one (T10).
    ListFolder(Option<String>),
    /// X6. Write the join record and read it back, only if the stored record is still
    /// `prior` (none: no record exists). Anything else there fails the write.
    WriteRecord {
        /// The record to write.
        record: Record,
        /// The record this app last read or wrote, in whichever store holds it.
        prior: Option<Record>,
    },
    /// X7. Open the session of this account.
    OpenSession(String),
    /// X8. Begin step B1 as a passkey admission attempt.
    StartAttempt {
        /// The account the person confirmed.
        account: String,
        /// The candidate Home to ask first.
        candidate_home: String,
        /// The ID of the credential that answered. A candidate only: later gets name
        /// controllers from the verified history.
        credential_id: Vec<u8>,
        /// False: every get is immediate-only and names one eligible credential, so
        /// nothing is shown when none answers. True: the person pressed the button,
        /// and the ordinary sheet is presented for the first eligible credential.
        sheet: bool,
    },
    /// X9. Begin a comparison for the stored request.
    StartPairing,
    /// X10. Sign the grant for this request and record `granted`, as one unit.
    SignGrant(Binding),
    /// X11. Publish after an approval, over this session.
    Publish(Binding),
    /// X12. One history exchange, then one confirmation call with the member key, for
    /// this account and request.
    AskHome(Binding),
    /// X13. Adopt a layout that predates the admission store, for this account.
    AdoptLegacy(Binding),
    /// X14. Write the marker or joined flag for this account and read it back.
    WriteJoinedFlag(String),
    /// X15. Insert the selector row if the store holds none.
    InsertSelector {
        /// The joined or created account.
        account: String,
        /// This app's identifier.
        app: String,
        /// The library's Home bases.
        homes: Vec<String>,
    },
    /// X16. Attach the library, save the share address and allow the drain and sync.
    Attach(SessionKey),
    /// X16. Stop the drain and sync and detach the library.
    Detach,
    /// X17. Run the host's existing create path.
    RunHostCreate,
    /// X18. Turn the journal at `admitted` into a record at `admitted`.
    ConvertJournal {
        /// The account the journal and the saved pointer name.
        account: String,
        /// The digest of the stored request, which the record carries.
        digest: String,
    },
    /// X19. Mark the unbound item for this account, under the queue lock.
    MarkLegacyItems(String),
    /// X20. Check the session is still this one and write the item, as one unit.
    DrainItem(SessionKey),
    /// X20. Remove the item, which is durably in the library.
    RemoveItem,
    /// X20. Discard the item, which does not decode.
    DiscardItem,
    /// X20. Ask for sync over this session.
    RequestSync(SessionKey),
}

/// A.4. What the person and the platform do goes to [`super::FirstRun::transition`]. The
/// result of an effect goes to [`super::FirstRun::answer`], with the operation ID the
/// effect was issued under; the variants that are results say which effect they answer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Event {
    /// T1. The app was launched. While a result is outstanding this starts nothing and is
    /// remembered as one pass.
    Launch,
    /// T1. The app returned to the foreground. Remembered as `Launch` is.
    Foreground,
    /// T1, T30. The person pressed Check Again.
    CheckAgain,
    /// T1, T30. The person pressed Retry.
    Retry {
        /// The present time, in the `Retry-After` time base.
        now: u64,
    },
    /// X2. The facts of a pass. Presence and the folder may be `NotAsked`; the machine asks
    /// for them when A.1 allows.
    FactsRead(Facts),
    /// X7. The session the machine asked for has opened, or failed to.
    SessionReported(SessionReport),
    /// X4. The answer to a get.
    Presence(Presence),
    /// X5. The answer to a listing.
    Folder(CloudFolder),
    /// X3, T2. The selector was read again. At T21's second reread the adapter also returns
    /// the request it just read.
    SelectorRead {
        /// The selector, read again.
        selector: Selector,
        /// The stored request, as read just before this reread.
        request: StoredRequest,
    },
    /// T3. An invite was opened, or an address was entered or scanned.
    Resolve(Resolution),
    /// T4. The person chose approval by an app or device that has the library, for the
    /// library the selector offers.
    ContinueWithDevice,
    /// T5, T6, T31. The person chose to use a passkey, or pressed the button for the
    /// ordinary passkey sheet in `welcomeBack`.
    UsePasskey,
    /// T7. The person chose "Start a new library".
    StartNewLibrary,
    /// X17. The result of the host's create.
    Created(CreateResult),
    /// X15. The result of the selector insert.
    Inserted(InsertResult),
    /// T9. A download finished or failed, or the folder changed, in `foundLibrary` or
    /// `needsLibrary`.
    FolderChanged,
    /// T10. The person chose a named library in `foundLibrary`.
    ChooseLibrary {
        /// The chosen library's account.
        account: String,
        /// A Home base for it, when it has one.
        candidate_home: Option<String>,
    },
    /// T10. The result of reading a chosen library's history from the folder.
    FolderVerified {
        /// The account whose history was read. Any other than the one asked for is
        /// `unknown`.
        account: String,
        /// The head of the history that was verified, when one was.
        head: Option<String>,
        /// Whether the history verified from sequence one.
        verified: bool,
    },
    /// T32. The adapter gave the outstanding operation up: it timed out, its sheet was
    /// torn down, or the state it needed was lost. It says nothing about what happened:
    /// nothing that depended on the result is released, and nothing is taken as failed.
    Abandoned,
    /// T11, T14–T16. The result of the admission attempt.
    Attempt(Attempt),
    /// T12, T13. The attempt holds a verified history.
    VerifiedHistory {
        /// I20. The library's controllers.
        controllers: Vec<Controller>,
        /// I21. Namespace compatibility.
        namespaces: Namespaces,
    },
    /// X9. The person asked for a comparison.
    StartPairing,
    /// T17–T19. A report from the pairing layer.
    Pairing(Pairing),
    /// T20. The session reports that this device's grant arrived.
    GrantArrived,
    /// T21. The person approves the stored request with a controller this device holds.
    Approve,
    /// T22, T24. The answer to the confirmation call.
    Home {
        /// I17. The Home's answer.
        answer: HomeAnswer,
        /// Whether marking under Q-8 finished with no unbound item left.
        marking_complete: bool,
        /// What the call was made for, echoed from the effect.
        binding: Binding,
    },
    /// I23. The result of the write, signature or publication just requested.
    Written(WriteResult),
    /// T27. The selector's answer changed.
    SelectorChanged,
    /// T29. The host's passkey join screen finished or was left.
    PasskeyJoinFinished,
}
