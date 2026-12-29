# The Apple session on Colophon 0.5

`ColophonSession` is the one object an Apple app holds over a Colophon 0.5 account. It is an `@Observable @MainActor`
facade: it publishes state and never does work on the main actor. Everything else (engine calls, key ceremonies, file I/O,
HTTP) runs in `SessionWorker`, an actor that serialises complete operations (a key prompt in the middle of a write cannot
let a refresh read an engine that is ahead of its files). The engine itself is `ColophonEngine` (ColophonKit): one
`AccountEngine` on its own `DispatchSerialQueue`, never on the main actor and never on the cooperative pool.

What the session decides: nothing about the account. Every verdict (phase, access, notices, deadlines, who may veto) is the
engine's; the session only chooses what to show and what to call next. The contract it is written against is
[bindings-05.md](bindings-05.md).

## The pieces

| Module | What it is |
| --- | --- |
| `ColophonFFI` / `ColophonKit` | The XCFramework (built locally, git-ignored) and the generated Swift (committed). Wrappers: `ColophonError` (the typed `AccountError`), `ColophonEngine`, `KeyCustody` (answers the engine's signing steps, PRF requests, unlock inputs and epoch agreements through `AsyncKeyProvider`), `SecretBytes` (secret memory the SDK owns and zeroes) and `withEntropy`. |
| `ColophonKitStorage` | `RecordMedium`: the synchronous record store the engine reads (`listing()` with versions in one batch, `read`, `readBlob`, `write` all-or-none, `changes()`). `FolderMedium` (private container or iCloud: each `write` is published through a journal in `.colophon.nosync/` (two synchronised copies of a batch record that holds every path with its bytes, and every file as it will be moved, so a full disk stops a write before anything is published; one rename as the commit point, then each file moved into place) under an exclusive `flock` inside file coordination, so a batch is all or none across a kill at any step: before the commit point nothing of it is seen, and after it any process's next open completes it from either copy and never takes it back; listings and reads take the same lock shared, so an app extension never lists half a batch; every path is opened component by component with `O_NOFOLLOW` from a directory handle; iCloud placeholders are `downloading`, never absence) and `MemoryMedium` (tests, with fault injection). |
| `ColophonKeys` | Passkeys (`PasskeyProvider`, `SecurityKeyProvider`) with `authorityOrigins` at registration, the protocol descriptor (`KeyDescriptor.view`), `user.id` per spec §17.4 (`PasskeyProvider.userID(account:)`), Secure Enclave owner keys. |
| `ColophonSession` | The session, the gate's source, blobs, the in-flight exchange loop, the owner operations. |
| `ColophonSavedKit`, `ColophonBooksKit`, `ColophonListeningKit`, `ColophonNotesKit` | Typed commands and queries over `session.perform` and `session.query`. Unchanged by 0.5. |

## Shared folders

Each folder lock attempt waits up to one second. If the app or an extension still holds
the lock, the medium throws `StorageError.busy`. Retry on a later refresh. A busy write did
not start its batch. `StorageError.recorded` is the only error after which anything of a batch is
stored: `missing` names the paths where another program's file stayed, and every other write is in
place or will be at the next open. The bound applies to lock acquisition only.

Keep medium calls synchronous and short. The SDK holds an expiring process activity
while locking and releases the lock before requesting an iCloud download. Finish work
before suspension. Extensions should defer a busy operation to the next foreground
refresh and leave the shared journal intact.

## Configuration

Call from the main actor with the expanded Keychain access group named in each app's entitlement.

```swift
let app = DeviceApp(deviceLabel: "My iPhone", namespaces: ["reading.saved"],
    deviceNamespaces: ["reading.saved", "reading.books"], libraryNamespaces: ["reading.saved", "reading.books"],
    records: .folder(recordsURL), privateContainer: privateURL,
    keychain: DeviceKeychain(accessGroup: publisherAccessGroup))

switch try await ColophonDevice.open(app) {
case .opened(let session): showLibrary(session)
case .waiting(let request): showRequest(request.request)
case .noAccount: showCreateOrJoin()
}
```

The group holds the device member's keys, the account note and the per-account key that seals saved state. Apps keep
their own records and private session files. The grant covers `deviceNamespaces` and this app opens `namespaces`.
`ColophonDevice.create` takes the controller separately. Pass the account ID and home to `ColophonDevice.join`,
then call `open` again after approval.

* **Homes (spec §18).** A host creates every account with at least one home, unless the account syncs only through a
  shared folder, in which case it may have none. One home is the supported configuration in 0.5; more than one is
  experimental (spec §13.1). `create()` refuses with `SessionError.noHome` unless `homes` is non-empty or
  `createWithoutHome` is set.
* **Folder-only libraries.** `createWithoutHome` is the supported path for a library that syncs only through a shared
  folder; it keeps working until the person wants the library on another platform, and a hosted home can be appointed
  then. A host that creates an account this way MUST warn the person before it does (spec §6.4: with no home there is no
  witness of time or order; `notices.noHome` repeats it afterwards) and SHOULD offer a second unit when a home is later
  appointed. It SHOULD NOT add a separate recovery unit (a controller with `recover` but not `control`: `recoveryKeys`, or an
  `additionalControllers` entry with `recover` and not `control`) without also appointing a home; if it does, it MUST give the
  spec §6.4 warning (no theft safety: nothing delays a recovery key). `create()` accepts `recoveryKeys` with
  `createWithoutHome`, which is allowed. The owner controller `create()` makes holds `recover` beside `control`; that is not a
  separate recovery unit. The session gives these warnings only after creation (the known gap below), so the app warns
  before it calls `create()`. A verifier judges a call on an account with no home
  `unavailable` (spec §12.3 step 4), so `signCall` and grants to services need a home.
* A home's signed member request names the account, which does not exist before creation, so `HomeConfiguration.request`
  is a closure the session calls with the new account ID; the home service answers with its request. The session appoints the home in a
  transition signed by the owner and records its activation at once.
* `additionalControllers` creates the account with more control keys (the §18 reference has several). `recoveryKeys` adds a
  `recover`-only controller with its own slot.
* `deviceSecrets` holds the 32-byte device key that seals saved state (Keychain by default; it is a cache key, not an identity).
* `now` is the clock the engine judges by; tests move it.

## Phases

`opening`, `noLibrary`, `creating`, `waitingForApproval`, `ready`, `refreshing`, `waitingForDownload`, `retry`,
`denied`, `unavailable(reason:)`, `updateRequired`, `stopped(seq:layout:)`, `failed`, `migrating` (kept for apps), and **`locked`** (new).
`updateRequired` is the engine's `newerFormat`: nothing is lost and nothing is changed. A revoked member is `denied`. A storage
error is `retry` or `waitingForDownload`, never an empty library.

**A namespace this member was never granted.** A session is `denied` only when its own member has lost access it was
granted, never because the library declares namespaces this member was never granted (`libraryNamespaces` wider than
`namespaces`). The member itself is judged first, as the core judges a member current (spec §10.1): a member that is
missing, revoked, provisional or expired (its expiry is inclusive: expired only once the time is past it) is `denied`
before any namespace is asked about, so a service or identity-only member, or one whose grant shares no namespace with
`libraryNamespaces`, is `denied` too and never `ready`. Then, for each namespace in `libraryNamespaces`, the session asks
the engine's `access`: no denial, the namespace is readable; `notReadable` or `unavailable`, the phase is
`unavailable(reason)`; `notGranted` for a namespace that the member's verified grant (`me().member.grant.namespaces`)
does not name is not this member's namespace and is skipped (neither denied nor published), and so is a granted one that
an owner has since taken away while others are left; anything else (`revoked`, `expired`, `budgetSpent`, `notGranted` on
every granted namespace, or a reason the SDK does not know) is `denied`. What a session holds of a namespace that was
taken away is cleared, and a read of it that is still running is `staleRevision`. Revisions are published only for the library namespaces whose `access` has no denial. Tests: `LibraryNamespacesTests`,
`GrantedNamespacesTests` and `MemberReadinessTests` (Swift), `LibraryNamespacesTest`, `GrantedNamespacesTest` and
`MemberReadinessTest` (Kotlin), `library-namespaces.test.ts`, `granted-namespaces.test.ts` and
`member-readiness.test.ts` (JS).

### A stopped account, a home's refusals, waiting for approval (freeze package)

**Stopped.** When a layout raise (spec §20) becomes final in the history this device verified, or it judges an authority
entry `newerFormat`, the engine's status carries `stopped` and the session's phase is **stopped** (Swift
`.stopped(seq:layout:)`, Kotlin `SessionPhase.Stopped(seq, layout)`, JS `{ kind: 'stopped', seq, layout? }`): this app must
be updated to continue with this account. It comes only from the verified status, never from a home's answer or a
refusal. What the device holds stays readable (`hasUsableContent` is true, as of the stop); every write is refused by the
core (`newerFormat`) and the phase stays, with no fault shown; no exchange runs (`syncState` is disabled, the loop waits
for an event with no timer or backoff, and no home is contacted); it persists across relaunch; lock, unlock and sign-out
work. The gate shows the content with a status line, or the screen `library.stopped` ("Update to continue"), with no retry.
While stopped the session does not refresh content: what it held when the stop was verified stays readable, and records
that arrive later are not admitted (the engine ignores them as well). The session persists the stop in its sealed saved
state the moment it sees it, so a relaunch whose store has lost the raise is still stopped (see `docs/bindings-05.md`).
The existing `updateRequired` remains for an account the engine cannot open at all.

**A home's refusals.** The session reads only a validated `result` from at most 64 KiB of JSON. A refusal has
the prefix `refused:` and a reason of at most 48 characters beginning with a lower-case letter, followed by
letters or digits. Unknown and reserved names appear as received in `remoteCallRefused`. A named 403 on a
PUT or batch rejects that request alone. The engine distinguishes those refusals from a rejected signed
read, which ends the pass.
Only verified account history can revoke local access.

**When to retry.** A 401 can request a signed call immediately unless the home supplies a valid `Retry-After`
(1 through 86,400 whole seconds). During a delay the session preserves the reason and avoids contacting that
home, including for a public head requested by a peer. An unsigned challenge with a delay leaves a joining
device waiting for approval. A bare 429 with a delay, a 503 reporting `unavailable`, or a timed-out exchange
leaves sync incomplete. Verified changes from other homes remain visible and the last successful sync time
stays unchanged. The loop backs off and tries again.

During ordinary sync an unavailable peer head contributes nothing to a quorum. Other homes can still
exchange records when enough verified heads remain. An owner narrowing access needs a final exchange
with every home. A home that requests a delay on an authority upload also pauses, except when it needs
a newer format. In that case the engine defers only the upload and keeps independent reads and writes running.

**Waiting for approval.** 0.5 keeps `refused:revoked` for a call by a member no grant names (`refused:notGranted` is
reserved). A device that asked to join and holds no grant for itself (its standing is unknown) shows a home's or its own
check's `refused:revoked` as the issue `waitingForApproval`, not as revoked; its phase is `waitingForApproval`. A device
that holds its own verified revocation is `denied`, as before.

**Ended or removed.** A device whose access ended or was taken away learns which from its home's word: `refused:expired` is
an end, its own or one that the library's rules set, and `refused:revoked` a removal (`removedAtHome`). Update the home
before any app built from this version: an older home says `refused:revoked` of an end by the rules too, so the app shows
it as removed, and Ask Again then replaces the key.

## Creating, opening, joining

* `create()` runs the creation (the owner's PRF for its slot, the genesis, the first rekey), appoints every configured home in
  one transition and records its activation, and approves this device's member, all with the creation's own engine
  (`ColophonEngine.openCreated`, over `AccountCreation.open_engine`): it is unlocked as the creation left it, so **a passkey
  owner is asked once at first run**. `SessionConfiguration.history` and `headQuorum` set `policy.history` and
  `policy.headQuorum` of a new account.
* `restore()` lists the medium, discovers the account ID from its verified history (cached in the private journal), opens the
  member's engine from the sealed saved state when it can, and opens the member's epoch shares. A member that is not approved
  yet is `waitingForApproval` (it carries no code); its engine is loaded without keys so the exchange can bring the approval in.
* **A device that asks for access** publishes its signed request (`requests/<id>.json` in the library folder) and shows it
  as a QR code (`exportRequest()`, the canonical request envelope). Approving it spends a **confirmed pairing** for exactly its
  key (spec §7.3, §9.1); no code is derived from a key ID and a listed request cannot be approved by itself. Three ways:
  * **Scan:** the owner device's camera reads the request from the joining device's screen; `scanRequest(_:)` returns the
    request and its confirmed pairing (nothing is stored), and `approve(_:pairing:grant:)` spends it.
  * **Compare:** the request came another way than the camera: from the home, a link, a message or a paste.
    `relayedRequest(_:)` returns it with a pairing that approves nothing yet and its check, such as `K7QF 9M2T XC4D`. The
    joining device shows `accountRequestCheck(request:)` of the request it sent (`WaitingForDevice.check`). The same on
    both: `confirmPairing(_:)`, then `approve`. Different: `rejectPairing(_:)`. The library flow does this with
    `read(code:from:)`, `confirmCheck(of:)` and `checkDoesNotMatch(of:)`; pass `.camera` only for the camera reading the
    other screen. A device that joins by a short code asks its person too, as the library's address came through a home:
    while `WaitingForDevice.comparesCheck` is true nothing of that library is stored or opened there, until
    `joiningCheckMatches(_:)`; `joiningCheckDiffers(_:)` stops asking. Before a host shows a request it asks `accountRequestIsPlain(request:)` and refuses one that isn't, and it shows
    the name as `accountShownName(name:)` gives it. The check comes first on the screen, without the name.
  * **Six-digit code:** the joining device calls `beginJoinPairing()` and sends `commitment()` (with its request); the owner
    device's person starts the ceremony with `beginApproval(commitment:)` and sends back its `nonce`; the joining device's
    `receiveNonce(na:)` gives the reveal; `approvalCode(pairing:e:nb:)` gives the owner's digits; both screens show the same
    six digits, the person confirms (`pairing.confirm()`; in JavaScript and Kotlin
    `confirmPairing(pairing)`, which also keeps the ledger at once) and the owner calls `approve(_:pairing:grant:)`. Different digits:
    `rejectPairing(_:)` on both devices. `abandonApproval(_:)` ends a ceremony the person cancelled.
  * **Check (JavaScript and Kotlin):** a request that came any other way than from the owner device's camera (a home, a
    message, a link, a pasted line) goes to `relayedRequest(bytes)`. It returns the request, its pairing and its `check`,
    twelve characters in three groups. The joining device shows the same for its own request (`requestCheck(bytes)`,
    `accountRequestCheck(bytes)`); the person compares them, then `confirmPairing(pairing)` and `approve`, or `rejectPairing`.
  * **One ceremony at a time, five failures an hour.** The core keeps the owner device's ledger: while one ceremony is live
    (not confirmed, rejected or abandoned, and younger than ten minutes) another start is refused (`pairing:busy`), and every
    start counts toward five an hour until it confirms (`pairing:limit`). A ceremony starts only when the person starts it;
    traffic alone burns nothing. Each library has its own ledger. On Android it goes when the app leaves
    the library, with the device key that sealed it, and in Swift with `ColophonDevice.leave`; that is accepted, as the limit is
    there against whoever carries a request between two devices, and they can't make a device leave. The session keeps it sealed under the device key (`pairing-ledger-<library ID>.bin`, its generation in the
    `.generation` file beside it) and persists it before the nonce exists: if it cannot, no nonce is produced. A missing,
    edited or older ledger, or one under another device key (the app forgot its keys and joined this library again), opens as a
    spent budget, which is kept and clears after an hour. Every session and process over the same private container takes one lock
    (`flock` on `pairing-ledger.lock`) and reloads the ledger under it, so two instances never start a second ceremony while
    one is live. A ceremony that an app was closed in ends when that app next uses the ledger (the `.run` file names the run
    that started it); it stays counted. One that an extension started ends after its ten minutes. A Mac app that was opened
    twice on purpose counts as an app that was closed: the second one ends the first one's ceremony in the ledger, but the
    first can still finish it.
    A clock outside 1970 to 9999 starts nothing (`pairing:clock`); a forward clock mistake clears an hour after the
    clock is corrected. **Residual limit:** a host or backup that restores the whole
    private container (the ledger and its recorded generation together) restores the budget; the device key in the Keychain
    is not a counter, so this cannot be detected.
* **Adding a device by pairing and seed transfer** (a second controller): `addController(_:label:roles:)` names the new
  key; both screens run the ceremony (`AccountPairing`, six digits); the existing device calls `transferSeed(pairing:)`; the new
  device calls `acceptSeedTransfer(key:pairing:sealed:label:)`, which opens a controller engine from the seed and builds its own
  slot, so it unlocks alone afterwards.
* **Appointing homes later, with a new key** (`appointHomes(_:adding:)`): an account created with `createWithoutHome`
  (its one key the device's owner key) gets its homes, and optionally a second key such as a passkey, in **one** change of
  law: `try await session.appointHomes([home], adding: (key: passkey, label: "Passkey", roles: [.approve, .control]))`.
  For each home not yet current it calls `HomeConfiguration.request(account)` and requires exactly `{"serves":["home"]}` as its
  terms, as at account creation, before signing. The owner signs, and the added key signs its own possession proof (one
  assertion for a passkey). Where the library's law makes no change wait, it takes effect at once: the added key builds its
  own slot (a PRF slot for a passkey), so it unlocks alone, and the running session starts its exchange and sync loop with
  the homes (no relaunch; pass the same homes in `SessionConfiguration.homes` from the next launch). The answer is
  `HomesAppointment.done`.
  * **Where the law makes changes wait** the call answers `.pending(changes:)` with the sorted IDs of this owner's waiting
    changes that carry what was asked (`notices.waiting` says until when). A device key gets its slot by itself
    after a sync once the change is due. For a passkey, and after a relaunch, call it again with the same arguments: nothing
    asks a person in the background.
  * **Idempotent, and bound to what was asked.** What is done is read from the account, never from local memory: a call
    after a crash between any two steps, or after `.pending`, finishes the rest and never signs any part twice. A home is
    done when a current home, or one a waiting change of this owner lets in, names its configured endpoint, whatever member
    the home answers with later; its `request` is called only while none does, and a request that names another account or
    does not name the configured endpoint is refused before anything is signed. The key is done when the library, or a
    waiting change of this owner, has it: the same key with another label or standing (`WaitingChange.addsOwners`) is refused,
    not skipped. The slot is
    done when a slot has exactly the new key as its holder (a combined slot does not count). `insecureHome` for a home that
    is not `https`; `invalidCommand` for a home that is not current and has no `request`, for a request bound elsewhere, and
    for a key already present with another label or standing.
  * The Kotlin session has the same call, taking an `AdditionalController`
    (`appointHomes(homes, AdditionalController(passkey, "Passkey", listOf(APPROVE, CONTROL)))`) and answering
    `HomesAppointment.Done` or `HomesAppointment.Pending(changes)`.
* **Every other change of keys, homes and access** is one signed change of law too: `performAct(_:arguments:)` takes an act of
  the library's law and its arguments, such as `performAct("home.remove", arguments:)` with `{"home": id}`.
  * **A change that waited** is put in force by the device that signed it, with everything it leaves owed (new epochs, the
    keys of whoever may now read, a new vault after a removed key), in one save. One that needs a person to confirm a
    passkey stays in `notices.waiting` until `enactChange(_:keeping:)` is called with the library's other passkeys. One that
    gives what this device's key can't open stays there too, for a device whose key can (at once, such a change is refused).
  * **A device key that may change the library** has its own slot from the save that brings it in. A passkey's is made with
    the person there, by `appointHomes`.
  * **Every change that waited** takes in what every home holds before it takes effect, whatever it does: someone let in
    meanwhile, or whose access changed by itself, may have written what it would take back. While a home can't be heard it
    waits. If it would take back what someone wrote, or access given to someone since, it stays waiting: call it off (`cancelChanges(only:)`) and make it again to keep that, or
    `enactChange(_:asSigned: true)` to leave it out, so nobody can hold off their own removal by writing. That is also the
    way when a home is gone for good. `endsWriting` says when a change is likely to end someone's writing.
  * **What the core refuses** while it plans an act or puts a change in force was never signed. The call throws
    `invalidCommand` with the core's own words and the session stays as it was. `enactChange` throws
    `SessionError.wouldTakeBack` (Kotlin: `SessionError.WouldTakeBack`) when only `asSigned` would do it.
  * **For a screen**, the library flow lists the same changes with all each does (`waitingChanges`, in words by
    `LibraryFlowWords.waitingChange`), and has `finishChange(_:)` for the one the person read and `stopChanges(_:)` for all of them, as they were shown.
    After the notice `waitingChanged` a screen offers `stopAllChanges()` too, asked with `LibraryFlowWords.StopAllChanges`. The notice
    `changesStopped` says what a stop left open: something the person read had taken effect or was called off before, the home doesn't have the
    stop yet, or something else waits by now (offer `stopAllChanges()` then too). `stopsBringIn` says that a stop also ends this device's own
    permission to bring items in, which `waitingChanges` leaves out: pass it to `StopChange.message(bringIn:)`.
  * **A removal never waits for new keys.** When the key that signs it may not give the parts the member read a new epoch,
    the removal takes effect all the same: homes stop serving the member at once, and what is written next stays under the old
    epoch until an owner that may make one next changes the library, or syncs it from the command line. Refusing would leave
    the member in.

## Refresh and the exchange with each home

`refresh()` lists the medium and gives the engine the listing with versions (`advance`, `refresh`, `record_due`). The folder
watcher, foreground entry and `flushExternalChanges()` call it.

`syncNow()` is one exchange per home (passes are never concurrent: callers queue). The loop is the engine's: `exchange_next`
returns a request, a "needs a call", waiting or done; the session performs the request through the home's `HomeTransport`
(`URLSessionHomeTransport` by default: no cookies, no cache, redirects refused so the engine reports them), answers it, and
writes the stores of the report before the next step. For a "needs a call" the engine has already built the request: the
session asks it for the call (`exchange_begin_call`: audience the home's base, purpose by the method, `args` the method, the
path relative to the base and the body digest), signs it with the member key, and the core judges it with the home's own rule
before returning it (a call the core refuses is `HomeProblem.callRefused`, and nothing is sent). A pass starts with the public
head (at `headQuorum` above 1 also the other homes' heads, each sent to the home its URL names). A device that holds a copy of
the history from before its approval learns the approval through the home even under `policy.history: members`: its call is
judged at what it holds, and the home decides. A brand-new device with nothing can fetch only the head under `members` (it
cannot name an `asOf`): it needs the history from the shared folder or another source. `More` and every other fault are the engine's: faults are published as `homeFaults`.
A connection failure aborts that pass (`exchange_abort`). Ordinary multi-home sync tries the other homes.
An unreachable peer can still prevent a required quorum. Records verified during a partial sync remain
available, but `syncNow()` returns false and `lastSynced` stays unchanged. In Swift the same holds for a home that
answers `5xx` or what can't be read. A refusal (`4xx`, `507`) leaves `lastSynced` too, and `syncNow()` returns true when
what the home has was read, false when the home refused that as well. So neither true nor `syncState` at `.idle` means synced:
`lastSynced` and `LibrarySyncStatus` say that. An owner collecting the final
edits before changing access needs every home. The loop backs off after failure with a capped, randomized delay. In Swift, while the app is open,
it asks again after a refusal too, slowly: after 30 to 60 s, then twice as long each time, at most every 15 to 30 min, also when the
refusal can't pass by itself (`404`, a change the home can't read yet). A device that waits to be let in, and anything else an exchange
left open, is tried in the same way; what was only too much to read at once goes on after 8 to 15 s. A sync that every home took, or
starting the loop again, begins again at the shortest wait. A home that sends `Retry-After` isn't asked before that. Kotlin waits for
its regular poll after a refusal that it counts as read. A local change or
`requestSync()` cuts the wait short. Passes repeat until one moves nothing (at most four).

`record_due` runs on every refresh and whenever the next waiting change comes due. A device whose owner key signed a waiting change
puts it in force itself once it is due. The background loop polls every `recoveryDelay / 6` (at least a minute apart) and every
15 s while a change waits (spec §17.5).

## Writes, reads, blobs

`perform(_:observed:)` refreshes and requires `observed == revision`, then prepares, signs and finishes the action, **writes the stores all
or none**, and publishes the new state. `.saved(operationID:)` means durable in this device's medium; homes receive it on the next
exchange. If the disk refuses the stores, the engine is ahead of the disk: it is discarded and reopened from what is really
stored, and the error is thrown: the change is not stored. A change whose own record the disk took is saved, also when the disk
failed later or another program's file is at a path beside it. A change from the ingress inbox or the outbox is noted in the
private container before it is stored, with a hash of its bytes, so after a stop the next drain finds it in the folder and
doesn't write it again, and never takes another program's file at its path for it.
Reads are `query(namespace:name:arguments:)` and the typed stores of the domain kits.

**A claimed date.** `perform(_:observed:claimed:)` takes an optional `claimed: Date` (Kotlin: `perform(command, observed,
claimedMs)`, milliseconds since the Unix epoch; core and bindings: `begin_write_claimed`). When given, the operation's signed
`created` is that date instead of now, so an app importing old data (a person's podcast notes from another app) keeps each
item's original date: rows that show an operation's date, such as a note's `created` or an episode's `updated` and
`stateUpdated`, show the claimed one on every device. Nothing else changes: the clock, the cited authority, the budget and
every check use the real time, and fold order stays `(clock, author, id)` (spec §11.4), so an imported note still sorts after
what was written before it. A claimed date later than now is `SessionError.invalidCommand`, and a member whose grant has expired
cannot write by claiming an earlier date. Any earlier date is allowed. `created` was always the signer's claim (spec §11.2), so
readers need nothing new.

The blob API includes `putBlob`, `blobAvailability`, `blobData`, `blobFile`, `blobStream`, `prefetchBlob`,
`downloadRequiredBlobs` and `setBlobReference`. Chunks are written before the manifest is published; a required blob arrives with
the exchange, an optional one on `prefetchBlob`. When a file is published already and some of its chunks are not on this
device, `putBlob` stores those before it adds the reference, and once more afterwards if freeing space took some
meanwhile.

`collectBlobGarbage()` frees the space of files nothing in the library uses any more, and returns the chunks and bytes it
deleted. Nothing calls it by itself. It syncs with every home and asks each which of the unused chunks it holds; then, under
the store's exclusive lock (`RecordMedium.removeBlobs`), it lists the store, asks the core which of them may go and deletes
exactly those ([the rules](bindings-05.md#freeing-the-space-of-unused-files)). It repeats that until nothing more goes. A
chunk that one of the homes lacks stays, a home that can't be reached frees nothing, and a file used again is downloaded again. A deletion
cut short leaves a library that opens; the next call finishes it. In an iCloud folder the chunks leave every device that
shares the folder. The homes must run this version's relay: an earlier one answers that it holds a chunk from its index
alone, also when the file is lost. A medium of your own that doesn't implement `removeBlobs` can't free space.

No file work runs on the main actor or inside the session's gate. `putBlob(contentsOf:)` reads the file twice, 64 KiB at a
time, on a background executor (once to address it, once to encrypt and store each chunk); only `begin_blob` and the final
publish take the gate. `blobFile` is `@concurrent`: it pulls verified chunks one at a time (`blobStream` reads the next chunk
only when asked, so a slow consumer never makes it buffer) and writes them to a private file that is moved into place after
the digest checks. Both take an optional `progress` callback (`BlobProgress`: stage, bytes done, total), called off the main
actor. Request scans arrive as bytes from the host's camera; nothing reads a request file. The session's worker runs on its own
serial queue, so the medium's synchronous record I/O never occupies the main actor or a cooperative-pool thread. The test
`MainActorTests` moves a 200 MiB blob in and out with a 5 ms main-actor timer running (worst lateness about 6 ms, footprint
growth about 35 MiB), and the blob executor stops on `dispatchPrecondition` if it is ever called on the main thread.

## Services and calls: provisioning a test rig by grant

A session may ask for **services** (spec §10.1) beside or instead of namespaces: `services: [ServiceTerms(audience:
purposes:)]` in `SessionConfiguration`. Its member request then carries them (`records` too when `namespaces` is not
empty; a rig that only signs calls passes `namespaces: []`).

In `LibraryFlow`, `read(code:from:)` lists them as `DeviceAsking.services`, and `allow(_:)` gives only the ones the screen puts in
`allowedServices`: those it showed the person, with the purposes it showed. It starts empty, so a screen that shows no services
gives none. Naming one the request doesn't hold is refused. `LibraryFlowWords.letIn(_:)` says which services the request gets and
which it doesn't, so set `allowedServices` before asking for those words. A notice says when a request got less than it asked for
(`letInWithLess`), or nothing because it asks only for services and none was allowed (`noServiceAllowed`). Allow never gives
sessions of the asker's own (`terms.depth`), importing or serving the library; `DeviceAsking.asksForMore` says when a request asks
for one of those. The services a device, app or agent holds are listed on its row (`LibraryDevice.services`, `LibraryAccess.services`).

`ColophonSession.approve(_:pairing:grant:)` omits services. A custom approver can grant
them with `approve(_:pairing:services:grant:)` and a `ServiceGrant`: `services` (each an audience the request names, with
purposes it asks), `sessions: false` (the services without sessions of the member's own), `expires`, and `conditionsJSON`
(a JSON array of §10.4 predicates). Only services it names are given. Records come as asked when it names no service; once
it names one, only when the `RecordGrantOptions` name `namespaces` or an `access`.
A grant wider than the request is `SessionError.invalidCommand`, and the pairing is not spent. The `RecordGrantOptions`
given with it are checked against the request as signed first: an expiry later than a requested one, a write budget
larger than a requested one, or a namespace it doesn't ask for is refused the same way (the core does not compare these with the request: the approver
sets them).

`signCall(audience:purpose:argsJSON:)` returns a call (§12.2) signed by this device's member key, base64url, for
`Authorization: Colophon <call>`. The signer's own check runs first: a service the session did not ask for is
`refused:outOfScope` before the key is asked, and the core then judges the signed call by §12.3 over the history the
device holds (the grant's services, expiry and conditions, a revocation it holds) and returns it only when that is
`ok`; a refused call never leaves the device. Sign one per request: a home refuses a replay.

`provisionRequest(door:audience:slot:base:account:transport:)` provisions a slot at a reference home whose gate is
`"grant"` (relay/README.md, "Provisioning by a grant"): it signs a fresh call with purpose `home.provision` and args
exactly the body `{"account","base","slot"}`, POSTs the body with `Content-Type: application/json`, its
`Content-Length` and the call, and returns the home's signed member request. A refusal is a `ProvisionRefusal` with
the door's `status` and `code` (403 is final). It plugs into `HomeConfiguration.request`:

```swift
let app = HomeConfiguration(endpoint: URL(string: base + "/")!, request: { account in
    try await rig.provisionRequest(door: door, audience: audience, slot: slot, base: base, account: account)
})
```

The slot condition holds where there is no slot: a grant's `conditions` bind **every** call its member signs (spec
§12.3 step 7), its reads of the operator account's history at the home too, whose args name no slot, and a missing path
makes `prefix` false (§10.4). A bare `{"prefix":["args.slot","ci-"]}` would leave the rig unable to sync the operator
account from the home. Write it as "the slot starts with `ci-`, or the call names none":
`{"any":[{"prefix":["args.slot","ci-"]},{"not":{"prefix":["args.slot",""]}}]}`.

Revoking the rig's member in the operator account (uploaded to the home) stops it: its next call is `403
refused:revoked` at the door, or refused by its own check once it has synced the revocation. Proven in
`ProvisionGrantTests` against the real relay.

## What a person must see (spec §17.5, §18)

`session.notices` (`SessionNotices`):

* `waiting`: each change of law waiting out the library's delay (`WaitingChange`): the key that signed it, when it is due, whom
  it lets in or removes, the library's own keys it adds or removes, and whether it changes the homes. `cancelChanges(only:)`
  calls off every waiting change once the person read them all (`only`, their IDs), and `mayCancelWaiting` says whether this device holds a key
  that may. When another one waits by then, or none does, it throws `SessionError.waitingChanged`, calls nothing off, and `waiting` has what
  waits now. It returns `StoppedChanges`: those of `only` that no longer waited (`gone`: each took effect, or someone called it off), whether the
  homes have the stop (`isAtHome`; until then what waited can still take effect), and whether something else waits by now (`moreWaits`). After `waitingChanged` offer
  `cancelAllChanges()` (Kotlin and JavaScript have only this one, as `cancelChanges()`) too, which calls off whatever waits, read or not, so that nobody who keeps making changes can hold off a stop. The entry
  that calls changes off names none of them, but it goes on from the changes this device has. When another device recorded one that this one hasn't received yet,
  the homes refuse the stop (`changeRefused("fork")`) and nothing is called off; `cancelAllChanges()` then syncs and signs again, a few times. Where no home answers, one of the two comes second
  later, and the device that made it says so (`cameSecond`). `enactChange(_:)` puts one in
  force once it is due (`recorded`: before a home recorded it, `dueMs` is only the earliest it can be); the device that signed it does so by itself. A change is not shown here in the app whose own
  bring-in it allows; that one is called off with the rest (`stopsBringIn`). The control of a notice card carries the IDs its card was made with
  (`GateAction.cancelChanges([String])`), and `LibrarySessionSource` has both calls.
* `pending`: transitions of a library from before changes of law, still waiting, with their signers, veto deadline and
  `vetoable`. `veto(_:)` signs a veto, stores it and submits it to every home, retrying until each has receipted it or 300 s
  have passed.
* `unseenActivations`: every activation since this host last showed the history that no key on this device signed, with when
  each home receipted it. `acknowledgeActivation(seq:)` records that the person saw that one activation (kept in the private journal); it never dismisses a waiting change, which stays until it is cancelled or takes effect.
* `cameSecond`: changes of the library made on this device that did not happen, because another device changed the library first or
  (`LostChange.tooLate`) because the home that decides got them more than five minutes after they were made. With who they would have
  ended and is in still, and what waits here for that. The person makes the change again, or answers with `answerCameSecond`.
* `noHome`: the warning of guide §5. `NoticeWords` holds the words the specification asks for.
* `duties.removals` (§17.5 removal follow-up): when a controller's removal activates, what it admitted since the change's
  anchor and the removal did not remove (members whose grant it signed, `approve`/`sign` keys it added by immediate entries),
  from the core's `removal_follow_up`. `removeFollowUp(seq:)` revokes and removes them in one action (signed by the owner);
  `keepFollowUp(seq:)` keeps them. Either is remembered in the private journal and the card goes.
* The session rebuilds `notices` after every sync, so each waiting change is shown with its due time on every sync (spec §17.5
  "Showing on sync"). 0.5 defines no notice delivery.

`ColophonHosts.Library` also tells of `waiting` and `pending` by a local notification, on the device itself. When a sync has
read all the history one of the homes shows and the app is not in front, each change is told of once, unless this app's own session signed it. A change signed
elsewhere with a key this device also holds, such as a synced passkey, is told of. What the app's coming to the front held back is tried again when it leaves it, or at the next sync. The text names no device or key, since it
can show on a locked screen. For this an app asks for the permission for notifications itself and calls
`Library.backgroundRefresh()` from a `BGAppRefreshTask`. iOS decides when that runs, so nothing here promises that the person
hears of a change before it takes effect. Two apps on one device share nothing about this: each tells of the same change once.

### Devices that can't follow

A newer app can write a change to the library that an older one can't read. The engine knows what its home has noted of who
follows the library, and gives an app these (the same names in Swift and Kotlin, and in
JavaScript with underscores (`left_behind_json`), on `AccountEngine` and its action):

* `setApp(app, version)`: call it once after the engine opens, so the home can name this app to the library's other devices.
* `keepUnsentOf(earlier)`: call it once after the engine opens, with the member IDs this device had before, or an empty list. An engine
  opened as a key of the library hands in every record a home lacks, but not what those keys left unsent: the person picks from it
  (`beginUnsent`). Without the call, which nothing reports, it sends no
  such record of anyone who is out, and what someone who is out left in a shared folder stays there. Leave the call out where an earlier
  key may be missing from the list: Swift and Kotlin do where an app holds records with no note of
  their key, and the history in them doesn't name the key the device has now.
* `leftBehindJson(action)`: whom an action would leave behind. Ask it before finishing anything a person started, and show the
  names. One whose `follows` is true (`stillFollows` in Swift and Kotlin) gets everything else and only won't show what this change
  writes: say that, and never that it stops. When the person goes ahead, call the action's `leaveBehind()` and finish. Without it the engine refuses with
  `unavailable` and `leavesBehind: …` for whoever was here in the last 30 days. Someone silent for longer is in the list but
  doesn't cause the refusal, so the refusal is no substitute for asking.
* A change that only takes access away (someone's or something's access ends or gets less, a key goes, new keys after that) is
  held up by no device or app. Its list names only homes that can't read it (`home` is true, `isHome` in Swift and Kotlin):
  such a home takes neither this change nor a later one until it is updated, and may still answer whoever lost access. Say that,
  and let the person go ahead as above. New keys the engine makes by itself (`beginUpkeep`) name nobody. A change that does anything
  else beside, or leaves a decision to fewer people (one of two owners who decide together goes), waits like any other.
* Anything else an app writes by itself is left out when somebody would be left behind, and so is a waiting change that came due: it stays
  in `notices.waiting` for `enactChange`, and the next sync looks again. Never call `leaveBehind()` for it.
* `homesBehind(action)`: every home that can't read what an action writes. Finishing is refused with `unavailable` and
  `homeNeedsUpdate: …` while there is one, and nobody's choice passes that. It is empty for a change that only takes access away.
  An owner engine has asked no home, so ask the device's own engine too, and match its homes by `id` with those the owner
  engine still has as `home`: that one may have let a home go already. Say that this home needs an update first, name it, and write nothing.
* `libraryNeeds()`: the number a home about to hold the library, or a device about to be let in, has to read.
* `readersJson()`: each device, key and app a home has noted, with its version, its last call and how it stands. `current` has read
  everything. These rows are what each app said of itself, unsigned, as its home passes them on: good for asking a person, never
  proof of what an app reads and never a reason to give or take access. A time ahead of this device's clock counts as not known. `away` has not been here since the last change, which is no problem: say when it was last seen and don't warn.
  `stuck` keeps calling and gets no further, and `needsUpdate` met a change its version can't read.
* `cannotFollowSince()`: since when this app itself is too old for the library's newest changes: its home hands over an entry
  that keys of the library signed and this version can't read, or lists an app that reads more and got further. Say so after an
  hour (the reason `cannotFollow`): everything on the device still works, and a newer version helps. A home that can't be
  reached, or that hands over nothing or something broken, never sets it, however long that lasts.
* `mayPack()`: whether every member, device or agent, reads the packed storage format by lists its homes gave in the last 24
  hours. False while a current member is on no list. A call counts only from when its member was let in, which compares the
  home's clock with that of the device that let it in: where the home's is behind, this stays false until a call that much later. Write that format only when it is true. Packs
  a folder already holds may be merged either way. The Swift session doesn't write packs yet, whatever this says.

The reason `appAccessEnded` is for an app that may no longer use its own part of a library that is still open on the device:
someone took its access away, or it ran out. A device that holds a key can give it back.

Before a library is made at a home, or a home is added to one, ask it with a plain `GET` of `head` under the library's address there,
without credentials. A home says what it reads in the `Colophon-Reads` header of every answer, 404 included; `accountReadsOf` gives
the number, and a missing header is 0. A new library needs `accountReadsOf(accountReadsHeader(app, version))`, one that exists
`libraryNeeds()`. A home that reads less needs an update first, and nothing is made, asked or signed there. One that doesn't
answer is treated as any home that can't be reached. The JavaScript session asks each home it was given a `request` for.

An app that asks to be let in through a home sends `accountReadsHeader(app, version)` as `Colophon-Reads` with its request, and the
home gives the number back beside it (`reads`). Where `libraryNeeds()` is above 0 and the app reads less, tell the owner before they
approve that it won't open this library until it is updated. Where nothing is known, ask them to make sure that it is up to date.
A signed read of the history before the session opens carries it too, or the home would list the app as one that never said.
A browser sends the header only to a home that sent it first: an older home doesn't allow it, and the browser would refuse the request.

In JavaScript the session does the asking: a change throws `LeavesBehindError` with `who`, and the same call with
`{ leaveBehind: error.who }` goes ahead; `HomeNeedsUpdateError` names the `home`.

In Swift and JavaScript, `perform` and `resolve` can throw this too, before anything changes:

* The first write or answer about which apps open a library marks this device as its owner's, and with no home that is an entry
  older versions can't read.
* The first yes to a suggestion of several records (`colophon.suggest`) in a section. Older versions go on following the library,
  but they show it as if nobody had said yes. Only those that can open that section are named.

Show who, and call again with them as `leaveBehind`. `DeviceLibraryFlow` asks this by itself for the suggestions it lists,
and so does JavaScript's `LibraryFlow` ([js-session.md](js-session.md)).

These are a home's word, used to tell people and to ask them. They never decide who has access, and
"needs an update" is a hint: no app stops, locks, forgets or replaces a library because of one. How to add something older
builds can't read is in [older-builds.md](older-builds.md).

**Known gap: the spec §6.4 warnings before creation.** This session does not yet give the §6.4 warnings before the genesis is written: it exposes `soleDevice` after creation. The warnings stay normative for a host (a person must see them before an account is created). Until the session gives them, an app checks these conditions from the creation parameters: no home, a separate recovery unit and no home, one home, every control key on one device, exactly one recovery unit and warns before it calls create. Spec §21.1 lists this among what 0.5.0 does not do.

### Pushes of waiting changes

This is the Apple side. For browsers see [js-session.md](js-session.md), for Android [android-device.md](android-device.md#pushes).

A home with an Apple push key tells a device through Apple's push service that a change waits, also while the app isn't
running ([colophon-0.6-stream.md §6](colophon-0.6-stream.md#6-notices-and-routes)). It is opt-in for an app:

1. The app has the Push Notifications capability (the `aps-environment` entitlement), and the home's settings hold a push key and
   list the app's bundle ID.
2. The app asks for the permission for notifications itself, and calls `registerForRemoteNotifications()` **at every launch**.
3. It hands over the token of that launch, from its delegate:

```swift
func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
    library.registerForPush(token: token)
}
```

`Library.registerForPush(token:)` returns at once and works before the library is open. The session asks each home's base, with
no call, which apps it can push to. Only a home that names this bundle ID gets a signed request with the address, and addresses
this app registered at earlier launches are then deleted there. The token is kept in memory only: an app never stores it, and
hands over none from an earlier launch. A home that can't be asked is asked again after the next sync; one that refuses twice, or doesn't name the app,
is left alone until the next launch. `duties.routes` shows a home that holds the address as `registered`. The
address names Apple's development or production service, as the app's provisioning profile says.

`Library.turnOffPush()` deletes this app's addresses at every home, and returns false when a home couldn't be asked. Call
`unregisterForRemoteNotifications()` too: Apple then refuses the old token, and the home drops it. After that, don't register at
the next launch until the person turns the pushes on again. Leaving the library also deletes the address, but waits at most 5
seconds for the homes. The device's own key does all this, so other apps of the same publisher on the device keep theirs.

A home pushes to every device registered there, also to the one that made the change: a change signed with the person's key
is what they should hear of, wherever it was signed.

A push is only a hint, and may never come. The app reads the change itself when it syncs, and a notification it shows by itself stays needed.
Its request identifier must be the change's digest alone (`notices.pending[].digest`, `notices.waiting[].id`), which is what the
home gives Apple as the collapse identifier: then one replaces the other.

An app with its own `HomeTransport` implements `delete(url:headers:)` as well, or it can register but not turn pushes off.

## Lock

`lock()` overwrites the engine's keys and opened plaintext, drops it, and publishes `locked`; call it when the app enters the
background. `unlock()` opens it again (silent for a Secure Enclave member key); Your app can call it when its scene becomes active. `restore()` and `refresh()` leave a locked session locked.

## Errors

Every engine error is a `ColophonError` with `code`, `detail` and, for `refused`/`denied`, `reason`. Key failures are
`KeyProviderError` (cancelled, presence, unsupported, missing, hardware) and `KeyCustodyError`. A refused write leaves nothing
on disk.

## Secrets

Every secret the Swift side handles lives in a `SecretBytes`: memory the SDK allocates, writes once and overwrites with
zeros when the last reference goes. PRF outputs, ECDH results, epoch shares, the device-held sealed-state key, action entropy
and (debug and simulator builds only) software private scalars are taken into one at the moment the platform hands them over,
inside the platform's own `withUnsafeBytes` (CryptoKit's `SharedSecret`, the PRF `SymmetricKey`, the Keychain's `CFData`), and
reach an export only through `withUnsafeData`, which lends a `Data` over that memory for the one call (no Swift copy). The key
providers return `SecretBytes` (`AsyncKeyProvider.sharedSecret(peer:)`, `prf(salt:)`, `KeyAssertion.prf`).

What the SDK cannot reach, exactly: the copies a platform API keeps before it hands the value over (AuthenticationServices'
credential object, CryptoKit's own key and secret storage, which CryptoKit zeroes on release, the `CFData` a Keychain read
returns and the Keychain's own buffers), registers and stack slots during the copy-in, swapped pages, and the UniFFI lowering
copy (the Rust side overwrites that one through the zero-on-free allocator, which the XCFramework has on).
`PrfAnswer`, `UnlockSecret`, `EpochAnswer`, `SecretBytes` and the `Host…` answers print as redacted. No secret is in an error,
a `description` or a `Codable` output.

`KeychainKeys` is a Secure Enclave identity in production. Its software backend exists only in debug and simulator builds
(`#if DEBUG || targetEnvironment(simulator)`), keeps the scalars in a fixed binary layout (never JSON) and decodes them per
operation (nothing cached).

## Proven against the real relay

`RelayJourneyTests` (in `swift/Tests/ColophonSessionTests`) start the real relay (`bun relay/server.js --test-clock` with a
temporary data directory, on loopback, the home module in WebAssembly) as one home, and as two homes at `headQuorum` 2, and run
two devices of one person through it under `policy.history: members` and `public`: creation with the home, a second device
approved and syncing, writes and reads through `ColophonSavedKit` with a required and an optional blob, a third device
approved then revoked and refused, and a waiting change shown on the other device and cancelled. The relay requires a call for
everything §13.4 and §14 say needs one. `scripts/test-swift.sh` builds the home module first; without Bun or the module these
tests fail. `SimHome` remains only for unit tests that need a home the test controls (offline, over its bound, not `https`,
route registration). The same journey through the Rust exports is
`crates/colophon-ffi/tests/v05_relay_journey.rs`.
