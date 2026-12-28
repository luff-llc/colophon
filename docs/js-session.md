# The JavaScript session on Colophon 0.5

`ColophonSession` (from `@colophon/core` or `@colophon/core/session`, source in `js/src/session/`) is the one object a web app holds over a
Colophon 0.5 account. It gives a web app what [the Apple session](session.md) and [the Kotlin session](android.md) give
native apps, with the same names where JavaScript allows, over the `web05` wasm-bindgen exports
([bindings-05.md](bindings-05.md)). It also runs under Bun and Node (tools, agents, tests).

What the session decides: nothing about the account. Every verdict (phase, access, notices, deadlines, who may veto) is
the engine's; the session only chooses what to show and what to call next.

## The pieces

| File | What it is |
| --- | --- |
| `wasm.ts` | Loads the module once (`init`). `plain()` copies a record the glue returned into plain values (camelCase, `bigint` for `u64`/`i64`) and frees the wasm object; every call builds fresh records, because a record passed to a call is consumed by it. |
| `medium.ts`, `indexeddb.ts`, `node.ts` | `RecordMedium`: the record store the engine reads. `IndexedDBMedium` (browser), `FileMedium` (Node and Bun, `@colophon/core/session/node`), `MemoryMedium` (tests, with fault injection). |
| `library.ts`, `outbox.ts` | `Library`: the page's one library. `ready()` opens it once for every caller; `write` keeps a change on this device at once (before the library is open, offline, or while another tab applies), sealed in the private store, and says what became of it. `outbox.waiting()` lists what is not at a home yet, and why. |
| `scheduler.ts` | `LibraryScheduler`: background work runs for what the page is told (shown, hidden, focused, back online, another tab wrote), within a budget of engine time. A hidden page keeps no repeating timer. |
| `reasons.ts` | `reasonFor`, `reasonInfo`, `reasonWords`: why something failed or waits, decided and worded by the core. |
| `journey.ts`, `decisions.ts` | `LibraryJourney`: bringing another library's records into this one, resumable from what the kept library records, and taking them out again. This page's member of the kept library must be a device. |
| `private.ts` | `PrivateStore` (the session journal, the outbox and the sealed saved state), `DeviceSecretStore` (the 32-byte key that seals saved state). |
| `keys.ts`, `passkey.ts` | `AsyncKeyProvider`, `KeyCustody` (answers the engine's signing steps, PRF requests, unlock inputs and epoch agreements), `WebCryptoKeyProvider`, `PasskeyProvider`. |
| `secrets.ts` | `SecretBytes`: secret memory the SDK owns and zeroes. |
| `transport.ts` | `HomeTransport`, `FetchHomeTransport`, `HomeLimits`. |
| `engine.ts`, `worker.ts`, `session.ts` | One `AccountEngine` with its lifecycle; the worker that runs every operation; the facade that publishes state. |
| `blobs.ts` | `putBlob`, `blobAvailability`, `blobData`, `prefetchBlob`, `downloadRequiredBlobs`, `setBlobReference`. |
| `library-catalog.ts`, `library-defaults.ts` | `LibraryCatalog` (the shared kinds) and `session.ensureCatalog()`, which declares what a library lacks and gives this device write access to the parts the session lists (or to all of a catalog the app passes), only with an owner key that signs without asking. A session that lists a catalog namespace does so by itself when it opens. `defaultApp`, `isDefault`, `openLink`: which app opens a kind of data. |
| `sharing.ts` | `recordRef`, `recordLink`, `marks` (highlights and notes from every reading namespace in one shape), `connectionCommand` and `connections`. |
| `books.ts`, `books-lookup.ts`, `books-import.ts` | `setBookPlace`, `changedBooks` (what a sync reads again, from the heads in one list), `lookupBook`, `pickEdition`, `fillBookCovers`, `previewBooksImport` and `addImportedBooks`. The core builds and ranks a lookup and decides every write; the page fetches and signs. |
| `gate.ts` | `gateContent` (what a library screen shows for each phase), `GateActionWords` (each action's button), `attachPageLifecycle` (lock when the page is hidden). A screen's `message` is always the SDK's words; the engine's own text is only in `detail`. |
| `address.ts` | `parseAddress`, `parseHome`, `libraryAddress`: a library address (`<library ID> <home>`) by the same rule as Swift and the CLI; a home given as its origin is `<origin>/v1/libraries/<library ID>`. |
| `locate.ts` | `findHostedLibrary` and `locateLibrary`: where a hosted library lives, by the purchase that pays for it or by its ID, as the app's service answers it. A place to look and nothing more. |
| `web-library.ts` | `mountWebLibrary`: the one set of web screens for a browser joining an existing library (address, request with where to approve it, when it was asked and when it ends, waiting, Not let in and an ended request with Ask Again and Check, every gate state with its buttons, a test library's end, the Library section with devices and access read-only and Leave). The app gives its name, records, a `renderer` that draws the views (Typecase Web's `libraryRenderer`), an optional QR renderer and its content; `WebLibraryHandle.page()` is the Library section for its settings. |
| `web-push.ts`, `../service-worker/` | `session.turnOnPush`, `keepPush`, `turnOffPush`: notifications of a change that waits, through the browser's push service. `showPushNotices` is the app's service worker's part, with no WebAssembly. |
| `home-inbox.ts` | `listRequests`, `declineRequest`: a home's inbox for a device of the library. `postRequest`, `requestStatus`: the same from the asking side (Swift's `HomeInbox`): post this browser's signed request, read waiting or declined with the date. `HomeInboxError` is the home's answer; no answer is a `HomeTransportError`. |
| `short-code.ts` | `ShortCode` and `MeetingPlace`: a short code in place of a scan. The home sees a hash of the code, and the code lets nobody in. |
| `join-wait.ts` | `JoinWait`: the wait behind those screens. The code stays on the screen through every check; the line under it says when the home last answered (`checkedMs`) and, offline, that the browser keeps asking. Each check asks whether this browser was let in, then the inbox. It ends at a decline or when the request ends (seven days). A home with no inbox (404, 405) or that takes no app's request (`notADevice`) can't tell a browser it was turned down, and the screen says so; no answer is never read as that. The page's scheduler runs the checks: every 5 seconds for 3 minutes, every 15 until 15 minutes, then once a minute, and none while the page is hidden. |
| `library-flow.ts`, `let-in.ts`, `join-requests.ts`, `library-keys.ts`, `library-devices.ts`, `library-access.ts`, `library-passkeys.ts`, `library-suggestions.ts`, `book-suggestion.ts`, `library-words.ts` | `LibraryFlow`: what a person does with the open library, without a page (Swift's `DeviceLibraryFlow`). `flow.letIn` reads a request, checks it and lets it in, `flow.requests` lists who waits at the home, `flow.keys` has the library's keys and the changes that wait, `flow.devices` the devices in it, `flow.access` what apps and agents may do, `flow.passkeys` adds a passkey, and `flow.suggestions` what apps and agents suggested; `LibraryFlowWords` has the sentences. |

## Configuration

```ts
import { init, ColophonSession, IndexedDBMedium, IndexedDBPrivateStore, WebCryptoKeyStore, WebCryptoKeyProvider,
         WebCryptoDeviceSecrets, PasskeyProvider, attachPageLifecycle } from '@colophon/core';

await init(wasmUrl);                                             // once; a bundled app passes the module's URL
const session = new ColophonSession({
  memberLabel: 'Taupe', namespaces: ['listening.podcasts'],
  medium: await IndexedDBMedium.open('library'),
  privateStore: new IndexedDBPrivateStore('library-private'),
  keys: await WebCryptoKeyProvider.openOrCreate('member', new WebCryptoKeyStore()),   // this device's member key
  ownerController: passkey,                                      // the person's passkey: approve, veto, add a device
  deviceSecrets: new WebCryptoDeviceSecrets(),
  homes: [{ endpoint: 'https://home.example/v1/libraries/acct/' }],
});
attachPageLifecycle(session);
await session.restore();
session.subscribe(state => render(state));
```

* `keys` is the content member: it signs records and opens the member's epoch shares (a silent ECDH). `ownerController`
  is optional. Owner operations such as creation, approval, revocation, veto and seed transfer require it and reject
  with `SessionError` code `noOwnerController` when it is absent.
* **One home** is the supported configuration in 0.5; more than one is experimental (spec §13.1).
* **Homes (spec §18).** `create()` refuses with `noHome` unless `homes` is non-empty or `createWithoutHome` is set
  (`createWithoutHome` is the supported path for a library that syncs only through a shared folder; see the host rules in
  [session.md](session.md)), and a
  home whose endpoint is not `https` is `insecureHome`. `HomeConfiguration.request` is called with the new account's ID
  and answers with the home's signed member request; the session lets the home in by a change of law the
  owner's key signs.
* `now` is the clock the engine judges by; tests move it. `exchangeTimeMs` is the longest one exchange with one home may
  take (default 180 s).

State is `session.state`: a frozen value the session replaces on every change and never changes in place (the records
inside it are shared, so treat them as read-only). `subscribe` is told when it is replaced.

**A creation can be finished later.** The genesis is stored first and the journal marks the setup as pending; appointing
the homes and approving this device follow. If one of those fails (a home that does not answer, a cancelled prompt, a
closed tab), the phase is `failed` with `state.setupPending`, and `retry()` (or `create()`) finishes the setup from where
it stopped: a home already appointed is not appointed again. No account is left that nobody can enter.

## Storage

The engine's source callbacks are **synchronous** (bindings-05.md §3a: a `Promise` returned to the engine is a `Host`
error), so `RecordMedium.listing`, `read` and `readBlob` are synchronous and `write` is asynchronous.

* **`IndexedDBMedium`** keeps everything it stores in memory, so reads are answered at once. `write` is **one
  `readwrite` transaction with strict durability**: IndexedDB commits all of a batch or none of it, across a failure, a
  closed tab or a kill, and the in-memory copy changes only after the commit. Inside the transaction each path is
  compared with what the database really holds, so a second tab cannot make this one replace an immutable record. Other
  tabs on the same store are told through a `BroadcastChannel` and read again. **Bound:** the whole store is in memory,
  blob chunks included. That suits records and modest blobs; a store over OPFS synchronous access handles (in a worker)
  is the follow-up for large media.
* **`FileMedium`** publishes each batch through a journal in `.colophon.nosync/`: staged and synchronised files with a
  record of the batch, a rename of the staging folder to `commit-…` (the commit point), then renames into place. Before
  the commit point a failure leaves nothing; after it the next `listing`, `write` or open completes the batch. A
  committed batch is never discarded: if it cannot be completed the store is `unavailable` and the journal is kept.
  **A read never sees a batch half applied:** a reader that finds a `commit-…` folder takes the lock (waiting for a
  writer still at work) and completes the batch before it answers, or fails as `unavailable`. The lock is a file
  created exclusively that holds its holder's token; only the holder removes it, a dead holder's lock is taken over by
  a rename that is checked, and a holder asks again that it still holds the lock just before the commit point. There
  is no kernel lock here (Node and Bun have no portable one), so two processes can still overlap in the instant
  between one's check and its rename; batches are then still whole, each in its own journal folder.
* **The private store and the pairing ledger.** `IndexedDBPrivateStore` writes each value in one `readwrite`
  transaction with **strict durability**, the strongest commit IndexedDB offers: when the promise resolves the browser
  has committed it to disk. The session writes the sealed pairing ledger and its generation, and awaits both, before it
  releases a ceremony's nonce. `FilePrivateStore` (Node) syncs the file, renames it into place and syncs the directory.
  `MemoryPrivateStore` keeps nothing across a reload; a host's own `PrivateStore` gives only the durability it implements,
  and the five-an-hour bound across crashes is as durable as that. Starts are serialized by
  a Web Lock shared by every tab and worker of the origin; where the platform has no `navigator.locks` (Node, Bun) the
  lock covers one process only, so two processes over one `FilePrivateStore` are not coordinated.
* A batch is checked whole before anything is stored (`planBatch`): a bad path, a size over 40 MiB or different bytes at
  an immutable path refuses all of it. Exact duplicates are idempotent; `state/` and `heads/` are replaceable.

If the store refuses the stores of a finished action, the engine is ahead of the store: it is discarded and reopened
from what is really stored, and the error is thrown.

## Keys and secrets

* **`WebCryptoKeyProvider`**: two P-256 keys with **non-extractable** private halves. `openOrCreate` keeps the
  `CryptoKey` handles in IndexedDB (`WebCryptoKeyStore`, an atomic insert so two tabs end with one key); nothing can
  export the private key, the browser included. This is software custody in the browser profile: script on the origin
  can use the key while the page is open, and it proves nothing about a person being present. A person's controller
  should be a passkey.
* **`PasskeyProvider`**: WebAuthn ES256 with user verification, and the PRF extension for the vault slot. Every ceremony
  is a `get` restricted to the one credential. `register` asks for PRF, records `authorityOrigins` (default: this
  page's origin) and makes sure every authority origin is also in `origins`; the core parses the attestation.
  It asks for a discoverable credential (`residentKey: "required"`, `requireResidentKey: true`), so a security key
  that cannot store one is refused at creation. This is deliberate: a Colophon passkey must be one the provider lists.
  `user.id` is the UTF-8 account ID when the account exists, else 32 random bytes (spec §17.4). **A passkey that
  returns no PRF output where one is needed fails (`unsupportedHere`): there is no fallback and no stand-in secret.**
  The core takes only `https://<host>` (no port) as a web origin, so a page served from `http://localhost` cannot own
  an account with a passkey.
* **`WebCryptoDeviceSecrets`**: the key that seals saved state is never stored. IndexedDB holds one non-extractable
  HMAC key and a random salt per account; the 32 bytes are `HMAC(key, salt)`, computed when asked. `remove` deletes
  the salt.
* **`SecretBytes`** holds every secret the SDK handles (PRF outputs, ECDH results, epoch shares, the device key) and
  overwrites it on `close`. The buffer WebCrypto or WebAuthn returns is adopted, not copied. Answers are built one by
  one, and **if a later provider fails, every secret built so far is wiped before the error propagates**
  (`collectSecrets`). The secrets of a finished or refused call are wiped in a `finally`. A secret that arrives after
  its prompt was abandoned is wiped on arrival.

What the SDK cannot reach, exactly: copies the browser keeps inside WebCrypto and WebAuthn before it hands a value
over; copies the JavaScript engine makes when it moves or grows an array; the copy into the wasm heap (the Rust side
overwrites that one: the three secret records are wiped by the call that consumes them, and freed blocks by the
zero-on-free allocator); and a page that is frozen or paged out. No secret is in an error, a `toString` or a
`toJSON`.

### Headless members

Use the same local directories on every start. The records directory must already hold the account's authority
history, for example from a shared folder. On first restore, send `await session.exportRequest()` to an owner for
approval. The session becomes ready when the approved authority history reaches its records directory.

```ts
import { init, ColophonSession } from '@colophon/core/session';
import { FileDeviceSecrets, FileKeyProvider, FileMedium, FilePrivateStore } from '@colophon/core/session/node';

await init();
const session = new ColophonSession({
  memberLabel: 'Notes agent', namespaces: ['notes'],
  medium: new FileMedium('./library'),
  privateStore: new FilePrivateStore('./device/private'),
  keys: await FileKeyProvider.openOrCreate('./device/keys'),
  deviceSecrets: new FileDeviceSecrets('./device/secrets'),
});
await session.restore();
```

Keep the key and secret directories on a local POSIX filesystem under a trusted parent, outside the records
directory. Their directories use mode `0700` and files use `0600`. Both P-256 private keys are stored as PKCS#8
and imported into non-extractable WebCrypto handles on open. The on-disk keys and the per-account 32-byte
device secrets rely on filesystem permissions for protection. The core seals saved session state with the device secret.

## Transport

`FetchHomeTransport` sends with no cookies, no cache, no referrer and **no followed redirect**. Only `https` is sent;
plain `http` goes only to a literal loopback address and only with the testing option. The URL is parsed and the host
compared whole (`localhost`, an IPv4 literal in `127.0.0.0/8`, `::1`), never by prefix, and a URL with a username or
password is refused. A response is read in pieces and refused when it passes its bound (the head 64 KiB, a blob chunk
1 MiB, a record 41 MiB, anything else 32 MiB), and one deadline (60 s) covers the whole request, the body included.

A runtime that shows a 3xx answer (Bun, Node) hands it to the engine, which reports it. A browser hides it (an opaque
redirect): that is `HomeProblem.redirected`, and the pass is abandoned.

**A browser needs CORS from the home.** The reference relay answers CORS only for the origins its operator lists, in
`cors.origins` in the config file or `COLOPHON_RELAY_CORS_ORIGINS` (comma separated), each exactly `scheme://host[:port]`
and compared whole. The list is empty by default, and then no CORS header is sent; the browser tests reach the relay
through a same-origin proxy. A deployed web client needs the home itself (devices reach it directly) to answer
preflights without a call and to send, on every answer including refusals, CORS headers for its allowed origins: the
methods GET, POST and PUT, the request headers `Authorization`, `Content-Type`, `If-Match` and `If-None-Match`, and the
exposed headers `ETag`, `Retry-After` and `WWW-Authenticate`. A refusal without them reaches the page as a network
failure, and the engine never sees its code. Two answers the runtime writes before the relay sees the request, an
automatic `100 Continue` and the HTTP parser's `431` for oversized headers, carry no CORS headers.

## The exchange

`syncNow(signal?)` is one exchange per home; passes never overlap (callers queue). The loop is the engine's:
`exchange_next` returns a request, a "needs a call", waiting or done. For a `NeedCall` the session checks that the need
is for the configured home and audience, asks the engine for the call (`exchange_begin_call`), signs it with the member
key, and gives the envelope back; a call the core's own check refuses is `HomeProblem.callRefused` with its code, and
nothing is sent. A request for another home is sent only if it is that home's public head and carries no credential.
Passes repeat until one moves nothing (at most four). A home is held to 20,000 steps a pass and to `exchangeTimeMs`,
which covers the transport whatever the transport does with its signal.

Use `syncNow({ maxPasses: 1 })` to run at most one pass per home and skip the confirming pull after a busy pass.
`maxPasses` must be a positive integer, and the four-pass ceiling still applies. Pass `signal` in the options to cancel.
This form returns `{ ok, more }`. `ok` has the same meaning as the boolean from `syncNow(signal?)`. `more: true` means a
home reached the limit and a follow-up may find more work. This includes newly received changes, a feed or batch limit,
and a new record or live replacement accepted after the changes pull. The write acknowledgement confirms the upload.
Checking for changes published after the pull takes another pull. An acknowledgement that identical immutable bytes
were already present does not on its own set `more`. The result retains `more` if a later home fails or the account stops.
A successful bounded exchange publishes the changes it received and updates `lastSyncedMs` even when a follow-up may
find more. The background loop uses the default exchange behavior.

`sendOnly(records)` is one exchange that sends the homes only the records named by `WriteReceipt.operationId`, and says what
became of each at each home (`SendOnlyResult`). Other records, changes of the library, files and live values stay here
for a later `syncNow`. It is for a caller that must not send what else waits, such as an agent that shares a store. Call
`stopSync()` and stop a stream host first: the background exchange and a stream's wake send everything, and while either
runs `sendOnly` refuses.

- **All or none.** When one of the records can't go, none goes: it says `notSent` with a `code`, the others `waiting`.
- **Nothing is skipped over.** While an earlier record of this device's in the section waits here
  and isn't listed, a record says `earlier` with the operation IDs in `needs`: list those too, or leave both.
  A record that a home refuses for good, or whose file is lost, therefore shuts its section to `sendOnly` at that home for
  good: every later one names it. An ordinary exchange sends those later ones, with everything else that waits, but the
  next one written is held back again. There is no call that gives such a record up.
- **`sent` is the home's word that it took the record**, not that anyone read it. `sentWithoutEffect` is kept apart: the home
  keeps the record and the library's rules give it none. After `noAnswer` the home may have it; send it again.
- **The stop is the caller's to keep.** Restoring or joining the library again starts the background exchange, and a stream
  host sends everything at each wake. A host account of your own, not from `accountOf`, says so with `listens`, or
  `sendOnly` can't know of it. And while nothing but `sendOnly` runs, a change of the library that waits for its home is not
  recorded, and lapses five minutes after it was made: run `syncNow` when there is one.
- `names` lists records it speaks of that still wait here, such as the suggestion that an answer answers.

**However a pass ends that is not `Done`, it ends in `exchange_abort`:** a transport failure, an engine error, a bound,
the deadline, an aborted `signal`, a cancellation that arrives after the home answered and before the engine has the
answer, or the session being locked. The next pass never finds the engine waiting for an answer nobody will give; if it
ever does (`Waiting`), the pass is abandoned and run again once.

`record_due` runs on every refresh and on a 60-second schedule. The background loop polls every
`recoveryDelay / 6` (15 s while a change is pending), with a capped, jittered backoff after a failure; a local change
wakes it.

## Phases, the gate, and lock

Phases: `opening`, `noLibrary`, `creating`, `waitingForApproval` (with its code), `ready`, `refreshing`,
`waitingForDownload`, `retry`, `denied`, `unavailable`, `updateRequired`, `stopped`, `failed`, `locked`. `gateContent(state,
usable)` maps a phase to the library or to a screen with its actions; content is shown only while the session says it
is usable.

**A library that can't be opened says why** (`library-problem.ts`). `libraryProblem(session.state)` while
`!session.hasUsableContent`, or `problemFor(error)` for what `start` or `join` threw, is `unreachable`, `homeBusy`,
`updateRequired`, `keysUnavailable`, `deviceFull`, `homeGone`, `testLibraryEnded` or `other`; undefined is a phase with a
screen of its own (`gateContent`). `LibraryFlowWords.cannotOpen` has the words. Only `unreachable` and `homeBusy` try again by
themselves (`triesAgain`); leaving is offered only where waiting can't help (`canLeave`). `homeGone` comes only from the read
of the library's history: a 404 in an exchange doesn't say what was missing. `mountWebLibrary` shows them, also when the page
opens offline before the engine is loaded (30 s, doubling to 5 min, at once when online or shown again). It says that the
home no longer has the library only if that home answered for it before; otherwise the address may be wrong.

**Leaving in a browser** deletes its key and everything it keeps, and asks first while changes wait. Nothing is signed: the
library lists this browser until a device removes it, and the question says how to end its access. Every tab of the site goes back to the first
screen, and a store that another tab deletes is closed at once and answers nothing from then on. While a tab doesn't close
them, the deletion waits for it, also after a reload, and the first screen says to close the other tabs. A page that Back or
Forward brings back as it was looks again at what is kept, and starts over when its library was left.

**The sync status** (`sync-status.ts`, `flow.syncStatus`) is what the last exchange came to: `deviceOnly`, `notYet`,
`synced`, `offline`, `homeUnavailable`, `refused` (`homeFull`, `notPaidFor`, `accessEnded`, `other`), `unfinished`, `updateNeeded`
or `notAccepted`, with `lastMs`, when one last worked. It is `synced` only after an exchange that finished with no issue and no
fault at any home, and only then does `state.lastSyncedMs` move; before the first since the library was opened it is `notYet`
("Not synced yet"). A stopped library is `updateNeeded`, whatever the last exchange met. A home that
answers 5xx or "busy" is `homeUnavailable`, not `offline`; one that names why it refused, as a full one does with 507, is
`refused`. While an exchange is under way the status stays what the one before it came to. `flow.words.rowStatus` and
`flow.words.syncLine` have the words. `mountWebLibrary` shows the line in its Library section, and over the content while
something is wrong, which `notYet` is not.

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

**A home's refusals.** A home's error answer is read for its `result` only, validated against the §1 grammar (a named
result, or `refused:` and a reason of a lower-case letter then letters and digits, at most 48 characters) from a JSON body
of at most 64 KiB; no other byte of the body is kept (`HomeRefusal`, JS `homeRefusal`). A `refused:<name>` the session does
not know, the reserved `refused:overQuota`, `refused:noEntitlement`, `refused:closed`, `refused:notProvisioned` and
`refused:subscriptionLapsed`
included, is the existing home issue `remoteCallRefused`, now with the name as given and the home's `Retry-After`: it
refuses only that request (the pass goes on), except a refusal of this device's signed call (403), which ends the pass as
before; a 403 that names a refusal for a request that carried no call is not retried with a call. It is never a state of
the account. A `Retry-After` (whole seconds, 1 to 86,400) is honoured, as session policy (0.5 specifies it only for 429 and a home that
cannot sign a due head): the home is not
contacted again before then, and its refusal stays shown meanwhile. `503 {"result":"unavailable"}`, which a stopped home
answers (§13.6), is the issue `homeUnavailable`: the sync state is offline with "The home is not available right now"
(`HomeWords`), the loop backs off, and the device is not stopped. The retry signal of a refusal body is deferred (§16 of
the design), so `Retry-After` is the only signal honoured.

**A home that is full for one writer.** `429 refused:overQuota` to a record is no busy home. The home takes no more today of
what that writer writes without effect, and the pass goes on with the rest. The exchange that hears it shows the issue
`remoteCallRefused` with that code and is no sync. Later ones leave out that writer's records without effect until the
home's time is over (at most a day, forgotten at a restart) and count as a sync: such a record would change nothing for
anyone. So an app need not warn anyone. If it shows the issue, say that the home takes some old changes later, not that it
can't be reached. In the shared sync status this one exchange reads as `homeUnavailable`, and the next one ends that.
`sendOnly` ends its list there. No list goes to that home, whatever it holds, before the time is over or an hour has passed,
though the home's time for that writer can be a day. Ordinary exchanges go on.

**Waiting for approval.** 0.5 keeps `refused:revoked` for a call by a member no grant names (`refused:notGranted` is
reserved). A device that asked to join and holds no grant for itself (its standing is unknown) shows a home's or its own
check's `refused:revoked` as the issue `waitingForApproval`, not as revoked; its phase is `waitingForApproval`. A device
that holds its own verified revocation is `denied`, as before.

**Ended or removed.** A device whose access ended or was taken away learns which from its home's word: `refused:expired` is
an end, its own or one that the library's rules set, and `refused:revoked` a removal (`removedAtHome`). Update the home
before any app built from this version: an older home says `refused:revoked` of an end by the rules too, so the app shows
it as removed, and Ask Again then replaces the key.

`lock()` is synchronous and immediate: it overwrites the engine's keys and opened plaintext, locks any owner engine
open for an operation, frees every blob writer in use (each holds an epoch key; no chunk is encrypted after `lock`),
and aborts every key ceremony and exchange pass in flight. It does not wait for the operation
in flight or for **a key prompt nobody answers**: every provider call races the session's abort signal, so a hung
prompt ends as `cancelled` and holds neither `lock` nor the operations queued behind it. `attachPageLifecycle` locks
when the page is hidden (at once by default; a delay or `'never'` is a setting) and unlocks or refreshes when it is
shown. Unlocking a device member is silent.

## Writes, reads, blobs, notices

`perform(command, observed)` refreshes, requires `observed.revision` to be current, prepares, signs, finishes, **writes
the stores all or none**, then publishes the new state. Given a list (at most 256) it signs and stores them in order; one that
fails after the first is a `BatchInterruption` with the receipts of those saved. `Library.write` is the same for a change that
need not wait for the library: it is kept first and applied once. `query` and `view` read. An open with a saved state answers
`query` from it at once and loads the records a moment later. The blob calls keep the other SDKs'
names. `notices` and `duties` carry what spec §17.5 and §18 say a person must see: the changes of law that wait
(`notices.waiting`), changes another device made to the library's keys, homes or recovery, `noHome`, the sole-device
warning, the removal follow-up (`removeFollowUp`, `keepFollowUp`). `duties` also exposes optional route-registration
state for host extensions; routes are not a 0.5 requirement.

Every change of keys, homes, access and imports is one change of law, signed once by the owner's key. It takes effect at
once unless the library's law has a delay. Then it is a `WaitingChange`: `dueMs` says when it may take effect, the
session that signed it puts it in force once it is due, `enactChange(id)` does so from any device, and
where a key is removed `enactChange(id, { keeping })` and `performAct(act, args, { keeping })` take the library's other passkeys.
A change that needs one of those, or gives what this device's key can't open, stays waiting until then.
Each syncs with every home first, so it waits while a home can't be heard, and is refused if it would take back what
someone wrote while it waited, or access given to someone since: call it off and make it again to keep that, or pass `asSigned` (`enactChange(id, { asSigned: true })`)
to leave it out, or when a home is gone for good. That refusal is a `WouldTakeBack`, a `SessionError` with the code `invalidCommand`. `endsWriting` says when that is likely, as far as this device can tell.
An act or a waiting change the core refuses was never signed: the call throws `SessionError` `invalidCommand` with the
core's own words, and the session stays as it was.
`cancelChanges()` calls off everything that waits. With `{ only: ids }` it signs nothing when anything else waits too (`staleRevision`). `acknowledgeActivation` marks one change seen and never calls it off.
A library from before 1.0 may still hold a pending transition: `notices.pending` lists it and `veto` stops it.

**Known gap: the spec §6.4 warnings before creation.** This session does not yet give the §6.4 warnings before the genesis is written: it exposes `soleDevice` after creation. The warnings stay normative for a host (a person must see them before an account is created). Until the session gives them, an app checks these conditions from the creation parameters: no home, a separate recovery unit and no home, one home, every control key on one device, exactly one recovery unit and warns before it calls create. Spec §21.1 lists this among what 0.5.0 does not do.

### Notifications of a change that waits

A home with a key for browsers (`push.web`, relay/README.md) can tell a browser that a change waits, also while the page is
closed, through the browser's own push service. An app needs a service worker and a button:

```ts
// The app's service worker, bundled with it: at the top, before anything is awaited. No WebAssembly is loaded.
import { showPushNotices } from '@colophon/core/service-worker';
showPushNotices({ icon: '/icon-192.png' });
```

```ts
const registration = await navigator.serviceWorker.register('/worker.js');
await session.keepPush({ registration });                       // at every open: asks nobody anything
button.onclick = () => { void session.turnOnPush({ registration }); };   // in the click, with nothing awaited before it
off.onclick = () => { void session.turnOffPush(); };
```

`session.state.push` says how it stands, and `LibraryFlowWords.push(state)` has the line and the button (`PushWords`):

| State | When |
| --- | --- |
| `unsupported` | The browser can't. `homeScreen`: Safari on iPhone and iPad, where only a page added to the Home Screen can. That page keeps its own data, so it asks to be let in like a new browser |
| `blocked` | The person, or the browser's settings, said no. A page can't ask again |
| `noHome` | No home of the library sends notifications to browsers, or none took this one's address. `turnOnPush` then asks for no permission |
| `noService` | Homes of the library send notifications, but not through the push service this browser uses. Whoever runs a home can add it (`push.web.services`) |
| `off`, `on` | |
| `waiting` | Turned on, but no home has the address yet. It goes on after the next sync |

`keepPush` registers the address again at each open. It makes a new subscription when the browser dropped the old one or the
home's key changed, and what this browser registered before is deleted. Nothing about the address is stored by the SDK.
A home drops an address when a push to it fails for good, and when this browser's access ends. While the page stays open the
session does the same as `keepPush` by itself: at the first sync an hour after the last time, and at once when access that had ended is given again.
`turnOffPush` deletes the address at every home and ends the subscription; it returns false when a home couldn't be asked, which
then drops the address at its next push. Leaving the library does the same, and waits at most 5 seconds in all. A subscription the
browser couldn't end is ended at the next `keepPush`.

Call `keepPush` at every open, before the button can be pressed. It finds out whether a home can push, so the browser's prompt opens at once in the
click. Without it `turnOnPush` asks the homes first, for two seconds at most, and a slow answer can cost the click its prompt.

* **One subscription holds one key.** A library with several homes uses the key of the home that orders its changes, or of the
  first after it that has one and sends to this browser's push service, and registers at each home with that same key. Homes run by one operator can share a key; another
  home doesn't push to this browser, and an address it still holds is deleted.
* **There is no `pushsubscriptionchange` handler.** The service worker holds no key of the library and can't sign a home's request. When the browser
  replaces the subscription by itself, pushes stop until the app is next opened, and `keepPush` then registers the new address.
* The service worker's one push subscription becomes the library's. An app with pushes of its own needs another service worker for them.
* A push has no content. The worker shows the same fixed words each time, under one tag, also while the app is open: a browser
  takes the subscription from a site that shows nothing. Each push alerts again, in browsers that know `renotify`: it doesn't
  say which change it is for, and a new change must not come in silence. So one change can alert once for each home that pushes it. A click focuses a window of the app, or opens one.
* A `HomeTransport` of your own must send `DELETE` too, or turning off reaches no home.

### Display names

With `library.names` in the session's configured namespaces and an ordinary read grant,
`await session.displayName(id)` reads a label and falls back to the eight-character ID.
Show both when a person confirms an identity. `await session.rename(id, name)` takes a full
account, controller or member ID and writes the labels record through the usual revision check.
The acting member needs write access and a verified local controller link.

The account owner declares the namespace with [the catalog kind](../kinds/library.names.kinds.json),
opens it to the devices that should read it, and attests their own writing member with the existing
same-account member-link action. These are separate authority actions. Swift and Kotlin expose
the same pair of helpers for sessions configured with the namespace. On Swift,
`ensureCatalog([LibraryCatalog.displayNames])` declares it and gives the owner's device
an ordinary namespace write grant. The controller link is still a separate authority action.

### Letting a device in, on your own screens

`LibraryFlow` is what a person does with the open library besides using it: state and actions, no page. Give it a session
that holds a key of the library.

```ts
const flow = new LibraryFlow(session, { appName: 'Sepia' });
const asking = await flow.letIn.read(code, 'relayed');       // 'camera' only for your own live camera on the other screen
if (!asking) show(flow.words.letInProblem(flow.state.letInProblem!));
// Show flow.words.letIn(asking). While asking.comparesCheck, the only answers are They Match and They Don't Match.
const compared = await flow.letIn.confirm(asking);            // They Match; flow.letIn.differs(asking) for They Don't Match
if (compared && await flow.letIn.allow(compared)) show(flow.words.letInDone(compared));
```

A code that a home, a link, a picture or a pasted line carried is `relayed`: whoever carried it could have put another in
its place, so `allow` refuses it until `confirm`. What was read decides, never your copy of it; from the copy it takes only
`allowedServices` (none until you set them) and an `endsMs` no later than was asked for. When an approval didn't go
through, such as a closed passkey prompt, `allow` can be called again for the same review. A review lasts ten minutes, and
five read and not confirmed within an hour are the limit. `flow.state` has `working`, the `notice` of the last step
(`flow.words.notice`) and `letInProblem`; `flow.subscribe` also calls when the library changed, so a screen needs only that one.

A change that some devices or apps couldn't follow the library after is asked about first, whichever part of the flow it
comes from: nothing of it was signed, and `state.leavingBehind` has who. Show `flow.words.leavingBehind(who)` with
`flow.continueLeavingBehind()` (Change Anyway), which runs the same change again, and `flow.keepEveryone()` (Not Now). It asks
again when someone else turned up meanwhile. A home that has to be updated first is a notice (`homeNeedsUpdate`), and no
choice passes that. On a session alone the same is `{ leaveBehind }` ([session.md](session.md)), which `appointKey`,
`removeLibraryKey` and `cancelChanges` take too.

`flow.requests` lists the devices and apps that wait at the library's home: `watch()` while the screen shows, `refresh()`
once, `state.joinRequests` for the rows and how the last read went (a failed one keeps the rows and says `failed`). Each
row was checked again here. Allow is `letIn.read(row.code, 'relayed')` and its check; Don't Allow is
`requests.dontAllow(row)`, which the asking device reads at the home. It declines the request in that row and no other:
when the device asked anew, or its request waits no more, nothing is declined, the list is read again and the notice says
which. A review that ends in Don't Allow or They Don't Match is told at the home too, and the notice says when that failed.
Only the library's first home is asked and told; a request that waits at another comes by code. The home shows the list to
a device of the library only, so the session needs `memberKind: Device`; an app's session gets `notAllowed`.

Enter a Code is `letIn.enterCode(code, signal)`: it tells the device that shows the code which library this is, waits
(`state.awaitingCodeFrom`) and reads its request, whose check is compared like any other. Both sides meet at one home:
name it with `LibraryFlowOptions.meetingHome` when the library is kept elsewhere. A browser shows a code of its own when
`mountWebLibrary` has `meetingHome` (From Another Device on the first screen); its renderer draws `shortCode`. The web
app's origin has to be in that home's CORS list. `ShortCode` is the same without a page.

A library that a short code named was named through a home, so the browser asks its own person too: `mountWebLibrary` shows
the check with They Match (`join.check.matches`) and They Don't Match (`join.check.differs`), on `join.waiting` and, once
the library let it in, on `join.compare`. Until They Match it calls only `session.wasLetIn(account)`, which asks the home
and stores and opens nothing; then `session.join`. The answer is kept in this browser with the check it was for, so it
counts after a reload and in every tab of the site, and a new request is compared again. They Don't Match closes the
meeting, forgets the request with its key and goes back to the first screen. An address the person typed or pasted, or one
from a purchase, is not asked about. An app that uses `ShortCode` without these screens does the same.

### Finding a hosted library

`await findHostedLibrary(origin, proof)` asks the app's service at `origin` which library a purchase pays for: `found` with
its ID and https home, or `failed` with why. `unreachable` means that nobody knows, so never say that there is none. The
answer is only a place to look: ask that library with `session.requestJoin`, and a device of the library lets this browser
in. `locateLibrary(origin, id)` gives the home of a library that is known by its ID. `mountWebLibrary` offers Find My
Library when it is given `hosted`, the service and the purchase. The service has to allow the app's origin (CORS).

With `hosted` or `meetingHome` the first screen of `mountWebLibrary` lists the ways in, in order: Find My Library, From
Another Device, and By Its Address last, on a screen of its own (`join.address`). With neither it asks for the address as
before. A browser has no passkey sign-in yet; it will come first.

### Keys and waiting changes, on your own screens

`flow.keys.rows` lists the library's keys, the oldest first, each with the day it was made, and the keys that wait to become
one (`flow.words.keyName`, `keyLine`). `keys.remove(id)` removes one, never the last that can change the library; where the
library's rules make it wait, the notice says until when, and removing it again after that finishes it.

`flow.keys.waiting` has every change that waits: whose it is, when it can take effect and everything it does. Show all the
lines of `flow.words.waitingChange(change)`; what can't be told from here is said there (`mayDoMore`), never left out.
`keys.finish(change)` takes the change the person read: it asks every home first, and if the change does something else by
then, no longer waits, or would take back what someone wrote, it signs nothing and the notice says so. Offer it while
`change.finish` is `now`. `keys.stop(shown)` stops everything that waits, so ask with
`flow.words.stopChange` and pass the whole list that was on the screen: when something else waits by then, nothing is stopped. The library's
other passkeys are asked for where a key is removed: give `LibraryFlowOptions.relyingParty`, and `passkey` where the page's
own prompt is not the way to ask.

`flow.passkeys.add()` makes a passkey for the library (`relyingParty` is needed) and adds it as a key: one prompt to make it
and one more that proves it is held and makes its own lock, so it opens the library by itself. Where the library's rules
make it wait, the answer is `waiting` and a notice says until when. The step is kept in this browser's private store, public
parts only: `passkeys.pending` has it after a reload too, and while `pending.canFinish`, Finish Adding is
`passkeys.finishAdding()`, which asks for the passkey once. Its row in `keys.rows` has `isUnfinished`. If the key is
removed or its change is stopped, here or on another device, the step ends. Finish Adding finishes only the change that this
browser signed and kept. If another one adds the key, `pending.canFinish` stays false and the notice `keyChangeUnread` says to
read that change whole and finish it (`flow.keys.finish`); Finish Adding goes on after that. `session.appointKey(key, label)`
is the same without a flow: keep the `change` it answers with, and pass it again as `made`.

Ask `flow.canChangeKeys` before offering anything that changes keys, devices or access: it is false for a browser that was
let in only to use the library, and turns true without a reload. Say who does it instead:
`flow.words.notice({ kind: 'ownerAddsPasskeys' })`. A step that is asked for anyway signs nothing and says the same.

A browser that was only let in can change the library with a passkey that is already one of its keys: `flow.passkeys.usable`
lists those that may sign from this page's address and open the library by themselves, and `flow.passkeys.use(id)` asks for
one once, to know that the person has it here: the core checks its answer against the library's own record of the key. From
then on `canChangeKeys` is true, without a reload, and the passkey is asked for with every change. Only its ID is kept in this
browser: after a reload it is looked up in the library's verified history, and forgotten once it isn't a key any more. That
ID is a hint about which passkey to ask for, not proof that the person is there: `canChangeKeys` says what to offer, and
the library takes a change only with the passkey's own signature.

**The browser's own stored key is never offered as a key of a library** (Swift's Make This Device a Key). A key in
IndexedDB can't be exported, but any script that runs on the page's address can use it: one injected script, or one harmful
dependency, could change the library's keys and put the person's other devices out, with nobody there and nothing asked. A
passkey asks the person each time. The browser may also clear IndexedDB by itself, and the key would be gone. So a browser's
own key reads and writes what it was let in for, and no more. An app that makes a library with a `WebCryptoKeyProvider` as
`ownerController` takes that risk itself: add a passkey, then remove the browser's key.

### Devices, on your own screens

`flow.devices.rows` has the devices in the library with what each may read, change, suggest and sign for, when its access
ends, and `keyId` when it holds a key of the library; `flow.words.deviceLine(row)` is the line under its name. Without
`services`, what it may sign for can't be listed here, and the line says so. A page let in as an app is not a device, so it
isn't in the list. Ask with `flow.words.removeDevice(row)`, then `flow.devices.remove(row)` with the row that was shown: the
device's key goes with it. If the device became a key since, nothing is done, because the person wasn't told. Where the
library's rules make the removal wait, nothing is signed and the notice says what to do. If the device is out but its key
couldn't be removed, the notice says that the key stays. An older key that doesn't name its device is never
removed with one unasked, as a shared name proves nothing: the row has `mayHoldKey`, the question says so, the key stays, and
the notice `deviceMayHoldKey` says to look in Keys. Where the key can go along (`row.offeredKey`, only ever the key the library was made
with), the question has `alsoKey`: show
it as a choice of its own, off, and pass `{ alsoKey: true }` to `remove` only when the person turned it on. The row of an app or
agent that made the library has `mayHoldKey` too.

A removed device's key that is still a key says so on its row (`removedHolder`, `flow.words.keyLine`), however the device was
removed. Show `flow.words.removedDeviceKey(key)` over the Library page for each of `flow.keys.ofRemovedDevices`, with a way to
Keys, until there is none: a notice can give way to another.
With `removedHolder.mayBeBack`, another device in the library may be the one that uses it: the words say to look there first.

### What apps and agents may do, on your own screens

`flow.access.rows` has every app and agent that was let in, those whose access ended too (`hasEnded`), with
`flow.words.accessLines(row)`. `access.remove(row)` removes one; ask with `flow.words.removeAccess(row)`.

Every other change begins with `const review = await flow.access.review(row)`, for a row here or in `flow.devices.rows`: the
whole grant. Show `flow.words.grant(review, ends)`, because a new end gives all of it back, what it signs for too. Then
`access.giveAgain(review, ends)` gives access that ended until `ends` (milliseconds, or `null` until someone removes it), and
`access.change(review, { reads, suggests, changes, ends })` gives more of the library, a later end, or both, to access that
still runs. Offer `flow.access.parts`; a part it has already is left as it is, and nothing is ever taken away here. An agent
gets parts or an end, not both at once, and only the operations the library allows agents by default (`review.agentOptions`).
Someone whose access to a part has limits of its own isn't given more of that part, because the limit would go. Pass the very review that was shown: if the
grant changed since, nothing is signed and the answer is `reviewAgain`. The key that signs reads the grant again itself.
`review` gives `undefined` for a row that isn't current, and for a grant with conditions that can't be shown here. Where the
library's rules make it wait, the answer is `waiting`, and it is finished in the changes that wait.

An app or agent whose access ran out signs no call to a home until it knows its new end, so it may have to be given the
library's history another way, or be let in again.

### Suggestions, on your own screens

`await flow.suggestions.read()` gives what apps and agents suggested in the session's own namespaces and waits for the
person: `rows`, `complete` (false: something couldn't be read, so no rows doesn't mean that nothing waits) and
`mayBeOutOfDate`. Read it again when `flow.subscribe` calls. What waits in `library`, such as an app that offers itself, is
listed too where the session opens that part: list `library` in `namespaces`, or in `libraryNamespaces` once
`ensureCatalog` gave this device access to it. Show `flow.words.suggestion(row)`, the title with its line breaks, and offer Accept only while
`row.canAccept`. An app that offers itself as the default is one row for its two suggestions. A change to a book is shown
whole beside the book as it is, or can't be accepted, and neither can a value that can't be shown as it was written. In
`library` only an app and a default can be accepted here. Several records in one suggestion are answered by the app whose
they are. What a suggester wrote is shown by the core's rule for a shown name.

`suggestions.accept(row)` and `decline(row)` take the row that was shown. It is read again first, and if it reads
differently nothing is signed. The outcome is read after a sync: no notice when the answer stands, else that another device
answered the other way first, that an app's details and its place as the default were answered in opposite ways, or that the
homes couldn't confirm it yet. `suggestions.answer(rows, accept)` answers several and gives a `SuggestionAnswer` for each
(`flow.words.suggestionAnswer`). `Suggestion.chatApp` says which chat app a suggestion was made for.

## Services and calls: provisioning a test rig by grant

A session may ask for **services** (spec §10.1) beside or instead of namespaces: `services: [{ audience, purposes }]` in
the configuration. Its member request then carries them (`records` too when `namespaces` is not empty; a rig that only
signs calls passes `namespaces: []`). Approval without an explicit grant omits services. An approver sees them as `AccessRequest.services` and grants them by passing a
`ServiceGrant` to `approve(request, pairing, grant)`: `services` (each an audience the request names, with purposes it
asks), `records` (namespaces, at the level asked), `sessions: false` (the services without sessions of the member's own),
an `expires`, and `conditions`. Only services it names are given. Records come as asked when it names
neither records nor a service; once it names a service, only records it names too. A grant wider than the request is
`SessionError('invalidCommand')` before anything is signed (`narrowedTerms` makes the terms, for a host that shows them).

`signCall(audience, purpose, args)` returns a call (§12.2) signed by this device's member key, base64url, for
`Authorization: Colophon <call>`. The signer's own check runs first: a service the session did not ask for is
`refused:outOfScope` before the key is asked, and the core then judges the signed call by §12.3 over the history the
device holds (the grant's services, expiry and conditions, a revocation it holds) and returns it only when that is
`ok`; a refused call never leaves the device. Sign one per request: a home refuses a replay.

`provisionRequest(door, audience, slot, base, account, { transport })` provisions a slot at a reference home whose gate is
`"grant"` (relay/README.md, "Provisioning by a grant"): it signs a fresh call with purpose `home.provision` and args
exactly the body `{"account","base","slot"}`, POSTs the body with `Content-Type: application/json`, its
`Content-Length` and the call, and returns the home's signed member request. A refusal is a `ProvisionRefusal` with
the door's `status` and `code` (403 is final). It plugs into a home configuration as is:

```ts
const rig = new ColophonSession({ ...config, namespaces: [], services: [{ audience: 'https://home.example/v1/provision', purposes: ['home.provision'] }] });
// once: the rig joins the operator account and its operator approves it
await operator.approve(request, pairing, { expires: '2026-12-19T00:00:00Z',
  conditions: [{ any: [{ prefix: ['args.slot', 'ci-'] }, { not: { prefix: ['args.slot', ''] } }] }] });
// each run, unattended
const door = 'https://home.example/v1/provision'; // the door's URL, here also its audience
const app = new ColophonSession({ ...appConfig, homes: [{ endpoint: `${base}/`,
  request: account => rig.provisionRequest(door, door, slot, base, account) }] });
```

The slot condition holds where there is no slot: a grant's `conditions` bind **every** call its member signs (spec
§12.3 step 7), its reads of the operator account's history at the home too, whose args name no slot, and a missing path
makes `prefix` false (§10.4). A bare `{"prefix":["args.slot","ci-"]}` would leave the rig unable to sync the operator
account from the home. Write it as "the slot starts with `ci-`, or the call names none":
`{"any":[{"prefix":["args.slot","ci-"]},{"not":{"prefix":["args.slot",""]}}]}`.

Revoking the rig's member in the operator account (uploaded to the home) stops it: its next call is `403
refused:revoked` at the door, or refused by its own check once it has synced the revocation. Proven in
`js/test05/provision-grant.test.ts` against the real relay.

## Differences from the Swift and Kotlin sessions

* Records are plain objects with camelCase names; `u64` and `i64` are `bigint`; enums are the glue's numeric enums
  (`glue.StandingKind.Member`). Phases and problems are tagged unions (`{ kind: 'ready' }`).
* Cancellation is an `AbortSignal`. `lock()` and `shutdown()` are synchronous.
* Blob calls are functions taking the session (`putBlob(session, data, …)`), and take bytes, not files or streams.
* `RecordMedium.write` is asynchronous; `changes(listener)` returns the function that stops it.
* Not built here: a UI kit, `rejoin` with a recovery
  kit screen, file watching for `FileMedium`.

## What was run, and what was not

`scripts/test-js.sh` builds the two wasm modules and the glue, builds and typechecks the TypeScript (the SDK strictly;
the tests against the SDK's own types), and runs:

* **Under Bun** (`bun test js/test05`): the reference journey of `crates/colophon-ffi/tests/v05_relay_journey.rs`
  through `ColophonSession` against the real relay (`bun relay/server.js --test-clock`, the Rust home module, signed
  calls required), with one home under `policy.history` `members` and `public` and with two homes at `headQuorum` 2. It
  asserts the exact `refused:revoked` from the home, and from the device's own check under `public`. And unit tests:
  the loopback rule; the transport's redirect, bounds and deadline; secrets wiped when a later provider fails;
  all-or-none batches (a throw at every step of a file batch, a real SIGKILL at every step, a committed batch that
  cannot be completed is kept); a pass cancelled while the transport waits, after it answered, offline, and with a home
  that never answers, each followed by a clean pass; a key prompt nobody answers and `lock`; lock in the middle of a
  pass; a store that refuses a finished write; a relaunch over files that resumes from saved state; a reader during a
  file batch; the file lock; a blob writer ended by `lock`; a creation whose home setup fails, finished by `retry`.
* **In a real browser engine** (`bun js/test05/run-browser.ts`: headless Chrome driven over the DevTools protocol by
  Bun, no npm driver): the same three journeys; `IndexedDBMedium` (a refused batch stores nothing, a reopen holds
  exactly what was committed, a second instance cannot make the first replace a record); `CryptoKey` handles that
  survive a reopen and cannot be exported; the derived device key; a hidden redirect; and **a passkey owner through a
  real WebAuthn ceremony with PRF** (Chrome's CTAP 2.1 virtual authenticator with user verification): an account
  created on browser storage, signed in again after a reload from saved state, a second device approved by assertion;
  and a passkey without PRF refused.

Not run, exactly:

* Safari and Firefox. Only Chrome (Chromium's engine) was run.
* A platform authenticator or a hardware security key: the passkey ceremony ran against Chrome's virtual
  authenticator.
* A tab killed in the middle of an IndexedDB transaction. The all-or-none guarantee there is IndexedDB's own; the test
  shows refused batches and reopen, not a kill.
* A deployed home across origins (CORS, above). The browser run goes through a same-origin proxy.
* A device on the Swift or Kotlin SDK and a JavaScript device on one account. Each SDK runs the same journey against
  the same relay through the same core; they have not been run together.
* The pairing ceremony and seed transfer (`transferSeed`, `acceptSeedTransfer`) are passed through to the engine and
  have no journey here.
* Delivery-route registration has no home that offers it yet, but for the push address of a browser.
* A subscription at a browser's real push service. The tests stand in for `pushManager`; in Chrome the service worker's part ran
  with a push delivered over the DevTools protocol.
* `*_json` results pass through `JSON.parse` in `query` and the blob manifest reader: a `u64` above 2^53 inside them
  loses precision (bindings-05.md §9). `view` returns the engine's text untouched.

The package is not published. Publishing it, and its version, wait for the owner.
