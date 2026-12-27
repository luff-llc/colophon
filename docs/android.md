# Android and Kotlin on Colophon 0.5

`com.luff.colophon.session` is the Kotlin session over the 0.5 UniFFI exports: the same session the Swift SDK gives an
Apple app ([session.md](session.md)), with the same names where Kotlin allows. It is plain Kotlin/JVM in `sdk/kotlin`
(so its tests run on a Mac), and `sdk/android` packages it with the native library and the Android pieces in
`org.luff.colophon.session`. The contract underneath is [bindings-05.md](bindings-05.md). Taupe for Android and Taupe
for iPhone share one library through it.

| Piece | Kotlin | What it is |
| --- | --- | --- |
| Session | `ColophonSession` | The one object an app holds. State is `state: StateFlow<SessionState>` (phase, revision, members, requests, notices, homes, duties, sync state, home faults and issues). Every call is `suspend` and safe to call from the main thread: the session's state changes on one serial lane, and all work runs in the worker. |
| Worker | `SessionWorker` (internal) | A port of the Swift worker: a gate (mutex) around complete operations, reconcile, owner operations, creation with the creation's own engine, the exchange with every home, the journal and the sealed saved state. |
| Engine | `ColophonEngine` | One `AccountEngine` on its own serial dispatcher; `execute(custody)` runs prepare, PRF, sign, finish. |
| Keys | `AsyncKeyProvider`, `KeyCustody`, `SoftwareKeys`, `SecretBytes` | Custody answers the engine's signing steps, PRF requests, unlock inputs and epoch agreements; the core never calls a key provider. |
| Storage | `RecordMedium`, `FolderMedium`, `MemoryMedium` | The record store the engine reads. `FolderMedium` writes each batch all or none across a kill (staged, a commit record, moved into place) and never follows a symbolic link. |
| Homes | `HomeConfiguration`, `HomeTransport`, `HttpHomeTransport` | `HttpURLConnection`: no cookies, no cache, no redirects, `https` only (loopback `http` with the testing option), each response bounded. One home is the supported configuration in 0.5; more than one is experimental (spec §13.1). |
| Android | `AndroidSession.medium`, `.privateDirectory`, `.memberKeys`, `.deviceSecrets`; `KeystoreDeviceSecrets`; `PasskeyController` | App-private storage in `noBackupFilesDir`; the member key in Android Keystore (`KeystoreKeys`, StrongBox first; a released app makes none that software would keep, and `inSecureHardware` tells of one made earlier); the device key sealed by a Keystore AES key; the person's passkey through Credential Manager with PRF. |

**A stopped account, a home's refusals, waiting for approval.** The Kotlin session has the same names and behaviour as the
Apple session (`docs/session.md`, "A stopped account, a home's refusals, waiting for approval"): `SessionPhase.Stopped(seq,
layout)` from the verified status only, readable and with no exchange; `HomeProblem.RemoteCallRefused(code,
retryAfterSeconds)` for any `refused:` name a home gives, validated by `HomeRefusal`; `HomeProblem.HomeUnavailable` for a
home's `503 {"result":"unavailable"}`; `HomeProblem.WaitingForApproval` for a joining device's `refused:revoked`. Tests:
`StoppedAndRefusalTest` (`sdk/kotlin`, JVM, against the real relay).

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

## Adopting it in an Android app

Build the AAR (`bash scripts/build-android.sh`: the release library for `arm64-v8a` and `x86_64` with cargo-ndk, the
bindings, then `assembleRelease`; the artefact is `sdk/android/build/colophon-android-<version>.aar`, named from the
`version` in `sdk/android/build.gradle.kts`, with a `colophon-<version>.aar` copy) and add it with its runtime:

```kotlin
dependencies {
    implementation(files("libs/colophon-android-<version>.aar")) // the name the script printed
    implementation("org.jetbrains.kotlin:kotlin-stdlib:2.2.21")
    implementation("net.java.dev.jna:jna:5.18.1@aar")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("androidx.credentials:credentials:1.5.0") // passkeys
}
```

One session per process and account, made in `Application`:

```kotlin
val session = ColophonSession(SessionConfiguration(
    memberLabel = "Example Reader", namespaces = listOf("reading.saved"),
    medium = AndroidSession.medium(context), privateDirectory = AndroidSession.privateDirectory(context),
    keys = AndroidSession.memberKeys(context, "com.example.reader.member"),      // this app's member (Keystore)
    ownerController = PasskeyController(PasskeyProvider.restore(descriptor, CredentialManagerAdapter(activity)),
                                        authorityOrigins = appPasskeyOrigins(context) + "https://id.example.com"),
    homes = listOf(HomeConfiguration("https://relay.toolsperson.com/v1/libraries/<slot>/",
                                     request = { account -> homeService.memberRequest(account) })),
    deviceSecrets = AndroidSession.deviceSecrets(context)))
lifecycleScope.launch {
    session.restore()
    if (session.phase == SessionPhase.NoLibrary) session.create()        // appoints the home, approves this device
    session.perform(DomainCommand("reading.saved", "capture", payloadJson), session.observedRevision)
}
session.state.collect { render(it.phase, it.notices) }                    // pending changes, no home, locked, ...
```

* **The passkey's origins.** `PasskeyController` puts every platform origin of `authorityOrigins` (the app's
  `android:apk-key-hash:...` from `appPasskeyOrigins`) into the descriptor's `origins` too: the core admits a platform
  authority origin only when `origins` names it (spec §3.1). `AndroidSessionTest.anAndroidAppOriginCreatesAndApproves`
  runs this call with assertions made under such an origin.
* **The wait before the first get.** Separately, `CredentialManagerAdapter` waits before the first get for a passkey
  created in this process (through any adapter instance), in case a provider saves new passkeys asynchronously. On
  Android 14 and later it polls `prepareGetCredential` with no UI, checking `hasCredentialResults(TYPE_PUBLIC_KEY_CREDENTIAL)`
  for that credential, every 400 ms for up to 15 s, then runs the get whatever the answer; before Android 14 it waits a
  fixed 2.5 s. The probe cannot tell a stored passkey from the hybrid "use
  another device" entry, which also counts as a credential result. So on a phone that offers hybrid sign-in (the tested
  Fold5 does) it answers true on the first poll, and the wait ends at once without waiting for the save. It helps only
  where the provider lists nothing for the new credential until it is saved. The wait stays because, where it does
  nothing, it only adds the first poll's round trip.
  The timeout bounds the whole wait, including a stuck poll. A get for any other passkey is not delayed, two gets for
  the same new passkey share one wait, and cancelling the caller cancels the wait. A created passkey that is never
  asserted is forgotten a minute after the timeout, and at most 16 are remembered. The poll needs
  `android.permission.CREDENTIAL_MANAGER_QUERY_CANDIDATE_CREDENTIALS` (a normal permission), which the AAR's manifest
  declares and the app's manifest merges in; without it the adapter waits the fixed time. Change the timings, or turn
  the wait off with `PasskeyReadyWait.NONE`, through the adapter's `readyWait` parameter. Tests:
  `PasskeyReadinessTest` (`sdk/kotlin`, JVM, fake clock). The SDK's tests do not run the adapter's Credential Manager
  calls.
* **A second device** restores over a copy of the history (a shared folder) or with nothing and shows
  `SessionPhase.WaitingForApproval` (no code). Approval spends a confirmed pairing for exactly its key (spec §7.3, §9.1):
  the owner device scans the request the new device shows (`exportRequest()` as a QR code, then `scanRequest(bytes)` and
  `approve(scanned.request, scanned.pairing)`), or the two run the six-digit code (`beginJoinPairing()` on the new device;
  `beginApproval(commitment)`, `approvalCode(pairing, e, nb)` and `confirmPairing(pairing)` on the owner device; `rejectPairing`
  on both when the digits differ; `abandonApproval` to cancel). A request that came without the camera goes to
  `relayedRequest(bytes)`, and its `check` is compared with the one the new device shows (`accountRequestCheck`). One ceremony at a time and five failures an hour, kept in a
  sealed ledger in the private directory, as `docs/session.md` describes. The new device learns its approval through the
  home (`syncNow()`).
* **Reads**: `query(namespace, name, argumentsJson)` and `view(namespace)`; there is no typed domain kit in Kotlin yet
  (the Swift `ColophonSavedKit` has no Kotlin twin): an app passes the payload JSON its domain defines.
* **Blobs**: `putBlob(bytes | file, ...)`, `blobAvailability`, `blobData`, `prefetchBlob`, `downloadRequiredBlobs`,
  `setBlobReference`. A required blob arrives with the exchange, an optional one when asked.
* **What a person must see**: `notices.pending` (with `vetoable`), `veto(digest)`, `proposeTransition(json)`,
  `notices.unseenActivations` and `acknowledgeActivation(seq)`, `notices.noHome`, `duties` (sole device,
  submissions, dead transitions, the removal follow-up with `removeFollowUp` / `keepFollowUp`). `duties` also exposes
  optional route-registration state for host extensions; routes are not a 0.5 requirement.
* **Lock** on `onStop` (`lock()`), `unlock()` on `onStart`. `shutdown()` locks the engine and stops the loops.
* Background exchange polls every `duties.pollIntervalMs`; `requestSync()` wakes it, `stopSync()` stops it.

## Services and calls: provisioning a test rig by grant

A session may ask for **services** (spec §10.1) beside or instead of namespaces: `services = listOf(ServiceTerms(audience,
purposes))` in `SessionConfiguration`. Its member request then carries them (`records` too when `namespaces` is not
empty; a rig that only signs calls passes `namespaces = listOf()`). Approval without an explicit grant omits services. An approver sees them as `AccessRequest.services` and
grants them with `approve(request, pairing, ServiceGrant(...))`: `services` (each an audience the request names, with
purposes it asks), `records` (namespaces, at the level asked), `sessions = false` (the services without sessions of the
member's own), `expires`, and `conditionsJson` (a JSON array of §10.4 predicates). Only services it names are given. Records come as asked when it names
neither records nor a service; once it names a service, only records it names too. 
A grant wider than the request is `SessionError.InvalidCommand`, and the pairing is not spent.

`signCall(audience, purpose, argsJson)` returns a call (§12.2) signed by this device's member key, base64url, for
`Authorization: Colophon <call>`. The signer's own check runs first: a service the session did not ask for is
`AccountException.Refused` `refused:outOfScope` before the key is asked, and the core then judges the signed call by
§12.3 over the history the device holds (the grant's services, expiry and conditions, a revocation it holds) and returns
it only when that is `ok`; a refused call never leaves the device. Sign one per request: a home refuses a replay.

`provisionRequest(door, audience, slot, base, account, transport)` provisions a slot at a reference home whose gate is
`"grant"` (relay/README.md, "Provisioning by a grant"): it signs a fresh call with purpose `home.provision` and args
exactly the body `{"account","base","slot"}`, POSTs the body with `Content-Type: application/json`, its
`Content-Length` and the call, and returns the home's signed member request. A refusal is a `ProvisionRefusal` with
the door's `status` and `code` (403 is final). It plugs into `HomeConfiguration.request`:

```kotlin
val app = HomeConfiguration("$base/", request = { account -> rig.provisionRequest(door, audience, slot, base, account) })
```

The slot condition holds where there is no slot: a grant's `conditions` bind **every** call its member signs (spec
§12.3 step 7), its reads of the operator account's history at the home too, whose args name no slot, and a missing path
makes `prefix` false (§10.4). A bare `{"prefix":["args.slot","ci-"]}` would leave the rig unable to sync the operator
account from the home. Write it as "the slot starts with `ci-`, or the call names none":
`{"any":[{"prefix":["args.slot","ci-"]},{"not":{"prefix":["args.slot",""]}}]}`.

Revoking the rig's member in the operator account (uploaded to the home) stops it: its next call is `403
refused:revoked` at the door, or refused by its own check once it has synced the revocation. Proven in
`ProvisionGrantTest` against the real relay (JVM).

## What is proven, and how

| Claim | Test | Where it ran |
| --- | --- | --- |
| Two Kotlin devices sync through the real relay (`bun relay/server.js`, the Rust home module, calls required): create with the home, approve a second device that learns it through the home, both write and read with a required and an optional blob, approve then revoke a third (refused with exactly `refused:revoked`, by the home under `members`, by its own check under `public`), propose a policy change on one device and veto it on the other. Under `members`, `public`, and two homes at `headQuorum` 2. | `RelayJourneyTest` (`sdk/kotlin`) | JVM on macOS |
| A pass cancelled mid-request abandons the pass; the next one starts from the head. | `ExchangeCancelTest` | JVM |
| Creation without a home only by opt-out; `https` only; writes bound to the observed revision; lock and unlock; a folder store reopens cold after the session wrote its sealed saved state; a second device approved over a shared store, then revoked (`Denied`); a failing owner key is a key failure. | `SessionTest` | JVM |
| Keys, secrets wiped after their call, DER to `r||s`, custody refusals; the folder's all-or-none batches and crash recovery; transport bounds and redirects; the JSON reader. | `KeysTest`, `MediumTest`, `TransportTest`, `JsonTest` | JVM |
| A passkey owner (synthetic Credential Manager client: real ES256 assertions, PRF `results.first`) creates the account with its PRF slot, opens it by PRF to approve a device; a passkey without PRF fails creation and stores nothing; the device key wrapping. | `AndroidSessionTest` (`sdk/android`, unit) | JVM |
| On Android: the AAR's native library, member and owner keys in Android Keystore (signing and ECDH by Keystore), the device key sealed by a Keystore AES key, app-private folder storage: create, write, a blob, lock and unlock, a cold reopen after the sealed saved state was written (whether the engine resumed from it rather than replaying is not asserted). | `OnDeviceSessionTest` (`sdk/android`, instrumented) | API 36 arm64 emulator (`google_apis`), not a phone |

`scripts/test-kotlin.sh` builds the release library, checks the committed bindings against the generator, builds the
home module and runs every JVM test in `sdk/kotlin`, then fails if any relay process is left.
`scripts/test-android.sh` runs `sdk/android`'s unit tests; the instrumented test needs a running emulator
(`connectedDebugAndroidTest`).

## Not built or not proven

* **The relay journey on Android.** It runs on the JVM only; on the emulator the session ran without a home.
* **A physical device**, StrongBox, and Keystore keys that require user authentication (`KeystorePresence`).
* **Passkeys against Credential Manager.** `PasskeyController` is written over `PasskeyProvider` and
  `CredentialManagerAdapter`; it has run only with a synthetic client. The wait for a just-created passkey (above) is tested on a fake clock;
  the SDK's own tests do not run it against Credential Manager.
* **Pairing and seed transfer** (`addController`, `transferSeed`, `acceptSeedTransfer`) are ported from Swift but not
  exercised by a Kotlin test; the core's own journeys cover them through the exports.
* Delivery-route registration is a host callback (the relay offers none). No ingress inbox or typed domain kits in Kotlin.
* A Kotlin `FolderMedium` assumes one process per folder (Android app-private storage); it takes no file lock.
* **Known gap: the spec §6.4 warnings before creation.** This session does not yet give the §6.4 warnings before the genesis is written: it exposes `soleDevice` after creation. The warnings stay normative for a host (a person must see them before an account is created). Until the session gives them, an app checks these conditions from the creation parameters: no home, a separate recovery unit and no home, one home, every control key on one device, exactly one recovery unit and warns before it calls create. Spec §21.1 lists this among what 0.5.0 does not do.

## The 0.6 hosts

The Android library carries the 0.6 home stream and session cells (`com.luff.colophon.hosts`, described in
[hosts-06.md](hosts-06.md) §7) together with what Android needs to run them (§7.4 there), all in
`org.luff.colophon.hosts`:

| Piece | What it is |
| --- | --- |
| `ColophonWebSocketFactory` | The stream's socket: the core's RFC 6455 client (`WebSocketClient`, sans-IO, in Rust) driven over the platform's sockets and TLS by a thin adapter shared with the JVM module. `wss` only; the platform's trust (and the app's network security configuration) with the host name checked as `HttpsURLConnection` checks it. No dependency. |
| `SqliteClaimStore` | The durable claim store on the platform's SQLite: one `BEGIN IMMEDIATE` compare-and-set, WAL with `synchronous = FULL`, a configured writer and reader whose settings are read back, exactly its own schema, reads that take no lock. Kept in `noBackupFilesDir`; it refuses to open before the user's first unlock. |
| `AndroidHostClock` | Monotonic time from `SystemClock.elapsedRealtime()`, which counts deep sleep; timers due on that clock. |
| `AndroidHosts` | The wiring in one place: `streamHost(session)`, `claimStore(context, namespace, cell)` and `joinCell(context, session, stream, namespace, cell, policy, state)`. |

```kotlin
val stream = AndroidHosts.streamHost(session)                 // the session's home
stream.start()
val cell = AndroidHosts.joinCell(context, session, stream, "listening.podcasts", "now-playing", state = { anchor })
// In onStart (foreground) and on a network change: stream.retryNow()
```

The app keeps its poll timer while `stream.polling` is true, and opens cells only after the user's first unlock since
boot (`UserManager.isUserUnlocked`, or `ACTION_USER_UNLOCKED`). Their instrumented tests pass on an API 36 arm64 emulator
(hosts-06.md §7.5), with what is not verified in §7.6. Not tested anywhere yet:

* a user-installed CA and an app's network security configuration (pins, per-domain anchors) on the stream's TLS;
* Direct Boot: the claim store's refusal before the first unlock, on a locked device;
* restore: a backup restored onto a device (the store lives in `noBackupFilesDir`, so none should bring a claim back);
* process death while a save is in flight, and durability across power loss;
* a physical device's deep sleep and Doze (the clock's slicing is tested with a source that jumps, the adapter's
  deadlines with a clock the test moves; the emulator does not suspend its CPU). `scripts/test-android-hosts.sh` builds the library for
one ABI and runs the instrumented tests against the reference relay on the host machine.
