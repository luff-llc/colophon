# First run: finding a person's library

**Status:** draft, revision 3, 2026-12-01, in response to a second review. Not implemented. Not spec text: it changes no
wire object and no verifier verdict. Statements about current behaviour were checked against the code at this
revision and name the file. Everything else is a proposal.

**Scope.** What a host app does on first launch to decide between continuing, joining and creating:

- detection of a library already on the device (step A) and of a library in the person's own cloud folder (step C,
  detection only), and what is offered when neither is found. Creating a library is always the person's explicit
  choice; nothing in this document creates one automatically;
- the passkey path (steps B0 and B1) as the protocol provides it today, given an account and a Home;
- the stop states, and a normative compatibility table for the join states host apps already ship;
- a crash-safe machine for creating a library when several apps may try at once, and an exit for a library whose
  app was removed.

**Out of scope.**

- How a device or app joins, where an attempt's state lives, and how it is cleaned up. Those are defined in
  [colophon-0.6-admission.md](colophon-0.6-admission.md) ("the admission design"). This document builds on it and
  redefines none of it.
- Fewer passkey sheets, finding a library from a credential alone, a record store shared by several apps, and any
  change to who approves a second app on the same device. Each is named in §15 as a separate proposal and is not
  designed here.
- Pricing, plans, and what a Home charges for.

**Terms.** A *library* is an account. A *Home* is a home server of the account. *Another app* always means another
app from the same developer, entitled to the same shared container. *Spec* means
[colophon-0.5.md](../spec/colophon-0.5.md). Three records are kept apart throughout (§3): the *device selector*,
the *join record*, and an *admission attempt*.

---

## 1. Goal and today's behaviour

The person opens a host app and is in their library, or is told plainly why not. The app looks for a library
before it asks anything. It does not open with the question "create or join?" when the device can find one. When
it finds none it offers the choices; it does not decide for the person (§2.6).

This revision sets no target for the number of passkey sheets. The current count is in §6.1.

What the SDK provides today:

| Area | Today | Where |
| --- | --- | --- |
| The gate's first screen | With no library it shows a create control and a join control. The person chooses. | `swift/Sources/ColophonSessionUI/GateModel.swift` (`.noLibrary`) |
| Device selector | None. No SDK type names "the library on this device" across apps. Host apps keep their own. | no match in `swift/Sources`, `sdk/` |
| Passkey read before admission | `ColophonJoin.readHistoryWithPasskey` runs on a `ColophonJoin` built from an account and a Home's base. An entry's seq and digest are optional in effect: `ColophonJoin.recovery` supplies the genesis, `(1, account ID)`. It cannot begin from a passkey alone. | `swift/Sources/ColophonSession/ColophonJoin.swift`, `sdk/kotlin/.../session/ColophonJoin.kt` |
| Discoverable get, Apple | `assertDiscoverable` sends no allowed credential and no PRF input, and returns no user handle. | `swift/Sources/ColophonKeys/SystemWebAuthnCeremonies.swift` |
| Discoverable get, Android | `CredentialManagerPasskeys.get` omits `allowCredentials` when no credential is given and sends no PRF input. The SDK neither sets nor checks an immediately-available preference. `PasskeyProvider.register` takes the user ID from its caller. | `sdk/android/src/main/kotlin/org/luff/colophon/keys/PasskeyProvider.kt` |
| Browser | Every get names one credential. No conditional mediation, no join-at-head, no passkey join. | `js/src/session/passkey.ts`, `js/src/session/` (admission design §1.1) |
| Creation with no Home | `create()` refuses an empty Home list with `SessionError.noHome` unless the host sets `createWithoutHome`. | `swift/Sources/ColophonSession/SessionTypes.swift` |
| Checkpoints | Swift checkpoint caches live in each app's private container, by library ID. | `swift/Sources/ColophonKitStorage/StorageLocation.swift` (`CheckpointCache`) |
| Identifiers | The gate's accessibility identifiers are fixed strings starting `library.`; a host cannot prefix them. | `GateModel.swift` |

A keychain item that two apps name alike is not thereby shared: sharing needs a common access group that both apps
are entitled to.

---

## 2. Detection order

The machine asks three questions, in a fixed order, and uses the answers to decide **what to offer**. It never
uses them to decide **whether to create**: creating a library is always the person's explicit choice (§2.6). Each
question is an adapter input with a typed result (§12).

| Step | Question | Asked automatically | A hit shows |
| --- | --- | --- | --- |
| A | Does the device selector name a library, or a creation under way? | Yes | "Continue" with the library's name, or a stop state (§2.2) |
| B0 | Does a passkey of the relying party answer? (presence) | Yes, where the platform can ask without a sheet when nothing is there (§2.3) | Nothing by itself. The credential is kept as evidence. |
| C | Does the person's own cloud folder hold a library? | Yes, when the selector is `absent` | "Found your library" (§2.4) |
| B1 | Is there exactly one account and Home the person confirmed? (admission) | Follows from A, C or a secondary path | "Welcome back", then today's passkey flow (§2.5, §6) |
| — | None of the above | — | The choices (§2.6). The machine offers; the person decides. |

A stops the order when it hits. B0 does not: with or without a credential the machine goes on to C. "I have an
invite" and "Use another library" are secondary actions on every screen (§2.7).

### 2.1 What an answer can and cannot show

**No platform can prove that the person has no passkey**, so no combination of answers proves that no library
exists.

- **Apple.** A request that prefers immediately available credentials fails with `canceled` both when the person
  dismisses the sheet and when no credential is available, and the documented error codes have no "not found"
  case. This is the review's finding from Apple's passkey documentation; it was not re-run on a device for this
  revision. The SDK is consistent with it: `KeyProviderError.map` turns `ASAuthorizationError.canceled` into
  `.cancelled` and has no outcome meaning "no credential" (`swift/Sources/ColophonKeys/KeyProviderError.swift`),
  and nothing in `swift/Sources` sets the immediately-available option today.
- **Android.** `NoCredentialException` is documented as covering both a person who has no credential and one who
  does not consent to using an available credential (the `androidx.credentials` class documentation). The
  immediately-available option only suppresses remote options (the review's finding). The SDK maps the exception
  to `CREDENTIAL_MISSING` (`sdk/android/src/main/kotlin/org/luff/colophon/keys/CredentialManagerAdapter.kt`);
  that outcome must not be read as absence.
- **Web.** Conditional mediation gives no dependable answer and may stay pending for the life of the page.

So the passkey question has two useful results: a credential answered, or `noAnswer`. `noAnswer` covers a
dismissed sheet, no consent, no credential, a timeout and an error alike. It is never evidence of absence.

The other two questions do have completed answers, and each answer has one meaning:

| Answer | Examples | Result |
| --- | --- | --- |
| `absent` (selector) | the selection store opened and holds no row (§7.1) | go on to B0 and C; a precondition of creation (§2.6) |
| `absent` (cloud folder) | the person's cloud storage was reachable and listed, and holds no library | nothing to offer from the folder |
| `unreadable` | a half-written file, a row that fails to parse, a store of a newer format | `unknown` |
| `unavailable` | cloud storage signed out or not reachable; the shared container not mounted | For the cloud folder: the choices screen says the folder could not be checked, with Retry. For the selector: `joinProblem`, with Retry. |
| `presentNotReadable` | a cloud placeholder not yet downloaded | wait, with progress (§2.4) |
| `noAnswer` (passkey) | dismissed, no consent, none available, timed out, provider error | stay on the screen; the passkey remains a choice |
| `unsupported` | the platform cannot answer the question at all | the question is skipped; for the selector, creation is not offered (§2.6) |

None of `unreadable`, `unavailable`, `presentNotReadable`, `noAnswer` or `unsupported` is ever mapped to `absent`.

### 2.2 Step A: a library already on this device

**Entry.** The selection store reads and holds a row (§7.1). For a row in `selected`, one of:

| Case | This app's own state (§3) | Result |
| --- | --- | --- |
| A0 | The row names this app as the creator; the candidate's files and keys verify (§7.2); no join record yet | Finish creation's follow-up work (§7.2), then joined |
| A1 | Join record `admitted` with the joined flag, same account | Open the session. Joined. |
| A2 | Join record `admitted`, no joined flag, same account | Open the session; reread the selector; set the flag; then joined. A write that fails leaves a plain problem, not joined (§5, C7 and C14). |
| A3 | Join record for the same account at an earlier stage | Resume that stage (§5) |
| A4 | Nothing: no join record, joined flag, saved pointer or held files; the row names another app | `continue` when the library has a Home. With no Home: `heldByAnotherApp`, or `stranded` when that app is not installed (§7.6, §8). |
| A5 | Anything naming another account | `otherLibrary`; or `releasedHere` when that account is on the released list (§7.6) |
| A6 | Nothing at all, and the row names **this** app | `stranded` (§7.6). The app's storage is gone; nothing is created. |
| A7 | Any other combination | The row of §5 that matches; otherwise `unknown` |

For a row in `claimed` or `genesisDurable`: §7.3.

**Opening is not joining.** Opening the session lets the machine read what the library holds. Only `joined`
attaches the library to the app, drains queued items, and asks for sync (§5).

**Signed in A4, `continue`.** This app's new member key signs its request (`raw`, admission design §4.4). The grant
is signed by a controller of the library in the app that holds one, after the six-digit comparison (§8.2).

### 2.3 Step B0: is a passkey there (presence)

B0 gathers evidence. It starts nothing and stops nothing.

- **How.** One get with no allowed credential and the platform's immediately-available preference. Where the
  platform or the host's client has no such preference, B0 is not asked automatically: a sheet at every launch is
  not acceptable, and the passkey is then only a choice the person makes (§2.6).
- **Nobody is asked.** The challenge is generated on the device. The app contacts no relying party, no Home and no
  lookup. The operating system and the credential provider do observe the request. No server issues a nonce
  before discovery: a lookup that did would learn every launch of every app.
- **A credential answers.** The machine keeps the credential ID and, where the platform returns it, the user
  handle. Neither names a Home, and neither proves which account is the person's (§6.2). The machine goes on to C
  with the credential kept.
- **`noAnswer`.** The machine goes on to C. Nothing is concluded (§2.1).

### 2.4 Step C: a library in the person's own cloud folder (detection only)

**Entry.** Selector `absent`, and the adapter finds an account's record folder in the person's own cloud storage.
C is examined whether or not B0 returned a credential.

- A placeholder that has not downloaded is `presentNotReadable`: the machine waits and shows progress.
  `FolderMedium` already reports such placeholders as `unavailable`, never as absence ([session.md](session.md)).
- Cloud storage that is signed out, disabled or unreachable is `unavailable`. It is not `absent` (§2.1).
- More than one library in the folder: the person chooses. The machine does not pick.

**The person sees.** "Found your library" with its name. Choosing it is the person's confirmation of the account
(§6.2).

**What follows.**

- **The library has a Home.** The history is read from the folder as files and verified from seq 1. The join is
  step B1 when a credential was kept, or an ordinary admission attempt.
- **The library has no Home.** `unsupportedLibrary` (§4): "This library is kept in your cloud folder only. Joining
  it from this device is not supported yet." The admission design does not apply to an account with no Home
  (admission design §3.7, §8.1), and how a folder join records `admitted` with no Home to confirm it is not
  designed (Q1). Until it is, this is an explicit stop with no successful exit. It never creates.

### 2.5 Step B1: passkey admission, and `needsLibrary`

Today's passkey flow starts from an account and a Home's base (§1). B1 starts when both hold:

1. a credential is in hand: kept from B0, or returned by a get the person chose to run;
2. **exactly one** account and Home exist that the person supplied or confirmed: an invite, a library address
   they entered or scanned, or a library they chose on the screen of step C.

Then the person sees "Welcome back" and the flow of §6 runs.

**`needsLibrary`.** A credential is in hand and condition 2 does not hold: no confirmed account, or more than one.
The person sees "Welcome back. Open your invite, or scan from a device that has your library."

- Its exits are an invite, a scan or entered address, and the choice of a named library. Each supplies
  condition 2.
- It never creates, and it does not offer creation. A passkey that answers is evidence that a library may exist,
  and the device has no way to show it does not. Whether a person in this state may start a new library, and
  behind what warning, is open (Q5).

**Limit.** B1 can only succeed for a library with a Home. The passkey proves who is asking; without a Home there
is nobody to ask. A passkey alone does not locate a library in this design (§15).

### 2.6 When nothing is found: the choices

**Entry.** The selector is `absent`, step C offered nothing, and no credential is in hand.

**The person sees.** "Get started", with these choices and no default among them:

| Choice | Then |
| --- | --- |
| "I already have a library": use a passkey | A get the person started. A credential: step B1 or `needsLibrary`. `noAnswer`: back to this screen. |
| "I have an invite" | §2.7 |
| "Use another library" | §2.7 |
| "Start a new library" | The creation screen of §7.5, then the machine of §7.2 |

Where the cloud folder was `unavailable`, the screen says that the folder could not be checked, with Retry, and
the creation screen repeats it.

**Creation is never automatic.** On every platform it starts only when the person chooses "Start a new library".
This removes the automatic step D of the earlier revisions: its entry condition needed a proof of absence that no
platform provides (§2.1).

**Where creation is offered.** "Start a new library" needs the machine of §7.2, which needs the selection store.
It is offered only where the selector answered `absent`. Where the selector is `unsupported` (the web; Android
until Q3), this design offers no creation. Creation on the web, when designed, always needs a Home.

### 2.7 Secondary paths

| Path | Entry | Then |
| --- | --- | --- |
| Invite | The person opens an invite or chooses "I have an invite" | An ordinary join at the invite's head (admission design, `beginJoin`). If the device already has a library that the invite does not name: `otherLibrary`. |
| Another library | The person chooses "Use another library" | The same join, with the account and Home entered or scanned. The existing library is never replaced silently. |

---

## 3. Three records

The first draft treated these as one. They are different things with different lifetimes.

| Record | Scope | Says | Lifetime | Not |
| --- | --- | --- | --- | --- |
| **Device selector** | One per device, readable by every entitled app | Which account this device uses, or that a creation is under way (§7.1) | Until the person changes library | Not authority. It decides where to look. It is not the `pointer` row of the admission store (admission design §3.4), which names the live generation inside one app's root. |
| **Join record** | One per app and account, in that app's own storage | How far this app's join has gone: the stages `opening`, `requested`, `approving`, `granted`, `admitted`, and a **joined flag**. Stage `admitted` with the flag is the durable record that this app is joined. | For as long as the app holds the library | Not an attempt row. |
| **Admission attempt** | One per generation; several may exist for one account | The state of one try at admission (admission design §3.5) | Short. Never-disclosed attempts expire; promotion **removes** the row; discard deletes it (admission design §3.7, §3.8) | Not a record that the app is joined. |

**The joined flag and the marker.** In state written by an existing host the joined flag is the marker file (§5).
In the admission store it is a field of the join record, in the same store as the stage. `joined` is a state of
the machine (§4). It is not a stage of the join record, and no rule below compares a stage with it.

Consequences:

1. **The attempt row is never the joined record.** It is gone after promotion. The join record is written
   `admitted` in the same pass that sees promotion commit, and it is the join record and marker that later passes
   read. For an account with a Home, a join record at `admitted` must agree with the admission store: a live
   generation for that account whose manifest names this member. Disagreement is `unknown`.
2. **Accounts with no Home do not use attempts** (admission design §8.1). The earlier sentence "with no Home the
   record alone decides" is withdrawn; see Q1.
3. **`repair()` is narrower than the first draft said.** It covers a failed open after promotion (admission design
   §3.7). It does not reconcile the selector, the join record, the marker or legacy state. This design has no
   recovery from `unknown`.
4. **Attempts are deleted.** The detection machine deletes nothing, but the admission store expires and discards
   attempts under its own rules. That is one more reason an attempt cannot stand for a join.

The join record lives where its stage can be compared in the same transaction as a signature's point of effect
(§9 rule 5). On platforms with an admission store that is a table in that store; the admission design accepts
this in principle (§14.1). A host that already keeps a join record as a file migrates under §5; the file's rules
are unchanged until then.

---

## 4. Stop states

Each is a state of the machine with fixed rules for what may be written or signed while in it. "Signed" below
separates two kinds: **authority and content** (an authority entry, a record, a queued item) and **read-only
calls** (pairing messages, and confirmation calls bound to the saved account and the stored request).

| State | Entry | The person sees | Authority and content | Read-only calls |
| --- | --- | --- | --- | --- |
| `waiting` | The request is recorded; no grant yet | The request is waiting; the comparison where one applies | None signed | Pairing messages for the stored request |
| `confirm` | Two devices, or two apps, compare six digits | The digits; match or differ | None signed. A differing code ends the pairing. | Pairing messages |
| `pendingAdmission` | The library on this device holds this device's grant; a Home has not confirmed the member, or cannot be reached | "Waiting for your library to confirm this device", Check Again | None signed. Not joined. | Check Again signs a confirmation call with the member key, bound to the saved account and request |
| `needsLibrary` | A credential is in hand, and there is not exactly one account and Home that the person confirmed (§2.5) | "Welcome back", with invite, scan and the choice of a named library. Creation is not offered. | None | None |
| `otherLibrary` | The selector names an account other than the one this app's join record, marker, saved pointer or held files name; or an invite names another | "This device has another library", with both names | None signed, written or published. Ends at the next reread (§9 rule 4). | None |
| `heldByAnotherApp` | The library has no Home, another app holds it, and that app is installed or cannot be asked about (§7.6, §8.1) | "Your library is in another app on this device", with the way to open it and to add a Home | None | None |
| `stranded` | The library has no Home, and the app that holds it is not installed, or is this app with its storage gone (§7.6) | That the library was kept in an app that is gone, and "Stop using that library on this device" | None. A release the person confirms changes one row of the selection store. | None |
| `releasedHere` | This app holds a library that is on the selection store's released list (§7.6) | "This library was released from this device. Nothing was deleted.", and "Use this library on this device again" | None new. The library's records and keys are untouched. | None |
| `configurationConflict` | Another app holds a live creation claim whose configuration digest differs from this app's (§7.4) | "Another app is setting up your library." Nothing is created. | None | None |
| `unsupportedLibrary` | The person's cloud folder holds a library with no Home (§2.4) | "Joining it from this device is not supported yet." | None | None |
| `cannotHold` | The library's namespaces do not cover what this app declares (§7.4) | A plain explanation. Nothing is created. | None | None |
| `joinProblem` | A step failed in a way a retry can fix: a write did not land, a transport failed, a Home answered with a retryable response, a provider was unavailable | A plain problem and Retry | None new. The stage already recorded stays; the next pass rereads the disk. | As the recorded stage allows |
| `refused` | A Home refused with a code that a retry cannot change: the member is revoked, or the call is out of scope, malformed or against policy | What the Home said, in plain words. No Retry. | None new. The stage already recorded stays. | Check Again asks once more |
| `unknown` | The saved details do not agree with each other (below) | "This app can't open your library. Nothing has been changed or deleted." Check Again; open the app that holds the library; write to support | None written, signed or asked. Sync stopped. The library closed. | None |
| `joined` | §9 rule 3 holds | The app | — | — |

**`joinProblem` never undoes a signature.** Signing a grant and recording `granted` are one non-cancellable unit
(admission design §3.5, `verified`). A failure inside that unit is not a `joinProblem` that falls back to the
stage before: the next pass finds either no grant and the earlier stage, or the grant and `granted`, or a
half-state that §5 settles: C16 for state written by an existing host, C17 (`unknown`) for new-format state.

**`unknown` is a dead end on purpose.** It never offers a reset, a reinstall, or "start over". Items the person
shares while in this state are queued, unsigned, and kept (§5.2).

`unknown` is entered when any of these holds:

- the selector, the join record, the marker or the saved pointer exists but cannot be read, including a
  half-written file;
- a marker without a readable saved pointer, or a marker naming an account that no join record names (the legacy
  empty marker of §5, C8, is the one exception);
- marker, saved pointer and join record name different accounts;
- a marker with a join record that has not reached `admitted`;
- a join record at `requested` or later with no saved pointer;
- no marker, saved pointer or join record, but held files (stored records or session state) exist;
- the stored request is missing where one must exist, or does not match the digest the join record holds;
- a grant is present with no join record, or with a join record still at `opening`; or a join record at `granted`
  with no grant (§5, C18);
- in new-format state, a join record at `requested` or `approving` with a grant present (§5, C17);
- a join record at `admitted` for an account with a Home, and no live generation for it in the admission store
  (§3).

---

## 5. Compatibility with existing joins (normative)

Host apps already ship a join built on four pieces of their own state: a **join record** with the stages of §3, a
**marker** written after `admitted` that names the account, a **saved pointer** (the app's own copy of the library
it joined or is joining), and a **passkey journal**. A first-run kit replaces that code only if every row below
behaves the same. Each row is one test; the kit ships none of this until all pass against state written by the
existing code.

"Selector" is the account the device selector names now. "Grant" means the library on this device holds this
device's grant. "Held files" means the app's record or session folders hold any file. A pass is a launch, a return
to the foreground, or Check Again. "Settle" is what happens once the session has opened.

### 5.1 State rows

| # | On disk | On a pass | Once opened | Test |
| --- | --- | --- | --- | --- |
| C1 | Nothing, no held files | Write join record `opening` for the selector's account, then open. No selector: the screens of §2. For an install with no earlier state this supersedes the existing host's first screen; it is the one intended change of behaviour in this table. | Waiting: record `requested` with the request's digest; `confirm`. | From empty state, the record reads `opening` before any file of the session exists. |
| C2 | Record `opening`, no saved pointer | Open the selector's account if it is the record's. Another account: begin again for it only if there are no held files; otherwise `otherLibrary`. No selector: the returning screens of §2 (passkey, invite, another library). Creation is not offered and nothing is created. | As C1. A grant here: `unknown`. | Kill between the record and the pointer; relaunch with the same and with another selector, with and without held files. |
| C3 | Record `opening` and saved pointer | Read the stored request **before** the library opens. Missing: `unknown`. Then open. | Waiting: record `requested` with the digest read before opening, which must not have changed. A grant: `unknown`. | Kill after the pointer is saved; delete the stored request; assert `unknown` and that no new request file appears. |
| C4 | Record `requested` or `approving`, and saved pointer | Check the stored request's digest before the library opens. Missing or different: `unknown`. Then open. | Waiting: `confirm`, or the waiting screen. | Change one byte of the stored request; assert `unknown` before any open. |
| C5 | The approval step, from C4 | Reread the selector at four points: before writing `approving`; after the request is read; after signing, when the record becomes `granted`; before publishing. Another account at any of them: `otherLibrary`, nothing more signed or published. | — | Switch the selector at each of the four points; assert no marker, record not `admitted`, and for the first two that nothing was signed. Switch back; the join completes. |
| C6 | Record `granted` and saved pointer | Check the digest; open. | Grant present: ask a Home with the member key. Yes: reread the selector, record `admitted`, write the marker, joined. No, or unreachable: `pendingAdmission`. No grant: `unknown`. | Home offline: `pendingAdmission`, never joined. Home says yes: joined only after the marker reads back. |
| C7 | Record `admitted`, no marker | Open. | Reread the selector; write the marker; joined. | Kill between `admitted` and the marker; relaunch; the marker is written and the app is joined. |
| C8 | Marker naming the account, same saved pointer, record `admitted` | Open; joined. A selector naming another account: a note, nothing taken. | Joined. | Steady state with the same and with another selector. |
| C9 | **Legacy:** empty marker, saved pointer, no record | Open as joined. | Ask a Home. Yes: record `admitted`, and the marker rewritten to name the account. Unreachable: stays joined, asked again next pass. No: `pendingAdmission`. A legacy device whose stored request is gone stays joined without the upgrade. | State written by the earlier release opens with no new screen in each of the three answers. |
| C10 | **Legacy mid-join:** saved pointer, no record, no marker | Read the stored request **before** the library opens. Missing: `unknown`. Then open. It is **not** restarted as a new join. | Waiting: record `requested` with that digest. A grant: `unknown`. | Earlier-release mid-join state resumes with its own request; no second request is made. |
| C11 | Passkey journal `admitted` and its saved pointer, no record | The journal becomes record `admitted`; then as C7. | As C7. | Journal at `admitted` yields a joined app with a record and a marker. |
| C12 | Passkey journal unfinished or unreadable, no record | The passkey join screen owns it. The machine starts nothing else. | — | An unfinished and an unreadable journal each leave every other file untouched. |
| C13 | Record or saved pointer, no marker, selector names another account | `otherLibrary`. Nothing written. | Never joins while the selector names another account. | Covered with C5. |
| C14 | Record `admitted`; the marker write failed this pass | A plain problem: "couldn't save its progress". Not joined. No share address is saved. | Next pass: as C7. | Fail the marker write once; assert not joined, then joined on the next pass. |
| C15 | Any `unknown` combination of §4 | Nothing written, signed or asked. Sync stopped. The library and the queue drain closed. | — | One case per bullet of §4, each asserting no file changed. |
| C16 | **State written by an existing host:** record `requested` or `approving`, and this device's grant is already in the library | Resumes **without signing again**. The stored request must hash to the record's request digest before the session opens. Missing or different: `unknown`, nothing opened or signed. Then the session is restored. | The session is no longer waiting for approval, so the grant branch runs. The record must be valid, name this account and be at `requested` or later, and the stored request must match the digest again; otherwise `unknown`. Then sync, and ask a Home with the device's member key; no passkey is used. Yes: reread the selector, record `admitted`, then write the marker. No, or unreachable: `pendingAdmission`, and the same next pass. | Kill after the grant is stored and before `granted` is saved, from `requested` and from `approving`. Relaunch: one grant in the library, and the app joins. |
| C17 | **New-format state:** record `requested` or `approving`, and a grant is present | `unknown`. In the new format, signing, storing and recording `granted` are one recorded unit (admission design §3.5, `verified`), so this half-state is damage. It is not repaired. | — | Write the half-state into a new-format store; assert `unknown` and that no file changed. |
| C18 | Record `opening`, or no record, and a grant is present; or record `granted` and no grant in the library | `unknown`, in either format. | — | One case each; assert no file changed. |

**C16 is confirmed against the existing host's code.** It is deliberate there: the save of `granted` after an
approval is allowed to fail, because `approving` settles the same way on the next pass, and a crash-point test
covers it. The approval step refuses to run unless the session is still waiting for approval, so nothing is signed
twice.

**A gap C16 carries over.** The existing host never reads which request a grant names. It checks that the stored
request matches the record's digest, and otherwise relies on the SDK's judgement that the library holds this
device's grant, and on a Home's answer for the member key. In the SDK today that judgement is made by member ID:
`me()` looks the session's own ID up among the members of the verified history
(`crates/colophon-core/src/v05/account/read.rs`), and the Swift session leaves `waitingForApproval` as soon as
that standing is known (`swift/Sources/ColophonSession/SessionWorker.swift`, `build`). Neither reads the request
a grant was made from. So a grant issued for an earlier request of the same member is accepted, and the row
resumes on it. No test asserts this either way. The kit should not rely on it: binding the grant to the exact
request whose digest the record holds is a new requirement on the core (§9) and a question for review (Q2).

Rules that hold across the rows:

- **Only `joined` attaches the library**, drains the queue (which signs), or asks for sync. Every other state
  detaches them.
- **A failed write** of the record, the pointer or the marker stops that pass with a plain problem or leaves the
  earlier stage in place. The next pass reads the disk again. Nothing is claimed that was not written and read
  back.
- **The stored request is read before the library opens** wherever a saved pointer exists. The SDK makes a new
  request when one is missing (`OwnRequest.ensure`, admission design §1.2), and a new one could never be confirmed
  against the grant a Home holds.
- **State from earlier releases is specified by rows C9 to C12**, not by a host-supplied reader. The kit reads
  those exact layouts and never rewrites what it cannot read.
- **Adoption is a stated step.** Rows C7, C9 and C11 reach `admitted` from layouts that have no generation in the
  admission store, which §3 would otherwise call `unknown`. For an account with a Home, the pass first adopts the
  layout through the admission store's legacy transaction (`adoptLegacy`, admission design §3.11). The adopted
  join record carries the digest of the recovered stored request. The live-generation check of §3 applies only
  after adoption has committed; a pass on which it did not commit behaves as the row says and tries again.

### 5.2 Queue rules

Items the person hands to the app from outside (a shared link, an import) are queued by a process that never
signs. Each rule is one test.

| # | Rule | Test |
| --- | --- | --- |
| Q-1 | Each queued item records the account whose address was valid when it was queued. Queueing never fails because the join is unsettled. | Queue in every state of §4; each item carries an account. |
| Q-2 | The drain adds an item only when its account is the joined account. | Items for two accounts; only the joined account's are added. |
| Q-3 | The drain goes one item at a time. Before each, the state must still be `joined`, for the same account, over the same session. The check and the write are one unit with nothing awaited between them. | Change the state between two items; the second is not signed. |
| Q-4 | An item is removed from the queue only once it is durably in the library: written now, or found there after an interrupted write. | Kill after the write and before the removal; no duplicate and no loss. |
| Q-5 | The inbox is bounded (128 items in the existing host). The bound is unchanged by a held item. | Fill the inbox; the bound holds. |
| Q-6 | Items for another account stay queued, are never signed into this library, never removed and never reassigned. They are counted, all of them, for a note to the person. They never crowd out items that match: the whole staging area is read on each drain. | 200 mismatched items and one match; the match is added and the note says 200. |
| Q-7 | An item that does not decode is discarded without a notice. | A corrupt file is removed and nothing else changes. |
| Q-8 | **Legacy unbound items.** An item queued by the earlier release records no account. On a device in the legacy joined state (C9) every unbound item is marked for the saved pointer's account, with no scan limit, and then drained as usual. The legacy state is left only on a pass where marking finished with none left. On any other device an unbound item is kept, never added, and counted in the note. | Kill between marking and the upgrade; the next launch is still legacy and marks the rest. |
| Q-9 | Marking under Q-8 is done under the queue lock and is persistent per item: an item once marked stays marked. | Two processes mark at once; each item is marked once, for one account. |
| Q-10 | The address that outside processes queue to stays available in every state other than `joined`, once one was saved. A pass that fails saves no new address (C14) and removes none. | Queue in every state of §4 after a failed pass; the item is accepted. |
| Q-11 | Before sync is requested, one final check: the state is `joined`, for the same account, over the same session. | Change the account after the drain and before the sync request; no sync is requested. |

**Stated limit.** With §9 rule 5 in place, only a write whose outbox row had already committed when the state
changed completes. Until the admission store carries the join record (§14.1), the limit carried over from the
existing host stands instead: one write that had already started when the state changed can complete.

---

## 6. Step B1: the passkey flow as it is today

### 6.1 The flow and its sheets

Given an account and a Home's base, a new device runs these steps. Verified in `ColophonJoin.swift` and the
admission design §1.1 and §4.3.

| # | Sheet | Why |
| --- | --- | --- |
| 1 | Identify | A get with no allowed credential, over a body the device chose and sent nowhere |
| 2+ | History read | One `colophon.history.read` call per 64-entry page, each its own assertion; one more read when the owner key ID is not supplied and the first candidate signing point is the wrong one |
| 3 | Slot unlock | A get that evaluates the PRF with the slot's salt |
| 4 | Grant | A get with user verification that signs the grant |

So a new device sees **four sheets or more**. This is the design for now.

**Why two sheets is not reachable under the current protocol.** The first draft claimed a floor of two. It does
not hold:

- A `colophon.history.read` call's challenge commits to the account, the signer's public point, the Home's base,
  `asOf` and the exact path (spec §12, call binding; the Home checks method, path and body digest). None of that is
  known until a discoverable assertion has returned and the credential has been resolved. One assertion cannot both
  discover the credential and authorise a read.
- A call cannot be reused for another page. The request binding refuses it, and so does the replay store (spec
  §12.4).
- A read of several pages under one assertion would be a new Home route with its own scope, cursor, expiry and
  replay key. That is a protocol change, not an SDK optimisation (§15).
- The grant cannot merge with the unlock. Its bytes include `shares` built from what the slot holds, so the slot
  must be open before the grant's challenge exists.

**The one saving available without a protocol change.** The slot's salt is public, authenticated history data,
random when the slot is built and not derivable. Where the device holds a **salt hint** before the first history
assertion (carried with the account and Home, for example in an invite), a history assertion may also evaluate the
PRF with it. The output is used only once the verified history contains that exact current slot; a wrong hint only
fails. This folds the unlock into a history assertion and saves **at most one sheet**. It saves none where the
library had to be found from the credential, because no hint exists before the first assertion.

**SDK requirement.** The identify get of step B0 (§2.3) and sheet 1 are the same ceremony: a local body,
sent nowhere. The history read should accept an identify result it is handed, so the person is not asked twice.

### 6.2 Which account

A verified history proves that **the credential controls the candidate account**. It does not prove that the
candidate is **the person's account**.

- What it does prove. A party that holds only the passkey's public descriptor cannot fabricate a history that
  qualifies: the genesis and every controller addition need a possession signature, and an openable slot needs the
  PRF output.
- What it does not. The same passkey may control any number of accounts (spec §3.3). Someone who can get the
  person to sign through an allowed origin can create a decoy account that the passkey controls and whose keys
  they also hold. Anything that steers the device to the decoy (a hint, a lookup, an address) then passes every
  check, and the person saves private records into a library an attacker can read. A second account the person
  made by mistake gives the same wrong outcome with no attacker.

Rules:

1. The account comes from one of two sources only: an **authenticated binding of credential to account made when
   the credential was registered or added**, or **the person's explicit confirmation** of the account. No such
   binding exists today (§15), so in this design the person confirms: by opening an invite, by entering or
   scanning the library's address, or by choosing a named library on a screen.
2. A user handle is a hint for what to offer (spec §17.4). It is never the confirmation.
3. More than one candidate account, or none from a trusted source: automatic admission stops in `needsLibrary`.
4. Before any authority signature, the device verifies the history from seq 1 against the account ID, requires
   that it names the asserting credential as a current controller, and requires fresh signed heads from
   **`headQuorum` current Homes**, each fetched from that Home's own base (spec §13.4). One Home can show a valid
   history that it cut short.
5. A hint or address that leads nowhere is never treated as "no library". Step B1 then stops; it never leads to
   creation.

---

## 7. Creating a library

Creation starts only when the person chooses "Start a new library" (§2.6), on a platform with a selection store.

### 7.1 The selection store

The device selector is one row in a small **selection store** that every entitled app on the device can open.

- It must meet the contract of the admission store (admission design §3.2): compare-and-set, linearizable across
  every process that opens it; success reported only once durable; no commit visible before it is irrevocable;
  anything unrecognised fails closed. On Apple platforms that is SQLite in WAL mode in the shared container.
  File-and-lock designs are rejected for the reasons given there.
- It holds the selector row, a list of **quarantined** candidates (§7.3) and a list of **released** libraries
  (§7.6). It holds no records and no keys. It is not the shared record store of §15.
- A store this app cannot open, cannot read, or finds in a newer format is `unreadable`: `unknown`, and nothing is
  created.

The row is one of:

| State | Fields | Meaning |
| --- | --- | --- |
| absent | — | No library selected and no creation under way |
| `claimed` | candidate ID, configuration digest, holder, epoch, heartbeat, version | One app is creating. No genesis is recorded as durable. |
| `genesisDurable` | the above, and the account ID | The holder's own storage durably holds the genesis and first `rekey` of that account |
| `selected` | account ID, the holding app, the library's Home bases, version | This device uses that account |

- **Candidate ID.** 128 random bits. Key names and the candidate's directory are derived from it, as generation
  names are (admission design §3.3).
- **Configuration digest.** SHA-256 over the canonical genesis configuration: the label, the namespace list
  (distinct, sorted, at most 64, spec §8), the keyring and policy, and the Home list.
- **Holder.** The app's identifier and a process incarnation: boot ID, process incarnation and a random value, as a
  lease holder is identified in the admission design §3.6.
- **Epoch.** An integer raised by every takeover and every resume.
- **Heartbeat.** A counter. While the row is `claimed` or `genesisDurable`, the holder increments it every 15 s of
  its own monotonic time, by a compare-and-set on candidate ID, epoch and holder.
- **Version.** An integer raised by every write to the row, the heartbeat included. Every compare-and-set below
  names the exact version it read.
- **Home bases.** Kept current by the holding app. Like the whole row they are a hint: they tell a second app
  whether to offer `continue` or `heldByAnotherApp` (§2.2), and they authorise nothing.

`selected` is the device selector. There is no separate pointer file to write after genesis, so there is no window
between "genesis done" and "pointer written". A `selected` row carries no epoch: nothing after selection is fenced
by this store (§7.2).

### 7.2 The machine

| Step | Action | Compare |
| --- | --- | --- |
| K1 | One transaction: insert the row as `claimed` with a new candidate ID, the configuration digest, the holder, epoch 1, heartbeat 0. | The insert fails if a row exists. |
| K2 | Create the owner and member keys under names derived from the candidate ID. Build the genesis and first `rekey`. Write them to the candidate's directory in the holder's own storage and sync. | None that fences. The holder checks candidate ID and epoch before each write only to stop early. |
| K3 | One transaction: set `genesisDurable` with the account ID. Reported only once durable. | State `claimed`, candidate ID, epoch, holder, version. |
| K4 | Read back, writing nothing: reread the row; verify that the digest of the genesis in the candidate's directory is the recorded account ID; ask whether the candidate's keys exist (§9, the "exists" query). | — |
| K5 | One transaction: set `selected` with the account ID, this app and the configuration's Home bases. | State `genesisDurable`, candidate ID, epoch, holder, version. **The point of effect of creation.** |

**Nothing is published inside the machine.** Before K5 commits, creation has no effect outside the holder's own
storage and the selection store: no session is opened, no Home is contacted, no join record is written. So no
effect needs a fence that spans two stores, and the earlier revision's publish step under "the admission outbox's
epoch" is removed.

**After K5** the holding app is an ordinary app on a device whose selector names its library (§2.2, case A0). On
this pass and on every later pass until done, it:

1. writes its join record at `admitted` with the joined flag (the creator is the account's first member; there is
   no admission to wait for);
2. where the configuration has Homes, adopts the candidate as the account's live generation in the admission
   store;
3. opens the session and publishes the genesis and first `rekey` as ordinary outbox work (admission design §3.6).

Each of these rolls forward idempotently: a pass that finds it done does nothing. A crash between K5 and any of
them leaves a selected library whose follow-up work the same app finishes at its next launch.

**What is fenced, and what is not.**

- K3 and K5 are compare-and-sets. A holder that lost its claim cannot make its candidate `genesisDurable` or
  `selected`.
- **K2 is not fenced.** A process can be suspended after any check and resume after a takeover, so writes made
  before a takeover, and writes a suspended holder completes afterwards, do land in its own storage. A holder that
  loses its claim may therefore hold a complete genesis and first `rekey`. **That is a valid account**: it
  verifies, and its keys exist. It is not damaged and it is not "not a library". It is an **unselected** account
  in one app's private storage. The takeover lists its candidate as **quarantined**; this machine never opens,
  publishes or selects a quarantined candidate; and nothing here deletes it (Q7).

**Guarantee.** Among apps that resolve the same readable selection store, every change of the row is one
transaction of that store, so the changes are totally ordered; at most one account is `selected` at a time; and a
row that creation set to `selected` names an account whose genesis was durable in the holder's storage at K3 and
verified at K4.

**Not guaranteed.**

- "No second genesis." See K2 above.
- Anything against an entitled writer. Every app, extension and older build with the entitlement can write the
  store, and all of them are inside the trust boundary. One that removes or rewrites the row can lead a second app
  to create (§13 case 10). That is stated, not prevented.

### 7.3 Crashes, contenders and takeovers

**Judging a holder dead.** An observer reads the row and notes the heartbeat value. It may act only when one of
these holds:

- the holder's boot ID differs from the observer's own; or
- the heartbeat value has not changed for 60 s of the observer's own monotonic clock.

Wall-clock time is never compared (admission design §3.6).

**Takeover** is one transaction. It compares the state (`claimed` or `genesisDurable`), the candidate ID, the
epoch, the holder, **the exact heartbeat value the observer watched** and the version. It writes a new candidate
ID, the new holder and its configuration digest, epoch + 1 and heartbeat 0, and it lists the old candidate as
quarantined, with its account ID when one was recorded.

A holder that resumes and heartbeats before the takeover commits changes the heartbeat and the version, so the
takeover's compare fails and the observer starts observing again. A compare on candidate ID and epoch alone would
not have that property.

**Resume** is the same compare, by a new incarnation of the app that holds a `genesisDurable` candidate whose
files and keys verify. It keeps the candidate and writes the new holder, epoch + 1 and heartbeat 0.

| Situation | Seen by | Result |
| --- | --- | --- |
| The insert at K1 fails | A contender | It reads the row. Same configuration digest: it waits, showing progress, and enters step A when the row reaches `selected`. Different digest: `configurationConflict` (§7.4). It never races. |
| The holder died in `claimed` | The same app, relaunched | Takeover, once the earlier incarnation is judged dead. Then K2 with the new candidate. |
| The holder died in `claimed` or `genesisDurable` | Another app | Until the holder is judged dead: wait, as a contender. Then takeover. This is safe in `genesisDurable` too, because nothing was published and no join record exists before K5; the old candidate becomes a quarantined, unselected account. |
| The holder died in `genesisDurable` | The same app, relaunched, with the candidate's files and keys readable | Resume, then K4. |
| The holder died in `genesisDurable` | The same app, relaunched, with the candidate's files or keys missing or not verifying | Takeover with a new candidate. Missing is decided by the "exists" query; unreadable is `unknown`. |
| A holder resumes after a takeover | The old holder | Its K3 or K5 compare fails. Its candidate is quarantined (§7.2). It then reads the row and behaves as a contender. |
| The holder crashed after K5 | The same app, relaunched | Case A0 of §2.2: the follow-up work of §7.2. |
| The holding app of a `selected` row is not installed, or was removed and reinstalled | Any app | §7.6. |
| The selection store cannot be read | Any app | `unknown`. |

The person who started a creation and sees it taken over is told so: "Your library was set up by another app on
this device", then step A.

Admission leases do not provide any of this. A lease only delays deletion (admission design §3.6). The same
division holds here: the heartbeat decides when a takeover may be tried, and the compare-and-set at K3 and K5
decides whether a stale holder's work can take effect.

### 7.4 Configuration and namespaces

- **Any differing field is a conflict.** A contender whose configuration digest differs from a live holder's
  stops in `configurationConflict` (§4). The digest does not say which field differs (label, namespace list,
  keyring and policy, or Home list), and the contender does not guess. It does not race, and it does not create a
  second library. The state ends when the row changes: at `selected` the contender enters step A; after a
  takeover it compares again.
- A takeover replaces the configuration digest with the new holder's. The conflict rule protects a live holder,
  not a dead one.
- Namespaces are fixed at genesis, at most 64, and never removed (spec §20). Adding one later is deferred (Q8).
- Every app of one developer supplies the same canonical namespace list to the kit.
- An existing library whose namespaces do not cover what an app declares: that app stops in `cannotHold` and
  creates nothing. Moving such a library to a successor account is separate work (Q9).

### 7.5 What the person is told

"Start a new library" is not one tap.

- **No Home.** A library with no Home is created only by explicit choice: the Swift session refuses an empty Home
  list unless the host sets `createWithoutHome` (§1). The kit sets it only on this path.
- **Warnings.** Before anything is written, the creation screen states, in words, each warning the spec requires
  for what is about to exist (spec §6.4). For a library created on one device with one device-held owner key and
  no Home, that includes at least: the account has no Home; losing this one key leaves no control quorum; every
  control key is on one device.
- **What could not be checked.** The screen says that a library made on another device will not be found
  automatically, and names any question that was not answered (a cloud folder that could not be checked, §2.6).
- **One app.** For a library with no Home it says that the library lives in this app, and that removing the app
  removes the library from the device (§7.6).
- **Passkey.** Creation does not require a passkey. Offering one is where the warnings point.

**Signed.** Genesis and the first `rekey`, by a device-held owner key, at K2. They take effect on this device at
K5 and are published afterwards, if the configuration has Homes.

### 7.6 Stranded rows: releasing a library whose app is gone

A person may delete the app that created a library with no Home. Its records were in that app's own storage, so
they leave the device with the app. The row stays, because the shared container outlives one app. Without an exit
every other app would show `heldByAnotherApp` for good. This section is that exit.

**Detecting it.** Two cases, both called `stranded` (§4):

| Case | Evidence | Seen by |
| --- | --- | --- |
| The holder is not installed | The row is `selected`, has no Home base, and names another app; the adapter's `holderInstalled` input answers `notInstalled` | Any other app |
| The holder's storage is gone | The row is `selected`, has no Home base, and names this app; every item of this app's own state answers `absent` (join record, joined flag, saved pointer, held files), none `unreadable`, and the candidate's directory is absent | The reinstalled app |

- `holderInstalled` answers `installed`, `notInstalled` or `unknown`. On `installed` and on `unknown` the state is
  `heldByAnotherApp`, with "open that app" and the way to add a Home; release is not offered. How each platform
  answers is to be verified (Q4). A platform that can only answer `unknown` has no exit yet.
- Neither case is proof. An app can be reinstalled a second later, or restored from a backup with its files. The
  rules below are safe when the evidence is wrong.

**What the person is told.** "Your library was kept in *(the app's name)*, which is not on this device any more.
Its contents were stored inside that app. If you removed the app, they were removed with it, unless you have a
backup. You can stop using that library on this device. Nothing will be deleted." The one action is "Stop using
that library on this device", with a confirmation. The reinstalled app says the same of itself.

**Release** is one transaction of the selection store. It compares the exact row it showed the person: state
`selected`, the account ID, the holding app and the version. It appends an entry to the **released** list
(account ID, the app that held it, the app that released it) and sets the row to absent. It does nothing else:

- it deletes no file, no key and no record, in any app's storage;
- it merges nothing and moves nothing;
- it creates nothing. The releasing app is then on the choices screen of §2.6, where creating a library is a
  further, separate choice.

A released entry is a permanent tombstone. It is never removed by this design.

**What happens to the stranded library's records.**

- Where the app was deleted, the operating system removed its storage, and the records are gone from the device
  unless a backup holds them. Nothing in this design did that, and nothing here can undo it. Keys of the library
  that outlive the app (a keychain item can) are left where they are.
- Where the evidence was wrong and an app still holds the library, its records and keys are untouched. On its
  next selector reread (§9 rule 4) it finds its own account on the released list and stops in `releasedHere`
  (§4): "This library was released from this device. Nothing was deleted." It starts no new work. It may hold the
  library closed for as long as the person likes.
- From `releasedHere` the person may choose "Use this library on this device again". That **reclaim** is one
  transaction: it requires the row to be absent and the account to be on the released list, and it inserts
  `selected` for that account and this app after the same read-back as K4. If the row is not absent, another
  library is selected or being created, and the state is `otherLibrary` (§7.7). Nothing is merged.

**Why this is safe.**

1. It changes one row. The worst outcome of a wrong release is that the device stops pointing at a library that
   still exists, which the holding app reports and the person can reverse while no other library is selected.
2. It is always the person's choice, shown with the name of the app, and offered only on evidence that the holder
   is gone. An app that is installed is never released from under the person; they are sent to it.
3. The tombstone means a holder that returns cannot continue as if nothing happened, and cannot find the selector
   `absent` and take it for a first run. It stops in a named state.
4. The ordering guarantee of §7.2 is unchanged: release and reclaim are ordinary transactions of the same store,
   and a later creation is an ordinary K1 insert against an absent row.
5. Work the returning holder had already committed for its account stays that account's work (§9 rule 5). It is
   never signed into, moved to or mixed with a library created after the release.

**Limits.** A library with a Home is not released here: a second app joins it (§2.2, A4), and leaving it is the
question of `otherLibrary` (Q10). A row in `claimed` or `genesisDurable` needs no release: it is taken over
(§7.3). Whether a quarantined candidate or a released entry is ever removed is open (Q7).

### 7.7 Two existing libraries

Two libraries are never merged or switched silently. A device that holds one and is shown another lands on
`otherLibrary`. What the person may do there is not designed (Q10).

---

## 8. A second app on the same device

### 8.1 A library with no Home: one app per library

With a Home, each app is its own member with its own generation and syncs through the Home. Without one, a second
app would need somewhere to read and write the same records.

**For now the design is one app per library until a Home exists.** A second app that finds a selected library with
no Home stops in `heldByAnotherApp`, with a plain explanation and the way to add a Home. It creates nothing.
Where the app that holds the library is no longer installed, the state is `stranded`, and the person may release
the row (§7.6).

A record store on the device shared by several apps is not specified here (§15). What the code shows today does
not support one:

- `FolderMedium` publishes each batch through a journal under an exclusive `flock` inside file coordination, and
  is documented for an app and its extensions ([session.md](session.md)). `FolderFiles` takes that lock blocking,
  with no timeout (`swift/Sources/ColophonKitStorage/FolderFiles.swift`).
- Swift checkpoint caches live in each app's private container (§1). Device secrets are keyed by account ID, but a
  keychain item is shared between two apps only through a common access group, never by its name.
- Nothing in the repository tests or claims several host apps on one store.

### 8.2 A library with a Home: the comparison stays

The second app joins as any new member does. It makes its request, and an app that holds a controller approves it
after the person compares six digits between the two apps (spec §7.3, §9.1). The join then runs as an admission
attempt: `granted`, the Home's confirmation, promotion.

The first draft proposed dropping the comparison between two apps on one device. **That is withdrawn. It is a
change to the trust model.**

- A file in the shared container proves only that **some entitled writer** wrote it: any extension, any older
  build, any app with the entitlement.
- The request's own signature binds the account, the terms and the member key. It does not bind the app that wrote
  the file.
- The protocol accepts a confirmed pairing, or the self-approval rule for a device's own stored envelope (spec
  §9.1, admission design §4.9). A file handed from one app to another is neither.

How the two apps exchange the request (a file in the shared container, a link) is a transport only. The comparison
authenticates it.

The delegated approval key of the first draft is removed from this document (§15).

---

## 9. Write-ahead record rules

One join record per app decides every step (§3). The rules are those of the existing host join.

1. **Written before the step it names.** The join record is written before the first persistent or signing step of
   each stage. The stored request is checked against the digest in the record before anything that could make a
   new one: opening the library, asking a Home.
2. **Unreadable is never absent.** A file, row or key that exists but cannot be read stops in `unknown`. Defaults
   are never substituted. This covers the selector, the join record, the marker, the saved pointer, and the key
   "exists" query. `unavailable`, `presentNotReadable`, `noAnswer` and `unsupported` are not `absent` either (§2.1).
3. **`joined` is claimed late.** A library that holds this device's grant is `joined` only after a Home confirms
   the member when asked with this device's member key, or the join record already says `admitted`; and then only
   once the joined flag is written and reads back. For a library with no Home, see Q1.
4. **The selector is reread.** Before the first signature; after the stored request is read; after every wait up
   to publishing, including the wait that ends with the grant signed; before publishing; and before the marker is
   written. Another account at any reread stops in `otherLibrary`, and this app's own account on the released list
   stops in `releasedHere` (§7.6). No new work is started after either. What may still complete is in rule 5.
5. **A write names the account it was made for, and the session can refuse it at the point of effect. The
   selector is advisory.**
   - Today `ColophonSession.perform(_:observed:)` takes an observed revision only, so a host's check and the SDK's
     signature are not atomic.
   - **Required** (a new, transactional requirement on the SDK; it lands with the admission store, §14.1): every
     write carries the account it was prepared for and the join record's version. The outbox commit (admission
     design §3.6) compares, in the same transaction, the generation's manifest account, the join record's stage,
     which must be `admitted`, and the joined flag held in the same store (§3). A mismatch discards the signature.
     The commit does not compare a stage called `joined`, which does not exist, or a marker file, which it cannot
     read atomically.
   - **The selector is not in that transaction.** The alternative considered was a selector generation compared
     in the outbox commit. It is not taken:
     - the selection store is another store, in another container, written by other apps. No commit is atomic
       across the two: SQLite does not commit attached databases atomically in WAL mode, and Android and the web
       have no shared store at all;
     - a copy of the selector's generation kept in the admission store could be compared atomically, but it is
       only as fresh as the last reread. It would add a field and close no window;
     - the selector is not authority. A write for account A by an admitted member of A is valid work of A wherever
       the selector points.
   - **Consequences, stated plainly.** A write for account A can commit **after** the selector moved to B, not
     only before. It can then be stored and published to A's Homes like any other work of A. The exposure is the
     work begun since the last reread: one queued item under Q-3, or one step between the rereads of rule 4. Such
     a write stays A's. It is never signed into B, moved to B or shown in B. The selector change stops new work at
     the next reread; it does not recall work in flight.
6. **The detection machine deletes nothing.** Deletion belongs to the admission design (§3.8), under its manifest
   checks, and applies to attempts and generations. It never touches the selector, a join record, a marker, a
   queue, or a quarantined candidate.

**Also required of the SDK** (unchanged from the first draft, verified in the admission design §1.2):

| Requirement | Today | Needed |
| --- | --- | --- |
| The UI kit mounts the WebAuthn presentation context | The host must apply `View.webAuthnPresentation` itself; without it every ceremony throws `unsupportedHere` (`SystemWebAuthnCeremonies.authorize`). | The first-run kit mounts it. |
| A request call that never regenerates silently | `OwnRequest.ensure` writes a new request when the file is missing. | Met by the admission design: `AdmissionAttempt.request()` returns bound bytes. |
| A grant bound to the recorded request | A member's standing is found by member ID (`crates/colophon-core/src/v05/account/read.rs`, `me()`); the request a grant was made from is not compared. | The core reports whether this device's grant names the request whose digest the join record holds, so the kit can require it (§5.1 C16, Q2). |
| A key "exists" query | `KeychainKeys.withKey` and `KeystoreKeys.materialize` create a missing key on first use. | A query that answers present, absent or unreadable and creates nothing. |

---

## 10. What a Home carries (uncommitted integration note)

This section commits to nothing. Plans are out of scope, and this repository has no wire or host design for a
per-namespace answer from a Home. The `entitled` value of a cell ([hosts-06.md](hosts-06.md)) is derived from
grants and is a different thing.

Two rules bind first run whatever is designed later:

- No first-run decision in §2 depends on what a Home carries.
- A record a Home does not carry is still written locally.

---

## 11. Platforms

| | Apple (iOS, iPadOS, visionOS, macOS) | Android | Web |
| --- | --- | --- | --- |
| Selection store | SQLite in the App Group container | No shared container between apps. A provider protected by a signature-level permission is one candidate; not designed (Q3). Until it is, the selector is `unsupported`. | None. The browser is always a new device. |
| Step A | Yes | When Q3 is settled | Never |
| Step B0, presence (§2.3) | AuthenticationServices, no allowed credential, immediately-available option. A credential, or `noAnswer`. | Credential Manager, no allowed credential; the immediately-available preference belongs to the host's `CredentialClient`. A credential, or `noAnswer`. | Not asked automatically |
| Proof that no passkey exists | None (§2.1) | None (§2.1) | None (§2.1) |
| Relying party association | Each app listed in the relying party's associated-domains file | Each app listed in the relying party's asset links; the WebAuthn origin is `android:apk-key-hash:` of the signing certificate (`apkKeyHashOrigin`) | The page's origin |
| Step C | The person's cloud folder | Not designed; `unsupported` | Never |
| Automatic creation | Never | Never | Never |
| "Start a new library" (§2.6) | Offered, by the person's choice | Not offered until Q3 is settled | Not offered by this design; when designed, always with a Home |
| Release of a stranded row (§7.6) | When `holderInstalled` can answer (Q4) | When Q3 is settled | Not applicable |
| Requires a Home | No | No on one device; yes across devices | Always |

Creation is the person's explicit choice on every platform. The earlier revisions made that a special rule for the
web; it is now the only rule.

**macOS.** The shared container and the keychain access group are separate protections, each enforced through its
own entitlement; a build that is not sandboxed does not thereby lose the second. Any path that trusts the shared
container or a shared keychain item is conditional on the build's validated code requirement and on both
entitlements. A build without them treats the selection store as `unsupported`.

A passkey's `authorityOrigins` must include the origin of each app that signs authority entries with it (admission
design, scope). An app missing from the association file or from those origins cannot take step B1.

---

## 12. Where it lives

| Layer | Holds | Does not hold |
| --- | --- | --- |
| Rust core | The detection order, every state in §2 and §4, the rows of §5, the machine of §7, the rules in §9, the refusals. Pure: inputs in, state and effects out, as the now-playing machine ([now-playing-core.md](now-playing-core.md)). | UI, storage, platform calls, clocks it reads itself |
| Platform adapter | Answers the inputs below with typed results. Carries out effects in order. | Any decision |
| UI kit (SwiftUI, Compose, web component) | One screen per state. Mounts the WebAuthn presentation context. | Any rule |

Adapter inputs. Every one can also answer `unreadable`, `unavailable` or `unsupported`, and none of those is ever
mapped to an absent value.

| Input | Typed result |
| --- | --- |
| Device selector | `absent`, `claimed(candidate, digest, holder, epoch, heartbeat, version)`, `genesisDurable(…, account)`, `selected(account, app, homes, version)`; and the released list |
| Passkey presence | `credential(id, userHandle?)`, `noAnswer(reason)`. The reason is for diagnostics; no reason means absence. |
| Cloud folder | `absent`, `libraries([account])`, `presentNotReadable` |
| Account resolution | `confirmed(account, home, source)` where the source is an invite, an entered address or a chosen folder; `none`; `several` |
| Own state | join record, marker, saved pointer, stored request digest, grant present, held files: each `absent`, a value, or `unreadable` |
| Legacy state | `none`, `emptyMarker(pointer)`, `midJoin(pointer)`, `passkeyJournal(admitted or unfinished)`, unbound queue items |
| Creation claim | results of K1, K3, K5, takeover, resume, release and reclaim: `committed`, `exists(row)`, `fenced` |
| Holder liveness | `alive`, `deadByObservation(heartbeat)`, `otherBoot` |
| Holder installed | `installed`, `notInstalled`, `unknown` |
| Home confirmation | `confirmed`, `notConfirmed`, `unreachable`, `refused(code)`; and the heads of `headQuorum` Homes: `fresh`, `stale`, `unreachable` |
| Namespace compatibility | `covers`, `lacks([namespace])` |

A host app supplies: its name, its art, one sentence of copy, the canonical namespace list, and an
accessibility-identifier prefix. Existing host identifiers keep working through that prefix and a host-supplied
map.

Test hooks (forced states, a state gallery, fixture adapters) are compiled out of release builds.

---

## 13. Attack and failure cases for review

| # | Case | Expected |
| --- | --- | --- |
| 1 | The selector is changed between a read and a signature | The selector is advisory (§9 rule 5). §9 rule 4 rereads at each named point, and another account there stops in `otherLibrary`: no new work is started. A write whose last reread came before the change may still commit, and be published, as the first account's work. The outbox commit refuses a write whose account is not the session's. No write is ever signed into the newly selected account. |
| 2 | A passkey that controls a decoy account, or a second account made by mistake | The history verifies, so verification is not the defence. The account must come from the person's confirmation (§6.2). Several candidates or none: `needsLibrary`. |
| 3 | One Home serves a valid, truncated history | Heads from `headQuorum` current Homes are required before any authority signature (§6.2 rule 4). |
| 4 | Two apps start creation together | One K1 insert commits. The other waits, or stops in `configurationConflict` on any differing field (§7.3, §7.4). Test with a kill at each of K1 to K5. |
| 5 | The creating app dies before K5 | Takeover by observation, comparing the heartbeat value observed; the old candidate is quarantined; a resumed holder fails K3 or K5 (§7.3). Nothing was published. The device is not stuck. |
| 6 | A holder resumes and heartbeats while an observer is about to take over | The takeover's compare on heartbeat and version fails; the observer observes again (§7.3). |
| 7 | The creating app dies after K5 | The same app finishes the follow-up work at its next launch (§7.2). Others: `continue`, or `heldByAnotherApp` with no Home. |
| 8 | The app that holds a library with no Home is deleted | Other apps: `stranded`, with a person-chosen release that changes one row and deletes nothing (§7.6). |
| 9 | A library is released while its app still holds it | That app stops in `releasedHere` at its next reread, with its records untouched; the person may reclaim while no other library is selected (§7.6). |
| 10 | An entitled writer (an extension, an older build) writes or removes the selector, or forges a release | The selector is a hint. A false account cannot be joined: the approving app holds no controller of it and the comparison fails. A removed selector or forged release can lead a second app to offer creation, which the person must still choose; any entitled writer is inside this trust boundary, and that is stated, not prevented (§7.2). |
| 11 | A request file is placed in the shared container by an entitled writer | It is approved only after the six-digit comparison in the app that made it (§8.2). |
| 12 | A replayed approval | The request is bound to its envelope; a confirmed pairing is spent by one approval and expires after 600 s (admission design §4.9). |
| 13 | A record is unreadable | `unknown`. Nothing written, signed or deleted. |
| 14 | A passkey get is dismissed, fails, or finds nothing | `noAnswer`. The screen stays. Nothing is concluded, and nothing is created (§2.1). |
| 15 | The cloud folder has not downloaded, or cloud storage is unavailable | `presentNotReadable` or `unavailable`. The person is told the folder could not be checked; creation remains their explicit choice (§2.6). |
| 16 | A passkey answers and no library is confirmed | `needsLibrary`. Creation is not offered (§2.5). |
| 17 | A queued item made for one account is drained after the join changed | Q-2, Q-3 and §9 rule 5: kept, not signed. |
| 18 | A stopped app holds a folder lock | Not reachable in this design: one app per library with no Home (§8.1). |
| 19 | A crash between signing a grant and recording `granted` | Rows C16 and C17 (§5.1): state written by an existing host resumes without signing again; new-format state is `unknown`. |
| 20 | A grant for an earlier request of the same member | Accepted today, because standing is found by member ID (§5.1, C16). Binding the grant to the recorded request is a requirement (§9) and Q2. |

---

## 14. Dependencies and open questions

### 14.1 Depends on the admission design

Two questions of revision 2 are accepted in principle by the admission design's review and will be written into
that design as a requirement. They are no longer open here.

- **The join record in the admission store.** The admission store will hold each app's join record and its joined
  flag.
- **The account condition on a write.** The outbox commit will compare, in one transaction, the account a write
  was prepared for, the join record's stage and the joined flag.

Until that lands with the admission store, these rules of this document are not met, and the existing stated
limit stands in their place: §9 rule 5 (first three points), §5.2 rule Q-3's "one unit", and §3's requirement
that a join record at `admitted` agrees with a live generation. The limit: a write that had already started when
the state changed can complete (§5.2).

### 14.2 Open questions

1. **Joining a library with no Home.** The admission design excludes accounts without a Home. What records
   `admitted` for a folder join, with no Home to confirm it? Until designed, §2.4 stops in `unsupportedLibrary`.
2. **Binding a grant to the recorded request.** Today a member's standing is found by member ID, so a grant made
   from an earlier request of the same member is accepted (§5.1, C16). Should the core require that the grant
   names the exact request whose digest the join record holds, and what should a device do with a grant that
   does not?
3. **Android.** The cross-app selection store: which app answers when several are installed, and its upgrade
   rules.
4. **`holderInstalled`.** How each platform answers whether another app of the same developer is installed, and
   what a platform that cannot answer offers a person whose library is stranded (§7.6).
5. **`needsLibrary` and creation.** A person whose passkey answers but whose library cannot be reached has no way
   to start a new library in this design (§2.5). Should there be one, and behind what warning?
6. **The selection store's integrity.** Rows of the admission store are MACed under a root key (admission design
   §3.2). Should the selection store be, given that every entitled app would need the key?
7. **Quarantined candidates and released entries.** Whether either is ever removed, by whom, and what the person
   is shown before a quarantined account's keys and files are deleted.
8. **Namespaces after genesis.** Does it stay deferred? §7.4 depends on the answer.
9. **Libraries with fewer namespaces.** A successor account, or a stop state only?
10. **`otherLibrary`.** What the person can do there, including leaving a library that has a Home.
11. **Platforms without a selection store.** The visible design of first run on the web and, until Q3, on
    Android, where this design offers no creation.

---

## 15. Separate proposals

These were part of the first draft. Each needs its own document and review. None is designed here, and nothing
above depends on any of them.

**Fewer passkey sheets.** A read of several history pages under one assertion. It needs a new Home route with its
own scope, cursor, expiry and replay key, and the replay analysis of history reads (spec §12.4) redone for it. It
is a protocol change. The salt hint of §6.1 is the only saving available without one.

**A credential-to-library lookup.** A service that answers "which library does this credential control". It
would need: a request with a marker, audience, created time and request ID, whose hash is the challenge; a time
window and one-time replay reservation; uniform failures, so that "unknown credential" and "refused" look alike;
an authenticated credential-to-account binding in the answer, made at registration (§6.2); and a privacy review of
what the server learns. It is asked only after local discovery, and its assertion cannot also authorise a history
page. Without the binding it is a way to steer a device to a decoy.

**A record store shared by several apps on one device.** It would let a second app use a library that has no Home.
It would need: per-member generations, outboxes, leases and journals; checkpoints and device secrets bound to
account, member and generation; extensions as lease holders of their app's generation, not new members; version
fencing between an older app and a newer store; a fenced folder-publication lease checked at the publication
commit; rules for uninstall and reinstall; and a source for the second app's epoch shares. Until then §8.1 holds.

**Same-device approval without the comparison.** It would need a local-attestation step, separately reviewed,
that binds a fresh nonce and the request digest to an allow-listed application identifier and code requirement,
with a policy for extensions and older builds, and single-use pairing semantics. A **delegated approval key** is a
further trust expansion on top of that, and as first drafted it does not work: under `memberRule: control` an
approve-only key cannot sign a grant; adding it at once needs `addThreshold` control units and the new key's
possession proof; it has no stated source for the historical epoch shares a grant carries; and notices to other
devices are not a guaranteed route in 0.5 (spec §17.5), so "shown on the person's other devices" cannot be a rule.
