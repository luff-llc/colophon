# First run: finding a person's library

**Status:** revision 5, 2026-12-01: accepted for implementation with the rulings applied. Not implemented. Not
spec text: it changes no wire object and no verifier verdict. Statements about current behaviour were checked
against the code at this revision and name the file. Everything else is the design to build. Appendix A tabulates
the machine. Where the prose and the appendix differ, that is an error in this document, and the code follows the
appendix until it is corrected.

**Scope.** What a host app does on first launch to decide between continuing, joining and offering creation:

- detection of a library already on the device (step A) and of a library in the person's own cloud folder (step C,
  detection only), and what is offered when neither is found;
- the passkey path (steps B0 and B1) as the protocol provides it today, given an account and a Home;
- the stop states, with one disposition for each answer a Home can give (§4.1), and a normative compatibility
  table for the join states host apps already ship;
- a second app on the same device, under the key model of §14.1.

**Out of scope.**

- **The arbitrated creation of a library, and releasing one whose app is gone.** Those are
  [first-run-creation.md](first-run-creation.md) ("the creation document"), which is not ready to build. Until it
  is, the person's choice to create (§2.6) runs the host's existing create path, followed by one insert into the
  device selector (§7.1). This document designs no other creation, and nothing in it creates a library
  automatically.
- How a device or app joins, where an attempt's state lives, and how it is cleaned up. Those are defined in
  [colophon-0.6-admission.md](colophon-0.6-admission.md) ("the admission design"). This document builds on it and
  redefines none of it.
- Fewer passkey sheets, finding a library from a credential alone, a record store shared by several apps, and
  approval between two apps without a comparison. Each is named in §15 as a separate proposal.
- Pricing, plans, and what a Home charges for.

**Terms.** A *library* is an account. A *Home* is a home server of the account. *Another app* always means another
app from the same developer, entitled to the same shared container. *Spec* means
[colophon-0.5.md](../spec/colophon-0.5.md). Three records are kept apart throughout (§3): the *device selector*,
the *join record*, and an *admission attempt*. A *passkey* is a WebAuthn controller of a library; its relying
party is the one its key descriptor names (spec §3.2), and a library's keyring may name more than one.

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
| Own state | Does this app already hold anything of a join: a join record, marker, saved pointer, passkey journal or held files? | Yes, first | The row of §5.1 that matches decides. Nothing below is asked. |
| A | Does the device selector name a library, or a creation under way? | Yes | "Continue" with the library's name, or a stop state (§2.2) |
| B0 | Does a passkey answer, under the one relying party the host supplies? (presence) | Yes, where the platform can ask without a sheet when nothing is there (§2.3) | Nothing by itself. The credential is kept as evidence. |
| C | Does the person's own cloud folder hold a library? | Yes, when the selector is `absent` | "Found your library" (§2.4) |
| B1 | Is there exactly one account the person confirmed, with a candidate Home? (admission) | Follows from A, C or a secondary path | "Welcome back", then today's passkey flow (§2.5, §6) |
| — | None of the above | — | The choices (§2.6). The machine offers; the person decides. |

A stops the order when it hits. B0 does not: with or without a credential the machine goes on to C. "I have an
invite" and "Use another library" are secondary actions on every screen (§2.7).

**Own state first.** The dispatch is single-valued. An app's own state is evaluated before anything else. If any
row of the compatibility table (§5.1) matches, that row decides, whatever the selector says. Step A and the steps
after it apply only when the app holds nothing: no join record, marker, saved pointer, passkey journal or held
files. Appendix A.3 is the one table with every row in evaluation order.

**A passkey is offered, never required** (§14.1). A get that is dismissed, declined or unanswered is `noAnswer`.
It is not an error, it enters no stop state, and it returns the person to the screen that offered the passkey.
Every such screen has another way forward that needs no passkey.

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
| `absent` (selector) | the selector's store opened and holds no row (§7.2) | go on to B0 and C; a precondition of creation (§2.6) |
| `absent` (cloud folder) | the person's cloud storage was reachable and listed, and holds no library | nothing to offer from the folder |
| `unreadable` | a half-written file, a row that fails to parse, a store of a newer format | `unknown` |
| `unavailable` | cloud storage signed out or not reachable; the shared container not mounted | For the cloud folder: the choices screen says the folder could not be checked, with Retry. For the selector: `joinProblem`, with Retry. |
| `presentNotReadable` | a cloud placeholder not yet downloaded | wait, with progress (§2.4) |
| `noAnswer` (passkey) | dismissed, no consent, none available, timed out, provider error | stay on the screen; the passkey remains a choice |
| `unsupported` | the platform cannot answer the question at all | the question is skipped; for the selector, creation is not offered (§2.6) |

None of `unreadable`, `unavailable`, `presentNotReadable`, `noAnswer` or `unsupported` is ever mapped to `absent`.

### 2.2 Step A: a library already on this device

**Entry.** This app holds nothing (§2, own state first), and the selector answers `selected` or `creating`
(§7.2). "Holds nothing" means no join record, marker or joined flag, saved pointer, passkey journal, stored
request or held files: each answers `absent` and none `unreadable`. "Home hint" means the row carries at least one
Home base.

**`selected`.**

| Case | The row | Result |
| --- | --- | --- |
| A4 | Has a Home hint | `continue` (§8.2), whichever app the row names. |
| A5 | No Home hint; names another app | `heldByAnotherApp` (§8.1) |
| A6 | No Home hint; names **this** app | `unknown`. The row says this app holds the library, and it holds nothing. Nothing is created. The exit intended for this case is the release of the creation document. |

The case numbers are kept from revision 4. Cases A1 to A3, A7 and A8 of that revision described an app that holds
something. They are withdrawn, because that app's row of §5.1 decides: A1 is C8, A2 is C7, A3 is C2 to C6, and A7
is C13, or C2 or C8 where those rows say otherwise. Case A0, a creation by this app that is not yet adopted,
belongs to the creation document; no such state exists until that is built.

Revision 3 sent A6 to `stranded` whether or not the library had a Home. With a Home hint the app is simply a new
member and takes A4. Without one, `stranded` and its release are not designed yet, so the case is `unknown`.

**`creating`.** Another app's creation is under way. Nothing writes this answer until the creation document is
built (§7.2). The app compares the configuration digest in the row with its own (§7.3). Equal: `settingUp`.
Different: `configurationConflict`. In neither does it create, take over, or sign. Both end at a reread of the
selector, and detection then starts again from the top: at `selected` that is step A; at another `creating` the
digests are compared again; at `absent` or `unsupported` it is the steps after A, as on a first launch. What an
app may do when a creation does not finish belongs to the creation document.

**Opening is not joining.** Opening the session lets the machine read what the library holds. Only `joined`
attaches the library to the app, drains queued items, and asks for sync (§5).

**Signed in A4, `continue`.** This app's new member key signs its own request (`raw`, admission design §4.4). The
grant is signed by a controller of the library that the person holds (§8.2).

### 2.3 Step B0: is a passkey there (presence)

B0 gathers evidence. It starts nothing and stops nothing.

- **How.** One get with no allowed credential and the platform's immediately-available preference, under **one**
  relying party, which the host supplies and the app is associated with (§11). B0 asks no other. A `noAnswer`
  there says nothing about a credential under another relying party; asking several is out of scope here. Where the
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

Today's passkey flow starts from an account and a Home's base (§1). B1 starts when all three hold:

1. a credential is in hand: kept from B0, or returned by a get the person chose to run;
2. **exactly one** account exists that the person supplied or confirmed: an invite, a library address they
   entered or scanned, a library they chose on the screen of step C, or "Continue" with the library's name on a
   device whose selector names it (§8.2);
3. a **candidate** Home for that account is known from the same source. The person does not confirm a Home. The
   candidate is accepted only once the history fetched from it verifies from seq 1 against the account ID, and
   `headQuorum` current Homes named by that history give fresh heads (§6.2 rule 4). A candidate that fails either
   check is not used, and B1 stops (§6.2 rule 5).

Then the person sees "Welcome back" and the flow of §6 runs.

**`needsLibrary`.** A credential is in hand and condition 2 does not hold: no confirmed account, or more than one.
The person sees "Welcome back. Open your invite, or scan from a device that has your library."

- Its exits are an invite and a scan or entered address (§2.7). Each supplies conditions 2 and 3. This screen
  has no list of libraries to choose from: a library in the cloud folder would have been shown as step C instead.
  When the folder changes, detection runs again, and a library that has appeared is offered on the screen of
  step C with the credential kept.
- It never creates, and it does not offer creation. A passkey that answers is evidence that a library may exist,
  and the device has no way to show it does not. Whether a person in this state may start a new library, and
  behind what warning, is open (Q5).

**The credential is taken from the keyring.** Once the history is verified (§6.2 rule 4), every later get names a
credential that the history lists as a current controller, with the relying party that controller's descriptor
names. The credential that answered first is a candidate only. Nothing a hint or the selector says about a passkey
is used.

- **Several eligible credentials.** Every current WebAuthn controller whose roles and slot allow it to approve is
  eligible. They are tried one at a time in a stable order (the order the verified history lists them): each get
  is immediate-only and names exactly one credential under the relying party its descriptor names. The first that
  answers is used. A get that names no credential, or several, is never shown at this step, so the platform never
  offers a passkey the history does not list. When none answers immediately, nothing is shown and nothing is
  presented: the "Welcome back" screen shows a button, "Use your passkey". Only the person pressing it presents
  the ordinary passkey sheet, for the first eligible credential. The machine never presents that sheet by itself,
  and the button is offered once for an attempt: if the sheet too ends without an answer, the person is back on
  the screen B1 started from (Appendix A, T11 and T31).
- **No eligible credential.** The passkey path is not offered for this library. The fallback is approval by a
  device that holds the library: the ordinary request, with the comparison (§8.2). This is not a failure and not
  a stop state.

**Declining.** A get that ends in `noAnswer` during B1 returns to the screen B1 started from. It is not a
`joinProblem` and not a refusal.

**Limit.** B1 can only succeed for a library with a Home. The passkey proves who is asking; without a Home there
is nobody to ask. A passkey alone does not locate a library in this design (§15).

### 2.6 When nothing is found: the choices

**Entry.** This app holds nothing, the selector is `absent` or `unsupported`, step C offered nothing, and no
credential is in hand. An app that holds only a join record at `opening`, with no selector, sees the same screen
without "Start a new library" (§5.1, C2).

**The person sees.** "Get started", with these choices and no default among them:

| Choice | Then |
| --- | --- |
| "I already have a library": use a passkey | A get the person started. A credential: step B1 or `needsLibrary`. `noAnswer`: back to this screen. |
| "I have an invite" | §2.7 |
| "Use another library" | §2.7 |
| "Start a new library" | The host's existing create path, then one insert into the device selector (§7.1). The arbitrated machine of the creation document replaces this later. |

Where the cloud folder was `unavailable`, the screen says that the folder could not be checked, with Retry.

**Creation is never automatic.** On every platform it starts only when the person chooses "Start a new library".
This removes the automatic step D of the earlier revisions: its entry condition needed a proof of absence that no
platform provides (§2.1).

**Where creation is offered.** "Start a new library" needs a store for the device selector (§7.2). It is offered
only where the selector answered `absent`. Where the selector is `unsupported` (the web; Android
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
| **Device selector** | One per device, readable by every entitled app | Which account this device uses, or that a creation is under way (§7.2) | Until the person changes library | Not authority. It decides where to look. It is not the `pointer` row of the admission store (admission design §3.4), which names the live generation inside one app's root. |
| **Join record** | One per app and account, in that app's own storage | How far this app's join has gone: the stages `opening`, `requested`, `approving`, `granted`, `admitted`, and a **joined flag**. Stage `admitted` with the flag is the durable record that this app is joined. | For as long as the app holds the library | Not an attempt row. |
| **Admission attempt** | One per generation; several may exist for one account | The state of one try at admission (admission design §3.5) | Short. Never-disclosed attempts expire; promotion **removes** the row; discard deletes it (admission design §3.7, §3.8) | Not a record that the app is joined. |

**The joined flag and the marker.** In state written by an existing host the joined flag is the marker file (§5).
In the admission store it is a field of the join record, in the same store as the stage. `joined` is a state of
the machine (§4). It is not a stage of the join record, and no rule below compares a stage with it.

Consequences:

1. **The attempt row is never the joined record.** It is gone after promotion. Promotion writes the join record at
   `admitted` in the same transaction that makes the generation live (§14.2), and it is the join record and marker
   that later passes read. For an account with a Home, a join record at `admitted` must agree with the admission store: a live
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
this in principle (§14.2). A host that already keeps a join record as a file migrates under §5; the file's rules
are unchanged until then.

---

## 4. Stop states

Each is a state of the machine with fixed rules for what may be written or signed while in it. "Signed" below
separates two kinds: **authority and content** (an authority entry, a record, a queued item) and **read-only
calls** (pairing messages, and confirmation calls bound to the saved account and the stored request).

| State | Entry | The person sees | Authority and content | Read-only calls |
| --- | --- | --- | --- | --- |
| `waiting` | The request is recorded; no grant yet | The request is waiting; the comparison where one applies | None signed | Pairing messages for the stored request |
| `confirm` | Two devices compare six digits; or two apps, where approval is by a device key (§8.2) | The digits; match or differ | None signed. A differing code ends the pairing: the state returns to `waiting`, where a new comparison is available under the failure limit of spec §7.3. | Pairing messages |
| `pendingAdmission` | The library on this device holds this device's grant; a Home has not confirmed the member, or cannot be reached | "Waiting for your library to confirm this device", Check Again | None signed. Not joined. | Check Again signs a confirmation call with the member key, bound to the saved account and request |
| `continue` | The selector names a library with a Home hint and this app holds nothing (§2.2, A4) | "Continue" with the library's name; "Use your passkey", and "Approve from an app or device that has your library" (§8.2) | None until the person chooses. Then this app's own request, signed by its member key. | None |
| `needsLibrary` | A credential is in hand, and there is not exactly one account and Home that the person confirmed (§2.5) | "Welcome back", with invite and scan. Creation is not offered. | None | None |
| `otherLibrary` | The selector names an account other than the one this app's join record, marker, saved pointer or held files name, where the app's row of §5.1 says so (C2, C13; C8 stays joined, with a note); or an invite names another; or this app's create found another library in the selector (§7.1) | "This device has another library", with both names; the way to open the other app; "I have an invite" and "Use another library" (§2.7). Nothing more is designed here (Q10). | None signed, written or published. Terminal until a reread changes its inputs (§9 rule 4). | None |
| `heldByAnotherApp` | The selector names a library with no Home hint, another app holds it, and this app holds nothing (§2.2, A5; §8.1) | "Your library is in another app on this device", with the way to open it and to add a Home; "I have an invite" and "Use another library" (§2.7) | None. Terminal until a reread changes its inputs. | None |
| `settingUp` | This app holds nothing, and the selector reports a creation under way whose configuration digest equals this app's (§2.2, §7.3) | "Your library is being set up in another app on this device", with progress | None. Ends at a reread of the selector: detection restarts from the top, also when the selector has become `absent` or `unsupported`. | None |
| `configurationConflict` | This app holds nothing, and the selector reports a creation under way whose configuration digest differs from this app's (§7.3) | "Another app is setting up your library." Nothing is created. | None. Ends as `settingUp` does. | None |
| `unsupportedLibrary` | The person's cloud folder holds a library with no Home (§2.4) | "Joining it from this device is not supported yet." | None | None |
| `cannotHold` | The library's namespaces do not cover what this app declares (§7.3) | A plain explanation. Nothing is created. | None | None |
| `joinProblem` | A step failed in a way a retry can fix: a write did not land, a transport failed outside the confirmation call, a provider was unavailable, or a Home answered with a code whose disposition is `joinProblem` (§4.1) | A plain problem and Retry | None new. The stage already recorded stays; the next pass rereads the disk. | As the recorded stage allows |
| `refused` | A Home answered with a code whose disposition is `refused` (§4.1), or this device holds its own verified revocation | What the Home said, in plain words, and the one action §4.1 gives that code: none, or Check Again | None new. The stage already recorded stays. | None; or, for a code with Check Again, one pass per press |
| `unknown` | The saved details do not agree with each other (below) | "This app can't open your library. Nothing has been changed or deleted." Check Again; open the app that holds the library; write to support | None written, signed or asked. Sync stopped. The library closed. | None |
| `joined` | §9 rule 3 holds | The app | — | — |

`stranded` and `releasedHere` of revision 3 are states of the creation document. This document reaches neither.

**No state is entered because a passkey was declined.** `noAnswer` returns to the screen that offered the passkey
(§2). In `continue`, `needsLibrary` and on the choices screen, a way forward that needs no passkey is always
shown.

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
- this device's grant embeds a request whose digest is not the digest the join record holds (§9 rule 7);
- the selector names this app as the holder of a library with no Home hint, and this app holds nothing (§2.2, A6);
- a grant is present with no join record, or with a join record still at `opening`; or a join record at `granted`
  with no grant (§5, C18);
- in new-format state, a join record at `requested` or `approving` with a grant present (§5, C17);
- a join record at `admitted` for an account with a Home, and no live generation for it in the admission store
  (§3).

### 4.1 One disposition for each answer of a Home

This table covers the calls this machine makes with the device's **member key**: the confirmation call of rows C6
and C16 and of Check Again, and the history exchange that precedes it. Each answer has exactly one outcome. Row C9
is the one exception, and keeps the three answers written in it: a device in the legacy joined state stays joined
while a Home cannot be reached.
The codes are the spec's: results (spec §1), calls (spec §12.3, §19), heads (spec §13.3) and the names reserved
for Homes (spec §14).

Calls signed with a passkey in step B1 belong to an admission attempt. Their refusals are settled by the admission
design, and this machine sees only the attempt's result.

| # | Answer | State | Action offered | Why |
| --- | --- | --- | --- | --- |
| 1 | `refused:revoked` | `pendingAdmission` | Check Again | A Home answers this for a member no grant names (spec §13.4, §20). It is final only when a history this device verified revokes it (note below). |
| 2 | `refused:notGranted` | `pendingAdmission` | Check Again | Reserved for "not yet a member" (spec §20). |
| 3 | `unavailable` | `pendingAdmission` | Check Again | A stopped Home, or one with too few fresh heads. Never evidence of anything (spec §1). |
| 4 | no answer (transport) | `pendingAdmission` | Check Again | Rows C6 and C16: a Home that cannot be reached has not confirmed. |
| 5 | `refused:window` | `joinProblem` | Retry, not before the Home's `Retry-After` when one is given | The device's clock, or a rate limit (spec §12.4). A retry signs a new call. |
| 6 | `refused:replay` | `joinProblem` | Retry | The call's key is already recorded. A retry signs a new call with a new request ID. |
| 7 | `refused:conflict` | `joinProblem` | Retry | As row 6. |
| 8 | `refused:fork` | `refused` | Check Again | A `resolve` in newer verified history can change it. |
| 9 | `refused:expired` | `refused` | Check Again | A `renew` in newer verified history can change it. |
| 10 | `refused:rollback` | `refused` | Check Again | The device's own verdict on a Home's head (spec §13.3). A newer head can change it. |
| 11 | `refused:outOfScope` | `refused` | None | A current member may always read with its own key (spec §12.3 step 7). The request is wrong. |
| 12 | `refused:audience` | `refused` | None | The call names an audience that is not this Home's. The configuration is wrong. |
| 13 | `refused:origin` | `refused` | None | Applies to assertions only. The confirmation call is not one. |
| 14 | `refused:ended` | `refused` | None | Applies to links only. The confirmation call carries none. |
| 15 | `refused:notNarrower` | `refused` | None | As row 14. |
| 16 | `malformed` | `refused` | None | The request is invalid as built. |
| 17 | `badSignature` | `refused` | None | As row 16. |
| 18 | `newerFormat` | `refused` | None | The words ask the person to update the app. |
| 19 | `refused:overQuota` | `refused` | Check Again | Reserved for a Home (spec §14). Shown as received. It refuses that request only and is not a state of the account. |
| 20 | `refused:noEntitlement` | `refused` | Check Again | As row 19. |
| 21 | `refused:closed` | `refused` | Check Again | As row 19. Not evidence that anything was deleted. |
| 22 | `refused:notProvisioned` | `refused` | Check Again | As row 19. |
| 23 | `refused:subscriptionLapsed` | `refused` | Check Again | As row 19. |
| 24 | any other `refused:<name>` | `refused` | Check Again | Unknown to this build. Shown as received (spec §14). |

Rules for the table:

- **"None" means no control.** A request that is permanently invalid offers nothing to press. The disposition is
  not stored: a later launch is a new pass (§5) and asks once, as any pass does.
- **"Check Again" re-evaluates once.** One press is one pass: one history exchange with a Home, so that newer
  verified authority is seen, then one confirmation call. Nothing repeats by itself and no timer asks again.
- **"Retry"** is one pass in the same way.
- **This device's own verified revocation** is not an answer of a Home. A device that holds it builds no call
  (spec §12.3, the signer's own check). The state is `refused` with no action. Row 1 becomes this case only when
  the history fetched on a pass contains the revocation.
- A Home's answer never moves the join record backwards and never deletes anything.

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
| C1 | Nothing, no held files | The screens of §2: step A and the steps after it decide what is shown. Once the person has confirmed an account ("Continue", an invite, an entered or scanned address, a chosen library), write join record `opening` for that account, then open. For an install with no earlier state this supersedes the existing host's first screen; it is the one intended change of behaviour in this table. | Waiting: record `requested` with the request's digest; `confirm`. | From empty state, the record reads `opening` before any file of the session exists. |
| C2 | Record `opening`, no saved pointer | Open the selector's account if it is the record's. Another account: begin again for it only if there are no held files; otherwise `otherLibrary`. To begin again is to set the record aside and offer the selector's library as to an app that holds nothing (§2.2); `opening` is rewritten when the person confirms it. No selector (`absent`, `unsupported`, or a creation under way): the returning path, which is the choices of §2.6 without "Start a new library" (passkey, invite, another library). Creation is not offered and nothing is created. | As C1. A grant here: `unknown`. | Kill between the record and the pointer; relaunch with the same and with another selector, with and without held files. |
| C3 | Record `opening` and saved pointer | Read the stored request **before** the library opens. Missing: `unknown`. Then open. | Waiting: record `requested` with the digest read before opening, which must not have changed. A grant: `unknown`. | Kill after the pointer is saved; delete the stored request; assert `unknown` and that no new request file appears. |
| C4 | Record `requested` or `approving`, and saved pointer | Check the stored request's digest before the library opens. Missing or different: `unknown`. Then open. | Waiting: `confirm`, or the waiting screen. | Change one byte of the stored request; assert `unknown` before any open. |
| C5 | The approval step, from C4 | Reread the selector at four points: before writing `approving`; after the request is read; after signing, when the record becomes `granted`; before publishing. Another account at any of them: `otherLibrary`, nothing more signed or published. | — | Switch the selector at each of the four points; assert no marker, record not `admitted`, and for the first two that nothing was signed. Switch back; the join completes. |
| C6 | Record `granted` and saved pointer | Check the digest; open. | Grant present: the digest of the request it embeds must equal the record's digest, otherwise `unknown` (§9 rule 7). Then ask a Home with the member key. Yes: reread the selector, record `admitted`, write the marker, joined. Any other answer: its row of §4.1. No grant: `unknown`. | Home offline: `pendingAdmission`, never joined. Home says yes: joined only after the marker reads back. A grant that embeds another request of the same member: `unknown`, and nothing asked. |
| C7 | Record `admitted`, no marker | Open. | Reread the selector; write the marker; joined. | Kill between `admitted` and the marker; relaunch; the marker is written and the app is joined. |
| C8 | Marker naming the account, same saved pointer, record `admitted` | Open; joined. A selector naming another account: a note, nothing taken. | Joined. | Steady state with the same and with another selector. |
| C9 | **Legacy:** empty marker, saved pointer, no record | Open as joined. | Ask a Home. Yes: record `admitted`, and the marker rewritten to name the account. Unreachable: stays joined, asked again next pass. No: `pendingAdmission`. A legacy device whose stored request is gone stays joined without the upgrade. | State written by the earlier release opens with no new screen in each of the three answers. |
| C10 | **Legacy mid-join:** saved pointer, no record, no marker | Read the stored request **before** the library opens. Missing: `unknown`. Then open. It is **not** restarted as a new join. | Waiting: record `requested` with that digest. A grant: `unknown`. | Earlier-release mid-join state resumes with its own request; no second request is made. |
| C11 | Passkey journal `admitted` and its saved pointer, no record | The journal becomes record `admitted`; then as C7. | As C7. | Journal at `admitted` yields a joined app with a record and a marker. |
| C12 | Passkey journal unfinished or unreadable, no record | The passkey join screen owns it. The machine starts nothing else. | — | An unfinished and an unreadable journal each leave every other file untouched. |
| C13 | Record or saved pointer, no marker, selector names another account | `otherLibrary`. Nothing written. | Never joins while the selector names another account. | Covered with C5. |
| C14 | Record `admitted`; the marker write failed this pass | A plain problem: "couldn't save its progress". Not joined. No share address is saved. | Next pass: as C7. | Fail the marker write once; assert not joined, then joined on the next pass. |
| C15 | Any `unknown` combination of §4 | Nothing written, signed or asked. Sync stopped. The library and the queue drain closed. | — | One case per bullet of §4, each asserting no file changed. |
| C16 | **State written by an existing host:** record `requested` or `approving`, and this device's grant is already in the library | Resumes **without signing again**. The stored request must hash to the record's request digest before the session opens. Missing or different: `unknown`, nothing opened or signed. Then the session is restored. | The session is no longer waiting for approval, so the grant branch runs. The record must be valid, name this account and be at `requested` or later; the stored request must match the digest again; and the request the grant embeds must have that same digest (§9 rule 7). Otherwise `unknown`. Then one history exchange with a Home, the one needed to confirm the grant, and a confirmation call with the device's member key; no passkey is used. That exchange is not a request for sync: no content records are exchanged and the queue is not drained. Yes: reread the selector, record `admitted`, then write the marker. Any other answer: its row of §4.1, and the same next pass. | Kill after the grant is stored and before `granted` is saved, from `requested` and from `approving`. Relaunch: one grant in the library, and the app joins. |
| C17 | **New-format state:** record `requested` or `approving`, and a grant is present | `unknown`. In the new format, signing, storing and recording `granted` are one recorded unit (admission design §3.5, `verified`), so this half-state is damage. It is not repaired. | — | Write the half-state into a new-format store; assert `unknown` and that no file changed. |
| C18 | Record `opening`, or no record, and a grant is present; or record `granted` and no grant in the library | `unknown`, in either format. | — | One case each; assert no file changed. |

**C16 is confirmed against the existing host's code.** It is deliberate there: the save of `granted` after an
approval is allowed to fail, because `approving` settles the same way on the next pass, and a crash-point test
covers it. The approval step refuses to run unless the session is still waiting for approval, so nothing is signed
twice.

**The gap C16 carried over, now closed by a requirement.** The existing host never reads which request a grant
names. It checks that the stored request matches the record's digest, and otherwise relies on the SDK's judgement
that the library holds this device's grant. In the SDK today that judgement is made by member ID: `me()` looks the
session's own ID up among the members of the verified history (`crates/colophon-core/src/v05/account/read.rs`),
and the Swift session leaves `waitingForApproval` as soon as that standing is known
(`swift/Sources/ColophonSession/SessionWorker.swift`). Neither reads the request a grant was made from.

Two grants for one member key cannot coexist: a grant's member ID and points must be new to the account (spec
§9.2). So the risk is not two competing grants. It is a stale approval, made for an earlier request of the same
key, being attributed to a later request and its digest. The kit therefore **requires**, in rows C6 and C16 and in
every row that reaches them, that the digest of the request embedded in this device's current grant equals the
digest in the join record. A mismatch is `unknown`. The core will expose that digest (§9).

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
- **Adoption is a stated step, for layouts that predate the admission store only.** Every row that starts from
  state written by an earlier host release runs `adoptLegacy` **before** `admitted` is recorded in the new store.
  That is rows C9 and C11, row C7 when its state was written by an existing host, and rows C6 and C16 when they
  are reached from such state. Those layouts have no generation in the admission store, which §3 would otherwise
  call `unknown`. New-format state adopts nothing: it reaches `admitted` through promotion, and then the join row
  is written (§3). For an account with a Home, the pass runs two steps in order:
  1. `adoptLegacy` (admission design §3.11). It is one store transaction that creates the `root` row, a
     `manifest` with origin `legacy`, and the `pointer` naming it. It creates nothing else.
  2. **A separate, retried step:** the kit writes the join-record row at `admitted`, carrying the digest of the
     recovered stored request, and then the joined flag. `adoptLegacy` does not create either.

  Each step is idempotent. A pass on which either did not commit behaves as the row says and runs it again. The
  live-generation check of §3 applies only once both have committed.
- **Entering `joined` inserts the selector row if the selector is absent** (§7.2). A row that already exists is
  left as it is.
- **The guarded legacy reset is kept, and this machine never calls it.** An existing host has a reset of its own
  join state, allowed only when the marker, the saved pointer and every readable record name the same account. A
  kit that replaces that host keeps the rule exactly as narrow. No state of §4 leads to it, `unknown` never offers
  it (§4), and nothing in §2 runs it.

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
changed completes. Until the admission store carries the join record (§14.2), the limit carried over from the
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
   scanning the library's address, or by choosing a named library on a screen. "Continue" with the library's name
   on a device whose selector names it is such a choice (§8.2). The person confirms the account only. A Home is
   a candidate until rule 4 accepts it.
2. A user handle is a hint for what to offer (spec §17.4). It is never the confirmation.
3. More than one candidate account, or none from a trusted source: automatic admission stops in `needsLibrary`.
4. Before any authority signature, the device verifies the history from seq 1 against the account ID, requires
   that it names the asserting credential as a current controller, and requires fresh signed heads from
   **`headQuorum` current Homes** named by that history, each fetched from that Home's own base (spec §13.4). One
   Home can show a valid history that it cut short.
5. A hint or address that leads nowhere is never treated as "no library". Step B1 then stops; it never leads to
   creation.
6. No rule assumes one relying party. A credential's relying party is the one its controller's key descriptor
   names (spec §3.2), and a keyring may hold WebAuthn controllers under several.

---

## 7. Creating a library, and the device selector

### 7.1 The choice

Creating a library is the person's explicit choice, "Start a new library" on the choices screen (§2.6), on a
platform with a store for the device selector. No answer of §2 leads to creation by itself.

**Until the creation document is ready**, the choice does this, in order:

1. the host's existing create path runs, unchanged (§1, "Creation with no Home");
2. when it succeeds, the app inserts the selector row for the new account, under the contract of §7.2;
3. detection runs again from the top, and the app's own state decides (§5.1).

**Stated limit.** Nothing arbitrates between two apps that create at the same moment. Each create succeeds in its
own storage, one insert wins, and the other app finds a row that names another account: its state is
`otherLibrary`, and the library it created stays in its own storage, unselected and untouched. Nothing is merged
or deleted. The arbitrated machine of [first-run-creation.md](first-run-creation.md) replaces this later. That
document also designs what the person is told before a library is created, and how a device stops using a library
whose app is gone.

### 7.2 The device selector: a minimal contract

The device selector is one value that every entitled app on the device can read. This section is the minimum that
detection and an ordinary join need. The creation document extends it with a creation under way, its arbitration
and release; nothing here depends on that extension.

**The row.** At most one row: `selected(account, app, Home bases)`. The account is the library's ID. The app is
the one that wrote the row. The Home bases are the library's Homes as that app knew them when it wrote, possibly
none.

**The one write: insert if absent.** An app inserts the row, in one transaction that succeeds only when the store
holds no row, at two moments:

- when it becomes `joined` (§9 rule 3), for the joined account;
- when its own create succeeds (§7.1), for the created account.

If a row already exists the app writes nothing, whatever the row says, and the state is as the tables say. The
same account is the ordinary case. Another account is the app's row of §5.1: `otherLibrary`, or joined with a note
in C8. This document defines no update and no removal of the row; those belong to the creation document and to
Q10.

**What a read answers.**

| Answer | Carries | Meaning |
| --- | --- | --- |
| `absent` | — | The store opened and holds no row |
| `selected` | the account ID, the app that wrote the row, the library's Home bases | This device uses that account |
| `creating` | a configuration digest | Another app's creation is under way (§2.2). Only the creation document's machine writes it; no build writes it until then. A build that reads it follows §2.2. |
| `unreadable`, `unavailable`, `unsupported` | — | As §2.1. Never `absent`. |

Rules detection depends on:

- **Every field is a hint.** The account decides where to look. The Home bases decide between `continue` and
  `heldByAnotherApp` (§2.2). Neither authorises anything: an account is joined only through a verified history and
  a controller's grant (§6.2, §8.2), and a write is never fenced by the selector (§9 rule 5).
- **Unrecognised is unreadable.** A store of a newer format, or a value this build does not know, is `unreadable`:
  `unknown`, and nothing is created.
- **Every entitled writer is inside the trust boundary.** Any app, extension or older build with the entitlement
  can write the store. That is stated, not prevented (§13 case 4).
- **The Home bases are as old as the insert.** The row is not updated when a library gains a Home. A second app
  may therefore see `heldByAnotherApp` for a library that now has one; its exits are the secondary paths (§4).
  This is a stated limit of the minimal contract.

### 7.3 Configuration and namespaces

- **Configuration digest.** SHA-256 over the canonical genesis configuration: the label, the namespace list
  (distinct, sorted, at most 64, spec §8), the keyring and policy, and the Home list.
- **Any differing field is a conflict.** An app that finds a creation under way with a digest other than its own
  stops in `configurationConflict` (§4). The digest does not say which field differs (label, namespace list,
  keyring and policy, or Home list), and the app does not guess. It does not race, and it does not create a
  second library. The state ends at a reread of the selector, when detection restarts from the top: at `selected`
  the app enters step A; at another `creating` it compares again; at `absent` or `unsupported` it takes the steps
  after A (§2.2). An equal digest is `settingUp`, with the same exits.
- Namespaces are fixed at genesis, at most 64, and never removed (spec §20). Adding one later is deferred (Q8).
- Every app of one developer supplies the same canonical namespace list to the kit.
- An existing library whose namespaces do not cover what an app declares: that app stops in `cannotHold` and
  creates nothing. Moving such a library to a successor account is separate work (Q9).

### 7.4 Two existing libraries

Two libraries are never merged or switched silently. A device that holds one and is shown another lands on
`otherLibrary`. What the person may do there is not designed (Q10).

---

## 8. A second app on the same device

### 8.1 A library with no Home: one app per library

With a Home, each app is its own member with its own generation and syncs through the Home. Without one, a second
app would need somewhere to read and write the same records.

**For now the design is one app per library until a Home exists.** A second app that finds a selected library with
no Home hint stops in `heldByAnotherApp`, with a plain explanation and the way to add a Home. It creates nothing.
An exit for a library whose app is gone is designed in the creation document and is not available until that is
built.

A record store on the device shared by several apps is not specified here (§15). What the code shows today does
not support one:

- `FolderMedium` publishes each batch through a journal under an exclusive `flock` inside file coordination, and
  is documented for an app and its extensions ([session.md](session.md)). `FolderFiles` takes that lock blocking,
  with no timeout (`swift/Sources/ColophonKitStorage/FolderFiles.swift`).
- Swift checkpoint caches live in each app's private container (§1). Device secrets are keyed by account ID, but a
  keychain item is shared between two apps only through a common access group, never by its name.
- Nothing in the repository tests or claims several host apps on one store.

### 8.2 A library with a Home: admitted by a controller the person holds

The second app is a new writer (§14.1). It makes its own request with its own member key, for exactly what it
declares. The grant is signed by a controller of the library that the person holds. It is never signed because
another app lists this one, and no key is shared between the two apps.

**The hint and its confirmation.** The selector's account and Home bases are a hint (§7.2). The person sees
"Continue" with the library's name, and choosing it is their confirmation of the **account** (§6.2 rule 1). It
confirms no Home. A Home base from the selector is a **candidate**: it is accepted only once the history fetched
from it verifies from seq 1 against the account ID, and `headQuorum` current Homes named by that history give
fresh heads (§6.2 rule 4). A candidate that does not verify is not used; it never leads to creation.

**Whether the library has a passkey is read only from a verified history**, never from the selector and never
from a get that went unanswered. The second app has such a history once a passkey answered and its history read
verified. Otherwise the app that holds the library has it.

**1. The library has a passkey: the second app admits itself.** This is the first path, and it is step B.

- The app runs a get with no allowed credential (§2.3) and reads the history with the credential that answers
  (§6.1), using the selector's account and Home as the place to ask.
- From the verified history it takes the credentials for the remaining steps: every current WebAuthn controller
  whose roles and slot allow it to approve (admission design §4.1, §4.5), under the relying party that
  controller's descriptor names. With several, they are tried in the history's order, each with an
  immediate-only get that names one credential (§2.5). So nothing depends on the selector naming a passkey, and
  a first answer from a credential that can read but not approve is not a failure.
- With **no** credential eligible to approve, the passkey path is not offered. The fallback is approval by a
  device that holds the library, with the comparison (below).
- The app then approves its own stored request, as the admission design's flow for a new device does (admission
  design §4.3), and the join runs as an admission attempt: `granted`, the Home's confirmation, promotion.

**2. The library has no passkey.** The app that holds the library's device key knows this from its history.

- **The default offer is to add a passkey to the library.** It is made in the app that holds the device key,
  because that key signs the keyring entry (an additive entry by a `control` controller, spec §6.1). Once the
  passkey is a controller, the second app takes path 1.
- **The person may instead choose approval by the device key.** *To be confirmed:* this is read as the approval
  that exists today. The app that holds the device key approves the second app's request after the person
  compares six digits between the two apps (spec §7.3, §9.1), and the join then runs as an admission attempt. The
  device key stays in the one app that holds it. It is not a key shared between apps (Q12).

**A passkey is offered, never required.** A person may decline it in either app, on every platform.

- In the second app, `noAnswer` returns to `continue`, where "Approve from an app or device that has your library"
  is always shown. That is the ordinary admission by a controller held elsewhere, with the comparison.
- In the app that holds the device key, declining to add a passkey leaves approval by the device key.
- Declining is never an error, a refusal or a stop state.

A person may later add a credential from another identity provider. The keyring allows a WebAuthn controller
under another relying party, since each key descriptor names its own (spec §3.2), though no host offers that
yet. So path 1 names "a relying party the library's keyring names", and no step assumes there is only one.

**Why the comparison is kept where a device key approves.**

- A file in the shared container proves only that **some entitled writer** wrote it: any extension, any older
  build, any app with the entitlement.
- The request's own signature binds the account, the terms and the member key. It does not bind the app that wrote
  the file.
- The protocol accepts a confirmed pairing, or the self-approval rule for a device's own stored envelope (spec
  §9.1, admission design §4.9). A file handed from one app to another is neither.

How the two apps exchange the request (a file in the shared container, a link) is a transport only. On path 1 the
passkey authenticates the approval. Where a device key approves, the comparison does.

Approval between two apps with no comparison and no passkey remains a separate proposal (§15).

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
   written. Another account at any reread stops in `otherLibrary`. No new work is started after it. What may still
   complete is in rule 5.
5. **A write names the account it was made for, and the session can refuse it at the point of effect. The
   selector is advisory.**
   - Today `ColophonSession.perform(_:observed:)` takes an observed revision only, so a host's check and the SDK's
     signature are not atomic.
   - **Required** (a new, transactional requirement on the SDK; it lands with the admission store, §14.2): every
     write carries the account it was prepared for and the join record's version. The outbox commit (admission
     design §3.6) compares, in the same transaction, the generation's manifest account, the join record's stage,
     which must be `admitted`, and the joined flag held in the same store (§3). A mismatch discards the signature.
     The commit does not compare a stage called `joined`, which does not exist, or a marker file, which it cannot
     read atomically.
   - **The selector is not in that transaction.** The alternative considered was a selector generation compared
     in the outbox commit. It is not taken:
     - the selector's store is another store, in another container, written by other apps. No commit is atomic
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
   checks, and applies to attempts and generations. It never touches the selector, a join record, a marker or a
   queue.
7. **A grant is bound to the exact stored request.** The digest of the request embedded in this device's current
   grant must equal the digest in the join record, wherever a rule above says "the library holds this device's
   grant". A mismatch is `unknown`: nothing is asked, signed or written. This is a requirement, not a question.

**Also required of the SDK** (the first, second and fourth verified in the admission design §1.2):

| Requirement | Today | Needed |
| --- | --- | --- |
| The UI kit mounts the WebAuthn presentation context | The host must apply `View.webAuthnPresentation` itself; without it every ceremony throws `unsupportedHere` (`SystemWebAuthnCeremonies.authorize`). | The first-run kit mounts it. |
| A request call that never regenerates silently | `OwnRequest.ensure` writes a new request when the file is missing. | Met by the admission design: `AdmissionAttempt.request()` returns bound bytes. |
| A grant bound to the recorded request | A member's standing is found by member ID (`crates/colophon-core/src/v05/account/read.rs`, `me()`); the request a grant was made from is not compared. | The core exposes the digest of the request embedded in this member's current grant. The kit compares it with the join record's digest (rule 7; §5.1 C6, C16). |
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
| Store for the device selector | SQLite in the App Group container (§7.2; extended by the creation document) | No shared container between apps. A provider protected by a signature-level permission is one candidate; not designed (Q3). Until it is, the selector is `unsupported`. | None. The browser is always a new device. |
| Step A | Yes | When Q3 is settled | Never |
| Step B0, presence (§2.3) | AuthenticationServices, no allowed credential, immediately-available option. A credential, or `noAnswer`. | Credential Manager, no allowed credential; the immediately-available preference belongs to the host's `CredentialClient`. A credential, or `noAnswer`. | Not asked automatically |
| Proof that no passkey exists | None (§2.1) | None (§2.1) | None (§2.1) |
| Relying party association | For each relying party the app uses, the app is listed in that relying party's associated-domains file | For each relying party the app uses, the app is listed in its asset links; the WebAuthn origin is `android:apk-key-hash:` of the signing certificate (`apkKeyHashOrigin`) | The page's origin |
| Step C | The person's cloud folder | Not designed; `unsupported` | Never |
| Automatic creation | Never | Never | Never |
| "Start a new library" (§2.6) | Offered, by the person's choice: the host's existing create, then the selector insert (§7.1) | Not offered until Q3 is settled | Not offered by this design; when designed, always with a Home |
| A passkey | Offered, never required | Offered, never required | Offered, never required |
| Requires a Home | No | No on one device; yes across devices | Always |

Creation is the person's explicit choice on every platform. The earlier revisions made that a special rule for the
web; it is now the only rule.

**macOS.** The shared container and the keychain access group are separate protections, each enforced through its
own entitlement; a build that is not sandboxed does not thereby lose the second. Any path that trusts the shared
container or a shared keychain item is conditional on the build's validated code requirement and on both
entitlements. A build without them treats the device selector as `unsupported`.

A passkey's `authorityOrigins` must include the origin of each app that signs authority entries with it (admission
design, scope). An app missing from that passkey's relying party's association file, or from those origins,
cannot take step B1 with it.

---

## 12. Where it lives

| Layer | Holds | Does not hold |
| --- | --- | --- |
| Rust core | The detection order, every state in §2 and §4, the dispositions of §4.1, the rows of §5, the rules in §9. Pure: inputs in, state and effects out, as the now-playing machine ([now-playing-core.md](now-playing-core.md)). In `crates/colophon-core/src/v06/first_run/`, coded from the tables of Appendix A, with one test for each compatibility row and queue rule. No bindings in the first change. | UI, storage, platform calls, clocks it reads itself |
| Platform adapter | Answers the inputs below with typed results. Carries out effects in order, each for the account, session and request the effect names and never for whatever it has open. Hands each result back under the operation ID its effect was issued with (Appendix A.2). Answers or abandons every operation: one that will never report is reported as abandoned. | Any decision |
| UI kit (SwiftUI, Compose, web component) | One screen per state. Mounts the WebAuthn presentation context. | Any rule |

Adapter inputs. Every one can also answer `unreadable`, `unavailable` or `unsupported`, and none of those is ever
mapped to an absent value. This table is a summary; the complete list, with every value, is Appendix A.1.

| Input | Typed result |
| --- | --- |
| Device selector | `absent`, `creating(digest)`, `selected(account, app, homes)` (§7.2) |
| Passkey presence | `credential(id, userHandle?)`, `noAnswer(reason)`. The reason is for diagnostics only. No reason is evidence of absence. |
| Cloud folder | `absent`, `libraries([account])`, `presentNotReadable` |
| Account resolution | `confirmed(account, candidateHome, source)` where the source is an invite, an entered address, a chosen folder, or the selector's library chosen on "Continue"; `none`; `several` |
| Own state | join record, marker, saved pointer, stored request digest, grant present, the digest of the request the grant embeds, held files: each `absent`, a value, or `unreadable` |
| Legacy state | `none`, `emptyMarker(pointer)`, `midJoin(pointer)`, `passkeyJournal(admitted or unfinished)`, unbound queue items |
| Library's controllers | from a verified history only: each current controller's key ID, form, relying party (for WebAuthn), roles and slot |
| Home confirmation | `confirmed`; one of the answers of §4.1; and the heads of `headQuorum` Homes: `fresh`, `stale`, `unreachable` |
| Namespace compatibility | `covers`, `lacks([namespace])` |

A host app supplies: its name, its art, one sentence of copy, the canonical namespace list, and an
accessibility-identifier prefix. Existing host identifiers keep working through that prefix and a host-supplied
map.

Test hooks (forced states, a state gallery, fixture adapters) are compiled out of release builds.

---

## 13. Attack and failure cases for review

Cases about creation, takeover and release moved to the creation document (§10 there).

| # | Case | Expected |
| --- | --- | --- |
| 1 | The selector is changed between a read and a signature | The selector is advisory (§9 rule 5). §9 rule 4 rereads at each named point, and another account there stops in `otherLibrary`: no new work is started. A write whose last reread came before the change may still commit, and be published, as the first account's work. The outbox commit refuses a write whose account is not the session's. No write is ever signed into the newly selected account. |
| 2 | A passkey that controls a decoy account, or a second account made by mistake | The history verifies, so verification is not the defence. The account must come from the person's confirmation (§6.2). Several candidates or none: `needsLibrary`. |
| 3 | One Home serves a valid, truncated history | Heads from `headQuorum` current Homes are required before any authority signature (§6.2 rule 4). |
| 4 | An entitled writer (an extension, an older build) writes or removes the selector | The selector is a hint (§7.2). A false account cannot be joined without a controller of it: on path 1 of §8.2 the person's passkey must be a current controller in the verified history, and where a device key approves, the approving app holds no controller of a false account and the comparison fails. A selector that names a decoy the person's passkey does control is case 2: the defence is the person's choice of the library on "Continue", which shows the name and identity read from the verified history, never the selector's own text; that is weaker than an invite or a scanned address. **Stated limit:** an entitled writer can publish a selector naming another account that the same passkey controls, and nothing but the person reading that screen tells the two apart. A removed selector can lead an app to offer creation, which the person must still choose. Every entitled writer is inside this trust boundary; that is stated, not prevented. |
| 5 | A request file is placed in the shared container by an entitled writer | It is granted only by the person's passkey, for the app's own stored request, or after the six-digit comparison where a device key approves (§8.2). |
| 6 | A replayed approval | The request is bound to its envelope; a confirmed pairing is spent by one approval and expires after 600 s (admission design §4.9). |
| 7 | A record is unreadable | `unknown`. Nothing written, signed or deleted. |
| 8 | A passkey get is dismissed, declined, fails, or finds nothing | `noAnswer`. The screen stays, with another way forward. Nothing is concluded, nothing is created, and no stop state is entered (§2.1, §4). |
| 9 | The cloud folder has not downloaded, or cloud storage is unavailable | `presentNotReadable` or `unavailable`. The person is told the folder could not be checked; creation remains their explicit choice (§2.6). |
| 10 | A passkey answers and no library is confirmed | `needsLibrary`. Creation is not offered (§2.5). |
| 11 | A queued item made for one account is drained after the join changed | Q-2, Q-3 and §9 rule 5: kept, not signed. |
| 12 | A stopped app holds a folder lock | Not reachable in this design: one app per library with no Home (§8.1). |
| 13 | A crash between signing a grant and recording `granted` | Rows C16 and C17 (§5.1): state written by an existing host resumes without signing again; new-format state is `unknown`. |
| 14 | A grant made for an earlier request of the same member | `unknown`. The grant's embedded request must have the digest the join record holds (§9 rule 7). Today it would be accepted, because standing is found by member ID (§5.1). |
| 15 | A Home refuses the confirmation call | Exactly one outcome per answer (§4.1). No refusal joins, moves the join record backwards, or deletes. |
| 16 | Another app's creation is under way | `settingUp` or `configurationConflict` (§2.2). This app does not create, take over or sign. |
| 17 | The selector, or a hint, is wrong about the library's passkey or its relying party | Not used. The credential and its relying party are taken from the verified history's controllers (§2.5, §8.2). |
| 18 | The first passkey that answers can read the history but cannot approve | Not a failure. The app takes the approving controllers from the verified history and asks for them (§8.2). |
| 19 | Two apps create a library at the same moment | A stated limit until the creation document is built (§7.1). Each create succeeds in its own storage and one selector insert wins. The other app is `otherLibrary`, with the library it created unselected and untouched. Nothing is merged or deleted. |
| 20 | A verified history lists no credential that may approve | The passkey path is not offered. Approval by a device that holds the library remains (§2.5). |
| 21 | The selector's Home base is wrong or hostile | It is a candidate only. It is used once its history verifies against the account the person confirmed and `headQuorum` current Homes named by that history give fresh heads (§8.2). Otherwise it is not used, and nothing is created. |

---

## 14. Dependencies and open questions

### 14.1 Depends on the key model

This design depends on the following model of authority. It is the protocol's own (spec §6, §9). It is restated
because earlier revisions of this document leaned on one app approving another.

- **Authority is the library's keyring of controllers:** device keys, passkeys, security keys and a recovery kit.
  A controller is always a key (spec §6.1).
- **Every app is a writer.** Each has its own member key and a grant for exactly what it asks: granted terms are
  covered by the requested terms (spec §9.1, §9.2).
- **No app is the owner.** An app is admitted by a controller the person holds. It is never admitted by another
  app's allow-list. An app that holds a device key can approve with it; the key approves, not the app's identity.
- **A key shared between a developer's apps is not used.** Each app's member key is its own, and a device key
  stays in the one app that holds it.
- **A passkey is offered, never required**, on every platform. A person may decline one. They may later add a
  credential from another identity provider: the keyring allows a WebAuthn controller under another relying party,
  since each key descriptor names its own (spec §3.2), though no host offers that yet. So no state treats a
  declined passkey as an error or a dead end, and the text says "a relying party the library's keyring names",
  never "the relying party".

What rests on it: step B1 (§2.5), the second app (§8.2), and the rule that the selector is a hint (§7.2).

### 14.2 Depends on the admission design

Two questions of revision 2 are accepted in principle by the admission design's review and will be written into
that design as a requirement. They are no longer open here.

- **The join record in the admission store.** The admission store will hold each app's join record and its joined
  flag.
- **The account condition on a write.** The outbox commit will compare, in one transaction, the account a write
  was prepared for, the join record's stage and the joined flag.

A third requirement on that design follows from Appendix A (T16, T32):

- **Promotion records `admitted` atomically.** Promotion writes the join record's `admitted` stage in the same
  transaction that makes the generation live. The state "generation live, join record before `admitted`" must be
  unrepresentable. This machine does not repair it: when an attempt's result never reaches the machine (the
  sheet is torn down, the app stops), the next pass reads the facts, and a record at `admitted` with its live
  generation completes the join (row 30). Were the requirement not met, the same person would have a record at
  `opening` and a library that holds their grant, which is C18: `unknown`, with no way forward, after a passkey
  step that in fact succeeded. That outcome is the visible cost of the dependency, and the reason the machine
  does not treat a live generation as grounds to take up such a grant.

Until that lands with the admission store, these rules of this document are not met, and the existing stated
limit stands in their place: §9 rule 5 (first three points), §5.2 rule Q-3's "one unit", and §3's requirement
that a join record at `admitted` agrees with a live generation. The limit: a write that had already started when
the state changed can complete (§5.2).

§9 rule 7 depends on the core exposing the digest of the request a grant embeds. Until it does, rows C6 and C16
cannot make the comparison, and the kit does not ship (§5).

### 14.3 Open questions

Numbers are kept from revision 3 so that earlier reviews still point at the right question.

1. **Joining a library with no Home.** The admission design excludes accounts without a Home. What records
   `admitted` for a folder join, with no Home to confirm it? Until designed, §2.4 stops in `unsupportedLibrary`.
2. *Closed.* Binding a grant to the recorded request is a requirement (§9 rule 7); a mismatch is `unknown`.
3. **Android.** The cross-app store for the device selector: which app answers when several are installed, and
   its upgrade rules.
4. *Moved to the creation document* (`holderInstalled`).
5. **`needsLibrary` and creation.** A person whose passkey answers but whose library cannot be reached has no way
   to start a new library in this design (§2.5). Should there be one, and behind what warning?
6. *Moved to the creation document* (the store's integrity).
7. *Moved to the creation document* (quarantined candidates and released entries).
8. **Namespaces after genesis.** Does it stay deferred? §7.3 depends on the answer.
9. **Libraries with fewer namespaces.** A successor account, or a stop state only?
10. **`otherLibrary`.** What the person can do there, including leaving a library that has a Home.
11. **Platforms without a store for the selector.** The visible design of first run on the web and, until Q3, on
    Android, where this design offers no creation.
12. **Approval by the device key, to be confirmed.** §8.2 reads the person's alternative to adding a passkey as
    today's approval by the app that holds the device key, with the comparison. Is that the intended reading? Not
    blocking: the path exists either way.
13. *Closed.* Until the creation document is built, "Start a new library" is the host's existing create followed
    by the selector insert, with the stated limit of §7.1.
14. *Closed.* An app inserts the selector row when it becomes `joined` and when its own create succeeds (§7.2).
15. *Out of scope here.* Step B0 asks one relying party, supplied by the host (§2.3). Which relying parties to
    ask, and in what order, once a host offers a second one is a later proposal.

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

---

## Appendix A. Implementation tables

This appendix adds no design. It restates §2 to §9 as the tables a pure machine is coded from: facts and events
in, a state and an ordered list of effects out. The machine reads no file, clock or network itself; the adapter
answers every fact and carries out every effect in the order given (§12). Where tabulating needed a choice the
text above did not make, the choice is listed in A.7 for review.

A **pass** is a launch, a return to the foreground, Check Again or Retry (§5). On a pass the adapter reads the
facts of A.1 and the machine evaluates A.3 from row 1. A launch or a return to the foreground that arrives while
an effect's result is outstanding does not start a pass at once (T1).

### A.1 Input facts

Each fact has exactly the values listed. `unreadable` means the thing exists and cannot be read; it is never
mapped to `absent` (§9 rule 2).

| # | Fact | Symbol | Values | When read |
| --- | --- | --- | --- | --- |
| I1 | This app's identifier | `thisApp` | a value | Host constant |
| I2 | This app's configuration digest (§7.3) | `config` | a value | Host constant |
| I3 | The relying party for step B0 (§2.3) | `rp` | one value | Host constant |
| I4 | Whether the platform can ask B0 without a sheet when nothing is there | `silentGet` | `yes`, `no` | Host constant |
| I5 | Device selector (§7.2) | S | `absent`, `selected(account, app, homes)`, `creating(digest)`, `unreadable`, `unavailable`, `unsupported` | Every pass, and every reread of §9 rule 4 |
| I6 | Join record (§3) | R | `absent`; `record(account, stage, requestDigest, format)`; `unreadable`. The stage is `opening`, `requested`, `approving`, `granted` or `admitted`. The digest is absent at `opening`. The format is `legacy` or `new` (below). | Every pass |
| I7 | Marker, or the joined flag in new-format state (§3) | M | `absent`, `empty` (legacy only), `names(account)`, `unreadable` | Every pass |
| I8 | Saved pointer | P | `absent`, `account`, `unreadable` | Every pass |
| I9 | Stored request | Rq | `absent`, `digest`, `unreadable` | Every pass, before the session opens; again after it opens where a row says "reread" |
| I10 | Held files (record or session folders hold any file) | F | `absent`, `present`, `unreadable` | Every pass |
| I11 | Passkey journal | J | `absent`, `admitted(account)`, `unfinished`, `unreadable` | Every pass, and used only by rows where R is `absent` |
| I12 | Live generation for the record's account in the admission store (§3) | G | `live` (its manifest names this member), `absent`, `unreadable`, `notApplicable` (an account with no Home, or a build without the admission store, §14.2) | Every pass |
| I13 | Passkey presence, step B0 (§2.3) | K | `notAsked`, `credential(id, userHandle?)`, `noAnswer(reason)` | Asked on a pass only when nothing is held, S is `absent` or `unsupported`, and `silentGet` is `yes`; otherwise `notAsked`. Also the result of a get the person starts. |
| I14 | Cloud folder, step C (§2.4) | C | `notAsked`, `absent`, `libraries(list of (account, name, hasHome))`, `presentNotReadable`, `unavailable`, `unreadable`, `unsupported` | Asked on a pass only when nothing is held and S is `absent`; otherwise `notAsked` |
| I15 | The session, once opened | N | `notOpened`, `waiting` (no grant for this device), `grant(embeddedRequestDigest)`, `unreadable`, `failed`. The report names the account of the session that was opened, the session, and the library's Homes. | After the effect `openSession` |
| I16 | This device's own revocation in the verified history (§4.1) | V | `none`, `revoked` | After the session opens |
| I17 | A Home's answer to the confirmation call | A | `confirmed`, or one of answers 1 to 24 of §4.1, with `Retry-After` when given. The answer echoes the account, session and request digest the call was made for. | After the effect `askHome` |
| I18 | Account resolution (§2.5, §2.7) | — | `confirmed(account, candidateHome, source)` with source `invite`, `address`, `folder` or `selector`; `none`; `several` | When the person acts |
| I19 | Result of a passkey admission attempt, step B1 (admission design) | — | `promoted(account, session, homes, digest)`, `noAnswer`, `noImmediateAnswer` (the history verified and no eligible credential answered an immediate-only get; nothing was shown), `notVerified`, `noQuorum`, `retryable`, `refused(words)` | After the effect `startAttempt` |
| I20 | The library's controllers, from a verified history only | — | a list of (credential ID, relying party, may approve); the eligible set is those that may approve, and may be empty | With the verified history, in B1 |
| I21 | Namespace compatibility (§7.3) | — | `covers`, `lacks(list)` | With the verified history |
| I22 | Pairing (spec §7.3) | — | `digits`, `matched`, `differed(newComparison: yes or no)` | From the pairing layer |
| I23 | Result of a write the machine requested | — | `ok` (written and read back), `failed`; for the selector insert: `inserted`, `exists(row)`, `failed` | After each write effect |
| I24 | Result of the host's create (§7.1) | — | `created(account, homes)`, `failed`, `cancelled` | After the effect `runHostCreate` |
| I25 | A queued item (§5.2) | — | `bound(account)`, `unbound`, `undecodable`; and whether it is already durably in the library | At each drain |
| I26 | The history of a library the person chose, read from the folder (§2.4) | — | `verified(account, head)`, or not verified. It names the account whose history was read and the head it was verified up to. | After the effect `listFolder(account)` |
| I27 | An operation the adapter gave up | — | `abandoned`: the effect timed out, its sheet was torn down, or the state it needed was lost. It is no information about what happened; `failed` is information. | In place of any result |

Terms the tables use:

- **Nothing held:** R, M, P, Rq, F and J are all `absent`.
- **Own account:** the one account that R, M (when it names one), P and J (when `admitted`, and R is `absent`)
  name. Row 2 guarantees there is only one. In the C9 shape (M `empty`, P present, and R `absent` or `admitted`)
  J is not counted at all: a legacy app that is joined is never stopped by its journal (A.7 item 3).
- **σ, the selector against the own account:** `same` when S is `selected` with the own account; `other` when S
  is `selected` with another account; `none` when S is `absent`, `unsupported` or `creating`; `unavailable`.
- **Operation.** Every effect that reports a result is issued with an operation ID of its own, and the adapter
  hands the result back under that ID. The ID is opaque and is never issued twice: it is the machine's instance
  value, 16 random bytes that the host draws when it makes the machine, and a counter that never wraps. Two
  machines therefore never issue the same ID, and a result meant for a machine the host has replaced is foreign
  to its successor. Were the counter ever spent, no further effect would be requested and the state would be
  `unknown`. A result under any other ID,
  including an earlier one of the same machine, is not used and releases nothing. A result under the right ID
  that names another account, session or request than the effect did is `unknown`, and nothing is written; after
  row 44 the state stays `joined`, `legacy`, and only the upgrade is given up (A.7 item 24).
- **Answer or abandon.** The adapter answers every operation, or reports it abandoned (I27, T32). Nothing else
  ends an operation: a launch or a return to the foreground waits for it (T1). No operation outlives the process.
  After a restart the host makes a new machine, with a new instance value, which starts from the facts on disk
  and accepts no earlier ID.
- **Format.** `new`: the join record is a row of the admission store. `legacy`: the join began in state written
  by an earlier host release. That is the existing host's record file, and also a record this machine writes
  while it resumes such state (rows 13, 35 and 37).

### A.2 States and effects

**States.** The fifteen of §4, and five screens of §2 and §5 that §4 does not list. Naming them adds no rule.

| # | State | Defined in |
| --- | --- | --- |
| 1 | `detecting` | A pass is being evaluated, or the session is opening. Progress only. |
| 2 | `choices(offerCreate, folderUnchecked)` | §2.6; with `offerCreate` false it is the returning path of C2 |
| 3 | `foundLibrary` | §2.4: the libraries found, or download progress |
| 4 | `needsLibrary` | §2.5, §4 |
| 5 | `continue` | §2.2 A4, §4, §8.2 |
| 6 | `welcomeBack` | §2.5: step B1 is running as a passkey admission attempt |
| 7 | `waiting` | §4 |
| 8 | `confirm` | §4 |
| 9 | `pendingAdmission` | §4 |
| 10 | `passkeyJoinOwned` | §5.1 C12: the host's passkey join screen owns the state |
| 11 | `otherLibrary` | §4 |
| 12 | `heldByAnotherApp` | §4 |
| 13 | `settingUp` | §4 |
| 14 | `configurationConflict` | §4 |
| 15 | `unsupportedLibrary` | §4 |
| 16 | `cannotHold` | §4 |
| 17 | `joinProblem` | §4 |
| 18 | `refused(action)` | §4, §4.1; the action is none or Check Again |
| 19 | `unknown` | §4 |
| 20 | `joined(legacy, note)` | §4; `legacy` is the state of C9; `note` names another account in the selector (C8) |

**Effects.** The machine may request these and no others. An effect that writes reports I23 before the next
effect runs. At most one effect of a step reports a result, and it carries the step's operation ID (A.1). Every
effect that signs, publishes, asks a Home or changes a record names what it is for; the adapter carries it out
for exactly that, never for the session or account it happens to have open.

| # | Effect | Meaning | Ordering rule |
| --- | --- | --- | --- |
| X1 | `show(state)` | Show the state's screen (§4) | Last in each list |
| X2 | `readFacts` | Read I5 to I12 for a pass | First on a pass |
| X3 | `rereadSelector` | Read I5 again | At every point of §9 rule 4 |
| X4 | `askPresence(rp)` | The get of step B0, or one the person started | Never before X2 |
| X5 | `listFolder`, `listFolder(account)` | With no account, step C. With the account of a library the person chose from the listing, reading that library's history from the folder and verifying it from seq 1; reports I26. | Only when S is `absent` and nothing is held |
| X6 | `writeRecord(account, stage, digest; prior)` | Write the join record and read it back, only if the stored record is still `prior`: the record this app last read or wrote, or none. Any other record there fails the write (§9 rule 5): the adapter reports `failed`, and never rereads the record to try again. The machine writes again only after a pass has read the record anew. | Before the first persistent or signing step of the stage (§9 rule 1) |
| X7 | `openSession(account)` | Open the library's session; reports I15 and I16 | After Rq has been read wherever P exists (§5.1) |
| X8 | `startAttempt(account, candidateHome, credentialId, sheet)` | Step B1 as a passkey admission attempt. Only the credential ID is passed on, never the user handle. With `sheet` false every later get is immediate-only and names one eligible credential, so nothing is shown when none answers. With `sheet` true the ordinary sheet is presented for the first eligible credential. | After X6 wrote `opening`. With `sheet` true, only on the person's press (T31). |
| X9 | `startPairing` | Begin a comparison for the stored request | Only in `waiting` |
| X10 | `signGrant(account, session, digest)` | The approval step of C5: sign the grant for that request and record `granted`, one unit | After X6 wrote `approving`, and after X3 |
| X11 | `publish(account, session, digest)` | Publish after an approval (C5), over that session | After X3 |
| X12 | `askHome(account, session, digest)` | One history exchange, then one confirmation call with the member key, for that account and request; reports I17 | Never when V is `revoked` |
| X13 | `adoptLegacy(account, session, digest)` | Admission design §3.11, for that account | Before X6 writes `admitted` in the new store, for `legacy` format and an account with a Home |
| X14 | `writeJoinedFlag(account)` | Write the marker or joined flag and read it back | After X6 wrote `admitted`, and after X3 |
| X15 | `insertSelector(account, thisApp, homes)` | Insert if absent (§7.2); reports I23 | After the joined flag reads back, or after the host's create |
| X16 | `attach` / `detach` | Attach the library, allow the drain and sync; or stop them | `attach` only in `joined`, and only when the library was not attached or the session changed: a pass that stays joined over the same session does not ask for it again |
| X17 | `runHostCreate` | The host's existing create path (§7.1); reports I24 | Only from `choices` with `offerCreate` |
| X18 | `convertJournal(account, digest)` | C11: the journal at `admitted` becomes record `admitted` for that account, carrying the stored request's digest | Before X7 |
| X19 | `markLegacyItems` | Q-8 and Q-9, under the queue lock | Only in `joined` with `legacy` |
| X20 | `drainItem`, `removeItem`, `discardItem`, `requestSync` | §5.2 | As A.6 |

### A.3 The dispatch table

Rows are evaluated in order and the first match decides. Rows 1 to 38 are evaluated on a pass, before the session
opens (N is `notOpened`). Rows 39 to 58 are evaluated when a session opened by an earlier row reports N, and each
names the rows it follows. Row 38 is the catch-all of the first part. In the second part, the rows that follow
each opening row cover every value of N. "Row" names the case of §2.2 or §5.1 the line implements.

| # | Row | Precondition | Outcome |
| --- | --- | --- | --- |
| 1 | C15 | Any of S, R, M, P, Rq, F or G is `unreadable` | `unknown` |
| 2 | C15 | R, M, P and J name more than one account. J counts only when R is `absent` and the state is not the C9 shape of row 13. | `unknown` |
| 3 | §2.1 | Nothing held; S `unavailable` | `joinProblem`, with Retry |
| 4 | A4, C1 | Nothing held; S `selected`; homes not empty | `continue` |
| 5 | A5, C1 | Nothing held; S `selected`; homes empty; app is not `thisApp` | `heldByAnotherApp` |
| 6 | A6, C1 | Nothing held; S `selected`; homes empty; app is `thisApp` | `unknown` |
| 7 | §2.2 | Nothing held; S `creating(d)`; d equals `config` | `settingUp` |
| 8 | §2.2 | Nothing held; S `creating(d)`; d differs from `config` | `configurationConflict` |
| 9 | §2.4 | Nothing held; S `absent`; C `unreadable` | `unknown` |
| 10 | §2.4, C1 | Nothing held; S `absent`; C `presentNotReadable` or `libraries` | `foundLibrary` |
| 11 | §2.5, C1 | Nothing held; S `absent` or `unsupported`; K `credential` | `needsLibrary`, with the credential kept |
| 12 | §2.6, C1 | Nothing held; S `absent` or `unsupported`; none of rows 9 to 11 | `choices`, with `offerCreate` true only when S is `absent`, and `folderUnchecked` true when C is `unavailable` |
| 13 | C9 | M `empty`; P present; R `absent`, or R `admitted` for the same account | Open the session; then rows 39, 40, 42 to 44 |
| 14 | C15 | M `empty`; any other combination | `unknown` |
| 15 | C15 | M names an account; and P `absent`, or R `absent`, or R at a stage before `admitted` | `unknown` |
| 16 | C15 | M names an account; R `admitted` in `new` format; G `absent` | `unknown` |
| 17 | C8 | M names an account; R `admitted`; P present | Open the session; then rows 39, 40, 41 |
| 18 | C15 | M `absent`; R at `requested` or later; P `absent` | `unknown` |
| 19 | C13, C2 | M `absent`; R present; σ `other`; and not all of: R `opening`, P `absent`, F `absent`, Rq `absent` | `otherLibrary`. Nothing written. |
| 20 | C2 | M `absent`; R `opening`; P, F and Rq `absent`; σ `other` | Begin again: set the record aside and take the outcome of rows 4 to 6 for the selector's library. `opening` is rewritten for that account only when the person confirms it (T4, T5). |
| 21 | §2.1 | M `absent`; R present; σ `unavailable` | `joinProblem`, with Retry. The record stays. |
| 22 | C2 | M `absent`; R `opening`; P `absent`; σ `none` | `choices` with `offerCreate` false |
| 23 | C2 | M `absent`; R `opening`; P `absent`; σ `same` | Open the session; then rows 39, 40, 46 to 48 |
| 24 | C15, C3 | M `absent`; R `opening`; P present; Rq `absent` | `unknown`. Nothing opened. |
| 25 | C3 | M `absent`; R `opening`; P present; Rq a digest | Open the session; then rows 39, 40, 46, 49, 50 |
| 26 | C15, C4, C6 | M `absent`; R `requested`, `approving` or `granted`; P present; Rq `absent` or not the record's digest | `unknown`. Nothing opened. |
| 27 | C4 | M `absent`; R `requested` or `approving`; P present; Rq equals the record's digest | Open the session; then rows 39, 40, 51 to 53, 56, 57 |
| 28 | C6 | M `absent`; R `granted`; P present; Rq equals the record's digest | Open the session; then rows 39, 40, 54 to 56, 58 |
| 29 | C15 | M `absent`; R `admitted` in `new` format; P present; G `absent` | `unknown` |
| 30 | C7 | M `absent`; R `admitted`; P present | Open the session; then rows 39, 40, 45 |
| 31 | C13 | M and R `absent`; P present; σ `other` | `otherLibrary`. Nothing written. |
| 32 | C12 | M and R `absent`; J `unfinished` or `unreadable` | `passkeyJoinOwned`. The machine starts nothing else and touches no file. |
| 33 | §2.1 | M and R `absent`; P present; σ `unavailable` | `joinProblem`, with Retry |
| 34 | C15, C11 | M and R `absent`; J `admitted`; P present; Rq `absent` | `unknown`. The record at `admitted` carries the stored request's digest, and there is none. Only builds that were never released wrote this journal, so no shipped app can be stopped here. |
| 35 | C11 | M and R `absent`; J `admitted`; P present; Rq a digest | `convertJournal`, then open the session; then rows 39, 40, 45 |
| 36 | C15, C10 | M, R and J `absent`; P present; Rq `absent` | `unknown`. Not restarted as a new join. |
| 37 | C10 | M, R and J `absent`; P present; Rq a digest | Open the session; then rows 39, 40, 46, 49, 50 |
| 38 | C15 | **Catch-all:** any combination no earlier row matched | `unknown` |
| 39 | §4 | After any opening row; N `failed` | `joinProblem`, with Retry |
| 40 | C15 | After any opening row; N `unreadable`, or a reread of Rq is `unreadable` | `unknown` |
| 41 | C8 | After row 17 | `joined`; with σ `other`, the note and nothing taken; T25 |
| 42 | C9 | After row 13; σ `other` | `joined`, `legacy`, with the note. Nothing asked and no upgrade written this pass. |
| 43 | C9 | After row 13; σ not `other`; and Rq `absent`, or V `revoked`, or R `absent` with J `unfinished`, `unreadable` or `admitted` for another account | `joined`, `legacy`. No call is built and no upgrade is written. |
| 44 | C9 | After row 13; otherwise | `joined`, `legacy`; `askHome`; then A.5 |
| 45 | C7, C11 | After row 30 or 35 | Complete the join: T22 |
| 46 | C18 | After row 23, 25 or 37, or after the first open of a confirmed account (T4); N `grant` | `unknown` |
| 47 | C15 | After row 23 or T4; N `waiting`; a reread of Rq is `absent` | `unknown`. Nothing written: there is no request to record. |
| 48 | C1, C2 | After row 23 or T4; N `waiting`; Rq a digest | Write R `requested` with the request's digest; `waiting` |
| 49 | C15, C3, C10 | After row 25 or 37; N `waiting`; a reread of Rq differs from the digest read before the open | `unknown` |
| 50 | C3, C10 | After row 25 or 37; N `waiting`; Rq unchanged | Write R `requested` with that digest, in `legacy` format after row 37; `waiting` |
| 51 | C4 | After row 27; N `waiting` | `waiting` |
| 52 | C17 | After row 27; N `grant`; R in `new` format | `unknown` |
| 53 | C15, C16 | After row 27; N `grant(d)`; R in `legacy` format; a reread of Rq, or d, is not the record's digest | `unknown`. Nothing asked. |
| 54 | C18 | After row 28; N `waiting` | `unknown` |
| 55 | C15, C6 | After row 28; N `grant(d)`; d is not the record's digest | `unknown`. Nothing asked. |
| 56 | §4.1 | After row 27 or 28; none of rows 52 to 55; V `revoked` | `refused`, with no action. No call is built. |
| 57 | C16 | After row 27; none of rows 51 to 53, 56 | `askHome`, without signing again; then A.5 |
| 58 | C6 | After row 28; none of rows 54 to 56 | `askHome`; then A.5 |

A session report that names another account than the one the row opened is not evaluated by rows 39 to 58 at
all: it is `unknown`, and nothing is written (A.1, Operation).

Row C5 is the approval step and row C14 a failed write; both are transitions (T21, T23). Rows C16 to C18 cannot
be told from C4, C6 and C1 to C3 before the session opens, because the grant is read from the opened library;
they are rows 46 and 52 to 57.

### A.4 Transitions

"Pass" means: `readFacts`, then A.3 from row 1. Every state not listed has T1 as its only exit.

| # | State | Event | Next state and effects, in order |
| --- | --- | --- | --- |
| T1 | Any | Launch, return to the foreground; Check Again or Retry where the state offers one | Pass. Retry after a `Retry-After` is not offered before that time. While the result of an effect is outstanding, a launch or a return to the foreground starts nothing and abandons nothing: it is remembered as one pass, however many arrive. That pass runs when the step in progress has settled, which is when its result, and the result of every effect that result releases, has been answered; so an approval is never left signed and unpublished by it. It is dropped when the step ends in a pass anyway, and a pass that is still reading its facts already covers it. |
| T2 | Any, at a reread of §9 rule 4 | `rereadSelector` answers | σ `other`: `otherLibrary`, and nothing more is signed, written or published. `unavailable`: `joinProblem`. `unreadable`: `unknown`. Otherwise the step goes on. After row 44 the state stays `joined`, `legacy`, and only the upgrade is skipped. |
| T3 | Any screen but `unknown` | An invite is opened, or the person chooses "I have an invite" or "Use another library" (§2.7) | Account resolution (I18). `none` or `several`: the state stays. `confirmed`: if the own account, or S, names another account, `otherLibrary`. If it is the account this app already has progress for (R at `requested` or later, a stored request being resumed, `joined`, or `passkeyJoinOwned`), the state stays: nothing is written, the record is never rewritten as `opening`, and nothing is detached. Otherwise T4, or T5 when a credential is in hand. |
| T4 | `continue` ("Approve from an app or device that has your library"), or after T3 or T10 | An account is confirmed and no credential is in hand | `writeRecord(account, opening)`; a failed write is `joinProblem`. Then `openSession`; then rows 39, 40, 46 to 48. |
| T5 | `continue` ("Use your passkey"), or after T3 or T10 | An account is confirmed, a candidate Home is known and a credential is in hand | `welcomeBack`: `writeRecord(account, opening)`, then `startAttempt`. From `continue` with no credential kept, `askPresence` runs first; `noAnswer` returns to `continue`. |
| T6 | `choices` | "I already have a library": the person starts a get | `askPresence`. `credential`: `needsLibrary`. `noAnswer`: `choices`. |
| T7 | `choices` with `offerCreate` | "Start a new library" | `runHostCreate`. `cancelled`: `choices`. `failed`: `joinProblem`. `created`: T8. |
| T8 | `detecting`, after T7 | The host's create succeeded | `insertSelector`. `inserted`, or `exists` with the same account: pass. `exists` with another account: `otherLibrary`. Any other existing row: pass. `failed`: `joinProblem`. |
| T9 | `foundLibrary`, `needsLibrary` | A download finishes or fails, or the folder changes | Pass |
| T10 | `foundLibrary` | The person chooses a library that the folder listed | No Home: `unsupportedLibrary`. With a Home: `listFolder(account)` reads that library's history from the folder and verifies it from seq 1. Verified, for that account, with the head it was verified up to: T5 when a credential was kept, otherwise T4. The head is kept, and the host uses that same verified history for the attempt that follows: it does not fetch another and trust it in its place. Not verified, another account's history, or no head: `unknown`. |
| T11 | `welcomeBack` | Attempt `noAnswer`; or `noImmediateAnswer` when the button of T31 was already used for this attempt | Back to the screen B1 started from. No stop state. Nothing is asked again until the person chooses. A first `noImmediateAnswer` stays on `welcomeBack` and offers the button of T31. |
| T12 | `welcomeBack` | The history verified; namespaces `lacks` | `cannotHold`. Nothing signed. |
| T13 | `welcomeBack` | The history verified; the eligible set is empty, whether or not the history lists controllers that may not approve | The passkey path is withdrawn. `openSession`; then rows 39, 40, 46 to 48: approval by a device that holds the library. |
| T14 | `welcomeBack` | Attempt `notVerified` | The candidate Home is not used. Back to the screen B1 started from, with a plain note. Never creation. |
| T15 | `welcomeBack` | Attempt `noQuorum`, `retryable` or `refused(words)` | `noQuorum`, `retryable`: `joinProblem`. `refused`: `refused`, with no action. |
| T16 | `welcomeBack` | Attempt `promoted`, for the account that was confirmed | `rereadSelector` (T2); then a pass. Promotion has already written the record at `admitted` with its live generation (§14.2), so the disk knows more than the machine does: the pass reads it and completes the join through row 30 and T22 (the joined flag, then `joined`). The machine writes no record here. A promotion it was told of and one it never heard of take the same path. If the facts still show `opening`, the store or the adapter broke its contract, and the pass ends in C18, `unknown` (row 46). |
| T17 | `waiting` | The pairing layer reports `digits` | `confirm` |
| T18 | `confirm` | `matched` | `waiting`: the pairing is confirmed and the grant is awaited |
| T19 | `confirm` | `differed` | The pairing has ended. `waiting`, with a new comparison offered unless the failure limit of spec §7.3 is reached. |
| T20 | `waiting` | The session reports that this device's grant arrived | Pass |
| T21 | `waiting`, row 51 | The person approves the stored request with a controller this device holds (C5) | (1) `rereadSelector`. (2) `writeRecord(approving)`. (3) Read the request; `rereadSelector`. (4) `signGrant`; `rereadSelector`. (5) `rereadSelector`; `publish`. (6) `askHome`; then A.5. Each reread is T2. |
| T22 | After `askHome` (rows 44, 57, 58, T21); and row 45 | A `confirmed`; or row 45 is reached | (1) `rereadSelector` (T2). (2) For `legacy` format and an account with a Home, `adoptLegacy`. (3) `writeRecord(account, admitted, digest)` in the new store, where it does not hold that already. (4) `writeJoinedFlag`, read back. (5) `joined`: T25. After row 44, the upgrade is written only on a pass where the marking of D3 finished with none left (Q-8). |
| T23 | Any write, signature or publication of T21 or T22. The selector insert of T25 is not one of them. | It reports `failed` | `joinProblem`: "couldn't save its progress". Not joined, nothing claimed, no share address saved (C14). The next pass rereads the disk. After row 44 the state stays `joined`, `legacy`. |
| T24 | After `askHome` | Answer 1 to 24 | A.5 |
| T25 | `joined`, on entry | — | `insertSelector` when S is `absent`; then `attach`, save the share address, and the drain of A.6. The insert never keeps a joined app out of its library: `failed` attaches all the same, and the insert is asked again on the next pass that finds no row (A.7 item 9); `exists` with another account is `joined`, with the note. After row 44 a failed insert or another account's row skips the upgrade on that pass. `attach` is asked on entry and when the session changed, not on a pass that stays joined over the same session. |
| T26 | `joined` | A pass or a reread no longer gives `joined` for the same account over the same session | `detach`; then the state the dispatch gives |
| T27 | `settingUp`, `configurationConflict` | The selector is reread and its answer changed, including to `absent` or `unsupported` | Pass: detection restarts from the top |
| T28 | `otherLibrary`, `heldByAnotherApp` | — | Terminal until a pass reads different facts (T1). The screen offers the way to open the other app, which is not a transition, and T3. |
| T29 | `passkeyJoinOwned` | The host's passkey join screen reports that it finished or was left | Pass |
| T30 | `pendingAdmission`, `refused` with Check Again, `joinProblem`, `unknown` | Check Again or Retry | Pass: one history exchange and one confirmation call at most (§4.1). Nothing repeats by itself. |
| T31 | `welcomeBack`, after a first `noImmediateAnswer` | The person presses "Use your passkey" | `startAttempt` with `sheet`: the ordinary passkey sheet for the first eligible credential. Offered once for an attempt; no other event presents the sheet. Its results are those of T11 to T16. |
| T32 | Any, with a result outstanding | The adapter reports the operation `abandoned` (I27) | Abandoned is no information, where `failed` is information. Nothing that waited for the result is released, nothing is taken as having failed, and a library that is attached stays attached. `readFacts`, and `openSession` on a pass over a library that is attached: the state stays `joined` over the same session, with no effect, and the next pass tries again. `readFacts` or `openSession` with nothing attached: `joinProblem`, with Retry. `startAttempt`: a pass. No screen is chosen from memory; the person lands on the screen the facts give, with a plain note that the passkey step did not finish. A promotion the machine never heard of left the record at `admitted` (§14.2), which is row 30; a record still at `opening` is row 22 or 23, and `unknown` if the session then reports a grant (row 46). `askPresence`: as `noAnswer`. `listFolder`: the folder could not be checked, as `unavailable`; for a chosen library the listing stays, and nothing is verified. Any write, `signGrant`, `publish`, `adoptLegacy`, `convertJournal`: `joinProblem`, with a note that the step did not finish and can be tried again, never "couldn't save its progress", because nothing is known about the write. Nothing is claimed and the next pass rereads the disk; after row 44 the state stays `joined`, `legacy`. `askHome`: as answer 4 of §4.1, a Home that has not answered. `rereadSelector`: the step stops, as for `unavailable` (T2). `runHostCreate` and the insert after it: `joinProblem`; the next pass reads what the create left. The insert at `joined`: the library is attached (T25). A launch or a return to the foreground remembered meanwhile (T1) then runs. |

### A.5 Refusal dispositions, by dispatch row

§4.1 is the table. This is how each `askHome` uses it.

| After | `confirmed` | Answers 3 and 4 (`unavailable`, no answer) | Every other answer n |
| --- | --- | --- | --- |
| Row 57 (C16), row 58 (C6), T21 (C5) | T22 | Row n of §4.1: `pendingAdmission`, Check Again | Row n of §4.1: its state and its one action |
| Row 44 (C9) | T22: the upgrade | Stays `joined`, `legacy`; asked again on the next pass | `pendingAdmission` |

In every cell the join record does not move backwards and nothing is deleted (§4.1).

### A.6 The queue

The drain's input is an item, not a pass, so its rules are a table of their own. Accepting an item is outside the
drain: it never fails because the join is unsettled (Q-1), the inbox keeps its bound of 128 (Q-5), and the saved
address stays available in every state (Q-10). At each drain the whole staging area is read (Q-6), and for each
item the first matching line decides.

| # | Rule | Precondition | Outcome |
| --- | --- | --- | --- |
| D1 | Q-2 | The state is not `joined` | Nothing is drained. Every item is kept. |
| D2 | Q-7 | The item is `undecodable` | Discarded, with no notice |
| D3 | Q-8, Q-9 | The item is `unbound`; the state is `joined` with `legacy` | Marked, under the queue lock, for the saved pointer's account; then evaluated again from D5 |
| D4 | Q-8 | The item is `unbound`; any other device | Kept, never added, counted in the note |
| D5 | Q-6 | The item's account is not the joined account | Kept, never signed, removed or reassigned; counted in the note |
| D6 | Q-4 | The item is already durably in the library | Removed from the queue |
| D7 | Q-3, Q-4 | Otherwise | One unit, with nothing awaited inside it: check that the state is still `joined`, for the same account, over the same session, and write. Removed once durably in the library. A failed check stops the drain. |
| D8 | Q-11 | After the last item | Check once more that the state is `joined`, for the same account, over the same session; only then `requestSync` |

### A.7 Resolved while tabulating

Each line is a choice the tables needed and the text did not make. Each follows "own state first" and, where that
did not decide, the outcome that writes, signs and deletes least.

1. **C1 against A4 to A6.** Both describe an app that holds nothing. The A rows choose the screen; C1 is the
   write-ahead that follows once the person has confirmed an account (rows 4 to 6, T4, T5). No record is written
   for an account the person has not confirmed.
2. **"Holds nothing" includes the stored request.** Held files or a stored request with no record, marker,
   pointer or journal is `unknown` (row 38).
3. **The journal is read only when there is no record.** With a record, the record decides. An empty marker with
   a saved pointer is C9 whatever stage the journal is at and whatever account it names: in that shape the journal
   is left out of row 2 as well (row 13). A journal that is unfinished, unreadable or admitted for another account
   does not stop such an app; it only holds back the upgrade (row 43).
4. **An interrupted C9 upgrade.** An empty marker, a saved pointer and a record at `admitted` is C9 run again,
   not `unknown` (row 13).
5. **A selector that names no account.** For an app that holds something, `absent`, `unsupported` and `creating`
   all count as "no selector". `settingUp` and `configurationConflict` are entered only when nothing is held.
6. **A selector that is `unavailable`.** `joinProblem` when nothing is held and in every row that has not yet
   joined (rows 3, 21, 33). C8 and C9 stay joined, and C12 stays with the passkey join screen.
7. **Order among stops.** Damage in the app's own files (rows 14 to 18) comes before `otherLibrary`;
   `otherLibrary` (rows 19, 31) comes before a missing or changed stored request (rows 24, 26, 34, 36) and before C12
   (row 32).
8. **C2, "begin again".** The record is set aside and the selector's library is offered as to an app that holds
   nothing. `opening` is rewritten only on the person's confirmation (row 20).
9. **The selector insert at `joined`.** It is requested on every pass that enters `joined` with the selector
   `absent`, including C8 and C9 in steady state, not only on the pass that first joins (T25).
10. **Format of a resumed legacy join.** A record this machine writes while resuming state from an earlier release
    is `legacy`, so a grant that arrives later is C16 and not C17, and adoption runs before `admitted` (rows 50,
    57; T22).
11. **C8 in a legacy layout.** §5.1 names C7, C9, C11, C6 and C16 for adoption, and not C8. Row 17 keeps such an
    app joined and does not apply the live-generation check to it. Whether and when it is adopted is not decided
    here.
12. **This device's own verified revocation.** It is `refused` where a confirmation call would be built (row 56).
    In C9 no call is built and the app stays as it was (row 43). C8 is not changed by it.
13. **C9's three answers against §4.1.** `confirmed` is "yes"; answers 3 and 4 are "unreachable"; every other
    answer is "no" (A.5).
14. **C9 with another account in the selector.** Joined with the note, as C8, and no upgrade is written on that
    pass (row 42).
15. **A candidate Home that fails in B1.** A history that does not verify returns to the screen B1 started from,
    with a note (T14). Heads that are stale or unreachable are `joinProblem` (T15).
16. **`cannotHold`.** It is evaluated when B1 holds a verified history, before any authority signature (T12). It
    is not applied to an app that is already joined.
17. **The create race.** The app whose insert loses is `otherLibrary` on that pass (T8). On later passes its own
    state decides, and this document does not say what state the host's create leaves; if that is the state of
    C8, the app is joined to the library it created, with the note. The arbitrated machine removes the case.
18. **Other results of the host's create.** A failed create or a failed insert is `joinProblem`; a cancelled
    create returns to `choices`; an existing row that names no other account leads to an ordinary pass (T7, T8).
19. **A folder library whose history does not verify.** `unknown` (T10).
20. **An invite for another library while joined.** `otherLibrary`, as §2.7 says; nothing is written, so the next
    pass returns to C8 (T3).
21. **A journal at `admitted` with no stored request.** `unknown` (row 34). Only builds that were never released
    wrote that journal.
22. **A session that is waiting with no stored request.** `unknown`, and no record is written (row 47).
23. **Confirming the account the app already has.** The state stays (T3). `unknown` would detach an app that is
    joined, and T4 would rewrite a record that is past `opening`.
24. **Results are tied to their effect.** Each awaited effect has an operation ID; reports name the account and
    session they are about (A.1, Operation). A stale or foreign ID is ignored rather than treated as damage,
    because an honest adapter produces one whenever a step was superseded: the attempt withdrawn by T13, or a
    confirmation repeated by T3. A report about the wrong account or session under the right ID is `unknown`.
25. **A launch or a return to the foreground during a step.** Remembered as one pass and run when the step has
    settled (T1). Abandoning the step would leave its result unanswered: a promotion with no record at
    `admitted`, or a grant signed and not published.
26. **A failed selector insert at `joined`.** The app is attached all the same (T25). The selector is a hint
    (§7.2), and item 9 asks for the insert again.
27. **The ordinary passkey sheet.** A button on `welcomeBack`, pressed by the person, once for an attempt (T31).
28. **A named library in `needsLibrary`.** Not offered. Row 10 comes before row 11, so that screen never has a
    listing; the folder changing is a pass (T9), and the person otherwise reaches a library through T3.
29. **The history of a chosen library.** The effect names the account, and its result names the account and the
    head that was verified (I26, T10). An operation ID alone would let a history of another library confirm the
    one the person chose.
30. **An effect that never reports.** The adapter reports it abandoned (T32). Abandoned is no information and
    `failed` is information: an abandoned open or read leaves an attached library attached, where a session that
    reports `failed` or `unreadable` is evidence and takes rows 39 and 40. An abandoned attempt is neither an
    error screen nor a return to the screen it started from. It may have gone further than the machine was told,
    so a pass reads the facts and they decide.
31. **Launch and foreground together.** The second is covered by the pass that is still reading its facts and is
    dropped (T1). Once the facts are read, a later one is remembered as one pass.
32. **An attempt that was abandoned after it was promoted.** The facts decide (T32). Promotion writes the record's
    `admitted` stage together with the live generation (§14.2), so the pass finds `admitted` and completes the
    join (row 30). A record still at `opening` with a grant in the library is C18, `unknown`, in either format: it
    is what a planted grant looks like, and the live generation is no reason to treat it otherwise.
33. **A promotion is read, not written.** After `promoted` the machine rereads the selector and runs a pass (T16).
    Writing `admitted` itself would require the record to be at `opening`, which an atomic promotion (§14.2) has
    already changed, so a join that succeeded would show a problem until the next pass.
34. **Operation IDs across machines.** An ID carries the machine's instance value (A.1, Operation). A counter
    alone starts again with every machine, and the first result of the old machine would be taken by the new one.
