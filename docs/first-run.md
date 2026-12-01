# First run: finding a person's library

**Status:** draft, revision 2, 2026-12-01, in response to review. Not implemented. Not spec text: it changes no
wire object and no verifier verdict. Statements about current behaviour were checked against the code at this
revision and name the file. Everything else is a proposal.

**Scope.** What a host app does on first launch to decide between continuing, joining and creating:

- detection of a library already on the device (step A), of a library in the person's own cloud folder (step C,
  detection only), and of no library (step D);
- the passkey path (step B) as the protocol provides it today, given an account and a Home;
- the stop states, and a normative compatibility table for the join states host apps already ship;
- a crash-safe machine for creating a library when several apps may try at once.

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

The person opens a host app and is in their library, or is told plainly why not. The app works out whether a
library exists. It does not open with the question "create or join?" when the device can answer it.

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

The machine asks in the order A, B, C, D and stops at the first hit. Each question is an adapter input with a
typed result (§12).

| Step | Entry condition | The person sees |
| --- | --- | --- |
| A | The device selector is readable and names a library, or records a creation under way | "Continue" with the library's name, or a stop state (§2.2) |
| B | Selector `absent`. The person supplied or confirmed an account and a Home, and has a passkey of the library | "Welcome back", then today's passkey flow (§6) |
| C | Selector `absent`. The person's own cloud folder holds a library | "Found your library" (§2.4) |
| D | Three completed `absent` answers (§2.1) | "Get started" (§7) |

"I have an invite" and "Use another library" are secondary actions on every screen (§2.6).

### 2.1 What counts as absent

Step D creates a library, so its entry condition is strict. It needs **three completed `absent` answers**:

1. the device selector: the selection store opened and holds no row (§7.1);
2. the passkey question: the platform completed a get and reported that no credential of the relying party is
   available;
3. the cloud folder question: the person's cloud storage was reachable and listed, and holds no library.

Nothing else counts. Each of these stops the machine before step D:

| Answer | Examples | Result |
| --- | --- | --- |
| `unreadable` | a half-written file, a row that fails to parse, a store of a newer format | `unknown` |
| `unavailable` | cloud storage signed out or not reachable; the shared container not mounted | `joinProblem`, with Retry |
| `presentNotReadable` | a cloud placeholder not yet downloaded | wait, with progress (§2.4) |
| `cancelled` | the person dismissed a sheet | stay on the screen |
| `timedOut`, provider error | a platform call that did not finish | `joinProblem`, with Retry |
| `unsupported` | the platform cannot answer the question at all | the person chooses (below) |

Where a question is `unsupported`, or the platform cannot tell "no credential" from "cancelled", the machine has
no proof of absence. It then shows the returning paths (passkey, invite, another library) and a visible "Start a
new library" action that the person must choose. It never creates on its own.

This replaces the earlier wording that let "cloud folder not available" enter step D: pointer absent, no
credential and an unavailable cloud container would have created a second library.

### 2.2 Step A: a library already on this device

**Entry.** The selection store reads and holds a row (§7.1). For a row in `selected`, one of:

| Case | This app's own state (§3) | Result |
| --- | --- | --- |
| A1 | Join record `admitted` and marker, same account | Open the session. Joined. |
| A2 | Join record `admitted`, no marker, same account | Open the session; reread the selector; write the marker; then joined. A marker write that fails leaves a plain problem, not joined (§5, C6 and C13). |
| A3 | Join record for the same account at an earlier stage | Resume that stage (§5) |
| A4 | Nothing: no join record, marker, saved pointer or held files | `continue` when the library has a Home; `heldByAnotherApp` when it has none (§8) |
| A5 | Anything naming another account | `otherLibrary` |
| A6 | Any other combination | The row of §5 that matches; otherwise `unknown` |

For a row in `claimed` or `genesisDurable` held by another app: `heldByAnotherApp`. Held by this app: §7.3.

**Opening is not joining.** Opening the session lets the machine read what the library holds. Only `joined`
attaches the library to the app, drains queued items, and asks for sync (§5).

**Signed in A4, `continue`.** This app's new member key signs its request (`raw`, admission design §4.4). The grant
is signed by a controller of the library in the app that holds one, after the six-digit comparison (§8.2).

### 2.3 Step B: a passkey

Step B runs today's passkey flow. That flow starts from an account and a Home's base (§1), so step B starts only
when the device has both from a source the person supplied or confirmed: an invite, a library address they
entered or scanned, or the cloud folder of step C. A passkey alone does not locate a library in this design (§15).

**Presence check.** The adapter runs one get with no allowed credential and the platform's immediately-available
preference, where the platform has one.

- The challenge is generated on the device. The get contacts nobody. No server issues a nonce before discovery: a
  lookup that did would learn every launch of every app.
- `noCredential`, completed: counts toward step D (§2.1).
- A credential answers: the machine has a credential ID and, where the platform returns it, a user handle. Neither
  names a Home, and neither proves which account is the person's (§6.2). With no account and Home supplied, the
  machine stops in `needsLibrary`: "Welcome back. Open your invite, or scan from a device that has your library."
  It never creates.
- `cancelled`: the machine stays on the screen with the same secondary actions.

**Web.** Conditional mediation does not give a dependable "no passkey" answer and may stay pending for the life of
the page. It cannot prove absence, so on the web the passkey question is never `noCredential` and the machine
never reaches step D on its own. The page offers the passkey path and a visible "Start a new library" action. That
screen is not designed here (Q5).

**Limit.** Step B can only succeed for a library with a Home. The passkey proves who is asking; without a Home
there is nobody to ask.

### 2.4 Step C: a library in the person's own cloud folder (detection only)

**Entry.** Selector `absent`, and the adapter finds an account's record folder in the person's own cloud storage.

- A placeholder that has not downloaded is `presentNotReadable`: the machine waits and shows progress.
  `FolderMedium` already reports such placeholders as `unavailable`, never as absence ([session.md](session.md)).
- Cloud storage that is signed out, disabled or unreachable is `unavailable`. It is not `absent` (§2.1).
- More than one library in the folder: the person chooses. The machine does not pick.

**The person sees.** "Found your library" with its name.

**What follows is not designed here.** The history is read from the folder as files and verified from seq 1. For a
library with a Home, the join is an admission attempt or step B. For a library with no Home, the admission design
does not apply: an account with no Home is not promoted by an attempt and joins through its shared folder as 0.5
provides (admission design §3.7, §8.1). How that folder join records `admitted` without a Home to confirm it is
open (Q3). This document specifies the detection and the stop states only.

### 2.5 Step D: none

**Entry.** The three completed `absent` answers of §2.1.

**The person sees.** "Get started", then the creation screen of §7.5 with the warnings the spec requires.

### 2.6 Secondary paths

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
| **Join record** | One per app and account, in that app's own storage | How far this app's join has gone: `opening`, `requested`, `approving`, `granted`, `admitted`. With the marker, it is the durable record that this app is joined. | For as long as the app holds the library | Not an attempt row. |
| **Admission attempt** | One per generation; several may exist for one account | The state of one try at admission (admission design §3.5) | Short. Never-disclosed attempts expire; promotion **removes** the row; discard deletes it (admission design §3.7, §3.8) | Not a record that the app is joined. |

Consequences:

1. **The attempt row is never the joined record.** It is gone after promotion. The join record is written
   `admitted` in the same pass that sees promotion commit, and it is the join record and marker that later passes
   read. For an account with a Home, a join record at `admitted` must agree with the admission store: a live
   generation for that account whose manifest names this member. Disagreement is `unknown`.
2. **Accounts with no Home do not use attempts** (admission design §8.1). The earlier sentence "with no Home the
   record alone decides" is withdrawn; see Q3.
3. **`repair()` is narrower than the first draft said.** It covers a failed open after promotion (admission design
   §3.7). It does not reconcile the selector, the join record, the marker or legacy state. This design has no
   recovery from `unknown`.
4. **Attempts are deleted.** The detection machine deletes nothing, but the admission store expires and discards
   attempts under its own rules. That is one more reason an attempt cannot stand for a join.

The join record lives where its stage can be compared in the same transaction as a signature's point of effect
(§9 rule 5). On platforms with an admission store that is a table in that store. A host that already keeps a join
record as a file migrates under §5; the file's rules are unchanged until then.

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
| `needsLibrary` | A passkey answered and no account and Home are known (§2.3) | "Welcome back", with invite and scan | None | None |
| `otherLibrary` | The selector names an account other than the one this app's join record, marker, saved pointer or held files name; or an invite names another | "This device has another library", with both names | None signed, written or published. Ends at the next reread (§9 rule 4). | None |
| `heldByAnotherApp` | The library has no Home and another app holds it (§8.1); or another app holds a creation claim (§7.3) | "Your library is in another app on this device" | None | None |
| `cannotHold` | The library's namespaces do not cover what this app declares (§7.4) | A plain explanation. Nothing is created. | None | None |
| `joinProblem` | A step failed in a way a retry can fix: a write did not land, a Home refused, a provider was unavailable | A plain problem and Retry | None new. The stage already recorded stays; the next pass rereads the disk. | As the recorded stage allows |
| `unknown` | The saved details do not agree with each other (below) | "This app can't open your library. Nothing has been changed or deleted." Check Again; open the app that holds the library; write to support | None written, signed or asked. Sync stopped. The library closed. | None |
| `joined` | §9 rule 3 holds | The app | — | — |

**`joinProblem` never undoes a signature.** Signing a grant and recording `granted` are one non-cancellable unit
(admission design §3.5, `verified`). A failure inside that unit is not a `joinProblem` that falls back to the
stage before: the next pass finds either no grant and the earlier stage, or the grant and `granted`, or a
combination that §5 names `unknown`.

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
  with no grant;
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
| C1 | Nothing, no held files | Write join record `opening` for the selector's account, then open. No selector: the screens of §2. | Waiting: record `requested` with the request's digest; `confirm`. | From empty state, the record reads `opening` before any file of the session exists. |
| C2 | Record `opening`, no saved pointer | Open the selector's account if it is the record's. Another account: begin again for it only if there are no held files; otherwise `otherLibrary`. | As C1. A grant here: `unknown`. | Kill between the record and the pointer; relaunch with the same and with another selector, with and without held files. |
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
| C16 | Record `approving`, and a grant is present | **Not covered by the existing table.** Proposed: `unknown` unless the grant is of the exact stored request, in which case the record is moved to `granted` and C6 applies. | — | Kill inside the signing unit at each write. To be confirmed (Q4). |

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

**Stated limit, carried over.** One write that had already started when the state changed can complete. Closing
that gap needs the SDK to take a precondition at the point of effect; that is §9 rule 5.

---

## 6. Step B: the passkey flow as it is today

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

**SDK requirement.** The identify get of §2.3's presence check and sheet 1 are the same ceremony: a local body,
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
5. A hint or address that leads nowhere is never treated as "no library". Step B then stops; it does not become
   step D.

---

## 7. Creating a library

### 7.1 The selection store

The device selector is one row in a small **selection store** that every entitled app on the device can open.

- It must meet the contract of the admission store (admission design §3.2): compare-and-set, linearizable across
  every process that opens it; success reported only once durable; no commit visible before it is irrevocable;
  anything unrecognised fails closed. On Apple platforms that is SQLite in WAL mode in the shared container.
  File-and-lock designs are rejected for the reasons given there.
- It holds the selector row and a list of quarantined candidates. It holds no records and no keys. It is not the
  shared record store of §15.
- A store this app cannot open, cannot read, or finds in a newer format is `unreadable`: `unknown`, and nothing is
  created.

The row is one of:

| State | Fields | Meaning |
| --- | --- | --- |
| absent | — | No library selected and no creation under way |
| `claimed` | candidate ID, configuration digest, holder, epoch | One app is creating. No genesis is durable. |
| `genesisDurable` | the above, and the account ID | The holder's own storage durably holds the genesis and first `rekey` of that account |
| `selected` | account ID, the creating or joining app | This device uses that account |

- **Candidate ID.** 128 random bits. Key names and the candidate's directory are derived from it, as generation
  names are (admission design §3.3).
- **Configuration digest.** SHA-256 over the canonical genesis configuration: the label, the namespace list
  (distinct, sorted, at most 64, spec §8), the keyring and policy, and the Home list.
- **Holder.** The app's identifier and a process incarnation: boot ID, process incarnation and a random value, as a
  lease holder is identified in the admission design §3.6.
- **Epoch.** An integer raised by every takeover. It fences every later effect.

`selected` is the device selector. There is no separate pointer file to write after genesis, so there is no window
between "genesis done" and "pointer written".

### 7.2 The machine

| Step | Action | Fence |
| --- | --- | --- |
| K1 | One transaction: insert the row as `claimed` with a new candidate ID, the configuration digest, the holder and epoch 1. The insert fails if a row exists. | — |
| K2 | Create the owner and member keys under names derived from the candidate ID. Build the genesis and first `rekey`. Write them to the candidate's directory in the holder's own storage and sync. Nothing reads a candidate directory except through the row. | Before each write, compare candidate ID and epoch with the row. This check alone fences nothing (a process can be suspended after it); K3 is the fence. |
| K3 | One transaction: compare state `claimed`, candidate ID and epoch; set `genesisDurable` with the account ID. Reported only once durable. | **The point of effect.** If the compare fails the candidate is not a library and never becomes one. |
| K4 | Reread the row. Open the session on the candidate; where the configuration has Homes, publish. | Every publish and every later signature compares the epoch at its own point of effect (admission design §3.6). |
| K5 | One transaction: compare `genesisDurable`, candidate ID and epoch; set `selected`. | — |

**Guarantee.** At most one account is ever `selected` on a device by creation, and a `selected` row always names
an account whose genesis was durable in the holder's storage at K3.

**Not guaranteed.** "No second genesis." A holder that loses its claim may already have built and stored a genesis
in its own storage. That genesis is **quarantined**: its candidate ID is listed in the selection store by the
takeover, it is never opened as a library, never published, and never selected. It may remain on disk. Nothing
here deletes it (Q7).

### 7.3 Crashes, contenders and takeovers

| Situation | Seen by | Result |
| --- | --- | --- |
| The insert at K1 fails | A contender | It reads the row. Same configuration digest: it waits and enters step A when the row reaches `selected`. Different digest: §7.4. It never races. |
| The holder died in `claimed` | The same app, relaunched | A new incarnation of the same app takes the claim over: one transaction comparing candidate ID and epoch, writing a new candidate ID, epoch + 1, and listing the old candidate as quarantined. Then K2. |
| The holder died in `claimed` | Another app | The same takeover, allowed only after the holder is judged dead by observation: no change to its heartbeat for 60 s of the observer's own monotonic clock, or a different boot ID (admission design §3.6). Never on a wall-clock timer. Until then: `heldByAnotherApp`. |
| A holder resumes after a takeover | The old holder | Its K3 compare fails. Its candidate is quarantined. It then reads the row and behaves as a contender. |
| The holder died in `genesisDurable` | The same app, relaunched, with the candidate's keys and files readable | It verifies that the candidate directory's genesis digest is the recorded account ID, then continues at K4. |
| The holder died in `genesisDurable` | Another app | `heldByAnotherApp`. It cannot finish: the records and the owner key are in the holder's private storage. It never takes over a `genesisDurable` row. |
| The holding app was removed and reinstalled | That app | The row names this app and the candidate's keys or files are gone. In `claimed`: takeover as above. In `genesisDurable` or `selected`: `unknown`. A genesis may have been published; nothing here may create another. Releasing such a row is the person's decision and is not designed (Q7). |
| The selection store cannot be read | Any app | `unknown`. |

Admission leases do not provide any of this. A lease only delays deletion; it is the epoch compared at the point
of effect that fences (admission design §3.6). The same division holds here: the heartbeat decides when a takeover
may be tried, and the epoch decides whether a stale holder's work can take effect.

### 7.4 Namespaces

- Namespaces are fixed at genesis, at most 64, and never removed (spec §20). Adding one later is deferred (Q8).
- Every app of one developer supplies the same canonical namespace list to the kit. It is bound into the claim
  through the configuration digest.
- A contender whose list differs from the claim's **stops** in `cannotHold`. It does not race, and it does not
  create a second library.
- An existing library whose namespaces do not cover what an app declares: that app stops in `cannotHold` and
  creates nothing. Moving such a library to a successor account is separate work (Q9).

### 7.5 What the person is told

"Get started" is not one tap.

- **No Home.** A library with no Home is created only by explicit choice: the Swift session refuses an empty Home
  list unless the host sets `createWithoutHome` (§1). The kit sets it only on this path.
- **Warnings.** Before anything is written, the creation screen states, in words, each warning the spec requires
  for what is about to exist (spec §6.4). For a library created on one device with one device-held owner key and
  no Home, that includes at least: the account has no Home; losing this one key leaves no control quorum; every
  control key is on one device.
- **Passkey.** Creation does not require a passkey. Offering one is where the warnings point.

**Signed.** Genesis and the first `rekey`, by a device-held owner key, at K2. They take effect at K3.

### 7.6 Two existing libraries

Two libraries are never merged or switched silently. A device that holds one and is shown another lands on
`otherLibrary`. What the person may do there is not designed (Q10).

---

## 8. A second app on the same device

### 8.1 A library with no Home: one app per library

With a Home, each app is its own member with its own generation and syncs through the Home. Without one, a second
app would need somewhere to read and write the same records.

**For now the design is one app per library until a Home exists.** A second app that finds a selected library with
no Home stops in `heldByAnotherApp`, with a plain explanation and the way to add a Home. It creates nothing.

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
   "exists" query. `unavailable`, `cancelled`, `timedOut` and `unsupported` are not `absent` either (§2.1).
3. **`joined` is claimed late.** A library that holds this device's grant is `joined` only after a Home confirms
   the member when asked with this device's member key, or the join record already says `admitted`; and then only
   once the marker is written and reads back. For a library with no Home, see Q3.
4. **The selector is reread.** Before the first signature; after the stored request is read; after every wait up
   to publishing, including the wait that ends with the grant signed; before publishing; and before the marker is
   written. Another account at any reread stops in `otherLibrary`; nothing more is signed or published.
5. **A write names the account it was made for, and the session can refuse it at the point of effect.** This is a
   **new requirement** on the SDK, and it is transactional:
   - today `ColophonSession.perform(_:observed:)` takes an observed revision only, so a host's check and the SDK's
     signature are not atomic;
   - the admission design's outbox commit (§3.6) compares the store's own `pointer` epoch and the session version.
     It does not see the device selector, which is another store. An item prepared for account A can therefore be
     signed and committed after the selector moved to B;
   - required: every write carries the account it was prepared for and the join record's version. The outbox
     commit compares both, in the same transaction, with the generation's manifest account and the join record at
     `joined`. A mismatch discards the signature. This is why the join record lives in that store (§3);
   - the selector cannot join that transaction. A selector that moved is found at the next reread and stops new
     work. A write already committed for account A, by an admitted member of A, stays A's work.
6. **The detection machine deletes nothing.** Deletion belongs to the admission design (§3.8), under its manifest
   checks, and applies to attempts and generations. It never touches the selector, a join record, a marker, a
   queue, or a quarantined candidate.

**Also required of the SDK** (unchanged from the first draft, verified in the admission design §1.2):

| Requirement | Today | Needed |
| --- | --- | --- |
| The UI kit mounts the WebAuthn presentation context | The host must apply `View.webAuthnPresentation` itself; without it every ceremony throws `unsupportedHere` (`SystemWebAuthnCeremonies.authorize`). | The first-run kit mounts it. |
| A request call that never regenerates silently | `OwnRequest.ensure` writes a new request when the file is missing. | Met by the admission design: `AdmissionAttempt.request()` returns bound bytes. |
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
| Selection store | SQLite in the App Group container | No shared container between apps. A provider protected by a signature-level permission is one candidate; not designed (Q6). Until it is, the selector is `unsupported`. | None. The browser is always a new device. |
| Step A | Yes | When Q6 is settled | Never |
| Presence check (§2.3) | AuthenticationServices, no allowed credential, immediately-available option | Credential Manager, no allowed credential; the immediately-available preference belongs to the host's `CredentialClient` | No dependable answer; never `noCredential` |
| Relying party association | Each app listed in the relying party's associated-domains file | Each app listed in the relying party's asset links; the WebAuthn origin is `android:apk-key-hash:` of the signing certificate (`apkKeyHashOrigin`) | The page's origin |
| Step C | The person's cloud folder | Not designed; `unsupported` | Never |
| Step D on its own | Yes, with three completed `absent` answers | Only where every question can be answered; otherwise the person chooses (§2.1) | Never; the person chooses |
| Requires a Home | No | No on one device; yes across devices | Always |

Whether each platform reports "no credential" in a way the adapter can tell from "cancelled" is not verified here
(Q5). Where it does not, the answer is not `noCredential`.

**macOS.** The shared container and the keychain access group are separate protections, each enforced through its
own entitlement; a build that is not sandboxed does not thereby lose the second. Any path that trusts the shared
container or a shared keychain item is conditional on the build's validated code requirement and on both
entitlements. A build without them treats the selection store as `unsupported`.

A passkey's `authorityOrigins` must include the origin of each app that signs authority entries with it (admission
design, scope). An app missing from the association file or from those origins cannot take step B.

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
| Device selector | `absent`, `claimed(candidate, digest, holder, epoch)`, `genesisDurable(…, account)`, `selected(account)` |
| Passkey presence | `credential(id, userHandle?)`, `noCredential`, `cancelled`, `timedOut` |
| Cloud folder | `absent`, `libraries([account])`, `presentNotReadable` |
| Account resolution | `confirmed(account, home, source)` where the source is an invite, an entered address or a chosen folder; `none`; `several` |
| Own state | join record, marker, saved pointer, stored request digest, grant present, held files: each `absent`, a value, or `unreadable` |
| Legacy state | `none`, `emptyMarker(pointer)`, `midJoin(pointer)`, `passkeyJournal(admitted or unfinished)`, unbound queue items |
| Creation claim | results of K1, K3, K5 and takeover: `committed`, `exists(row)`, `fenced` |
| Holder liveness | `alive`, `deadByObservation`, `otherBoot` |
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
| 1 | The selector is changed between a read and a signature | §9 rule 4 rereads at each named point. §9 rule 5 refuses a write whose account is not the session's. Another account: `otherLibrary`, nothing published. A write already committed for the first account stays that account's. |
| 2 | A passkey that controls a decoy account, or a second account made by mistake | The history verifies, so verification is not the defence. The account must come from the person's confirmation (§6.2). Several candidates or none: `needsLibrary`. |
| 3 | One Home serves a valid, truncated history | Heads from `headQuorum` current Homes are required before any authority signature (§6.2 rule 4). |
| 4 | Two apps start creation together | One K1 insert commits. The other waits, or stops on a different namespace list (§7.3, §7.4). Test with a kill at each of K1 to K5. |
| 5 | The creating app dies after K1 | Takeover by observation; the old candidate is quarantined; a resumed holder fails K3 (§7.3). The device is not stuck. |
| 6 | The creating app dies after K3 | Only that app can finish. Others: `heldByAnotherApp`. Removed and reinstalled: `unknown`; no second genesis is made (§7.3). |
| 7 | An entitled writer (an extension, an older build) writes or removes the selector | The selector is a hint. A false account cannot be joined: the approving app holds no controller of it and the comparison fails. A removed selector can lead a second app to create; any entitled writer is inside this trust boundary, and that is stated, not prevented. |
| 8 | A request file is placed in the shared container by an entitled writer | It is approved only after the six-digit comparison in the app that made it (§8.2). |
| 9 | A replayed approval | The request is bound to its envelope; a confirmed pairing is spent by one approval and expires after 600 s (admission design §4.9). |
| 10 | A record is unreadable | `unknown`. Nothing written, signed or deleted. |
| 11 | Step B is cancelled or fails | Stays on "Welcome back". Never falls through to create. |
| 12 | The cloud folder has not downloaded, or cloud storage is unavailable | `presentNotReadable` or `unavailable`. Never step D (§2.1). |
| 13 | The page's passkey prompt never resolves | Never `noCredential`. The person chooses (§2.3). |
| 14 | A queued item made for one account is drained after the join changed | Q-2, Q-3 and §9 rule 5: kept, not signed. |
| 15 | A stopped app holds a folder lock | Not reachable in this design: one app per library with no Home (§8.1). |
| 16 | A crash between signing a grant and recording `granted` | One unit (§4). The next pass finds a state §5 names; C16 is the row to confirm. |

---

## 14. Open questions

1. **The join record in the admission store.** §3 and §9 rule 5 need the join record's stage compared in the
   outbox commit. Is that a new table in the admission store, and does the admission design accept the added
   compare?
2. **The account condition on a write.** The exact signature of the precondition a write carries, and what the
   session reports when it is refused.
3. **Joining a library with no Home.** The admission design excludes accounts without a Home. What records
   `admitted` for a folder join, with no Home to confirm it?
4. **Row C16.** A join record at `approving` with a grant present: confirm the proposed rule against the existing
   host code and its tests.
5. **A completed "no credential" answer.** Which platforms can give one that differs from "cancelled", and the
   visible design for the web and for any platform that cannot.
6. **Android.** The cross-app selection store: which app answers when several are installed, and its upgrade
   rules.
7. **Stranded and quarantined creations.** How the person releases a `genesisDurable` or `selected` row whose app
   is gone, and whether a quarantined candidate is ever removed.
8. **Namespaces after genesis.** Does it stay deferred? §7.4 depends on the answer.
9. **Libraries with fewer namespaces.** A successor account, or a stop state only?
10. **`otherLibrary`.** What the person can do there.
11. **The selection store's integrity.** Rows of the admission store are MACed under a root key (admission design
    §3.2). Should the selection store be, given that every entitled app would need the key?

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
