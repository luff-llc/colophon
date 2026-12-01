# First run: finding a person's library

**Status:** design draft, 2026-12-01, for review. Not implemented. Not spec text: it changes no wire object and no
verifier verdict. It proposes SDK behaviour (a state machine in the core, platform adapters, UI kits) and lists the
questions that must be settled first. Statements about current behaviour were checked against the code at this
revision and name the file. Everything else is a proposal.

**Scope.** What a host app does on first launch to decide between four outcomes (continue, welcome back, found,
create), and the one shared state machine that decides it.

**Out of scope.**

- How a device or app joins, where an attempt's state lives, and how it is cleaned up. Those are defined in
  [colophon-0.6-admission.md](colophon-0.6-admission.md) ("the admission design"): attempt-scoped storage, derived
  key names, promotion, deletion, and flow B, in which a device approves itself with a passkey's PRF slot and an
  ordinary grant. This document is the detection section that design lacks. It builds on it and redefines none of it.
- Pricing, and what any plan costs or includes.

**Terms.** A *library* is an account. A *Home* is a home server of the account. The *shared pointer* is a small
record in storage that every app from the same developer on one device can read; it names the library this device
uses. It is not the `pointer` row of the admission store (admission design §3.2), which names the live generation
inside one app's root. The *first app* is the app that created the library on a device. *Another app* always means
another app from the same developer.

---

## 1. Goal and today's behaviour

The person opens any host app, on any device, and is in their library. The app works out whether a library exists.
It never opens with the question "create or join?".

Target: **two system passkey sheets on a new device, one tap on a device that already has the library.** A single
sheet on a new device is not possible in 0.6 (§4).

What the SDK provides today:

| Area | Today | Where |
| --- | --- | --- |
| The gate's first screen | With no library it shows a create control and a join control. The person chooses. | `swift/Sources/ColophonSessionUI/GateModel.swift` (`.noLibrary`) |
| Shared pointer | None. No SDK type names "the library on this device" across apps. Host apps keep their own. | no match in `swift/Sources`, `sdk/` |
| Passkey read before admission | `ColophonJoin.readHistoryWithPasskey` needs the account, a Home's base, and an entry's seq and digest before it starts. It cannot begin from a passkey alone. | `swift/Sources/ColophonSession/ColophonJoin.swift`, `sdk/kotlin/.../session/ColophonJoin.kt` |
| Browser | No join-at-head and no passkey join. | `js/src/session/` (admission design §1.1) |
| Identifiers | The gate's accessibility identifiers are fixed strings starting `library.`; a host cannot prefix them. | `GateModel.swift` |

---

## 2. Detection order

The machine checks in this order and stops at the first hit. Each check is an adapter question (§11). A check that
cannot be answered is **unreadable**, never **absent** (§8); an unreadable answer stops in `unknown`, it does not
fall through to the next step.

| Step | Entry condition | The person sees | Passkey sheets |
| --- | --- | --- | --- |
| A | The shared pointer is readable and names a library | "Continue" with the library's name | 0 |
| B | No pointer. A passkey of the relying party is usable on this device now | "Welcome back", then the system sheet | 2 (§4) |
| C | No pointer, no passkey. The person's own cloud folder holds a library | "Found your library" | 2 with a passkey, or 0 here and an approval on another device |
| D | None of the above, and all three answers were "absent" | "Get started" | 0 |

"I have an invite" and "Use another library" are secondary actions on every screen (§2.5). They are never a
required choice.

### 2.1 Step A: a library already on this device

**Entry.** The shared pointer reads, parses, and names an account. Then one of:

| Case | Condition | Result |
| --- | --- | --- |
| A1 | This app's own record (§8) says `admitted` for the same account | Open. No screen. |
| A2 | This app has no record and no held files | `continue`: one tap starts a same-device join (§7) |
| A3 | This app's record names the same account at an earlier step | Resume that step (§8) |
| A4 | This app's record or marker names another account | `otherLibrary` (§3) |

**Signed in A2.** This app's new member key signs its request (`raw`, as the admission design §4.4). The grant is
signed by a controller of the library: by the app that holds one (§7.2 a), or by a delegated approval key (§7.2 b).
No passkey sheet. The device may ask for its own unlock where the signing key requires it.

**Signed in A1.** Nothing new.

### 2.2 Step B: a passkey the device can use now

**Entry.** No shared pointer (absent, not unreadable). The adapter runs one WebAuthn get with an **empty allow
list** and the platform's **immediately-available** preference. If the device holds no passkey for the relying
party, the platform shows nothing, the adapter answers "none", and the machine moves to step C. The person is not
told a check happened.

**The person sees.** "Welcome back" and the system passkey sheet. On cancel the machine stays on the screen with
the same secondary actions; it does not fall through to create.

**Then.**

1. The assertion names a credential. The machine resolves credential to library (§5). No resolution: `joinProblem`
   with the secondary actions, never create.
2. The machine begins an admission attempt for that account and runs flow B (admission design §4.3).
3. `joined` is claimed only as §8 rule 3 allows.

**Signed.** Assertion 1 identifies the credential, evaluates the PRF, and authorises the history read. Assertion 2
signs the grant with user verification. The member key signs the request. See §4 for why these are two.

**Limit.** Step B can only succeed when the library has a Home or a cloud folder. A library that lives on one
device only cannot be reached from another device by a passkey alone; the passkey proves who is asking, and there
is nothing to ask.

### 2.3 Step C: a library in the person's own cloud folder

**Entry.** No pointer, no usable passkey, and the adapter finds an account's record folder in the person's own
cloud storage. A placeholder that has not downloaded is "present, not yet readable": the machine waits and shows
progress. `FolderMedium` already reports such placeholders as `unavailable`, never as absence
([session.md](session.md)).

**The person sees.** "Found your library" with its name, and two ways in: with a passkey of the library, or by
approval from a device that already has it.

**Signed.** The history is read from the folder as files; no assertion is needed to read it. This device's member
key signs its request, which is written to the folder. The grant comes from a passkey (slot unlock, then grant) or
from another device.

**Gap.** The admission design requires durable Home state before promotion and states that accounts without a Home
do not use attempts (its §8.1). A folder-only library therefore has no attempt-scoped join today. See Q7.

### 2.4 Step D: none

**Entry.** Pointer absent, passkey none, cloud folder absent or not available. All three are positive "absent"
answers.

**The person sees.** "Get started". One tap creates a library on the device (§6). No passkey, no account, no
network.

**Signed.** Genesis and the first `rekey`, by a device-held owner key.

### 2.5 Secondary paths

| Path | Entry | Then |
| --- | --- | --- |
| Invite | The person opens an invite or chooses "I have an invite" | An ordinary join at the invite's head (admission design, `beginJoin`). If the device already has a library that the invite does not name: `otherLibrary`. |
| Another library | The person chooses "Use another library" | The same join, with the account entered or scanned. The existing library is never replaced silently (§6.4). |

---

## 3. Stop states

These carry over from an existing host join and must not regress. Each is a state of the machine, with fixed rules
for what may be written or signed while in it.

| State | Entry | The person sees | Written or signed |
| --- | --- | --- | --- |
| `waiting` | The request is recorded; no grant yet | The request is waiting; the confirm step where one applies | Nothing new |
| `confirm` | Two devices compare a code | Codes shown; match or differ | A differing code ends the pairing |
| `pendingAdmission` | The library on this device holds this device's grant, and the Home has not confirmed the member (or cannot be reached) | "Waiting for your library to confirm this device", Check Again | Nothing. Not joined. |
| `otherLibrary` | The shared pointer names an account other than the one this app's record, marker or held files name; or an invite names another | "This device has another library", with both names | Nothing written, signed or published. Ends at the next reread (§8 rule 4). |
| `heldByAnotherApp` | A library exists on the device that this app may not join yet (§7.1 fallback) | "Your library is in another app on this device" | Nothing |
| `joinProblem` | A step failed in a way a retry can fix: a write did not land, a Home refused, no resolution in step B | A plain problem and Retry | The step before it stays in place; the next pass rereads the disk |
| `unknown` | The saved details do not agree with each other (below) | "This app can't open your library. Nothing has been changed or deleted." Check Again; open the first app; write to support | Nothing written, signed or asked. Sync stopped. The library closed. |
| `joined` | §8 rule 3 holds | The app | — |

**`unknown` is a dead end on purpose.** It never offers a reset, a reinstall, or "start over". Nothing on the
detection or join path deletes anything. Items the person shares while in this state are queued, unsigned, and
kept (§8 rule 5). Recovery from `unknown` is the admission design's `repair()`, which deletes nothing without the
person's choice.

`unknown` is entered when any of these holds:

- the shared pointer, this app's record, or its marker exists but cannot be read, including a half-written file;
- a marker without a readable pointer, or a marker naming an account that no record names;
- marker, pointer and record name different accounts;
- a marker with a record that has not reached `admitted`;
- a record at `requested` or later with no saved pointer;
- no marker, pointer or record, but held files (stored records or session state) exist;
- the stored request is missing where one must exist, or does not match the digest the record holds;
- a grant is present with no record, or with a record still at `opening`; or a record at `granted` with no grant.

The admission design's attempt states (`disclosed`, `verified`, `granted`, `admitted`, and its manifests) replace
the host-side files these rules were written for. The rules stay; the machine evaluates them over the attempt's
state and the shared pointer.

---

## 4. Passkey sheets: current numbers and the target

**On 0.5.7 a new device sees four sheets or more.** Verified in `ColophonJoin.swift` and the admission design
§1.1:

| # | Sheet | Why |
| --- | --- | --- |
| 1 | Identify | A get with no allowed credential over a body the device chose, sent nowhere |
| 2+ | History read | One `colophon.history.read` call per 64-entry page, each its own assertion; one more, half of the time, when the owner key ID is not supplied |
| 3 | Slot unlock | A get that evaluates the PRF with the slot's salt |
| 4 | Grant | A get with user verification that signs the grant |

**The floor in 0.6 is two.**

| Assertion | Carries |
| --- | --- |
| 1 | Empty allow list. Identifies the credential. Evaluates the PRF, which opens the slot. Authorises the whole history read as one read session. |
| 2 | Signs the grant, with user verification. |

They cannot merge. The grant's bytes include `shares` built from what the slot holds, so the slot must be open
before the grant's challenge exists. One sheet would need the grant to be signed by a key held in the slot. That
is a protocol change and is out of 0.6.

**The honest number until Q1 is settled:** two, plus one for each further 64 entries of history. Whether one
assertion may authorise a read of several pages is open; the replay analysis of history-read calls (spec §12.4)
must be redone for it.

On the same device (step A) the target is one tap and no passkey sheet.

### 4.1 SDK requirements

| Requirement | Today | Needed |
| --- | --- | --- |
| The UI kit mounts the WebAuthn presentation context | The host must apply `View.webAuthnPresentation` itself; `ColophonSessionUI` never does. Without it every ceremony throws `unsupportedHere` (`SystemWebAuthnCeremonies.authorize`). | The first-run kit mounts it. A host cannot forget it. |
| A request call that never regenerates silently | `OwnRequest.ensure` writes a new request when the file is missing (admission design §1.2, F6). | Met by the admission design: `AdmissionAttempt.request()` returns bound bytes. First run uses only that. |
| A key "exists" query | `KeychainKeys.withKey` and `KeystoreKeys.materialize` create a missing key on first use (admission design §1.2). Asking creates. | A query that answers present, absent or unreadable and creates nothing. |
| A write the session can refuse at the signing step | `ColophonSession.perform(_:observed:)` takes an observed revision only. The host's check and the SDK's signature are not atomic. | The admission design's outbox commit (§3.6) is the point of effect. It must also take the caller's condition: the account the write was made for (§8 rule 5). |
| An empty-allow-list ceremony fit for step B | It exists since 0.5.7 but is not enough: `SystemWebAuthnCeremonies.assertDiscoverable` sends no allowed credential, **no PRF**, no immediately-available preference, and does not return the user handle. Android's `CredentialManagerPasskeys.get` omits `allowCredentials` when no credential is given and has no PRF; the immediately-available preference belongs to the host's `CredentialClient`. The browser provider restricts every get to one credential and has no conditional mediation (`js/src/session/passkey.ts`). | One ceremony per platform: empty allow list, immediately-available (silent when none), PRF evaluation, user handle returned, user verification required. |
| PRF salt before the credential is known | The slot's salt comes from the history, which is read after the credential is identified. | Open (Q2): the salt must be derivable without the history, or assertion 1 cannot open the slot. |

---

## 5. From a credential to a library

An assertion with an empty allow list says which credential answered. It does not say which library that
credential controls, or where its Homes are. **This resolution is undesigned today.** `readHistoryWithPasskey`
starts from an account, a Home base and an entry's seq and digest that the caller already holds.

Candidates:

| | Source | Who learns what | Platforms | Cost |
| --- | --- | --- | --- | --- |
| 1 | What the assertion already returns: the user handle | Nobody new | All | Partial. The SDK registers `user.id` as the UTF-8 account ID when the account exists and as 32 random bytes when it does not (`PasskeyProvider.userID(account:)`, spec §17.4). A passkey registered before its library, or by the identity site that issues the passkey, may hold something else: **unverified**, that site's code is not in this repository. It gives the account at best, never a Home. |
| 2 | A hint in the person's own synced key-value store: account, Home bases, last head | Nobody but the storage provider the person already uses | Apple only | Needs a key-value-store entitlement shared by the developer's apps. Absent on a device signed in to another cloud account. |
| 3 | A lookup by credential at a Home or the identity site | The server learns credential-to-Home, and that this credential came back at this time from this address | All; required for Android and web | Must answer only a caller presenting a fresh assertion from that credential. It must not be a directory anyone can query. Needs a privacy review. |

**Proposed: use them in that order, each as a hint only.** 1 costs nothing and asks nobody. 2 covers Apple
devices without any third party. 3 is the only one that works on Android and the web, so it must exist, but it is
tried last and its privacy cost is stated to the reviewer rather than hidden behind the first two.

Rules for every source:

- A hint decides where to look, never what is true. The device still verifies the history from seq 1, checks the
  Homes' fresh signed heads, and requires that the history names the asserting credential as a current WebAuthn
  controller, before it claims anything.
- A hint is never written to the shared pointer. The pointer is written after admission.
- Two sources that disagree stop in `joinProblem` with the secondary actions. The machine does not pick one.
- No hint, or a hint that leads nowhere, is never treated as "no library". Step B then fails; it does not become
  step D.

Open: without an invite the device has no entry digest to anchor the read (Q3), and a hint could name a library
someone fabricated around the person's public key (§12, case 2).

---

## 6. Creating a library

1. **Any host app may create.** The first app is whichever the person opened first.
2. **Creation is exclusive.** Create only if absent, then reread:
   - the app takes a creation claim in the shared store (§7.1) with an insert that fails on a duplicate;
   - the winner runs genesis, then writes the shared pointer, then rereads it;
   - a loser reads the winner's claim, waits for the pointer, and enters step A;
   - a claim whose holder died is judged by observation, as leases are in the admission design §3.6. It is not
     stolen on a timer.
   Two apps launched together must not both create. On platforms without a shared store between apps the arbiter is
   the provider of §10.
3. **All declared namespaces exist at creation.** Namespaces are fixed at genesis (spec 0.5 §20), and adding one
   later is a deferred feature. This document assumes it stays deferred in 0.6 (Q8). So every app creates the same
   library: the full set of namespaces the developer's apps declare, supplied to the kit as configuration that is
   identical across those apps.
4. **Libraries created earlier with fewer namespaces** cannot hold another app's data. That app stops with a plain
   explanation and creates nothing. Moving such a library to a successor account that declares the full set is
   separate work (Q9). The same applies to an app released later with a namespace no existing library declares.
5. **Two existing libraries are never merged or switched silently.** A device that holds one library and is shown
   another lands on `otherLibrary`. What the person may do there (keep both in different apps, move one app, export
   and import) is not designed (Q10).
6. **Creation asks for no passkey.** A passkey is offered when it buys something: when the library first gets a
   Home, and once after a second app joins. When one exists, the shared pointer names it so later detection can
   say which controller to expect.

---

## 7. A second app on the same device

### 7.1 A library with no Home

With a Home, each app is its own member and syncs through the Home. Without one, the second app needs somewhere to
read and write the same records.

| Option | How | Known problems |
| --- | --- | --- |
| 1. Several writers in the shared cloud folder | Each app opens the folder with its own session | A write has waited seconds behind a lock held by an app the system had stopped. `FolderFiles` takes a blocking `flock` with no timeout (`swift/Sources/ColophonKitStorage/FolderFiles.swift`). There is no design for two controllers of one folder library. |
| 2. One on-device store in the shared container; the cloud folder left to one writer | Every app writes through the shared store; one running app at a time publishes to the folder | New work. Whether today's session store is safe for several apps is unverified (below). |
| 3. One app per free library until a Home exists | The second app stops in `heldByAnotherApp` | Safe today. The second app is unusable without a Home. |

**What the code shows.** `FolderMedium` publishes each batch through a journal under an exclusive `flock` inside
file coordination, and is documented for an app and its extensions ([session.md](session.md)). The pairing ledger
takes its own lock. Device secrets and checkpoint caches are keyed by account ID alone (admission design §1.2), so
two processes on one account share them by name. Nothing in the repository tests or claims several host apps on
one store. Treat a shared store as new work with its own review.

**Proposed: option 2, under these conditions; option 3 until they are met.**

- Each app stays its own member with its own keys. The shared store holds records, never keys.
- The store is the admission design's choice: SQLite in WAL mode, with leases judged by observation (its §3.2 and
  §3.6). No second locking scheme.
- Transactions are short. Nothing is held across suspension. Each write runs inside a background-task assertion.
  The system terminates an app that is suspended while it holds a file or database lock in a shared container.
- "One writer" to the cloud folder is a lease that whichever app is running can take. It is not a fixed app:
  otherwise one app's writes would not leave the device until the other was opened.
- Two devices that both claim control of a folder library stays undesigned and out of 0.6.

### 7.2 Who approves the second app

Today the grant is signed by a controller of the library, and the controller key lives in the first app.

**(a) Drop only the code comparison. Proposed for the next release.** The second app writes its request into the
protected group; the first app, which holds the controller, signs. The person bounces to the first app once. On
iOS, iPadOS and visionOS only apps from the same team can write that group, so comparing a code between the two
adds little. Nothing in the trust model changes. The request stays bound to its envelope as the admission design
requires.

**(b) No bounce: a delegated approval key. Needs its own security review.** Acceptable only with all of:

| Rule | Detail |
| --- | --- |
| A separate controller | Role `approve` only. Never `control`, never `recover`. |
| Custody | Device-only, not synchronisable, in a keychain group shared by the developer's apps. |
| How it is added | One `keyring` entry, signed once by the current owner. |
| Where | Only where the platform enforces the group by code signature: iOS, iPadOS, visionOS, and macOS for sandboxed builds that carry the keychain-group entitlement. |
| Not where | Unsandboxed or ad-hoc macOS builds (below). Android until it has its own design (§10). |
| `memberRule` | Does not apply when it is `control`; the owner signs then. |
| Visibility | Every grant it signs is shown on the person's other devices with revoke one tap away. |
| Revocation | Removable from the access screen: a transition removes the controller. Removing a key also lists the members it admitted for revocation (spec §17.5). |
| Unchanged rules | `joined` only after the Home or the record confirms (§8 rule 3). Another account stops the flow (§8 rule 4). |

**What it may sign:** a `grant` for a request that another app from the same developer wrote on this device, for
namespaces that app declares. **What it may not sign:** a grant for another device, an invite, an agent, any
`keyring` entry, any transition, a `revoke`, an `import`.

**That limit is SDK policy only.** The protocol cannot scope an `approve` key to "apps on this device". Verifiers
accept any grant it signs. So the compromise of any one app in the group becomes the ability to admit a device.
Notices and one-tap revocation bound the damage; they do not prevent it.

**macOS.** Keychain access groups are enforced through an entitlement that a team-signed, provisioned build
carries. An ad-hoc build has no team, and an unsandboxed process runs with the person's full file access and can
read and write the group container. Neither the key nor the request file is protected there. On such builds the
Mac keeps the code comparison and the owner's signature, as (a) with the comparison retained, or uses a passkey
(step B's two assertions).

If (b) is not accepted after review, (a) stands.

---

## 8. Write-ahead record rules

One record per app decides every step. With the admission design this is the attempt's state in the admission
store. The rules are those of the existing host join, restated:

1. **Written before the step it names.** The record is written before the first persistent or signing step of each
   stage. The stored request is checked against the digest in the record before anything that could make a new one.
2. **Unreadable is never absent.** A file, row or key that exists but cannot be read stops in `unknown`. Defaults
   are never substituted. This covers the shared pointer, the record, the marker, and the key "exists" query.
3. **`joined` is claimed late.** A library that holds this device's grant is `joined` only after a Home confirms
   the member when asked with this device's member key, or a record already says `admitted`. With no Home the
   record alone decides. A marker that did not land, or does not read back, leaves a plain problem, and the next
   pass writes it again.
4. **The pointer is reread.** Before the first signature, after every wait up to publishing, and before the marker
   is written. Another account at any reread stops in `otherLibrary`; nothing more is signed or published.
5. **Each queued item is bound to its account.** Anything queued while the join is unsettled (a shared link, an
   import) records the account it was made for. It is signed only into that account, one item at a time, with the
   state checked again at the signing step (§4.1). Items for another account are kept, counted and shown, never
   reassigned or removed.
6. **Nothing here deletes.** Deletion belongs to the admission design (§3.8), under its manifest checks.

State written by earlier releases of a host app must keep opening with no new screen. The kit takes a host-supplied
reader for such state and maps it to these rules; it never rewrites what it cannot read.

---

## 9. What a Home carries

- The Home decides what it carries, per namespace, from the plans attached to the library. Plans attach to the
  library, not to the app that sold them.
- Host apps only display the answer. A client never decides that it is entitled.
- What a Home does not carry is still written locally. When the Home starts carrying that namespace, the records
  sync with no migration.
- Live session and stream frames for a namespace follow the same rule. They need a Home at all.
- No first-run screen asks for money.

**Undesigned here.** This repository has no wire or host design for a per-namespace answer derived from plans. The
`entitled` value of a cell ([hosts-06.md](hosts-06.md)) is derived from grants and is a different thing. The
adapter question "what does the Home carry?" needs a call and a signed answer (Q11).

---

## 10. Platforms

| | Apple (iOS, iPadOS, visionOS, macOS) | Android | Web |
| --- | --- | --- | --- |
| Shared pointer and store | App Group container | No shared container between apps. A content provider protected by a signature-level permission, exported by each app; one answers. | None. The browser is always a new device. |
| Step A | Yes | Through the provider | Never |
| Step B ceremony | AuthenticationServices, empty allow list, immediately-available option | Credential Manager, empty allow list, immediately-available option | WebAuthn conditional UI on the page |
| Relying party association | Each app listed in the relying party's associated-domains file | Each app listed in the relying party's asset links; the WebAuthn origin is `android:apk-key-hash:` of the signing certificate (`apkKeyHashOrigin`), so apps signed with one certificate share an origin | The page's origin |
| Step C | The person's cloud folder | Not designed | Never |
| Requires a Home | No | No on one device; yes across devices | Always. A library with no Home cannot be opened on the web. |
| Delegated key (§7.2 b) | iOS, iPadOS, visionOS; macOS sandboxed only | Needs its own design | Not applicable |

A passkey's `authorityOrigins` must include the origin of each app that signs authority entries with it (admission
design, scope). An app missing from the association file or from those origins cannot take step B.

---

## 11. Where it lives

| Layer | Holds | Does not hold |
| --- | --- | --- |
| Rust core | The detection order, every state in §2 and §3, the rules in §8, the refusals. Pure: inputs in, state and effects out, as the now-playing machine ([now-playing-core.md](now-playing-core.md)). | UI, storage, platform calls, clocks it reads itself |
| Platform adapter | Answers four questions, each as present, absent or unreadable: is there a shared pointer; is a passkey usable now; is there a cloud folder library; what does the Home carry. Carries out effects in order. | Any decision |
| UI kit (SwiftUI, Compose, web component) | One screen per state. Mounts the WebAuthn presentation context. | Any rule |

A host app supplies only: its name, its art, one sentence of copy, and an accessibility-identifier prefix. Existing
host identifiers keep working through that prefix and a host-supplied map.

Test hooks (forced states, a state gallery, fixture adapters) are compiled out of release builds.

---

## 12. Attack and failure cases for review

| # | Case | Expected |
| --- | --- | --- |
| 1 | The shared pointer is swapped between the read and the signature | §8 rule 4 rereads before the first signature, after every wait and before the marker. The outbox commit (§4.1) carries the account. Another account: `otherLibrary`, nothing published. |
| 2 | A passkey for a different library, or a hint naming a fabricated library | The history must verify and name the asserting credential as a current controller; the slot must open with that credential's PRF output. Whether that suffices against a library built around the person's public key needs analysis (Q3). |
| 3 | Two apps race to create | One claim insert wins (§6). The loser adopts. Test with a kill at each step. |
| 4 | A stopped app holds the lock | Short transactions and no lock across suspension (§7.1). A waiter never steals; it reports `joinProblem` and retries. |
| 5 | The delegated key is extracted | The holder can admit any device (§7.2). Detection by notices; containment by removing the controller and revoking what it admitted. |
| 6 | A hostile app in the shared group on macOS | The delegated key is not used on unsandboxed or ad-hoc builds. The comparison and the owner's signature stay. |
| 7 | A replayed approval | The request is bound to its envelope; a confirmed pairing is spent by one approval and expires after 600 s (admission design §4.9). |
| 8 | The record is unreadable | `unknown`. Nothing written, signed or deleted. |
| 9 | Step B is cancelled or fails | Stays on "Welcome back". Never falls through to create. |
| 10 | The cloud folder has not downloaded | "Present, not yet readable". Never step D. |
| 11 | A lookup server (§5, source 3) is queried without an assertion, or with a replayed one | Refused. No answer distinguishes "unknown credential" from "refused". |
| 12 | The process dies between genesis and writing the shared pointer | The claim names the candidate; the next launch of any app finishes or reports it. No second genesis. |
| 13 | A queued item made for one account is drained after the pointer changed | §8 rule 5: kept, not signed. |

---

## 13. Open questions

1. **One assertion for a multi-page history read.** May assertion 1 authorise a read session of several pages? It
   needs the replay analysis of history-read calls redone. Until then the count is two plus one per further 64
   entries.
2. **The PRF salt in assertion 1.** The slot's salt is in the history, which is read after the credential is known.
   Is the salt derivable from public values, or does the hint carry it?
3. **The anchor without an invite.** Flow B today starts from an entry's seq and digest. From a passkey alone, what
   anchors the read, and is "names this credential and its slot opens" sufficient against a fabricated library?
4. **The lookup by credential.** Who serves it (each Home, or the identity site that issues the passkey), what it
   stores, and its privacy review.
5. **The delegated approval key** (§7.2 b). Security review; whether it ships at all.
6. **The shared on-device store** (§7.1). Review of a store used by several apps; the folder-writer lease.
7. **Joining a library with no Home under attempts.** The admission design excludes accounts without a Home. Step
   C and same-device joins of a free library need either that exclusion lifted or a stated alternative.
8. **Namespaces after genesis.** Does it stay deferred in 0.6? §6 depends on the answer.
9. **Libraries with fewer namespaces.** A successor account, or a stop state only?
10. **`otherLibrary`.** What the person can do there.
11. **What the Home carries.** The call, the signed answer, and how a client caches it.
12. **Android.** The signature-level provider: which app answers when several are installed, and its upgrade
    rules.
13. **What the identity site puts in the user handle** for passkeys it registers. Unverified here.
14. **The stale creation claim.** The exact rule for a claim whose holder never returns.
