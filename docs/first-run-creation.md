# First run: creating and releasing a library

**Status:** draft, 2026-12-01. **Not ready to build.** Split out of revision 3 of
[first-run.md](first-run.md) after its third review. Sections 2 to 6 are carried over from that revision; the
review found them unbuildable as written. Blocked by the open design problems of §8:

1. the creator is recorded `admitted` before it is a member (§8.1);
2. a paused app is taken for a stopped one, so takeover between apps would be routine (§8.2);
3. release and reclaim: a reclaim does not hold, a released library can become unreachable, the Home hint can be
   stale, "not installed" is not "data gone", and backup of the selection store is unstated (§8.3).

Not implemented. Not spec text. Statements about current code name the file.

**Scope.** How a library is created on a device where several apps of one developer may try at once (the selection
store and the creation machine), what happens when the creating app stops part-way (resume and takeover), and how
a device stops using a library whose app is gone (stranded rows, release and reclaim).

**Out of scope.** Finding a library, joining one, the stop states of a join, and the compatibility rules for
existing joins: [first-run.md](first-run.md) ("detection"). How a device or app is admitted, and its store:
[colophon-0.6-admission.md](colophon-0.6-admission.md) ("the admission design").

**Terms.** As in detection. "detection §4" means section 4 of that document, and "detection Q10" its open question
10. *Spec* means [colophon-0.5.md](../spec/colophon-0.5.md). *Another app* means another app from the same
developer, entitled to the same shared container.

---

## 1. Where this document starts, and what it must keep

Creation starts in one place only: the person chooses "Start a new library" on the choices screen (detection §2.6).
Nothing creates a library automatically, on any platform.

Detection already fixes these points, and a design here must keep them:

- **The selector is a hint.** Detection reads the device selector as `absent`, `creating` with a configuration
  digest, or `selected` with an account, the holding app and Home bases (detection §7.2). It authorises nothing,
  and no write is fenced by it (detection §9 rule 5).
- **Two states for a creation under way.** An app that finds `creating` shows `settingUp` when its own
  configuration digest is the same and `configurationConflict` when it differs (detection §4, §7.3). It never
  races and never creates a second library.
- **The key model** (detection §14.1). Creation makes the library's keyring of controllers. The creating app is
  then a writer like any other: it has its own member key and a grant for exactly what it asks. No app is the
  library's owner, no later app is admitted because the creating app lists it, and no key is shared between a
  developer's apps. "The holding app" below means only the app whose storage holds a library that has no Home.
- **A passkey is offered, never required** (detection §14.1). Creation completes without one, and declining is not
  an error.

**How to read sections 2 to 6.** They are the text of revision 3, with section numbers changed and one wording
correction: a heartbeat that stops shows that a holder is *inactive*, not that it has stopped for good (§8.2).
Where they conflict with §8, §8 governs, and the conflicting text is wrong until this document is revised.

---

## 2. The selection store

The device selector is one row in a small **selection store** that every entitled app on the device can open.

- It must meet the contract of the admission store (admission design §3.2): compare-and-set, linearizable across
  every process that opens it; success reported only once durable; no commit visible before it is irrevocable;
  anything unrecognised fails closed. On Apple platforms that is SQLite in WAL mode in the shared container.
  File-and-lock designs are rejected for the reasons given there.
- It holds the selector row, a list of **quarantined** candidates (§4) and a list of **released** libraries
  (§6). It holds no records and no keys. It is not the shared record store of detection §15.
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
  whether to offer `continue` or `heldByAnotherApp` (detection §2.2), and they authorise nothing.

`selected` is the device selector. There is no separate pointer file to write after genesis, so there is no window
between "genesis done" and "pointer written". A `selected` row carries no epoch: nothing after selection is fenced
by this store (§3).

## 3. The machine

> **Open: §8.1.** The steps after K5, and what K2 stores and K4 verifies, are wrong as written.

| Step | Action | Compare |
| --- | --- | --- |
| K1 | One transaction: insert the row as `claimed` with a new candidate ID, the configuration digest, the holder, epoch 1, heartbeat 0. | The insert fails if a row exists. |
| K2 | Create the owner and member keys under names derived from the candidate ID. Build the genesis and first `rekey`. Write them to the candidate's directory in the holder's own storage and sync. | None that fences. The holder checks candidate ID and epoch before each write only to stop early. |
| K3 | One transaction: set `genesisDurable` with the account ID. Reported only once durable. | State `claimed`, candidate ID, epoch, holder, version. |
| K4 | Read back, writing nothing: reread the row; verify that the digest of the genesis in the candidate's directory is the recorded account ID; ask whether the candidate's keys exist (detection §9, the "exists" query). | — |
| K5 | One transaction: set `selected` with the account ID, this app and the configuration's Home bases. | State `genesisDurable`, candidate ID, epoch, holder, version. **The point of effect of creation.** |

**Nothing is published inside the machine.** Before K5 commits, creation has no effect outside the holder's own
storage and the selection store: no session is opened, no Home is contacted, no join record is written. So no
effect needs a fence that spans two stores, and the earlier revision's publish step under "the admission outbox's
epoch" is removed.

**After K5** the holding app is an ordinary app on a device whose selector names its library (detection §2.2, case A0). On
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
  publishes or selects a quarantined candidate; and nothing here deletes it (§9, question 2).

**Guarantee.** Among apps that resolve the same readable selection store, every change of the row is one
transaction of that store, so the changes are totally ordered; at most one account is `selected` at a time; and a
row that creation set to `selected` names an account whose genesis was durable in the holder's storage at K3 and
verified at K4.

**Not guaranteed.**

- "No second genesis." See K2 above.
- Anything against an entitled writer. Every app, extension and older build with the entitlement can write the
  store, and all of them are inside the trust boundary. One that removes or rewrites the row can lead a second app
  to create (§10 case 7). That is stated, not prevented.

## 4. Crashes, contenders and takeovers

> **Open: §8.2.** Takeover by another app on an unchanged heartbeat alone is not acceptable as written.

**Judging a holder inactive.** An observer reads the row and notes the heartbeat value. It may act only when one of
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
| The insert at K1 fails | A contender | It reads the row. Same configuration digest: it waits, showing progress, and enters step A when the row reaches `selected`. Different digest: `configurationConflict` (detection §7.3). It never races. |
| The holder stopped in `claimed` | The same app, relaunched | Takeover, once the earlier incarnation is judged inactive. Then K2 with the new candidate. |
| The holder stopped in `claimed` or `genesisDurable` | Another app | Until the holder is judged inactive: wait, as a contender. Then takeover. This is safe in `genesisDurable` too, because nothing was published and no join record exists before K5; the old candidate becomes a quarantined, unselected account. |
| The holder stopped in `genesisDurable` | The same app, relaunched, with the candidate's files and keys readable | Resume, then K4. |
| The holder stopped in `genesisDurable` | The same app, relaunched, with the candidate's files or keys missing or not verifying | Takeover with a new candidate. Missing is decided by the "exists" query; unreadable is `unknown`. |
| A holder resumes after a takeover | The old holder | Its K3 or K5 compare fails. Its candidate is quarantined (§3). It then reads the row and behaves as a contender. |
| The holder stopped after K5 | The same app, relaunched | Case A0 of detection §2.2: the follow-up work of §3. |
| The holding app of a `selected` row is not installed, or was removed and reinstalled | Any app | §6. |
| The selection store cannot be read | Any app | `unknown`. |

The person who started a creation and sees it taken over is told so: "Your library was set up by another app on
this device", then step A.

A takeover replaces the configuration digest with the new holder's. The conflict rule of detection §7.3 protects
an active holder, not one that was taken over.

Admission leases do not provide any of this. A lease only delays deletion (admission design §3.6). The same
division holds here: the heartbeat decides when a takeover may be tried, and the compare-and-set at K3 and K5
decides whether a stale holder's work can take effect.

## 5. What the person is told

"Start a new library" is not one tap.

- **No Home.** A library with no Home is created only by explicit choice: the Swift session refuses an empty Home
  list unless the host sets `createWithoutHome` (detection §1). The kit sets it only on this path.
- **Warnings.** Before anything is written, the creation screen states, in words, each warning the spec requires
  for what is about to exist (spec §6.4). For a library created on one device with one device-held owner key and
  no Home, that includes at least: the account has no Home; losing this one key leaves no control quorum; every
  control key is on one device.
- **What could not be checked.** The screen says that a library made on another device will not be found
  automatically, and names any question that was not answered (a cloud folder that could not be checked, detection §2.6).
- **One app.** For a library with no Home it says that the library lives in this app, and that removing the app
  removes the library from the device (§6).
- **Passkey.** Creation does not require a passkey. Offering one is where the warnings point.

**Signed.** Genesis and the first `rekey`, by a device-held owner key, at K2. They take effect on this device at
K5 and are published afterwards, if the configuration has Homes.

## 6. Stranded rows: releasing a library whose app is gone

> **Open: §8.3.** Reclaim, the Home hint, the meaning of "not installed" and backup are not settled.

A person may delete the app that created a library with no Home. Its records were in that app's own storage, so
they leave the device with the app. The row stays, because the shared container outlives one app. Without an exit
every other app would show `heldByAnotherApp` for good. This section is that exit.

**Detecting it.** Two cases, both called `stranded` (§7):

| Case | Evidence | Seen by |
| --- | --- | --- |
| The holder is not installed | The row is `selected`, has no Home base, and names another app; the adapter's `holderInstalled` input answers `notInstalled` | Any other app |
| The holder's storage is gone | The row is `selected`, has no Home base, and names this app; every item of this app's own state answers `absent` (join record, joined flag, saved pointer, held files), none `unreadable`, and the candidate's directory is absent | The reinstalled app |

- `holderInstalled` answers `installed`, `notInstalled` or `unknown`. On `installed` and on `unknown` the state is
  `heldByAnotherApp`, with "open that app" and the way to add a Home; release is not offered. How each platform
  answers is to be verified (§9, question 1). A platform that can only answer `unknown` has no exit yet.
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
- it creates nothing. The releasing app is then on the choices screen of detection §2.6, where creating a library is a
  further, separate choice.

A released entry is a permanent tombstone. It is never removed by this design.

**What happens to the stranded library's records.**

- Where the app was deleted, the operating system removed its storage, and the records are gone from the device
  unless a backup holds them. Nothing in this design did that, and nothing here can undo it. Keys of the library
  that outlive the app (a keychain item can) are left where they are.
- Where the evidence was wrong and an app still holds the library, its records and keys are untouched. On its
  next selector reread (detection §9 rule 4) it finds its own account on the released list and stops in `releasedHere`
  (§7): "This library was released from this device. Nothing was deleted." It starts no new work. It may hold the
  library closed for as long as the person likes.
- From `releasedHere` the person may choose "Use this library on this device again". That **reclaim** is one
  transaction: it requires the row to be absent and the account to be on the released list, and it inserts
  `selected` for that account and this app after the same read-back as K4. If the row is not absent, another
  library is selected or being created, and the state is `otherLibrary` (detection §7.4). Nothing is merged.

**Why this is safe.**

1. It changes one row. The worst outcome of a wrong release is that the device stops pointing at a library that
   still exists, which the holding app reports and the person can reverse while no other library is selected.
2. It is always the person's choice, shown with the name of the app, and offered only on evidence that the holder
   is gone. An app that is installed is never released from under the person; they are sent to it.
3. The tombstone means a holder that returns cannot continue as if nothing happened, and cannot find the selector
   `absent` and take it for a first run. It stops in a named state.
4. The ordering guarantee of §3 is unchanged: release and reclaim are ordinary transactions of the same store,
   and a later creation is an ordinary K1 insert against an absent row.
5. Work the returning holder had already committed for its account stays that account's work (detection §9 rule 5). It is
   never signed into, moved to or mixed with a library created after the release.

**Limits.** A library with a Home is not released here: a second app joins it (detection §2.2, A4), and leaving it is the
question of `otherLibrary` (detection Q10). A row in `claimed` or `genesisDurable` needs no release: it is taken over
(§4). Whether a quarantined candidate or a released entry is ever removed is open (§9, question 2).
---

## 7. States and adapter inputs this document adds

These are not part of detection. Until this document is built, detection reaches none of them: an app with nothing
held on a device whose library has no Home stops in `heldByAnotherApp`, or in `unknown` when the selector names
that app itself (detection §2.2).

| State | Entry | The person sees | Authority and content | Read-only calls |
| --- | --- | --- | --- | --- |
| `stranded` | The library has no Home, and the app that holds it is not installed, or is this app with its storage gone (§6) | That the library was kept in an app that is gone, and "Stop using that library on this device" | None. A release the person confirms changes one row of the selection store. | None |
| `releasedHere` | This app holds a library that is on the selection store's released list (§6) | "This library was released from this device. Nothing was deleted.", and "Use this library on this device again" | None new. The library's records and keys are untouched. | None |

| Adapter input | Typed result |
| --- | --- |
| Device selector, in full | `absent`, `claimed(candidate, digest, holder, epoch, heartbeat, version)`, `genesisDurable(…, account)`, `selected(account, app, homes, version)`; and the quarantined and released lists. Detection reads `claimed` and `genesisDurable` as `creating(digest)`. |
| Creation claim | results of K1, K3, K5, takeover, resume, release and reclaim: `committed`, `exists(row)`, `fenced` |
| Holder liveness | `active`, `inactiveByObservation(heartbeat)`, `otherBoot` |
| Holder installed | `installed`, `notInstalled`, `unknown` |

Every input can also answer `unreadable`, `unavailable` or `unsupported`, and none of those is ever mapped to an
absent value (detection §2.1).

---

## 8. Open design problems

Each must be solved, and the sections above rewritten, before any of this is built. The suggested directions are
the third review's. None is adopted yet.

### 8.1 The creator is recorded `admitted` before it is a member

**The problem.** §3 says that after K5 the creating app "writes its join record at `admitted` with the joined flag
(the creator is the account's first member; there is no admission to wait for)". That is wrong. Genesis creates
controllers. It does not create the content member. A member exists only once there is a membership request and a
grant that embeds it (spec §9.1, §9.2).

The SDK's create path shows the missing steps. In `swift/Sources/ColophonSession/SessionWorker.swift`, `create()`
builds the genesis and the first `rekey` through `AccountCreator.create` and writes them. Then `setUpFirstDevice`
appoints the configured Homes in one transition, makes this device's own member request, reads that request as the
scan path does (`AccountPairing.scanRequest`, with no second device), and signs the grant with the owner
(`beginApprove`).

As written, K2 stores the genesis and the first `rekey` only. The candidate then holds no request and no grant, K4
verifies neither, and the join record claims a membership that the history does not contain. An app in that state
cannot open its session as a member, and detection's rule that a join record at `admitted` agrees with a live
generation whose manifest names this member (detection §3) cannot hold.

**What a solution must provide.**

- K2 stores the whole initial history needed to open the creator as a member: the genesis, the first `rekey`, the
  exact member request, and the owner-signed grant that embeds that request.
- K4 reopens the candidate and verifies the grant, the keys and an epoch share, not only the genesis digest.
- The work after K5 becomes **one adoption transaction** in the admission store, which makes the candidate the
  live generation and records `admitted` together. A join record at `admitted` then never exists without its
  generation.
- Appointing Homes and publishing are named, durable creation work with their own recorded progress, not
  "ordinary outbox work" that is assumed to follow. Where appointment sits relative to K5 also decides the Home
  hint of §8.3.
- The admission design gains an explicit **creation-bootstrap operation** for this. It has none today: its
  bootstrap creates the store and the root key, `adoptLegacy` adopts an existing install (admission design §3.11),
  and accounts without a Home do not use attempts (admission design §8.1). The reviewer will add the operation
  there; this document then builds on it.

**Suggested direction.** K2 is the SDK's existing create path, run against the candidate's directory. The app
then reopens the candidate and verifies the grant. One adoption transaction makes the generation live and records
`admitted`. The selection store only arbitrates between apps: it decides which candidate is selected, and holds
none of the creation's logic.

### 8.2 Suspension is not death

**The problem.** §4 lets another app take over a `claimed` or `genesisDurable` row once the heartbeat has not
changed for 60 s. On a phone or tablet an app runs only in the foreground. When the person switches to another
app, the first is suspended and stops heartbeating. So opening a second app for a minute, which is exactly what a
person setting up two apps does, makes takeover of a valid `genesisDurable` candidate routine.

The takeover is ordered and publishes nothing, so nothing is corrupted. But it orphans the account the person
just chose to create, with its keys, in favour of a new one, and the person is told only afterwards. An unchanged
heartbeat shows inactivity. It does not show that the holder will not return.

**Suggested direction.**

- Takeover by **another app** needs the person's confirmed choice, worded so that it is plain the other app may
  only be paused, and naming that app. Without the choice the second app waits (`settingUp`).
- **Resume by the same app** keeps its candidate, as §4 says, and needs no question.
- Whether a boot ID that differs is enough for an unconfirmed takeover is to be decided with this: after a restart
  the holder is certainly not running, but its candidate may still be complete and resumable.

### 8.3 Release and reclaim

Five separate faults in §6.

**(a) A reclaim does not hold.** A released entry is a permanent tombstone, and an app that finds its own account
on the released list stops in `releasedHere`. After a reclaim the entry is still there, so the next selector
reread returns the app to `releasedHere`. *Suggested direction:* releases are versioned per account, and a reclaim
resolves the release it answers, so that a later reread sees a resolved release and not a standing one.

**(b) Release A, create B, A returns.** With library A released and library B created or selected, the app that
still holds A finds the row not absent. Reclaim is refused, the state is `otherLibrary`, and `otherLibrary` has no
designed action (detection Q10). A's records are untouched and unreachable. *Suggested direction:* the switch
between two existing libraries is designed together with release, not after it.

**(c) The Home hint can be stale.** Release is offered only for a row with no Home base. The bases are a hint that
the holding app keeps current, and a library that has begun appointing a Home may still read "no Home". Such a
library can be released although it is about to be, or already is, reachable by other devices. *Suggested
direction:* a conservative, one-way "may have a Home" mark, set in the row **before** any signature that appoints
a Home, and never cleared. A row with the mark is not offered for release.

**(d) "Not installed" is not "data gone".** §6 treats `notInstalled` as evidence that the holder's storage left
the device. An offloaded app keeps its data. An archived app may. A restore can bring a container back. An app can
also be invisible to the query without being absent. *Suggested direction:* treat the answer as a hint about
whether the app can be launched, nothing more. Offloaded, archived, restored and invisible all answer `unknown`,
which offers no release.

**(e) Backup.** The document does not say whether the selection store is excluded from device backup, or what a
restored app does when the restored selector disagrees with its own state, or with a selector written on the new
device. Both need a rule. Detection's rule for the general case stands meanwhile: disagreement is `unknown`.

---

## 9. Open questions

1. **`holderInstalled`.** How each platform answers whether another app of the same developer is installed, given
   §8.3 (d), and what a platform that can only answer `unknown` offers a person whose library is stranded.
2. **Quarantined candidates and released entries.** Whether either is ever removed, by whom, and what the person
   is shown before a quarantined account's keys and files are deleted.
3. **The selection store's integrity.** Rows of the admission store are MACed under a root key (admission design
   §3.2). Should the selection store be, given that every entitled app would need the key?
4. *Answered in detection.* An app that joins a library on a device whose selector was `absent` inserts the
   `selected` row when it becomes `joined` (detection §7.2). This document must keep that insert-if-absent write
   working beside the machine of §3.
5. *Answered in detection.* Until this is built, "Start a new library" is the host's existing create followed by
   the same insert, with a stated limit when two apps create at once (detection §7.1). The machine of §3 replaces
   it.
6. **Platforms without a selection store.** Android (detection Q3) and the web (detection Q11).

---

## 10. Attack and failure cases

Moved from revision 3. They describe the text of sections 2 to 6 and are to be redone with §8.

| # | Case | Expected, as sections 2 to 6 stand | Open |
| --- | --- | --- | --- |
| 1 | Two apps start creation together | One K1 insert commits. The other shows `settingUp`, or `configurationConflict` on any differing field (§4; detection §7.3). Test with a kill at each of K1 to K5. | — |
| 2 | The creating app stops before K5 | Takeover by observation, comparing the heartbeat value observed; the old candidate is quarantined; a resumed holder fails K3 or K5 (§4). Nothing was published. | §8.2: between apps this needs the person's choice. |
| 3 | A holder resumes and heartbeats while an observer is about to take over | The takeover's compare on heartbeat and version fails; the observer observes again (§4). | — |
| 4 | The creating app stops after K5 | The same app finishes the follow-up work at its next launch (§3). | §8.1: the follow-up work is wrong as written. |
| 5 | The app that holds a library with no Home is deleted | Other apps: `stranded`, with a person-chosen release that changes one row and deletes nothing (§6). | §8.3 (c), (d) |
| 6 | A library is released while its app still holds it | That app stops in `releasedHere` at its next reread, with its records untouched; the person may reclaim while no other library is selected (§6). | §8.3 (a), (b) |
| 7 | An entitled writer removes the selector or forges a release | A second app can be led to offer creation, which the person must still choose. Any entitled writer is inside the trust boundary; stated, not prevented (§3). | §9 question 3 |
| 8 | The device is restored from a backup | Not specified. | §8.3 (e) |
