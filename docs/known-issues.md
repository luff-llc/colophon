# Known issues

What the protocol itself does not do is in [§21.1 of the 0.5 specification](../spec/colophon-0.5.md#211-what-050-does-not-do),
and what is open or judged by only one reader in the 1.0 format is in
[its format list](../conformance/1.0/format.json) (`open`, `oneReader`). This page lists the gaps in the
implementations beside them. None changes a format.

## Sessions

- **The §6.4 warnings come after creation** (§21.1 item 7). An app checks the creation parameters
  itself and warns before it calls `create()`.
  This covers an account that syncs only through a shared folder and is created without a home
  (§18, `createWithoutHome`): the no-home warning comes after creation as `notices.noHome`, and
  the no-theft-safety warning for a separate recovery unit and no home (`recoveryKeys`, which
  `create()` accepts with `createWithoutHome`) is not given by the sessions at all, so the app
  gives both.
- **A revoke keeps only what this device holds.** Keeping everything a revoked member wrote
  names that member's heads in each namespace the revoking device holds. An app syncs only its
  `libraryNamespaces`, so a revoke made from an app with a narrower library, on its own storage,
  drops what the member wrote in the namespaces it does not hold. Revoke from an app or device
  that holds every namespace the member wrote in when keeping matters; making the revoking engine
  fetch every namespace first is a 0.5.x change (no format changes).
- **An older choice between two libraries can come back.** When the kept library can't record a new choice (this device
  was let in only to read it, for example), the choice is kept in the earlier library or on the device instead, and an
  older recorded choice can win over it at the next launch. Copying items in doesn't start by itself when the places on
  this device disagree: the app asks again.
- **A device can get `library.devices` although its approver left it out.** When someone lets a device in through the API or
  the CLI without that collection, and the device had asked to write it, the next catalog setup by a device with the owner
  key gives it. It holds only the devices' own choices, no items.
- **Fixed on `main` for 0.6** (not in any 0.5.x release):
  - a member whose grant names no namespaces (a service or identity-only member), or none of the
    app's `libraryNamespaces`, could be reported `ready` without its expiry, revocation or
    provisional standing being checked, because readiness was judged only by asking for each
    library namespace. The Swift, Kotlin and JS sessions now judge the member first, as the core
    does (spec §10.1): a missing, revoked, provisional or expired member is `denied` before any
    namespace is considered (expiry is inclusive), and a denial reason the SDK does not know is
    `denied`;
  - the Kotlin session's refresh after a refused command could leave the phase at `refreshing`
    until the next refresh. `RefreshPhaseTest` now holds that refresh and checks that it restores
    `ready` on its own.
- **Fixed in 0.5.0** (in its final commit, before any package was published):
  - a session whose `libraryNamespaces` was wider than its member's grant came out `denied`, right
    after `create()` or after an approval that granted fewer namespaces than requested (Swift,
    Kotlin, JS). A session is now `denied` only for access its member lost; a namespace the member
    was never granted is skipped, and revisions are published only for what it can read;
  - the owner's engine was scoped to the app's `libraryNamespaces`, so a revoke made from an app
    with a narrower library dropped what the revoked member wrote in the other namespaces even when
    this device held them (Swift, Kotlin, JS); the owner's engine now reads every namespace this
    device holds (see the next item for what it does not hold);
  - the Swift `approve(_:pairing:grant:)` rebuilt the grant's terms from scratch: a field left nil
    took the approving app's own namespaces and read-write access, per-namespace access and kinds
    were lost, and the core refused the grant after spending the pairing. A grant now narrows the
    request's own terms;
  - the JS session did not load a member's engine when there was nothing to unlock, so a revoked
    member reopening cold came out `failed` instead of `denied`.

## Older builds in a library

A change that some devices couldn't read now waits for a person ([session.md](session.md#devices-that-cant-follow)). What stays:

- **Homes come first.** Only a home that keeps readers can say who follows. Until a library's home runs this version, every
  other device is named as one that may not follow, and the packed storage format is not written.
- **Builds that say nothing count as level 0**, the level of 0.7.0. Those that already read further are named too, until
  their app is updated or they have read a change that proves it (development builds after 0.7.0 read level 1). A build
  older than 0.7.0 may stop at a change that asks nothing of 0.7.0, and no one is told beforehand.
- **For a week after an app is updated** its earlier version, which gave no name, still shows beside it: apps on a device
  can share one key, so the two can't be told apart sooner.
- **The Swift session packs nothing yet**, also when every member reads packs: an app from before that may share the folder and
  be on no list. The next two are for a host that does pack.
- **Packing waits 30 days** after a home starts to keep readers, and for every device that called in the last 30 days.
- **Packing waits for every member too.** A device or agent that is still in the library but on no home's list keeps the
  packed format off until it calls or is removed, and so does a list older than 24 hours.
- **A listed device silent for 30 days** holds up neither packing nor what an app writes by itself. It may have to be updated
  when it returns.
- **Stuck is seen only from signed calls.** An older build that stops before it signs one shows as away, or as needing an
  update when the change it stopped at asks for one.

## Storage folder

- **A library with a damaged pack does not open** (Swift `FolderMedium`, which keeps many settled records in one file under
  `packs/`). Nobody can tell which records it held, so listing the folder throws an error that names the pack. The library
  opens again once the pack is whole, for example from a backup. Otherwise it can be left, which keeps the folder aside,
  and joined again from its home or another device. Nothing fetches only the missing records. The same goes for a pack
  the app may not read; one that is still in iCloud is waited for.
- **Only a pack's list is checked when it is read.** Damage inside a record of a pack is noticed when packs are merged
  (such a pack is left as it is), not when the record is read.
- **Leave the files in `packs/` alone, and write a record's file whole.** Programs that copy or move whole files, such as sync
  and backup, are fine. One that empties a record's file and writes it again piece by piece while packing runs can lose
  the pieces it writes after packing has taken the file away.

## Blobs

- No app frees the space of unused files yet. The Swift session's `collectBlobGarbage` does it when
  called ([session](session.md)) and needs homes that run this version's relay; the Kotlin and JS
  sessions have no such call. Homes never delete blob copies.
- A home added after devices freed a file's chunks doesn't get them: devices bring a new home what they
  hold. Before the last home that has them is removed, open the files you want to keep.
- Under its exclusive lock `collectBlobGarbage` lists the whole library, so in a very large one other
  apps on the same folder can find it busy for a moment. A library of more than 262,144 files is
  refused (`bound`) and nothing is freed.
- After a record could not be read even once (a busy folder, a file still in iCloud), nothing is freed
  until the library is opened again, and `collectBlobGarbage` does not say so: it returns zero.
- The files of a deleted record stay while its module keeps the record, as `reading.saved` does.
- A manifest holds up to 8,192 chunks of 64 KiB (512 MiB, spec §20), but the 1 MiB bound on a
  `colophon.blobPublish` operation's metadata can impose a smaller limit, about 250 MiB; larger
  media must be split into parts by the app.
- Required blob downloads run during sync passes while the process lives. There is no background
  scheduling (BGTask, WorkManager); 64 KiB chunks are the resume unit.
- App extensions (Safari, share) cannot write blobs: the ingress envelope is 32 KiB and has no
  blob path.
- iCloud placeholder chunks surface as inaccessible, not hydrated automatically.

## Platforms and performance

- At head quorum two, a device one forward ahead of a home can get one refused sync pass before
  the next one succeeds.
- Phones, the wasm build and the FFI boundary are not measured, and nothing is proven on a
  physical device (§21.1 items 10 and 11). Sync makes one request per record.
- The Gradle build has no dependency verification metadata yet ([release packaging](release-packaging.md)).

## Tests

- Two tests are timing-sensitive. A relay test of a stopped home with two homes failed once on a
  loaded Linux machine and passed on every other run, including twelve repeats. The Kotlin
  `RevokedReopenTest` (a revoked member's cold reopen with saved state, against the real relay)
  failed once on a Mac during the 0.5.0 release runs and passed in twelve repeats and every full
  run. A failure on one machine is rerun on a second before it is believed.
- The GitHub Actions check fails on one multi-home relay test,
  `a_silent_peer_does_not_hold_up_forwarding_to_the_others` (`v05_relay_h2`), which asserts that a
  second home receives a forwarded transition within 3 seconds. It failed twice on the hosted
  runner on 19 November 2026 with code unchanged since the freeze, whose check passed, and it
  passes on the Macs (in the release workspace run and five repeats). Several homes are
  experimental (§21.1 item 3).
- The Swift `swift-apple` check is not reliably green at v0.6.0. On 6 December 2026 it failed on
  the hosted runner three times with different tests each time, and three local runs on a Mac at
  the tagged commit (1a7a6809) had one to three failures each, never the same set. The tests are
  `DeviceLibraryFlowTests.aSiblingOpensWhileTheSharedHistoryMovesAhead(competing: false)` (failed
  two of three local runs), `EndToEndTests` restart-offline-past-the-timeout (one of three) and
  `MainActorTests.aLargeBlobIsWrittenAndReadWithoutHoldingTheMainActor` (one of three). Each
  waits on wall-clock timing; none points at a product fault. They are fixed in 0.7.
- In 0.6, the browser check sometimes failed after every test passed. It compared process lists
  across the whole machine, so the log could not identify which run left a helper behind.
  The integration script now uses a private directory per run and gives helpers five seconds
  to exit. Any remaining relay or browser process from that run still fails the check.
- Several homes per account are experimental; their open issues are in
  [multi-home-open-issues.md](multi-home-open-issues.md).
