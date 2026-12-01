# Known issues in 0.6.0

What 0.5.0 does not do as a protocol is [spec §21.1](../spec/colophon-0.5.md#211-what-050-does-not-do),
and the freeze conditions still open are in [§21](../spec/colophon-0.5.md#21-conformance-and-freeze).
This page lists the implementation gaps beside them, and the limits of what 0.6 adds. None of the
0.5 items changes a format. What changed between 0.5 and 0.6 is in the
[changelog](../CHANGELOG.md) and in [migrating-0.5-to-0.6.md](migrating-0.5-to-0.6.md).

## 0.6 drafts

- **The 0.6 texts are unfrozen drafts**: sessions
  ([spec/colophon-0.6-sessions.md](../spec/colophon-0.6-sessions.md), revision 18), the home
  stream ([colophon-0.6-stream.md](colophon-0.6-stream.md)), batch reads
  ([colophon-0.6-w1-batch.md](colophon-0.6-w1-batch.md)) and the engine's side of both
  ([colophon-0.6-sync-stream.md](colophon-0.6-sync-stream.md)). They are additive to 0.5; a frame,
  a limit or a close code may still change before a freeze.
- **A home does not advertise what it serves.** `GET {base}` names no feature, so the engine
  learns that a home has no batch reads from a refused batch (any 4xx except 429) and reads singly
  for the rest of the session, and learns that it has no stream from a refused ticket request
  (404, 405 or 501). A published feature list needs a server change
  ([colophon-0.6-sync-stream.md](colophon-0.6-sync-stream.md) §4, item 1).
- **The ticket's `expires` and `hello.expiresAt` use different formats** (an ISO date string and
  milliseconds; the same document, item 5). The core's client ignores `expires` and stops
  presenting a ticket 20 s after it was minted.
- **Attempt-scoped admission is a design, not code**
  ([colophon-0.6-admission.md](colophon-0.6-admission.md)). A join or recovery attempt still
  writes into the live account's storage and key names, as in 0.5.7.

## Live sessions

- **Every live frame travels through the home.** 0.6 conformance covers one carrier, the home
  (sessions §S9). Direct, device-to-device carriers and bridging are specified so that the
  session rules do not change when they arrive, and are not part of 0.6: two devices that cannot
  both reach the home have no session, and a session costs the home's bandwidth and inherits its
  caps (stream §7).
- **Retained frames are kept in memory only.** The home keeps the latest `retain: true` frame per
  (namespace, cell, sender) for at most 60 s, at most 1,024 per account, and writes no session
  frame to disk. A home that restarts has none: a member that subscribes then waits for the
  holder's next frame. What should last is written as ordinary records.
- **What the home learns.** It cannot read or forge a frame, but it sees the account, namespace,
  cell, sender, `to`, the session key ID, counter and epoch number, the `retain` flag, each
  delegation, sizes and timing (sessions §S9). The kind of a frame can often be guessed from its
  size.
- **A home may drop frames under its caps** (50 frames/s and 256 KiB/s per connection; 100
  frames/s and 512 KiB/s of session frames per account, by default). To members that is loss, and
  the session rules repair it with new frames; a home that drops without limit keeps a group from
  converging (§S0).
- **A session the application locked is not bounded.** While the app keeps its session locked,
  a cell host cannot reach the engine and is suspended; the other members may take the role after
  `askTimeoutMs` or `holderTimeoutMs`. An app that keeps playing while locked is one of two
  devices playing until it unlocks ([hosts-06.md](hosts-06.md) §6b). Pass or leave before locking
  when that matters.
- **Now playing** ([now-playing.md](now-playing.md)):
  - there is no Kotlin kit. The Kotlin and Android hosts can join the cell, and the shared vector
    file is there, but `NowPlayingCore` has adapters for Swift and JavaScript only;
  - two tabs of one web app share a device identity: the older tab pauses at its next fence check,
    so both may play until then (one beat when live, longer when hidden; issue #131);
  - the `prompt` handoff policy, in which a holder keeps an ask open while a person decides, is
    not included (issue #128);
  - no journey mixes a Swift and a JavaScript member, and none ran with three or more devices,
    real audio, or a real network between the devices.

## Hosts and claim stores

- **No file-backed claim store for Node or Bun.** `privateClaimStore` needs an
  `AtomicPrivateStore` (`IndexedDBPrivateStore` or `MemoryPrivateStore`) and refuses a store
  without `update`, such as `FilePrivateStore`. A Node or Bun host supplies its own `ClaimStore`
  that meets [hosts-06.md](hosts-06.md) §3a.
- **No durable claim store on the JVM.** The JVM module ships `MemoryClaimStore` and the
  `ClaimStore` interface; a desktop or server host supplies its own store (hosts-06 §7.2). Swift
  has `SQLiteClaimStore` and Android `SqliteClaimStore`.
- **The Android hosts ran on one emulator only**: arm64, API 36. Not run: x86_64, API levels
  below 36, and physical devices (Doze, process death during a save, Direct Boot, vendor TLS and
  SQLite; hosts-06 §7.6). On the JVM and on Android an app has the `java.net.http` socket or the
  core's `WebSocketClient` behind `ColophonWebSocketFactory`; there is no other client.
- **The Swift hosts ran on macOS only.** Not run: iOS, iPadOS or visionOS devices or simulators,
  real background suspension, and the claim database's protection class on a locked device
  (hosts-06 §6b, §6c).
- **The JavaScript hosts ran under Bun and in headless Chrome.** Not run: Node, any other
  browser, and a hidden, frozen or discarded page (hosts-06 §5, now-playing §10.6).
- **A browser hides a refused upgrade.** A 401, 403 or 429 on the WebSocket upgrade reaches the
  core as a transport failure, so the stream backs off instead of reading the refusal; a revoked
  member learns it from its next pass. A browser's `close` also accepts only 1000 and 3000–4999
  (hosts-06 §5).
- **The sessions do not start a stream themselves.** `ColophonSession` syncs by polling, as in
  0.5; an app that wants the stream or a cell makes a `HomeStreamHost` and keeps its poll timer
  while `polling` is true.

## The reference home

- **A home with home slots runs on Bun only**, and refuses to start on another runtime. A relay
  with only 0.3 token slots still runs on Node (stream §8).
- **One process per home.** Stream tickets, connections and retained frames live in one process;
  several instances cannot serve one audience (stream §10).
- **No proxy configuration has been tested for the stream.** The stream ran against the
  relay directly, never behind Caddy, nginx, Traefik, a tunnel or a platform's edge, and the
  self-hosting guide has no section on it. A proxy must pass the WebSocket upgrade of
  `GET {base}/stream` and keep an idle timeout above the heartbeat: the home pings every 20 s
  and closes a connection silent for 60 s. Behind a proxy that does neither, clients keep
  polling; nothing fails, and sync is only later
  ([migrating-0.5-to-0.6.md](migrating-0.5-to-0.6.md) §3.3).
- **A home rolled back to 0.5.7 keeps its 0.6 files and ignores them.** The rollback was run
  and lost nothing (migrating §3.1): 0.5.7 opens the directory, serves every record, and leaves
  `routes.json` and `notices.jsonl` untouched. While rolled back, `/routes` and `/stream`
  answer 404. Inferred, not exercised: a transition, veto or suspend the home receipts while
  rolled back queues no notice, so `notices.jsonl` has no line for it after the home returns
  to 0.6 (0.5.7 has no notice queue; the run submitted no such object while rolled back). Also
  inferred: a route whose principal lost its standing meanwhile stays listed until the next
  authority commit under 0.6.
  Procedure: stop the 0.6 build, start 0.5.7 on the same directory; to return, do the reverse.
  Delete neither file.
- **Bun: tested on 1.4.4 (CI) and 1.4.5 (image).** No minimum is declared.
- **Notices are queued, not delivered.** The home registers routes and writes `notices.jsonl`;
  no delivery sender is built in, and signed notice payloads are out of scope (stream §6).
- **Batched record writes do not exist.** A home takes records one `PUT` at a time; only reads
  are batched ([performance.md](performance.md)).
- Unchanged from 0.5.4: exclusive use of a data directory relies on lock files and a heartbeat
  rather than a kernel-held lock; keep the machine's clock synchronised, since a clock set far
  ahead and then back can let an old call through; never restore part of a data directory.
- **A passkey read trusts the one home it reads** (0.5.7). The SDKs do not yet fetch the other
  homes' heads of an account at `headQuorum` above 1, which spec §13.4 says a device SHOULD do.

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
  fetch every namespace first needs no format change, and is not done in 0.6.0.
- **Fixed in 0.6.0** (commit `95253673`, #102; not in any 0.5.x release):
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

## Blobs

- Nothing collects blobs. The core runs no garbage collection, the Swift session's
  `collectBlobGarbage` removes nothing (the Kotlin and JS sessions have no such call), and homes
  never delete blob copies. Zero live references is not permission to delete an original.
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
  physical device (§21.1 items 10 and 11). Sync reads records in batches of up to 256 only where
  reads at the home need a call and the home serves batch reads; otherwise, and for every write,
  it makes one request per record.
- Libraries of the shipped Swift apps move to 0.5 by a verified succession (`SwiftMove` in
  `ColophonMigration`); there is no Kotlin or JS equivalent.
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
- `scripts/test-js.sh` fails a run whose tests all passed when it finds a relay or browser
  process left behind; on 19 November 2026 two of four runs on a Mac were failed that way and
  the next was clean. The leftovers looked like the headless browser's helpers outliving the run.
- The relay's slow-consumer stream case (`relay/test/home-stream-v2.test.js`) failed three times
  out of three in one local environment on 1 December 2026 and passes in CI and in independent
  runs (#148). It is treated as environment-dependent.
- Some files still use an earlier, non-reserved example domain for passkey origins, among them
  the legacy conformance vectors; #148 was a scoped change and left them for a follow-up.
- Several homes per account are experimental; their open issues are in
  [multi-home-open-issues.md](multi-home-open-issues.md).
