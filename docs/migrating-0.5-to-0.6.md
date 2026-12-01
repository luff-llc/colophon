# Migrating from 0.5 to 0.6

**Status:** draft for 0.6.0, which is not released. It describes `main` as it builds today
(`0.6.0-dev`), plus one change that is not on `main`: the passkey join and recovery calls of
pull request #151, marked "in #151" wherever it appears (§2.1).

0.6 is additive to 0.5. No 0.5 object, verdict or path changes, and the 0.5 spec stays at
revision 18. A 0.5 app keeps syncing with a 0.6 home by polling, and a 0.6 app keeps syncing with
a 0.5 home. What 0.6 adds is opt-in: batch reads and the stream make sync cheaper and sooner, and
sessions carry live state between the devices of one account. The 0.6 texts are unfrozen drafts
([known issues](known-issues.md)).

The 0.5.7 starting point is assumed. For an app on 0.5.6 or earlier, read the
[changelog](../CHANGELOG.md) entries up to 0.5.7 first: a 0.5.6 home refuses every passkey-signed
history read, for example.

## Breaking changes at a glance

| Change | Who | What to do |
| --- | --- | --- |
| A relay with home slots runs on Bun only | Operators who start `relay/server.js` under Node with a home configured | Start it with Bun, or use the image, which already carries Bun (§3.1) |
| The relay and the home module are upgraded together | Operators who deploy the two separately | Deploy one build of both (§3.1) |
| `/healthz` can answer 503 | Operators whose platform restarts unhealthy containers | Expect a restart when the volume stalls or fills; alert on it (§3.5) |
| Readiness is stricter | Apps that open a session for a service, identity-only or provisional member | Handle `denied` where the app handled `ready` (§2.1) |
| The passkey join and recovery calls take a required `accept` step, and `approveOwnJoinWithPasskey` no longer creates a request (in #151, open) | Apps that call `approveOwnJoinWithPasskey` or `recoverWithPasskey`, or match `JoinError`, `KeyProviderError` or `KeyOutcome` exhaustively | Pass `accept`; make the request first; add the new cases (§2.1) |
| The Android AAR is named by version | Android builds that name the file | Use the name the build script prints (§2.1) |
| `ColophonListeningKit` depends on `ColophonHosts` and links `sqlite3` | Swift apps that use the listening kit | Nothing in the manifest; allow the linked library (§2.1) |
| `HOME_PURPOSES` has four entries | Rust code that uses `colophon-core` directly | Update the array's type or length (§2.1) |

## 1. What does not change

- **Formats and rules.** Authority entries, records, heads, calls, receipts, blobs and every
  verdict are as in 0.5, revision 18. An account, its history and a device's stored state need no
  conversion.
- **The session API.** `ColophonSession`, `ColophonJoin`, `ColophonEngine` and their
  configuration keep their 0.5.7 signatures in Swift, Kotlin and JavaScript on `main`, and no
  public declaration of the generated bindings (`ColophonKit`, `com.luff.colophon`) was removed
  or changed; 0.6 only adds to them. The one exception is still to land: the passkey join and
  recovery calls, in #151 (§2.1). How this was checked, and what the check cannot show, is in §2.6.
- **Polling.** `GET {base}/changes` keeps its cursor and its long poll, `GET {base}/pending` and
  every other 0.5 request behave as before, and `GET {base}` publishes no new field.
- **The exchange.** A host's handling of the engine's steps is unchanged. Batch reads arrive as
  the same `NeedCall` step with purpose `colophon.home.read`
  ([colophon-0.6-sync-stream.md](colophon-0.6-sync-stream.md) §1).
- **Plain relay slots.** A 0.3 token slot behaves as before, and a relay with only such slots
  still runs on Node.

## 2. A host app

### 2.1 What you must change

No source change, unless the app calls the passkey join or recovery calls. Five things can
reach you.

**The passkey join and recovery calls take a required `accept` step (in #151).** This is in
pull request #151, which is open and not on `main`. Until it merges, treat the names below as
that pull request's, not as released API.

Swift (`ColophonJoin`):

- `approveOwnJoinWithPasskey(_:ownerKeyID:identification:accept:open:)`:
  `identification: PasskeyPresence? = nil` is added, and
  `accept: @MainActor (PasskeyHistory) async throws -> Bool` is required.
- `recoverWithPasskey(configuration:account:home:passkey:ownerKeyID:accept:open:)`: `accept` is
  required.
- New `JoinError` cases: `missingRequest`, `identificationNotCompleted`, `notAccepted`,
  `historyChanged`.
- New `KeyProviderError` cases: `busy`, `presentationTimedOut`.

Before, on `main`:

```swift
ColophonJoin.approveOwnJoinWithPasskey(_ passkey: any PasskeyAuthenticator, ownerKeyID: String? = nil,
    open: @MainActor (OwnerPasskey) async throws -> ColophonSession) async throws -> ColophonSession
```

After, in #151:

```swift
ColophonJoin.approveOwnJoinWithPasskey(_ passkey: any PasskeyAuthenticator, ownerKeyID: String? = nil,
    identification: PasskeyPresence? = nil,
    accept: @MainActor (PasskeyHistory) async throws -> Bool,
    open: @MainActor (OwnerPasskey) async throws -> ColophonSession) async throws -> ColophonSession
```

Kotlin and Android:

- The same two calls: `identification: PasskeyPresence? = null`, and a required
  `accept: suspend (PasskeyHistory) -> Boolean`.
- New `JoinError` subclasses: `MissingRequest`, `IdentificationNotCompleted`, `NotAccepted`,
  `HistoryChanged`.
- New `KeyOutcome.BUSY`.

How it behaves:

- `accept` has no default, so a call without it does not compile. It runs once, after the
  history verifies and before any grant is signed. Returning `false` fails the call with
  `notAccepted`; an error `accept` throws is rethrown unchanged.
- `historyChanged` means the session no longer holds the history that was reviewed: run the
  join again.
- The device's own request must exist first. `approveOwnJoinWithPasskey` no longer creates one
  and fails with `missingRequest` without it; the request is not removed when the person
  refuses.
- One passkey ceremony runs at a time per presentation context; a second fails with `busy`.
- On Apple platforms the wait to present is bounded at ten seconds, including a scene that is
  slow to become active (`presentationTimedOut`).

What to do:

- Add `accept` at each call site. Show the person what the verified history says and return
  their answer. Treat `notAccepted` as a cancelled join, not as a failure.
- Make the device's request before `approveOwnJoinWithPasskey`, or look for one with
  `existingRequest(memberID:)`, and handle `missingRequest`.
- Handle `historyChanged` by running the join again, and `busy` by waiting for the ceremony in
  progress.
- If your `switch` over `JoinError`, `KeyProviderError` or `KeyOutcome` is exhaustive, add the
  new cases.
- An app that calls neither function, and matches none of those types exhaustively, is not
  affected.

Additive in #151, with nothing to do unless you want them: `keyPresence()` on the Keychain,
Keystore and WebCrypto key stores (`present`, `absent`, `unreadable`);
`DiscoverablePasskeys.checkPresence()`; `existingRequest(memberID:)`; and the Swift session UI
mounts the passkey presentation context itself.

**Readiness is stricter.** A member that is missing, revoked, provisional or expired is now
`denied` before any namespace is asked about. In 0.5.7 the sessions judged readiness only by
asking for each library namespace, so a service or identity-only member (a grant that names no
namespace), or one whose grant shares no namespace with `libraryNamespaces`, could be reported
`ready` after its grant ended. A denial reason the SDK does not know is now `denied`. Expiry is inclusive: a member is expired only
once the time is past `expires`.

If your app opens a session for an identity-only or service member, handle `denied` where it
handled `ready`: show the member as signed out or expired, not as an empty library. See "A namespace this member was never granted" in [session.md](session.md) and
[js-session.md](js-session.md).

**The Android AAR has a new file name.** `scripts/build-android.sh` names the artifact from the
Gradle project's version.

Before:

```kotlin
implementation(files("libs/colophon-android-0.3.0.aar"))
```

After:

```kotlin
implementation(files("libs/colophon-android-<version>.aar")) // the name the script printed
```

The script also writes a `colophon-<version>.aar` copy beside it. What to do: change the file
name wherever a build or a script names it.

**Swift: `ColophonListeningKit` now builds `ColophonHosts`.** The listening kit carries the
`now-playing` cell, so it depends on `ColophonHosts`, which links the system `sqlite3`. An app
that already uses `ColophonListeningKit` changes nothing in its manifest; its build gains that
target and that linked library. What to do: nothing in source. If your build restricts linked
system libraries, allow `sqlite3`.

`Package.swift`, before:

```swift
.target(name: "ColophonListeningKit", dependencies: ["ColophonSession"], path: "swift/Sources/ColophonListeningKit"),
```

After:

```swift
.target(name: "ColophonListeningKit", dependencies: ["ColophonSession", "ColophonHosts", "ColophonKit"], path: "swift/Sources/ColophonListeningKit"),
```

**Rust: `HOME_PURPOSES` has four entries.** What to do: code that uses `colophon-core` directly
and names the array's type or length changes with it; code that only iterates it or calls
`contains` needs nothing.

Before:

```rust
pub const HOME_PURPOSES: [&str; 3] = [HISTORY_READ, HOME_READ, HOME_WRITE];
```

After:

```rust
pub const HOME_PURPOSES: [&str; 4] = [HISTORY_READ, HOME_READ, HOME_WRITE, HOME_STREAM];
```

The minimum platform versions are unchanged: the Swift tools version and platforms in
`Package.swift`, the Android library's `minSdk`, and `engines` in `js/package.json`
(`node >= 24`) are as in 0.5.7. For Bun, see §3.1.

### 2.2 What you get without changing anything

**Batch catch-up.** When reads at a home need a call, the engine fetches missing records with
`POST {base}/records/batch`, up to 256 paths a request. Each record is verified exactly as a
single read. At a home that refuses the route, which includes every 0.5 home, the engine reads
singly in the same pass and does not try again that session. No sync fails because of a batch.

### 2.3 What you opt into: the stream

The sessions do not open a stream themselves. An app makes one `HomeStreamHost` per home, starts
it, and keeps its existing poll timer while the host says `polling`. The host follows the core's
steps and adds no timing of its own; a frame from the stream is never data, only a reason to run
an ordinary pass. The full contract is [hosts-06.md](hosts-06.md).

Swift (`ColophonHosts`, a new library product):

```swift
import ColophonHosts

let stream = try await HomeStreamHost(account: try ColophonHostAccount(session: session), home: home.id, transport: transport)
stream.start()
```

JavaScript (`@colophon/core/hosts`, a new export):

```js
import { accountOf, HomeStreamHost, transportOf } from '@colophon/core/hosts';

const stream = new HomeStreamHost({ account: accountOf(session), home: home.id, transport: transportOf(session, home.id) });
stream.start();
```

Android (`org.luff.colophon.hosts`):

```kotlin
val stream = AndroidHosts.streamHost(session)                 // the session's home
stream.start()
// In onStart (foreground) and on a network change: stream.retryNow()
```

On the JVM the hosts are in `com.luff.colophon.hosts`, with a `java.net.http` socket.

What an app does around it:

- **Run a pass first.** A ticket call needs a fresh head of the home, so a device cannot mint a
  ticket before its first exchange pass.
- **Keep polling while `polling` is true** (connecting, backing off, blocked, or a home without a
  stream). While the stream is live the core itself asks for a pass at least every 60 s.
- **Call `retryNow()`** on entering the foreground, on a network change and after `unlock()`,
  never from a timer.
- **Save the cursor.** Pass `saveCursor` and give the saved value back as `cursor`, next to the
  exchange checkpoint.
- **Never log the WebSocket URL.** It carries the ticket. The core redacts it in its own output.

At a 0.5 home the ticket request is refused and the app goes on polling; a 404, 405 or 501
marks the stream unsupported at that home.

### 2.4 What you opt into: session cells and now playing

A cell needs a stream host and a durable, fenced claim store. The stores that exist:

| Platform | Store |
| --- | --- |
| Swift | `SQLiteClaimStore` (the system SQLite) |
| Android | `SqliteClaimStore` (the platform SQLite, in `noBackupFilesDir`) |
| Browser | `privateClaimStore` over `IndexedDBPrivateStore` |
| Node, Bun, JVM | none shipped; supply a `ClaimStore` that meets [hosts-06.md](hosts-06.md) §3a |

`MemoryClaimStore` is for tests: a claim that does not survive a restart lets a restarted device
act as holder of a claim it no longer knows.

JavaScript: a custom `PrivateStore` backs a claim store only if it also has `update`. The
interface is new and additive:

```ts
export interface AtomicPrivateStore extends PrivateStore {
  update(name: string, decide: (current: Uint8Array | undefined) => Uint8Array | undefined): Promise<boolean>;
}
```

`IndexedDBPrivateStore` and `MemoryPrivateStore` implement it. `FilePrivateStore` does not, and
`privateClaimStore` refuses it.

For a podcast player, the `listening.podcasts/now-playing` cell is ready-made in Swift
(`NowPlayingSession` in `ColophonListeningKit`) and JavaScript (`@colophon/core/listening`); see
[now-playing.md](now-playing.md). There is no Kotlin kit: an Android app joins the cell with
`AndroidHosts.joinCell` and drives it itself.

A member takes part in a cell only if its grant holds a `records` entry for the cell's namespace.
Sessions need a 0.6 home: frames travel only through the home's stream.

### 2.5 Mixed versions of one app

Not yet checked with a shipped 0.5 app. What the drafts say:

- A 0.5 device and a 0.6 device of one account keep syncing with each other, the 0.5 device by
  polling. The sessions draft is additive: "a 0.5 host that ignores this document stays
  conformant with 0.5".
- A 0.5 device does not join sessions. It has no session key, sends no frame and receives none,
  so a cell exists only among the account's 0.6 devices, and a host shows the cell's holder and
  presence only for those. A 0.5 device neither sees the holder nor pauses when a 0.6 device
  takes the role.
- The drafts define no signal for "this member cannot join sessions". A host cannot tell a 0.5
  device from a 0.6 device that is offline; both are simply absent from the cell.

### 2.6 How the public surface was compared

The comparison between `v0.5.7` and `main` was a declaration-level diff, not a semver tool, and
it is not a guarantee.

| Surface | How | Result |
| --- | --- | --- |
| Rust crates (`colophon-core`, `colophon-ffi`, `colophon-wasm`, `colophon-home-wasm`) | Every `pub` function, constant, static, type, struct, enum, trait and field declaration in `src`, with multi-line signatures joined | 1 changed (`HOME_PURPOSES`, above), 824 added, none removed |
| Binding export names | `crates/colophon-ffi/src/v05/surface-names.txt`, the list both binding crates must produce | 295 added, none removed |
| Generated Swift and Kotlin bindings | Declaration lines of `ColophonBindings.swift` and `colophon_ffi.kt` | None removed or changed |
| Swift session sources | Files changed under `swift/Sources` outside the generated bindings | One, `SessionWorker.swift`, which is internal; the rest are new files |
| Kotlin session sources | Files changed under `com.luff.colophon.session` | Internal members only: two gained `@JvmSynthetic`, which hides them from Java callers; `ColophonEngine` gained one internal function |
| JavaScript | `js/package.json` exports and `js/src/session` | Two exports added (`./hosts`, `./listening`), one type added (`AtomicPrivateStore`), none removed |

What this cannot show: a change of behaviour behind an unchanged signature (readiness, above, is
one), a changed enum variant or generic bound that the line-level comparison missed, and anything
in the surfaces that have no pinned baseline at `v0.5.7` (the Swift `ColophonHosts` public API
file and the Kotlin surface rules are new in 0.6).

## 3. A home operator

### 3.1 Order

Either side can go first: a 0.5 app polls a 0.6 home exactly as before, and a 0.6 app falls back
to single reads and polling at a 0.5 home. Sessions and the stream need both sides on 0.6, so
upgrade the home first if apps are waiting for them.

1. **Back up.** Stop the home and copy its volume, or take one atomic snapshot of the whole
   volume. A file-by-file copy of a running home is not a backup
   ([self-hosting/docker.md](self-hosting/docker.md), "Back up, restore, update").
2. **Upgrade the relay and the home module together.** They ship as one build: three module
   answers changed shape in 0.6, and the relay relies on the module it ships with
   ([relay/README.md](../relay/README.md)). The container image already holds both.
3. **Run it on Bun.** A relay with a home module configured refuses to start on another
   runtime, because the stream uses Bun's built-in WebSocket server. Which deployments this
   touches:
   - **The published image: not affected.** It already carries Bun (1.4.5) and starts the relay
     with it.
   - **`bun relay/server.js`: not affected.**
   - **`node relay/server.js` with a home key and module configured: affected.** It exits at
     start-up with a message naming Bun. Start it with `bun relay/server.js`; the configuration,
     environment and data directory are the same.
   - **A relay with only 0.3 token slots: not affected.** It needs no stream and still runs on
     Node.

   Bun: tested on 1.4.4 (CI) and 1.4.5 (image).
4. **Deploy by version or commit**, not `:main` or `:latest`, so a restart never changes what
   runs. An image is published only after CI passed on its commit.
5. **Check `/healthz`** and, if you use it, `/metrics`.

**The image** is `ghcr.io/luff-llc/colophon-home`. A final tag `vX.Y.Z` publishes `:X.Y.Z`, so
0.6.0 is `ghcr.io/luff-llc/colophon-home:0.6.0`; a release candidate tag publishes its own
version only, and a push to `main` publishes `:main` and `:sha-<commit>`.

**A 0.5.7 data directory opens unchanged, and a rollback loses nothing.** One home directory was
served in turn by the 0.5.7 relay and module, the 0.6 relay and module, 0.5.7 again and 0.6
again, with 0.5.7 clients throughout and the relay killed between phases. It was run for an
account with members-only history and for one with public history:

- **Upgrade.** The 0.6 home opened the 0.5.7 directory as it was. A device that had never synced
  read every record and a two-chunk blob back from it, and two devices wrote and read through it
  with no fault. The change feed had the same entries as before the upgrade.
- **What 0.6 adds to a slot.** `routes.json` appears with the first registered route and
  `notices.jsonl` with the first queued notice. `home-state.json`, `log.jsonl` and `replay.log`
  keep their 0.5.7 formats; a stream ticket call is one more row in `replay.log`.
- **Rollback.** The 0.5.7 relay opened the directory 0.6 had written, replay log included, and
  served every record written under 0.6. A transition submitted under 0.6 was still pending with
  its due time. Clients wrote and read with no fault. `GET {base}/routes` and
  `POST {base}/stream/ticket` answer 404, as they always did on 0.5.7. `routes.json` and
  `notices.jsonl` are left on disk byte for byte: 0.5.7 neither reads nor writes them.
- **Forward again.** The 0.6 home served the routes registered before the rollback and
  everything written while rolled back.

So a rollback needs no step beyond stopping one build and starting the other on the same
directory. While rolled back there is no stream, no session and no route upkeep, and, by inference
rather than by test, objects the home receipts queue no notice ([known issues](known-issues.md)).

The run is `scripts/test-home-upgrade.sh`, an opt-in script that no CI job runs. It exports
`v0.5.7` into a temporary directory, builds both home modules and repeats the four phases for
each history policy; run it again before a release, and after any change to what a home keeps
on disk.

What the run did not cover: several homes per account, provisioned slots and the operator API, a
suspended slot, the container entry point and its lock, a large library, and a graceful stop (the
relay was killed, which is the harder case). The relay ran on Bun 1.4.5 on macOS.

### 3.2 0.5 clients against a 0.6 home

They keep syncing by polling. No 0.5 request or answer changes, `GET {base}/changes` keeps its
cursor and long poll, and a 0.5 client never asks for a ticket or a batch. Nothing needs to be
configured for them, and there is no date by which they must upgrade.

### 3.3 WebSocket proxying and idle timeouts

The stream is a WebSocket upgrade of `GET {base}/stream`, on the same listener and port as every
other request. The ticket is in the query string.

- **The proxy must pass the upgrade through.** A proxy that answers the upgrade itself, or drops
  the `Upgrade` and `Connection` headers, makes the stream unavailable. Clients then keep
  polling: nothing fails, and sync is only later.
- **Idle timeout.** The home sends a WebSocket ping every 20 s (`stream.pingMs`) and closes a
  connection that was silent for 60 s with code 4008 (`stream.idleMs`). The core's client sends
  an application `ping` after `pingMs` of silence. A proxy whose idle timeout is shorter than
  that interval cuts live connections; clients reconnect and resume from their cursor, at the
  cost of a new ticket each time. Keep the proxy's timeout comfortably above 20 s.
- **Do not log the query string** of `/stream` requests at the proxy. A ticket is single use and
  lives 30 s, but it is a credential while it lives.
- **Restarts.** A home that stops sends `bye` and closes with 1012; clients mint a new ticket and
  resume. A proxy that restarts may close with 1001, which clients treat as a drop and
  resume from.
- **Buffering.** A connection with more than 1 MiB unsent is closed with 4013. A proxy that
  buffers without bound hides slow consumers from the home.
- **Connection caps.** 4 connections per principal and 64 per account by default; the home
  answers 429 past them. The caps are per home, not per proxy.

No proxy configuration has been tested for the stream ([known issues](known-issues.md)). The
points above follow from the stream's own limits: what is required of any proxy is that it
passes the WebSocket upgrade and has an idle timeout above the 20 s heartbeat.

The stream is served on the public listener. The private listener
(`COLOPHON_PRIVATE_LISTEN`) serves provisioning, the operator API and `/healthz` only.

### 3.4 New settings

All are optional, and the defaults suit a small home.

| Setting | Default | What it does |
| --- | --- | --- |
| `COLOPHON_MODULE_MEMORY_MB` (`home.moduleMemoryMB`) | `128` | The module's memory, in MiB, past which its instance is replaced after a request. At least 16. |
| `COLOPHON_METRICS_TOKEN_SHA256` (`metrics.tokenSha256`) | off | The SHA-256 of a token that may read `GET /metrics`. Use a token of its own. |
| `stream` in the config file | see `relay/stream.js` | The stream's caps and timers (`ticketMs`, `streamsPerPrincipal`, `streamsPerAccount`, `framesPerSecond`, `bufferedBytes`, `retainMs`, `pingMs`, `idleMs`, `sweepMs` and the rest). `sweepMs` must be 1 to 5,000; another value refuses start-up. |

Give the container a memory limit; 1 GiB is enough for a home serving a handful of accounts, and
the Compose file now sets it.

### 3.5 What changes in operation

- **`/healthz` can answer 503** `{"ok":false,"failing":["container lock"]}` while the container
  lock's heartbeat fails or has stalled for more than 11 s. The home keeps serving; an
  orchestrator that restarts unhealthy containers will restart it. What to do: treat it as a
  storage alarm (a full, read-only or stalled volume), and decide whether your platform should
  restart on it; a restart does not fix a full disk. The image's health check runs
  once a minute (it was every 30 s).
- **Session traffic is new load.** A home forwards each session frame to every other subscribed
  connection of the account, at most 63. With the default caps one account can cause about
  6,300 frames/s or 31.5 MiB/s outbound ([colophon-0.6-stream.md](colophon-0.6-stream.md) §5.2).
  Lower `sessionFramesPerSecond` and `sessionBytesPerSecond` on a small machine.
- **Nothing about a session is stored or logged.** Retained frames live in memory for at most
  60 s and are gone after a restart.
- **One process per home.** Tickets and connections live in one process; do not run several
  instances of one home behind a load balancer.
- **Revocation closes streams.** Every authority commit and a sweep at most every 5 s re-judge
  each open connection; one whose access ended is closed with 1008.
- **Notices are queued, not sent.** A home writes `notices.jsonl` and serves route registration;
  no delivery sender is built in.

## 4. Checklist

For an app:

- [ ] If any session is opened for an identity-only, service or provisional member, handle
      `denied`.
- [ ] If the app calls `approveOwnJoinWithPasskey` or `recoverWithPasskey`: add `accept`, make
      the device's request first, and handle the new `JoinError` cases (in #151, open).
- [ ] Update the Android AAR's file name where it is written down.
- [ ] Decide whether to start a `HomeStreamHost`; keep the poll timer while it is `polling`.
- [ ] For a cell, pick a durable claim store, or write one for Node, Bun or the JVM.
- [ ] Read the [known issues](known-issues.md): where the hosts were and were not run.

For a home:

- [ ] Back up from a stopped home or one atomic snapshot.
- [ ] Upgrade the relay and the module together, on Bun.
- [ ] Let the proxy pass WebSocket upgrades on `{base}/stream`, with an idle timeout above 20 s.
- [ ] Keep one process per home, with a memory limit.
- [ ] Watch `/healthz`, and `/metrics` if enabled.
