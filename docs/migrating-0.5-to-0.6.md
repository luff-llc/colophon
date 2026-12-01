# Migrating from 0.5 to 0.6

**Status:** draft for 0.6.0, which is not released. It describes `main` as it builds today
(`0.6.0-dev`). Lines marked `TODO(verify)` are statements that were not checked against the code
or a run, and must be settled before the release.

0.6 is additive to 0.5. No 0.5 object, verdict or path changes, and the 0.5 spec stays at
revision 18. A 0.5 app keeps syncing with a 0.6 home by polling, and a 0.6 app keeps syncing with
a 0.5 home. What 0.6 adds is opt-in: batch reads and the stream make sync cheaper and sooner, and
sessions carry live state between the devices of one account. The 0.6 texts are unfrozen drafts
([known issues](known-issues.md)).

The 0.5.7 starting point is assumed. For an app on 0.5.6 or earlier, read the
[changelog](../CHANGELOG.md) entries up to 0.5.7 first: a 0.5.6 home refuses every passkey-signed
history read, for example.

## 1. What does not change

- **Formats and rules.** Authority entries, records, heads, calls, receipts, blobs and every
  verdict are as in 0.5, revision 18. An account, its history and a device's stored state need no
  conversion.
- **The session API.** `ColophonSession`, `ColophonJoin`, `ColophonEngine` and their
  configuration keep their 0.5.7 signatures in Swift, Kotlin and JavaScript. No public
  declaration of the generated bindings (`ColophonKit`, `com.luff.colophon`) was removed or
  changed; 0.6 only adds to them.
- **Polling.** `GET {base}/changes` keeps its cursor and its long poll, `GET {base}/pending` and
  every other 0.5 request behave as before, and `GET {base}` publishes no new field.
- **The exchange.** A host's handling of the engine's steps is unchanged. Batch reads arrive as
  the same `NeedCall` step with purpose `colophon.home.read`
  ([colophon-0.6-sync-stream.md](colophon-0.6-sync-stream.md) §1).
- **Plain relay slots.** A 0.3 token slot behaves as before, and a relay with only such slots
  still runs on Node.

## 2. A host app

### 2.1 What you must change

Nothing in source for an app that uses the sessions as documented. Four things can still reach
you.

**Readiness is stricter.** A member that is missing, revoked, provisional or expired is now
`denied` before any namespace is asked about. In 0.5.7 the sessions judged readiness only by
asking for each library namespace, so a service or identity-only member (a grant that names no
namespace), or one whose grant shares no namespace with `libraryNamespaces`, could be reported
`ready` after its grant ended. A denial reason the SDK does not know is now `denied`. Expiry is inclusive: a member is expired only
once the time is past `expires`.

If your app opens a session for an identity-only or service member, handle `denied` where it
handled `ready`. See "A namespace this member was never granted" in [session.md](session.md) and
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

The script also writes a `colophon-<version>.aar` copy beside it.

**Swift: `ColophonListeningKit` now builds `ColophonHosts`.** The listening kit carries the
`now-playing` cell, so it depends on `ColophonHosts`, which links the system `sqlite3`. An app
that already uses `ColophonListeningKit` changes nothing in its manifest; its build gains that
target and that linked library.

`Package.swift`, before:

```swift
.target(name: "ColophonListeningKit", dependencies: ["ColophonSession"], path: "swift/Sources/ColophonListeningKit"),
```

After:

```swift
.target(name: "ColophonListeningKit", dependencies: ["ColophonSession", "ColophonHosts", "ColophonKit"], path: "swift/Sources/ColophonListeningKit"),
```

**Rust: `HOME_PURPOSES` has four entries.** Code that uses `colophon-core` directly and names the
array's type or length changes with it.

Before:

```rust
pub const HOME_PURPOSES: [&str; 3] = [HISTORY_READ, HOME_READ, HOME_WRITE];
```

After:

```rust
pub const HOME_PURPOSES: [&str; 4] = [HISTORY_READ, HOME_READ, HOME_WRITE, HOME_STREAM];
```

TODO(verify): no other public item of `colophon-core`, `colophon-ffi` or `colophon-wasm` changed
its signature. The check behind this section compared declarations that were removed or rewritten
on one line between `v0.5.7` and `main`; it did not run a semver tool, and a signature spread over
several lines could have escaped it.

The minimum platform versions are unchanged: the Swift tools version and platforms in
`Package.swift`, the Android library's `minSdk`, and `engines` in `js/package.json`
(`node >= 24`) are as in 0.5.7.

TODO(verify): the Bun version the JavaScript hosts and the relay need. The hosts' tests ran
under Bun 1.4; no minimum is declared.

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

- A 0.5 device and a 0.6 device of one account sync with each other as two 0.5 devices do.
- A 0.5 device takes no part in a session. It neither sees the holder nor pauses when another
  device takes the role, so during a rollout a 0.6 device can start playing while a 0.5 device
  still plays.

TODO(verify): how a host should present a cell while some of the account's devices are still on
0.5. The drafts define no signal for "this member cannot join sessions".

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
3. **Run it on Bun.** A relay with home slots refuses to start on another runtime, because the
   stream uses Bun's built-in WebSocket server. The image runs Bun. If you ran `relay/server.js`
   under Node with a home slot, switch to `bun relay/server.js`.
4. **Deploy by version or commit**, not `:main` or `:latest`, so a restart never changes what
   runs. An image is published only after CI passed on its commit.
5. **Check `/healthz`** and, if you use it, `/metrics`.

TODO(verify): a 0.5.7 data directory opens unchanged under a 0.6 home, and what happens when a
0.6 home is rolled back to 0.5.7 over the same directory. 0.6 adds files to a slot (`routes.json`,
`notices.jsonl`), and no test of an upgrade or a downgrade across the two versions was found.

TODO(verify): the image name and registry visibility for 0.6.0. The workflow publishes to
`ghcr.io/<owner>/colophon-home`; whether the package is public was not checked.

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

TODO(verify): tested configurations for specific proxies and platforms (Caddy, nginx, Traefik,
tunnels, a platform's edge). The self-hosting guide covers TLS termination and the client address
header but has no section on the stream, and no run of the stream behind a proxy was found. The
advice above follows from the stream's own limits, not from a proxy test.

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
  orchestrator that restarts unhealthy containers will restart it. The image's health check runs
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
