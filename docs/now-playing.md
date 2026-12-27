# The `now-playing` cell for players (Swift and JavaScript)

**Status:** Colophon 0.6, built on the Swift hosts of [hosts-06.md](hosts-06.md) §6. The cell is
`listening.podcasts/now-playing`, defined in [sessions §S12](../spec/colophon-0.6-sessions.md#s12-cell-listeningpodcastsnow-playing).

The cell's logic is written once, in the Rust core, as a sans-IO machine (`NowPlayingCore`); each kit is an
adapter over it. The contract between them is [now-playing-core.md](now-playing-core.md).

A podcast player calls this layer to say "this device is playing episode E at position P", and gets, on
another device, "continue from exactly there" while the first device is told to pause. In Swift it lives in
`ColophonListeningKit` as `NowPlayingSession`, a main-actor adapter over the core's `NowPlayingCore` and a
`SessionCellHost`:

- It delivers every input the contract lists: the endpoint's view after each step (the cell host's
  `CellHostEvent.stepped`, which it turns on with `CellHostOptions.reportsSteps`), each event (this member's own
  messages included), the cell host's failure, the stream's status, every command's result, the player's readings,
  provider and policy changes, its timer, and the app's calls.
- It carries out the core's effects strictly in order and finishes each before the next: a `Cell` command is awaited
  on the cell host and its result goes to the core next, ahead of anything queued (the host's reports of that
  command's own step, such as the `message` event confirming a publish, follow it); a `ReadPosition` waits for the
  app's provider until the core's deadline at most, and a provider that has not answered by then is let go.
  Everything else (the app's calls, the host's reports, the timer) waits its turn in one queue, so no call into the
  core overlaps another or crosses an awaited effect, and the binding's `nowPlaying:busy` refusal cannot occur.
- One counter under one lock covers everything admitted and not yet consumed: what the cell host, the stream and the
  timer report from other threads, the session's queue, and the answers to awaited effects. Admission increments it,
  consumption decrements it, and moving a report into the queue does not change it; at 1,024 an input is refused,
  `overloaded` is emitted, and the session closes as `close()` does. Each host report is tagged with the host's generation; once that host is dropped (a
  command timed out, a retry), its reports never reach the core.
- A cell command is awaited at most `commandTimeoutMs` (30 s). Then the cell host is aborted
  (`SessionCellHost.abort()`): it closes the host's `SendFence`, whose lock the carrier holds while it hands a frame
  to its transport (for `HomeStreamHost`, the call to the socket), so once `abort()` returns no frame of that host
  is handed on and the timed-out command's frames cannot go out late, and the core is told the command timed out, then that the cell failed
  (`commandTimeout`). What cannot be recalled is a frame the carrier had already taken (for the home stream, handed
  to the socket). Each such frame is valid under the session rules and its effect on the others is bounded, because
  this device has already failed closed and told its player to pause:
  - `publish`: the others may show that anchor until the next holder's frames; it changes no claim.
  - `pass`: the asker becomes holder from exactly that stopped anchor, which is what it asked for.
  - `take`: the others accept this device as holder; it sends nothing more, so it lapses to them after
    `holderTimeoutMs` and one of them takes.
  - `ask`: the holder may pause and pass to this device, which no longer answers; the pass lapses the same way, and
    the user can press Play on the former holder again.
  - `decline`: the asker is declined and may ask again.
  - `leave` (`bye`): releases the role, which this device meant to do.
- `close()` does not wait for an awaited command or reading: it closes the cell host, ends the wait at once, closes the
  core, answers every waiting caller, and ignores whatever completes late. After `close()` or the core's `CloseCell`,
  the rest of the step's effects are still carried out (the core reports its final state and availability after
  closing), but no command or reading is started and nothing more reaches the core. The timer is armed for the latest
  deadline the core gave.

It decides nothing about the role: the anchor's codec and translation, the pass, how a request ends, presence and
republishing are the core's.

## 1. Setting it up

```swift
import ColophonHosts
import ColophonListeningKit

let stream = try await HomeStreamHost(account: try ColophonHostAccount(session: session), home: home.id, transport: transport)
stream.start()
let player = await NowPlayingSession.open(
    session: session, stream: stream,
    claimsDatabase: containerURL.appendingPathComponent("colophon-claims.sqlite"),
    options: NowPlayingOptions(label: "Kitchen iPad", restoredAnchor: savedAnchor))
player.onEvent = { event in /* §5 */ }
```

- **The claim store is durable.** `open` takes the path of a SQLite database and keeps the cell's claim there in a
  `SQLiteClaimStore` named `listening.podcasts/now-playing` ([hosts-06.md](hosts-06.md) §6a): one file may hold
  several cells' claims and nothing else, and on iOS it gets the protection class a device playing with its screen
  locked needs. There is no in-memory option in the public API; a claim that does not survive a restart would let
  a restarted device act as holder of a claim it no longer knows.
- **`open` never throws.** If the store cannot be opened, the delegation cannot be signed or the join is refused,
  `state.availability` says why and local playback goes on; `retry()` tries again.
- **Events set late are not lost.** Events that happen before `onEvent` is set (a restarted holder that yields at
  once, for example) are kept and delivered, in order, when it is set.
- **Keep the last anchor.** §S12 says a device SHOULD keep its last anchor. Save `player.keptAnchor` (the core's
  canonical bytes) when the state changes, and pass them back as `NowPlayingOptions(restoredAnchor:)`. Bytes that are
  not a canonical anchor make the session unavailable (`couldNotJoin`); they are never silently dropped. A device
  that restarts holding the cell retakes it with that anchor.
- **`state` is eventual.** It changes when the core's step that changed it has been carried out, after the call that
  caused it returns. The player is the immediate truth of what plays here.

**Only saying what plays.** An app that wants its playback heard, and doesn't hand playback over, makes one
`NowPlayingPublisher(library:label:folder:)` and calls `update(_:)` when its player changes. It joins the cell at the
first play over the stream the `Library` already keeps, takes the role when it is free, keeps
it while it plays and lets it go when paused, and never touches the player. `colophon follow` hears it.

It says nothing until the person turns on **Let Agents Follow Along** (`LibraryFlow.followAlong`, off by default, one
switch for every app of the device's keychain group). An app whose person reads or writes rather than listens says what
is open the same way, with `OpenItemPublisher` in ColophonHosts: `show(_:on:)` when a screen shows or changes an
article, a book or a note, `close(_:)` when it goes ([§S13](../spec/colophon-0.6-sessions.md#s13-cell-namespaceopen)).

When the person turns it off while something plays, it says that it stopped here and gives the role up, so nobody takes the
last "playing" for live.

**Handing over and being followed.** Both use this one cell. Handing over needs the role: a claim that is kept, a player that
stops when asked, and an answer to every ask. It goes on whatever the switch says. Being followed needs none of that, only that
an agent may be told, which is the person's to say for each device. So an app that hands playback over makes no
`NowPlayingPublisher`. Beside its `NowPlayingSession` it makes one publisher that says the device may be followed:

```swift
let followed = OpenItemPublisher(library: library, part: "listening.podcasts", label: deviceName)
followed.staysHere = true    // while the player holds an episode; false once it holds none
```

It keeps to the switch by itself, and it is said in the podcasts' `open` cell ([§S13](../spec/colophon-0.6-sessions.md#s13-cell-namespaceopen)).
`colophon follow` tells an agent what plays only while the device that plays is there. When playback goes to a device where the
switch is off, the agent hears that it stopped being told, not where it went on. `NowPlayingPublisher` says the same by itself.

This keeps `colophon follow` to the switch, not every program. `Library.onHomeStream` is not behind it, and a
`NowPlayingSession` over it is heard by every member that may read `listening.podcasts`, agents included. Only removing an
agent's key keeps another program that holds it from listening.

## 2. The anchor and presence

The anchor is the cell's snapshot and the payload of each ordered message. Its bytes are the canonical JSON
([0.5 §2.1](../spec/colophon-0.5.md#21-canonical-json)) of exactly six fields:

```json
{"at":98765432,"episode":"ep-1","playing":true,"positionMs":1234567,"ratePermille":1250,"show":"show-1"}
```

| Field | Value |
| --- | --- |
| `at` | The publisher's monotonic clock (§S7), in ms, when `positionMs` was true. |
| `episode`, `show` | Listening IDs: 1–1,024 UTF-8 bytes, not only white space, no control character. |
| `playing` | Whether audio was playing at `at`. |
| `positionMs` | The position, in ms, at `at`. |
| `ratePermille` | The rate in thousandths: 1,000 is normal speed, 1,250 is 1.25×, 0 does not move. |

All fields are required; integers are integer tokens (no fraction, no exponent) from 0 to 2^53 − 1. White space
is the Unicode `White_Space` set and a control character is `Cc` (U+0000–U+001F, U+007F–U+009F), spelled out in
the code so every language applies the same sets. An anchor is at most 8,192 bytes (`maxPayload`).

Presence is `{"label":…,"playing":…}`, canonical, with `label` under the same text rule. Each device sends it on
join, when its playing state changes, when it first hears a member, and every third of `presenceTimeoutMs`, so it
does not expire.

**Reading is strict.** The core's reader (`NowPlayingAnchor(decoding:)` in Swift; `nowPlayingDecodePresence` in the
binding) accepts only the canonical bytes. Anything else is one `NowPlayingCodingError`, the first of these checks that fails: `tooLarge` (refused
before parsing), `syntax` (not one JSON value in valid UTF-8, a lone surrogate escape, nesting beyond 64, anything
after the value), `duplicateField` (at any depth), `notObject`, `unknownField`, `missingField`, `wrongType`,
`outOfRange`, `badText`, `notCanonical`. Within a check, fields go in canonical order.

## 3. Translation

The holder publishes on its own clock; every other device translates. The core computes §S12's projection in
integers (the binding exposes it as `nowPlayingProjection` for display), so that every language gets the same
millisecond:

- `ageMs = now + offset − at`, exact, clamped to ±(2^53 − 1) (the offset is first clamped to the same range);
- a paused anchor gives `positionMs`, with `elapsedMs` 0 and `errorBoundMs` 0;
- a playing anchor gives `positionMs + floor(ratePermille × elapsedMs / 1000)`, saturating at 2^53 − 1, where
  `elapsedMs = clamp(ageMs, 0, maximumProjectionMs)` and `capped = ageMs > maximumProjectionMs`.

The rate is the integer `ratePermille`; the product is formed exactly (it can exceed 2^53, so JavaScript needs
`BigInt` and Kotlin `Math.multiplyHigh` or `BigInteger`) and rounded down. Two departures from the bare formula are
deliberate: an elapsed time below zero (the offset's error exceeding the anchor's true age, or a clock reset by a
reboot) counts as zero, since playback is never behind its anchor; and a playing anchor is projected at most
`maximumProjectionMs`, by default the 60 s a playing holder may go between anchors plus `holderTimeoutMs`
(75,000 ms with the default policy). A playing anchor older than that cannot belong to a holder that is still
playing and reachable; `capped` tells the app, which may prefer the anchor's own position.

**The error bound.** §S7 bounds the offset by `ceil(rtt / 2)` of the sample it came from. The kit reports
`errorBoundMs = ceil(ratePermille × (offsetError + ceil(2 × sampleAge / 1999)) / 1000)`: that bound, plus the
drift since the sample of two clocks each within 500 ppm of real time (§S0), measured on one of them (at most
2/1999 of the elapsed time, about 1,000.5 ppm), scaled by the rate. When the projection is capped the bound covers
the offset only. It is how far
the result can be from the publisher's own projection at the same instant. The inputs are exposed: a
`NowPlayingStart` carries the anchor as received, its publisher and the whole `NowPlayingProjection` (`ageMs`,
`elapsedMs`, `capped`, `errorBoundMs`). When no offset to the publisher was ever measured, `projection` is nil and
`positionMs` is the anchor's own: the kit never guesses a clock. It measures the offset (`ping`) when another
member starts holding, when it first hears that holder's anchor, and every `pingMs` (30 s) while it follows.

A pass needs none of this: the passed anchor is paused, so the new holder starts from its position exactly.

### 3.1 The vector file

`conformance/0.6-sessions/now-playing-anchor.json` holds §2 and §3 as cases for every kit to replay. It is written
by `scripts/generate-now-playing-vectors.py`, an implementation independent of the Swift kit, in Python with exact
integers (`--check` verifies the file is current).

- `encode`: an anchor's fields and its canonical text; `presence`: the same for `{"label","playing"}`.
- `decode`: an input (`text`, or `base64` for bytes that are not UTF-8), its `kind` (`anchor` or `presence`) and its
  verdict: `valid` with the value, or the `error`, the first failing check in `rules.errorOrder`.
- `translate`: an anchor, `nowMs`, `offsetMs`, `offsetErrorMs`, `sampleAgeMs` and `maximumProjectionMs`, and the exact
  `ageMs`, `elapsedMs`, `capped`, `positionMs` and `errorBoundMs`. Every number in the file is within ±(2^53 − 1),
  but some intermediate products are not: compute them exactly.

## 4. The API

| Call | What it does |
| --- | --- |
| `NowPlayingSession.open(session:stream:claimsDatabase:options:)` | Joins the cell (also `open(account:…)`). |
| `state` (`NowPlayingState`, observable) | `availability`; `holder` (member ID, its presence label, whether it is this device); `isHolder`; `gated`; `holderLapsed`; `lastAnchor` (the holder's); `localAnchor` (this device's); `requesting`; `writesPassiveProgress`. |
| `update(episode:show:positionMs:ratePermille:playing:)` | Reports this device's playback on play, pause, seek, rate change and episode change, and after a stall. Stamped with this device's clock. The holder publishes it at once, and re-publishes while playing every `republishMs` (30 s; §S12 requires at most 60 s). Any other device only keeps it. Never blocked. |
| `requestPlayback() async -> NowPlayingRequestOutcome` | The user pressed Play here. `play(start)`, `playLocally(reason, start)`, `declined(by:)` or `cancelled`. Cancelling the calling task answers `cancelled` for that caller; after `requestTimeoutMs` it answers `playLocally(.noAnswer, …)`. |
| `cancelRequest()` | Stops waiting for the holder: every waiting caller gets `cancelled` (§4.1). |
| `positionProvider` | Reads the player at a handover (§4.2); `state.lastStop` says whether its reading was used. |
| `onEvent` | `pause(reason)`, `passFailed(to:reason:)`, `otherState(anchor, from:)`, `availabilityChanged`, `overloaded(queued:)`. |
| `keptAnchor` | This device's anchor as canonical bytes, to pass back as `restoredAnchor` after a restart. |
| `handoffPolicy` | `automatic` (default) or `never`; it may be changed at any time. Both answer an ask at once. |
| `resumed()` | The app came back from a suspension or sleep, or unlocked its session: offsets are measured again before a start is projected. Call it with `HomeStreamHost.retryNow()` on entering the foreground and after `ColophonSession.unlock()`. While the session is locked the cell host is suspended (docs/hosts-06.md §6b); nothing needs to be called at lock. |
| `leave()`, `close()`, `retry()` | Release the role and leave; stop as a process that ends would; open again after a failure. Both `leave()` and `close()` first, synchronously and once, tell a holder to pause (`pause(.ended)`), abandon a pass under way, clear the role and answer every waiting request (`playLocally(.closed, …)`). |

### 4.1 What `requestPlayback()` does

- **Already cancelled:** a request whose task (or, in JavaScript, whose abort signal) is already cancelled answers
  `cancelled` at once and puts nothing on the wire: no `ask`, no `take`.
- **While this device is passing:** from the moment a pass begins (the `pause` is delivered) until it settles, a
  request on this device waits, even if handoff becomes unavailable meanwhile, and it never asks itself. It then
  goes on by how the pass settled:
  - the role moved (the pass took effect, or the asker took meanwhile): as a device that does not hold the role,
    asking the new holder;
  - the core refused the pass (`passFailed`): this device still holds the role, so the request answers as for a
    holder, `play` from this device's own (stopped) position, with no ask;
  - the pass was abandoned because the cell ended (closed, left or failed) or the request's task was cancelled:
    `playLocally` with the reason (`closed`, `cellFailed`), or `cancelled`.

  A device that is closing or leaving answers `playLocally(closed)` at once.
- **Too many waiting:** a request beyond the 16 already waiting answers `playLocally(tooManyRequests)` at once.

- **Handoff unavailable** (the stream is not live, the cell failed or could not be joined, the member is not
  entitled or may only read): `playLocally` at once, with the best start this device knows. The cell is not
  touched.
- **This device holds the role** (gated after a restart included: it acts locally, §S0 rule 1): `play` from its
  own anchor.
- **Nobody holds the cell:** `take`, with the last anchor known re-stamped on this device's clock.
- **Another device holds it:** `ask`, then `take` with the re-stamped anchor, which only gives the pending want
  its state: the core takes only when §S5 allows (the holder had lapsed to this device, or it asked and heard no
  holder frame for `askTimeoutMs`). A holder that is live and answering is never displaced: between two live
  devices handoff is ask and pass. A pass that arrives wins; a decline answers `declined`.

**Bounded.** A request never waits forever. Each caller can cancel its own task (it gets `cancelled`; other callers
keep waiting). After `requestTimeoutMs` every waiting caller gets `playLocally(.noAnswer, …)`. The default is the
cell policy's `holderTimeoutMs` + 2 × `askTimeoutMs` (18 s with the default policy): by then the core has done
everything it does on its own (taken after the ask timed out with no holder frame, or after the holder lapsed, which
takes at most `holderTimeoutMs`, with a resent ask in between), so what remains is a holder that is reachable but
whose app does not answer (a defect, or an app that stopped processing events). A cell that fails while a request
waits answers `playLocally(.cellFailed(…), …)`.

**Two devices playing, the accepted fail-safe.** Local playback is never blocked, so a request that ends in
`playLocally` (the deadline, the stream going down, the cell failing) can leave two devices playing: this one locally,
and a holder that is still playing but did not answer, or that this device cannot reach. This is the stated cost of
§S0 rule 1, not an error. It resolves through the role: this device's ask stays pending in its core, so if the
holder later passes, or lapses to this device (§S5 lets it take), this device becomes holder and publishes its own
playback as it is (not the state it received), and the former holder yields and gets its `pause` event. While the
holder stays reachable and answers nothing, it stays holder and this device keeps playing locally; it is never shown
as holder, and it does not write passive progress (it is not holder, and handoff is available).

When this device becomes holder this way, the kit publishes `playing: true` at the start position before it returns
`play(start)`; the app starts its engine there and calls `update` if the engine ends up elsewhere. If the stream
goes down while waiting, the request answers `playLocally(.streamDown, …)` at once.

An ask cannot be withdrawn: after `cancelRequest()`, a pass that still arrives makes this device holder without a
request. Only the app starts playback, so the kit publishes the state it received, paused at its position (the
passed stopped anchor, exactly), whatever this device was playing locally meanwhile; the app may then call
`requestPlayback()` to play it. Two cases publish this device's own anchor as it is instead: a request that ended in
`playLocally` (above), and a restarted holder that retakes with its own kept anchor.

### 4.2 The holder's side

When another device asks:

- `automatic`: at once, in this order: the role ends here and the kit delivers `pause(.passed(to:))`, so the app
  stops its player; then it reads the player through `positionProvider`; then it publishes that stopped anchor
  (`playing: false`) and passes it as the snapshot. The app has paused before any frame that hands over the role
  leaves the device (§S12: a device that passes MUST pause before sending `pass`), and the position is the player's
  own, read after it stopped, not a projection of the last `update`.
- `never`: every ask is declined at once.

A policy that asks the person on the playing device is not in 0.6. It needs the holder to hold an ask open while
someone decides, and the protocol does not yet express that: an asker that hears no holder frame for `askTimeoutMs`
takes (§S5), a holder sends one only every `beatMs`, and nothing says when an unanswered ask ends. Filling the gap
with application frames would make the cell's state carry liveness; it waits for the core to support a pending ask.

If the core refuses a pass that began (`passFailed`), this device still holds the role, paused at the position it
was going to pass.

**Reading the player.** `positionProvider` (in `NowPlayingOptions`, or set on the session) is a main-actor closure
returning a `NowPlayingPlayback` (episode, show, position, rate, playing) from the audio engine, or nil when nothing
is loaded. The kit calls it only when the exact position matters: after the pause that begins a pass, and when a
holder leaves (`leave()` reads it after the pause and publishes the stopped anchor before the release). `update`
stays the way ordinary changes are published. The call is bounded by `positionTimeoutMs` (default a quarter of
`askTimeoutMs`, at most 250 ms, so the pass still reaches the asker before it may take). If there is no provider, it
does not answer in time, it answers nil, or its reading breaks the anchor's rules, the kit uses the last `update`
projected to the moment of the pause, and says which in `state.lastStop` (`.player`, or `.lastUpdate(reason)`). With
rate boosts such as silence skipping, or after a stall, that projection can differ from the player, which is why a
provider is worth setting. `close()` runs synchronously, as a process that ends would, and uses the last `update`.

## 5. What the audio engine does on each event

| Event or outcome | The app |
| --- | --- |
| `requestPlayback()` → `play(start)` | Start (or resume) at `start.positionMs` (nil: play what the user chose). Call `update` when the engine is playing. |
| `requestPlayback()` → `playLocally(reason, start)` | Play here anyway, from `start` if given; show that handoff is unavailable (`reason`). |
| `requestPlayback()` → `declined(by:)` | Do not play; say that `by.label` kept playing. |
| `pause(.passed(to:))` | Pause now, synchronously, inside the handler. Another device continues from the exact stopped position. |
| `pause(.displaced(by:))` | Pause now. Another device took over (after this one lapsed to it, or a greater claim won). |
| `pause(.superseded)`, `pause(.failed)` | Pause now. Another instance of the app holds the cell's store, or the cell failed (its store, a rebuild, or `engine`: its engine refused every input while the session had it open); `state.availability` says which, and `retry()` reopens a failed cell. Local playback is not blocked: the user may press Play again (`playLocally`). |
| `otherState(anchor, from:)` | Optional: offer "resume where `from.label` stopped" (a displaced holder's last anchor, or a pass that came after this device took; §S5, G11). |
| `availabilityChanged` | Update the UI. Never stop audio because of it. |

`pause` is delivered exactly once each time this device stops holding the role, whatever the cause, and the kit
never reports this device as the holder after it. While the stream is down a holder keeps the role and keeps
playing locally (§S0 rule 1); it is told to pause only if, once the stream returns, another device holds a greater
claim. Write passive `episode.position` progress only while `state.writesPassiveProgress`. The holder and a writer
that cannot reach the others can record progress. A read-only member or one without access can still play locally.
A stream outage does not give either member permission to save progress.

## 6. Background and life cycle

What [hosts-06.md](hosts-06.md) §6b established applies unchanged:

- A device that is playing has the `audio` background mode and an active audio session, so it is not suspended:
  its socket, ticks and beats go on, and it receives an ask and passes from the background. Pass or release the
  role before stopping the audio session.
- When playback stops the app may be suspended. Its role lapses to the others after `holderTimeoutMs`; on resume
  the host reconnects through its own steps, and a holder that was out of contact is gated, then retakes or yields
  (and is told to pause).
- Call `HomeStreamHost.retryNow()` on entering the foreground and on a network change, so the stream reconnects at
  once.
- Anchors use `CLOCK_MONOTONIC`, which keeps counting while the device sleeps; after a reboot a stored anchor's `at`
  can be ahead of the clock, which the translation treats as age zero.

## 7. Where the rules come from

Sessions §S12 (revision 18) is normative for everything in §2 and §3 and for the publishing rules this kit follows:
the closed, required fields and their ranges, the text rule, canonical bytes (and refusing any others, in the order
of §2), no negative rate, the clamps, the cap and saturation, the drift bound, no projection without a measured
offset, whose clock an anchor is on after a pass or a take, re-stamping, the final stopped publish before a pass,
what a holder that did not ask does, and the presence and republish cadence. Revision 17's example was not
canonical; revision 18 corrects it. What remains this kit's own choice: the default `limit` may be changed
(`maximumProjectionMs`), the request deadline (§4.1), and `republishMs` (30 s) and `pingMs` (30 s) within the
spec's bounds. The housekeeping timer is armed for the earliest of the presence, republish and ping deadlines, so a
large `presenceTimeoutMs` cannot delay a republish.

## 8. What was run

`scripts/test-swift-hosts.sh` runs these with the hosts' suites (macOS, a macOS slice of this tree's Rust core and
home module). The cell's rules are tested in the core (`docs/now-playing-core.md` §10); the Swift suites test the
adapter and the shipped library.

- `NowPlayingAnchorTests`: every case of `conformance/0.6-sessions/now-playing-anchor.json` (8 encodings,
  2 presence encodings, 80 decode verdicts with the 15 two-fault cases, 36 translations) through the binding's
  `nowPlayingDecodeAnchor`, `nowPlayingDecodePresence` and `nowPlayingProjection`, and the kit's
  `NowPlayingAnchor(decoding:)` over them: the shipped library agrees with the shared file.
- `NowPlayingSessionTests`: the adapter over the real core and real endpoints of two members, an in-memory carrier
  and a manual clock (the fast policy). Effects carried out in order (the pause before the pass leaves the device; a
  request answered `play` only after its `publish` has completed, with every send held until the test lets it go);
  the player read through the provider after the pause, a slow, empty, never-returning and re-entrant provider; per
  caller bookkeeping (a task cancelled before it starts sends nothing; a cancelled caller alone gets `cancelled`;
  close answers the rest); nothing reaching the core after `close()`, including an `update` made from the pause
  handler; and, as integration through the adapter, the journeys the core also tests: ask and pass from the exact
  position, never, lapse and take projected and capped, restarted holders, both devices pressing Play, seeks racing
  the ask, refused passes, close and leave, the stream down, failed and superseded cells, a cell that cannot be
  joined, read-only and not entitled members.
- `NowPlayingEndToEndTests`: two members over a real home (`relay/server.js` on Bun with the home module) and real
  `URLSessionWebSocketTask`s, SQLite claim stores and the system clock. A plays at 1.25×; B's user presses Play; A
  is told to pause, its simulated player is read, and B starts from exactly that reading, then plays on while A
  follows. Measured on one Mac: B's request to A's pause event 1.7–2.0 ms, to B's start 10.5–12.8 ms; position error
  against A's stopped reading 0 ms.
- `CarrierTimeoutTests`: a cell host whose carrier never returns from a send (counted unsent; `leave()` still ends
  the host), from a detach (`close()` still ends it) or from an attach (the open fails with `timeout`).
- `swift/HostsClient` compiles a player's setup from the public API only, and `scripts/check-swift-hosts-api.py`
  checks that no symbol `ColophonListeningKit` declares is SPI or names or relates to the engine, an endpoint, the
  stream client, an account view, the host access or the cell host, and that its now-playing surface is exactly the
  pinned one (`swift/Tests/ColophonHostsTests/ColophonListeningKit-NowPlaying.public-api`).

## 9. Not verified

iOS, iPadOS or visionOS (only macOS was run), a device in the background or with its screen locked, real audio
(the tests report positions; no engine played anything), a real network between devices (both devices ran in one
process on loopback, sharing one clock), clocks that actually drift, three or more devices, and the Kotlin kit, which has the vector file but no
implementation yet. The JavaScript kit is §10.

## 10. JavaScript

The JavaScript kit is `@colophon/core/listening` (`js/src/listening`). Its `NowPlayingSession` is an adapter over the
core's now-playing machine, `NowPlayingCore` in the wasm module ([now-playing-core.md](now-playing-core.md)): every
rule of this document (when to publish, what a holder does with an ask, the pass and leave sequences, how a request
ends, the restart rules, translation, presence and offset measurement) is the machine's, the same code every platform
runs. The adapter decides nothing. It owns what a page must: the `SessionCellHost` and `HomeStreamHost` of
[hosts-06.md](hosts-06.md), one timer, the position provider, per-caller cancellation, and the page life cycle.

**The adapter loop.** Every call into the machine goes through one serial pump, one at a time and never inside
another, and each step's effects are **finished** in order before the next input reaches the machine.

- *Inputs.* The cell host, opened with `reportSteps`, reports each endpoint step's view (`step`), then that step's
  events (`session`, with the event's JSON exactly as the core gave it, this member's own messages included); the
  adapter delivers them as `cell_view` and `cell_event`, in that order. The open's own join is reported as `joined`
  (with the view, the stored claim the endpoint was made from and its state) and delivered as `opened`; nothing
  earlier is delivered. The host's failures go in as `cell_failed`, the stream's status as `stream`, and the app's
  calls (provider and policy changes included), the provider's answers, the timer, `checkNow` and `resumed` as the
  inputs of the same names. The events' JSON carries application state (payloads, snapshots): it is passed on, never
  logged.
- *Effects, finished in order.* `Cell`: the command JSON goes to the cell host and is awaited; how it ended is the
  machine's next input (`command_result`, for every command, success included), ahead of anything queued meanwhile.
  `ReadPosition`: the provider is called and awaited until the effect's `deadline_ms`; its reading, `undefined` or a
  failure is the next input; a provider that has not answered by then is let go (a later answer is ignored, and the
  machine counts a timeout at its next `tick`). `PausePlayer`: the `pause` event, synchronously. `Resolved` and
  `RequestRefused`: that caller is answered. `PassFailed`, `OtherState`, `AvailabilityChanged`: events.
  `StateChanged`: `state` is read from `state_json()` and subscribers are told. `CloseCell`: the timer is cancelled,
  queued inputs are dropped (what their callers await is settled: a request answers `playLocally` with reason
  `closed`), and the cell host is closed (after `leave()`, once its last write completes, so the release's `bye` goes
  out). Every effect of a step is carried out, those after `CloseCell` included.
  So a request answered `play` after the start was published is answered only once that publish has finished, and a
  pass is never issued ahead of the publish and the event that confirms it, which arrive as inputs in their turn.
- *Bounds.* A command is awaited at most for the cell host's own bound (`commandTimeoutMs`: its write attempts and
  their deadlines, after which the host refuses every held command anyway; 30 s for a host that gives none). A
  command still unsettled then is failed: the host is closed so it cannot run the command late, and the machine is
  told `command_result` (`timeout`), then `cell_failed` (`commandTimeout`). At most `MAX_QUEUED_INPUTS` (1,024) inputs
  wait behind an effect; one more is an `overloaded` event and the session closes as `close()` does, rather than
  growing without bound or dropping inputs silently.
- *One exception.* `close()` while an effect is being awaited does not wait for it: the page is ending. The cell host
  closes first (the awaited command ends as `closed`), and the machine's `close` runs at once; the machine accepts
  nothing after.
- *Timer.* One, armed after every step for its `next_deadline`. Any frame the cell host sends or receives while that
  deadline has passed also runs `tick` (a hidden page's timers are throttled, its socket is not).
- An app call made from inside an event listener (`update` from a `pause` handler, say) runs after the step being
  carried out. The first input when the pump is idle runs synchronously, so `update` can throw a refusal and `close`
  delivers its `pause` inside the call; `state` follows once the step's effects have finished.

### 10.1 Setting it up

```js
import { accountOf, HomeStreamHost, privateClaimStore, transportOf } from '@colophon/core/hosts';
import { IndexedDBPrivateStore } from '@colophon/core/session';
import { attachNowPlayingLifecycle, NowPlayingSession } from '@colophon/core/listening';

await init(); // the wasm module (`@colophon/core/session`), once per page

const stream = new HomeStreamHost({ account: accountOf(session), home: home.id, transport: transportOf(session, home.id) });
stream.start();
const player = await NowPlayingSession.open({
  account: accountOf(session),
  stream,
  // The same database and record name in every tab of the app.
  store: privateClaimStore(new IndexedDBPrivateStore('my-player-claims'), NowPlayingSession.storeName),
  options: { label: 'Firefox on the laptop', restoredAnchor: saved }, // bytes from keptAnchor(), or undefined
});
player.on(event => { /* §10.4 */ });
player.subscribe(state => { /* render */ });
attachNowPlayingLifecycle(player, stream);
```

- **The claim store is durable.** In a browser it is `privateClaimStore` over `IndexedDBPrivateStore`, whose
  `update` is one `readwrite` transaction: a compare-and-set against every connection of the origin, in this tab or
  another. `MemoryClaimStore` is for tests; a claim that does not survive a reload lets a reloaded page act as holder
  of a claim it no longer knows.
- **`open` rejects only for a label or kept anchor the core refuses** (`NowPlayingCodingError`). If the cell cannot be
  joined, `state.availability` says why and local playback goes on; `retry()` tries again when the machine allows it.
  A member without a `records` entry for `listening.podcasts` is `notEntitled`.
- **Events are kept until there is a listener.** Events that happen before the first `on` listener is added (a
  reloaded holder that yields at once, say) are delivered to it, in order, when it is added.
- **Keep the last anchor.** Save `player.keptAnchor()` (the canonical bytes the machine made) when `state` changes, in
  the page's own storage, and pass it back as `restoredAnchor`.

### 10.2 Positions, times and the anchor in JavaScript

Every value §S12 defines lies within 0 … 2^53 − 1, so positions, rates and clock readings are `number`, always safe
integers: an anchor's fields, `NowPlayingStart.positionMs`, every field of a projection, and `update`'s arguments. The
machine's own values are `u64` and cross the wasm boundary as `bigint`; the adapter converts them, and refuses a
number that is not a non-negative safe integer as `outOfRange`, before the machine sees it.

- An anchor (`state.lastAnchor`, `state.localAnchor`, `start.anchor`) is plain data: `{at, episode, playing,
  positionMs, ratePermille, show}`. Applications never build one: the machine makes them from `update` and from the
  player's readings.
- For display: `decodeNowPlayingAnchor(bytes)` and `decodeNowPlayingPresence(bytes)` (strict; throw
  `NowPlayingCodingError` whose `code` is the first failing check of §2) and `nowPlayingProjection(bytes, nowMs,
  {offsetMs, errorMs, sampleAgeMs}, maximumProjectionMs)`, whose inputs are signed 64-bit (`number` or `bigint`), all
  the core's; `sameAnchor(a, b)`; `defaultMaximumProjectionMs(holderTimeoutMs)`.
- The clock is `performance.now()`, floored: monotonic for the life of the page, starting near zero at each load.

### 10.3 The API

| Call | What it does |
| --- | --- |
| `NowPlayingSession.open({account, stream, store, options, clock?})` | Joins the cell. `openWith({member, options, make, …})` takes any carrier, store and clock (tests, custom carriers). |
| `state`, `subscribe(listener)` | A frozen `NowPlayingState`: `availability` (`{kind: 'available'}` or `{kind: 'unavailable', reason}`), `holder` (`id`, `label`, `isThisDevice`), `isHolder`, `gated`, `holderLapsed`, `lastAnchor`, `localAnchor`, `requesting`, `lastStop`, `writesPassiveProgress`. |
| `update({episode, show, positionMs, ratePermille?, playing})` | As in Swift (§4): stamped with this page's clock; the holder publishes at once and re-publishes every `republishMs` while playing. Throws `NowPlayingCodingError` for a value the core refuses (called from inside an event listener it runs after the current step, and a refused value changes nothing). |
| `keptAnchor()` | This device's anchor as canonical bytes, to keep and pass back as `restoredAnchor`. |
| `requestPlayback({signal?})` | Resolves to `{kind: 'play', start?}`, `{kind: 'playLocally', reason, start?}`, `{kind: 'declined', by}` or `{kind: 'cancelled'}`, as §4.1 describes. Aborting `signal` answers `cancelled` for that caller alone; an already aborted signal answers at once without touching the cell. After `requestTimeoutMs` every waiting caller gets `playLocally` with reason `noAnswer`. |
| `cancelRequest()` | Every waiting caller gets `cancelled`; the ask cannot be withdrawn (§4.1). |
| `positionProvider` | A function returning `{episode, show, positionMs, ratePermille?, playing}`, or a promise of one, or `undefined` when nothing is loaded; called after the pause, when the machine asks. The machine waits at most `positionTimeoutMs`. A provider that throws or rejects, or a reading outside the format, counts as an invalid reading. |
| `on(listener)` | Events: `{type: 'pause', reason}`, `{type: 'passFailed', to, reason}`, `{type: 'otherState', anchor?, from}`, `{type: 'availabilityChanged', availability}`. Returns the function that removes the listener. |
| `handoffPolicy` | `'automatic'` (default) or `'never'`, changeable at any time. There is no asking policy in 0.6 (§4.2). |
| `leave()`, `close()`, `retry()` | As in Swift. `leave()` resolves, once the machine has closed the cell, to `{kind: 'released'}` (the release was written and its `bye` sent), `{kind: 'closedBeforeWritten', reason: 'timedOut' \| 'ended'}` (the host closed at its write deadline, or had failed, before the release was durable: the others then see this device lapse) or `{kind: 'closed'}`; `close()` stops at once; both clear the timer. |
| `checkNow()`, `resumed()` | The machine's `tick` and `resumed`: what is due runs now; after `resumed` the offsets are measured again before a start is projected (§10.5). |
| `attachNowPlayingLifecycle(session, stream, options?)` | Wires the page's life cycle events (§10.5); returns the function that removes the listeners. |

Options are those of §4 as plain fields: `label`, `handoffPolicy`, `restoredAnchor`, `maximumProjectionMs`,
`republishMs`, `requestTimeoutMs`, `positionProvider`, `positionTimeoutMs`, `pingMs`.

### 10.4 What a web player does on each event

| Event or outcome | The page |
| --- | --- |
| `play` with `start` | Seek the media element to `start.positionMs / 1000` and play. If `play()` is refused (autoplay, below), call `update({…, playing: false})` so the published anchor stays true, and show a play button. |
| `play` without `start` | Play what the user chose; `update` once it plays. |
| `playLocally` | Play here anyway, from `start` if given; show that the other devices cannot be reached (`reason`). |
| `declined` | Do not play; say that `by.label` kept playing. |
| `pause` (any reason) | Pause the media element at once, inside the listener, before returning. Then update the UI: `passed` and `displaced`: "Playing on `label`"; `superseded`: "Playing in another tab", with a "Play here" button that calls `retry()` and then `requestPlayback()`; `failed`: "Handoff unavailable", playback still allowed; `ended`: nothing. |
| `otherState` | Optional: offer "Resume where `from.label` stopped". |
| `availabilityChanged` | Update the UI. Never stop audio because of it. |

**Autoplay.** Browsers let a page start audio only with a recent user gesture, and the gesture's activation lasts
only a few seconds. `requestPlayback()` is called from the click, but its answer can come later (an ask, a pass, a
durable write). The kit does not start audio: it reports `play(start)`, and the page decides. Two patterns work:
start the media element inside the click handler before awaiting (from the local position, or muted), then seek to
`start.positionMs` when the outcome arrives and pause it again on `declined`; or, if `play()` is refused, report the
truth with `update({…, playing: false})` and ask for one more tap. A device that becomes holder without asking (a
late pass, a reloaded holder retaking) never starts audio (§4.1).

**Media Session.** The Media Session API is where a page shows what plays and takes the hardware media keys. While
this device holds the role and plays, set `navigator.mediaSession.metadata`, `playbackState = 'playing'` and
`setPositionState({duration, playbackRate, position})` from the same values it passes to `update`. While another
device holds it, set `playbackState = 'paused'` and show "Playing on `state.holder.label`" in the page (the API has
no field for a remote device; a page may put it in the metadata's `artist` or `album` text). Route the `play` action
handler through `requestPlayback()`, so a media key on a device that does not hold the role asks the holder rather
than starting a second player.

### 10.5 Browsers

**Hidden tabs throttle timers.** Browsers delay timers in hidden pages (Chromium runs them at most once a second, and
after several minutes hidden it may align chained timers to once a minute); pages that are playing audio are
generally exempt, a muted or paused one is not. What that does:

- *The republish cadence.* §S12 asks a playing holder to publish at least every 60 s, counted including the delay of
  its timers. A playing page is normally exempt. In case it is not, the adapter does not rely on its timer alone: when
  the machine's deadline has passed, any frame the cell host sends or receives also runs the machine's `tick`, which
  runs only what is overdue (republish, presence, offset measurement); the socket's messages are delivered to a hidden
  page without that throttling. Other members' presence
  arrives at least every third of `presenceTimeoutMs` (5 s by default), so a playing holder that hears anyone
  republishes on time. `checkNow()` (called by the life cycle hook when the page becomes visible) runs it at once.
- *The host's own timers.* The cell host's beat, the core's tick and the per-beat fence check use the same timers. A
  throttled holder may beat late, so other members may see it lapse and take: it then yields and is told to pause, as
  for any lapse. A hidden page that is not playing has nothing to lose by this. The fence check runs less often, so a
  second tab is noticed later (below). §S11 G5 asks a host to deliver a timer within 250 ms; a hidden page cannot
  promise that, and neither the adapter nor the machine invents frames to hide it.

**Frozen, cached or discarded pages.** A page may be frozen (Page Lifecycle `freeze`), kept in the back/forward cache,
or discarded. Nothing runs while it is frozen, and its socket may be closed. On `resume`, or `pageshow` with
`persisted`, the hook calls `stream.retryNow()`, so the stream reconnects at once; the stream host takes its cells'
links down and up; a holder that was out of contact is gated and then retakes or yields (§S6); if another device took
over meanwhile, the page yields and gets `pause` (`displaced`). The hook also calls `resumed()`, the machine's input of
that name: `performance.now()` may have stopped while the page or the device slept, so the machine measures its
offsets again, and until it has a start is not projected (§S12: no projection without a measured offset). A discarded page loads
again from scratch: it opens with its saved `restoredAnchor`, and the restart rules apply.

**Two tabs of the same app.** Every tab opens the same IndexedDB claim store. Each instance takes the next fence
generation by compare-and-set when it opens, so the newest tab owns the cell; the older tab's fence check finds
another instance's fence and its cell fails as `superseded`: it gets one `pause` (`superseded`) and `availability`
`cellFailed` with reason `superseded`, and its user can still play locally. Show "Playing in another tab" and let the
user choose: "Play here" calls `retry()`, which takes the cell back the same way. Never retry automatically on
`superseded`, or two tabs take the cell from each other in turn.

**The limit: both tabs may play until the older tab's next fence check.** The cell host reads the stored fence once
per beat (`beatMs`, 5 s by default) and fails the cell as `superseded` on the first read that finds another
instance's fence; a read that fails or does not answer within its beat counts as a miss, and after
`fenceCheckMisses` (3) consecutive misses the cell fails closed (`store`). So, after a second tab opens:

- a live older tab is told to pause within one beat (5 s by default) of the newcomer's open;
- a hidden older tab whose timers the browser throttles is told when its next beat timer runs: at most about a
  second later in Chromium, and up to about a minute once the page has been hidden for several minutes;
- a frozen page runs no code at all, so it learns nothing until it is resumed, and is told at its first beat after
  that. Browsers do not freeze (or discard) a page that is playing audio, so a frozen tab is not the one playing.

Until then both tabs may play: the newcomer, and an older tab whose audio element the page has not paused. Which cell
acts is never in doubt (the fence decides it, and the core's frames from the superseded instance stop), but the audio
of the older tab is the page's, and it stops only when that tab hears. A cross-tab player lease that hands over
immediately between live tabs is future work.

**Page life cycle hooks.** `attachNowPlayingLifecycle(session, stream)` listens for:

| Event | What it does |
| --- | --- |
| `visibilitychange` to visible | `stream.retryNow()`, `session.checkNow()`. |
| `online` | The same. |
| `resume` (after a freeze), `pageshow` with `persisted` | `stream.retryNow()`, `session.resumed()`. |
| `pagehide` not persisted (the page is unloaded) | `session.close()`: a holder is told to pause and waiting requests answer. The stored claim stays; the other devices take over after `holderTimeoutMs`. |

A release (`leave()`) cannot be relied on in `pagehide`: it waits for a durable write and the page may be gone first.
A page that wants to give the role up deliberately (a "Stop playing here" action) calls `leave()` while it is alive.

### 10.6 What was run and what was not

The JavaScript tests sit beside the hosts' in `js/test06` and in the browser page of `js/test05/browser`, and
`scripts/test-js.sh` runs them all. The rules themselves are tested once, in the core's suite
([now-playing-core.md](now-playing-core.md) §10); these test the shipped module and the adapter.

- `now-playing-anchor.test.ts` replays every case of `conformance/0.6-sessions/now-playing-anchor.json` through the
  shipped wasm module: the machine's own bytes for each of the 8 anchor encodings (its `update`, stamped at the
  anchor's `at`) and for the presence it sends, the 2 presence encodings read back, 80 decode verdicts of which 9 are
  valid and 15 have two faults at once, and 36 translations, signed 64-bit extremes included. Run: all pass.
- `now-playing-kit.test.ts`: the adapter against a fake machine and a fake cell host: nothing before the open's join
  is delivered, then `opened`, then each step's view before its events, with the events' JSON unchanged; a join
  reported before the open returns is delivered once the host is in hand; open failures; effects in order (the
  pause before the next command is submitted, every command's result reported with its own ID and the host's code);
  an app call from a listener running after the step; every kind of provider answer; request IDs, per-caller
  cancellation and an already aborted signal; a command the host never settles (failed at the host's bound) and
  inputs piling up behind it (`overloaded`, then closed); a slow publish before `Resolved`; queued inputs after close;
  never-answering and re-entrant providers; the timer from `next_deadline` and the overdue tick on a frame;
  `update` refusals; `StateChanged`; `CloseCell` (host closed, timer cleared, nothing more delivered); events kept
  for the first listener; `retry` only when the machine allows it, and an old host's reports ignored; the life cycle
  hooks. Run: all pass.
- `now-playing-session.test.ts`: the adapter and the real machine over real endpoints of two members (the core in
  wasm), an in-memory carrier and a manual clock: ask and automatic pass from the exact stopped position with one
  pause before the pass left; never; lapse and take, projected and capped; a restarted holder gated then retaking
  with its kept bytes, and one taken over yielding once; both pressing Play; a seek racing the ask at nine
  interleavings; the player read after the pause (exact, 2x, slow, empty); leave; a request during a pass; one pause
  per loss across three handoffs; close; with a bare cell as a holder that never answers: closing while requesting,
  per-caller cancellation, the default and configured deadline, a failing cell, a pass after cancellation and after
  `playLocally`; read-only and not-entitled members; the stream down; a failed and a superseded cell; a cell that
  cannot be joined. Run: all pass.
- `now-playing-journey.test.ts`: two members over a real home (`relay/server.js` on Bun with the home module), real
  WebSockets and the system clock. Run: passes. Over five runs on one Mac, with the machine's gated handover (the
  stopped anchor published, and the pass issued only once the endpoint's own message confirms that publish): B's
  request to A's pause event 2.1–7.7 ms, to B's start 9.1–21.3 ms (three runs at 9–10 ms, two at 21 ms); position
  error against A's stopped position 0 ms every time, so B starts 8–18 ms behind where A would have been at 1.25x;
  while following, B's projection of A was 0–1 ms from A's own, within the 8–9 ms bound it reported. A's anchor reached B's core as the bytes the machine made.
- The browser page (`js/test05/browser/now-playing.ts`, in headless Chrome through `js/test05/run-browser.ts`): two
  real tabs of one app on the same account and IndexedDB claim store (the tab opened second owns the cell; the first
  pauses once and can still play locally); then the session with its claim in IndexedDB, a handoff at the exact
  position, a second instance on the same database superseding the first, and the `pagehide` hook. Run: all pass
  (11 cases on the page). When the second tab opened, the first was hidden; it was superseded and
  paused within about 3 s (2.7 s on the last run).

Every platform runs the same machine, so cross-language agreement no longer rests on two implementations agreeing;
the replay shows that the module JavaScript ships gives the shared file's answers. No journey yet mixes a Swift and a
JavaScript member.

Not verified: any browser other than headless Chrome; a hidden, frozen, cached or discarded page (throttling and
freezing are described from the engines' documented behaviour, not measured); autoplay refusals
and the Media Session integration (documented only); real audio; a network between devices; clocks that drift or
stop during sleep.
