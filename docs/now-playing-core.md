# The now-playing machine and its adapters

**Status:** Colophon 0.6. The cell is `listening.podcasts/now-playing`
([sessions §S12](../spec/colophon-0.6-sessions.md#s12-cell-listeningpodcastsnow-playing)). The player-facing API of
each platform kit is [now-playing.md](now-playing.md); this document is the contract between the core's machine and
those kits.

The logic of the cell (when to publish an anchor, what the holder does with an ask, the pass, how a playback request
ends, the restart and late-pass rules, translation, presence, offset measurement) is written once, in Rust, as a
sans-IO state machine: `colophon_listening::now_playing::NowPlaying`, exported by both bindings as `NowPlayingCore`.
A platform kit is an adapter: it delivers inputs, carries out effects in order, and owns only what a platform must
(the audio engine's callbacks, timers, durable storage, the page or process life cycle). It decides nothing about the
role.

## 1. The pieces

| Piece | Where |
| --- | --- |
| `Anchor`, `Presence`, `CodingError` | the strict canonical codec, verdicts in the order of §S12 |
| `Anchor::projected`, `restamped`, `paused` | the translation, exact in 128-bit integers |
| `NowPlaying` | the machine |
| `NowPlayingCore`, `now_playing_decode_anchor`, `now_playing_decode_presence`, `now_playing_projection` | the shipped surface ([bindings-05.md](bindings-05.md) §10) |

The binding records an app-facing kit also defines carry a `Core` infix in Rust, Swift and Kotlin (`NowPlayingCoreAnchor`, `NowPlayingCoreOptions`, `NowPlayingCorePlayback`, `NowPlayingCoreHandoffPolicy`, `NowPlayingCoreProjection`), so a module that re-exports the bindings never collides with the kit's own types; the wasm module keeps the plain names (`NowPlayingAnchor`, …), which live in the glue's namespace.

Applications never build anchors: the machine makes them from `update` and from the player's readings. The decode
and projection helpers exist so that an application can show a value it kept or received.

## 2. How it composes with the session endpoint

The machine does not own a `SessionEndpoint`. The adapter keeps driving the endpoint through the platform's existing
cell host (the loop of [bindings-05.md](bindings-05.md) §10), and connects the two by passing the endpoint's view and
events **in** and carrying the machine's commands **out**:

```text
SessionEndpoint ──step──▶ cell host ──view, events──▶ NowPlayingCore ──Cell effects──▶ cell host ──command──▶ SessionEndpoint
```

Why not compose them inside Rust:

- **The endpoint's enforced orders stay where they are.** A step's effects end at the first `Persist`; commands are
  refused while it waits (`session:persistPending`); a stale account view is refused (`session:staleAccount`); frames
  are queued. The cell hosts already implement that loop and its retries. A composed object would have to re-run it
  around a second machine, or keep a second queue of commands that the endpoint refused, which is where ordering bugs
  would live.
- **The binding stays small and has no new trust boundary.** `NowPlayingCore` holds no endpoint, no engine, no
  signer, no epoch key and no account view. Nothing it is given can reach them.
- **The machine is testable alone.** The same object runs against a scripted cell (every rule, with a virtual clock)
  and against real endpoints in process.

The cost is one rule the adapter must follow exactly: after every endpoint step, deliver the view, then that step's
events, in order (§3).

## 3. Inputs

Every call takes the host's monotonic clock in milliseconds (`now_ms`, the same clock the endpoint uses) and returns
a `NowPlayingStep`: the effects, the request ID when the call made one, and `next_deadline`. A clock earlier than the
last one given is taken as the last one.

| Input | When the adapter calls it |
| --- | --- |
| `new(member, policy_json, options, restored_anchor, id_seed)` | Once per process start. `policy_json` is the policy the endpoint uses. `restored_anchor` is the anchor kept from the last run (canonical bytes, `local_anchor()`); `id_seed` is 16 new random bytes. `options.stream_live` is the carrier's state now; `options.position_provider` whether the platform can read the player. |
| `local_anchor()` | Before joining: the `state` of the endpoint's `join` command. After any `StateChanged`: the bytes to keep. |
| `opened(view, persisted_json, cell_state, now)` | After the endpoint has been made (from `persisted_json`) and joined: its view (below), the same `persisted_json`, and its state bytes (`view_json`'s `state`), if any. Again after a retry. |
| `open_failed(not_entitled, detail, now)` | The cell could not be opened; `not_entitled` for `denied:notGranted`. |
| `cell_view(view, now)` | After **every** endpoint step, before that step's events. `view` is the endpoint's `holder`, `is_holder`, `gated`, `entitled` and `can_write`. |
| `cell_event(event_json, now)` | Each `Event` effect of the step, in order, exactly as the endpoint gave it. |
| `cell_failed(reason, now)` | The cell host stopped acting: `superseded` (another instance holds the store), `store`, `rebuild`. |
| `command_result(command_id, failure, now)` | Each `Cell` effect's command finished; `failure` is the cell host's error code, or none. Report every one. A failure acts (a failed stopped-anchor publish, ask, take or pass); a success is not evidence that the endpoint did what the command asked, since the endpoint reports a refusal as a `rejected` event, and only a leave's result (success or not) closes the machine. A result for an unknown or already settled ID changes nothing. |
| `stream(live, now)` | The carrier's state changed. |
| `update(playback, now)` | The application's playback changed: play, pause, seek, rate change, episode change, after a stall. |
| `request_playback(now)` | The user pressed Play. The step's `request` identifies the outcome. |
| `cancel_request(request, now)` | One caller stopped waiting (`Some(id)`), or the application cancels every request (`None`). |
| `position_read(read, playback, now)`, `position_nothing_loaded(read, now)`, `position_failed(read, now)` | The answer to a `ReadPosition` effect, whenever it comes. An answer given at or after its `deadline_ms` counts as a timeout (the last update is used), whether or not `tick` ran first; an answer to an earlier reading changes nothing. An `update` made while the reading is outstanding replaces the fallback: a timeout uses the newest report. |
| `tick(now)` | At `next_deadline` (within 250 ms of it). Calling it at any other moment only runs what is overdue, so a host whose timers are throttled may also call it whenever the cell host sends or receives a frame. |
| `resumed(now)` | After a freeze, a suspension or sleep: offsets are measured again before a start is projected. |
| `set_handoff_policy`, `set_position_provider` | When the application changes them. |
| `leave(now)` | The application gives the role up and leaves. |
| `close(now)` | The process or page ends. |

A request whose caller is already cancelled is not made: the adapter answers `cancelled` without calling
`request_playback`.

## 4. Effects, in order

The adapter carries out a step's effects in the order given and finishes one before it starts the next.

| Effect | What the adapter does |
| --- | --- |
| `Cell { id, command }` | Submit `command_json` to the cell host (or the typed call it names, with `member` and `bytes`), after every earlier command. Report how it ended with `command_result(id, …)`. Then run the endpoint step it produced through §3, as for any step. |
| `PausePlayer { reason }` | Pause the audio engine now, synchronously, before anything else. Exactly one is given each time this device stops holding the role (passed, displaced, superseded, failed, ended). |
| `ReadPosition { read, deadline_ms }` | Read the player (it has just been paused) and answer with `position_read` / `position_nothing_loaded` / `position_failed`. Do not wait past `deadline_ms`; the machine stops waiting there by itself at the next `tick`. |
| `RequestRefused { outcome }` | The request just made got no ID (the request counter is spent, so IDs are never reused): answer the caller of that `request_playback` call with `outcome` (`playLocally`, `exhausted`). The step's `request` is absent. |
| `Resolved { request, outcome }` | Answer that caller: `play` (start at `start.positionMs`; the machine already published `playing: true` there), `playLocally` (play here anyway; handoff is unavailable for `reason`), `declined`, `cancelled`. |
| `PassFailed { to, reason }` | Optional: show it. The ask was not passed and this device still holds the role (paused, if a `PausePlayer` was given). `reason` is the core's refusal (the core refused the pass), the cell host's error code (the stopped anchor's publish failed; the ask was declined), or `noStoppedAnchor` (no stopped anchor could be formed; the ask was declined, and without a provider no pause was given). |
| `OtherState { anchor, from }` | Optional: offer "resume where `from` stopped". |
| `AvailabilityChanged` | Update the interface. Never stop audio because of it. |
| `StateChanged` | Read `state_json()` and render it; keep `local_anchor()`. |
| `CloseCell` | Close the cell host and cancel the machine's timer. The machine accepts nothing more. |

The orders that §S12 requires are already in the effect list, so carrying the effects out in order is enough:

- **The pass.** `PausePlayer(passed)`, then `ReadPosition`; then, with the reading, `Cell(publish)` of the stopped
  anchor (`playing: false`) **alone**; then `Cell(pass)` with the same bytes and `Cell(presence)`, in the call that
  delivers the evidence that the publish was ordered: the endpoint's own `message` event for it (`origin` this member,
  `id` the publish's message id). Neither a successful `command_result` nor anything else opens the gate, so the
  relative order of the result and the step's events does not matter. The gate closes without a pass, with
  `Cell(decline)` and `PassFailed(reason)`, on whichever comes first: a failed `command_result` for that publish, a
  `rejected` event for `publish` that is that publish's, or no evidence within `askTimeoutMs`
  (`publishUnconfirmed`). A `rejected` event names no command, so the machine attributes it by order: the core handles
  commands in order, so a refused publish is the oldest of this device's publishes with no outcome yet (confirmed by its
  `message`, failed by its result, or older than `askTimeoutMs`). The refusal of an earlier update's publish therefore
  never fails the gate. Only a `message` with this member as `origin` and the stopped anchor's own id confirms it. The machine enforces this: a pass always carries a canonical stopped
  anchor the core has ordered. If no stopped anchor can be formed (nothing reported
  and the reading is empty, failed or absent), there is no pass either: `Cell(decline)` and `PassFailed
  (noStoppedAnchor)`. At every step of the handover (the reading, the publish result) the machine checks the latest
  view: once `cell_view` says this device no longer holds, the pass is abandoned at once and nothing more is issued
  for it. In every case the one `PausePlayer` already given is the only one.
- **Other askers during a handover** (while the player is read, or the gate is open) are declined at once while this
  endpoint still holds; the same asker again changes nothing.
- **After a failed handover of this device's own** the asker it failed for is latched: its further asks are
  declined at once, with no `PausePlayer` and no reading. A missing stopped anchor (`noStoppedAnchor`) latches until
  the next `update`, a `set_position_provider`, or `holderTimeoutMs` on the machine's clock; a failed, refused or
  unconfirmed stopped publish latches until `holderTimeoutMs` only, so routine updates do not reopen it. Other askers
  are served as usual, so the worst case is one pause per distinct asker per `holderTimeoutMs`. The table is bounded
  by `MAX_TRACKED_MEMBERS` and never evicts an unexpired latch: while it is full, an asker not in it is declined
  the same way, without a pause, until a latch expires. A pass the core refuses does not latch.
- **No resume.** After any `PassFailed` the machine does not tell the player to resume: this device holds the role,
  paused, with its stopped anchor as `localAnchor`. The application resumes by calling `request_playback`
  (answered `play` from that anchor) or by playing and calling `update`.
- **Leaving as holder.** `PausePlayer(ended)`, every waiting request answered (`playLocally`, `closed`),
  `ReadPosition`; then `Cell(publish)` of the stopped anchor and `Cell(leave)`; after that command's
  `command_result`, `CloseCell`.
- **A request answered `play`.** `Cell(publish)` of the start, `playing: true`, comes before `Resolved`.

`state_json()` is `{availability, holder?, isHolder, gated, holderLapsed, lastAnchor?, localAnchor?, requesting,
lastStop?, writesPassiveProgress}`, the shape of `NowPlayingState` in [now-playing.md](now-playing.md) §4 and §10.3.
Write passive `episode.position` progress only while `writesPassiveProgress`.

## 5. The adapter loop

**One serialised loop.** The adapter makes one call at a time and carries a step's effects out before the next call.
The binding enforces it: a call made while another runs on the same machine, from any thread, is refused with
`nowPlaying:busy` (from inside one, `reentered`) and changes nothing.

```text
start:
    core = NowPlayingCore.new(member, policy_json, options, kept_anchor, random16)
    open the cell host with join state core.local_anchor()
      failed → carry(core.open_failed(...))
      else   → carry(core.opened(view(endpoint), persisted_json, endpoint state, now))

on every endpoint step (frames, ticks, link changes, commands, persisted):
    carry the step's own effects as the cell host already does
    carry(core.cell_view(view(endpoint), now))
    for each Event effect of the step, in order: carry(core.cell_event(event_json, now))

carry(step):
    for effect in step.effects, in order:
        Cell:              submit effect.command_json to the cell host; when it settles,
                           carry(core.command_result(effect.command_id, error_code_or_none, now))
        PausePlayer:       pause the engine, now
        ReadPosition:      read the player; carry(core.position_read(effect.read, reading, now)) (or
                           position_nothing_loaded / position_failed)
        Resolved:          answer request effect.request with the outcome in effect.json
        StateChanged:      render core.state_json(); store core.local_anchor()
        CloseCell:         close the cell host; cancel the timer
        others:            tell the application
    arm the timer for step.next_deadline

on the timer:              carry(core.tick(now))
on the carrier's status:   carry(core.stream(live, now))
on the cell host failing:  carry(core.cell_failed(reason, now))
on resume after a freeze:  carry(core.resumed(now))
application calls:         update, request_playback, cancel_request, leave, close: carry the step
retry:                     if core.can_retry(): drop the cell host, open a new one, carry(core.opened(...))
```

A `Cell` effect's command may be refused by the endpoint with `session:persistPending`; the cell host queues and
retries it as it does for its own commands, and reports the final result.

**What an adapter never decides.** Whether to ask, take, pass or decline; whether a request plays, plays locally, is
declined or waits; where playback starts; whether to pause; what to publish, when, and on whose clock; whether a
reading is valid; when a request times out. Each of these is an effect.

## 6. What remains platform work

- The audio engine: starting at `start.positionMs`, pausing synchronously on `PausePlayer`, reading its position for
  `ReadPosition`, calling `update` on every change.
- Timers: one, armed from `next_deadline`; the endpoint's own timer as before.
- Storage: the claim store (unchanged) and the kept anchor (`local_anchor()`).
- Caller bookkeeping: mapping request IDs to awaiting callers, per-caller cancellation (Swift task cancellation, an
  `AbortSignal`), keeping events until a listener is set.
- Life cycle: background audio modes, entering the foreground, a browser page's `visibilitychange`, `freeze`,
  `resume`, `pageshow`, `pagehide`; tabs sharing one store ([now-playing.md](now-playing.md) §10.5). These call
  `tick`, `resumed`, `close` or the stream's own retry.
- Presentation: labels, Media Session, autoplay.

## 7. What the kits keep and what they delete

They keep their public API (`NowPlayingSession`, its events, outcomes and state), the cell host and stream wiring,
and §6. They delete: the anchor codec and projection (replaced by the core's), the role flags (`holdsRole`,
`passingTo`, `passInFlight`), the pass and leave sequences, `best`/`makeStart`/`startPlaying`, request resolution
and the `playingLocally`/`takeState` rules, the restart baseline, the housekeeping cadence (presence, republish,
ping), the offset table and the labels table, and the per-event handlers. What is left is the loop of §5 and the
platform types.

## 8. Where the kits differed, and the rule now

Writing the machine compared the two kits rule by rule. Where they differed, §S12 and [now-playing.md](now-playing.md)
decide:

| Difference | Swift | JavaScript | The machine |
| --- | --- | --- | --- |
| `cancelRequest()` while a request waits for a pass to settle | not cancelled; it proceeds when the pass settles | cancelled | cancelled (§4.1: every waiting caller) |
| A request made during `leave()`, before it completes | proceeds and can ask | `playLocally(closed)` | `playLocally(closed)` |
| The cell fails during a pass | requests wait until the player's reading returns | the pass settles at once | settles at once |
| Becoming holder while a pass is in flight | waiters wait for the reading | waiters go on at once | go on at once |
| An offset never measured to the current holder | first measurement at `pingMs` after arming | the same | due at once (the holder changed without a `holderChanged`, or after `resumed`) |
| A request while a pass is in flight and handoff is unavailable | waits for the pass | answers at once | waits for the pass (its outcome decides whether this device still holds anything); a closing or leaving machine answers `closed` at once |
| A holder with no anchor at all asked to pass | passes an empty snapshot | the same | declines; `PassFailed(noStoppedAnchor)` |
| "Its own state" | field equality with the last report | the same | provenance: the bytes this device supplied (join or take) |
| The provider throws | not expressible | `invalidReading` | `position_failed` → `invalidReading` |

Both kits also reset "played locally" when `cancelRequest()` is called with nothing waiting; the machine keeps that.

## 9. Interpretations of §S12

- **`maxPayload`.** Anchors and presence are judged against 8,192 bytes, the default and the most any policy may
  declare.
- **"A device that becomes holder without its application waiting for it … publishes its own anchor if the state is
  its own."** Its own is a matter of provenance, not of equal values: the state is the bytes this device itself
  supplied to the core, with its join (a restarted holder's kept anchor) or with its take, and no other member's state
  has replaced it since; or the request ended in `playLocally`. This device's anchor is then published re-stamped on
  this clock, paused or playing as it was. A received state that happens to equal this device's anchor is received.
- **The republish cadence.** "At least every 60 s, counted on its own clock including the delay of its timers": the
  machine republishes every `republishMs` (default 30 s, at most 59 s), so a timer up to a second late still meets it.
- **A pass whose stopped anchor cannot be made** (no update and no usable reading). There is no pass: the holder
  declines the ask (§S5) and keeps the role. §S12 now says a pass always carries a canonical stopped anchor.
- **The first offset.** A member that starts following a holder measures its offset to it at once (§S12 now says
  so), then every `pingMs`.
- **Presence.** Sent on opening, when the carrier comes back, when this device starts or stops playing as holder,
  when a member is first heard, and every third of `presenceTimeoutMs` (at least 1 s).

**Bounds.** At most `MAX_WAITING_REQUESTS` (16) requests wait at once, for the holder and for a pass together; one
beyond them is answered `playLocally` with reason `tooManyRequests` at once. Labels, offsets and pings are kept for at
most `MAX_TRACKED_MEMBERS` (256) members, never dropping the holder's. Request, command, reading and message counters
are checked and never reuse a value: a spent request counter answers `playLocally` (`exhausted`) in a `RequestRefused` effect, with no request ID; a spent command or message counter fails the machine closed as `cellFailed` with reason `exhausted`
(the holder pauses once, waiting requests play locally, nothing more is issued).

## 10. Tests

In `crates/colophon-core/tests`:

- `v06_now_playing_vectors.rs`: every case of `conformance/0.6-sessions/now-playing-anchor.json` (8 encodings,
  2 presence encodings, 80 decode verdicts with the 15 two-fault cases, 36 translations).
- `v06_now_playing_machine.rs`: the kits' scenarios against a scripted cell and a virtual clock (the pass order and
  every fallback, a seek during a pass, requests during a pass, never, ask and take with a re-stamped anchor, a free
  cell, lapse and take projected and capped, shared and cancelled waits, the deadline, a pass after a cancelled
  request, a pass after `playLocally`, displacement, a refused pass, close and leave, the cadences, re-measuring
  after a freeze, the stream down, failed and superseded cells, restarted holders, not entitled and read-only), and
  property tests over random inputs: exactly one pause per loss of the role, never two outstanding asks, every request
  answered once, no pass without a canonical stopped anchor. Also: an update after the pause becoming the timeout's
  fallback; a reading at the deadline counted as a timeout before any tick; a view that loses the role mid-handover
  (while reading, and between the publish and its result); a failed publish blocking the pass; no pass without a
  stopped anchor on any path; the request bound; spent counters; the per-member bounds; a request during a pass
  waiting while the stream is down; a received state equal to this device's anchor not taken as its own. Each of
  these was checked to fail with its rule removed from the machine.
- `v06_now_playing_endpoints.rs`: the machine against two real endpoints in process (handoff by ask and pass from the
  exact stopped position, lapse and take with the returning holder pausing once, a restarted holder gated then
  retaking with its kept anchor, both devices pressing Play together).

In `crates/colophon-ffi/tests/v06_bindings.rs`: `NowPlayingCore` is `Send + Sync`, its effects carry the endpoint's
command JSON, strict event decoding and typed coding errors.

Run on macOS (aarch64, Rust 1.99.1): all pass (vectors 6, machine 41, endpoints 4, bindings 7, both surface-name checks), with the rest of `colophon-core`'s suite, clippy with `-D warnings` for the core, the UniFFI crate and the wasm32 build, and wasm-bindgen 0.2.130 over the wasm32 release build.
