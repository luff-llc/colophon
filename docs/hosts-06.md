# 0.6 hosts: the home stream and session cells (JavaScript, Swift and Kotlin)

**Status:** stage 2 of Colophon 0.6 for JavaScript. Stage 1 is the binding surface of
[bindings-05.md](bindings-05.md) §10 (`HomeStream`, `SessionEndpoint` and the engine's stream and
session calls). This stage adds the host layer that drives that surface over a real WebSocket, in
`js/src/hosts` (`@colophon/core/hosts`), and proves the flagship behaviour end to end. The Swift host (§6) follows the same shape,
and so does the Kotlin host (§7, on the JVM and on Android).

The rule is the one stage 1 states: the core decides, the host carries. The host owns the socket,
the ticket request, the timers and the durable store. It adds no retry timing, cap or backoff of its
own, and it never reads, rewrites or logs a ticket, an unredacted URL or a frame's plaintext.

## 1. The API

| Object | What it is |
| --- | --- |
| `HostAccount` | What the hosts need from the account: `account`, `member`, `engine()` (read again for every call), `streamCall(home)` (the `colophon.home.stream` call, signed and judged by the core), `exchange()` (one ordinary pass), `signRaw(body)` (the member key's `r‖s` over a delegation body). `accountOf(session)` makes one from a restored `ColophonSession`; its `exchange` is the session's own `syncNow`, so passes never overlap the app's poll loop. |
| `HomeStreamHost` | One per home. `start`, `stop`, `status`, `polling`, `cursor`, `live`, `retryNow` (foreground entry, a network change, a user action; never a timer), `historyChanged` (the app's own poll moved the history), `attach(cell)` / `detach(cell)`, `sendSession(frame)`, `on(listener)`, `onPass(listener)`. Options: the account, the home's member ID, the ticket `transport` (default `FetchHomeTransport`), the `socket` factory (default the runtime's `WebSocket`), the `clock`, `configure` (adjusts `stream_default_config()`), a saved `cursor` and `saveCursor`. |
| `SessionCellHost` | One member of one cell: `SessionCellHost.open(options, listener)` loads the stored claim, makes the endpoint, has the member key sign its delegation, attaches to the carrier and joins. `command(name, json)` (resolves once the endpoint ran it), `deliver`, `linkUp`, `linkDown`, `accountChanged`, `leave`, `close`, `current` (the endpoint, for its read-only calls), `stats`. Options: account, carrier, namespace, cell, `store` (a fenced `ClaimStore`, §3), `policy`, `clock`, `state` (the application's state for `join`), `delegationMs`, `persistRetryMs`, `persistTimeoutMs`, `persistAttempts`, `maxCommands`, `random`. |
| `ClaimStore`, `MemoryClaimStore`, `privateClaimStore(store, name)` | The claim store contract (a linearizable compare-and-set and a cheap `fence()` read, §3) and the two stores that provide it: `MemoryClaimStore`, and `privateClaimStore` over an `AtomicPrivateStore` (`IndexedDBPrivateStore`, `MemoryPrivateStore`, which gain `update`, an atomic read-decide-write). There is no file-backed claim store yet: `privateClaimStore` refuses a store without `update`, such as `FilePrivateStore`, and a Node or Bun host supplies its own `ClaimStore` (§3a). |
| `CellSession` | The small typed API over a cell host: `CellSession.join(options)`; `state` (`joined`, `holder`, `isHolder`, `gated`, `claim`, `state`, `seq`, `entitled`, `canWrite`) and `subscribe`; `events` (the core's events with bytes decoded); `take`, `ask`, `pass`, `decline`, `release`, `publish`, `submit`, `presence`, `ping`, `leave`, `close`. |
| `sessionFrameText(message)` | The exact text of a `session` message's `frame` value, or none (no `frame`, `frame` twice, or not one JSON object). |
| `webSocketFactory(class?)` | The standard `WebSocket` behind `SocketFactory` (see §5 for what a browser cannot report). |
| `HostClock`, `systemClock` | Monotonic and wall milliseconds and a timer; `performance.now()`, `Date.now()` and `setTimeout` by default. |

## 2. The stream loop

`HomeStreamHost` asks `HomeStream.next(now)` what to do and does it, until the answer is `Waiting` or
`Sleep`:

- `Wake`: one exchange pass through the account, then `on_history(head_seq)`. A wake during a pass
  runs one more pass after it. Every cell attached is then told `accountChanged`.
- `NeedTicketCall`: `streamCall`, then `ticket_request`, the request through the transport, and
  `on_ticket` with the answer (or with none on a transport error). A call that cannot be made is
  `ticket_call_failed`. The core hands it out once and answers `Waiting` until then; a call not
  answered within its `SIGN_TIMEOUT_MS` counts as failed.
- `Connect`: opens the socket at `url`; `on_open`, `on_frame` for every text message, `on_refused`
  where the runtime shows the refused upgrade, `on_closed` with the code (or none). Events from a
  socket the host already replaced are ignored. Only `log_url` is ever reported.
- `Send`: the text on the socket. `Close`: closes the socket, then `on_closed(code)`.
- `Waiting` and `Sleep { until }`: one timer, at `wake_at` (and `until`, whichever is first) on the
  monotonic clock, so a wake that falls due while a call is signed is still run.

A socket is owned (kept, or closed at once if the host was stopped meanwhile) before any listener
hears of it, and every callback checks that its socket is still the current one. **This is a host
rule the core relies on:** the core's socket inputs carry no connection identity, so a host ties
every callback to the socket it was given to (the three hosts capture a generation when the socket
is made, and bump it whenever the socket is replaced or closed) and never passes on an event from a
socket it replaced. A late frame or close from an old socket would otherwise enter, or end, the new
connection. `Close` is reported to the core by the host itself, at once; if a host never reports a
close it was asked for, the core takes it as reported after `OPEN_TIMEOUT_MS`.

A carrier's `detach(cell)` removes exactly the cell instance given (matched by identity, not by
namespace and cell name), so detaching an ended host never detaches its replacement.

Events: `Connected` subscribes every attached cell; an `Ack` of `subscribed` is the cell's link up,
and leaving `Live` (a close, a refusal, a violation) is every cell's link down; `Cursor` goes to
`saveCursor`; `Session` is routed by the frame's own `namespace` and `cell` and delivered as the
frame's text. Every event is also reported to listeners. While `polling` is true the app keeps its
existing poll timer.

## 3. The cell loop

`SessionCellHost` is the reference host loop of [bindings-05.md](bindings-05.md) §10. Every input
(a frame, a tick, a link change, a command, a completed write, a delegation renewal) is a job on one
serial queue: jobs run one at a time, never inside another, and events reach listeners only between
jobs, so nothing a listener, store, socket or timer does can re-enter the endpoint.

- Every input is one endpoint call, and its step is carried out in order: `Send` to the carrier
  (`sent`, or `unsent` with reason `carrier` when it is down), `Event` to the application, `Persist`
  to the store, `Unsent` reported with its code. Drops and `discarded` are reported, never dropped
  silently.
- **Order.** Every input takes its place in the queue when it is admitted (a command when
  `command` is called, a frame when it is delivered), and inputs run in that order. One exception
  follows from the reference loop: a command the endpoint refuses with `session:persistPending` is
  held, and every command admitted after it is held behind it, in order, until the write completes;
  frames, ticks and link changes admitted meanwhile still go to the endpoint, which keeps them behind
  the `Persist` and runs them at the acknowledgement, so they run before the held commands. Among
  commands the admission order is never changed.
- A `Persist` is acknowledged with `persisted(id)` only when its `save` resolved, as a later job.
  The write is marked in progress before any store code runs. **One save is in flight at a time.**
  A save that fails is a failed attempt, retried after `persistRetryMs`. A save that has not settled
  within `persistTimeoutMs` (default 10 s) is a failed attempt too, but the next save starts only
  once it has settled: each further deadline it passes counts again, so a save that never settles
  ends in `failed` (`store`) without a second save ever being issued. A save that succeeds only
  after its deadline acknowledges nothing; the claim is saved again under the next fence. Only a
  completed save becomes the claim a new endpoint starts from.
- **Fencing.** Every save carries a fence `{generation, seq}` of two non-negative safe integers
  (anything else is refused), and the fence the host last saw held. `ClaimStore.save(record,
  expected)` is a compare-and-set, linearizable across every client of the same storage (other
  instances, tabs and processes): it writes only if the held fence is exactly `expected` and the
  new one is greater, else it is `stale` and writes nothing. A store that reads, compares and writes
  as separate steps is incorrect: two clients could both read fence F and both write, and two hosts
  would each believe they hold the cell. The shipped stores make it one step: `MemoryClaimStore`
  synchronously, and `privateClaimStore` through `AtomicPrivateStore.update`, which
  `IndexedDBPrivateStore` runs as one `readwrite` transaction (get, compare, put).
  `privateClaimStore` refuses a private store without `update` (the file-backed `FilePrivateStore`)
  with an error saying that file-backed claim persistence is not available yet and that a
  `ClaimStore` must be supplied; nothing falls back to separate steps.
- **Unfenced claims.** 0.6 has not been released, so no claim was ever stored without a fence and
  there is nothing to migrate: a stored record without a valid fence is refused.
- A host **opens and rebuilds by reserving** the next generation: a compare-and-set of the claim it
  holds under `{generation + 1, 0}` from the fence it read. Of two that read the same fence, only
  one can store; the other is `stale`, and its open fails (`CellHostError` `superseded`) or its
  rebuild fails the cell (`failed`, reason `superseded`). The held fence changes only by a save made
  from exactly the previous one, so it never goes back, and a save from an older instance or attempt
  that settles late finds a fence it did not expect and changes nothing. The fence is stored with
  the claim, so it survives restarts. After a save fails or is `stale`, the host reads the held
  fence: one of its own (a save it could not see complete) is adopted and the claim saved again;
  another instance's means it no longer holds the cell.
- **A superseded host stops within one beat.** Every `beatMs` (the cell policy's) the host reads
  the held fence alone (`ClaimStore.fence()`: a directory listing, or one small record). The check
  is never skipped: while a write is in flight the held fence may already be that write's, which is
  one of the host's own fences (its current generation, at most its latest seq) and counts as its
  own. Any other fence fails the cell with `superseded` at once. One read starts each beat and must
  answer within it; when `fenceCheckMisses` (3) consecutive beats end with a read that failed or did
  not answer, the cell fails closed with reason `store`, three beats after the first such read
  began, since a host that cannot tell whether it still holds the cell must stop. A host that
  another instance replaced sends for at most one beat after the replacement reserved its
  generation, or three when the store also stops answering.
- **A store that keeps failing fails the cell.** After `persistAttempts` consecutive failed or
  overdue attempts of one write (default 20) the host stops acting: its endpoint is freed, it is detached
  from the carrier and sends nothing more, every held and new command is refused (`CellHostError`
  `failed`), and it reports `failed` with reason `store`. To the other members it is a member that
  went quiet: its role lapses to them. An application opens a new host once storage works again,
  from the last stored claim, so the restart rules apply.
- **An engine that refuses every input fails the cell.** An input whose engine cannot be read, or
  whose call answers `locked`, did not run. The host asks the account whether the session has its
  member engine open (`HostAccount.engineOpen`: not locked by the application, and not being opened
  or reopened). If it has, the host cannot drive its endpoint, which still believes what it last saw
  (that it holds the cell, say) while it hears nobody: after `fenceCheckMisses` (3) consecutive
  refused inputs the cell fails closed with reason `engine`, so the application is told once (the
  now-playing kit's `pause(.failed("engine"))`). Any input that runs resets the count. If the session
  has no open engine (the application locked it), the host is suspended instead, as a suspended app
  is (§6b): the input is lost and not counted, the count starts again, and nothing fails. The
  session decides this in the same step as the read (`engine()` answers that it has no open engine);
  a call that answers `locked` is judged by asking at once. A command's own `locked` answer
  goes to its caller and is not counted.
- **A tick that could not run is tried again** after 1 s (`tickRetryMs`, or at the core's deadline
  if that is later), since it armed nothing: a suspended host runs its endpoint again within a second
  of its engine answering, with no other input, and one whose engine keeps refusing reaches the
  failure bound within one beat and two retries.
- A command refused with `session:persistPending` stays first in line and runs when the write
  completes; later commands wait behind it, in order. At most `maxCommands` (64) are held; one more
  is refused at once with `commandQueueFull`, and the order of those accepted never changes. Frames,
  ticks and link changes go to the endpoint, which keeps them.
- The tick timer is armed from the `next_deadline` of the latest step. While a `Persist` is
  outstanding that is absent, so nothing ticks until the acknowledgement's step re-arms it.
- `open` that fails (the delegation cannot be signed, the endpoint cannot be made, the join is
  refused) closes the host: detached, its endpoint freed, the error thrown. A rebuild that fails
  leaves the host `failed` (reason `rebuild`), with every held and new command refused.
- `session:staleAccount`: `set_account(engine.session_account(ns, now))`, then the input once more.
  After an exchange pass the host installs the new view before anything else is delivered. A new
  session number of this member makes a new endpoint, since it needs a new session key (§S2).
- `session:clockBackwards` and a view of another engine (`session:wrongView`, after the session
  reopened its engine): the endpoint is discarded and made again from the stored claim, with new
  randomness and a new delegation, and joins with the application's state, so the restart rules of
  §S6 apply. Frames that arrive meanwhile are reported as `missed`.
- `tick` at `next_deadline`; the delegation is renewed an hour before it ends. A renewal that
  fails (begun, signed or finished) is tried again every minute while that still lands before the
  current delegation ends; once it would not, the cell fails with reason `delegation`, before the
  other members would refuse its frames. A renewal whose signature has not come back a second
  before the delegation ends fails the cell the same way, and a late signature is ignored.
- **An acknowledgement the engine refused is kept.** When a write completes while the engine refuses
  `persisted` (the session was locked meanwhile), the write did complete, so the acknowledgement is
  kept and delivered before any later input, and tried every `tickRetryMs` (the endpoint, awaiting
  it, arms no deadline). Until it is delivered, every later input waits behind it in order (frames
  are kept within the endpoint's own bound, 64 frames and 1 MiB, past which they are dropped,
  `queueFull`), and a tick only retries it, so each attempt is one refused input.
- **Every wait is bounded.** A host is always driving its endpoint, has a timer armed, or has
  failed the cell. The claim store's `load` (at open and after a failed or stale save) answers
  within `persistTimeoutMs` or counts as failed (an open throws `timeout`; a write charges an
  attempt); the member key signs a new endpoint's delegation within 30 s (`signTimeoutMs`) or the
  open throws and a rebuild fails the cell (`delegation`); in Swift the engine is read, and the
  session asked whether its engine is open, within `persistTimeoutMs`, or the input counts as
  refused. The stream's ticket request, socket opening and an asked-for close the host never
  reports are bounded by the core (`OPEN_TIMEOUT_MS`, 30 s: the stream backs off). `leave()`
  closes once the release is written and its `bye` sent, or at `persistTimeoutMs`.
- **`persistTimeoutMs`** (default 10 s) bounds a claim-store save and load (the fence check's
  read is bounded by the beat). 10 s is far above a local SQLite or IndexedDB write (milliseconds) and short
  enough that a host whose storage has stopped answering stops acting within about a minute
  (`persistAttempts` × the timeout for a write). On slow storage (a network file system, a
  device under heavy I/O) raise it, for example to 30 s: a store that has stopped answering then
  takes proportionally longer to fail the cell (`persistAttempts` × the timeout), and its fence
  check still fails it after `fenceCheckMisses` beats whose read did not answer.
- **The delegation signer.** Delegations are signed by the device member key (`signRaw`, with no
  user prompt for the session's own keys). A custom raw signer that asks the user (a hardware key,
  a biometric prompt) must answer within the 30 s bound, or the open fails and a rebuild fails the
  cell (`delegation`). While the session has its engine open those tries count as refused inputs,
  so an acknowledgement that cannot be delivered fails the cell (`engine`) within `fenceCheckMisses`
  tries, about two seconds after the engine opens again.
- Frames reach `receive` as the carrier's text, unchanged: `sessionFrameText` takes the `frame`
  value's span out of the message, never a re-serialised value. It checks the whole message as one
  strict JSON object (strings and their escapes, numbers, literals, nesting up to 66 levels, nothing
  after it), counts only a top-level member named `frame`, and refuses a message that names `frame`
  twice in any spelling. Re-serialising can change the bytes
  (an escape is decoded, a duplicate name collapsed) and can turn a non-canonical frame into one the
  codec would accept; `test06/cell-host.test.ts` shows a frame with one `-` escape that
  `JSON.stringify(JSON.parse(…))` turns into the sender's canonical bytes, while the carried text is
  refused by the receiver.

## 3a. Implementing a `ClaimStore`

A `ClaimStore` for other storage (files, a database, a platform key-value store) must provide the
contract of §3 (`load`, `fence`, and `save(record, expected)` as a compare-and-set linearizable
across every client of the same storage) and these three properties:

1. **No reader sees a commit before it is irrevocable.** From the moment `load` or `fence` of any
   client can return a new fence, that fence is held: no step of the save that wrote it, nor any
   other save, may withdraw it. A design that makes a candidate visible and then validates it (and
   removes it on failure) breaks "a stale save writes nothing": a reader can observe a fence that
   then disappears, a host can be judged superseded by a save that failed, and another client can
   reserve from a predecessor that is withdrawn.
2. **Success is reported only once the commit is durable.** `stored` means the record, and
   whatever makes it findable (for files, the directory entry, synced), survives a crash. A step
   whose durability cannot be confirmed (a failed directory sync, for example) makes the save fail,
   never `stored`.
3. **Anything unrecognised in the store's namespace fails closed.** An entry the store cannot
   read, parse or validate (a malformed name or record, a fence outside the safe-integer range, a
   link or other unexpected kind of entry) is an error from `load`, `fence` and `save`, never
   skipped: skipping it could report a lower fence than the one held.

## 4. What was run

`scripts/test-js.sh` runs these with the rest of the JavaScript tests, and `js/scripts/test-hosts.sh`
(`npm run test:hosts`) runs only these. Both build the web05 module, the conformance module (into
`js/.conformance/`, which the package neither includes nor imports, as a test checks) and the
relay's home module, typecheck strictly and run `bun test test06`:

- `stream-host.test.ts`: the core's real `HomeStream` with a fake socket, transport and clock. Every
  step kind; the ticket only in the socket URL; ping after `pingMs`, close 1001 after `idleMs`,
  backoff and a new ticket; a frame-number gap closed with 1002; close 1008 blocked until the
  history changes; 1012 and 1000 backing off; a transport failure; an upgrade refused 429 (at least
  `Retry-After`) and 403 `refused:revoked`; ticket answers 404 (unsupported, still polling), 403
  (refused) and a failed call; one signature while `NeedTicketCall` repeats; cursors saved and
  presented; subscription, link up on the ack, routing as the frame's own text, link down on close;
  a wake during a pass; a call never signed counted as failed through the `wake_at` timer; `stop`
  from a `connect` listener and from inside the socket factory leaving no socket open; listeners
  calling back into the host from every event.
- `claim-fence.test.ts`: two clients of one storage (a fake whose reads and compare-and-sets are
  separate transactions, run in every one of the six interleavings of two opens) racing to open,
  leaving exactly one holder after one beat; a rebuild racing an open in all three interleavings;
  a private store without `update` (the file store) refused by `privateClaimStore`; a superseded
  holder failing within one beat and sending nothing after; fences that are not non-negative safe
  integers refused. The browser run adds eight `IndexedDBPrivateStore` clients of one database
  racing from one fence, twice: one stored each time.
- Fence checks in `cell-host.test.ts`: run every beat while a write is in flight without mistaking
  the host's own write for another instance; three rejected or three unanswered checks failing the
  cell closed, measured on the fake clock (rejected reads at beats one to three fail it at the third;
  unanswered ones three beats after the first began); one miss alone not.
- `frames.test.ts`: `sessionFrameText` on escaped quotes, `frame` inside strings and nested
  objects, duplicate and escaped-duplicate `frame` names, unicode escapes, whitespace, invalid
  tokens and numbers, bad escapes, control characters, trailing data and deep nesting.
- `cell-host.test.ts`: real endpoints of two members of a local account over an in-memory carrier,
  with a manual clock and stores the test completes. A `Persist` holding back the take, the state
  and `becameHolder` until its write completes; a frame and a tick kept and a command held during a
  write, then run in order; a failed write retried and acknowledged once; a stale view replaced and
  the input run; a backwards clock rebuilding the endpoint from the stored claim (a new key, gated,
  then retaking); frames passed as their own text, and the re-serialisation case above; listeners
  that call back into the host (commands, inputs, a backwards clock) from every event, the rebuild
  waiting for the write in progress and starting from the claim it stored; an `open` whose
  delegation cannot be signed leaving nothing attached; a failed rebuild refusing held and new
  commands; a store that keeps failing failing the cell; bounded command admission keeping order;
  a command, a frame and a command admitted from a listener running in exactly that order, and
  behind a write the held commands keeping their order with the frame run at the acknowledgement;
  a save that never settles counted as failed at its deadline until the cell fails; an overdue
  save waited for (no second save in flight), its late success saved again under the next fence,
  and the store ending with the latest claim; an older instance's save settling late after a
  replacement instance saved a newer claim, refused by the store; a refused reservation failing
  `open`; close and failure cancelling every retry and deadline timer; and in every test at most
  one save in flight;
  and, at unit level, a revoked member's frames dropped by a member holding the new head.
- `conformance.test.ts`: through `colophon-conformance-wasm`, every machine transcript in
  `conformance/0.6-sessions/` (26), the 9 `offset.json` cases, and `wire/vectors.json` (19 frames,
  20 scenario steps, 26 negative frames), plus strict decoding.
- `handoff.test.ts` and `scenarios.test.ts`: the end-to-end proof below.

### The end-to-end proof

A real home (`relay/server.js` on Bun with the Rust home module, started as `js/test05` starts it), an
account with two members A and B entitled to write `listening.podcasts`, each with its own
`ColophonSession`, `HomeStreamHost` over a real WebSocket and `now-playing` cell, on loopback.

1. **Handoff** (default policy). A takes and publishes an anchor with a position; B follows it and
   pings A for the clock offset. B's "play" asks; A's application pauses and passes its stopped
   position (§S12); A observes that it is no longer holder (`yielded`) and B becomes holder by the
   pass with exactly A's last state, then plays on from that position, which A follows. A sends no
   holder frame afterwards. Measured on loopback: from B's ask to A observing the change about 2 ms,
   to B holding about 3.5 ms. A take does not displace a holder that is live and answering (§S5),
   so the handoff between live devices is ask and pass; a take is what follows a lapse (step 3).
2. **Restart** (the fast policy below). A, holding, is closed and opened again from its stored claim
   with a new endpoint and key: it holds locally but `gated`, sends a hello and no holder frame, and
   retakes after `askTimeoutMs` (about 305 ms against 300) with the state its application kept.
3. **Offline past the timeout.** A's network is cut while it holds. B sees A lapse after 1.5 s and
   takes (holding about 1 ms after its take command, with A's last state); A keeps acting locally.
   When A's network returns, it reconnects, sends its hello, sends no holder frame, and yields to
   B's greater claim; B's application is given what A held (`displaced`).
4. **A slow store during a pass.** Both stores take 500 ms per write. B's application passes to A
   when A asks: B's `pass` is sent only after its write completes (about 502 ms), A's `ack` only
   after A's; frames and a tick arriving meanwhile are kept and run after, a command B issued during
   its write is held and run after it, and nothing is lost (`queueFull` never occurs).
5. **Revocation mid-session**, with no frame or authority change forged. B revokes A by an authority change on its own
   device (both devices hold the person's owner key) and installs the new head before the home has
   it. A, still on the old head, publishes over its socket; the home still carries the frame, and
   B's endpoint drops it on arrival (`delegation`), changing nothing. Once B's pass gives the home
   the revocation, the home ends A's stream (`Blocked`, `AccessEnded`) and A's frames no longer leave
   the device. A's poll brings the revocation in: A's next command reports the stale view, and with
   the new view installed A is not entitled.

The fast policy is the default with `beatMs` 400, `holderTimeoutMs` 1,500, `askTimeoutMs` 300 and
`presenceTimeoutMs` 1,500; the rules are the same as with the defaults.

The session's own test suites (`npm test`, `bun test test05`) still pass with the two worker
additions this stage makes (`streamCall`, `transportOf`).

## 5. What the runtimes cannot report, and what was not run

- A browser's `WebSocket` hides a refused upgrade's HTTP answer, so a 401, 403 or 429 is reported
  as `on_closed(None)`, a transport failure: the stream backs off within the ticket budget and the
  breaker instead of reading the refusal (a revoked member then learns it from its next pass, and
  close 1008 still blocks a live stream). Bun's and Node's standard `WebSocket` hide it too; a
  `SocketFactory` built on a client that exposes the answer can call `refused`.
- A browser's `close` accepts only 1000 and 3000–4999, so the core's 1001 and 1002 are sent as 1000;
  the core is told the close it asked for.
- CI: the `wasm-and-js` job does not call `scripts/test-js.sh`; it runs its own steps, so it does
  not run these tests until it gains steps for them.
- Run under Bun 1.4 on macOS only. Not run: a browser (the hosts use only `WebSocket`, `fetch`,
  `crypto.getRandomValues`, `performance.now` and timers, but the test06 suites were not run in
  headless Chrome), Node, a real network between the devices, or a home other than the reference
  relay.

## 6. The Swift host

`ColophonHosts` (a library product of the root package, `swift/Sources/ColophonHosts`) is the same host
for Apple platforms, on the generated `HomeStream` and `SessionEndpoint` of `ColophonKit`. It follows
§2 and §3 rule for rule; this section gives the Swift names and what differs because of the runtime.

| Type | What it is |
| --- | --- |
| `ColophonHostAccount` | The account a host acts for: `ColophonHostAccount(session:)` from a ready `ColophonSession` (on the main actor). It is opaque: the engine, the member key and the exchange (the session's own `syncNow`) stay inside the hosts, which reach them only from their serial queues. The session hands them to the hosts with `package` access (`SessionHostAccess`, `hostAccess`): only targets of this SwiftPM package can name it, never an app, which depends on the products. |
| `HomeStreamHost` | An actor, one per home. `init(account:home:transport:socket:clock:configure:cursor:saveCursor:client:)`; `start()`, `stop()`, `retryNow()`, `historyChanged()` and `on(_:)` are `nonisolated` and may be called from anywhere, listeners included; `status`, `polling`, `cursor`, `live`, `attach(_:)`, `detach(_:)`, `sendSession(_:)`, `onPass(_:)`. |
| `SessionCellHost` | An actor, one member of one cell: `SessionCellHost.open(_:listener:)` with `CellHostOptions` (the same options as §1). `submit(_:json:)` admits a command synchronously and returns a `CellCommand` whose `value()` waits for it; `command(_:json:)` does both. `deliver`, `linkUp`, `linkDown`, `accountChanged`, `close` are `nonisolated`; `leave()` (it closes only once a holder's released claim is stored and its `bye` sent, and returns when the host has ended, within `persistTimeoutMs` + 2 × `carrierTimeoutMs` at most), `abort()` (closes the host's `SendFence`, then the host: every send goes through `CellCarrier.sendSession(_:fence:)`, which a carrier must implement, handing the frame to its transport only inside `SendFence.ifOpen` as its last synchronous step; `HomeStreamHost` builds the message and calls `HostSocket.send` there, so a custom `HostSocket.send` must not block: it hands the text to the transport's own queue and returns. `close()` takes the fence's lock, so once `abort()` returns no frame of the host reaches a socket; bytes a socket had already taken cannot be recalled), `carrierTimeoutMs` in the options (default 5 s: a carrier call that has not returned by then counts as unsent, fails the open, or is abandoned on detach), `state`, `writePending`, `stats`; `snapshot` (a `CellState` value) and `storedClaim` are readable without entering the actor. |
| `CellSession` | The typed API: `CellSession.join(_:)`; `state` (`CellState`: `joined`, `holder`, `isHolder`, `gated`, `claim`, `state`, `seq`, `entitled`, `canWrite`), `subscribe(_:)`, `events(_:)` (`CellEvent`, bytes decoded); `take`, `ask`, `pass(to:snapshot:)`, `decline`, `release`, `publish`, `submit`, `presence`, `ping`, `leave`, `close`. |
| `ClaimStore`, `Fence`, `StoredClaim`, `compareAndSet(held:record:expected:)` | The contract of §3. A fence is two integers in 0 … 2^53 − 1 (the range every host stores exactly); anything else is `ClaimStoreError.badFence`. |
| `MemoryClaimStore`, `SQLiteClaimStore` | The stores that provide it (below). |
| `SessionFrames.frameText(ofMessage:)` | `sessionFrameText` of §1, over the message's UTF-8 bytes. |
| `URLSessionSocketFactory`, `SocketFactory`, `HostSocket`, `SocketHandlers` | The socket behind a small interface; tests inject a fake. |
| `HostClock`, `SystemClock` | Monotonic and wall milliseconds and a timer. `SystemClock` reads `CLOCK_MONOTONIC`, which keeps counting while the device sleeps, and sleeps on the continuous clock. |

For a player, `ColophonListeningKit` builds the `listening.podcasts/now-playing` cell (§S12) on these hosts:
`NowPlayingSession` (the anchor, its translation, handoff by ask and pass, and one pause event per loss of the role)
over a `CellSession`, a `HomeStreamHost` and a `SQLiteClaimStore`. See [now-playing.md](now-playing.md).

**One serial queue per host.** Each host is an actor whose inputs arrive through one ordered stream
(`AsyncStream`) and run one at a time, in arrival order. A stream host's job never suspends. A cell
host's job may suspend to read the engine (`HostAccount.engine()`), but the next job starts only when it
ends, so actor re-entrancy never lets two jobs interleave over the endpoint; the work that runs beside the
jobs (a save in flight, the per-beat fence read, a delegation being signed, a rebuild) touches only the
host's own fencing state and hands its result back as a later job. Listeners are synchronous closures,
called between jobs; anything they do (a command, a frame, `accountChanged`, `stop`) is a later job, in
the order they did it. A command's caller resumes only after the listeners heard the events of the job
that ran it. Socket callbacks arrive on one serial delegate queue and reach the host in order.

**What is not public.** Nothing public hands out the engine, a raw signer, the endpoint, the stream client or an
account view, or lets a caller act on them outside a host's queue: the account behind `ColophonHostAccount`, the
endpoint and an injected client are internal, and the session's access for the hosts is `package`, not public and
not SPI (SPI is opt-in visibility, not access control). The modules ship as source in this one package (the
XCFramework carries only the Rust library), so `package` access is enforced for every app and crosses no boundary
a legitimate consumer needs. Checked from the compiler's view: `scripts/check-swift-hosts-api.py` reads the symbol
graphs `swift package dump-symbol-graph` emits (public and SPI symbols, extension blocks included) and fails on any
SPI symbol in `ColophonHosts` or `ColophonSession`, on any public symbol, relationship or signature of
`ColophonHosts` that names the engine, an endpoint, the stream client, an account view or the host access, and on any
change from the pinned surface (`swift/Tests/ColophonHostsTests/ColophonHosts.public-api`, generated from that graph).
And from outside: `swift/HostsClient` depends on the package as an app does, opens a cell host from a session with
the public API (its test runs), and each snippet in `swift/HostsClient/Refused` (the session's host access, with or
without an SPI import; the account, signer or endpoint behind a host; handing a host a stream client) must fail to
compile with an error naming what it reached for.

**History.** The head is read for `historyChanged` one read at a time (a request during a read runs one more after
it), and a sequence below the greatest one already given to `on_history` is discarded, whether it came from a read
or from a pass: the history the core is told never goes back.

**The engine.** The hosts' account keeps the `AccountEngine` handle of the session's current
`ColophonEngine` and takes a new one when the session opens another engine. Stream and endpoint calls go
straight to the handle, which serializes its own calls; they do not queue behind a long call on the
engine actor's queue (an endpoint reads the engine's gate, never its lock: bindings-05 §10).

**The socket.** `URLSessionSocketFactory` opens a `URLSessionWebSocketTask` (only `wss`, and `ws` to a
loopback address when `allowingLoopback` is set) in its own ephemeral session, never logs or reports its
URL, and reports `open`, every text message in order, and one end. Unlike a browser's `WebSocket`,
`URLSessionWebSocketTask` keeps the HTTP response of a refused upgrade on the task: its status and headers
reach the core through `on_refused` (the end-to-end suite shows a ticket the home never issued reported as
`refused 403`). The body is not available, so the answer's body is empty: a 429 or 503 is read with its
`Retry-After`, a 404 as unsupported, and a `403 refused:revoked` as an unrecognised refusal, which backs off
within the ticket budget (close 1008 still ends a live stream). A failure without a response is
`on_closed(None)`. `close(code:)` sends the code the step names (`CloseCode` is an open enumeration).

### 6a. The durable claim store

`SQLiteClaimStore(path:name:busyTimeout:)` keeps each cell's claim in one row of one table of a SQLite
database, through the system's `libsqlite3` (part of the OS; no dependency is added):

```sql
CREATE TABLE colophon_claims (name TEXT PRIMARY KEY NOT NULL,
  generation INTEGER NOT NULL CHECK (generation BETWEEN 0 AND 9007199254740991),
  seq INTEGER NOT NULL CHECK (seq BETWEEN 0 AND 9007199254740991),
  claim TEXT) STRICT
```

- **The compare-and-set** is one `BEGIN IMMEDIATE` transaction: read the row, compare, write, commit.
  `BEGIN IMMEDIATE` takes the database's write lock before the read, so of all the clients of one file
  (instances, processes, an app and its extensions sharing a container) exactly one is between its read
  and its commit at a time, and each compares against what the last commit left. A client that cannot
  take the lock within `busyTimeout` (5 s) fails the save with an error, never `stale`; the host treats it
  as a failed attempt and reads the held fence before trying again (§3).
- **Durability.** WAL mode with `synchronous = FULL` and `fullfsync = ON` (`checkpoint_fullfsync = ON`
  for checkpoints): a commit returns only after its WAL frames are synced with `F_FULLFSYNC`, which on
  Apple platforms also flushes the drive's cache, so `stored` survives a crash or power loss. In WAL mode a
  commit becomes visible to other connections only when it updates the WAL index, after that sync, so no
  reader can see a fence that could still be withdrawn (§3a, 1 and 2). `synchronous = NORMAL` would make a
  commit visible before it is synced and could lose the last commits on power loss; it is not used. The
  store checks that WAL and `FULL` are in force when it opens and refuses to open otherwise.
- **Failing closed** (§3a, 3). The database file is the store's alone: `sqlite_schema` must hold exactly the
  claim table and its primary key's index. Any other object (a trigger that could delete or rewrite the row, a
  view under the table's name, another table or index) is an error when the store opens and inside every read
  and write transaction, so one added later is found at the next read or save. Every write is read back
  inside its transaction and must equal what was written before it commits; anything unexpected rolls back.
  The table is `STRICT` and range-checked, and every read checks each column's type and range. A file that
  is not a database cannot be opened. SQLite's own tables (`sqlite_stat1` after `ANALYZE`, `sqlite_sequence`)
  are allowed: no statement can create a table under the `sqlite_` prefix, and a table carries no behaviour.
  The scan of `sqlite_schema` runs in every transaction rather than comparing `PRAGMA schema_version`: the
  scan reads two or three rows, and it checks what the schema is rather than only that it has not changed.
- **Settings are read back.** SQLite accepts an unknown or ignored pragma silently, so each connection sets
  the busy timeout (its result checked) and `journal_mode`, `synchronous`, `fullfsync`,
  `checkpoint_fullfsync` and `trusted_schema = OFF`, then reads every one back (and the busy timeout) and
  refuses to open unless each reports the value required. A client that cannot take the write lock within
  the busy timeout fails its save (a failed attempt to the host), and writes nothing.
- **File protection.** On iOS, iPadOS, visionOS, tvOS and watchOS the database, `-wal` and `-shm` files get
  `completeUntilFirstUserAuthentication`: readable while the device is locked after its first unlock. The
  open flag asks SQLite for it, and the store also sets the class itself on each file as it appears (the
  database at open, the `-wal` and `-shm` files after the first write) and reads it back before reporting
  success; a file that already has another class, stricter or none, is moved to it. On macOS nothing is set
  (a file's protection attribute there is not a data-protection class an app relies on). A device playing in the background with its screen locked
  must keep checking its fence every beat; under `complete` protection those reads would fail and the cell
  would fail closed (`store`) after three beats. A store whose reads fail does exactly that (tested by
  injecting the failure).
- Each instance is one client with two connections, each on its own serial queue (SQLite's calls block,
  and never run on the cooperative pool): one writes, one reads `load` and the per-beat `fence`, so a slow
  write does not delay a fence check. Several cells may share one file under different `name`s.

A store for other storage follows §3a. There is no file-and-lock or file-and-rename store: both designs
fail §3a (a lock that can be stolen; a commit visible before it is irrevocable).

### 6b. Suspension and the background on iOS

The host adds no machinery for the app's life cycle; the core's steps cover it, and the app's part is
small. What Apple documents (TN2277, "Networking and Multitasking"): a suspended app runs no code, and
the system may reclaim a suspended app's sockets at times it does not document; on resume an operation on
a reclaimed socket fails. An app with the `audio` background mode is not suspended while it plays, and
becomes eligible for suspension when playback stops. A background task (`beginBackgroundTask`) gives
limited time to finish work, not a way to keep a socket open.

- **Suspended.** Nothing runs: no frame is read, no tick or timer fires (timers on the continuous clock
  fire at once on resume if they fell due). The other members see the device go quiet: a holder lapses to
  them after `holderTimeoutMs` and one of them may take. On resume the host's pending timers fire and the
  socket reports its end (a failure, `on_closed(None)`), or the home's idle close; either way every cell
  hears `linkDown`, and the stream backs off and reconnects through its own steps. `CLOCK_MONOTONIC` kept
  counting, so the endpoint sees the true length of the outage, never a backwards clock; a holder that
  was out of contact is gated and then retakes or yields (§S6), as the offline journey shows.
- **Playing audio in the background** (the `audio` mode, an active audio session): the app keeps
  running, so the socket, the ticks and the beat continue, and the playing device receives an `ask` and
  can `pass` from the background. When playback stops the app may be suspended as above; an application
  that passes or releases the role should do so before it stops its audio session.
- **Locked by the application** (`ColophonSession.lock()`): the hosts cannot reach the engine, and a
  cell host is suspended exactly as above. This is the one state a cell host is in, intentionally,
  without a bound of its own: it lasts as long as the application keeps the session locked, and it
  ends when the user unlocks (the host resumes within a tick) or when the application closes or
  leaves the cell (`leave()` is bounded by its own deadline from the call, even while locked).
  Meanwhile its inputs are lost, not counted, and its tick is retried every second. The other members see the device go quiet and may take after `askTimeoutMs` or
  `holderTimeoutMs`. An app that keeps playing while locked is therefore one of two devices playing
  until it unlocks (the accepted fail-safe); one that does not want that passes or leaves before it
  locks. Nothing else is required at lock. After `unlock()`, call `HomeStreamHost.retryNow()` and the
  now-playing session's `resumed()`, as on entering the foreground: the next tick (within a second)
  or frame runs the endpoint, which hears the member that took and yields. A host that cannot use the
  engine while the session reports it open fails closed (§3, reason `engine`).
- **What an app does.** Call `HomeStreamHost.retryNow()` on entering the foreground (and on a network
  change), so the stream reconnects at once instead of waiting out a backoff; keep the existing poll timer
  while `polling` is true. Nothing else is required: the core's steps, not the host, decide when to
  reconnect, mint or lapse.

Not verified: these behaviours on an iOS device or simulator, and the protection class on a locked device.
The Swift suites run on macOS only.

### 6c. What was run

`scripts/test-swift-hosts.sh` builds a macOS slice of `colophon-ffi` and of the conformance crate and
the relay's home module (or takes them from `COLOPHON_FFI_LIB`, `COLOPHON_CONFORMANCE_LIB`,
`COLOPHON_HOME_WASM` and `UNIFFI_BINDGEN`), keeps private copies in `.build/hosts06`, and runs:

- `ColophonHostsTests` (`swift/Tests/ColophonHostsTests`), on macOS with the real `HomeStream` and real
  endpoints of a local account: `StreamHostTests` (the matrix of `stream-host.test.ts`, the socket
  factory refusing anything but `wss` or an allowed loopback `ws`, and a pass completing with an older head after
  a newer read, discarded), `CellHostTests` (that of
  `cell-host.test.ts`, every test also checking that no cell ever had two saves in flight),
  `ClaimFenceTests` (two clients of one storage opening in all six interleavings, a rebuild racing an
  open in all three, a superseded holder stopping within one beat, fences out of range, and the SQLite
  store: its compare-and-set across connections, eight clients of one file racing from one fence twice,
  two hosts on two connections opening at once, a restart from what it stored, failing closed on a foreign
  table, trigger, view, index or file before open and on a trigger added after it (while `ANALYZE`'s own
  table is accepted), every setting read back
  on both connections, a write that fails before its commit rolling back, a save that cannot take the write
  lock failing at the busy timeout, and a cell whose reads start failing failing closed with `store`),
  `FramesTests` (the adversarial matrix of `frames.test.ts`), `ShippingSurfaceTests` (the 9 `offset.json`
  cases through the shipping `sessionClockSample`, and no conformance name in the shipped package), and
  `EndToEndTests`.
- `swift/Conformance06`, a separate test-only package that links the conformance crate's artifact:
  every machine transcript (26), `wire/vectors.json` (19 frames, 20 scenario steps, 26 negative frames)
  and strict decoding. The root package neither links nor exports it.

`EndToEndTests` runs the five journeys of §4 against `relay/server.js` on Bun with the home module, each
member with its own `HomeStreamHost` over a real `URLSessionWebSocketTask` on loopback. Measured on one
Mac: from B's ask to A observing that it yielded about 1.2 ms, to B holding about 2 ms; a restarted holder
retakes after about 303 ms against `askTimeoutMs` 300; B sees A lapse 1.5 s after A's network is cut and
holds about 1 ms after its take; A yields about 15 ms after its network returns; the revoked member's frame
is dropped by B (`delegation`), the home ends its stream (`Blocked`, `AccessEnded`), and its next command
reports the stale view and then `entitled = false`. One difference from §4 journey 4: the stores take
250 ms per write, under the fast policy's `askTimeoutMs` (300). A holder whose pass is being written sends
nothing as holder meanwhile, so with a longer write the asker may take on its own once `askTimeoutMs` has
passed without a holder frame (§S5) and then receives the pass as a late pass; whether it does depends on
whether a beat happened to reach it in that window.

Not run: iOS, visionOS or a simulator (only a macOS slice is built), a real network, or a home other
than the reference relay. Not verified for the SQLite store: clients in separate processes (the tests use
several connections in one process, which take the same file locks), durability across a crash or power
loss (it rests on SQLite's documented WAL and `F_FULLFSYNC` behaviour, not on a test), reads on a
locked device, and the protection class set and read back on a device: that code is compiled only for the device
platforms, which the macOS suites do not run.

## 7. Kotlin (JVM and Android)

`com.luff.colophon.hosts` in `sdk/kotlin` is the same host layer for Kotlin, over the generated `HomeStream` and
`SessionEndpoint` of `colophon_ffi.kt`. The JVM module compiles it with `src/jvm` (the `java.net.http` socket, which
Android lacks); the Android library compiles `src/main` with its own Android pieces (`org.luff.colophon.hosts`: the SQLite
claim store, the clock and the wiring, §7.4). The WebSocket client both use is in `src/main` (§7.3). No dependency was
added: the JVM module still has JNA and kotlinx-coroutines only, and the Android library what it had.

### 7.1 The API

| Object | What it is |
| --- | --- |
| `HostAccess.of(session)`, `transportOf(session, home)` | An opaque access to a restored `ColophonSession` (only `account` and `member` are readable). Inside, the hosts use what §1's `HostAccount` names (the engine, read again for every call; the ticket call; an exchange pass, the session's own `syncNow`; the member key's raw signature), all `internal`: no public declaration hands out the engine, an endpoint, the stream client, an account view or a signer (`ApiSurfaceTest` pins this, §7.1 "The boundary"). Two session additions back it: `SessionWorker.streamCall` and `transportOf` (the application's own configured transport). |
| `HomeStreamHost(StreamHostOptions)` | `start`, `stop`, `status`, `polling`, `cursor`, `live`, `retryNow`, `historyChanged`, `attach`/`detach`, `sendSession(frame, lost)`, `on(listener)`, `onPass(listener)`; `carrier()` adapts it to `CellCarrier`. Options: access, home, `socket` (a `SocketFactory`, required), `transport` (default `HttpHomeTransport`), `clock`, `configure`, `cursor`, `saveCursor`, `dispatcher`. |
| `SessionCellHost.open(CellHostOptions, listener)` | `command(name, json): Deferred<Unit>`, `deliver`, `linkUp`, `linkDown`, `accountChanged`, `leave`, `close`, `phase`, `storedClaim`, `writePending`, `stats`. Options as in §1 (`persistRetryMs`, `persistTimeoutMs`, `persistAttempts`, `fenceCheckMisses`, `maxCommands`, `delegationMs`, `random`, `state`), plus `dispatcher`. Events are the `CellHostEvent` sealed class; failures are `CellHostError` with a `Code`. |
| `CellSession.join(options)` | `state: CellState` (`joined`, `holder`, `isHolder`, `gated`, `claim`, `state`, `seq`, `entitled`, `canWrite`), `subscribe`, `events` (`CellEvent`, bytes decoded); `take`, `ask`, `pass`, `decline`, `release`, `publish`, `submit`, `presence`, `ping` (each returns a `Deferred`), `leave`, `close`. Show the role as held only when `isHolder && !gated`. |
| `ClaimStore`, `Fence`, `StoredClaim`, `SaveResult`, `compareAndSet`, `MemoryClaimStore` | §3's contract with `suspend` calls; a fence is two integers in 0..2^53 − 1. |
| `Frames.sessionFrameText`, `frameCell`, `frameBytes`, `frameText` | §3's frame extraction, with the same adversarial matrix (`FramesTest`). |
| `HostClock`, `SystemHostClock`; `AndroidHostClock` (Android) | Monotonic and wall milliseconds and a timer (§7.4). |
| `SocketFactory`, `HostSocket`, `SocketHandlers`, `ColophonWebSocketFactory`, `JdkWebSocketFactory` (JVM) | The transport, §7.3. |
| `SqliteClaimStore`, `AndroidHosts` (Android) | The durable claim store and the Android wiring, §7.4. |

**The boundary.** The hosts keep the engine, the endpoints, the stream client, the account views and the member key's
signer to themselves, so that nothing acts on them outside a host's serial context or out of order, and so that the
member key is not offered as a general signer by mistake. Kotlin's `internal` compiles to public bytecode, so the
members that carry those objects are also synthetic, which Java cannot call either; `ApiSurfaceTest` checks every
member of every public class of the module, mangled names included, and `AndroidApiSurfaceTest` applies the same rules
(`src/surface`, shared) to the Android library's own classes. It exempts the generated bindings as one
package entry and otherwise only named members, each with its reason (the 0.5 `ColophonEngine.run`, `execute`,
`open` and `openCreated`, the 0.5 `KeyCustody`, and the application's own key providers read back from its
configuration); a new member that carries such a type fails it, and so does a listed member that no longer exists.
It also checks that Java code reaching for an internal accessor does not compile. This guards against misuse, not against a hostile embedder: the embedding application is the member's own and is trusted
with its key, and reflection on the JVM can always reach a library's internals, which is outside what the SDK can
prevent.

**One serial context per host.** Each host runs every job and every one of its coroutines on one serial dispatcher (by
default its own lane of `Dispatchers.Default`; a test passes a dispatcher it drives). A job is ordinary,
non-suspending code: it calls the endpoint and carries out the step, and nothing can run between two of its lines. The
work that suspends (a store save, a signature, a ticket request, a pass) runs as a coroutine on the same context and
comes back as a new job, so a suspension never lets another job interleave with endpoint state. Socket reports,
timers and calls from other threads only enqueue. Listeners are called on the host's context, between jobs; whatever
they call is a later job. A command is admitted (takes its place among frames, ticks and link changes) when `command`
is called, from any thread, and its `Deferred` completes after the events of the step that ran it reached the
listeners. A `ClaimStore` must not block its caller: `SqliteClaimStore` moves its I/O to `Dispatchers.IO`, one lane per connection.

Everything else is §2 and §3 as written: the same steps, effects in order, the acknowledgement only after the durable
write, single-flight fenced saves with a write deadline and bounded attempts, the reservation on open and rebuild, the
beat-by-beat fence check with three misses failing closed (and a stale save whose held fence cannot be read is a
failed attempt with the backoff; every stale save is charged, so a store that keeps answering stale ends in
`fail(store)` rather than saving without bound), the bounded command hold, `staleAccount`, `clockBackwards`,
`wrongView`, a new session number, `gated`, and `ask` answered by `pass` between live devices.

### 7.2 The JVM stores

The JVM module ships `MemoryClaimStore` (one record behind a lock; the compare and the write are one step for every
client sharing the object) and the `ClaimStore` interface. It ships no durable JVM store: the JDK has no embedded
database, a file-and-lock or file-and-rename design does not meet §3a (a lock can be stolen; a commit can be visible
before it is irrevocable), and a SQLite driver would be a new dependency. A desktop or server host supplies its own
store over storage that gives a linearizable compare-and-set. Android has the platform's SQLite, §7.4.

### 7.3 The transport

The host owns the socket's lifecycle through `SocketFactory.open(url, handlers): HostSocket` (`send(text, done)`,
`close(code)`; `done` reports, once, whether the message reached the connection) and `SocketHandlers` (`open`, `message`, `refused(answer)`, `closed(code?)`), reported from any thread. The stream client is only ever called on the stream
host's own queue: `status`, `polling`, `cursor` and `live` are what the host published after its last job, and a
cell's `sendSession(frame, lost)` puts the frame on the stream host's queue (frames keep their order) and returns
false at once when the stream is not live or `MAX_PENDING_FRAMES` (64) frames are already taken and not yet carried or
lost. A frame refused then is `Unsent(carrier)`, as in the JavaScript host; one
taken and then not carried (the socket ended first, or its send failed after it was queued) is reported afterwards as
`Unsent(carrierLost)`: every frame taken ends exactly once, carried or lost. Either is loss the endpoint is never told
of, as in the reference loop. The core's verified head is given to the stream (`on_history`) one read at a time on the
host's queue, and never below the last one given.
The host owns a socket before any listener hears of it, ignores reports from a socket it replaced, and `stop()` closes
the current socket at once from any thread, including one whose upgrade is still outstanding.

**The WebSocket client: the protocol in the core, the socket on the platform.** Shared logic is written once in the
Rust core and reached through thin platform adapters. For the stream's WebSocket that means two parts:

- **`colophon_core::v06::ws::WsClient`**, exported as `WebSocketClient` (with `websocket_target` and
  `websocket_default_config`): a sans-IO RFC 6455 client in the style of the core's other state machines. The host
  supplies the clock and 32 bytes from its CSPRNG (the upgrade key and every masking key are derived from them with
  SHA-256; they never leave the core). Inputs: `connected`, `received(bytes)` (any chunk, split anywhere), `eof`,
  `written(id)`, `write_failed(id)`, `tick`, `send_text(text)`, `send_close(code)`. Effects, in order: `Write { id,
  bytes }`, `Opened`, `Message(text)`, `Refused(status, headers, body)`, `Ended { code, failure }`, `Sent { id, ok }`
  (exactly one per send), `CloseSocket`; `deadline()` says when to tick. It owns every protocol rule: the upgrade
  request (`Host`, `Upgrade`, `Connection`, a 16-byte key, version 13; no `Origin`, cookie, extension or subprotocol,
  so no compression) and the strict, incremental reading of its answer (CRLF lines only, no NUL, no folding, token
  names, at most 100 headers, 8 KiB per line and 16 KiB in all; exactly one matching `Sec-WebSocket-Accept`, `Upgrade:
  websocket`, `Connection` naming `upgrade`, no extension or subprotocol; a refusal handed back with its status,
  headers and body by length, chunks or to the end, capped at 8 KiB, and with an empty body if it is larger, malformed
  or late); masking every client frame; the frame reader (1002 for a reserved bit, an unknown opcode, a masked frame, a
  fragmented control frame or one over 125 bytes, a length not in its shortest form or with its top bit set, a
  continuation with no message or a new message inside one, a close of one byte or with a code no peer may send; 1007
  for text or a close reason that is not UTF-8, checked over the whole message so a character may span fragments; 1003
  for binary; 1009 past 20,480 bytes, checked from the header before any payload is buffered, so a claimed length never
  allocates); the close handshake with codes (a code a client may not send is sent as 1000); at most one pong
  outstanding, carrying the latest ping; at most 256 writes outstanding; and every time limit as a deadline: the
  upgrade (60 s, from the client's creation, which covers name resolution, connecting and TLS), idle (120 s; the home
  pings every 20 s), a write the host has not completed (30 s: a half-open socket whose window stays full), the close
  handshake (5 s), and one fragmented message from first to last fragment (30 s, then close 1008, so a server cannot
  hold a message open by dripping a byte inside the idle timeout). Nothing panics, every buffer is bounded by its
  limits, and no effect or error carries the URL, the ticket or a key.
- **`ColophonWebSocketFactory`** (`src/main`, so the JVM and Android; about 300 lines): the platform adapter. It makes
  no protocol decision. It resolves and connects; wraps the socket in TLS; runs a reading thread that feeds every chunk
  to the core, a sending thread that performs the core's writes in order and reports each, and a timer at the core's
  deadline; and maps the effects to `SocketHandlers` and to each send's `done`. Every call into the core and the
  handling of its effects happen under one lock, so effects are carried out in order; the handlers are called under it
  and must not block.

**Why TLS stays on the platform.** Certificate trust is the platform's: the system store, enterprise and user
anchors, an Android app's network security configuration (pins, per-domain anchors, cleartext rules), revocation and
the platform's own updates to all of them. Carrying TLS in the core would mean a second TLS stack with its own trust
store, a new dependency, and behaviour that differs from every other connection the app makes. So the adapter uses the
process's default `SSLContext` (the trust `HttpsURLConnection` uses), sends the server name (SNI; an IP literal sends
none), sets the endpoint identification algorithm to `HTTPS` so the handshake fails unless the certificate matches the
URL's host (an `SSLSocket` does not check the name by itself), reads that setting back after the handshake and requires
a completed session, and on Android also requires the platform's default `HostnameVerifier` (the one
`HttpsURLConnection` applies) to accept it. There is no parameter or member for a trust manager, a socket factory or a
hostname verifier.

**Name lookups, addresses and the clock.** A host name is resolved within what is left of the core's upgrade deadline,
and the lookup is cancelled when the connection is dropped. On Android `AndroidHosts` gives the adapter the platform's
`DnsResolver` (asynchronous and cancellable: a cancelled or timed-out lookup returns at once, and an answer arriving
after it is ignored). The JVM's `InetAddress` can be neither bounded nor cancelled, so each lookup runs on its own
daemon thread that the connection waits for at most its time; a call that does not return is abandoned. At most four
lookups per factory hold a place at once, and a new one is refused only while four do. A place is freed when its call
returns, or after a quarantine of five minutes on the host clock if it never does: the bound is a rate, at most four
threads newly abandoned per five minutes per factory, and the factory always recovers. This trades a slow, bounded
thread leak under a permanently broken system resolver for availability; Android is unaffected, since its resolver
is cancelled with the connection. IP literals (IPv4, and IPv6 in brackets) are never resolved. The resolver gives
every address in its order; the adapter takes the first eight and tries them in turn under the one upgrade deadline,
each with an equal share of the time left, at least 250 ms (or all that is left, if less) and at most the connect
timeout, so an unreachable preferred address (an IPv6 route that drops packets) does not use up the others' time and
no attempt is too short to connect. A failed attempt's socket is closed, a close stops the loop, and TLS and the
upgrade run only on the socket that connected. Every deadline is timed on the factory's `HostClock`, which on Android
is the hosts' sleep-counting `AndroidHostClock`, so time spent asleep counts against the upgrade, idle, write and close
deadlines as it does for the core. The core's client is made from the URL itself, not from a target record, so the
`Host` header and request target it sends are always the parse of the URL the adapter connects to.

**`wss` only, and the tests-only loopback mode.** The core parses the URL (`ws` or `wss`, a host, a port, a path and
query; no user information, fragment or character a request line cannot carry); the adapter refuses every target that
is not secure before anything is resolved or sent, with a message that does not contain the URL. The journeys and the
instrumented tests reach a home speaking plain HTTP on this machine, so the adapter also has a mode that accepts `ws` to
a loopback IP literal (127.0.0.0/8 or ::1, connected to as that literal, never resolved; `localhost`, `10.0.2.2` and
every name are refused). It cannot be enabled from the public API, in a release build or any other: the only entry
points (`allowingLoopbackForTests`, and `resolvingForTests`, which resolves names for the TLS tests without changing what
is verified) are `internal` and `@JvmSynthetic`, so Kotlin outside the module cannot name them and javac refuses to call
them; the settings class and the connection class are private to their file, and the target's constructor is private
and its parser synthetic. The public constructor takes only a connect timeout. `ApiSurfaceTest` and
`AndroidApiSurfaceTest` check this on each artifact's classes, and that Java calling each entry point by its exact name
does not compile. Reflection, or a class an embedder places in the SDK's own package, can reach any library's internals;
that is outside what the SDK can prevent, and even then the mode only reaches the device's own loopback interface. The
core's `WebSocketClient` is public in the bindings, but it performs no I/O: it cannot open a connection, plain or not.
The wasm build exports `WebSocketClient` too, only because both binding crates are held to one surface-name list; it is
not a browser transport (a browser uses its own `WebSocket`).

**JVM: `JdkWebSocketFactory`** (`java.net.http.WebSocket`, Java 11; the module targets 17). Fragments are joined and a
message is bounded (64 KiB, the core's own bound). A refused upgrade is reported with its status and headers through
`refused`; the JDK discards the refused answer's body, so a `403 {"result":"refused:revoked"}` reaches the core as a 403
without a result, which backs off and mints again within the budget and the breaker rather than ending access at once
(a revoked member still learns it from its next pass, and close 1008 still ends a live stream). A close code the JDK
will not send from a client (1002) is sent as 1000 and the core is told its own code. Closing a socket still opening
drops the connection when the upgrade completes.

### 7.4 Android

The Android library compiles the hosts and the client of §7.3 and adds, in `org.luff.colophon.hosts`:

**`SqliteClaimStore`**, the durable claim store, on the platform's SQLite (`android.database.sqlite`). It follows §6a's
rules with these differences for Android:

```sql
CREATE TABLE colophon_claims (name TEXT PRIMARY KEY NOT NULL CHECK (typeof(name) = 'text'),
  generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation BETWEEN 0 AND 9007199254740991),
  seq INTEGER NOT NULL CHECK (typeof(seq) = 'integer' AND seq BETWEEN 0 AND 9007199254740991),
  claim TEXT CHECK (claim IS NULL OR typeof(claim) = 'text'))
```

- `STRICT` needs SQLite 3.37, newer than Android 13's, so the column types are checked by `typeof` constraints instead.
- **The compare-and-set** is one `BEGIN IMMEDIATE` transaction (`beginTransactionNonExclusive`) on the writing
  connection: settings and schema checked, the row read, compared, written (an upsert that must change exactly one
  row), read back and required to be exactly what was written, then committed; a stale save rolls back, anything
  unexpected rolls back and throws, and a client that cannot take the write lock within the busy timeout (5 s) fails its
  save, never `stale`.
- **Durability.** WAL with `synchronous = FULL`, set through the open parameters and read back: a commit returns only
  after its WAL frames are synced and becomes visible only then. Android's default for WAL is `NORMAL`, which makes a
  commit visible before it is synced. There is no `fullfsync` on Linux; `fsync` is SQLite's sync there.
- **Two connections, each configured and read back** (as §6a's writer and reader). The writer is opened with WAL and
  `synchronous = FULL`; Android runs a transaction on a database's primary connection, so that connection is configured
  inside a transaction (busy timeout, `trusted_schema = OFF`) and every write transaction reads all four settings
  (`journal_mode`, `synchronous`, `busy_timeout`, `trusted_schema`) back on it before it reads the row. The reader is a
  second database object opened read-only and without a journal-mode parameter: Android keeps exactly one connection
  for such a database (it pools connections only for one it runs in WAL itself) and does not change the file's journal
  mode from a read-only connection. The store sets the reader's busy timeout, `synchronous = FULL` and
  `trusted_schema = OFF` and reads all four back at open; every read also reports, in its own statement, the journal
  mode, `synchronous` and busy timeout of the connection that ran it and fails unless they are WAL, FULL and the
  configured timeout, so a read that ran on any other connection would fail rather than pass. On the emulator (API 36,
  SQLite 3.44.3) every read reported the reader's configured busy timeout, so every one ran on the one configured
  connection. Reads are serialised on one lane. In WAL nothing can block that reader while the store is open (an
  exclusive lock cannot be taken while its connections are), so the reader's own timeout is a bound that was not seen
  to fire; the waiting that was measured is the open's (below).
- **Reads take no write lock.** The JVM review asked whether reads should take one; they do not. A `BEGIN IMMEDIATE`
  read would queue the per-beat fence check behind every save of this store (one primary connection) and behind every
  other process's write, each waiting for its sync; under a busy store that is the path to three missed beats and a
  cell that fails closed for no fault of its own. `load` and `fence` are each one `SELECT` on the reading connection
  that reads the schema, the settings and the row in one snapshot: in WAL a reader neither waits for a writer nor
  blocks one, and it sees the last commit, which is synced before it is visible (§3a, 1). Measured on the emulator
  (§7.5): while another client held the write lock with an uncommitted write, 20 fence reads answered with the
  committed fence, the slowest in 4 ms, and the save waiting for that lock failed after 625 ms against a 600 ms busy
  timeout.
- **A corrupt file is kept, not replaced.** Android's default error handler deletes a database it finds corrupt and opens
  an empty one in its place, which for a claim store would silently reset the held fence. The store opens both objects
  with a handler that leaves the file alone, so the open fails (the emulator run checks a file that is not a database
  is refused and left byte for byte as it was).
- **Opening waits a bounded time.** Against a file another client holds in exclusive locking mode, the open fails after
  about 2.5 s (measured 2,553 ms with a 400 ms busy timeout): the first statement of a new connection runs under
  Android's own busy timeout (2.5 s) before the store's is set. It fails rather than hangs.
- **Failing closed.** Exactly the claim table and its key's index (SQLite's own `sqlite_` tables allowed): any other
  object, or a temporary one, is an error at open and in every read and write; each read checks every column's type and
  range and that the claim is UTF-8.
- **Where it lives, and Direct Boot.** `SqliteClaimStore.open(context, name)` keeps the file in `noBackupFilesDir` of
  credential-encrypted storage: outside Auto Backup and device transfer, since a restored backup would bring back an old
  fence. Credential-encrypted storage is readable from the user's first unlock after boot until the next reboot, also
  while the screen is locked (the counterpart of `completeUntilFirstUserAuthentication`, §6a), so a device playing in the
  background keeps checking its fence. Before the first unlock (Direct Boot) it is not readable: `open` refuses then,
  and also refuses a device-protected context; an app opens cells after `ACTION_USER_UNLOCKED`.

**`AndroidHostClock`.** Monotonic time is `SystemClock.elapsedRealtime()` (`CLOCK_BOOTTIME`), which counts deep sleep,
so an endpoint sees the true length of an outage and never a backwards clock. `System.nanoTime()` (the JVM clock, and
what Java's schedulers wait on) is `CLOCK_MONOTONIC` on Android and stops in deep sleep: a timer waited out in one piece
on it would be stretched by every sleep it spans. The clock's timers therefore wait in slices of at most 2 s and compare
`elapsedRealtime()` with their due time after each, so a timer fires at most one slice late once the device runs again.
No wake lock or alarm is taken.

**Doze and the background.** The hosts add no machinery for Android's power management; the core's steps cover it. In
Doze or with the screen off and no wake lock, the CPU is suspended and nothing runs: no frame is read, no timer fires,
and the other members see the device go quiet (a holder lapses to them after `holderTimeoutMs`). Doze also cuts the
app's network outside its maintenance windows. When the device runs again, the overdue timers fire within a slice, the
socket reports its end (a failure or the home's idle close 4008), every cell hears `linkDown`, and the stream backs off
and reconnects through its own steps; the endpoint, on the sleep-counting clock, gates a holder that was out of contact
and then retakes or yields (§S6). An app that plays in the background runs a foreground service (media playback), which
keeps the process and its network; it should pass or release the role before it stops playing. It calls
`HomeStreamHost.retryNow()` on entering the foreground and on a network change, and keeps its poll timer while `polling`
is true. The WebSocket adapter's deadlines are on the same sleep-counting clock.

**`AndroidHosts`.** The wiring an app needs, from a restored session, with nothing that hands out the engine, an
endpoint or a signer: `streamHost(session, home?)` (the session's own transport for tickets, `ColophonWebSocketFactory`,
`AndroidHostClock`), `claimStore(context, namespace, cell)` (one `SqliteClaimStore` per cell for the process) and
`joinCell(context, session, stream, namespace, cell, policy, state)`.

### 7.5 What was run

`scripts/test-kotlin.sh` builds the release library, checks the committed bindings, builds the conformance library
and checks its committed test-only bindings (`sdk/kotlin/src/conformance`), builds the home module, pins those three
files in `sdk/kotlin/build/native` (another checkout sharing the cargo target cannot replace them mid-run), and runs
every Kotlin test. The 0.6 host tests are `com.luff.colophon.hosts.*`:

- `ApiSurfaceTest` (5: no member reachable from Java in the module exposes a core object, the account adapter or a
  signer, outside the allow-list; Java reaching for the internal accessors does not compile; no public member enables
  the WebSocket adapter's plain-text mode, and Java calling its entry points does not compile; a Java application,
  `JavaHostUse`, opens a host; the Android library carries the hosts and checks its own surface),
  `JdkSocketTest` (1: each send over the JDK socket ends exactly once when the peer drops the connection),
  `StreamHostTest` (17), `StreamConcurrencyTest` (1: eight threads sending 300 frames each while the home sends 500,
  five rounds; every client call is on the stream host's own thread and each sender's frames are carried once, in
  order), `CellHostTest` (25), `ClaimFenceTest` (5: two clients opening in all six interleavings, a
  rebuild racing an open in all three, eight threads racing the memory store from one fence over 20 rounds, a
  superseded holder stopping within one beat, fences out of range), `FramesTest` (4), on the core's real objects with
  a manual clock, a driven dispatcher and fake sockets, transports and stores, as the JavaScript tests do.
- `WebSocketProtocolTest` (3), against a scripted server on loopback: a whole connection through the adapter and the
  core (the upgrade, fragmented text with a ping between, three masked sends each ending once, the server's close
  answered with its code), a refusal with its status, headers and body, and the URL policy the adapter enforces.
- `WebSocketDeadlineTest` (11), with a clock that moves only when the test jumps it: a connection stalled after TCP
  accept, in TLS, in the response head, and idle when open stays up in real time and ends when the clock passes the
  core's deadline; a blocked write ends at the write deadline with every send ending once; an unanswered close drops
  the socket at the close deadline; a resolver that never returns is entered only up to the bound (four) over 20
  attempts, each close returns at once, no reading thread is left waiting, and the same factory reaches the resolver
  again once the stuck calls return; a lookup cancelled before or while its worker starts frees its place (200
  rounds); a first address refused (`::1`) or unreachable (`192.0.2.1`) falls back to the next within the deadline,
  with TLS run once on the address that connected; four permanently hung lookups refuse a fifth until the quarantine
  passes on the test's clock, then a lookup succeeds; a list of 20 addresses is capped at eight (a live address eighth
  is reached, ninth is not); IPv4 and bracketed IPv6 literals never reach the resolver; a close during the address
  loop stops it; 240 failed attempts leave no descriptors open. `WebSocketProtocolTest` also checks that the core's and the
  adapter's errors for non-ASCII URLs name neither the URL nor its ticket.
- `WebSocketTlsTest` (4), against a TLS server in the test with certificates made in the test and the test CA as the
  process's default trust: a certificate for the name accepted with the name in SNI, and one for an IP literal; refused
  before any request is sent: another name, a wildcard for another domain, a name certificate for an address URL and the
  reverse, an untrusted authority, the platform's own trust without the test CA, an expired and a not-yet-valid
  certificate.
- The core's `v06::ws` tests (`crates/colophon-core/src/v06/ws_tests.rs`, `cargo test -p colophon-core v06::ws`): the
  protocol table carried over from the Kotlin client's (the upgrade: 26 answers, from a valid one in other cases to
  wrong, missing or duplicated headers, an extension or subprotocol, HTTP/1.0 and HTTP/2, folding, bare CR or LF, a
  NUL, too many or too long lines, an interim 100, refusals with and without bodies; frames: 56 cases, every reserved bit
  and opcode, masking, control-frame rules, shortest lengths, 2^62 and top-bit lengths, 20,480 and 20,481 bytes whole
  and in fragments, five kinds of bad UTF-8, UTF-8 split across fragments, binary, closes with and without codes, ten
  invalid codes, a bad reason, unsolicited pongs, data after a close); refusal bodies by length, chunks and to the end,
  cut off and late; the request; SHA-1 and the RFC's accept vector; targets; pings coalesced to one outstanding pong;
  sends masked with distinct keys, bounded in size and number, each ending exactly once, late acknowledgements ignored;
  the caller's close with each code and nothing reported after; every deadline, the dripped message included; every
  split of a whole exchange across two reads and byte by byte; and 40,000 deterministic adversarial streams and heads in
  random chunks, each ending once with no panic and every buffer within its bound.

- `ConformanceTest` (3): the 26 machine transcripts, the 9 `offset.json` cases and `wire/vectors.json` (frames,
  scenario steps and negative frames), strict decoding, and that no shipped source names the conformance surface.
- `HandoffTest` and `ScenariosTest`: the five journeys of §4 through the Kotlin hosts, each run twice, over the JDK's
  WebSocket client and over `ColophonWebSocketFactory` (its tests-only loopback mode). Real: the reference relay
  (`relay/server.js` on Bun with the Rust home module built from this tree, bound on a port of its own choosing, its
  standard error kept and shown when a test fails), the WebSocket client over loopback, both members'
  `ColophonSession`s and engines, their real exchange passes, ticket calls, delegations and revocation. Not real: a
  wrapper that rewrites the account's `https` name to the loopback address and can cut a member's network (it closes
  the sockets and fails requests), in-memory record media, `TestStore` (an in-memory claim store whose writes can be
  delayed), the relay's test clock, and, in `ScenariosTest`, a shortened policy (beat 400 ms, holder timeout 1.5 s,
  ask timeout 300 ms). All five journeys pass over both clients (on one Mac, over the core's client through the
  adapter: B's ask to A yielding 1.5 ms, to B holding 2.6 ms; a restarted holder retaking after 304 ms; B seeing A
  lapse 1,501 ms after its network was cut).
  In journey 4 each write takes 200 ms, below the fast policy's `askTimeoutMs` (300 ms): a holder sends nothing while
  its write is outstanding, and an asker that hears no holder frame for `askTimeoutMs` after asking may take (§S5), so
  with a 500 ms write the asker sometimes, correctly, takes instead of being passed to.

The Android library (`sdk/android`, `./gradlew -Pcolophon.abis=arm64-v8a`) is built with the hosts for `arm64-v8a`
(`scripts/test-android-hosts.sh` builds the native library for the one ABI it is given). Its unit tests on the JVM:
`AndroidApiSurfaceTest` (3: the artifact carries the hosts, the client, the store, the clock and the wiring, and not
the JDK socket; the surface rules over its classes, with one Android allowance, `AndroidSession.memberKeys`, the app's
own Keystore member key for its configuration; no public path to the plain-text mode) and `SleepCountingClockTest` (3:
a timer due during a jump of the sleep-counting source fires within one slice; none fires early; a cancelled one never
fires; a due timer runs on the timer thread).

The whole JVM suite, run with the libraries built from this tree and pinned: 193 tests, 192 passed and 1 skipped (the
opt-in performance test), none failed; the core's `v06::ws` tests: 13 passed; `colophon-ffi`'s tests,
the surface-name check of both binding crates included, all passed; `clippy -D warnings` is clean for `colophon-core`,
`colophon-ffi` and the wasm build. The Android library's unit tests: 89, 87 passed and 2 skipped, none failed.

**On an emulator.** `scripts/test-android-hosts.sh` on a headless, read-only copy of an arm64 AVD with Android 16 (API
36, SQLite 3.44.3), the native library built for `arm64-v8a` only, and the reference relay on the host machine
(reached through `adb reverse` on the device's own loopback, with the testing options for plain HTTP). All 16 host
tests passed:

- `SqliteClaimStoreTest` (11): eight clients of one file racing from one fence, 40 rounds, exactly one stored in
  each; a store in a second process of the app (`ClaimRaceProvider`, `:claims`, its own PID) racing this process's
  store over 40 rounds, exactly one stored in each (this process 34, the other 6); the claim surviving a reopen;
  both connections' settings read back and 50 reads each confirming the one configured reader; a file that is not a
  database refused and left untouched; a trigger, view, index or extra table refused at open, and a trigger, view or
  table added after open failing the next save, load and fence with nothing written; `ANALYZE`'s table accepted;
  planted rows of the wrong type, out of range or not UTF-8 refusing the open; the busy timeout and lock-free reads
  above; the open against an exclusively held file above; a write that fails before its commit rolling back; 200
  durable saves in order (about 0.8 ms each).
- `AndroidHostClockTest` (2): the clock is `elapsedRealtime()`, never behind `uptimeMillis()`, never goes back over
  200,000 reads; timers fire once, not early and on time, a timer longer than one slice included; a cancelled one
  never fires.
- `WebSocketOnDeviceTest` (2): on the platform's TLS (Conscrypt), a certificate for the name accepted with the name in
  SNI; another name, an untrusted authority and an expired certificate refused; fragmented text, a refusal with its
  body, a masked server frame (1002) and an oversized message (1009) through the adapter and the core.
- `HandoffOnDeviceTest` (1): two members in the app, each with its own session, stream host over the core's client,
  cell on `SqliteClaimStore` and `AndroidHostClock`. A takes and publishes, B follows; B asks and A passes its stopped
  position: A yielded 8 ms and B held 13 ms after B's ask, with A's position, and A sent no holder frame after its pass;
  B restarted from its SQLite claim, was gated, and retook after 320 ms against `askTimeoutMs` 300.

Fixed on the way: the journey first raced the subscriptions (B could miss A's first frames; it now waits for both
hellos, as the JVM journey does); the client dropped the socket at once after closing for a violation, and the reset
that caused could discard its close frame (it now waits for the server or the close deadline); Android's error
handler replaced a corrupt file (above).

Three older instrumented tests of the 0.4 session (`SessionInstrumentedTest`: `keystoreCreateWriteQueryRevokeAndColdReopen`,
`keystoreMaterialIsDeferredAndAPartialOrMissingIdentityFailsClosed`, `rejoinWithIncompleteKeystoreIdentityFailsClosed`)
fail on this emulator ("an owner controller provider is required for creation", and a session not ready); they and the
code they test are unchanged by this work and are outside it.

### 7.6 Not verified

On physical devices: Doze, App Standby and the network cut-offs around maintenance windows (the emulator does not
suspend its CPU, so a timer spanning a real deep sleep and a socket reclaimed during it were not observed; the clock's
slicing is tested with a source that jumps); process death while a save is in flight and durability across power loss
(they rest on SQLite's documented WAL behaviour with `synchronous = FULL`, not on a test); Direct Boot (the store's
refusal before the first unlock was not exercised on a locked device); vendor TLS stacks and OEM changes to SQLite or
its defaults; the Android Keystore member key on OEM hardware (these tests use software keys); and a real network or
a home other than the reference relay. Not run anywhere: the Android library on an x86_64 emulator or device (only
`arm64-v8a` was built), and API levels below 36.
