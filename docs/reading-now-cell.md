# A `reading-now` cell: the second session workload (design)

**Status:** agreed design for Colophon 0.6; stage 1 (the Rust machine, codec, vectors and tests, §7) is
implemented; stage 2 (the bindings, the JavaScript kit and its journeys over a real home, and §S13 of the
sessions spec) is on the branch that follows it; stage 3 is not. It defines a second cell, `reading.books/reading-now`, on the
session machinery that `listening.podcasts/now-playing` already uses
([sessions §S12](../spec/colophon-0.6-sessions.md#s12-cell-listeningpodcastsnow-playing),
[now-playing-core.md](now-playing-core.md), [now-playing.md](now-playing.md)). It adds no protocol: no frame
kind, no field, no codec change, no host change. §8 lists what was checked against that; §9 records what was
decided.

## 1. What it is for

A person reads one book on several devices. The cell answers "which device is reading, which book, and where",
and moves that answer between devices: open the book on the tablet and it opens at the phone's exact place, and
the phone steps back.

Three journeys the design must carry:

1. **Handing over (pass).** The phone holds the role at page 212 of a book. The person opens the same book on
   the tablet. The tablet asks; the phone stops being the reader, publishes its stopped place, passes with the
   same bytes, and writes that place durably. The tablet opens at exactly that place and becomes the reader. If
   the phone still shows the book it follows the tablet's pages, or shows "Reading on the tablet".
2. **The holder vanishes (take).** The phone's battery dies mid-chapter. The tablet, which was following, asks,
   hears no holder frame for `askTimeoutMs`, and takes with the last anchor it applied. If the tablet was not in
   the session when the phone vanished it starts from the carrier's retained `state` (kept at most `retainMs`),
   else from the durable `position` record. That place may be up to one write interval old (§5), so the start is
   marked as last known and the application can say so ("Last known place: page 209"). When the phone returns
   it yields, steps back, and what it knew reaches the tablet's application as "the phone stopped at page 215",
   which the person may accept.
3. **Both offline, then reconnecting.** On a flight the phone (holder) and the tablet both read. Neither is
   prevented (§S0 rule 1); each writes its own `position` records locally. On landing the records sync as usual
   (the newest report wins, §5). In the cell the phone returns as an out-of-contact holder and retakes or yields
   (§S6). The device the person is using asks for the role for the place it is at ("here", §3): it keeps its own
   place and publishes it, and the other device's place is offered, never applied silently. A device that only
   has a record to go by shows it as last known, as in journey 2.

## 2. The cell

| | |
| --- | --- |
| Name | `reading.books/reading-now`, one per account |
| Policy | defaults (`fold` `latest`, `take` `free`), as §S12 |
| May join | a member whose terms hold a `records` entry for `reading.books` (§S1) |
| May hold | a member with `write` access to `reading.books` |
| State | the reading anchor (§4) of the holder |

**The declared policy is checked.** 0.6 has no cell registry in code (§8), so the machine refuses to start on
an endpoint whose policy is not the declared one: `fold` other than `latest` or `take` other than `free` is an
options error (`OptionsError::Policy`), and no cell is opened; the timings stay the policy's to choose. The
same check is owed for `now-playing` after the tag. A registry stays out of the gate.

**What the role means.** Two players at once are a fault; two devices showing one book are harmless. So the
role does not gate the screen. It arbitrates three things:

- **The answer.** The holder's anchor is the account's one current place. Followers never publish.
- **The passive writer.** Only the holder writes passive `position` records for the anchor's book (§5). This is
  what the role is really for: without it, a device left open on an old page keeps overwriting the newer place.
- **Who is followed.** A follower with the same book open may mirror the holder's page as anchors arrive.
  Mirroring is display only and never asks for the role.

A device that loses the role **steps back**: it stops passive writes for that book and stops publishing. It need
not close the book. Deliberate navigation on a follower (opening a book, turning a page, jumping) is a request
for the role, as pressing Play is in §S12. A device reading a different book from the anchor's keeps writing
that book's position: the role covers only the book the anchor names.

**A follower without write access** cannot hold. Its deliberate navigation is answered `readLocally`
(`readOnly`) at once and it never sends an `ask` or a `take`. It follows and mirrors as any other follower, and
it writes no passive position (it cannot write records).

## 3. Mapping to now-playing

Ordered lane (`msg` payload and snapshot) and presence lane, with the application-facing concepts of
[now-playing-core.md](now-playing-core.md):

| now-playing | reading-now | Same? |
| --- | --- | --- |
| Anchor as `msg` payload, snapshot, `take` and `join` state | Reading anchor in the same four places | Same carriage; different fields (§4) |
| `episode`, `show` (text) | `book` (text, the `reading.books` book ID) | Same text rule; one ID instead of two |
| `positionMs` | `progress`, `page`, `locator` | Different: a place in a book is not a time (§4) |
| `playing` | `reading` (the publisher was reading here; `false` is a stopped place) | Same meaning and use |
| `at`, `ratePermille` | none | Dropped: a place does not move by itself |
| Translation, `ping`/`pong` offsets, cap, re-stamping on take | none | Dropped: the anchor is used as received |
| Publish on play, pause, seek, rate and episode change | Publish on open, close, page turn, jump and book change | Same rule; coalesced (§6) |
| Republish every 30 s while playing | none | Dropped: it kept projections fresh. The endpoint's `beat` keeps liveness |
| Presence `{"label","playing"}` | Presence `{"label","reading"}` | Same rules, cadence and bounds |
| `request_playback` → `play` / `playLocally` / `declined` / `cancelled` | `request_reading(intent)` → `read` / `readLocally` / `declined` / `cancelled` | Same outcomes and waits; the intent is new (below) |
| `PausePlayer{reason}`, once per loss of the role | `StepBack{reason}`, once per loss of the role | Same contract; the effect is "stop passive writes", not "stop output" |
| `ReadPosition` and the position provider | none | Dropped: every move is reported by `update`, so the machine always has the place |
| Pass: pause, read, publish stopped anchor alone, then `pass` with the same bytes once its `message` is seen | Pass: step back, publish stopped anchor alone, then `pass` with the same bytes once its `message` is seen | Same order and gate, minus the reading |
| `noStoppedAnchor`, `publishUnconfirmed`, asker latches | the same | Same |
| Take with last anchor re-stamped | Take with last anchor unchanged | Simpler |
| "Its own state" by provenance; `playLocally` then holding publishes own anchor | the same, with `readLocally` | Same |
| `OtherState{anchor, from}` (yielded state, late pass) | the same: "resume where `from` stopped" | Same |
| Only the holder writes passive `episode.position` | Only the holder writes passive `position` for the anchor's book | Same rule, scoped to one book |
| none (the application writes progress itself) | `WritePosition{anchor}`: write this place durably now | New effect: the machine decides when (§5) |
| `HandoffPolicy` automatic / never | the same | Same |
| Kept anchor (`local_anchor()`) for restart | the same | Same |

**The intent of a request.** Pressing Play always means "continue where the account is". Navigation in a book
means one of two things, and only the application knows which, so `request_reading` takes it:

- `continue`, the default: the person opened the book and wants the account's place. A pass or a take answers
  `read` at the received place. Every kit exposes `continue` as what a request means when the application does
  not say; `here` is always asked for by name.
- `here`: the person is reading at this device's reported place (a page turn or a jump on a follower, or after
  reading offline). On gaining the role the device keeps its own place and publishes it; a different received
  place is delivered as `OtherState`. This is what journey 3 relies on. With no place reported it is `continue`.
  `here` never drops the holder's place: the holder writes it durably when it steps back, and it is offered to
  the person on the device they now read on (`here_never_drops_the_holders_place` in
  `tests/v06_reading_now_endpoints.rs`, by a pass and by a take).

Up to 16 requests may wait at once, and each keeps its own intent. When the role arrives, the **latest waiting
request's intent decides the place**, and every waiting request is answered with that one outcome. That holds
for every queue: requests that waited for a pass of this device's own to settle go on together under the
latest one's intent, whether the pass took effect or the cell failed first. A take that succeeds after its
request was cancelled is treated as a late pass: unless the state supplied with it was this device's own
place, the device holds the taken place stopped. Under the
rule of §5, this device's own place is written before a `continue` replaces it. Cancelling a request, or one
being refused for being one too many, never changes the intent of another
(`each_waiting_request_keeps_its_own_intent_and_the_latest_decides_the_place`).

**Two rules of its own.** A place can be stale in ways a clock-stamped position cannot, so the machine adds
two rules, found by the property test over real endpoints and pinned in `tests/v06_reading_now_machine.rs`:

| Rule | Test name |
| --- | --- |
| A holder that the core makes holder again (it renewed its claim) goes on from its own place. The state that comes with the renewal is the last anchor published, which a page turn still waiting for the publish interval has already left behind | `a_holder_made_holder_again_goes_on_from_its_own_place` |
| The state a device finds right after joining with its own kept anchor is that anchor, not the cell's place. It is not shown as the cell's, and a take from it is marked last known (§5) | `a_join_with_this_devices_own_anchor_is_not_the_cells_place` |

**Role rules both machines share.** `ReadingNow` is written beside `NowPlaying`, not by generalising it. So that
a later extraction of the common part is a pure move, each shared rule has a test of the same name in both
suites (`tests/v06_now_playing_machine.rs`, `tests/v06_reading_now_machine.rs`):

| Rule | Test name in both suites |
| --- | --- |
| Exactly one stop (pause, step back) per loss of the role, whatever the cause | `role_rule_one_stop_per_loss_of_the_role` |
| A pass is made only after this device's own `message` for the stopped anchor is seen, and carries those bytes | `role_rule_pass_only_after_the_ordered_stopped_anchor_is_seen` |
| A failed handover latches only its asker, until `holderTimeoutMs` | `role_rule_a_failed_handover_latches_only_its_asker` |
| A state is this device's own by provenance (supplied with its join or take), never by equal bytes | `role_rule_own_state_is_by_provenance_not_equality` |

## 4. The anchor

No clock is involved. A place is what `reading.books` already records for `position` (`fraction` in [0,1] and
an optional `page`), plus an optional opaque locator for applications that render the text.

```json
{"book":"<id>","locator":"epubcfi(/6/14!/4/2/10:42)","page":212,"progress":431250,"reading":true}
```

The canonical JSON (0.5 §2.1) of an object with exactly these five fields, all required:

- `book`: text under §S12's rule (1–1,024 bytes, not only white space, no control character).
- `progress`: an integer token from 0 to 1,000,000, the fraction of the book in millionths. Integers keep the
  bytes exact in every language, as §S12 does. The durable `fraction` is `progress / 1,000,000` in binary64; a
  device seeding an anchor from a record uses `progress = round(fraction × 1,000,000)`, half away from zero,
  clamped to 0 … 1,000,000 (a fraction that is not a finite number counts as 0).
- `page`: an integer token from 0 to 2^53−1, or `null` when the application has no page.
- `locator`: text under the same rule, or `null`. Its content belongs to the application (an EPUB CFI, a PDF
  page and offset); Colophon does not read it. A device that cannot interpret it uses `progress`.
- `reading`: a boolean.

Verdicts and their order are §S12's (size before parsing, syntax, duplicate name, not an object, unknown field,
missing field, wrong type, integer out of range, text rule, not canonical). `null` is a correct type only for
`page` and `locator`. A member that receives an anchor it refuses keeps the state the core gives it and does not
open it. Presence is the canonical JSON of exactly `{"label":…,"reading":…}`.

`conformance/0.6-sessions/reading-now-anchor.json` carries the encodings and decode verdicts in the format of
`now-playing-anchor.json`, with the conversions to and from a record (below) in place of the translations.

## 5. What is written durably, and by whom

Nothing in a session is history (§S0). The lasting place is the existing `position` operation of
`reading.books` (`id`, `fraction`, `page?`), written with the existing tool or kit command. No new kind.

**The rule.** A place this device reached is never dropped or overwritten while it is unwritten. Before the
machine replaces this device's place with another device's (a start it opens at, a page it mirrors), leaves
the role or the passive writer's part, or closes, it asks for the place to be written (`WritePosition`) if it
is this device's own and not known to be written.

The rule is structural, not a convention. The place, whose it is, what is known to be written of it and its
write deadline are private to one small type, `Keeper` (`v06/reading_now/place.rs`). The machine can read
them. It can change them only through the keeper's methods, and every method that could lose a place asks for
the write first; a path that assigned the place without that would not compile. The deadline is derived from
the place and is never stored on its own, so nothing can clear it: it ends when the place is written, or when
the reader moves on from it by reading.

- A place is this device's **own** when it reached it by its own reading: reported with `update`, or kept from
  its last run. A place it opened at because another device passed it, and a page it only mirrors from the
  holder, are the cell's, and are never this device's to write. Mirroring replaces the device's place: if the
  place before was its own and unwritten, it is written first.
- **Every own place has a deadline.** Whatever the device's role, a place it reached is asked to be written at
  the latest one write interval after it was reached, and at once at a stop. So a crash loses at most what a
  crash of the holder loses, and an application that keeps `localAnchor` (below) loses nothing.
- A device that could not reach the others and comes back as a follower of the same book stops being that
  book's passive writer. The write it had pending is made then.
- A page turned while a pass is under way, before the stopped anchor is ordered, travels with the pass: the
  stopped anchor is published again at that page and the pass waits for it. After the pass is issued it cannot,
  and stays this device's own place: it is written when the core reports the yield, which ends the role for
  good. It cannot be offered to the new holder as `OtherState` without a frame the session does not have; the
  new holder sees it as a newer record (the kits' contract, §6).
- A kept anchor restored at start is unwritten unless the durable record holds the same place: the last run may
  have ended before the write interval. The options carry both (`restoredAnchor`, the kept place, and
  `recordedAnchor`, the place seeded from the record), and the keeper compares them.
- **A place counts as written only when the application says the write was done.** Each `WritePosition` has an
  ID, and the application reports how it ended (`position_written(write, done)`). A failed write leaves the
  place unwritten: it is asked for again after 30 s and at the next stop. While a write's result is not known
  the place is not asked for twice. A failed write of a place the device has since left (it was replaced, or
  the session closed) cannot be asked for again by the machine, which no longer holds it: the application
  retries that write itself, with the anchor and fields the effect gave it.
- Until the cell has been opened the machine does not know whether this member may write records, and assumes
  it may: a write the account then refuses is not an error. Once the session reports a member that cannot
  write, nothing more is asked of it.
- **Passive writes** (the place moved because the person read) are made by the device that reached the place,
  and only for places it reached: the holder as it reads; a device that could hold but cannot reach the others;
  any device for a book other than the anchor's; and a follower of the anchor's book only for a page it turned
  to itself, never for the place it opened at or a page it mirrors. `writesPassivePosition` says whether this
  device is the writer of the reading the cell shows (the first three cases). The machine asks for each write
  with a `WritePosition` effect, so an adapter never decides when.
- **When.** On stepping back (so the passer records the stopped place the pass carries), on closing the book,
  on leaving the foreground (`flush`), on closing, at the latest five minutes after a place was reached (the
  **write interval**), and whenever the rule above requires it. Never per page turn: the cell
  carries page turns, the journal carries resting places.
- **The cadences are floors.** An application may slow them, not quicken them: a publish interval below 500 ms
  or a write interval below five minutes is refused at construction (`OptionsError::Interval`). Tests use a
  virtual clock, not shorter intervals.
- **The new holder** writes nothing on receiving the role. It holds the passed place in the cell and kept
  locally, and writes at its own first stop.
- **Deliberate writes** (setting progress by hand, `setPlan`, notes) are unaffected by the role.
- **Conflict.** The reducer applies reports in the order the engine admits them and the last one wins,
  backwards included. After journey 3 the record may hold either device's place; the cell then holds the active
  device's, and its next stop writes it.

**The locator and the fraction come from one operation, or the locator is dropped.** `position` accepts
additional properties and the reducer keeps unknown ones under the book's `extensions`, which `book(id)`
returns. But the reducer patches `fraction` and `page` and merges extensions separately, and an extension is
only replaced, never removed: a later `position` that carries no extension (written by hand, by an agent or by
an older application) leaves a newer `fraction` beside an older locator. So the place is written as one
extension property that repeats what it belongs to:

```json
{"id":"<book>","fraction":0.43125,"page":212,
 "readingNow":{"locator":"epubcfi(/6/14!/4/2/10:42)","page":212,"progress":431250}}
```

A device seeding an anchor from a record keeps the locator only when `readingNow.progress` equals
`round(fraction × 1,000,000)` and `readingNow.page` equals the record's `page`; otherwise it drops the locator
and uses `progress` and `page`. A writer outside the cell makes the locator stale by design: a progress edit
made by hand, or any `position` that does not carry the extension, moves the fraction and says nothing of the
locator, so the locator no longer describes the recorded place and must not be used
(`a_position_without_the_extension_leaves_an_older_locator_which_seeding_drops`).
The core does both conversions (`Anchor::position_fields`,
`Anchor::from_record`), so no kit repeats them. Tests in `tests/domain_books.rs` show the mismatch the reducer
allows, that two `position` operations arriving out of order leave both values from the same operation, and
that `book(id)` returns the extension.

**After a take with no session state** the place comes from the record and may be up to one write interval
old. A start carries `lastKnown: true` whenever its anchor is this device's own kept or seeded place rather than
one received from the cell, and the kit contract says to present it as the last known place.

## 6. What is reused, and what is new

Reused unchanged:

| Piece | Where |
| --- | --- |
| Session state machine, claims, pass, take, yield, resume | `crates/colophon-core/src/v06/session/mod.rs`, `types.rs` |
| Frame codec, sealing, session keys, freshness | `crates/colophon-core/src/v06/session/codec.rs`, `wire.rs`, `keys.rs` |
| Endpoint façade and its persist order | `crates/colophon-core/src/v06/session/endpoint.rs` |
| Cell and stream hosts, claim stores | `js/src/hosts/`, `swift/Sources/ColophonHosts/`, the Kotlin hosts; [hosts-06.md](hosts-06.md) |
| Home carrier | `relay/stream.js` and the home module; frames are routed by their own `namespace` and `cell` |
| Scenario vectors | `conformance/0.6-sessions/*.json` (payload-agnostic; none changes) |
| Strict JSON reader for cell payloads | `crates/colophon-core/src/v06/now_playing/json.rs`, widened to `pub(crate)`; no public surface changes |
| Cell-facing types (`CellCommand`, `CellView`, `CellOpened`, `Availability`, `Member`, `CodingError`) | `crates/colophon-core/src/v06/now_playing/`, already public, imported |
| Durable records and commands | `crates/colophon-core/src/domains/books/`, `swift/Sources/ColophonBooksKit/Commands.swift` (`Position`) |

New:

| Piece | Where |
| --- | --- |
| Cell declaration | a §S13 in the sessions spec: policy, anchor and presence bytes, the role rules of §2 and §5 |
| Anchor and presence codec, record conversions | `v06/reading_now/anchor.rs` |
| Machine `ReadingNow`, with the policy check | `v06/reading_now/machine.rs`, `types.rs`: the contract of now-playing-core §3–§5 without readings, offsets and projection, plus the request intent, publish coalescing (at most one anchor per 500 ms, trailing; a change of book or of `reading` is published at once) and `WritePosition` |
| Vectors and generator | `conformance/0.6-sessions/reading-now-anchor.json`, `scripts/generate-reading-now-vectors.py` |
| Rust tests | `tests/v06_reading_now_vectors.rs`, `_machine.rs`, `_endpoints.rs`; reducer tests in `tests/domain_books.rs` |
| Bindings `ReadingNowCore`, `reading_now_decode_anchor` | `crates/colophon-ffi`, the wasm glue, `surface-names.txt` |
| JavaScript kit and tests | `js/src/reading/`, `js/test06/reading-now-*.test.ts`; `world.ts` takes the namespace and cell as parameters |
| Swift kit and tests | a new target and product `ColophonReadingNowKit` (`ReadingNowSession`), depending on `ColophonSession`, `ColophonHosts`, `ColophonKit` and `ColophonBooksKit`; tests in `ColophonHostsTests` |

**Swift packaging.** `ColophonBooksKit` stays a records kit and gains no dependency on `ColophonHosts` or
`ColophonKit`. The session code is a separate product beside it. This is not how the listening kit is laid out
today: `ColophonListeningKit` is one target holding both the records commands and `NowPlayingSession`, and it
depends on `ColophonSession`, `ColophonHosts` and `ColophonKit`. Reading does not copy that; splitting the
listening kit the same way is a separate change.

**The kits' contract** (JavaScript in `js/src/reading/`, Swift to come) adds to [now-playing.md](now-playing.md)'s:

- Carry out `WritePosition` with `ColophonBooksKit`'s `Position` and the fields the core gives, and report how
  each write ended (`position_written`). A failed write of a place the session has since left is the
  application's to retry: no later effect will ask for it.
- Present a start with `lastKnown` as the last known place.
- A request is `continue` unless the application passes `here`.
- A record may be ahead of the cell. A page turned on the former holder after its pass was sent cannot travel
  with the pass (§5): that device writes it, and the new holder sees it only as a newer `position` record
  arriving through ordinary sync. An application that meets a record of the cell's book further on than the
  cell's anchor, written by another device, may offer it ("You were further on the other device") exactly as
  it offers an `OtherState`; it never applies it silently, and it is not an error.
- The member key signs this cell's own delegation at three moments: when the cell is opened, when its host is
  rebuilt, and at each renewal (an hour before the delegation ends, 24 hours by default). With a signer that
  asks the person, each is a request for this cell, separate from any other cell's (§8). Open the cell while
  the person is present.

## 7. Meeting the gate

The gate is "a second workload on the same cell machinery that survives the holder passing the role". It is
met by stages 1, 2 and 3 together: Rust, the JavaScript hosts over a real home, and Swift. Kotlin, the book
application's integration and a run on devices are not part of it.

The property tested throughout is **no lost place**: for every pass, the bytes of the passer's final ordered
`msg`, the `pass` snapshot and the new holder's starting state are equal; and every place a device reached while
it held the role is the cell's state, or a later holder's, or was reported to an application (`OtherState`) and
written durably by the device that reached it.

Stage 1, Rust, in process (the pattern of `v06_now_playing_machine.rs` and `v06_now_playing_endpoints.rs`),
in `crates/colophon-core/tests/v06_reading_now_vectors.rs`, `v06_reading_now_machine.rs` and
`v06_reading_now_endpoints.rs`:

1. Vectors: every encoding, verdict and record conversion of `reading-now-anchor.json`.
2. Scripted cell, virtual clock: the policy check; the four shared role rules; the pass order and each
   fallback; a page turn during a pass; requests during a pass; both intents; lapse and take; displacement;
   restart with the kept anchor; stream down; a follower without write access; coalescing; the write cadence.
3. **Two real endpoints, the gate journey.** A holds and turns pages. B requests mid-session: A gets one
   `StepBack(passed)` and one `position` write at its last page; B is answered `read` there with equal bytes. B
   reads on and A follows each anchor. A requests back: B passes, A resumes at B's last page. Assert the
   equalities above at both passes, exactly one step-back per loss, and no publish from a former holder.
4. Two endpoints: A is cut and reads on; B takes from A's last anchor after `holderTimeoutMs` and reads on; A
   returns, steps back once, writes its place, and B's application is given it as `OtherState`.
5. Two endpoints, both cut (journey 3): both `readLocally`; on reconnection exactly one holder remains, the
   device that asks "here" publishes its own place, the other's is offered, and neither is dropped.
6. Two endpoints, a follower with read access only: its navigation is `readLocally(readOnly)`, it sends no
   `ask` or `take`, and the holder is undisturbed.
7. Property tests. Against a scripted cell, over random inputs: one step-back per loss of the role, a pass
   only of the bytes last ordered, never two outstanding asks, every request answered once. Against three
   real endpoints, over random page turns, both kinds of request (also while another waits, so intents mix)
   and cut links, with the real five-minute write interval so that links come back before a pending write is
   due: at every pass, final message bytes = pass snapshot = new holder's start state = the start its
   application is given; at every step back, the place reached while holding is written; once every link is
   back, one holder that all agree on. And the invariant of §5: the harness follows every place a device
   reaches by its own reading, in any role, until that device moves on from it itself; when the place is
   instead replaced by another device's, or the device closes, it must be the state the role was passed
   with, have been delivered as `OtherState`, or have been given to be written by the device that reached it.

Stage 2, JavaScript hosts over a real home (the pattern of `js/test06/handoff.test.ts` and
`now-playing-journey.test.ts`): the gate journey (item 3 of stage 1) through the kit's public API with two
stream hosts, plus the take after a cut network. Both cells are opened on one stream at once, and the test
asserts that a take in one cell leaves the other cell's holder, claim and claim store untouched, and that a
member entitled to only one of the two namespaces cannot join the other cell (`notEntitled`) while its own
cell works.

Stage 3, Swift: the same two journeys through `ReadingNowSession` in `scripts/test-swift-hosts.sh`, each stop
writing `Position` through `ColophonBooksKit` and read back with `book(id)`.

## 8. Does anything need a protocol change?

No. Checked: the session machine, codec and hosts carry opaque payloads and take the namespace, cell name and
policy as options; the home routes by the frame's own `namespace` and `cell`; the anchor is under 3 KiB against
a `maxPayload` of 8,192; the durable side uses `position` as it is.

**A second cell means a second delegation, and with some signers a second prompt.** A session-key delegation
names one namespace (§S2), and each cell host makes its own session key, so a device that joins `reading-now`
beside `now-playing` signs one more delegation: when the cell is opened, again when its host is rebuilt, and at
each renewal, an hour before the delegation ends (24 hours by default). The hosts sign with the device member
key through `signRaw`, which asks the person nothing ([hosts-06.md](hosts-06.md) §3), so with the default
signer there is no prompt. An application that supplies a raw signer which does ask (a hardware key, a
biometric check) is asked once per cell at each of those moments, and must answer within the 30 s bound or the
open fails. The Swift kit's contract therefore says: open the cell while the person is present (when a book is
opened, not in the background), and expect one request per cell, not per account.

**Not observed on a device.** This is read from the host documentation and code. Nobody has watched a second
cell being opened on a device with a signer that asks.

Three things did not fit cleanly. None is a wire change:

- **The cell registry.** §S1 says a cell is declared in "a fixed registry in the core". The code has none: the
  host supplies the name and policy, and `now-playing` is known only to its own machine. This design follows
  the code (a spec section and constants) and checks the policy in the machine (§2).
- **A take with no session state.** Sessions keep no history, so a device that joins after the holder vanished
  has the carrier's retained frame for `retainMs` and then only the durable record. "Exact place" after a take
  is therefore as good as the last passive write (§5), unlike a pass, which is exact always.
- **One cell, several books.** Audio is one at a time; reading is nearly so. A cell per book would need cell
  names derived from book IDs, which §S1's fixed declaration does not describe. §2 instead scopes the passive
  writer rule to the anchor's book.

## 9. Decisions

1. **A new machine.** `v06/reading_now`, beside `NowPlaying`, which is not changed. The shared role rules are
   pinned by same-named tests (§3).
2. **The gate is stages 1, 2 and 3.** Swift is required for the tag. Kotlin, the application's integration and
   a device run are not.
3. **One cell per account**, the passive writer rule scoped to the anchor's book.
4. **Navigation asks; mirroring does not.** Opening and deliberate navigation ask for the role; mirroring is on
   by default and an application setting; `never` remains available as the handoff policy. Mirrored page
   changes and returning to the foreground never ask.
5. **The durable locator** rides in one `readingNow` extension property of `position` with the progress and
   page it belongs to (§5). A defined field is for the next `reading.books` revision, outside this gate.
6. **The declaration** is §S13 of the sessions spec, normative for the bytes as §S12 is, with the adapter
   contract in a `reading-now-core.md`.
7. **Passive write cadence:** stops and at most every five minutes.
8. **`progress` is integer millionths.**
9. **The strict JSON reader** is widened to `pub(crate)` only. The cell-facing types are imported from
   `now_playing`, where they are already public; moving them to a shared module is for after the tag.
10. **The registry of §S1** is not built for this gate. The machine's policy check stands in for it, and the
    same check is owed for `now-playing` after the tag.
