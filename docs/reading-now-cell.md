# A `reading-now` cell: the second session workload (design)

**Status:** proposal for Colophon 0.6. Nothing here is implemented. It defines a second cell,
`reading.books/reading-now`, on the session machinery that `listening.podcasts/now-playing` already uses
([sessions §S12](../spec/colophon-0.6-sessions.md#s12-cell-listeningpodcastsnow-playing),
[now-playing-core.md](now-playing-core.md), [now-playing.md](now-playing.md)). The constraint is that it adds no
protocol: no frame kind, no field, no codec change, no host change. §8 lists what was checked against that.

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
   else from the durable `position` record. When the phone returns it yields, steps back, and what it knew
   reaches the tablet's application as "the phone stopped at page 215", which the person may accept.
3. **Both offline, then reconnecting.** On a flight the phone (holder) and the tablet both read. Neither is
   prevented (§S0 rule 1); each writes its own `position` records locally. On landing the records sync as usual
   (the newest report wins, §5). In the cell the phone returns as an out-of-contact holder and retakes or yields
   (§S6); the device the person is using asks for the role and, because it read locally, keeps its own place and
   publishes it; the other device's place is offered, never applied silently.

## 2. The cell

| | |
| --- | --- |
| Name | `reading.books/reading-now`, one per account |
| Policy | defaults (`fold` `latest`, `take` `free`), as §S12 |
| May join | a member whose terms hold a `records` entry for `reading.books` (§S1) |
| May hold | a member with `write` access to `reading.books` |
| State | the reading anchor (§4) of the holder |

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
| `request_playback` → `play` / `playLocally` / `declined` / `cancelled` | `request_reading` → `read` / `readLocally` / `declined` / `cancelled` | Same outcomes and waits |
| `PausePlayer{reason}`, once per loss of the role | `StepBack{reason}`, once per loss of the role | Same contract; the effect is "stop passive writes", not "stop output" |
| `ReadPosition` and the position provider | none | Dropped: every move is reported by `update`, so the machine always has the place |
| Pass: pause, read, publish stopped anchor alone, then `pass` with the same bytes once its `message` is seen | Pass: step back, publish stopped anchor alone, then `pass` with the same bytes once its `message` is seen | Same order and gate, minus the reading |
| `noStoppedAnchor`, `publishUnconfirmed`, asker latches | the same | Same |
| Take with last anchor re-stamped | Take with last anchor unchanged | Simpler |
| "Its own state" by provenance; `playLocally` then holding publishes own anchor | the same, with `readLocally` | Same; this is what journey 3 relies on |
| `OtherState{anchor, from}` (yielded state, late pass) | the same: "resume where `from` stopped" | Same |
| Only the holder writes passive `episode.position` | Only the holder writes passive `position` for the anchor's book | Same rule, scoped to one book |
| `HandoffPolicy` automatic / never | the same | Same |
| Kept anchor (`local_anchor()`) for restart | the same | Same |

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
  device seeding an anchor from a record uses `progress = round(fraction × 1,000,000)`, half away from zero.
- `page`: an integer token from 0 to 2^53−1, or `null` when the application has no page.
- `locator`: text under the same rule, or `null`. Its content belongs to the application (an EPUB CFI, a PDF
  page and offset); Colophon does not read it. A device that cannot interpret it uses `progress`.
- `reading`: a boolean.

Verdicts and their order are §S12's (size before parsing, syntax, duplicate name, not an object, unknown field,
missing field, wrong type, integer out of range, text rule, not canonical). `null` is a correct type only for
`page` and `locator`. A member that receives an anchor it refuses keeps the state the core gives it and does not
open it. Presence is the canonical JSON of exactly `{"label":…,"reading":…}`.

`conformance/0.6-sessions/reading-now-anchor.json` would carry the encodings and decode verdicts in the format
of `now-playing-anchor.json`, with the fraction conversions in place of the translations.

## 5. What is written durably, and by whom

Nothing in a session is history (§S0). The lasting place is the existing `position` operation of
`reading.books` (`id`, `fraction`, `page?`), written with the existing tool or kit command. No new kind.

- **Passive writes** (the place moved because the person read) are made only by the holder, or by a device
  for which handoff is unavailable (offline, read-only, not entitled), or for a book other than the anchor's.
  The machine exposes this as `writesPassivePosition`, the counterpart of `writesPassiveProgress`.
- **When.** On stepping back (so the passer records the stopped place the pass carries), on closing the book,
  on leaving the foreground, and at most every five minutes while reading. Never per page turn: the cell
  carries page turns, the journal carries resting places.
- **The new holder** writes nothing on receiving the role. It holds the passed place in the cell and kept
  locally, and writes at its own first stop.
- **Deliberate writes** (setting progress by hand, `setPlan`, notes) are unaffected by the role.
- **The locator.** `position` accepts additional properties and the reducer keeps unknown ones under the
  book's `extensions`, which `book(id)` returns. So a `locator` property on `position` survives today with no
  reducer change. An extension is only replaced, never dropped by omission, so a writer with no locator writes
  `locator: null`. Without a durable locator, the fallback after a take with no session state is `fraction` and
  `page`, which is exact for a page-tracked book and approximate for reflowed text.
- **Conflict.** The reducer orders reports and the newest wins, backwards included. After journey 3 the record
  may hold either device's place; the cell then holds the active device's, and its next stop writes it.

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
| Strict JSON reader for cell payloads | `crates/colophon-core/src/v06/now_playing/json.rs` (visibility only) |
| Durable records and commands | `crates/colophon-core/src/domains/books/`, `swift/Sources/ColophonBooksKit/Commands.swift` (`Position`) |

New (sizes are estimates against the now-playing counterparts):

| Piece | Where | Size |
| --- | --- | --- |
| Cell declaration | a §S13 in the sessions spec: policy, anchor and presence bytes, the role rules of §2 and §5 | ~70 lines of text |
| Anchor and presence codec | `v06/reading_now/anchor.rs` | ~200 lines (now-playing: 311) |
| Machine `ReadingNow` | `v06/reading_now/machine.rs`, `types.rs`; the contract of now-playing-core §3–§5 without readings, offsets and projection, plus publish coalescing (at most one anchor per 500 ms, trailing) | ~800 lines (now-playing: 2,033) |
| Bindings `ReadingNowCore`, `reading_now_decode_anchor` | `crates/colophon-ffi`, the wasm glue, `surface-names.txt` | ~350 lines |
| Vectors and generator | `conformance/0.6-sessions/reading-now-anchor.json`, `scripts/generate-reading-now-vectors.py` | ~250 lines of script |
| Rust tests | `tests/v06_reading_now_vectors.rs`, `_machine.rs`, `_endpoints.rs` | ~1,200 lines |
| JavaScript kit and tests | `js/src/reading/`, `js/test06/reading-now-*.test.ts`; `world.ts` takes the namespace and cell as parameters | ~400 + ~500 lines |
| Swift kit and tests | `ReadingNowSession` in `ColophonBooksKit` (which gains `ColophonHosts` and `ColophonKit` as dependencies), tests in `ColophonHostsTests` | ~500 + ~400 lines |

The machine is written separately rather than by generalising `NowPlaying`, so the first workload's code and
tests do not change before the tag (question 1).

## 7. Meeting the gate

The gate is "a second workload on the same cell machinery that survives the holder passing the role". The
property tested throughout is **no lost place**: for every pass, the bytes of the passer's final ordered `msg`,
the `pass` snapshot and the new holder's starting state are equal; and every place a device reached while it
held the role is the cell's state, or a later holder's, or was reported to an application (`OtherState`) and
written durably by the device that reached it.

Stage 1, Rust, in process (the pattern of `v06_now_playing_machine.rs` and `v06_now_playing_endpoints.rs`):

1. Vectors: every encoding and verdict of `reading-now-anchor.json`.
2. Scripted cell, virtual clock: the pass order and each fallback; a page turn during a pass; requests during a
   pass; lapse and take; displacement; restart with the kept anchor; stream down; coalescing. Each rule checked
   to fail when removed.
3. **Two real endpoints, the gate journey.** A holds and turns pages 1–5. B requests mid-session: A gets one
   `StepBack(passed)` and one `position` write at page 5; B is answered `read` at page 5 with equal bytes. B
   turns to page 9 and A follows each anchor. A requests back: B passes at page 9, A resumes at page 9. Assert
   the equalities above at both passes, exactly one step-back per loss, and no holder frame from a former
   holder.
4. Two endpoints: A is cut at page 5 and reads on to page 7; B takes at page 5 after `holderTimeoutMs` and
   reads to page 6; A returns, yields once, and B's application is given page 7 as `OtherState`.
5. Two endpoints, both cut (journey 3): both `readLocally`; on reconnection exactly one holder remains, the
   requesting device publishes its own place, the other's is offered, and neither is dropped.
6. Property test over random page turns, requests, link changes and restarts: one step-back per loss of the
   role, no pass without an ordered stopped anchor, every request answered once, no lost place.

Stage 2, JavaScript hosts over a real home (the pattern of `js/test06/handoff.test.ts` and
`now-playing-journey.test.ts`): the gate journey (item 3 of stage 1) through the kit's public API with two stream hosts, plus
the take after a cut network. Both cells are also opened on one stream at once, to show that two workloads
share a carrier and do not disturb each other's claims.

Stage 3, Swift: the same two journeys through `ReadingNowSession` in `scripts/test-swift-hosts.sh`, each stop
writing `Position` through `ColophonBooksKit` and read back with `book(id)`.

## 8. Does anything need a protocol change?

No. Checked: the session machine, codec and hosts carry opaque payloads and take the namespace, cell name and
policy as options; the home routes by the frame's own `namespace` and `cell`; a session-key delegation is per
namespace, so a device in both cells signs one more delegation through the existing path; the anchor is under
3 KiB against a `maxPayload` of 8,192; the durable side uses `position` as it is.

Three things did not fit cleanly. None is a wire change:

- **The cell registry.** §S1 says a cell is declared in "a fixed registry in the core". The code has none: the
  host supplies the name and policy, and `now-playing` is known only to its own machine. This design follows
  the code (a spec section and constants). Nothing stops a host opening the cell with another policy.
- **A take with no session state.** Sessions keep no history, so a device that joins after the holder vanished
  has the carrier's retained frame for `retainMs` and then only the durable record. "Exact place" after a take
  is therefore as good as the last passive write (§5), unlike a pass, which is exact always.
- **One cell, several books.** Audio is one at a time; reading is nearly so. A cell per book would need cell
  names derived from book IDs, which §S1's fixed declaration does not describe. §2 instead scopes the passive
  writer rule to the anchor's book (question 3).

## 9. Open questions

1. **A new machine, a generalised `NowPlaying`, or a kit with no core machine?** Recommendation: a new, smaller
   machine in Rust. Generalising risks the shipped workload before the tag; a kit-only cell would put role logic
   in each platform again, which now-playing-core §8 shows diverges.
2. **How much is the gate?** Recommendation: stages 1 and 2 are the evidence for the gate; stage 3 lands in the
   same release rather than a later one, since an application needs it to use the cell.
3. **One cell per account, or one per book?** Recommendation: one. It answers "what am I reading now", needs no
   derived cell names, and the scoped writer rule keeps a second book's progress safe.
4. **Does opening a book ask for the role, and do followers mirror pages live?** Recommendation: opening and
   deliberate navigation ask; mirroring is on by default and an application setting; `never` remains available
   as the handoff policy. Mirrored page changes and returning to the foreground never ask.
5. **The durable locator.** Recommendation: carry `locator` in the anchor now and write it as an extension
   property of `position`; make it a defined field in the next `reading.books` revision, outside this gate.
6. **Where the declaration lives.** Recommendation: §S13 of the sessions spec, normative for the bytes as §S12
   is, with the adapter contract in a `reading-now-core.md`.
7. **Passive write cadence.** Recommendation: stops and at most every five minutes (§5). Shorter intervals grow
   the journal for little gain, since a pass is exact and a take falls back at most one interval.
8. **`progress` in integer millionths.** Recommendation: yes. A float in a canonical payload invites
   disagreement between kits; a millionth of a book is finer than a line.
9. **Sharing the strict JSON reader and the cell command types.** Recommendation: widen visibility and import
   them from `now_playing` for 0.6; move them to a shared module afterwards, as a pure move.
10. **Should the registry of §S1 exist in code?** Recommendation: not for this gate. Record it as a known gap;
    when added it should reject a declared cell opened with another policy.
