# Build profiles

Native Apple, Android and Rust server builds use `--release`: LTO with `opt-level = 3`.
The server-side Bun module, `colophon-home-wasm`, also uses this speed-focused profile.
The browser `@colophon/core` module uses `--profile release-wasm`, which inherits release
and sets `opt-level = "s"`; its artifact is
`target/wasm32-unknown-unknown/release-wasm/colophon_wasm.wasm`.
`js/scripts/build.sh` (also called by `scripts/package-release.sh`) and `scripts/test-js.sh`
select that browser profile. Native session benchmarks no longer need an optimization override.
Historical measurements below retain the optimization settings used at the time.

## Profile comparison (20 November 2026)

Quick local check on arm64 macOS 27.0.1, Rust 1.91.1, with default features, LTO and the
repository ARM AES/POLYVAL flags. The browser artifact is byte-for-byte identical under
the former `release` profile and the new `release-wasm` profile:

| Browser artifact | Former release (`s`) | release-wasm (`s`) |
| --- | ---: | ---: |
| Raw `colophon_wasm.wasm` | 10,078,708 bytes | 10,078,708 bytes |
| After wasm-bindgen 0.2.130 (`--target web`) | 8,911,168 bytes | 8,911,168 bytes |

Native `keys_performance` checks ran sequentially with `--ignored --nocapture --test-threads=1`:

| Check | Release overridden to `s` | Default release (`3`) |
| --- | ---: | ---: |
| Raw P-256 verification, median of three runs | 389.017 µs | 286.446 µs |
| WebAuthn verification, one run | 237.902 µs | 177.294 µs |
| 200-entry, 20-controller keyring replay, one run | 60.079 ms | 44.764 ms |

The raw P-256 comparison used three alternating runs of each compiled test binary, each
timing 2,000 verifications: `s` samples were 389.017, 425.347 and 379.545 µs; `3` samples
were 284.481, 884.974 and 286.446 µs. The median is 1.36× faster (26.4% less time), but the
large outlier shows host noise. These are local microbenchmarks, not mobile-device claims;
the keyring's original 20 ms budget remains unmet. All three performance checks passed
their existing regression limits at both optimization levels.

Rebuild each native variant with:

```sh
CARGO_PROFILE_RELEASE_OPT_LEVEL=s cargo test --release --locked -p colophon-core --test keys_performance -- --ignored --nocapture --test-threads=1
cargo test --release --locked -p colophon-core --test keys_performance -- --ignored --nocapture --test-threads=1
```

## Size of the browser module (26 December 2026)

Every first visit to a web page downloads the module, so `js/scripts/check-size.mjs` holds it to
a budget, about 5% over its size when the budget was last set. CI runs it after the build; run it
yourself with `npm --prefix js run check:size`. If it fails, look for what grew before raising the
budget: a new dependency, or generic code built once more for each type. Raise it in the change
that needs the room, and say there what the room is for.

Rust 1.100.1, wasm-bindgen 0.2.130, Linux x86-64, main at `f50af905`; bytes, gzip at level 9 and
Brotli at level 11. Each row adds to the one above:

| Step | Raw | gzip | Brotli |
| --- | ---: | ---: | ---: |
| Before | 22,153,632 | 4,520,468 | 2,738,637 |
| Without function names | 12,242,076 | 3,618,037 | 2,322,077 |
| `codegen-units = 1` | 11,373,291 | 3,470,518 | 2,254,002 |

Neither step made creating a library, writing 200 notes or opening it again measurably slower
(Node 22, nine alternating runs on a shared machine). Two that were tried and left out:

- `opt-level = "z"` takes gzip to 2,807,945 bytes, but opening took about a third longer and
  writing more than a quarter.
- `wasm-opt -Os` (Binaryen 134), on the module before both steps, makes it smaller raw (10,542,548 bytes)
  but larger over the network than removing the names alone (gzip 3,811,224).

The budget was raised on 27 December from 11,950,000 raw and 3,650,000 gzip to 12,580,000 and 3,840,000, for a
module of 11,979,783 and 3,658,116 (GitHub's build). The last two changes that took room are the
apps' own features (#288: 136,609 raw) and who follows a library (95,929). Compared function by function, the last one is its own code: no new dependency, and nothing
built again for each type.

Without its names a panic's stack shows `wasm-function[123]`. Each CI run on `main` and the
release lines keeps the same module with its names for 90 days (artifact `colophon-wasm-named-<commit>`): in the one of the
commit the app was built from, `wasm-objdump -x -j name colophon_wasm_bg.wasm | grep 'func\[123\]'` (WABT) says which function that is.

# A home under a crowd (5 December 2026)

The load driver (`relay/test/load/rush.js`, fixture from the ignored test `write_load_fixture`)
starts its own relay in a separate process and drives synthetic devices at it over real HTTP and
WebSockets, with real signed calls. The runs below copied one library (3 devices, 6 history
entries, members-only history, 4 records) to N slots, each at its own base, which flatters anything
a home caches by content, and every device shared 127.0.0.1. The fixture now writes distinct
libraries, one account each, and each device comes from its own client address unless
`--addresses` says otherwise. Each device of the rush opens the
app: reads the change feed, reads the records in one batch, writes one record, mints a stream
ticket and opens its stream; 429 and 503 are retried after `Retry-After` with a fresh call. Main at
`fe6ed8b`, release home module, Bun 1.4.4, a cloud container with 4 x86 cores (the relay uses one),
scheduler tick 2 s, every device from 127.0.0.1. One run each, so read the numbers as orders of
magnitude. Never run against a staging or production home.

| Libraries, all arriving at once | Until the last device was in | Device p50 | Worst event loop delay | Relay CPU |
| --- | ---: | ---: | ---: | ---: |
| 200 | 15 s | 11.5 s | 6.7 s | 14.6 s |
| 1,000 (admission off) | 78 s | 58.8 s | 23.7 s | 86 s |
| 1,000 (admission on, defaults) | 84 s | 63.8 s | 34.1 s | 93 s |

- **CPU is the limit, on one thread.** The relay ran at 100% of one core throughout. Per device:
  about 4 `access` calls (4.3 ms each), one `check_record` and, the first time a slot is touched,
  one `record_due` (29 ms), which is the largest single item (28.6 s of the 1,000 run).
- **Background work alone can saturate it.** 2,000 slots with no traffic at all: the first
  scheduler round (`record_due` on each slot) took 66 CPU-s and delayed the event loop by up to
  33 s. In an earlier run of 2,000 with traffic the home never recovered: over 18 minutes only 3
  devices got in, and the module ran `record_due` 22,851 times and `finish_head` 11,110 times. A
  round of per-slot settling took longer than the interval after which slots were due again.
- **Idle streams cost.** After the 1,000 rush, 1,000 open streams cost 8.3 CPU-s per 20 s (about
  40% of a core), all in `stream_standing` sweeps (every 5 s, per stream, over the slot's state).
- **Live fan-out under a rush.** One library's three devices on streams, one writing every 5 s,
  while 1,000 others arrived: write to `change` frame p50 1.2 s, worst 15.5 s; the pass after the
  frame 93 ms p50. Without a rush both are milliseconds.
- **Per-address limits refuse a crowd behind one address.** Most retries were 503 `Upload capacity
  exhausted` (`limits.bodyRequestsPerAddress`, 4 bodies at once per address): every device here
  shares 127.0.0.1, as a venue or a carrier NAT shares one address.
- **Admission does not add capacity.** It refuses forged and over-budget calls before the module
  runs and gives turns to HTTP requests, but the synchronous module calls of the scheduler and of
  first settles do not go through it, so it cannot keep the event loop responsive on its own.
  Capacity comes from cheaper module calls (state kept in the module) and more threads (slots on
  workers).
- **With the state cache and paced scheduler (PR 175), 2,000 distinct libraries, one address per
  device.** The event loop stayed responsive (worst delay 0.8 s with admission on, 2.4 s off; 64 to
  92 CPU-s for the rush) and 2,000 idle streams cost 16 CPU-s per 20 s. But only about 900 of 2,000
  devices got in: the rest were answered 403 `unavailable`, which they did not retry. The fixture
  creates library `j` at T0 + `j` s and the relay starts at the last one's time, so the older
  libraries' heads are past `headMaxAge` (300 s) at start, as after a home is down for minutes, and
  calls wait on the scheduler signing fresh heads. Two things follow: a slot call refused for
  `unavailable` (too few fresh heads) should answer 503 with Retry-After, as provisioning does, not
  403; and a home coming back must re-sign stale heads first, ahead of other scheduled work.

- **Rerun on main 5c55f4c (22 December 2026), state kept in the module.** Same container class (4
  x86 cores, Bun 1.4.4), admission on (defaults), one address per device, distinct libraries, 20 s
  hold, fan-out every 5 s. One run each.

  | Libraries at once | Devices in | Until the last was in | Device p50 / p99 | Worst loop delay | Relay CPU (rush) | Idle streams, CPU per 20 s |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | 1,000 | 1,000 of 1,000 | 63 s | 44.6 / 59.2 s | 1.2 s | 90 s over 85 s | 16.3 s |
  | 2,000 | 835 of 2,000 | 79 s | 59.2 / 73.7 s | 1.5 s | 96 s over 94 s | 17.7 s |

  At 1,000 every device got in (5 December: 84 s with admission on, worst delay 34 s). At 2,000 the
  1,166 that failed were answered 403 `unavailable` (stale heads, as above) and did not retry: that
  answer is still a 403. The relay used one full core for the whole rush in both runs. The largest
  module costs at 1,000 were `access` (20.4 s), `stream_standing` (19.3 s), `record_due` (17.4 s)
  and `finish_head` (13.7 s).

- **24 December 2026: transient refusals answer 503 with Retry-After, devices wait as told, stale
  heads are signed first.** Same container class, 2,000 distinct libraries at once, admission on,
  one run: 1,643 of 2,000 devices got in (22 December: 835), with no 403 `unavailable` left; the
  other 357 ran out of the driver's retries. The rush took 279 s (was 79 s, when most devices gave
  up at once) and used 308 CPU-s over 292 s: one core, saturated throughout. 2,000 libraries
  arriving together still do not fit on one thread; 1,000 do.

Reproduce:

```sh
COLOPHON_LOAD_FIXTURE=/tmp/load.json COLOPHON_LOAD_LIBRARIES=1000 cargo test --release -p colophon-home-wasm \
  --test v06_relay_load_fixture -- --ignored   # about 90 s: each library is its own account
bun relay/test/load/rush.js --fixture /tmp/load.json --libraries 1000 --hold-s 20 \
  --fanout-ms 5000 --fanout-writes 6 [--admission off] [--addresses 1]
```

# Colophon 0.5 (16 November 2026)

Native Rust `v05::engine::Engine`, the engine behind the 0.5 `AccountEngine` exports, with software keys.
Measured base commit: `25027b0a15960f436b95cb21accc01ca921999a0`, with the then-uncommitted benchmark.
The benchmark source and results are published in the commit that adds this file.
Apple M3 Max MacBook Pro (Mac15,9), arm64,
16 cores (12 performance, 4 efficiency), 64 GB RAM, macOS 27.0.1, Rust 1.91.1.
Then-current workspace release profile: LTO, `opt-level = "s"`, default features and repository ARM AES/POLYVAL flags.
Pressroom was asked for four threads and 8 GB and granted two threads; its normal lane worked without
the local-target fallback. Runs were sequential, after compilation. Fixtures, saved states,
software key objects and the expected account ID were prepared before timing.

**These numbers are from a loaded machine.** Start-of-case `uptime` one-minute loads ranged from
11.70 to 77.87; every stamp is in the [raw results](benchmarks/v05-2026-11-16.json).
Times are **median / worst of five runs**. RSS is the largest observed peak among five runs for each
case, in decimal MB, ordered cold / resumed / catch-up.

| Operation records | Cold (s) | Resumed (s) | Catch-up (s) | Requests (passes), every run | One stored write (ms) | Peak RSS MB: cold / resumed / catch-up |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2,000 | 0.857 / 1.011 | 0.221 / 0.227 | 17.424 / 21.346 | 1,807 (1) | 17.11 / 41.85 | 87.2 / 104.5 / 113.5 |
| 10,000 | 4.962 / 7.102 | 1.047 / 1.210 | 89.717 / 92.446 | 9,023 (1) | 30.86 / 88.76 | 408.2 / 454.2 / 475.0 |
| 100,000 | 47.377 / 54.048 | 19.622 / 25.794 | 795.814 / 874.884 | 90,209 (4) | 179.83 / 184.28 | 4,422.2 / 5,582.0 / 7,185.3 |

Each fixture has 64 authority entries, one retained home-appointment transition and 83 required blob
references. Each blob has three chunks and 131,089 synthetic plaintext bytes (10,880,387 bytes total).
The table counts immutable operation records: 83 blob publications and N−83 distinct saved-item captures,
from one writer in `reading.saved`. Only captures scale; authority, blobs and chunk sizes stay fixed.
Library files are N+314. This grows both history and projection size; it is a synthetic shape,
not the owner's personal data or a production trace.

Measurement boundaries:

- Cold: read a coherent host inventory manifest, `Engine::open` without saved state, software ECDH,
  `finish_unlock_epochs`, disk record reads, verification, decryption and folding. Resumed also reads
  sealed verifier/checkpoint/namespace parts generated by the fixture step before the measured runs,
  not by a previous measured run. Each uses a fresh process.
  “Cold” means no engine checkpoint or memo; OS filesystem caches are uncontrolled and warm.
- Catch-up: open the saved 10% prefix, then drive every exchange pass through the journeys'
  in-process `SimHome`, including its CPU work and storing returned records with file and directory
  `fsync`. Requests count all simulated wire calls. The saved prefix has no prior home cursor
  and holds all authority and blob chunks;
  no blob download throughput is measured. The timer omits the additional inventory, `advance`,
  `refresh` and unlock check that SDK workers perform before each exchange; the benchmark goes
  directly from opening to exchange. Fixture generation, checkpoint construction and home
  hydration from disk are outside the timer.
- Write: after resumed open, advance/refresh/record-due, prepare, software-sign, finish/verify/apply,
  write one record, sync its file and directory, and read it back. Checkpoint saving and home
  publication are excluded. The disk source is a benchmark host, not the native `FolderMedium` journal.
- RSS: Darwin `getrusage(RUSAGE_SELF).ru_maxrss` in a fresh child per case/run, sampled before the
  later write. This is whole-process peak RSS, including setup, allocator retention and the
  simulated home's resident files for catch-up. The fixture generator is a separate process.

**The 2,000-record case passes the supplied Mac limits**, including its worst samples:
cold 1.011 s < about 10 s; resumed 0.227 s < about 1 s; write 41.85 ms < about 100 ms;
maximum RSS 113.5 MB < about 300 MB. No engine fixes were made.

## Size of the Android library (27 December 2026)

`scripts/build-android.sh` builds `libcolophon_ffi.so` with one codegen unit and without symbol names. An app
can't count on Gradle for the second: it strips a library only where its own NDK is installed, and packages it
as it is otherwise. Rust 1.100.1, NDK 30, bytes:

| `libcolophon_ffi.so` | arm64-v8a | x86_64 |
| --- | ---: | ---: |
| Before | 34,990,968 | 37,751,576 |
| `codegen-units = 1`, `strip = "symbols"` | 19,644,072 | 24,586,928 |

`opt-level = "s"` as well takes arm64 to 17,004,720; left out, because its cost in time wasn't measured on a phone.
On arm64 the names alone were 11 MB. Of the code, the access rules' engine (Cedar) is the largest dependency added lately, about 1.7 MB directly.
x86_64 is for emulators: an app that ships only to phones can leave it out with `abiFilters`, and an app bundle
delivers each phone only its own.

## Limits

At 100,000 records, opens take tens of seconds, durable catch-up takes 13.1–14.6 minutes,
writes exceed 100 ms, and process RSS reaches 7.19 GB. Saved state is 189,884,865 bytes.
Resumed opens reread all N+65 authority/operation objects. They verify zero operation signatures;
2,000/10,000 decrypt zero payloads, but 100,000 decrypt all 100,000. Source inspection points to
[plaintext-memo pruning](../crates/colophon-core/src/v05/records.rs) during key installation
over the empty pre-load record set, above 65,536 imported payloads. The imported-memo high-water
mark now protects these payloads through empty and partial loads; the historical timings above
have not been rerun with that fix.
At 100,000, the write's refresh phase takes 157–172 ms; prepare/sign and finish each take about 2 ms.

Catch-up is serial, with one request in flight. For the 2,000-record case, the 1,807 requests
are 1 head GET, 1 pending GET, 5 change-feed pages of 500 entries, and 1,800 record GETs.
The fixture device already held all authority and blob chunks and 10% of operation records.
A genuinely new device makes more requests: it must fetch every record and every blob chunk.
At a 60 ms round trip, 1,807 × 0.060 s = 108.42 s (about 108 s) of latency alone;
adding the measured local work gives about 126 s. This was not measured over a network.
SDK exchanges stop a pass after 180 seconds, so a new device joining a library of a few thousand records
over a real network may need more than one pass, and a larger library will.

Phones, the wasm build and the FFI boundary were not measured. No existing cross-language benchmark
accepts this v05 fixture; the [v05 allocator benchmark](../crates/colophon-ffi/tests/v05_alloc_bench.rs)
calls the Rust export facade and builds its own 1,000-note fixture. Native folder
enumeration/journaling, secure-hardware keys, real networking,
first-screen rendering and checkpoint-save latency are also outside these numbers. No XCFramework
or AAR was built. Older tables below have different fixtures and boundaries.

Reproduce on this Mac with `bash scripts/bench-05.sh` (fresh fixture directory by default).
The measured invocation used `target/bench-05-20261116-b`; only that run is in the raw results.

## The home module's `record_due` (19 November 2026)

When nothing was due, `record_due` built its log note by trying every transition and veto the
home had ever held, and verified the whole history again for each. An account's pending objects
keep settled ones for ever, so the call grew with held objects × history: quadratic in the
account's age. It now shares one verification across all its `prepare_*` attempts and skips
transitions already recorded and their vetoes; it still parses the state and replays the history
(linear in the state). A unit test counts the note's work (every `verify_history` run and
`prepare_*` attempt, counted in the core) over 12 settled transitions (16 held transitions and
vetoes) and 2 pending ones: 33 history verifications and 18 `prepare_*` calls before, 2 and 2 after.

Times are one `record_due` call on a saved slot state that has nothing due, through the release
wasm module in Bun 1.4.4, in a fresh instance per run (the relay's own call path). Median / worst
of five runs, except the 300-transition "before" case, which is one run. Apple M3 Max MacBook Pro
(Mac15,9), 64 GB RAM, macOS 27.0.1, Rust 1.99.1. The machine was shared: one-minute load 6.6–7.5
for the first three rows and about 18–20 for the last.

| Saved state | State | Before (ms) | After (ms) |
| --- | ---: | ---: | ---: |
| Kill-loop schedule, round 0 (3 entries, 1 pending transition) | 124 KB | 49.3 / 76.8 | 38.7 / 64.7 |
| Kill-loop schedule, round 9 (9 settled: 6 activated, 3 vetoed) | 591 KB | 1,035.4 / 1,037.1 | 209.0 / 212.6 |
| Round 9 without vetoes (9 activated and final) | 534 KB | 788.2 / 804.5 | 160.6 / 161.4 |
| 300 settled transitions (activated and final), 1 pending | 10,377 KB | 96,527 (one run) | 3,468.8 / 3,496.0 |

The states are built by the kill loop's schedule (`v05_relay_kill`: a transition every three hours,
every third vetoed, then `activate` and `final`) driven straight through the module, without the
relay or its kills; the kill loop's own saved states measured 40 ms and 951 ms at rounds 0 and 9.
What remains is linear in the state: every call passes and parses the whole state, and
`record_due` replays the history once to find what is due.

## Session exchange scans and refreshes (0.5.4)

The Swift session's exchange refreshed the engine from the folder before every home, and each
change it brought in was reconciled twice: once by the folder watcher's refresh (the hint for its
own writes) and again by the refresh after the pass.

- An exchange still lists the folder before each home, but refreshes the engine from it only before
  the first home and, before a later home, only when the folder holds something besides what the
  session wrote since (a revocation, fork, head or record that another device or the file provider
  put there while an earlier home ran). A test counts two listings and no engine refresh or full
  reconcile for the second home of a pass with nothing external, and another injects a record
  during the first home and sees the second home receive it.
- The session keeps a folder mark: the listing the engine last read, and the paths it has written
  since (a replaceable `state/` or `heads/` path by its digest). A watcher refresh, or the refresh
  after a pass, lists once and reconciles only when the folder holds something the engine has not
  read or the engine holds something not yet shown. A hint during a pass that finds only the pass's
  own writes is left to the refresh after the pass. Any other phase than `ready`, a refresh that
  would supersede one in flight, and any failure take the full refresh as before.
- A refresh over a store that gives no versions reads each `heads/` file again (one per home) and compares
  its digest, because another program on the same files may have written it. A sync reads the deciding
  home's file once more, and writes it when the home has more of the history than it says.
- Each request no longer recomputes the home's base or searches every configured home for a head
  URL, and the engine's next step is fetched in the same gate as the answer before it, so a request
  enters the session gate once instead of twice.

Batched record transfer was a follow-up, not part of 0.5.4: on the 0.5 line a home moves records
one `GET` or `PUT {base}/records/{path}` at a time (spec 0.3 §8.2), and a home slot refuses the
plain relay's `POST {base}/records/batch`. On main a home serves batch reads with a call (relay
README, "Batch record reads"); batched record writes still need a call format first.

# Engine performance — Colophon 0.3
