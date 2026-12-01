# Build profiles

For the multiplayer factory workload, see the [Foundry real-time benchmark](foundry-realtime.md).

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
- Each request no longer recomputes the home's base or searches every configured home for a head
  URL, and the engine's next step is fetched in the same gate as the answer before it, so a request
  enters the session gate once instead of twice.

Batched record transfer was a follow-up, not part of 0.5.4: on the 0.5 line a home moves records
one `GET` or `PUT {base}/records/{path}` at a time (spec 0.3 §8.2), and a home slot refuses the
plain relay's `POST {base}/records/batch`. On main a home serves batch reads with a call (relay
README, "Batch record reads"); batched record writes still need a call format first.

# Engine performance — Colophon 0.3

## Native session engine migration

### After merging the v03 review fixes

November 7, 2026, this merged `engine-sessions` worktree. Single sequential confirmation runs
on the same development arm64 Mac, Swift 6.4.2 release, JDK 17 (2 GiB test heap), and Rust 1.91.1
release/LTO/opt-level 3 with ARM AES/POLYVAL acceleration. Both adapters use the merged Rust core.
The compatibility column uses the previous BindingSessionCore through the current worker/provider;
it is not an untouched older binary. The engine column restores a member-protected `COLOENG4`
checkpoint with reducer schema 7 and validated author-key/epoch/authority bindings.

| Native session measurement | Swift compatibility | Swift engine | Kotlin compatibility | Kotlin engine |
| --- | ---: | ---: | ---: | ---: |
| 100k cold session reopen / checkpoint hit | 13,543.807 ms | 757.398 ms | 12,785.728 ms | 463.756 ms |
| 100k + 1,000 new immutable records | 14,785.222 ms | 789.140 ms | 22,815.439 ms | 456.958 ms |
| First passive podcast write after reopen | 31,631.109 ms | 5.333 ms | 30,511.383 ms | 11.411 ms |
| Notes write | 32,998.636 ms | 4.099 ms | 40,881.623 ms | 8.188 ms |
| Taupe-shaped open (no checkpoint) | 6.187 ms | 7.152 ms | 10.221 ms | 9.528 ms |

**The <150 ms checkpoint-open and <5 ms passive-write gates remain missed on both platforms.**
These are warm-process/filesystem, new-session-object measurements with software keys and memory
record bodies. They include private journal/cache filesystem I/O, inventory, FFI, signing,
publication/readback and receipt checks; fixture/store construction and hashing are excluded.
They are neither mobile launch measurements nor latency distributions. The oldest-supported-iPhone
<500 ms goal remains unmeasured. Small differences from the historical run below are not evidence
of a performance improvement or regression from one sample.

Both languages assert zero covered operation reads/verifications/decryptions/applications on the
100k checkpoint hit, exactly 1,000 of each for the independent suffix, and zero immutable reducer
applications for the passive write. Named queries, lazy ledger loading, bounded episode preparation,
provider deltas and delayed checkpoint saves remain active; no full historical materialization was
introduced into the ordinary engine session path.

The regenerated native Taupe fixture contains **20 immutable operations, one live slot, 9,991
history records and three authority records** after 10,000 samples: 21 opening operation/state
paths, 10,015 stored records. Nine bounded-clock anchors each retain a predecessor. It does not
include the final seek used by v03's separate Rust-only Taupe table below, which has 22 immutable
operations. Deliberate seek retention/reopen is covered by both native playback tests, the
1,030-tick engine regression and the cross-platform relay journey. The older three-path native
fixture below is retained only as historical evidence.

Reproduction remains `bash scripts/bench-sessions.sh` after the release native artifact build.
Raw merged logs/XML are `target/engine-sessions/{swift,kotlin}-{legacy,engine}.{log,xml}`;
[merged result data](benchmarks/engine-sessions-v03-merge.json) preserves all four columns.
Validation logs are in `target/engine-sessions/merge-validation/`. The historical native and v03
Rust tables below retain their original measurement boundaries and numbers.

### Before the v03 review merge (historical)

November 7, 2026, `engine-sessions` before merging the v03 review fixes. Actual `ColophonSession.restore()` and
`perform()` calls on the development arm64 Mac: Swift 6.4.2 in release configuration, Kotlin
on JDK 17 (2 GiB test heap), Rust 1.91.1 with release/LTO/opt-level 3. RustCrypto's accelerated
ARM AES/POLYVAL backends are enabled for both columns. These are single confirmation runs,
run sequentially after builds/tests. Process/JIT and filesystem caches are warm; **cold** means
new session/worker/engine objects, not a fresh OS process. No physical-device claim is made.

The before column uses test-only copies of the previous BindingSessionCore through the actual
session, holding the current worker/provider and current Rust build constant. It is a controlled
adapter comparison, not an untouched f5839c2 binary benchmark. That adapter has no persistent
engine checkpoint; the after column reopens a member-protected checkpoint written through the
session's `flushCheckpoint()`. The earlier Rust-only compatibility numbers below measure a
narrower boundary and must not be substituted for these end-to-end session measurements.

| Native session measurement | Swift before | Swift engine | Kotlin before | Kotlin engine |
| --- | ---: | ---: | ---: | ---: |
| 100k cold session reopen / checkpoint hit | 13,994.704 ms | 776.420 ms | 12,977.637 ms | 436.082 ms |
| 100k + 1,000 new immutable records | 17,433.904 ms | 841.964 ms | 22,875.502 ms | 429.806 ms |
| First passive podcast write after reopen | 31,243.455 ms | 5.911 ms | 30,283.626 ms | 14.966 ms |
| Notes write | 32,438.967 ms | 4.539 ms | 40,873.773 ms | 8.246 ms |
| Taupe-shaped open (no checkpoint) | 4.503 ms | 6.016 ms | 11.476 ms | 7.837 ms |

**The requested <150 ms checkpoint-open and <5 ms passive-write targets are missed on both
platforms.** Swift's checkpoint open is 18.0× faster than this session adapter baseline;
Kotlin's is 29.8× faster. Large compatibility views and ledger marshaling explain why the
before session numbers exceed the Rust-only adapter numbers. The small Swift Taupe case
regressed by 1.5 ms; engine/key-ticket setup has fixed cost. Do not infer mobile launch success
or steady-state/tail latency from one run. The oldest-supported-iPhone <500 ms target remains
unmeasured.

Both native harnesses assert **zero** covered operation reads, signature checks, decryptions
and reducer applications on checkpoint restoration. The independent 1% suffix run asserts
exactly **1,000** reads/verifications/decryptions/applications. Swift additionally asserts zero
immutable reducer applications for the passive write. Authority/ticket validation and current
key agreement still run. Passive preparation uses a single-episode projection; sessions no
longer build full namespace views or the complete ledger for launch/write receipts.

Fixture/store/key construction and content-version hashing are outside the timed region.
Inside are session journal/cache reads, path discovery and version inventory, FFI, checkpoint
opening/unlock, readiness publication, and (for writes) signing, private journal fsync, record
publication/readback and receipt checks. Records use built-in memory providers; private files
use the real filesystem. The 100k fixture has four domains; the 1,000-record suffix uses
explicit seeks. The historical Taupe shape follows one show, establishes one episode and publishes 10,000
passive samples: two immutable operations, one current live slot, and retained history evidence.
That pre-review fixture predates bounded-clock anchors; its path count and small-open timings
must not be presented as the merged implementation's measurements.
No first-screen rendering, secure hardware-key access or real folder-provider launch is timed.

Full path/version inventory, protected-cache decoding and known-path journal loading still
scale with record count. File providers still enumerate metadata during refresh/write; memory
providers implement complete change deltas. Explicit compatibility ledger/admin calls still
materialize history. Background checkpoint serialization is excluded from write latency;
records and pending-publication receipts are durable before `perform()` completes. See
[the engine](engine.md) for API behavior and [known issues](known-issues.md) for what remains.

Reproduce after building the native artifacts (use the environment paths from the handoff/task):

```sh
SKIP_VISIONOS=1 bash scripts/build-apple.sh
bash scripts/bench-sessions.sh
```

The script generates signed fixtures when needed and runs both modes sequentially. Raw logs and
JVM XML reports from this historical run are archived in `target/engine-sessions/pre-merge-benchmarks/`;
[the checked-in result data](benchmarks/engine-sessions.json) records the measured boundary and
numbers. Full validation logs are retained in `target/engine-sessions/validation/`.

## Colophon 0.3 — November 7, 2026, after review fixes

Measurements on the development arm64 Mac, Rust 1.91.1, release/LTO with
`CARGO_PROFILE_RELEASE_OPT_LEVEL=3`. These are single confirmation runs after build/test jobs
completed, with uncontrolled/warm filesystem caching. They are not mobile launch timings, medians,
tail-latency guarantees or secure-key access measurements. Raw logs are
`target/v03-validation/review-{bench-100k,storage-bench,storage-cold-suffix,taupe-bench}.log`.
These v03-branch results supersede that branch's earlier 0.3 measurements. They are preserved
as the reviewed Rust-only boundary, not a rerun of the merged native sessions above.

### 100k immutable operations

The four-domain fixture contains 100,000 immutable operations and 100,010 indexed records. The
1% suffix uses deliberate seeks, so it tests 1,000 new immutable records. Fixture generation and
listing construction are excluded. Checkpoint timings include storage-engine unlock; the optional
encrypted private-envelope encoding/decoding and native session UI are excluded.

| Measurement | Reviewed Colophon 0.3 | Earlier target |
| --- | ---: | ---: |
| Full rebuild including unlock | **1,377.192 ms** | <1,500 ms, met |
| Unchanged checkpoint open including unlock | **124.977 ms** | <100 ms, missed |
| Local immutable write, software sign, memory persistence and apply | **1.007 ms** | <2 ms, met |
| In-memory checkpoint plus 1,000 new operations | **136.695 ms** | <100 ms, missed |
| Fresh-process disk checkpoint plus 1,000 new operations | **142.493 ms** | <100 ms, missed |
| Checkpoint serialization | 106.635 ms | No gate |
| Lazy 50-operation history page | 6.106 ms | No gate |
| Independent 128-record audit | 34.062 ms | No gate |

The checkpoint is **26,389,480 bytes**, using `COLOENG4` and reducer schema 7. It includes
validated author-key/epoch/authority bindings and a map for live generation/digest witnesses.
The earlier 0.3 checkpoint was 25,589,380 bytes, with unchecked key/epoch fields and no persisted
live high-water witnesses. Current restoration validates these bindings. Both unchanged and
suffix opens miss the earlier 100 ms target; no claim is made that those timing gates remain met.

Unchanged restoration reads, verifies, decrypts and applies **zero** operation records, while
still authenticating and scanning the cache/index. Both suffix runs read/verify/decrypt/apply
exactly **1,000** operations. Full rebuild verifies/decrypts/applies **100,000** operations.
History fetches 50 payloads and retains 11,539 cache bytes. RSS was not remeasured.

The storage harness now also publishes a live sample followed by a deliberate seek over the full
100k base and its suffix. It asserts **one retained predecessor, three signature verifications,
and two immutable applications**, with no prefix replay. This correctness assertion is separate
from the timed 1,000-operation suffix and does not change its saved fixture.

The compatibility `Library` benchmark uses the same fixture but a different API/cache boundary:
**1,595.063 ms** full rebuild, **1,223.594 ms** cold checkpoint open (still verifying/decrypting
records), and **97.020 ms** warm restore after verification/decryption. A passive podcast write
including signing/merge takes **96.795 ms**, with zero immutable reducer applications; a quieter
notes write takes **0.567 ms**. Before the engine migration, native sessions used this adapter. Removing unchanged record-body
reads does not remove its projection/merge CPU cost.

### Taupe-shaped passive playback, then deliberate intent

The workload follows one show, establishes one episode, publishes **10,000 passive samples**, and
then performs a **deliberate seek through Engine**, explicitly referencing the observed position.
Both layouts must retain any required predecessor, apply the seek and reopen at position 3.
The live case asserts one predecessor copy and two incremental immutable applications. This fixes
the old passive-only harness, which could not reveal lost intent or retention-triggered replay.

Each timed cold open creates a new storage engine without a checkpoint, authenticates authority,
unlocks keys and verifies/decrypts opening records. Source maps/listings and fixture generation
are excluded; first UI/query rendering is not timed. Sample-write timing excludes the final seek
and its correctness checks. This is a synthetic shape comparison, not a production Taupe trace.

| Measurement after final seek | Immutable samples (layout 1) | Live samples (layout 2) |
| --- | ---: | ---: |
| Immutable `ops/` records | 10,003 | **22** |
| Current `state/` slots | 0 | **1** |
| Append-only `history/` records | 0 | **9,991** |
| Opening operation/state paths | 10,003 | **23** |
| All stored records, including authority/evidence | 10,005 | **10,017** |
| Cold open | **124.812 ms** | **4.989 ms** |
| Total passive-sample write time | 4,147.377 ms | 5,961.259 ms |
| Opening operation signatures/decryptions | 10,003 | **23** |
| Immutable reducer applications | 10,003 | **22** |

Opening paths shrink **434.9×**; this cold-open run is **25.0× faster**. The old claims of three
opening paths and two immutable operations no longer apply. The bounded-clock rule creates nine
immutable sample anchors, retaining each preceding live head, and the final seek retains another
head. The 9,991 other sample envelopes remain in `history/`; all 10,000 samples retain signed
evidence, with copies where dependencies require them. Total files and publication work do not
disappear. Legitimate out-of-order immutable arrivals can still require replay; these assertions
cover append-order retention of observed live heads, not arbitrary history reordering.

### Swift-side comparison supplied by Marginalia

Committed `apps/apple/docs/verification.md` at Marginalia HEAD
`6c29f3ea12ce4768c31dad39a8eeddd975e8dad0`, in the layout-2 acceptance record associated with the
`b93cc923` work, reports this separate **50,000-record** host benchmark:

| Swift Replica mode | Cold read | Persisted verified-cache read |
| --- | ---: | ---: |
| Legacy layout | 55,720 ms | 1,324 ms |
| Layout 2 | 13,799 ms | 710 ms |

Those persisted reads reopened/signature-checked zero old operation records; the layout-2 case
excluded 37,500 sibling-namespace records. They used fresh Replica objects on a Mac with uncontrolled
filesystem caching, not physical iPhone launches. The workload, cache representation and I/O boundary
differ from the Rust tests above; these are contextual comparisons, not a measured cross-language
speedup. At the 0.3 baseline, Rust native sessions used the compatible `Library` adapter, not persistent
storage-engine checkpoints. Their incremental-refresh tests asserted zero unchanged record-body reads.

Reproduce the 0.3 runs:

```sh
CARGO_PROFILE_RELEASE_OPT_LEVEL=3 cargo build --release --offline -p colophon-core --examples
# Loads an existing fixture, or generates it when absent; generation is excluded.
target/release/examples/bench 100000 target/v03-validation/100k.records
target/release/examples/storage_bench target/v03-validation/100k.records
target/release/examples/storage_bench target/v03-validation/100k.records --cold-suffix
target/release/examples/taupe_bench 10000
```

The storage harness writes its temporary checkpoint/suffix files in `/tmp/colophon-engine-v2*`
(the historical harness filenames are local scratch paths, not the protocol version). The cold-suffix
command is a separate process. Historical measurements below are retained with their original scope.

## Engine3 final verification

Engine3 preserves all storage-backed desktop timing gates with reducer schema 4, authenticated
contexts, evidence/alternative projections, identity reservations and the lazy blob interface.
Final single-run measurements on the same synthetic four-domain 100k fixture, release opt-level 3:

| Measurement | Engine3 final | Target |
| --- | ---: | ---: |
| Full 100k rebuild including unlock | **1,391.915 ms** | <1,500 ms, met |
| Fresh-process disk checkpoint open plus 1,000 new operations | **95.297 ms** | <100 ms, met |
| Local write including software sign/persist(memory)/apply | **0.872 ms** | <2 ms, met |
| Unchanged checkpoint open including unlock | 73.696 ms | <100 ms, met |
| In-memory checkpoint plus 1% suffix | 90.937 ms | <100 ms, met |
| Checkpoint serialization | 90.190 ms | Host schedules persistence |
| First lazy 50-operation history page | 4.533 ms | No numeric gate |
| Independent 128-record audit | 34.142 ms | No numeric gate |

The checkpoint is 19,249,071 bytes. Work counters remain 100,000 verified/decrypted/applied for
full replay, zero fetches/verification/decryption/reduction for unchanged restoration, and exactly
1,000 for either suffix. The history page fetches only 50 payloads and retains 11,539 cache bytes.
The final cold disk process peaked at **128,581,632 bytes (122.6 MiB)**. The main harness peaked
at 358,203,392 bytes; unlike the independent cold run it also retains the fixture in memory.

The compatibility `Library` harness was separately rerun: 1,644.314 ms full rebuild,
1,245.521 ms checkpoint cold open (which still redoes historical cryptography), and 771,817,472
bytes peak process RSS. These are not the storage-backed engine's timing gates; apps must opt
into `Engine<RecordSource>` for the fast cold-open path. The native session remains the compatible
Library adapter. No 100k-import, large-blob throughput, mobile timing or production-library claim
is made by this existing workload.

Logs and the Python `os.wait4` RSS harness are in `.build/engine3-validation/`. `/usr/bin/time -l`
finished an earlier benchmark but then failed its sandbox-restricted `sysctl` query; it was replaced
by the documented child-resource method. These are single confirmation runs with warm filesystem
caches, not medians or tail-latency promises. Earlier measurements below are retained for history.

## Relay sync benchmark

November 7, 2026 (blobs branch). A local store of 100,003 records already in sync with a relay;
one new record is appended, then a pass runs. Release builds on the development Mac.

| Pass | Swift (`MemoryRecordStore`, in-process relay) | Kotlin JVM (`MemoryRecordStore`, reference Node relay) |
| --- | ---: | ---: |
| New process: load cursor + remote log, list, push 1 | 577 ms | 228 ms |
| Warm pass in the same process, push 1 | **26 ms** | **21 ms** |
| Local record bodies read | 1 (plus a one-time genesis check) | 1 (plus a one-time genesis check) |
| Whole-store reads (`read()`) | 0 | 0 |

Before this change every pass read every local record and rewrote the whole remote map. The new
process cost is dominated by loading 100k remembered remote paths; it is paid once per launch.
Reproduce with `COLOPHON_SYNC_BENCH=1 bash scripts/test-swift.sh -c release --filter
incrementalSyncPassIsProportionalToTheChange` and `COLOPHON_SYNC_BENCH=1 sdk/android/gradlew -p
sdk/android testDebugUnitTest --tests '*SessionBlobTest.incrementalSyncPass*'` (the Kotlin run
first pushes 100k records to the Node relay, about 30 minutes). Default runs use 5k/2k records and
assert the same work counters.

The storage-backed 100k gates were rerun after the schema-5 changes on a shared, loaded machine,
alternating with the previous commit's binary: rebuild 1,382–1,451 ms (previous 1,417–1,480),
local write 0.91–0.96 ms (previous 0.99–1.09), fresh-process disk checkpoint + 1% 99.5–107.2 ms
(previous 97.7–104.7 ms in the same session; 95.3 ms on the quieter November 6 run). No regression
was measured; the <100 ms cold gate is at the noise floor of the current machine load.

## Four-domain merge validation

The final merged engine meets all three desktop timing targets with `reading.books`,
`reading.saved`, `notes` and `listening.podcasts` registered **and exercised**. One final run
on the same host/release configuration, after builds and tests completed:

| Measurement | Final merged run | Target |
| --- | ---: | ---: |
| Full 100k rebuild, including unlock | **1,308.880 ms** | <1,500 ms, met |
| Fresh-process disk checkpoint open + 1,000 new operations | **92.215 ms** | <100 ms, met |
| Local write, software signing, in-memory host persistence and application | **0.809 ms** | <2 ms, met |
| Unchanged checkpoint open, including unlock | 71.251 ms | <100 ms, met |
| Checkpoint + 1% suffix, in-memory source | 88.424 ms | <100 ms, met |
| Checkpoint serialization | 87.874 ms | Host schedules persistence |
| First lazy 50-operation history page | 4.709 ms | No numeric gate |
| Independent background audit of 128 records | 34.170 ms | No numeric gate |

The new fixture keeps 100,000 operations, four writers, three grants, a revocation preserving
25,000 writes and namespace rotations. It adds books to genesis/grants and replaces part of the
old workload: 89,998 podcast positions, 4,000 episode updates, 4,000 saved captures, 1,000 note
edits, one notebook, one initial note, one book and 999 book positions. There are 100,009 paths
and 89,645,618 envelope bytes. This is a separate fixture from the historical three-domain run;
it is synthetic engine-load coverage, not a scale test of every domain command or blob workflow.

The final checkpoint is **19,116,119 bytes**. Full rebuild fetched 100,015 records (the authority
coherence reads are included), verified/decrypted/applied 100,000 operations, and retained zero
history-cache bytes. Unchanged restoration fetched/verified/decrypted/applied **zero** records.
Both suffix runs fetched/verified/decrypted/applied exactly **1,000** new operations. Lazy history
then opened only 50 requested payloads and retained 11,539 bytes under the 64 KiB cache budget.
Projection comparisons and all work-counter assertions passed. The memory contract remains
O(indexes + authority + projection + bounded content/batch buffers); historical RSS figures below
were not remeasured for this merged workload.

The first merged measurement failed the gates: 1,985.553 ms rebuild, 186.726 ms fresh-process
suffix open, and a 38,971,192-byte checkpoint. Saved shelf indexes duplicated ordering strings
across filter buckets; podcast reports repeatedly copied projections and rebuilt unchanged
indexes. The final implementation shares ordering keys, compacts item columns and identical
index memberships in local snapshots, and reconstructs derived shelf rows from retained state
in parallel during restore. Podcast updates reuse projection fields, retain exact canonical
prefix bytes and use a schema-equivalent typed playback validator. Ordered admission still
runs centrally; independent namespace reductions can run concurrently inside the same bounded
batch, preserving each namespace's order. No checks, conflicts, extensions or retained originals
were discarded to achieve these timings.

Intermediate measurements were used to diagnose the regression. Before the final parallel row
restoration change, a fixed three-process cold series was 102.537, 100.646 and 99.574 ms (median
100.646 ms), still over target; it is not included in the final result above. The final table is
one confirmation run, not a median or tail-latency guarantee. Existing timing exclusions and the
warm-filesystem-cache limitation below still apply. No conformance vectors were regenerated.

## Reproduction

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
CARGO_PROFILE_RELEASE_OPT_LEVEL=3 cargo build --release -p colophon-core --examples
# Reuse the four-domain fixture, or generate it if absent (generation is not timed).
target/release/examples/bench 100000 /tmp/colophon-engine-four-domains-100k.records --profile
# Full rebuild, unchanged cold open, real 1% suffix, local write and history/audit timings.
target/release/examples/storage_bench /tmp/colophon-engine-four-domains-100k.records
# Independent process, disk source, including first-use verifier setup and new-record reads.
target/release/examples/storage_bench /tmp/colophon-engine-four-domains-100k.records --cold-suffix
```

`storage_bench` writes three synthetic, device-local scratch artifacts for the independent run:
`/tmp/colophon-engine-v2.checkpoint`, `/tmp/colophon-engine-v2-suffix.records` (only 1,000 new
records), and `/tmp/colophon-engine-v2-suffix.expected.json`. Run the normal mode first with the
same fixture. The fresh process checks its resulting projection against that expected value and
asserts that fetched/decrypted record counts equal the suffix length. All keys and nonces in
these examples are deterministic **test material**, never suitable for production libraries.

Measure each memory case in a separate Python process on macOS:

```sh
python3 - <<'MEASURE'
import resource, subprocess
mode = '--cold-suffix' # also: --source-only, --cold-memory, --disk-memory
subprocess.run([
    'target/release/examples/storage_bench',
    '/tmp/colophon-engine-four-domains-100k.records', mode
], check=True)
print('peak RSS bytes:', resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
MEASURE
```

Darwin reports `ru_maxrss` in bytes; it is the child's whole-process peak, not a live heap sample.
Process RSS inspection via `ps`, and `/usr/bin/time -l`'s clock query, are restricted in this
sandbox. The resource measurement above works. `--source-only` builds only the host file-offset
index/listing and initial authority setup. `--cold-memory` uses the same disk source with no
suffix. `--disk-memory` fully verifies/rebuilds through file reads without retaining source bytes.

For the portable serial diagnostic, build the `bench` example with `--no-default-features` and
run the same command. Rebuild with default features before comparing the native parallel timings.
No new benchmark framework, crypto dependency or platform provider is needed.

## Historical stage-2 baseline

The following stage-2 summary and before/after tables predate the four-domain integration.
Use the merged measurements above for the current code.

The storage-backed `Engine` meets all three measured desktop timing targets: **78.2 ms**
for a fresh-process checkpoint open with 1% new records, **1.11 s** for a full
100k rebuild, and **0.746 ms** for a local write. These are medians of three runs, not tail-latency
guarantees. iPhone and Android hardware remain unmeasured. Existing `Library` methods stay source
compatible; applications must opt into `Engine<RecordSource>` for the fast cold-open path.

Record envelopes and full history views are no longer retained by the new engine. Its memory is
O(indexes + authority + reducer state + bounded content/batch buffers), **not strictly O(state)**.
The fresh cold process with 1% new records peaked at **98.2 MiB** with a disk-backed source.
The compatibility `Library::records() -> &Records` contract still retains complete history.

## Historical machine, fixture and timing boundary

- Apple M3 Max, 16 CPU cores (12 performance, 4 efficiency), 64 GB RAM; macOS 27.0.1, arm64.
  rustc 1.91.1 (`ed61e7d7e`), release/LTO and `CARGO_PROFILE_RELEASE_OPT_LEVEL=3`. No target-CPU
  override. At the time, the workspace release profile was size-focused for WASM as well.
- Historical 100,000-operation fixture used at `302db73`: 89,999 podcast positions, 4,000 episode
  updates, 4,000 saved links, 1,999 note edits, one notebook and one initial note. Four writers,
  three grants and one revocation preserving 25,000 writes, with rotations of all namespaces.
- 100,009 total paths, 89,681,974 stored bytes. Projection: about 940 episodes, 4,000 saved
  links and one notebook/note. The new checkpoint is **17,126,601 bytes**, versus 1,539,944 bytes
  for the three old projection-only checkpoints: it additionally persists authenticated indexes
  and admission/authority evidence. It contains no epoch secret keys or historical payload cache.
- The suffix is 1,000 genuinely signed/encrypted new owner writes, bringing the total to 101,000
  operations. Authority is unchanged, all new operations append after the namespace tail, and
  all required epoch keys are supplied in one batch. No synthetic verification bypass is used.
- Timers cover `Engine::open`, host software ECDH and `finish_unlock_many`, including core
  listing comparison, cache authentication/deserialization, admission, signatures, decryption
  and reduction as needed. Hosts supply a listing and checkpoint bytes: directory enumeration,
  fixture loading/file-offset-index construction, reading the checkpoint file, and generation
  of the suffix are outside the timers. This is the engine contract, not total app-launch time.
- Normal benchmark reads come from an in-memory host source. Independent `--cold-suffix` runs
  use fresh processes and a disk-backed source, with no warmed optimized generator/key tables;
  their timers include fetching the 1,000 new envelopes. Filesystem caches are warm. These
  measurements do not claim cold physical-storage or iCloud enumeration latency.

## Before and after

Stage 1 is the committed `302db73` run recorded in the previous handoff. Stage 2 engine rows are
medians and observed ranges from three recorded runs. The old checkpoint baseline had **zero** new
records; the stricter new cold-open gate includes a 1% suffix.

| Measurement | Stage 1 | Stage 2 | Target |
| --- | ---: | ---: | --- |
| Full 100k rebuild, host source in memory | 17,798.004 ms | **1,111.243 ms** (1,061.620–1,344.308) | <1,500 ms, met |
| Checkpoint open + 1% new records, fresh process/disk source | 18,201.985 ms even with zero new | **78.245 ms** (76.984–78.718) | <100 ms, met |
| Checkpoint open, unchanged records | 18,201.985 ms | **60.098 ms** (58.744–62.150) | <100 ms, met |
| Local write including software sign, in-memory persist, verify and apply | 0.595 ms | **0.746 ms** (0.683–0.751) | <2 ms, met |
| Checkpoint open + 1%, in-memory source/fresh engine instance | Not measured | 76.547 ms (76.502–77.568) | <100 ms, met |
| Serialize the new authenticated index/state checkpoint | 6.153 ms for projection-only caches | 46.858 ms (45.144–48.030) | Host schedules persistence |
| First lazy 50-operation history page, including its ordering index | No bounded lazy history path | 4.123 ms (4.100–4.127) | No numeric gate |

An additional final confirmation run measured **1,169.611 ms** for full rebuild, **82.040 ms**
for fresh-process disk cold open with 1% new records, and **0.754 ms** for the local write. It
also met every timing gate and is reported separately from the three-run statistics above.

A separate disk-source full rebuild took **1,139.776 ms**, including record seeks and reads.
The first history query builds a compact ordering index; later pages reuse it. Numeric path clocks
are parsed once for sorting, and changed record sets explicitly invalidate that history index.
The sample 128-record background audit took **33.712 ms** (one final run), using the independent
standard verifier; this pass includes large authority records. A record-count limit is not a
hard latency limit.

Work counters establish that the checkpoint skips the intended work:

| Startup | Record fetches | Verified operation headers | Payload opens | Reducer applications |
| --- | ---: | ---: | ---: | ---: |
| Full rebuild | 100,015 (authority read twice for a coherent-read check) | 100,000 | 100,000 | 100,000 |
| Unchanged checkpoint | **0** | **0** | **0** | **0** |
| Checkpoint + 1% suffix | **1,000** | **1,000** | **1,000** | **1,000** |

The unchanged cold path JSON-parses checkpoint **state/metadata**, not historical operation
headers or plaintext. A later 50-operation history query fetches/decrypts only those 50 envelopes.
In the benchmark it retains 11,536 encoded plaintext bytes under its 64 KiB cache limit. Tests
also cover zero historical fetches, cache hits, byte-budget eviction and oversized-cache bypass
behavior through the bounded-cache contract.

## Memory

| Process/harness | Peak RSS bytes | Peak RSS |
| --- | ---: | ---: |
| Stage 1 compatibility benchmark (historical) | 653,508,608 | 623.2 MiB |
| Stage 2 compatibility benchmark, same harness | 691,503,104 | 659.5 MiB |
| Disk-source/listing/authority-setup baseline | 49,889,280 | 47.6 MiB |
| Storage-backed unchanged cold process | 95,977,472 | 91.5 MiB |
| Storage-backed full rebuild, disk source | 175,652,864 | 167.5 MiB |
| Storage-backed fresh cold process + 1% (largest of three) | 102,973,440 | 98.2 MiB |

These are whole-process peaks, including the host source/index, checkpoint input, allocator
retention and result comparisons. They are **not** directly comparable live engine heap sizes;
subtracting the baseline is not a reliable heap attribution. The legacy benchmark also creates
full history-bearing views for independent reducer comparison and retains all source bytes.
Its memory contract is deliberately unchanged, and parallel ingest temporarily adds buffers.

The new engine retains path/digest/namespace/admission indexes, authenticated duplicate IDs,
clocks and capped-author spend sets, parsed authority, reducer state and a bounded LRU history
cache. It drops raw authority bytes after their coherent-read check too. It processes at most
8,192 records at once and opens payload buffers in place. It does not retain original envelopes,
ciphertexts or full operation views between calls. `materialize_library()` is an explicit,
caller-owned O(history) escape hatch for the legacy ledger and administrative actions.

The raw-record/plaintext-retention blocker is removed for storage-backed hosts. Strictly
state-only memory remains impossible with these in-core exact membership/admission indexes;
those indexes still scale with record count. Reducer conflicts/invalid entries/tombstones and
authority keep sets can intrinsically grow with history. Individual record/object sizes are not
capped. Externalizing indexes is a separate future option, not a claimed result of this stage.

## Verification profiling and pinned-crate choices

The final standard-verifier sample of 2,000 records took **328.009 ms**, essentially unchanged
from stage 1's 327.546 ms. Envelope/header decode took 2.427 ms; AES-GCM opening 4.268 ms; plaintext
JSON 0.666 ms. Cryptography was the dominant original cost, not JSON.

The pinned sources were inspected directly: `p256` **0.13.2**, `primeorder` **0.13.6** and
`elliptic-curve` **0.13.8**. The `p256` feature list has no precomputed-table or alternative faster
field-arithmetic switch. Its field backend selects 32-bit or 64-bit Montgomery arithmetic by
pointer width. The pinned `primeorder` scalar multiplication constructs a 16-point table and
performs repeated doublings for each multiplication. No dependency version, field arithmetic,
secret signing/ECDH implementation or upstream feature selection changed.

The new public-input verifier caches 64 four-bit windows for the generator and each validated
public key, then evaluates the standard ECDSA `u1*G + u2*Q` equation using pinned RustCrypto
scalar/point operations. Inputs to indexed lookups are public signature/message scalars. Its
acceptance is differential-tested against the standard verifier for valid/high-S, altered-body,
altered-signature and malformed-scalar cases. Background audits use the standard implementation
independently. This is still a review-sensitive cryptographic composition change, not an upstream
acceleration feature or a claim of a new security audit.

Controlled configuration observations for the compatible `Library` path:

| Verification/header-admission configuration | 100k elapsed |
| --- | ---: |
| Stage 1 standard portable verifier, serial | 17,121.382 ms |
| Cached public-key tables, `--no-default-features` | 5,548.260 ms |
| Cached tables plus scoped native workers, final default run | 548.623 ms |

The serial diagnostic's full rebuild was 6,232.325 ms. The final parallel compatibility
`Library` rebuild was **1,279.026 ms**, with 730.384 ms spent unlocking/decrypting/reducing.
Its old `open_with_checkpoints` path still took **1,227.284 ms**: it does not adopt verified-prefix
trust implicitly. Local compatibility writes remained **0.551 ms** (podcast) and **0.406 ms**
(quiet notes namespace). A near-start insertion took 205.151 ms. Native apps need the new engine
API, not merely a new version-1 projection checkpoint.

Native independent record verification and payload opening use `std::thread::scope`, up to 16
workers, followed by ordered core admission/reduction. `wasm32` and builds without `parallel`
use the serial path. The duplicate-ID hash index uses fixed keys rather than `RandomState`, so
the core does not draw OS entropy. An optional trusted host batch verifier receives exact bytes
and public keys; the core still decides admission. No CryptoKit/Android provider is implemented
or included in these measurements.

## Validation and remaining integration gates

All 37 Rust tests pass with default features and with native parallelism disabled. The new tests
cover cache authentication/version/identity fallback, exact zero-read restoration, suffix-only
work, partial unlock, held/refused/invalid duplicate behavior, budgets, earlier arrivals,
revocation, authority changes, history parity/eviction, no-op merges, host callback failures,
background corruption, missing bytes, audit progress across appends, and preservation of
integrity evidence across invalidation.
Required clippy (`--workspace --all-targets -- -D warnings`), fmt, rebuilt JavaScript security/smoke
and exact Rust/WASM fixture parity pass. Existing wire/conformance fixture bytes are unchanged.

Remaining limits are explicit: the cache is a device-local trust optimization with delayed
shared-folder corruption detection until a fetch/audit; hosts must schedule audits and surface
sticky integrity errors. Authority changes, removed prefixes, earlier admissions and changed
key availability conservatively rebuild; the <100 ms gate applies to appendable suffixes with
unchanged authority. Administrative materialization can still allocate full history. Device-key
storage, production record sources, FFI/provider adapters, total app-launch I/O and mobile
hardware/power/tail latency remain host integration work. See [engine.md](engine.md) and
[known issues](known-issues.md) for the contract and what remains.

## FFI

Measured November 6, 2026 on the arm64 macOS host in the `ffi` worktree. Rust stable 1.91.1,
Swift 6.4.2 / Xcode 27.2, JDK 17, Kotlin 2.2.21, JNA 5.18.1, UniFFI 0.32.2. CPU model access
is denied by this sandbox. Rust used the then-current workspace release profile (`opt-level = "s"`, LTO);
Swift uses `-c release`. These historical measurements used the pre-incremental public core of the
`ffi` worktree; they were not remeasured during the engine/domain merge.

| Path | Query median | Write median | Query difference vs Rust | Write difference vs Rust |
| --- | ---: | ---: | ---: | ---: |
| Native Rust + query JSON | 5.067 ms | 10.860 ms | +0.000 ms / +0.0% | +0.000 ms / +0.0% |
| Rust binding facade (no language ABI) | 5.073 ms | 10.920 ms | +0.006 ms / +0.1% | +0.061 ms / +0.6% |
| Swift generated ABI | 5.473 ms | 11.606 ms | +0.405 ms / +8.0% | +0.746 ms / +6.9% |
| Kotlin/JNA ABI | 5.525 ms | 11.755 ms | +0.457 ms / +9.0% | +0.895 ms / +8.2% |

Each cell is the median of three independent run medians. Each run uses 100 queries and 50
writes against the same fixed history: one notebook and 20 notes. Query is `notes__read`,
including JSON serialization on both native Rust and FFI paths. Write is prepare `addNote`,
verify/commit a precomputed valid signature, and retrieve the admitted operation. Every write
starts with a freshly restored, unlocked copy of the fixture; restoration is outside timing.
The seed and signature are deliberately reused only on those independent benchmark copies,
never on a continuing production library. Assertions and result inspection are outside timing.

Host ECDSA signing, ECDH, entropy generation, clocks, disk I/O, cold open, and UI work are
excluded. The same Rust signature verification, sealing, admission, and domain evaluation
remain inside the measured work. This isolates the transport path from differing Rust,
CryptoKit, Keystore, and JCA signing implementations. The Swift sample measures actual
UniFFI calls, not an in-Rust stand-in; the JVM sample crosses JNA after 200 query warmups and
10 discarded write warmups. It does not include an app coroutine dispatcher or Swift actor hop.

Observed per-run query medians ranged 5.061–5.326 ms in native Rust, 5.467–5.694 ms in Swift,
and 5.503–5.537 ms in Kotlin. Write medians ranged 10.847–11.044 ms, 11.586–11.886 ms, and
11.743–11.770 ms respectively. Treat the deltas as costs of the complete wrapper/ABI path,
including conversion and build/code-generation differences, rather than an isolated foreign
function call instruction. The host was shared with other work, so small differences are
noise-sensitive; these are not mobile-device latency claims.

At this history size the complete Swift/JVM paths add about 0.4–0.5 ms per query and
0.7–0.9 ms per write. The much smaller in-Rust facade delta separates adapter work from the
actual foreign-language transport. The current core's repeated full evaluation dominates;
these results neither establish the engine's future 100k-operation targets nor measure its
planned narrow query/checkpoint API. Small domain queries should replace whole namespace
reads when that public API is available.

Reproduce after `bash scripts/build-apple.sh`:

```sh
bash scripts/bench-ffi.sh
```

The harness is `crates/colophon-ffi/examples/ffi_bench.rs`, Swift's `PerformanceTests`, and
Kotlin's `PerformanceTest`. It writes only `target/ffi-bench/`. To repeat without recompiling,
run the Rust example binary, then `COLOPHON_FFI_BENCH=1 bash scripts/test-swift.sh --skip-build
-c release --filter PerformanceTests` and `COLOPHON_FFI_BENCH=1 bash scripts/test-kotlin.sh
--tests '*PerformanceTest' --rerun`. The three measured run medians are preserved in
`crates/colophon-ffi/benchmarks/2026-11-06.json`; build/test logs are local artifacts under
`target/ffi-validation/`.

