# Running a Foundry factory through Colophon

Colophon can carry a Foreman blueprint and ordered tick messages between authenticated members of one account. Foundry's normal web and MCP clients still connect to their own room server. Forme already implements the room sequencer, proof review, checkpoints and reconnect protocol. Connecting those pieces is a smaller first release than building another multiplayer runtime.

## What the repositories support

| Path | Implemented on main | Gap for a shared factory |
| --- | --- | --- |
| Colophon home | Signed stream tickets, encrypted member-to-member cells over WebSocket, ordered messages, presence, bounded retention, change notifications and authenticated batch reads. The home forwards cell traffic without applying game rules. | A cell belongs to one account. Its holder can change during a partition. A public room needs an authority that decides which edits survive and admits participants from different accounts. |
| Forme room | A sequencer with attributed intents, tick numbers and state hashes. A person can approve an AI proposal after a metered simulation. The Bun server can host Foundry WASM through Wasmi. The Worker persists a checkpoint, suffix and pending proposals in a Durable Object. | The Worker instantiates the counter world. Its room admission uses issuer-signed HMAC claims. The room needs a Colophon-backed grant and revocation path and a durable Colophon representation of accepted edits. |
| Foundry game | A browser workshop, deterministic WASM simulation, Foreman blueprint planner, MCP tools and a local WebSocket room that runs the actual factory. | The web and MCP clients use the Foundry room protocol and bearer tokens. That room loses its state on restart. Its snapshot and proposal wire formats need to meet Forme's contract. |

Sources checked on 1 December 2026 were Colophon main at `d24ed9d3`, Forme at `c8e1f74`, and Foundry at `84e6e84`. The separate Colophon W3 branch implements post-genesis namespace addition. The benchmark declares its namespace at account creation. Forme also has a separate web-WASM experiment whose engine lacks instruction metering. [Colophon sessions](../spec/colophon-0.6-sessions.md) · [Home stream and limits](colophon-0.6-stream.md) · [Batch reads](colophon-0.6-w1-batch.md) · [W3 namespace implementation](https://github.com/luff-llc/colophon/blob/d2b03f60/docs/colophon-0.6-f5-namespaces.md) · [Forme room protocol](https://github.com/luff-llc/forme/blob/c8e1f74/packages/server/README.md) · [Worker implementation](https://github.com/luff-llc/forme/blob/c8e1f74/packages/cf-room/src/index.ts) · [Forme web-WASM experiment](https://github.com/luff-llc/forme/blob/9ac565a/packages/server/src/web-wasm.ts) · [Foundry clients](https://github.com/luff-llc/foundry/blob/84e6e84/README.md)

## Reproduce the load test

Build Foundry's web WASM once with `bun run build` in its `packages/mcp` directory. The benchmark loads that checkout's planner and simulation bridge. Set `FOUNDRY_WASM_PATH` to select another build. From Colophon, with Bun, the Rust wasm32 target and wasm-bindgen 0.2.130 installed, run the following on the shared Mac. The arguments after the checkout are ticks, target Hz total members and optionally ticks per message (default 1).

```sh
RUSTUP_TOOLCHAIN=1.99.1 pressroom run --lane colophon --toolchain rust-1.99.1 --holder codex:foundry-realtime -- \
  scripts/bench-foundry.sh /path/to/foundry 120 10 3
```

The script builds Colophon's client and home WASM in the selected Cargo lane. With those modules already built, `COLOPHON_SKIP_BUILD=1` reuses them. On a host without Pressroom, invoke the script directly. Each run creates a fresh local home and account with a `game.foundry/floor` cell and the default stream limits.

The Foreman plans a productive line and submits the blueprint and its 1,000-tick proof. The holder verifies it against its own Foundry instance and publishes approval. Each follower verifies and applies the received blueprint. The holder runs every tick on a fixed schedule. It publishes the tick number at the selected interval and on the final tick. Followers execute each intermediate step locally using the same initial world and approved inputs. This benchmark admits the blueprint before the timed run. A room accepting edits during play also needs to sequence each edit at its authoritative tick. Each follower checks origin, cell sequence and tick number before advancing its own factory. A gap, timeout or differing final snapshot digest fails the run.

Timing starts after account setup and blueprint approval. Delivery latency runs from the holder's publish call to completion of a follower's replay. A missed deadline means that replay finished more than one publication interval after the scheduled tick. Proposal round trip is timed separately from submission to receipt of approval at the Foreman. All members run in one Bun process with independent WASM instances and sockets. The home runs in a second process over loopback. The Foreman and reviewer are scripted devices with write grants. They exercise the encrypted data path and Foundry proof checks. Scoped AI admission, durable recovery and Internet latency require separate measurements.

## Local results on 1 December 2026

Each row is a separate run on a shared Apple Silicon Mac with Bun 1.4.5, Colophon client and home WASM built from `d24ed9d3`, and Foundry web WASM with SHA-256 `c61a20efc9d9615792e8a4a5739e3ade8994c9369a4303ffcacd085594424d74`. The default home limits applied throughout. Timings exclude the wait for the next publication, which can add nearly 100 ms at a 10 Hz publication rate.

| Members | Simulation | Publications | Follower deliveries | Publish to replay p95 / p99 | Missed deadlines | Proposal round trip |
| ---: | --- | --- | ---: | --- | ---: | ---: |
| 3 | 120 ticks at 10 Hz | 120 at 10 Hz | 240 / 240 | 11.57 / 14.63 ms | 0 | 72.92 ms |
| 8 | 240 ticks at 20 Hz | 240 at 20 Hz | 1,680 / 1,680 | 10.16 / 15.17 ms | 0 | 90.02 ms |
| 3 | 400 ticks at 100 Hz | 40 at 10 Hz | 80 / 80 | 13.50 / 17.58 ms | 0 | 37.83 ms |

The three completed runs produced matching snapshots on every member. At 100 simulation ticks/s, the factory exported 196 iron products and finished at `e1ece8a4888788dacbde7849870bbc97abf39838254e51a52950eb2cdd2c8966`. Publishing **all 400 ticks individually** at the same target rate produced four rate-limit notices. The followers had replayed 300 and 204 ticks when the 10-second drain timed out and the benchmark failed. This is evidence for keeping a room's simulation clock independent of its publication rate. Interactive edits still need their own latency and replay test.

Host contention matters. An earlier eight-member run using cached Colophon modules reached the same final hash but missed 17 of its 1,680 delivery deadlines. These short loopback runs establish correctness for the measured workloads. Sustained capacity and WAN latency remain open.

## Next integration steps

1. **Connect the web workshop and MCP Foreman to the same local Forme room running Foundry WASM.** Use the existing Wasmi driver and the Forme join/proposal/approval types. Run two browsers observing one independently approved blueprint, matching the room's state hash before and after one browser reconnects.
2. **Bind room actions to Colophon grants.** Today the Forme room attaches an actor identity and accepts direct intents from authenticated actors. A Foreman allowed to propose needs a grant that also constrains which commands the room accepts. Derive the actor and permitted room actions from verified membership and grants at the accepted head. Exercise a proposal-only agent, a separate person reviewer, revocation during a connection and participants from two accounts. A game account created at genesis can exercise this before existing accounts gain post-genesis namespaces.
3. **Make an accepted edit recoverable through Colophon.** Give each accepted intent batch a stable identity and bind its approval to the room, base and resulting state. Store a checkpoint with a bounded intent suffix. Exercise a crash between acceptance and broadcast, a duplicate submission, and a cold join. Each should restore the same sequence, tick and state hash. Keep simulation ticks and cursors transient.
4. **Scale the actual room path.** Repeat the benchmark workload through Forme with agents proposing while ticks advance. Add a slow consumer, reconnects and network delay. Report p95/p99 tick and proposal latency, missed deadlines, catch-up time, home CPU/RSS and bytes per peer. The current default home ceiling is 50 inbound frames/s per connection and 100 session frames/s per account. Those budgets include protocol overhead. Measure WebSocket behavior first, then compare a WebTransport datagram lane for presence on the same workload.
