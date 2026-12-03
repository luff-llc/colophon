# Colophon simulator

`colophon-sim` drives real 0.5 account engines through the same request/answer exchange used by the engine journey tests. Each run starts with one library, a controller session, one or more enrolled writer sessions, and one or more appointed homes. Writers can share a folder or use private stores. Checkpoints always belong to individual sessions. Captures in `reading.saved` exercise the record reducer. The declared `notes` namespace has no member grants.

## Run and replay

From the workspace root, with the shared Pressroom daemon running:

```sh
pressroom run --lane colophon --toolchain rust-1.99.1 -- cargo test -p colophon-sim --locked
SIM_SEED=42 SIM_STEPS=30 pressroom run --lane colophon --toolchain rust-1.99.1 -- cargo test -p colophon-sim --locked replay_seed -- --nocapture
SIM_SEEDS=200 SIM_STEPS=300 pressroom run --lane colophon --toolchain rust-1.99.1 -- cargo test -p colophon-sim --locked seed_sweep
```

The default sweep uses four seeds with twelve events each. The larger command opts into real signature, agreement and verification work on every step. Its runtime has not been measured. Run `recovery_deadline` to exercise 72 hours plus the five-minute receipt window without waiting for a wall clock.

`replay(seed, steps)` draws events with SplitMix64, then heals all links and runs a final synchronization barrier. A panic includes the seed, one-based step number, and up to 24 recent events. For a generated failure at step N, replay N draws. For a failure during the final barrier, replay N−1 draws. The hand-authored tests use explicit events and topologies. Rerun those by test name.

## Scheduler and storage

`World::new(seed, writers, homes, shared)` assigns session zero to the controller. Writer indices start at one and home indices at zero. `World::step` applies one explicit event. `next_event` draws the next event without applying it. Virtual milliseconds change only through an advance event. Skew offsets change a device's clock reading while homes continue to use world time.

A link holds at most one outstanding request per device/home pair, matching the engine's ticket contract. A delay parks the request and returns to the scheduler. Other links can then deliver newer requests first. The next sync on the parked link resumes it. Drop and partition abandon the exchange through the engine's abort API. Duplication delivers a request twice to the home and answers the engine ticket once. The `after` field chooses the zero-based request within that sync. A crash after store publishes the returned bytes, discards outstanding tickets, and reopens with the last durable checkpoint. Home restarts serialize and deserialize the authority decision state, retaining the object store, log and signing identity.

The simulator includes the existing `v05_engine_support` module by path. That supplies the deterministic signing host, in-memory source, engine writes and in-process home (including core admission and receipt decisions). Simulator initialization drives the fixture's creation handshake with the protocol's default recovery delay and appoints all initial homes in one change. The journey fixture normally shortens recovery to an hour.

## Checks

| Check | Trigger and observation |
| --- | --- |
| I1 convergence | Idle completed passes on every link trigger comparison. The settle barrier heals links and runs three full rounds across devices and homes. Every device must agree on the authority sequence, digest and folded saved-item state. |
| I2 restart | Immediately before reopening, remember the verified branch and record paths, envelope digests and admitted IDs. After reopening, the old branch must be a prefix of the verified branch and every held path must survive. |
| I3 unreadable library | Every writer must receive a denial for views and queries of notes. A separate cold-open probe withholds epoch secrets for an enrolled writer and requires an explicit unreadable result for saved items. |
| I4 rollback | After a writer has saved a newer head from home zero, reopen a private copy of its store and checkpoint and serve the frozen enrollment snapshot. Require a rollback fault and the original verified head. |
| I5 liveness | After each event, prepare a write in an enrolled member session and a revoke in the controller session. Probe a veto when a receipted proposal is within its veto window. Sign and finish each action on an isolated copy of that account so the next scheduler event sees the original membership and records. |

The signed record author must be a member under the protocol. The controller authorizes membership changes and vetoes. The scheduler also commits ordinary writes, guest grants and revocations, epoch changes, recovery proposals, vetoes and due recordings into the live world.

## Extending the simulator

Add an actor or event to `src/lib.rs`, implement its state change in `World::apply`, then add a scripted test and a scheduler choice. An implementation of `Adversary::answer` can transform an honest response before the engine sees it. Its state and decisions should derive from the replay inputs. For an invariant, give it a named function and an independent observation. Invoke it in `step` or at the relevant boundary, such as the instant of a crash, and add a scenario that actually reaches its precondition.

The transport runs in process. It omits HTTP, SDKs, the relay process, the Wasm boundary, and OS filesystem semantics. The fixture supplies synthetic keys and stub call credentials. The storage fault boundary lies between a completed store batch and checkpoint persistence. Torn individual writes, blob traffic, hostile authority objects, and automatic trace shrinking are outside this version.
