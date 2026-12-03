# Hostile-home test harness

The invariant is “Unauthenticated material never persists, never propagates, never counts against a gating bound, and never blocks an honest write.”

Run `scripts/test-hostile.sh` from the checkout. It builds the home module and the JS session module in the Colophon Pressroom lane, generates the wasm-bindgen glue, and runs the Rust engine and Bun tests. It requires Pressroom, the pinned Rust toolchain and wasm32 target, devdisk, Python 3, wasm-bindgen 0.2.130, Bun and permission to bind loopback sockets. The JS sessions use the in-memory record medium. The real relay uses its own temporary directory. The Rust and Bun fixtures own their child processes.

For the standalone fixture checks use `bun test relay/hostile/fixtures.test.js`. For forwarding and the control API use `bun test js/test05/hostile/proxy.test.ts`.

## Coverage

| Finding | Case | Coverage and expected result |
| --- | --- | --- |
| S | Withheld authority suffix | An otherwise successful authority read can return an empty suffix. A previously approved device should catch up after forwarding resumes. |
| S | Older genuine head | Freeze the first successful head read after activation. Replay those exact bytes on a later successful head read. A device should retain its verified authority and recover when fresh heads return. |
| H4 | Unsigned legacy bootstrap | Open finding from the audit. No executable check here. |
| H5 | Junk next entry, invalid signature, future date | Open finding from the audit. No executable checks here. |
| H6a | Nonmember records in the change feed | Open finding from the audit. No executable check here. |
| H6b | Modified, duplicated or genuinely signed unknown-object receipts | No executable checks here. A changed object invalidates the existing signature. Genuine duplicates need no key. A valid receipt for a different object requires the fixture home's signer. |
| M9 | Genuine receipt at a different path | No executable check here. A deterministic fixture needs a genuine receipt for a chosen object and a separately chosen delivery path. |
| L | Oversize cursor | No executable check here. |

The transparent JS journey exercises signed calls, two-way writes, revocation and veto. The S journeys interrupt approval, compare authority file counts, byte totals and individual contents against the owner, reopen the joining device, disable the fault and check that both devices admit both notes. The Rust baseline compares the published record bytes in a second engine's store. These baselines do not establish the invariant for the open findings. There are no expected-failure markers in this suite.

For a disposable, exclusively owned folder medium, run `bun relay/hostile/folder.js DIRECTORY`. It adds five unrelated text files and prints the relative paths. The folder fixture test checks that a second run preserves earlier files. There is no SDK folder ingestion journey in this suite.

## Transport and controls

Start the relay using the platform journey's existing test helper. Run `bun relay/hostile/proxy.js UPSTREAM_PORT` with stdin held open. Its first stdout line reports the data port and the separate control port. Closing stdin stops both listeners. The data listener forwards to the specified loopback relay, preserves the path and query, and leaves signed calls intact. The control listener accepts `GET /attacks` for status and `PUT /attacks` with an ordered JSON array such as `["withhold"]`. Send `[]` to restore forwarding. Counts reflect actual response replacements since startup.

Swift and Kotlin journeys can use the data URL `http://127.0.0.1:PORT/v1/libraries/home` in their test transport. Keep the appointed HTTPS endpoint as the signed audience. Rewrite just the network destination, as the JS relay transport does. On a device or emulator its loopback must resolve back to the test process through the journey's usual port forwarding.

To add a response mode, define its name, method/path matcher and asynchronous transform under `relay/hostile/attacks/`. Register its factory in `proxy.js`. A transform receives a successful upstream response. Inspect a clone and return a replacement only when the response changes. Stateful modes allocate their state at activation and release it at deactivation. Add a test that observes the fired counter, switches the mode off and verifies recovery.

For signed-receipt coverage, the smallest fixture hook would accept the chosen object digest and return a receipt produced with the test home's key. Keep key custody with the fixture. A folder journey needs a file-backed medium or a loader that presents its directory listing and exact bytes to the session.
