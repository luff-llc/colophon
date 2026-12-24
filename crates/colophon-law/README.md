# colophon-law

The account constitution in Rust: one implementation of the Lean model in luff-llc/galley
`docs/constitution/` (the specification). It is tested answer for answer against the vectors that
model generates (`conformance/`, source commit in `conformance/SOURCE`). Where the two disagree,
the model is settled first and this crate follows.

```sh
cargo test -p colophon-law                    # every Lean vector, the CLI journey
cargo run -p colophon-law --bin law -- help   # one command per act
crates/colophon-law/web/build.sh              # the phone page: target/law-page.html
```

| File | What |
|---|---|
| `src/model.rs` | Model.lean, Time.lean, Guards.lean, Evidence.lean, Bounds.lean, Graph.lean and the tools, one to one |
| `src/exact.rs` | The exact answer: least fixed point of who speaks for which account at which level |
| `src/file.rs` | Law files (LawFile.lean), stricter on repeated keys |
| `src/modules/` | The six modules of a law (validators, grants, guards, recovery, actors, places) and the named acts that change them: pure functions from the law in force to the next law. `modules::named::build` reaches each act by its one name |
| `src/leaving.rs`, `src/admission.rs`, `src/sealing.rs` | Leaving.lean and Joint.lean; Admission.lean; Sealing.lean: ending one's own grant, acts that need several accounts, letting a key in for a time, who can open what |
| `src/signed.rs` | Signatures.lean, Possession.lean and Sessions.lean: from public keys and signatures to answers. What a place offers: `permits_signed`, `amend_signed`, `admits_signed`, `permits_session`, and the `*_proven` changes of law |
| `src/evidence.rs` | P-256 signatures over statements; the chained evidence log |
| `src/store.rs`, `src/bin/law.rs` | A single-device world on disk and the `law` command |
| `src/wasm.rs`, `web/` | The checker as WebAssembly (JSON in, JSON out) and the page that uses it |

Ids: account ids are `"a" + hex SHA-256` of canonical `{"domain":"colophon-law/account/v1","law":..,"nonce":..}`;
key ids `"k" + hex SHA-256` of the public key; law digests hex SHA-256 of the canonical law file,
thresholds kept as written (`atLeast` is counted, never spelled out, so 32 of 64 costs nothing).

The `law` store: `world.json` records the evidence log's length and head and is the commit point.
A writing command first finishes or undoes an act a crash left half done; a log cut short,
extended or unreadable does not verify; a waiting proposal is checked against its signed entry,
and every key a receipt names must sign it.
Encryption steps (`Shelf`) take the name of whoever makes or shares an epoch key as given: check that
key's signature over the whole step first. The `law` store does not ask new keys for proof; it is a
tool for one device, not a place others sign in to.

Not here: sync, homes, encryption at rest. Those stay in colophon-core, which decides authority
through this crate.
