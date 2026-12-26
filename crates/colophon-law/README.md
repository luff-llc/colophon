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
| `src/rules.rs`, `src/modules/installed.rs` | Rules.lean and Modules.lean: rules a law asks wherever it may name a key, the three answers, and the module: one document that brings kinds of record, translations between kinds, an agent, rules and what it asks to do. `examples/modules/` has one |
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

Rules run in `crates/colophon-rules` (the Cedar policy language), behind the feature `cedar`, on by
default here and off for the crates that depend on this one. Without it every rule is one this
reader cannot run, and it says so. With it, `serde_json/preserve_order` is on for the whole build, so
text that is signed or digested must come from `file::canonical`, never from `Value::to_string`.

A module, from file to law and out again:

```sh
law module read examples/modules/scribe.json
law module install ada examples/modules/scribe.json --for helper --set hours.from=8h --as ada
law check ada notes.write --as helper          # only in the hours the law says
law module remove ada scribe --as ada          # its grants go; what it recorded stays
colophon module read examples/modules/scribe.json   # its kinds and translations too, as a library checks them
```

Not here: sync, homes, encryption at rest. Those stay in colophon-core, which decides authority
through this crate.
