# Kind documents v2 conformance

The vectors use synthetic accounts and software keys. The runner in `crates/colophon-core/tests/v05_account.rs` turns the inputs into signed authority entries and encrypted operations, then verifies the expected outcomes against the account and home folds.

| Vector | Checks |
| --- | --- |
| `rules.json` | Refusal before signing, invalid count after signing, folded required fields and out-of-order delivery |
| `kind-update.json` | Monotonic versions, additive changes, and old and new operations in one fold |
| `namespace-add.json` | Existing keys receive only the explicitly granted namespace and its epoch seal |
| `member-link.json` | A person’s home proves a destination-bound claim made by their controller |

Run `cargo test -p colophon-core --test v05_account --locked kinds_v2_`.
