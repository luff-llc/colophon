#!/usr/bin/env bash
# The release check: the one full run a release candidate or tag needs. Edition runs it
# (`edition check`, from edition.toml [release] check) on the release line's tip and stops it
# when the line moves. On a Mac build host: edition run --line release/X.Y -- minirun ... -- scripts/release-check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$HOME/.bun/bin:$PATH"

step() { printf '\n== %s\n' "$*"; }

step "home module (wasm)"
cargo build --locked --target wasm32-unknown-unknown --release -p colophon-home-wasm
export COLOPHON_HOME_WASM="${CARGO_TARGET_DIR:-$PWD/target}/wasm32-unknown-unknown/release/colophon_home_wasm.wasm"
export COLOPHON_REQUIRE_RELAY=1
export CONCORDANCE_RECORD_DIR="${CONCORDANCE_RECORD_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/colophon/checks}"
step "CLI, relay journeys and Concordance"
scripts/test-cli.sh
step "Rust workspace (CLI already tested with ignored relay cases)"
cargo test --locked --workspace --exclude colophon-cli
step "core without default features"
cargo test --locked -p colophon-core --no-default-features
step "law"
cargo test --locked -p colophon-law
step "JS and browser"
# Match CI's limit for crypto-heavy relay setup. Journey deadlines still apply.
scripts/test-js.sh --timeout 30000
step "relay"
(cd relay && bun test)
step "clippy"
cargo clippy --locked --workspace --all-targets -- -D warnings
step "release check passed"
