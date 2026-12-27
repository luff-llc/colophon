#!/usr/bin/env bash
# The release check: the one full run a release candidate or tag needs. Edition runs it
# (`edition check`, from edition.toml [release] check) on the release line's tip and stops it
# when the line moves. On a Mac build host: edition run --line release/X.Y -- minirun ... -- scripts/release-check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$HOME/.bun/bin:$PATH"
# Match CI for the cryptographic replay suites. Keep test assertions and overflow checks.
export CARGO_PROFILE_TEST_OPT_LEVEL="${CARGO_PROFILE_TEST_OPT_LEVEL:-1}"

step() { printf '\n== %s\n' "$*"; }

# test-cli starts the reference home, building this module for the workspace too.
export COLOPHON_HOME_WASM="${CARGO_TARGET_DIR:-$PWD/target}/wasm32-unknown-unknown/release/colophon_home_wasm.wasm"
export COLOPHON_REQUIRE_RELAY=1
export CONCORDANCE_RECORD_DIR="${CONCORDANCE_RECORD_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/colophon/checks}"
scripts/check-readme.py
# Catch a missing JS tool before the Rust suites. The full JS run checks again.
scripts/test-js.sh --check-tools
step "CLI, relay journeys and Concordance"
scripts/test-cli.sh
step "Rust workspace (CLI and law have dedicated checks)"
cargo test --locked --workspace --exclude colophon-cli --exclude colophon-law --exclude colophon-rules
step "core without default features"
cargo test --locked -p colophon-core --no-default-features
step "law"
cargo test --locked -p colophon-law -p colophon-rules
step "JS and browser"
# Match CI's limit for crypto-heavy relay setup. Journey deadlines still apply.
scripts/test-js.sh --timeout 30000
step "relay"
(cd relay && bun test)
step "clippy"
cargo clippy --locked --workspace --all-targets -- -D warnings
step "release check passed"
