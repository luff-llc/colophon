#!/usr/bin/env bash
# Run the CLI test target including its real-relay tests, then the public process
# contracts in spec/colophon. No existing member directory or home is used.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
runner="${CONCORDANCE_BIN:-concordance}"
if ! "$runner" chain run --help >/dev/null 2>&1; then
  echo 'test-cli: set CONCORDANCE_BIN to a Concordance build with chain run (see spec/colophon/README.md)' >&2
  exit 1
fi
# Resolve all platform evidence in this checkout, including on shared builders.
for name in "${!CONCORDANCE_ROOT_@}"; do unset "$name"; done
catalog=spec/colophon
"$runner" validate "$catalog" --strict --require-roots
command -v bun >/dev/null || { echo 'test-cli: bun is required' >&2; exit 1; }

# Do not inherit a real home, operator settings, or member selection.
for name in "${!COLOPHON_@}"; do unset "$name"; done
target="${CARGO_TARGET_DIR:-$PWD/target}"
source scripts/local-home.sh
work="$(mktemp -d "${TMPDIR:-/tmp}/colophon-cli.XXXXXXXX")"
cleanup() {
  stop_local_home
  rm -r -- "$work"
}
trap cleanup EXIT
# Strict validation alone accepts entries missing a platform required by the parity report.
"$runner" report "$catalog" --require-roots --out "$work/parity.md"
export COLOPHON_HOME="$work/shared"
start_local_home "$work/home" 0
export COLOPHON_HOME_WASM="$target/wasm32-unknown-unknown/release/colophon_home_wasm.wasm"
cargo test --locked -p colophon-cli --no-fail-fast -- --include-ignored
cargo build --locked -p colophon-cli --features test-hooks
cli="$work/colophon"
cp "$target/debug/colophon" "$cli"
# The Rust reader of translations, for scripts/translate-record.ts.
cargo build --locked -p colophon-translate --example answer
# Leave a normal binary in the build directory.
cargo build --locked -p colophon-cli
bun scripts/test-cli-tls.ts "$target/debug/colophon" "$work"

# The test-only transport connects https://home.test to this relay's actual port.
# Each chain gets a fresh directory. Only the read-only CLI/MCP comparison uses
# the same pre-existing library for both transports.
export COLOPHON_TEST_HOME_PORT="$local_home_port" COLOPHON_PROVISION_TOKEN="$local_home_token"
"$cli" create --home https://home.test >/dev/null
"$cli" write reading.books addBook '{"id":"book","title":"Dune","creator":"Frank Herbert"}' >/dev/null
"$cli" write reading.saved capture '{"id":"a","url":"https://example.com/article","title":"A story"}' >/dev/null

# Concordance clears each step's environment and keeps the values it is given out of its
# record, so the settings travel in a launcher in the private directory. The launcher takes
# the binary as its first argument, which puts the binary's digest in the record.
# `test-translate` in place of a command is scripts/translate-record.ts, for the chain that applies
# a translation, and a standing agent's stand-in for a model is run by the path given here.
export COLOPHON_TRANSLATE_READER="$target/debug/examples/answer"
export COLOPHON_TEST_AGENT="$PWD/crates/colophon-cli/tests/agent/program.js"
{
  echo '#!/bin/bash'
  for name in COLOPHON_HOME COLOPHON_TEST_HOME_PORT COLOPHON_PROVISION_TOKEN COLOPHON_TRANSLATE_READER COLOPHON_TEST_AGENT PATH; do
    printf 'export %s=%q\n' "$name" "${!name}"
  done
  printf 'if [[ "${2:-}" == test-translate ]]; then exec bun %q "${@:3}"; fi\n' "$PWD/scripts/translate-record.ts"
  echo 'exec "$@"'
} > "$work/launch"
chmod 700 "$work/launch"

run_chains() {
  local transport="$1" report="$work/$1.json" result=0 evidence=0
  shift
  if [[ -n "${CONCORDANCE_RECORD_DIR:-}" ]]; then
    set -- "$@" --record "$work/$transport.yaml" --by colophon-test-cli --by-kind automation
  fi
  "$runner" chain run "$catalog" --via "$transport" --format json --out "$report" "$@" || result=$?
  # A runner error may leave no report. Keep its status even if archiving fails.
  bun scripts/cli-evidence.ts "$transport" "$report" "$work/$transport.yaml" "${CONCORDANCE_RECORD_DIR:-}" || evidence=$?
  return "$((result ? result : evidence))"
}
run_chains cli --cli "$work/launch" --cli-arg="$cli"
run_chains mcp --chain records.shared-queries --mcp "$work/launch" --mcp-arg="$cli" --mcp-arg=mcp
