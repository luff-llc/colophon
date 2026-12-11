#!/usr/bin/env bash
# Run the CLI test target including its real-relay tests, then the public process
# contracts in spec/colophon. No existing member directory or home is used.
set -euo pipefail
cd "$(dirname "$0")/.."
runner="${CONCORDANCE_BIN:-concordance}"
if ! "$runner" chain run --help >/dev/null 2>&1; then
  echo 'test-cli: set CONCORDANCE_BIN to a Concordance build with chain run (see spec/colophon/README.md)' >&2
  exit 1
fi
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
export COLOPHON_HOME="$work/shared"
start_local_home "$work/home" 0
export COLOPHON_HOME_WASM="$target/wasm32-unknown-unknown/release/colophon_home_wasm.wasm"
cargo test --locked -p colophon-cli --no-fail-fast -- --include-ignored
cargo build --locked -p colophon-cli --features test-hooks
cli="$work/colophon"
cp "$target/debug/colophon" "$cli"
# Leave a normal binary in the build directory.
cargo build --locked -p colophon-cli

# The test-only transport connects https://home.test to this relay's actual port.
# Each chain gets a fresh directory. Only the read-only CLI/MCP comparison uses
# the same pre-existing library for both transports.
export COLOPHON_TEST_HOME_PORT="$local_home_port" COLOPHON_PROVISION_TOKEN="$local_home_token"
"$cli" create --home https://home.test >/dev/null
"$cli" write reading.books addBook '{"id":"book","title":"Dune","creator":"Frank Herbert"}' >/dev/null
"$cli" write reading.saved capture '{"id":"a","url":"https://example.com/article","title":"A story"}' >/dev/null

run_chains() {
  local transport="$1" report="$work/$1.json" result=0
  shift
  if [[ -n "${CONCORDANCE_RECORD_DIR:-}" ]]; then
    mkdir -p "$CONCORDANCE_RECORD_DIR"
    set -- "$@" --record "$CONCORDANCE_RECORD_DIR/$transport.json" --by colophon-test-cli --by-kind automation
  fi
  "$runner" chain run "$catalog" --via "$transport" --format json --out "$report" "$@" || result=$?
  # Print failing steps and totals without dumping the requests in argv.
  if [[ -s "$report" ]]; then
    bun -e '
      for (const run of await Bun.file(process.argv[1]).json()) {
        const name = run.chain + " [" + run.transport + "]"
        const passed = run.steps.filter(step => step.passed).length
        console.log(name + " " + passed + "/" + run.steps.length)
        for (const step of run.steps) {
          if (step.error) console.error("  step " + step.step + ": " + step.error)
        }
      }' "$report"
  else
    echo "test-cli: missing $transport chain report" >&2
    return 1
  fi
  return "$result"
}
run_chains cli --cli "$cli"
run_chains mcp --chain records.shared-queries --mcp "$cli" --mcp-arg=mcp
