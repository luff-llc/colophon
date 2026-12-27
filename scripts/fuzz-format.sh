#!/usr/bin/env bash
# Signed 1.0 histories changed at random, judged by the core and by the second reader, which must
# answer the same; then signed calls and the frames of live sessions. The same seed makes the same ones.
#   scripts/fuzz-format.sh [SEED [ROUNDS]]    # a round changes each case, call and frame once
set -euo pipefail
cd "$(dirname "$0")/.."
command -v node >/dev/null || { echo "fuzz-format: node is required" >&2; exit 1; }
made="$(mktemp)"
seed="${1:-1}" rounds="${2:-20}"
trap 'rm -f "$made"' EXIT
# The test that makes them, by its target and name, and the reader that answers them.
both() {
  : >"$made"
  COLOPHON_FUZZ_SEED="$seed" COLOPHON_FUZZ_ROUNDS="$rounds" COLOPHON_FUZZ_OUT="$made" \
    cargo test --locked -q -p colophon-core --test "$1" "$2" -- --ignored
  [ -s "$made" ] || { echo "fuzz-format: $2 made nothing" >&2; exit 1; }
  node "$3" "$made"
}
both v1_format damaged_histories conformance/1.0/verifier/run.mjs
both v1_format damaged_calls conformance/1.0/second/run.mjs
both v06_wire_vectors damaged_frames conformance/1.0/second/run.mjs
