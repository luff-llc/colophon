#!/usr/bin/env bash
# Signed 1.0 histories changed at random, judged by the core and by the second reader, which must
# answer the same. The same seed makes the same histories.
#   scripts/fuzz-format.sh [SEED [ROUNDS]]    # a round changes each signed case once
set -euo pipefail
cd "$(dirname "$0")/.."
command -v node >/dev/null || { echo "fuzz-format: node is required" >&2; exit 1; }
made="$(mktemp)"
trap 'rm -f "$made"' EXIT
COLOPHON_FUZZ_SEED="${1:-1}" COLOPHON_FUZZ_ROUNDS="${2:-20}" COLOPHON_FUZZ_OUT="$made" \
  cargo test --locked -q -p colophon-core --test v1_format damaged_histories -- --ignored
[ -s "$made" ] || { echo "fuzz-format: no history was made" >&2; exit 1; }
node conformance/1.0/verifier/run.mjs "$made"
