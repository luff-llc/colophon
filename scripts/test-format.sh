#!/usr/bin/env bash
# The 1.0 format: the library's own answers, then a second reader that shares no code with it,
# over the same signed cases (conformance/1.0), and both again over the same cases changed at
# random. Once format.json says "frozen", the first part also refuses any change to it.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v node >/dev/null || { echo "test-format: node is required" >&2; exit 1; }
cargo test --locked -p colophon-core --test v1_format
node conformance/1.0/verifier/run.mjs
scripts/fuzz-format.sh 1 4
