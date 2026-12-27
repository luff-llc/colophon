#!/usr/bin/env bash
# The 1.0 format: the library's own answers, then a second reader that shares no code with it,
# over the same signed cases (conformance/1.0), and both again over the same cases changed at
# random. What that reader leaves to the library, conformance/1.0/second answers from its own cases.
# Secrets, calls, files and live frames are in there too, each with a test that has the core answer it.
# Once format.json says "frozen", the first part also refuses any change to it.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v node >/dev/null || { echo "test-format: node is required" >&2; exit 1; }
cargo test --locked -p colophon-core --test v1_format --test v1_secrets --test v1_files --test v06_wire_vectors
node conformance/1.0/verifier/run.mjs
node conformance/1.0/second/run.mjs
scripts/fuzz-format.sh 1 4
