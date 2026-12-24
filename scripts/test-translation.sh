#!/usr/bin/env bash
# Translations between kinds: the cases, then random ones that the Rust reader answered and the
# JavaScript reader, which shares no code with it, has to answer the same.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v node >/dev/null || { echo "test-translation: node is required" >&2; exit 1; }
made=$(mktemp)
trap 'rm -f "$made"' EXIT
COLOPHON_TRANSLATE_CASES="$made" cargo test --locked -p colophon-translate
node conformance/translation/run.mjs
node conformance/translation/run.mjs "$made"
