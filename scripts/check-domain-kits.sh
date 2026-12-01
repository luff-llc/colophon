#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# == 1 ]]; then
  exec python3 scripts/generate-swift-domains.py --check "$1"
fi
schema=$(mktemp)
trap 'rm -f "$schema"' EXIT
cargo run --locked --quiet -p colophon-core --example swift_schema > "$schema"
python3 scripts/generate-swift-domains.py --check "$schema"
