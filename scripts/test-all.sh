#!/usr/bin/env bash
# Everything that can be checked without a Mac or an Android device, in the order that finds a mistake soonest.
# Run it before a push. `cargo test --workspace` alone leaves out the ignored cases, among them the command line's
# against a real home; test-home.sh runs those. Arguments name the parts to run: readme rust format home translation js kotlin.
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -gt 0 ] || set -- readme rust format home translation js kotlin
for part in "$@"; do
  echo "test-all: $part"
  case "$part" in
    readme) python3 scripts/check-readme.py --self-test ;;
    rust)
      cargo clippy --locked --workspace --all-targets -- -D warnings
      cargo test --workspace --locked --no-fail-fast
      ;;
    format | home | translation | js | kotlin) bash "scripts/test-$part.sh" ;;
    *) echo "test-all: no part is called $part" >&2; exit 2 ;;
  esac
done
echo "test-all: passed: $*"
