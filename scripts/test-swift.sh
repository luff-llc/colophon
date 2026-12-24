#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# An extension-only member of a public protocol is never reached through `any P` (LibraryFlow, Dec 5 and Dec 6).
python3 scripts/check-protocol-defaults.py
# Cache paths stay inside this worktree. --disable-sandbox avoids nested sandbox-exec on
# restricted builders; it does not grant access to filecoordinationd or backup services.
mkdir -p .build/module-cache
export CLANG_MODULE_CACHE_PATH="$PWD/.build/module-cache"
export SWIFTPM_MODULECACHE_OVERRIDE="$PWD/.build/module-cache"
export COLOPHON_SOFTWARE_KEYS=1
# The relay journeys (RelayJourneyTests) start the real relay: they need Bun and the home module, built here.
target="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --locked --quiet --target wasm32-unknown-unknown --release -p colophon-home-wasm
export COLOPHON_HOME_WASM="${COLOPHON_HOME_WASM:-$target/wasm32-unknown-unknown/release/colophon_home_wasm.wasm}"
# The full CI run must exercise the CLI-backed journeys and a populated library.
# Copy the test transport into this checkout and leave a normal CLI in the shared target.
if [[ -n "${CI:-}" ]]; then
  cargo build --locked --quiet -p colophon-cli --features test-hooks
  export KEYS_E2E_CLI="$PWD/.build/colophon-test-cli"
  cp "$target/debug/colophon" "$KEYS_E2E_CLI"
  cargo build --locked --quiet -p colophon-cli
  export OPEN_SPEED_SIZES="${OPEN_SPEED_SIZES:-1000}"
fi
swift test --disable-sandbox "$@"
