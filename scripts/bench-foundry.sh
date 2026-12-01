#!/usr/bin/env bash
# Run from Colophon with the path to a Foundry checkout whose web WASM is built.
set -euo pipefail
if [[ $# -lt 1 || $# -gt 5 ]]; then
  echo 'Usage: scripts/bench-foundry.sh FOUNDRY_CHECKOUT [ticks] [Hz] [members] [ticks-per-message]' >&2
  exit 2
fi
foundry="$(cd "$1" && pwd)"
shift
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/tools/wasm-bindgen-0.2.130/bin:/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
target="${CARGO_TARGET_DIR:-$PWD/target}/wasm32-unknown-unknown"
if [[ "${COLOPHON_SKIP_BUILD:-}" != 1 ]]; then
  [[ "$(wasm-bindgen --version)" == 'wasm-bindgen 0.2.130' ]] || { echo 'Expected wasm-bindgen 0.2.130' >&2; exit 1; }
  cargo build --locked --target wasm32-unknown-unknown --profile release-wasm -p colophon-wasm
  wasm-bindgen --target web --out-dir js/dist/wasm --out-name colophon_wasm "$target/release-wasm/colophon_wasm.wasm"
  cargo build --locked --target wasm32-unknown-unknown --release -p colophon-home-wasm
fi
export COLOPHON_HOME_WASM="${COLOPHON_HOME_WASM:-$target/release/colophon_home_wasm.wasm}"
exec bun js/scripts/bench-foundry.mjs "$foundry" "$@"
