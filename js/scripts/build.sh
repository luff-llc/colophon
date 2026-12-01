#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="$HOME/.cargo/tools/wasm-bindgen-0.2.130/bin:/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
expected=0.2.130
actual="$(wasm-bindgen --version)"
if [[ "$actual" != "wasm-bindgen $expected" ]]; then
  echo "Expected wasm-bindgen $expected; found $actual" >&2
  exit 1
fi
case "${1:-full}" in
  full) package=js; set -- ;;
  slim) package=js/slim; set -- --no-default-features --features web05,zero-on-free ;;
  *) echo "Usage: $0 [full|slim]" >&2; exit 2 ;;
esac
cargo build "$@" --locked -p colophon-wasm --target wasm32-unknown-unknown --profile release-wasm
mkdir -p "$package/dist/wasm"
wasm-bindgen --target web --out-dir "$package/dist/wasm" --out-name colophon_wasm "${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release-wasm/colophon_wasm.wasm"
js/node_modules/.bin/tsc -p "$package/tsconfig.json"
