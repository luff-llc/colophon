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
cargo build --locked -p colophon-wasm --target wasm32-unknown-unknown --profile release-wasm
rm -rf js/dist
mkdir -p js/dist/wasm
# The function names take more room than the code. The module in the target directory keeps them.
wasm-bindgen --target web --remove-name-section --out-dir js/dist/wasm --out-name colophon_wasm "${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release-wasm/colophon_wasm.wasm"
cd js
./node_modules/.bin/tsc -p tsconfig.json
