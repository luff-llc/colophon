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
if [[ "${COLOPHON_SKIP_BUILD:-}" != 1 ]]; then
  cargo build --locked -p colophon-wasm --target wasm32-unknown-unknown --profile release-wasm
  cargo build --locked -p colophon-verify-wasm --target wasm32-unknown-unknown --profile release-wasm-small
fi
target="${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown"
rm -rf js/dist
mkdir -p js/dist/wasm js/dist/verify-wasm
wasm-bindgen --target web --out-dir js/dist/wasm --out-name colophon_wasm "$target/release-wasm/colophon_wasm.wasm"
wasm-bindgen --target web --remove-name-section --remove-producers-section \
  --out-dir js/dist/verify-wasm --out-name colophon_verify_wasm "$target/release-wasm-small/colophon_verify_wasm.wasm"
cp js/src/verify/module.d.ts js/dist/verify-wasm/module.d.ts
if command -v wasm-opt >/dev/null 2>&1; then
  wasm=js/dist/verify-wasm/colophon_verify_wasm_bg.wasm
  wasm-opt -Oz --all-features "$wasm" -o "$wasm.opt"
  mv "$wasm.opt" "$wasm"
fi
cd js
./node_modules/.bin/tsc -p tsconfig.json
