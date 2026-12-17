#!/usr/bin/env bash
# Builds what the JavaScript SDK's tests need and runs them (js/): the web05 wasm exports and their wasm-bindgen glue,
# the test-only session conformance module and its glue (js/.conformance/, never part of the package), the relay's
# home module, the strict TypeScript build, then the 0.5 session's unit tests and its journeys against the real relay
# under Bun (bun test), the 0.6 hosts' tests (js/test06: stream and cell host unit tests, session conformance replay,
# and handoff and session journeys against the real relay over WebSockets), and the 0.5 journeys, IndexedDB, WebCrypto
# key handles and a WebAuthn passkey with PRF in headless Chrome (driven by js/test05/run-browser.ts). Use `--check-tools`
# alone to check command availability and the wasm-bindgen version before building.
# Other arguments go to `bun test` (for example `-t quorum`).
#
# Each test stops its own children. Allow browser helpers to exit, then fail and clean up
# only processes that still name this run's relay directory or browser profile.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
export PATH="$HOME/.cargo/tools/wasm-bindgen-0.2.130/bin:/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
target="${CARGO_TARGET_DIR:-$root/target}"
export CARGO_TARGET_DIR="$target"
for tool in bun node npm openssl wasm-bindgen; do
  command -v "$tool" >/dev/null || { echo "test-js: $tool is required" >&2; exit 1; }
done
expected=0.2.130
[[ "$(wasm-bindgen --version)" == "wasm-bindgen $expected" ]] || { echo "test-js: wasm-bindgen $expected is required; found $(wasm-bindgen --version)" >&2; exit 1; }
if [[ $# == 1 && $1 == --check-tools ]]; then
  echo "test-js: required tools found"
  exit 0
fi

cargo build --locked --target wasm32-unknown-unknown --profile release-wasm -p colophon-wasm
cargo build --locked --target wasm32-unknown-unknown --profile release-wasm -p colophon-conformance-wasm
cargo build --locked --target wasm32-unknown-unknown --release -p colophon-home-wasm
export COLOPHON_HOME_WASM="${COLOPHON_HOME_WASM:-$target/wasm32-unknown-unknown/release/colophon_home_wasm.wasm}"
echo "test-js: home module $(wc -c < "$COLOPHON_HOME_WASM" | tr -d ' ') bytes"
rm -rf js/dist
mkdir -p js/dist/wasm
wasm-bindgen --target web --out-dir js/dist/wasm --out-name colophon_wasm "$target/wasm32-unknown-unknown/release-wasm/colophon_wasm.wasm"
rm -rf js/.conformance
mkdir -p js/.conformance
wasm-bindgen --target web --out-dir js/.conformance --out-name colophon_conformance "$target/wasm32-unknown-unknown/release-wasm/colophon_conformance_wasm.wasm"
npm ci --prefix js --no-audit --no-fund
(cd js && ./node_modules/.bin/tsc -p tsconfig.json && ./node_modules/.bin/tsc -p test05/tsconfig.json && ./node_modules/.bin/tsc -p test06/tsconfig.json)
echo "test-js: TypeScript built (strict), tests typechecked"

# Bun creates both relay config files and Chrome profiles under tmpdir(). Concurrent
# checkouts can start and finish during this run, so a machine-wide PID diff is unsafe.
run="$(mktemp -d /tmp/colophon-js-XXXXXXXX)"
trap 'rm -r -- "$run"' EXIT
export TMPDIR="$run"
bun -e 'if (require("node:os").tmpdir() !== process.env.TMPDIR) throw Error("Bun did not select the test directory")'
status=0
(cd js && bun test test05 "$@") || status=$?
(cd js && bun test test06 "$@") || status=$?
(cd js && bun test05/run-browser.ts) || status=$?

# Chrome can exit before its helpers do. A failed process query is not a clean run.
pattern="/${run##*/}/colophon-js-(relay|browser)-"
for attempt in {0..50}; do
  if left="$(pgrep -f "$pattern")"; then
    if (( attempt == 50 )); then
      echo "test-js: processes still running after five seconds: $left" >&2
      ps -p "${left//$'\n'/,}" -o pid=,comm= >&2 || true
      pkill -KILL -f "$pattern" || true
      exit 1
    fi
    sleep 0.1
  else
    [[ $? == 1 ]] || { echo "test-js: process check failed" >&2; exit 1; }
    echo "test-js: no relay or browser process left behind"
    exit "$status"
  fi
done
