#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/tools/wasm-bindgen-0.2.130/bin:$PATH"
export COLOPHON_REQUIRE_RELAY=1
for tool in bun wasm-bindgen python3 devdisk pressroom; do
  command -v "$tool" >/dev/null || { echo "test-hostile requires $tool" >&2; exit 1; }
done
[[ "$(wasm-bindgen --version)" == 'wasm-bindgen 0.2.130' ]] || { echo 'expected wasm-bindgen 0.2.130' >&2; exit 1; }
devdisk status --need 4G
lane=(pressroom run --lane colophon --toolchain rust-1.99.1 --)
# Read each invocation's actual artifact path. Concurrent lane holders can have different targets.
module() {
  "${lane[@]}" cargo build --locked --target wasm32-unknown-unknown --profile "$2" -p "$1" --message-format=json-render-diagnostics |
    python3 -c 'import json, sys
found = []
for line in sys.stdin:
    if not line.startswith("{"): continue
    item = json.loads(line)
    if item.get("reason") == "compiler-artifact" and item["target"]["name"] == sys.argv[1]:
        found.extend(p for p in item["filenames"] if p.endswith(".wasm"))
if len(found) != 1: sys.exit("expected one built wasm module")
print(found[0])' "${1//-/_}"
}
COLOPHON_HOME_WASM="$(module colophon-home-wasm release)"
export COLOPHON_HOME_WASM
sdk="$(module colophon-wasm release-wasm)"
mkdir -p js/dist/wasm
wasm-bindgen --target web --out-dir js/dist/wasm --out-name colophon_wasm "$sdk"
"${lane[@]}" cargo test -p colophon-home-wasm --locked --test v05_hostile_engine
bun test js/test05/hostile relay/hostile
