#!/bin/sh
# Build the phone page: the checker as WebAssembly, inlined with the model's "start" world.
set -eu
cd "$(dirname "$0")/../../.."
cargo build -q -p colophon-law --lib --no-default-features --target wasm32-unknown-unknown --profile release-wasm
python3 - <<'PY'
import base64, json
w = base64.b64encode(open("target/wasm32-unknown-unknown/release-wasm/colophon_law.wasm","rb").read()).decode()
start = json.load(open("crates/colophon-law/conformance/worlds.json"))["worlds"]["start"]
n = sum(1 for l in open("crates/colophon-law/conformance/vectors.jsonl") if l.strip())
page = open("crates/colophon-law/web/page.html").read()
page = page.replace("__WASM__", w).replace("__WORLD__", json.dumps(start)).replace('<b id="nvec">27,648</b>', f'<b id="nvec">{n:,}</b>')
open("target/law-page.html","w").write(page)
print("target/law-page.html", len(page))
PY
