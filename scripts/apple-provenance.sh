#!/usr/bin/env bash
# Hash source bytes, including dirty/untracked crate sources; never writes Git's index or objects.
# Only the crates linked into the framework count: colophon-ffi and the workspace crates it depends
# on (normal and build dependencies), so a change to the CLI or the homes doesn't name a new framework.
set -euo pipefail
cd "${1:?repository root required}"
ffi_crates() {
  cargo metadata --format-version 1 --locked | python3 -c '
import json, os, sys
meta = json.load(sys.stdin)
packages = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
start = next(p["id"] for p in meta["packages"] if p["name"] == "colophon-ffi" and p["source"] is None)
seen, todo = set(), [start]
while todo:
    pid = todo.pop()
    if pid in seen:
        continue
    seen.add(pid)
    todo += [d["pkg"] for d in nodes[pid]["deps"] if any(k["kind"] in (None, "build") for k in d["dep_kinds"])]
root = os.getcwd()
for pid in seen:
    if packages[pid]["source"] is None:
        print(os.path.relpath(os.path.dirname(packages[pid]["manifest_path"]), root))
' | sort
}
hash() {
  local LC_ALL=C
  export LC_ALL
  local crates
  crates=$(ffi_crates)
  [[ $crates == *crates/colophon-ffi* ]] || { echo 'apple-provenance: colophon-ffi not found' >&2; exit 1; }
  {
    # shellcheck disable=SC2086
    rg --files --hidden $crates | sort | while IFS= read -r file; do shasum -a 256 "$file"; done
    shasum -a 256 Cargo.lock Cargo.toml kinds/*.kinds.json
  } | shasum -a 256 | awk '{print $1}'
}
case "${2:-hash}" in
  hash) hash ;;
  check)
    [[ -d sdk/apple/ColophonFFI.xcframework && -f sdk/apple/ColophonFFI.source-hash ]] &&
      [[ "$(cat sdk/apple/ColophonFFI.source-hash)" == "$(hash)" ]]
    ;;
  *) echo 'usage: apple-provenance.sh ROOT [hash|check]' >&2; exit 2 ;;
esac
