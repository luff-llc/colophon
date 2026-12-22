#!/usr/bin/env bash
# From the benchmarked checkout: scripts/register-07-local.sh LANE [TRIALS]
# Set COLOPHON_RECORDS_DIR to store both versions' records in the harness checkout.
set -euo pipefail
if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "usage: $0 LANE [TRIALS]" >&2
  exit 2
fi
lane=$1
case "$lane" in
  mac-mini-rust-1.99.1-core|mac-mini-rust-1.99.1-law) trials=${2:-7} ;;
  mac-mini-rust-1.99.1-fold100k)
    trials=${2:-5}
    [[ "$trials" == 5 ]] || { echo 'The fold100k lane requires exactly five concurrent trials.' >&2; exit 2; }
    ;;
  *) echo "unknown Register lane: $lane" >&2; exit 2 ;;
esac
[[ "$trials" =~ ^[1-9][0-9]*$ && "$trials" -ge 5 ]]
cd "$(dirname "$0")/.."
root=$PWD
commit=$(git rev-parse HEAD)
records=${COLOPHON_RECORDS_DIR:-$root/register/records}
case "$records" in /*) ;; *) records="$root/$records" ;; esac
# Where this machine keeps its build scratch and its Register checkout, and the ssh
# destination of the measuring host: set them, nothing private is written here.
handoff=${COLOPHON_REGISTER_SCRATCH:?set COLOPHON_REGISTER_SCRATCH to a scratch directory}
register=${COLOPHON_REGISTER_CHECKOUT:?set COLOPHON_REGISTER_CHECKOUT to a Register checkout}
mini=${COLOPHON_REGISTER_HOST:?set COLOPHON_REGISTER_HOST to the measuring host (user@host)}

# A v0.6.0 checkout has the harness overlaid. Refuse other tracked changes because the
# commit we send to the mini identifies the product source being measured.
git diff --quiet HEAD -- . \
  ':(exclude)crates/colophon-core/examples/bench07.rs' ':(exclude)scripts/bench-07-wasm.mjs' \
  ':(exclude)scripts/register-07.sh' ':(exclude)scripts/register-07-local.sh' \
  ':(exclude)register/colophon-0.7.json' || {
    echo 'Register requires a clean product source tree' >&2; exit 2;
  }

workspace_manifest=register/colophon-0.7.json
manifest_sha256=$(shasum -a 256 "$workspace_manifest" | cut -d ' ' -f 1)
pins_sha256=$(shasum -a 256 Cargo.lock js/package-lock.json | shasum -a 256 | cut -d ' ' -f 1)
harness_sha256=$(shasum -a 256 crates/colophon-core/examples/bench07.rs \
  scripts/bench-07-wasm.mjs scripts/register-07.sh "$workspace_manifest" | shasum -a 256 | cut -d ' ' -f 1)

while :; do
  status=$(ssh -o BatchMode=yes "$mini" 'pressroom status --json')
  busy=$(python3 -c 'import json,sys; s=json.load(sys.stdin); print(len(s["running"])+len(s["waiting"]))' <<<"$status")
  [[ "$busy" == 0 ]] && break
  echo 'Waiting for the Mac mini Pressroom queue to drain' >&2
  sleep 15
done

parent="$handoff/register-evidence/$commit/$lane"
mkdir -p "$parent"
out=$(mktemp -d "$parent/run.XXXXXXXX")
archive="$out/evidence.tar"
trap 'rm -f "$archive"; rmdir "$out" 2>/dev/null || true' EXIT
MINIRUN_PRESSROOM_CLASS=gate MINIRUN_PRESSROOM_HOLDER=codex:colophon-bench07 \
  "$handoff/bin/minirun" "$root" -- env "COLOPHON_COMMIT=$commit" \
  bash scripts/register-07.sh "$lane" target/register-07/run-input.json "$trials" >"$archive" || {
    result=$?
    if [[ "$result" == 3 ]]; then
      echo 'Mac mini disk preflight failed. Benchmark stopped.' >&2
    fi
    exit "$result"
  }

# Extract only the adapter's expected regular files, and verify the received bytes before sealing.
python3 - "$archive" "$commit" "$lane" "$pins_sha256" "$harness_sha256" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile

archive, commit, lane, pins_sha256, harness_sha256 = sys.argv[1:]
out = Path(archive).parent
with tarfile.open(archive) as tar:
    files = {}
    for member in tar:
        name = member.name
        if not member.isfile() or name in files or not re.fullmatch(r"run-input\.json|trial-[0-9]+-(rust|wasm)\.json", name):
            sys.exit(f"Unexpected archive member: {name}")
        files[name] = tar.extractfile(member).read()
run = json.loads(files["run-input.json"])
if (run["commit"], run["lane"]) != (commit, lane):
    sys.exit("Run input does not match the requested commit and lane")
if (run["pins_sha256"], run["harness_sha256"]) != (pins_sha256, harness_sha256):
    sys.exit("Dependency pins or harness bytes differ from the requested checkout")
expected = {}
for trial in run["evidence"].values():
    for name, digest in trial.items():
        if name in expected:
            sys.exit(f"Evidence file shared by multiple trials: {name}")
        expected[name] = digest
if files.keys() - {"run-input.json"} != expected.keys():
    sys.exit("Archive contents do not match the raw trial evidence list")
for name, digest in expected.items():
    if hashlib.sha256(files[name]).hexdigest() != digest:
        sys.exit(f"Raw evidence hash mismatch: {name}")
for name, contents in files.items():
    (out / name).write_bytes(contents)
PY
echo "Raw Register evidence in $out" >&2
observed_manifest=$(shasum -a 256 "${root}/${workspace_manifest}" | cut -d ' ' -f 1)
[[ "$observed_manifest" == "$manifest_sha256" ]] || {
  echo 'Register manifest changed during the run' >&2; exit 2;
}
cd "$register"
python3 -m register record --manifest "$root/register/colophon-0.7.json" \
  --input "$out/run-input.json" --out-dir "$records"
