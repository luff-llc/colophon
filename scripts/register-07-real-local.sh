#!/usr/bin/env bash
# MacBook runner. Only a Register run input crosses back from the benchmark.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
root=$PWD
: "${REALBENCH_HOST:?set the mini SSH destination}"
: "${REALBENCH_DIR:?set the prepared fixture directory on the mini}"
: "${REALBENCH_EVIDENCE_DIR:?set the private evidence directory on the mini}"
minirun=${MINIRUN:-$HOME/projects/luff-project-handoff/build/bin/minirun}
register=${REGISTER_ROOT:-$HOME/projects/register}
owner=codex:colophon-bench-real
manifest=register/colophon-0.7-real.json
commit=$(git rev-parse HEAD)
allowed=(
  ':(exclude)crates/colophon-core/examples/bench07_real.rs'
  ':(exclude)crates/colophon-core/examples/realbench/**'
  ':(exclude)scripts/register-07-real.sh'
  ':(exclude)scripts/register-07-real-local.sh'
  ':(exclude)register/colophon-0.7-real.json'
  ':(exclude)register/records-real/**'
)
git diff --quiet HEAD -- . "${allowed[@]}"
[[ -z "$(git ls-files --others --exclude-standard -- . "${allowed[@]}")" ]]

while :; do
  busy=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$REALBENCH_HOST" \
    'pressroom status --json | python3 -c '\''import json,sys; s=json.load(sys.stdin); print(len(s["running"])+len(s["waiting"]))'\''')
  [[ "$busy" =~ ^[0-9]+$ ]]
  [[ "$busy" == 0 ]] && break
  echo 'Waiting for the Mac mini Pressroom queue to drain' >&2
  sleep 20
done

scratch=$(mktemp -d "${TMPDIR:-/tmp}/register-real.XXXXXXXX")
trap 'devdisk finish "$scratch" --owner "$owner" --apply >/dev/null 2>&1 || true' EXIT
devdisk claim "$scratch" --kind scratch --owner "$owner" >/dev/null 2>&1
manifest_sha=$(shasum -a 256 "$manifest" | cut -d ' ' -f 1)
MINIRUN_PRESSROOM_CLASS=gate MINIRUN_PRESSROOM_HOLDER="$owner" "$minirun" "$root" -- \
  env "COLOPHON_COMMIT=$commit" "REALBENCH_DIR=$REALBENCH_DIR" \
  "REALBENCH_EVIDENCE_DIR=$REALBENCH_EVIDENCE_DIR" "REALBENCH_MEMBER_DIRS=${REALBENCH_MEMBER_DIRS:-}" \
  bash scripts/register-07-real.sh run >"$scratch/run-input.json"
[[ "$manifest_sha" == "$(shasum -a 256 "$manifest" | cut -d ' ' -f 1)" ]]
PYTHONDONTWRITEBYTECODE=1 python3 - "$scratch/run-input.json" "$manifest" "$commit" <<'PY'
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import sys

path, manifest, commit = sys.argv[1:]
spec = spec_from_file_location("seal_input", "crates/colophon-core/examples/realbench/seal_input.py")
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
run = json.loads(Path(path).read_bytes())
assert set(run) == {"schema", "product", "suite", "lane", "commit", "version", "build",
                    "pins_sha256", "harness_sha256", "environment", "trial_ids", "samples", "evidence"}
assert run["commit"] == commit and run["lane"] == "mac-mini-rust-1.99.1-real"
assert run["pins_sha256"] == mod.files_digest(mod.PINS)
assert run["harness_sha256"] == mod.files_digest((*mod.HARNESS, manifest))
assert run["trial_ids"] == [f"trial-{i:03d}" for i in range(1, 6)]
for trial, files in run["evidence"].items():
    assert set(files) == {f"{trial}.json"} and all(re.fullmatch(r"[a-f0-9]{64}", s) for s in files.values())
assert set(run["environment"]) == {"kind", "fixture", "fixture_sha256", "runner", "hardware", "os",
                                  "toolchain", "configuration", "coverage_sha256"}
assert all(re.fullmatch(r"[a-f0-9]{64}", run["environment"][k]) for k in ("fixture_sha256", "coverage_sha256"))
PY
cd "$register"
PYTHONDONTWRITEBYTECODE=1 python3 -m register record --manifest "$root/$manifest" \
  --input "$scratch/run-input.json" --out-dir "$root/register/records-real"
