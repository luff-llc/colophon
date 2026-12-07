#!/usr/bin/env bash
# Run on the Mac mini under a single Pressroom gate admission. Stdout is a tar archive.
set -euo pipefail
if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "usage: $0 LANE OUT-RUN-INPUT.json [TRIALS]" >&2
  exit 2
fi
lane=$1
output=$2
case "$lane" in
  mac-mini-rust-1.99.1-core) metric_set=core; trials=${3:-7} ;;
  mac-mini-rust-1.99.1-law) metric_set=law; trials=${3:-7} ;;
  mac-mini-rust-1.99.1-fold100k) metric_set=fold100k; trials=${3:-5} ;;
  *) echo "unknown Register lane: $lane" >&2; exit 2 ;;
esac
[[ "$trials" =~ ^[1-9][0-9]*$ && "$trials" -ge 5 ]]
if [[ "$metric_set" == fold100k && "$trials" != 5 ]]; then
  echo 'The fold100k lane requires exactly five concurrent trials.' >&2
  exit 2
fi
[[ "${COLOPHON_COMMIT:-}" =~ ^[a-f0-9]{40}$ ]]
: "${PRESSROOM_JOB:?run inside Pressroom}"
: "${CARGO_TARGET_DIR:?run in the shared Colophon Pressroom build lane}"
[[ "$PRESSROOM_THREADS" == 6 && "$CARGO_TARGET_DIR" == */colophon/rust-1.99.1/*/target ]]
export PATH="$HOME/.bun/bin:/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN=1.99.1
case "$output" in /*) ;; *) output="$PWD/$output" ;; esac
cd "$(dirname "$0")/.."

# All six offered threads are held for this job. Check the actual admission, not just
# the caller's requested class, and refuse to time alongside any other Pressroom job.
require_gate() {
  pressroom status --json | python3 -c '
import json, os, sys
running = json.load(sys.stdin)["running"]
if len(running) != 1:
    sys.exit("Register requires the Mac mini to be drained of other Pressroom jobs")
job = running[0]
if (job["job"], job["class"], job["threads"], job["memoryGb"]) != (os.environ["PRESSROOM_JOB"], "gate", 6, 8):
    sys.exit("Register requires one Pressroom gate admission with 6 threads and 8 GB")
'
}
require_gate
bench="$CARGO_TARGET_DIR/release/examples/bench07"
wasm="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/colophon_home_wasm.wasm"
if [[ "$metric_set" == law ]]; then
  cargo rustc --locked --release -p colophon-core --example bench07 -- --cfg bench07_law >&2
elif [[ "$metric_set" == fold100k ]]; then
  cargo build --locked --release -p colophon-core --example bench07 --no-default-features >&2
else
  cargo build --locked --release -p colophon-core --example bench07 >&2
fi
cargo build --locked --target wasm32-unknown-unknown --release -p colophon-home-wasm >&2

mkdir -p target/register-07
run=$(mktemp -d "$PWD/target/register-07/run.XXXXXXXX")
echo "Register $lane raw evidence at $run" >&2
run_trial() {
  local trial trial_tmp
  printf -v trial 'trial-%03d' "$1"
  echo "Register $lane $trial of $trials" >&2
  trial_tmp=$(mktemp -d "$run/tmp.XXXXXXXX")
  TMPDIR="$trial_tmp" "$bench" "$metric_set" "$run/$trial-rust.json" >&2
  if [[ "$metric_set" == core ]]; then
    TMPDIR="$trial_tmp" bun scripts/bench-07-wasm.mjs "$wasm" "$run/$trial-wasm.json" >&2
  fi
  rmdir "$trial_tmp"
}
if [[ "$metric_set" == fold100k ]]; then
  require_gate
  trial_pids=()
  for ((i=1; i<=trials; i++)); do
    run_trial "$i" &
    trial_pids+=("$!")
  done
  failed=0
  for pid in "${trial_pids[@]}"; do
    wait "$pid" || failed=1
  done
  [[ "$failed" == 0 ]]
else
  for ((i=1; i<=trials; i++)); do
    require_gate
    run_trial "$i"
  done
fi
require_gate

python3 - "$lane" "$metric_set" "$run" "$trials" <<'PY'
import hashlib
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys

lane, metric_set, run, trials = sys.argv[1:]
run = Path(run)
manifest_path = Path("register/colophon-0.7.json")
manifest = json.loads(manifest_path.read_bytes())
spec = manifest["lanes"][lane]

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def files_digest(paths):
    # Hash the ordered, unambiguous shasum listing with repository-relative names.
    listing = "".join(f"{sha(Path(p))}  {p}\n" for p in paths)
    return hashlib.sha256(listing.encode()).hexdigest()

def command(*args):
    return subprocess.check_output(args, text=True).strip()

def require(condition, message):
    if not condition:
        sys.exit(message)

workspace = Path("Cargo.toml").read_text().split("[workspace.package]\n", 1)[1].split("\n[", 1)[0]
version = re.search(r'^version\s*=\s*"([^"]+)"', workspace, re.MULTILINE).group(1)
trial_ids = []
samples = {name: [] for name in spec["metrics"]}
evidence = {}
checks = {}
pids = set()
wasm_artifact = None
for i in range(1, int(trials) + 1):
    trial = f"trial-{i:03d}"
    trial_id = f"{run.name}-{trial}"
    paths = [run / f"{trial}-rust.json"]
    if metric_set == "core":
        paths.append(run / f"{trial}-wasm.json")
    trial_ids.append(trial_id)
    evidence[trial_id] = {path.name: sha(path) for path in paths}
    metrics = {}
    for path in paths:
        raw = json.loads(path.read_bytes())
        pid = raw["pid"]
        require(type(pid) is int and pid > 0 and pid not in pids, f"{path.name}: reused process ID")
        pids.add(pid)
        if path == paths[0]:
            require(raw["metric_set"] == metric_set, f"{path.name}: incorrect metric set")
        else:
            artifact = (raw["wasm_sha256"], raw["wasm_bytes"])
            require(wasm_artifact in (None, artifact), f"{path.name}: WASM changed during the run")
            wasm_artifact = artifact
        require(not (metrics.keys() & raw["metrics"].keys()), f"{path.name}: duplicate metrics")
        metrics.update(raw["metrics"])
    require(metrics.keys() == samples.keys(), f"{trial_id}: missing or unexpected metrics")
    for name, raw in metrics.items():
        value = raw["sample"]
        require(type(value) in (int, float) and math.isfinite(value) and value > 0,
                f"{trial_id}: invalid {name} sample")
        iterations = raw.get("iterations", [value])
        require(statistics.median(iterations) == value, f"{trial_id}: incorrect {name} median")
        if metric_set == "fold100k":
            require(len(iterations) == 1 and "warmup" not in raw, f"{trial_id}: expected one unprimed replay")
        outputs = raw["checks"]
        require(len(outputs) == len(iterations), f"{trial_id}: incomplete {name} output")
        if name != "wasm_cold_load_ms":
            fixtures = {out["fixture_sha256"] for out in outputs}
            require(len(fixtures) == len(outputs), f"{trial_id}: reused {name} fixture")
        require(checks.setdefault(name, outputs) == outputs,
                f"{trial_id}: {name} fixture or result changed between processes")
        samples[name].append(value)

result = {
    "schema": 1, "product": manifest["product"], "suite": manifest["suite"],
    "lane": lane, "commit": os.environ["COLOPHON_COMMIT"], "version": version, "build": None,
    "pins_sha256": files_digest(["Cargo.lock", "js/package-lock.json"]),
    "harness_sha256": files_digest([
        "crates/colophon-core/examples/bench07.rs", "scripts/bench-07-wasm.mjs",
        "scripts/register-07.sh", str(manifest_path),
    ]),
    "environment": {
        "kind": "host", "fixture": spec["fixture"],
        "runner": "pressroom colophon/rust-1.99.1 on mikes-mac-mini",
        "hardware": command("sysctl", "machdep.cpu.brand_string", "hw.ncpu", "hw.memsize"),
        "os": command("sw_vers"),
        "toolchain": f'{command("rustc", "-V")}\nbun {command("bun", "--version")}',
        "configuration": (
            "release; 5 concurrent single-thread trials in one 6-thread pressroom admission; "
            "8 GB; no warmup; colophon-core default features disabled"
            if metric_set == "fold100k" else "release; pressroom 6 threads 8 GB"
        ),
    },
    "trial_ids": trial_ids, "samples": samples, "evidence": evidence,
}
(run / "run-input.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
PY
if [[ "$output" != "$run/run-input.json" ]]; then
  mkdir -p "$(dirname "$output")"
  cp "$run/run-input.json" "$output"
fi
COPYFILE_DISABLE=1 tar -cf - -C "$run" run-input.json $(cd "$run" && printf '%s\n' trial-*.json)
