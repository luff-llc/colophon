#!/usr/bin/env bash
# Mac mini only, under minirun's Colophon Pressroom gate. Stdout carries one JSON object.
# prepare: REALBENCH_BACKUP points at the backup and REALBENCH_DIR is a new private path.
# inventory/run: REALBENCH_DIR is the prepared fixture, REALBENCH_EVIDENCE_DIR is private.
# REALBENCH_MEMBER_DIRS lists existing enrollment roots on the mini, separated by colons.
set -euo pipefail
umask 077
ulimit -c 0
cd "$(dirname "$0")/.."
export PATH="$HOME/.bun/bin:/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN=1.99.1 CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
: "${REALBENCH_DIR:?set the mini fixture directory}"
: "${PRESSROOM_JOB:?run through minirun}"
[[ "$CARGO_TARGET_DIR" == */colophon/rust-1.99.1/*/target ]]
manifest=register/colophon-0.7-real.json
loader=crates/colophon-core/examples/realbench
lane=mac-mini-rust-1.99.1-real
owner=codex:colophon-bench-real

require_gate() {
  pressroom status --json | python3 -c '
import json, os, sys
jobs = json.load(sys.stdin)["running"]
assert len(jobs) == 1
j, = jobs
assert (j["job"], j["class"], j["threads"], j["memoryGb"]) == (os.environ["PRESSROOM_JOB"], "gate", 6, 8)
'
}
cleanup() {
  python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$1"
}
require_gate
if [[ ${1:-} == prepare ]]; then
  : "${REALBENCH_BACKUP:?set the backup file on the mini}"
  : "${REALBENCH_HOME_KEY_FILE:?set the existing home member key file on the mini}"
  prefix="$HOME/ci/realbench-"
  [[ "$REALBENCH_DIR" == "$prefix"* && "${REALBENCH_DIR#"$prefix"}" =~ ^[a-zA-Z0-9]+$ ]]
  [[ "$(cd "$HOME/ci" && pwd -P)" == "$HOME/ci" ]]
  devdisk status --need 6G --floor 20G >/dev/null 2>&1
  mkdir -m 700 "$REALBENCH_DIR"
  trap 'cleanup "$REALBENCH_DIR"' EXIT
  if ! devdisk claim "$REALBENCH_DIR" --kind scratch --owner "$owner" >/dev/null 2>&1; then
    echo 'Fixture scratch claim failed' >&2
    exit 1
  fi
  cp "$REALBENCH_BACKUP" "$REALBENCH_DIR/backup.tar.gz"
  digest=$(shasum -a 256 "$REALBENCH_DIR/backup.tar.gz" | cut -d ' ' -f 1)
  expected=$(cut -d ' ' -f 1 <"$REALBENCH_BACKUP.sha256")
  fixture=$(python3 -c 'import json,sys; print(next(iter(json.load(open(sys.argv[1]))["lanes"].values()))["fixture"])' "$manifest")
  if ! [[ "$digest" =~ ^[a-f0-9]{64}$ && "$digest" == "$expected" && "$fixture" == "staging-home-backup-sha256-${digest:0:16}" ]]; then
    echo 'Fixture checksum validation failed' >&2
    exit 1
  fi
  printf '%s\n' "$digest" >"$REALBENCH_DIR/sha256"
  python3 "$loader/unpack.py" "$REALBENCH_DIR/backup.tar.gz" "$REALBENCH_DIR/source"
  cp "$REALBENCH_HOME_KEY_FILE" "$REALBENCH_DIR/home-key.jwk"
  chmod 600 "$REALBENCH_DIR/home-key.jwk"
  rm "$REALBENCH_DIR/backup.tar.gz"
  trap - EXIT
  printf '%s\n' "$digest"
  exit
fi

mode=${1:-run}
[[ "$mode" == inventory || "$mode" == run ]]
: "${REALBENCH_EVIDENCE_DIR:?set the private evidence directory on the mini}"
[[ "${COLOPHON_COMMIT:-}" =~ ^[a-f0-9]{40}$ ]]
python3 - "$REALBENCH_DIR" "$REALBENCH_EVIDENCE_DIR" <<'PY'
from pathlib import Path
import stat
import sys
fixture, evidence = map(Path, sys.argv[1:])
for path in (fixture, evidence):
    assert path == path.resolve() and path.is_relative_to(Path.home() / "ci")
assert fixture not in evidence.parents and evidence not in fixture.parents and fixture != evidence
assert (fixture / "source/data").is_dir() and (fixture / "home-key.jwk").is_file()
evidence.mkdir(mode=0o700, exist_ok=True)
for path in (fixture, evidence):
    assert stat.S_IMODE(path.stat().st_mode) == 0o700
PY
devdisk status --need 6G --floor 20G >/dev/null 2>&1
[[ "$(rustc -V)" == 'rustc 1.99.1 '* ]]
cargo build --offline --locked --release -p colophon-core --example bench07_real >&2
cargo build --offline --locked --release -p colophon-home-wasm --target wasm32-unknown-unknown >&2
bench="$CARGO_TARGET_DIR/release/examples/bench07_real"
wasm="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/colophon_home_wasm.wasm"
run=$(mktemp -d "$REALBENCH_EVIDENCE_DIR/run.XXXXXXXX")
trial_copy=
trap 'if [[ -n "$trial_copy" ]]; then cleanup "$trial_copy"; fi' EXIT
export REALBENCH_MEMBER_DIRS="${REALBENCH_MEMBER_DIRS:-$REALBENCH_DIR/members}"
trials=5
[[ "$mode" == run ]] || trials=1
for ((i=1; i<=trials; i++)); do
  trial_copy=$(mktemp -d "$REALBENCH_DIR/trial.XXXXXXXX")
  cp -cR "$REALBENCH_DIR/source/." "$trial_copy/" 2>/dev/null
  require_gate
  printf -v name 'trial-%03d.json' "$i"
  bench_mode=trial
  [[ "$mode" != inventory ]] || bench_mode=inventory
  if ! bun "$loader/relay.mjs" "$bench_mode" "$trial_copy" "$wasm" "$REALBENCH_DIR/home-key.jwk" "$bench" "$run/$name" \
      >/dev/null 2>"$trial_copy/stage"; then
    # Only fixed stage text leaves the mini on failure.
    LC_ALL=C grep -Ex -e 'realbench client(: [a-z ]+| panic)' \
      -e 'realbench relay failed( in [a-z ]+( [A-Z0-9_]+)?)?' \
      -e 'relay failed to open the snapshot|nonlocal or non-read request|slot evidence' \
      "$trial_copy/stage" >&2 || true
    echo "Real benchmark trial $i failed before producing evidence" >&2
    exit 1
  fi
  cleanup "$trial_copy"
  trial_copy=
  echo "Real benchmark trial $i of $trials complete" >&2
done
require_gate
if [[ "$mode" == inventory ]]; then
  python3 - "$run/trial-001.json" <<'PY'
import json
import re
import sys
with open(sys.argv[1]) as file:
    rows = json.load(file)["libraries"]
out = [{key: row[key] for key in ("prefix", "eligible", "usable") if key in row} for row in rows]
assert all(re.fullmatch(r"[a-f0-9]{8}", value)
           for row in out for value in [row["prefix"], *row.get("eligible", []), *row.get("usable", [])])
print(json.dumps(out))
PY
  exit
fi
python3 "$loader/seal_input.py" "$manifest" "$lane" "$run" "$REALBENCH_DIR/sha256"
