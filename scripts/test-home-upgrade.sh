#!/usr/bin/env bash
# Upgrade and rollback of one home data directory between an older release and this tree.
#
# One directory is served in turn by the older relay and home module, by this tree's, by the
# older ones again, and by this tree's again. The client is the older release's engine
# throughout, so the run also shows that older clients keep syncing against the newer home.
# It checks that nothing is lost or refused in either direction, and what the older home does
# with the routes and notices the newer one kept (routes.json, notices.jsonl). The journey itself
# is scripts/home-upgrade/upgrade_rollback.rs.
#
# Opt-in: no CI job runs this. Run it before a home is moved to a new build.
#
# From v0.5.7 the way forward passes and the way back does not: that release refuses the state
# file this tree's home writes ("unknown checkpoint version"). To go back there, restore the
# backup made before the upgrade.
#
# The client here is always the older release's, and it makes the library too. So a pass does not
# show that a home can go back after a newer app has written to it: make a backup before moving a
# real home, whatever this says.
#
#   scripts/test-home-upgrade.sh
#
# The older release. Nothing is asked of your own checkouts: the script exports the older ref
# from this repository's history into a temporary directory (`git archive`), adds the journey
# and a one-line override to that copy's relay test support (so one test can start either
# relay), and removes the copy when it ends.
#
#   COLOPHON_OLD_REF     the older release's tag or commit (default v0.7.0). It must be in this
#                        repository's history: `git fetch --tags` first if it is not.
#   COLOPHON_OLD_WASM    a home module already built from that ref, to skip building it
#   COLOPHON_NEW_WASM    a home module already built from this tree, to skip building it
#
# The journey is written against the relay test support of v0.5.7 to v0.7.0
# (crates/colophon-home-wasm/tests/support_relay). Another ref works only while that support
# keeps its shape; the script stops if the line it overrides is not there.
#
# Other settings:
#
#   COLOPHON_CARGO       the cargo command, when builds go through a wrapper, for example
#                        COLOPHON_CARGO="mywrapper run -- cargo". Default: cargo.
#                        The two modules are always built into the temporary directory; the
#                        journey's own build uses cargo's usual target directory.
#   COLOPHON_UPGRADE_HISTORIES   the history policies to run (default "members public")
#   COLOPHON_UPGRADE_KEEP=1      keep the temporary directory (the older tree, the home data
#                                directories and the logs) and print where it is
#
# Needs: git, bun, cargo with the wasm32-unknown-unknown target, python3. The relays listen on
# 127.0.0.1 only, on ports the system picks.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

old_ref="${COLOPHON_OLD_REF:-v0.7.0}"
read -r -a cargo <<< "${COLOPHON_CARGO:-cargo}"
histories="${COLOPHON_UPGRADE_HISTORIES:-members public}"

for tool in git bun python3 "${cargo[0]}"; do
  command -v "$tool" >/dev/null || { echo "test-home-upgrade: $tool is required" >&2; exit 1; }
done
git rev-parse --verify --quiet "$old_ref^{commit}" >/dev/null \
  || { echo "test-home-upgrade: $old_ref is not in this repository (git fetch --tags)" >&2; exit 1; }

work="$(mktemp -d "${TMPDIR:-/tmp}/colophon-home-upgrade.XXXXXX")"
cleanup() {
  if [[ "${COLOPHON_UPGRADE_KEEP:-0}" == 1 ]]; then echo "test-home-upgrade: kept $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

# The older tree, as a temporary copy.
old="$work/old"
mkdir -p "$old" "$work/data"
git archive "$old_ref" | tar -x -C "$old"
support="$old/crates/colophon-home-wasm/tests/support_relay/mod.rs"
default_relay='    let relay = root.join("relay/server.js");'
[[ -f "$support" ]] && grep -qxF "$default_relay" "$support" \
  || { echo "test-home-upgrade: $old_ref has no relay test support of the expected shape" >&2; exit 1; }
python3 - "$support" "$default_relay" <<'PY'
import sys
path, line = sys.argv[1], sys.argv[2]
text = open(path).read()
override = ('    let relay = std::env::var("COLOPHON_RELAY_SCRIPT").map(PathBuf::from)'
            '.unwrap_or_else(|_| root.join("relay/server.js"));')
open(path, "w").write(text.replace(line, override, 1))
PY
cp scripts/home-upgrade/upgrade_rollback.rs "$old/crates/colophon-home-wasm/tests/upgrade_rollback.rs"

# Build the home module of the tree `$1` into the target directory `$2` and print the path of
# the module cargo wrote. Each module gets a target directory of its own under the temporary
# directory: the module's file name carries no hash, so in a target directory shared by two
# versions of this workspace cargo can call one version fresh while the file is the other's.
build_module() {
  (cd "$1" && "${cargo[@]}" build --locked --target wasm32-unknown-unknown --release \
      -p colophon-home-wasm --target-dir "$2" --message-format=json) \
    | python3 -c '
import json, sys
found = None
for line in sys.stdin:
    try:
        message = json.loads(line)
    except ValueError:
        continue
    for name in message.get("filenames") or []:
        if name.endswith("colophon_home_wasm.wasm"):
            found = name
if not found:
    sys.exit("test-home-upgrade: the build wrote no home module")
print(found)'
}

old_wasm="${COLOPHON_OLD_WASM:-}"
if [[ -z "$old_wasm" ]]; then
  echo "test-home-upgrade: building the $old_ref home module"
  built="$(build_module "$old" "$work/target-old")"
  old_wasm="$work/home-old.wasm"; cp "$built" "$old_wasm"
fi
new_wasm="${COLOPHON_NEW_WASM:-}"
if [[ -z "$new_wasm" ]]; then
  echo "test-home-upgrade: building this tree's home module"
  built="$(build_module "$root" "$work/target-new")"
  new_wasm="$work/home-new.wasm"; cp "$built" "$new_wasm"
fi
for module in "$old_wasm" "$new_wasm"; do
  [[ -f "$module" ]] || { echo "test-home-upgrade: no module at $module" >&2; exit 1; }
done
if cmp -s "$old_wasm" "$new_wasm"; then
  echo "test-home-upgrade: the two home modules are the same file; the run would compare a build with itself" >&2
  exit 1
fi
echo "test-home-upgrade: older  $old_ref  $(git rev-parse --short "$old_ref^{commit}")  module $(wc -c < "$old_wasm" | tr -d ' ') bytes"
echo "test-home-upgrade: newer  $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- relay crates || echo ' (modified)')  module $(wc -c < "$new_wasm" | tr -d ' ') bytes"
echo "test-home-upgrade: bun $(bun --version)"

failed=0
for history in $histories; do
  echo "test-home-upgrade: history policy $history"
  log="$work/run-$history.log"
  if (cd "$old" && TMPDIR="$work/data" UPGRADE_HISTORY="$history" COLOPHON_REQUIRE_RELAY=1 \
        OLD_RELAY="$old/relay/server.js" OLD_WASM="$old_wasm" \
        NEW_RELAY="$root/relay/server.js" NEW_WASM="$new_wasm" COLOPHON_HOME_WASM="$old_wasm" \
        "${cargo[@]}" test --locked -p colophon-home-wasm --test upgrade_rollback -- --nocapture) > "$log" 2>&1; then
    grep -E '^(===|[A-D]: |test result)' "$log" || true
  else
    failed=1
    echo "test-home-upgrade: FAILED with history policy $history" >&2
    tail -n 60 "$log" >&2
  fi
done
[[ "$failed" == 0 ]] || exit 1
echo "test-home-upgrade: passed"
