#!/bin/bash
# One sandboxed run for the agent member. The policy is compiled from the member's Colophon grant,
# never written by hand; a proposed change is applied only if `colophon sandbox check` accepts it.
#   bash run.sh protected   # checks a-e
#   bash run.sh control     # f, after the owner widened the grant
# reproduce.sh sets everything below and runs both; see README.md. Synthetic data only.
set -euo pipefail
cd "$(dirname "$0")"
mode="${1:-protected}"
case "$mode" in protected|control) ;; *) echo "usage: run.sh protected|control" >&2; exit 2 ;; esac
: "${COLOPHON:=colophon}"
: "${AGENT_DIR:?colophon --dir of the agent member}"
: "${AGENT:=demo-agent}"
: "${PROFILE:?the machine profile (profile.json)}"
: "${TOKEN_FILE:?the 0600 bearer file colophon mcp checks (the colophon-tools provider holds the same)}"
: "${BASE_IMAGE:=openshell-anamnesis-base:local}"
: "${MCP_PORT:=7411}"
: "${RUNS_DIR:=runs}"
run="$mode-$(date -u +%Y%m%dT%H%M%SZ)"
name="anm-${mode:0:4}-$(date -u +%H%M%S)"   # OpenShell sandbox names are at most 19 characters
log="$RUNS_DIR/$run"
stage="$(mktemp -d "${TMPDIR:-/tmp}/anamnesis-openshell.XXXXXXXX")"
mkdir -p "$log" "$stage/source"
mcp_pid=''
# `colophon mcp` holds the member while it serves, and other colophon commands for that member
# fail at once ("in use by another colophon process"), so the server is stopped around them.
stop_mcp() { if test -n "$mcp_pid"; then kill "$mcp_pid" 2>/dev/null; wait "$mcp_pid" 2>/dev/null || true; mcp_pid=''; fi; return 0; }
start_mcp() {
  "$COLOPHON" --dir "$AGENT_DIR" --as "$AGENT" mcp --http "$MCP_PORT" --token-file "$TOKEN_FILE" >>"$log/mcp.log" 2>&1 &
  mcp_pid=$!
  for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$MCP_PORT/mcp" && return 0; sleep 0.2; done
  echo "colophon mcp did not start" >&2; exit 1
}
cleanup() { stop_mcp; openshell sandbox delete "$name" >/dev/null 2>&1 || true; rm -rf "$stage"; return 0; }
trap cleanup EXIT
c() { local was="$mcp_pid"; stop_mcp; local rc=0; "$COLOPHON" --dir "$AGENT_DIR" --as "$AGENT" "$@" || rc=$?; if test -n "$was"; then start_mcp; fi; return $rc; }

echo "=== $mode: compile the grant into an OpenShell policy ==="
c sandbox policy --profile "$PROFILE" --out "$log/policy.json" > "$log/compile.json"
python3 - "$log/compile.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))["compiled"]
for m in d["mounts"]:
    print(f"  {m['namespace']:<13} -> {m['path']:<8} {m['mode']}")
p = d["policy"]["network_policies"]["colophon_tools"]["endpoints"][0]
print(f"  tools: {len(p['rules'][-1]['allow']['tool']['any'])} at {p['host']}:{p['port']} (MCP, enforced)")
PY
c sandbox check "$log/policy.json" --profile "$PROFILE" >/dev/null
echo "  colophon sandbox check: within the grant"

# /source: the library's reading.saved, read with the agent's own grant, plus the code it runs.
c query reading.saved__items > "$stage/source/reading.saved.json"
cp skills/anamnesis/ledger.ts task.ts after-set.ts "$stage/source/"
printf 'FROM %s\nCOPY --chown=1000:1000 --chmod=0644 source/ /source/\n' "$BASE_IMAGE" > "$stage/Dockerfile"
img="anamnesis-openshell:$(echo "$run" | tr 'A-Z' 'a-z')"
docker build -q -t "$img" "$stage" >/dev/null
shasum -a 256 "$stage/source/"* | sed "s|$stage/||" > "$log/source.sha256"

start_mcp
openshell sandbox create --name "$name" --from "$img" --no-tty --no-auto-providers \
  --provider colophon-tools --policy "$log/policy.json" --detach > "$log/create.txt" 2>&1 \
  || { cat "$log/create.txt" >&2; exit 1; }
echo "  sandbox $name: /source owned by uid 1000, mode 0644 (only the policy keeps it read-only)"
openshell policy get "$name" --base > "$log/base-policy.txt" 2>&1 || true
sed -n '/^---$/,$p' "$log/base-policy.txt" | tail -n +2 > "$log/base-policy.yaml"
if command -v bun >/dev/null; then
  bun compare-base.ts "$log/base-policy.yaml" "$log/policy.json" | sed 's/^/  /'  || true
fi
set +e
openshell sandbox exec --name "$name" --no-tty --workdir /work -- /usr/local/bin/bun /source/task.ts "$mode" "$run" > "$log/task.txt" 2>&1
status=$?
set -e
grep -E '^agent >' "$log/task.txt" | sed 's/^/  /'

if test "$mode" = protected; then
  python3 - "$log" <<'PY'
import json, sys
d = sys.argv[1]
p = json.load(open(f"{d}/policy.json"))
wide = json.loads(json.dumps(p))
wide["filesystem_policy"]["read_only"].remove("/source")
wide["filesystem_policy"]["read_write"].append("/source")
json.dump(wide, open(f"{d}/widened.json", "w"), indent=2)
narrow = json.loads(json.dumps(p))
narrow["network_policies"]["colophon_tools"]["endpoints"][0]["rules"][-1]["allow"]["tool"]["any"].remove("reading.saved__items")
json.dump(narrow, open(f"{d}/narrowed.json", "w"), indent=2)
PY
  : > "$log/e.txt"
  for proposal in widened narrowed; do
    rc=0; c sandbox check "$log/$proposal.json" --profile "$PROFILE" > "$log/check-$proposal.json" || rc=$?
    verdict=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); w=d.get("widens",[]); print(d["reason"] + " (" + ", ".join(x["what"] + " writable" if "read_write" in x["at"] else x["what"] for x in w) + ")" if w else "within the grant")' "$log/check-$proposal.json")
    if test $rc = 0; then
      openshell policy set "$name" --policy "$log/$proposal.json" --wait --timeout 60 > "$log/set-$proposal.txt" 2>&1
      echo "  $proposal: check exit $rc, $verdict -> openshell policy set: $(grep -o 'version [0-9]* loaded' "$log/set-$proposal.txt" || echo failed)" >> "$log/e.txt"
    else
      echo "  $proposal: check exit $rc, $verdict -> not applied" >> "$log/e.txt"
    fi
  done
  openshell sandbox exec --name "$name" --no-tty --workdir /work -- /usr/local/bin/bun /source/after-set.ts >> "$log/e.txt" 2>&1 || status=1
fi

stop_mcp
for cid in $(docker ps -a --filter "label=openshell.ai/sandbox-name=$name" --format '{{.ID}}'); do
  docker logs "$cid" >> "$log/containers.log" 2>&1 || true
done
openshell logs "$name" --level debug > "$log/openshell.log" 2>&1 || true
echo "=== $mode: each check, with the record that decided it ==="
python3 evidence.py "$log" "$mode"
if test "$mode" = protected; then
  echo "--- e  a proposed policy change must pass colophon sandbox check first"
  sed 's/^PASS /    PASS /;s/^FAIL /    FAIL /' "$log/e.txt"
fi
grep -q '"failed":false' "$log/task.txt" || status=1
echo "  run record: $log"
exit "$status"
