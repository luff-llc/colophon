#!/bin/bash
# The whole demonstration in one command, from nothing: a throwaway Colophon library and agent
# member on a staging or local home, the agent's tools served to an OpenShell sandbox, the
# protected run (a-e), the owner widening the grant, the control run (f). The owner's key and the
# token live in a temporary directory removed at the end; the library ends by itself within the hour.
#   bash reproduce.sh
# Needs: openshell (0.1.12) with a running local gateway, docker, colophon (0.8, with `sandbox`),
# python3 and curl. Bun runs only inside the sandbox image. Synthetic data only.
set -euo pipefail
cd "$(dirname "$0")"
: "${COLOPHON:=colophon}"
: "${COLOPHON_HOME_URL:=https://colophon.toolsperson.com}"   # the staging home; or a loopback home
: "${MCP_PORT:=7411}"
export COLOPHON MCP_PORT
export COLOPHON_STAGING_PREFIX="${COLOPHON_STAGING_PREFIX:-$COLOPHON_HOME_URL/v1/libraries/}"
export OPENSHELL_TELEMETRY_ENABLED=false

tmp="$(mktemp -d "${TMPDIR:-/tmp}/anamnesis-reproduce.XXXXXXXX")"
chmod 700 "$tmp"
owner="$tmp/owner" agent="$tmp/agent"
mkdir -m 700 "$owner" "$agent"
member=''
finish() {
  # End the agent's access now rather than at the library's end, then forget every key.
  if test -n "$member"; then "$COLOPHON" --dir "$owner" revoke "$member" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
}
trap finish EXIT
o() { "$COLOPHON" --dir "$owner" "$@"; }
a() { "$COLOPHON" --dir "$agent" "$@"; }
j() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {"d": d}))' "$1"; }

if test -n "${DEMO_LOG:-}"; then exec > >(tee -a "$DEMO_LOG") 2>&1; fi
chain='' pid=$$
for _ in 1 2 3 4 5 6; do
  pid=$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ') || break
  test -n "$pid" && test "$pid" -gt 1 || break
  chain="$chain <- $(basename "$(ps -o comm= -p "$pid")")"
done
echo "=== reproduce.sh, started by:$chain ==="
echo "=== a throwaway library; its owner key in a temporary directory, removed at the end ==="
created=$(o create --home "$COLOPHON_HOME_URL" --namespaces reading.saved,notes --label "Anamnesis OpenShell demo (synthetic)" --expires 1h)
account=$(echo "$created" | j 'd["account"]')
echo "  library ${account:0:12}... ends $(echo "$created" | j 'd["expiresAt"]')"
echo "$created" | python3 -c 'import json,sys; d=json.load(sys.stdin); json.dump({k: d[k] for k in ("home","account","seq","head")}, open(sys.argv[1],"w"))' "$tmp/invite.json"
o call reading.saved__capture --input '{"id":"empty-sleigh","title":"The Empty Sleigh: a case for fewer night routes (fictional)","url":"https://example.org/fictional/empty-sleigh","retention":"saved"}' >/dev/null
echo "  saved: The Empty Sleigh (fictional), the editor's testimony"

echo "=== agent member demo-agent asks: read reading.saved, write notes ==="
ask=(join "$tmp/invite.json" --label demo-agent --ask reading.saved:read --ask notes:write)
request=$(a "${ask[@]}" | j 'd["request"]' || true)
o approve "$request" --expires 1h --yes > "$tmp/approved.json"
member=$(j 'd["approved"]' < "$tmp/approved.json")
echo "  owner approved ${member:0:8}... until $(j 'd["granted"]["expires"]' < "$tmp/approved.json")"
a "${ask[@]}" >/dev/null

umask 077
python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$tmp/token"
umask 022
# The provider holds the token; the sandbox sees only a placeholder that OpenShell resolves.
openshell profile describe colophon-tools >/dev/null 2>&1 || openshell profile import -f colophon-tools.profile.yaml >/dev/null
openshell provider delete colophon-tools >/dev/null 2>&1 || true
COLOPHON_TOOLS_TOKEN="$(cat "$tmp/token")" openshell provider create --name colophon-tools --type colophon-tools --credential COLOPHON_TOOLS_TOKEN >/dev/null
echo "  OpenShell provider colophon-tools holds the tools token"
docker image inspect openshell-anamnesis-base:local >/dev/null 2>&1 || docker build -q -t openshell-anamnesis-base:local -f Dockerfile.base . >/dev/null

export AGENT_DIR="$agent" AGENT=demo-agent PROFILE="$PWD/profile.json" TOKEN_FILE="$tmp/token"
status=0
bash run.sh protected || status=1

echo "=== the owner widens the grant: write reading.saved ==="
o access demo-agent --write reading.saved --yes | j '"  " + ", ".join(r["access"] + " " + r["namespace"] for r in d["records"])'
bash run.sh control || status=1
echo "=== done: exit $status; the agent's access is revoked and the keys removed ==="
exit $status
