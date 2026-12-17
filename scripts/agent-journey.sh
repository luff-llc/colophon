#!/usr/bin/env bash
# A disposable home only. Run scripts/agent-journey.sh https://localhost with
# the same trust settings as docs/cli.md. Requires jq and the Rust CLI.
set -euo pipefail
umask 077
trap 'echo "Journey failed at line $LINENO" >&2' ERR
command -v jq >/dev/null || { echo "Install jq to check the replies." >&2; exit 1; }
C=${COLOPHON:-target/debug/colophon}
work=$(mktemp -d)
server=
cleanup() {
  if [[ -n ${server:-} ]]; then
    exec 3>&- 4<&-
    wait "$server" || true
  fi
  rm -r -- "$work"
}
trap cleanup EXIT
owner() { "$C" --json --dir "$work/owner" "$@"; }
agent() { "$C" --json --dir "$work/agent" "$@"; }

echo "== let a helper suggest books for a day"
library=$(owner create --home "$1")
account=$(jq -er .account <<<"$library")
home=$(jq -er .home <<<"$library")
asked=$(agent request --account "$account" --home "$home" --role agent \
  --label "Journey agent" --read reading.saved --propose reading.books)
member=$(jq -er 'select(.joined == false) | .memberId' <<<"$asked")
status=0
waiting=$(agent tools) || status=$?
test "$status" = 3
jq -e '.reason == "awaitingApproval"' <<<"$waiting" >/dev/null
owner approve "$(jq -er .request <<<"$asked")" --read reading.saved --propose reading.books --expires 1d --yes |
  jq -e --arg member "$member" '.approved == $member and .role == "agent" and .granted.expires != null' >/dev/null

echo "== suggest once over MCP"
book='{"id":"book","title":"The Dispossessed","creator":"Ursula K. Le Guin"}'
init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"journey","version":"1"}}}'
call='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"reading.books__addBook","arguments":'"$book"',"_meta":{"colophon/requestId":"first"}}}'
proposal=$(printf '%s\n' "$init" "$call" | agent mcp |
  jq -ser 'map(select(.id == 2)) | select(length == 1) | .[0].result.structuredContent |
    select(.published and .result.effect == "proposed") | .result.proposal')
test -n "$proposal"

echo "== reject a changed title, then replay the same request through the CLI"
retry() { agent call reading.books__addBook --input "$1" --request-id first; }
status=0
conflict=$(retry "${book/The Dispossessed/Changed}") || status=$?
test "$status" = 2
jq -e '.reason == "conflict"' <<<"$conflict" >/dev/null
retry "$book" | jq -e --arg id "$proposal" '.result.proposal == $id and .published' >/dev/null

echo "== verify the only suggestion and accept it once"
owner proposals | jq -e --arg id "$proposal" --arg member "$member" '
  (.proposals | length) == 1 and (.proposals[0] |
    .id == $id and .proposer == $member and .state == "pending" and .payload.title == "The Dispossessed")' >/dev/null
owner call reading.books__books | jq -e '.result.value.value.total == 0' >/dev/null
owner accept --namespace reading.books "$proposal" |
  jq -e --arg id "$proposal" '.resolution == "accepted" and .proposals == [$id]' >/dev/null
owner call reading.books__books | jq -e '.result.value.value | .total == 1 and .rows[0].id == "book"' >/dev/null

echo "== remove the helper with its MCP session still open"
mkfifo "$work/in" "$work/out"
"$C" --dir "$work/agent" mcp <"$work/in" >"$work/out" &
server=$!
exec 3>"$work/in" 4<"$work/out"
exchange() {
  printf '%s\n' "$1" >&3
  IFS= read -r -t 30 reply <&4
  jq -e --argjson id "$2" '.id == $id and has("result")' <<<"$reply" >/dev/null
}
exchange "$init" 1
books() { exchange '{"jsonrpc":"2.0","id":'"$1"',"method":"tools/call","params":{"name":"reading.books__books","arguments":{}}}' "$1"; }
SECONDS=0
books 2
jq -e '.result.structuredContent.result.value.value | .total == 1 and .rows[0].id == "book"' <<<"$reply" >/dev/null
owner revoke "$member" | jq -e --arg member "$member" '.revoked == $member' >/dev/null
# Read again on the same connection without waiting or triggering a write first.
books 3
echo "First read through post-removal response took ${SECONDS}s."
jq -e '.result.isError == true and .result.structuredContent.reason == "notGranted"' <<<"$reply" >/dev/null
exec 3>&- 4<&-
wait "$server"
server=
echo "Journey passed."
