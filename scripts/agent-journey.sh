#!/bin/sh
# The agent journey on a real home, end to end, with the Rust colophon CLI:
# a library is made, an agent asks to be let in, the owner lets it in for a day, the agent
# suggests a book over MCP, the owner accepts it, both see it, the owner removes the agent,
# and the agent is refused from then on.
#
#   scripts/agent-journey.sh https://localhost/v1/libraries/<fresh slot>
#
# Run a home first (docs/cli.md, "Fifteen minutes on a local home"); trust its certificate with
# SSL_CERT_FILE (Linux; macOS uses the system's trust settings). Uses throwaway directories under $TMPDIR; never point it at a real library.
set -eu
home=$1
C=${COLOPHON:-target/debug/colophon}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
step() { printf '\n== %s\n' "$*"; }

step "make a library"
account=$($C --json --dir "$work/owner" create --home "$home" | sed -n 's/.*"account":"\([0-9a-f]*\)".*/\1/p')
test -n "$account"

step "an agent asks: read saved articles, suggest books"
line=$($C --dir "$work/agent" request --account "$account" --home "$home" \
  --label "Journey agent" --read reading.saved --propose reading.books)
if $C --json --dir "$work/agent" tools >/dev/null 2>&1; then echo "admitted before approval"; exit 1; fi

step "the owner lets it in for a day"
$C --json --dir "$work/owner" approve "$line" --expires 1d --yes | grep -q '"expires"'

step "the agent suggests a book over MCP"
out=$(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"journey","version":"1"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"reading.books__addBook","arguments":{"title":"The Dispossessed","creator":"Ursula K. Le Guin"}}}' \
  | $C --dir "$work/agent" mcp 2>/dev/null)
proposal=$(printf '%s' "$out" | sed -n 's/.*\\"proposal\\":\\"\([0-9a-f]*\)\\".*/\1/p' | head -1)
test -n "$proposal"

step "nothing changes until the owner accepts"
if $C --json --dir "$work/owner" call reading.books__books | grep -q Dispossessed; then echo "applied unaccepted"; exit 1; fi
$C --json --dir "$work/owner" proposals | grep -q "$proposal"
$C --json --dir "$work/owner" accept --namespace reading.books "$proposal" >/dev/null
$C --json --dir "$work/owner" call reading.books__books | grep -q Dispossessed
$C --json --dir "$work/agent" query reading.books__books | grep -q Dispossessed

step "the owner removes the agent; it is refused"
$C --json --dir "$work/owner" revoke "Journey agent" >/dev/null
if $C --json --dir "$work/agent" query reading.books__books >/dev/null 2>&1; then echo "still reads"; exit 1; fi
$C --json --dir "$work/owner" proposals | grep -c '"id"' | grep -qx 1

printf '\nJourney passed.\n'
