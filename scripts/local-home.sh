# A home on this machine's loopback for the test apps' UI tests: the reference relay with its provisioning door on
# (gate "token"), as a staging or self-hosted home runs it. Source this file, then call `start_local_home DIR`, or run
# it directly (below).
#
#   start_local_home DIR [PORT]   builds the home module, starts `bun relay/server.js` on 127.0.0.1 (port 8790 by default, 0 chooses a free port) with its data, key
#                          and config in DIR, waits until it listens, and sets:
#                            local_home_port the actual listening port
#                            local_home_pid    the relay's process ID (stop_local_home kills it)
#                            local_home_token  the door's bearer token, new on every start
#   stop_local_home        stops it
#
# The app names its home https://home.test/v1/libraries/<slot> and reaches it at http://127.0.0.1:8790/v1/libraries/;
# it provisions its slot at http://127.0.0.1:8790/v1/provision with the token (the build defaults of both test apps).
# Needs Bun and the wasm32-unknown-unknown Rust target.

start_local_home() {
  local dir="$1" root
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  cargo build --locked --quiet --target wasm32-unknown-unknown --release -p colophon-home-wasm
  local wasm="${CARGO_TARGET_DIR:-$root/target}/wasm32-unknown-unknown/release/colophon_home_wasm.wasm"
  command -v bun >/dev/null || { echo "local-home: bun is required" >&2; return 1; }
  mkdir -p "$dir/data" && chmod 700 "$dir"
  (umask 077 && bun "$root/relay/server.js" home-key > "$dir/home-key.jwk")
  local minted
  minted="$(bun "$root/relay/server.js" token)"
  local_home_token="$(printf '%s' "$minted" | sed -nE 's/.*"token": "([A-Za-z0-9_-]+)".*/\1/p')"
  local sha
  sha="$(printf '%s' "$minted" | sed -nE 's/.*"tokenSha256": "([0-9a-f]+)".*/\1/p')"
  cat > "$dir/config.json" <<EOF
{"dataDir": "$dir/data", "provision": {"enabled": true, "gate": "token", "tokenSha256": "$sha",
 "prefix": "https://home.test/v1/libraries/", "perAddressPerHour": 1000}}
EOF
  COLOPHON_RELAY_HOST=127.0.0.1 COLOPHON_RELAY_PORT="${2:-8790}" COLOPHON_HOME_WASM="$wasm" COLOPHON_HOME_KEY_FILE="$dir/home-key.jwk" \
    bun "$root/relay/server.js" --config "$dir/config.json" > "$dir/out" 2> "$dir/log" &
  local_home_pid=$!
  for _ in $(seq 50); do
    if grep -q listening "$dir/out" 2>/dev/null; then
      local_home_port="$(bun -e 'console.log((await Bun.file(process.argv[1]).json()).listening.port)' "$dir/out")"
      [[ "$local_home_port" =~ ^[1-9][0-9]*$ ]] && return 0
      break
    fi
    sleep 0.2
  done
  echo "local-home: the home did not start" >&2; cat "$dir/log" >&2
  return 1
}

stop_local_home() {
  [[ -n "${local_home_pid:-}" ]] || return 0
  kill "$local_home_pid" 2>/dev/null || true; wait "$local_home_pid" 2>/dev/null || true
}

# Run directly (`bash scripts/local-home.sh [DIR]`) to start one by hand: prints the token and runs until Ctrl-C.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  dir="${1:-$(mktemp -d "${TMPDIR:-/tmp}/colophon-local-home.XXXXXX")}"
  trap stop_local_home EXIT
  start_local_home "$dir"
  echo "local home: http://127.0.0.1:8790 (door /v1/provision), data in $dir"
  echo "token: $local_home_token"
  wait "$local_home_pid"
fi
