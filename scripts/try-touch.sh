#!/usr/bin/env bash
# Try signing by touch with your own finger or security key, in a made-up library that is gone afterwards.
#
#   scripts/try-touch.sh [touch-id|security-key]
#
# It builds the command and a home on this machine only, makes a key that may sign for production.deploy, asks for
# your touch, and shows that a gate takes the call once, for that purpose and that key alone. It uses no library or
# home of yours, and the library, its home and the key made for it are gone afterwards. What stays: the build in this
# checkout's target folder, the crates cargo fetched, and Rust's wasm32-unknown-unknown target, added if it was missing.
# It is a heavy build. Needs Rust and Bun; a Mac for Touch ID, libfido2's tools for a security key.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
kind="${1:-touch-id}"
[[ "$kind" == touch-id || "$kind" == security-key ]] || { echo "usage: scripts/try-touch.sh [touch-id|security-key]" >&2; exit 2; }
command -v bun >/dev/null || { echo "try-touch: bun is required" >&2; exit 1; }
for name in "${!COLOPHON_@}"; do unset "$name"; done
source scripts/local-home.sh
work="$(mktemp -d "${TMPDIR:-/tmp}/colophon-touch.XXXXXXXX")"
trap 'stop_local_home || true; rm -r -- "$work"' EXIT

if command -v rustup >/dev/null && ! grep -qx wasm32-unknown-unknown <<<"$(rustup target list --installed)"; then
  echo "Adding Rust's wasm32-unknown-unknown target, which stays installed."
  rustup --quiet target add wasm32-unknown-unknown
fi
echo "Building. The first time takes a few minutes."
# The test transport is what lets the command reach a home on this machine without a certificate.
cargo build --locked --quiet -p colophon-cli --features test-hooks --target-dir "${CARGO_TARGET_DIR:-target}/try-touch"
cp "${CARGO_TARGET_DIR:-target}/try-touch/debug/colophon" "$work/colophon"
[[ "$kind" == security-key ]] || scripts/build-touch-id.sh "$work"
start_local_home "$work/home" 0
export COLOPHON_HOME="$work/shared" COLOPHON_TEST_HOME_PORT="$local_home_port" COLOPHON_PROVISION_TOKEN="$local_home_token"
# Nothing from here on reads your own settings.
mkdir "$work/user"
export HOME="$work/user"

colophon() { "$work/colophon" --json --dir "$work/library" "$@"; }
field() { bun -e 'const v = JSON.parse(await Bun.stdin.text())[process.argv[1]]; if (v === undefined) process.exit(1); console.log(v)' "$1"; }
gate=(--audience https://deploy.example/production)
# A command that has to be refused, and for which reason.
refused() {
  local why="$1" said
  shift
  if said="$(colophon "$@" 2>&1)"; then echo "try-touch: taken, and it should not be: $why" >&2; exit 1; fi
  [[ "$said" == *"$why"* ]] || { printf 'try-touch: refused, but not for %s:\n%s\n' "$why" "$said" >&2; exit 1; }
}

made="$(colophon create --home https://home.test)"
address="$(field account <<<"$made") $(field home <<<"$made")"
echo; echo "1. Make the key."
asked="$(colophon keys request "$address" --label "Try" --touch "$kind")"
key="$(field key <<<"$asked")"
colophon keys add "$(field request <<<"$asked")" --check "$(field check <<<"$asked")" --signs production.deploy --expires 1d --yes >/dev/null
echo; echo "2. Sign one deploy."
call="$(colophon sign --touch "${gate[@]}" --purpose production.deploy --args '{"commit":"made-up"}' | field call)"
echo; echo "3. Ask the gate."
refused otherKey check "$call" "${gate[@]}" --purpose production.deploy --touch --key 00000000000000000000000000000000
colophon check "$call" "${gate[@]}" --purpose production.deploy --touch --key "$key" >/dev/null
refused replay check "$call" "${gate[@]}" --purpose production.deploy --touch --key "$key"
refused notGranted sign --touch "${gate[@]}" --purpose staging.deploy
echo; echo "It works: your touch signed one deploy, the gate took it once, and it signs for nothing else."
