#!/usr/bin/env bash
# Builds the Android library for one ABI and runs the 0.6 hosts' instrumented tests on a device or emulator that is
# already running (ANDROID_SERIAL picks it when several are attached): the SQLite claim store (across connections and
# across two processes), the Android clock, the WebSocket client on the platform's TLS, and the handoff journey against
# the reference relay, which this script starts on this machine (Bun with the Rust home module, an open provisioning
# door, a port of its own choosing) and maps into the device with `adb reverse`, so the device reaches it on its own
# loopback address. It stops the relay and removes the mapping when it ends.
#
#   ANDROID_ABI          the device's ABI (default arm64-v8a); only that native library is built and packaged
#   COLOPHON_SKIP_NATIVE 1: use sdk/android/native/jni/$ANDROID_ABI as it is (built earlier by this script)
#   COLOPHON_HOME_WASM   a home module to use instead of building it
# Extra arguments go to Gradle (for example
# `-Pandroid.testInstrumentationRunnerArguments.class=org.luff.colophon.hosts.SqliteClaimStoreTest`).
#
# A headless emulator of an existing AVD, for example:
#   $ANDROID_HOME/emulator/emulator -avd <name> -no-window -no-snapshot-save -read-only -no-audio -port 5584 &
#   ANDROID_SERIAL=emulator-5584 scripts/test-android-hosts.sh
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
: "${ANDROID_HOME:?Set ANDROID_HOME to the installed Android SDK}"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  ndk_dir=$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort | tail -n 1 || true)
  [[ -n "${ndk_dir:-}" ]] && export ANDROID_NDK_HOME="$ndk_dir"
fi
if [[ -z "${JAVA_HOME:-}" && -d /opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home ]]; then
  export JAVA_HOME=/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home
fi
: "${GRADLE_USER_HOME:=$root/.gradle-home}"
export GRADLE_USER_HOME
abi="${ANDROID_ABI:-arm64-v8a}"
adb="$ANDROID_HOME/platform-tools/adb"
command -v bun >/dev/null || { echo "test-android-hosts: bun is required for the relay" >&2; exit 1; }
"$adb" get-state >/dev/null 2>&1 || { echo "test-android-hosts: no device; start one (see the header) and set ANDROID_SERIAL" >&2; exit 1; }

target="${CARGO_TARGET_DIR:-$root/target}"
if [[ "${COLOPHON_SKIP_NATIVE:-0}" != 1 ]]; then
  cargo ndk -t "$abi" --platform 33 -o sdk/android/native/jni build --locked -p colophon-ffi --release
fi
[[ -f "sdk/android/native/jni/$abi/libcolophon_ffi.so" ]] || { echo "test-android-hosts: no native library for $abi" >&2; exit 1; }
if [[ -z "${COLOPHON_HOME_WASM:-}" ]]; then
  cargo build --locked --target wasm32-unknown-unknown --release -p colophon-home-wasm
  COLOPHON_HOME_WASM="$target/wasm32-unknown-unknown/release/colophon_home_wasm.wasm"
fi
# Private copies: another checkout sharing the cargo target cannot replace them during the run.
work="$(mktemp -d "${TMPDIR:-/tmp}/colophon-android-relay-XXXXXX")"
cp "$COLOPHON_HOME_WASM" "$work/home.wasm"

relay_pid=""; port=""
cleanup() {
  [[ -n "$port" ]] && "$adb" reverse --remove "tcp:$port" >/dev/null 2>&1 || true
  if [[ -n "$relay_pid" ]]; then kill "$relay_pid" 2>/dev/null || true; wait "$relay_pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

bun relay/server.js home-key > "$work/home-key.json"
cat > "$work/config.json" <<'JSON'
{"provision":{"enabled":true,"prefix":"https://home-0.test/v1/libraries/","gate":"open"}}
JSON
mkfifo "$work/out"
COLOPHON_RELAY_PORT=0 COLOPHON_RELAY_DATA="$work/data" COLOPHON_HOME_KEY_FILE="$work/home-key.json" COLOPHON_HOME_WASM="$work/home.wasm" \
  bun relay/server.js --config "$work/config.json" > "$work/out" 2> "$work/stderr.log" &
relay_pid=$!
exec 3< "$work/out"
read -r -t 30 line <&3 || { echo "test-android-hosts: the relay did not start" >&2; cat "$work/stderr.log" >&2; exit 1; }
port=$(printf '%s' "$line" | sed -nE 's/.*"port":([0-9]+).*/\1/p')
[[ -n "$port" ]] || { echo "test-android-hosts: no port in: $line" >&2; exit 1; }
# Keep draining the relay's standard output.
cat <&3 > /dev/null &
"$adb" reverse "tcp:$port" "tcp:$port" >/dev/null
echo "test-android-hosts: relay on port $port, reachable from the device at 127.0.0.1:$port"

status=0
sdk/android/gradlew -p sdk/android --no-daemon -Pcolophon.abis="$abi" connectedDebugAndroidTest \
  -Pandroid.testInstrumentationRunnerArguments.relayPort="$port" "$@" || status=$?
if [[ "$status" != 0 ]]; then echo "relay stderr (last lines):" >&2; tail -40 "$work/stderr.log" >&2; fi
exit "$status"
