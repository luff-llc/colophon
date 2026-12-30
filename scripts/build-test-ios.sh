#!/usr/bin/env bash
# Build the Colophon test app for iPhone (apps/test-ios).
#
#   scripts/build-test-ios.sh                 simulator build (Debug, arm64)
#   scripts/build-test-ios.sh --test SIM      also run the UI tests on the simulator SIM, against a local home
#                                             (scripts/local-home.sh: the relay with its door, started and stopped here).
#                                             A UDID is used as it is: whoever names it holds it. A name such as
#                                             "iPhone 17 Pro" is leased from Pressroom where `press` is installed, so
#                                             that no other work shuts the simulator down meanwhile; without `press`
#                                             the simulator of that name is used. One started here is shut down after
#   scripts/build-test-ios.sh --device        also a device build, only when COLOPHON_TEAM_ID is set (signing comes
#                                             from the environment, never from the repository)
#
# Needs the XCFramework at sdk/apple/ColophonFFI.xcframework (scripts/build-apple.sh) and, for --test, Bun and the
# home module (cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm). Build defaults can be
# overridden with COLOPHON_HOME_PREFIX, COLOPHON_HOME_REACH, COLOPHON_PROVISIONER, COLOPHON_STAGING_PREFIX,
# COLOPHON_STAGING_PROVISIONER, COLOPHON_TEST_ID and COLOPHON_TEST_NAME (set but empty counts).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
project=apps/test-ios/ColophonTest.xcodeproj
derived="$root/.build/test-ios"
[[ -d sdk/apple/ColophonFFI.xcframework ]] || { echo "build-test-ios: build sdk/apple/ColophonFFI.xcframework first (scripts/build-apple.sh)" >&2; exit 1; }

overrides=()
for name in COLOPHON_HOME_PREFIX COLOPHON_HOME_REACH COLOPHON_PROVISIONER COLOPHON_STAGING_PREFIX COLOPHON_STAGING_PROVISIONER COLOPHON_TEST_ID COLOPHON_TEST_NAME; do
  if [[ -n "${!name+set}" ]]; then overrides+=("$name=${!name}"); fi
done

mode="${1:-}"
xcodebuild -project "$project" -scheme ColophonTest -configuration Debug -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath "$derived" CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual ${overrides[@]+"${overrides[@]}"} build | tail -n 3
echo "build-test-ios: $derived/Build/Products/Debug-iphonesimulator/ColophonTest.app"

if [[ "$mode" == --device ]]; then
  if [[ -z "${COLOPHON_TEAM_ID:-}" ]]; then
    echo "build-test-ios: no device build: set COLOPHON_TEAM_ID (and sign in to Xcode with that team)"
  else
    xcodebuild -project "$project" -scheme ColophonTest -configuration Debug -destination 'generic/platform=iOS' \
      -derivedDataPath "$derived" DEVELOPMENT_TEAM="$COLOPHON_TEAM_ID" -allowProvisioningUpdates \
      ${overrides[@]+"${overrides[@]}"} build | tail -n 3
  fi
fi

if [[ "$mode" == --test ]]; then
  sim="${2:?build-test-ios: --test needs a simulator name or UDID}"
  source scripts/local-home.sh
  data="$(mktemp -d "${TMPDIR:-/tmp}/colophon-local-home.XXXXXX")"
  udid=""
  booted=0
  leased=0
  cleanup() {
    stop_local_home
    if [[ $leased == 1 ]]; then press sim release --udid "$udid" || true
    elif [[ $booted == 1 ]]; then xcrun simctl shutdown "$udid" || true; fi
    rm -rf "$data"
  }
  trap cleanup EXIT
  if [[ "$sim" =~ ^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$ ]]; then
    udid="$(tr a-f A-F <<<"$sim")" # as simctl prints it
  elif command -v press >/dev/null; then
    udid="$(press sim acquire --owner "colophon-test-ios-$$" --device-type "$sim" --boot --ttl 2h --wait)"
    leased=1
  else
    udid=$(xcrun simctl list devices available | grep -F "$sim (" | head -n 1 | sed -E 's/.*\(([0-9A-F-]{36})\).*/\1/') || true
  fi
  [[ -n "$udid" ]] || { echo "build-test-ios: no available simulator named $sim" >&2; exit 1; }
  start_local_home "$data"
  token="$local_home_token"
  if xcrun simctl list devices | grep -F "$udid" | grep -q Shutdown; then xcrun simctl boot "$udid"; booted=1; fi
  set +e
  TEST_RUNNER_COLOPHON_PROVISIONER_TOKEN="$token" xcodebuild -project "$project" -scheme ColophonTest -configuration Debug -destination "id=$udid" \
    -derivedDataPath "$derived" CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual ${overrides[@]+"${overrides[@]}"} \
    -only-testing:ColophonTestTests -only-testing:ColophonTestUITests/ColophonTestUITests/${COLOPHON_UI_TEST:-testOneDeviceJourney} test 2>&1 \
    | tee "${COLOPHON_TEST_LOG:-/dev/null}" | grep -E "Test Case|Test run|✘|error:|passed|failed|TEST (SUCCEEDED|FAILED)"
  status=${PIPESTATUS[0]}
  set -e
  echo "build-test-ios: home log:"; cat "$data/log"
  exit "$status"
fi
