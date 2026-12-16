#!/usr/bin/env bash
# Concordance foundation.reasons#1: every Reason's acceptance runs against the core, Swift and Kotlin.
# Exit 0 only when all three pass. A platform whose test is not written yet fails (exit 3): the
# check never passes on the core alone.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "core: device machine and reason vectors"
cargo test -q -p colophon-core --test device

swift_test=swift/Tests/ColophonSessionTests/DeviceReasonsTests.swift
kotlin_test=sdk/kotlin/src/test/kotlin/com/luff/colophon/session/DeviceReasonsTest.kt
missing=0
[[ -f $swift_test ]] || { echo "swift: $swift_test is not written yet"; missing=1; }
[[ -f $kotlin_test ]] || { echo "kotlin: $kotlin_test is not written yet"; missing=1; }
[[ $missing == 0 ]] || exit 3

echo "swift: words for every reason in conformance/device/reasons.json"
swift test --filter DeviceReasonsTests
echo "kotlin: the same"
# Gradle runs on JDK 17 or 21. A JAVA_HOME that names one is kept; otherwise one is looked for
# (macOS java_home, Homebrew's openjdk@21/@17, then the java on PATH), and the check stops with what to install if none fits.
jdk_major() { "$1/bin/java" -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java.specification.version = //p'; }
jdk_fits() { [[ -x $1/bin/java ]] && [[ $(jdk_major "$1") =~ ^(17|21)$ ]]; }
if ! { [[ -n ${JAVA_HOME:-} ]] && jdk_fits "$JAVA_HOME"; }; then
  JAVA_HOME=
  if [[ -x /usr/libexec/java_home ]]; then
    for v in 21 17; do
      candidate=$(/usr/libexec/java_home -v "$v" 2>/dev/null || true)
      if [[ -n $candidate ]] && jdk_fits "$candidate"; then JAVA_HOME=$candidate; break; fi
    done
  fi
  # Homebrew's openjdk@21 and @17 are keg-only: java_home doesn't list them.
  if [[ -z $JAVA_HOME ]] && command -v brew >/dev/null; then
    for v in 21 17; do
      prefix=$(brew --prefix "openjdk@$v" 2>/dev/null || true)
      candidate=$prefix/libexec/openjdk.jdk/Contents/Home
      if [[ -n $prefix ]] && jdk_fits "$candidate"; then JAVA_HOME=$candidate; break; fi
    done
  fi
  if [[ -z $JAVA_HOME ]] && command -v java >/dev/null; then
    candidate=$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")
    jdk_fits "$candidate" && JAVA_HOME=$candidate
  fi
  [[ -n $JAVA_HOME ]] || { echo "kotlin: Gradle needs JDK 17 or 21 (set JAVA_HOME, or install one)"; exit 4; }
fi
export JAVA_HOME
# The Kotlin tests load the host build of the core (libcolophon_ffi). Built here unless
# COLOPHON_NATIVE_DIR already names one.
if [[ -z ${COLOPHON_NATIVE_DIR:-} ]]; then
  cargo build -q --release -p colophon-ffi
  COLOPHON_NATIVE_DIR="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
fi
export COLOPHON_NATIVE_DIR
echo "kotlin: JDK $(jdk_major "$JAVA_HOME") at $JAVA_HOME, core from $COLOPHON_NATIVE_DIR"
(cd sdk/kotlin && ./gradlew -q test --tests '*DeviceReasonsTest*')
echo "reasons acceptance: pass"
