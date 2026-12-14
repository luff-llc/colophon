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
(cd sdk/kotlin && ./gradlew -q test --tests '*DeviceReasonsTest*')
echo "reasons acceptance: pass"
