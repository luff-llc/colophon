#!/usr/bin/env bash
# Builds the Touch ID helper (crates/colophon-cli/touch-id) on a Mac.
#
#   scripts/build-touch-id.sh <folder> [arm64|x86_64]
#
# Put it in the folder that holds `colophon`: that is where `colophon` looks for it.
set -euo pipefail
folder="${1:?usage: scripts/build-touch-id.sh <folder> [arm64|x86_64]}"
arch="${2:-$(uname -m)}"
# Rust and Swift name the same processor differently.
[[ "$arch" == aarch64 ]] && arch=arm64
[[ "$(uname -s)" == Darwin ]] || { echo "build-touch-id: only a Mac can build this" >&2; exit 1; }
here="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$folder"
xcrun swiftc -O -swift-version 6 -warnings-as-errors -target "$arch-apple-macos13.0" \
  -file-prefix-map "$here=/colophon" \
  -o "$folder/colophon-touch-id" "$here/crates/colophon-cli/touch-id/main.swift"
