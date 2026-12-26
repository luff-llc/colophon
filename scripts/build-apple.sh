#!/usr/bin/env bash
# Builds sdk/apple/ColophonFFI.xcframework (macOS, iOS device and simulator, visionOS device and
# simulator) from the 0.5 exports in crates/colophon-ffi, with the zero-on-free allocator on (the
# crate's default features: native05 + zero-on-free; never pass --no-default-features here).
# The framework is a local build product (it is git-ignored); the generated Swift is committed.
#
#   APPLE_TARGET_ROOT  where the per-slice target directories go (default: $CARGO_TARGET_DIR/apple,
#                      else ./target/apple). Delete it when done.
#   APPLE_TOOLCHAIN    a rustup toolchain that has the macOS and iOS targets; default 1.99.1, the
#                      same Rust the apps that link their own Rust use (Tawny's reader), so one
#                      app never links two copies of the standard library.
#   VISIONOS_TOOLCHAIN nightly toolchain with rust-src for -Zbuild-std (default: nightly).
#   SKIP_VISIONOS=1    an explicit fallback for machines without nightly/rust-src or the SDK.
#   RELEASE_NO_INSTALL=1  fail on a missing target, toolchain or rust-src instead of installing it
#                      (scripts/package-release.sh sets it).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
source_hash="$(bash scripts/apple-provenance.sh "$PWD" hash)"
root="${APPLE_TARGET_ROOT:-${CARGO_TARGET_DIR:-$PWD/target}/apple}"
APPLE_TOOLCHAIN="${APPLE_TOOLCHAIN:-1.99.1}"
tc=()
cargo_cmd=(cargo)
if [[ -n "${APPLE_TOOLCHAIN:-}" ]]; then
  tc=(--toolchain "$APPLE_TOOLCHAIN")
  cargo_cmd=(rustup run "$APPLE_TOOLCHAIN" cargo)
fi
# The host build for the bindings uses the same toolchain; its target dir is the caller's.
if [[ -n "${APPLE_TOOLCHAIN:-}" ]]; then export RUSTUP_TOOLCHAIN="$APPLE_TOOLCHAIN"; fi
LANGUAGES=swift bash scripts/generate-bindings.sh
unset RUSTUP_TOOLCHAIN
out="$PWD/sdk/apple"
staging="$root/headers"
mkdir -p "$out" "$staging"
cp swift/Sources/ColophonKit/Generated/ColophonFFI.h "$staging/"
cp swift/Sources/ColophonKit/Generated/ColophonFFI.modulemap "$staging/module.modulemap"
# The oldest system each slice may ask for: the package's own floors, read from Package.swift (`.v14` or "26.0").
package_floor() {
  local found
  found="$(sed -n -E "s/.*platforms:.*\.$1\((\.v|\")([0-9]+([._][0-9]+)?)\"?\).*/\2/p" Package.swift | tr _ .)"
  [[ "$found" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "build-apple: Package.swift names no $1 version this script can read" >&2; return 1; }
  if [[ "$found" == *.* ]]; then echo "$found"; else echo "$found.0"; fi
}
macos_floor="$(package_floor macOS)"
ios_floor="$(package_floor iOS)"
visionos_floor="$(package_floor visionOS)"
# No object of a slice may ask for a newer system than the slice does: an app that supports the older one links code that says it
# can't run there.
check_floor() {
  otool -l "$1" | awk -v library="$1" -v floor="$2" '
    function newer(a, b,  x, y, i) {
      split(a, x, "."); split(b, y, ".")
      for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) return x[i] + 0 > y[i] + 0
      return 0
    }
    /^[^ \t].*:$/ { object = $0 }
    $1 == "cmd" { old = $2 ~ /^LC_VERSION_MIN_/ }
    $1 == "minos" || (old && $1 == "version") {
      seen++
      if (newer($2, floor)) { print "build-apple: " object " needs " $2 ", newer than " floor > "/dev/stderr"; bad = 1 }
    }
    END { if (!seen) { print "build-apple: no system version found in " library > "/dev/stderr"; bad = 1 }; exit bad }'
}
args=()
for target in aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim; do
  if ! rustup target list --installed ${tc[@]+"${tc[@]}"} | grep -qx "$target"; then
    [[ "${RELEASE_NO_INSTALL:-0}" != 1 ]] || { echo "build-apple: Rust target $target is not installed" >&2; exit 1; }
    rustup target add "$target" ${tc[@]+"${tc[@]}"}
  fi
  # One target directory per slice, and no MACOSX_/IPHONEOS_DEPLOYMENT_TARGET: on macOS 27
  # those variables also reach the host proc-macro link and produce dylibs dyld refuses to
  # load ("mis-aligned LINKEDIT string pool"). The toolchain's default minimums (macOS 11,
  # iOS 14 or lower) are below the SDK's floors, so the static slices link cleanly into apps.
  # C and assembly in a dependency (psm) would get the version of the installed SDK instead, so
  # their compiler is told the floor, which reaches nothing else.
  case "$target" in
    *-darwin) floor=$macos_floor; oldest="-mmacosx-version-min=$floor" ;;
    *-ios-sim) floor=$ios_floor; oldest="-mios-simulator-version-min=$floor" ;;
    *) floor=$ios_floor; oldest="-miphoneos-version-min=$floor" ;;
  esac
  env "CFLAGS_${target//-/_}=$oldest" CARGO_TARGET_DIR="$root/$target" \
    "${cargo_cmd[@]}" build --locked -p colophon-ffi --release --target "$target"
  check_floor "$root/$target/$target/release/libcolophon_ffi.a" "$floor"
  args+=(-library "$root/$target/$target/release/libcolophon_ffi.a" -headers "$staging")
done
if [[ "${SKIP_VISIONOS:-0}" != 1 ]]; then
  nightly="${VISIONOS_TOOLCHAIN:-nightly}"
  if ! rustup run "$nightly" rustc --version >/dev/null 2>&1 || \
     [[ ! -d "$(rustup run "$nightly" rustc --print sysroot)/lib/rustlib/src/rust/library" ]]; then
    [[ "${RELEASE_NO_INSTALL:-0}" != 1 ]] || { echo "build-apple: $nightly with rust-src is not installed" >&2; exit 1; }
    rustup toolchain install "$nightly" --component rust-src
  fi
  for target in aarch64-apple-visionos aarch64-apple-visionos-sim; do
    if [[ "$target" == *-sim ]]; then sdk=xrsimulator; else sdk=xros; fi
    SDKROOT="$(xcrun --sdk "$sdk" --show-sdk-path)" XROS_DEPLOYMENT_TARGET=$visionos_floor \
      CARGO_TARGET_DIR="$root/$target" rustup run "$nightly" cargo build --locked -Zbuild-std=std,panic_abort \
        -p colophon-ffi --release --target "$target"
    check_floor "$root/$target/$target/release/libcolophon_ffi.a" "$visionos_floor"
    args+=(-library "$root/$target/$target/release/libcolophon_ffi.a" -headers "$staging")
  done
fi
# Refuse to attest to slices built while their sources changed.
[[ "$source_hash" == "$(bash scripts/apple-provenance.sh "$PWD" hash)" ]] || { echo 'build-apple: sources changed during build' >&2; exit 1; }
# Only replace a previous artifact after all slices built successfully.
rm -rf "$out/ColophonFFI.next.xcframework"
xcodebuild -create-xcframework "${args[@]}" -output "$out/ColophonFFI.next.xcframework"
rm -f "$out/ColophonFFI.source-hash"
rm -rf "$out/ColophonFFI.xcframework"
mv "$out/ColophonFFI.next.xcframework" "$out/ColophonFFI.xcframework"
printf '%s\n' "$source_hash" > "$out/ColophonFFI.source-hash"
echo "build-apple: recorded source hash $source_hash"
du -sh "$out/ColophonFFI.xcframework"
