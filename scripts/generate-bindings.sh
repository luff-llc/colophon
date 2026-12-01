#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
source scripts/native-profile.sh
# The full generated Swift (swift/Sources/ColophonKit/Generated) is committed; the XCFramework is not.
# CARGO_TARGET_DIR is honoured (default: ./target). LANGUAGES selects what to generate
# (default "swift kotlin"; a Swift-only change passes LANGUAGES=swift and leaves sdk/kotlin alone).
tdir="${CARGO_TARGET_DIR:-$PWD/target}"
languages="${LANGUAGES:-swift kotlin}"
cargo_cmd=(cargo)
if [[ -n "${RUSTUP_TOOLCHAIN:-}" ]]; then cargo_cmd=(rustup run "$RUSTUP_TOOLCHAIN" cargo); fi
# Keep CLI features out of the shipped library. Build it first, then the generator separately.
# Generate from the exact selected export surface. The CLI itself is never packaged.
CARGO_TARGET_DIR="$tdir" "${cargo_cmd[@]}" build --locked -p colophon-ffi "${native_features[@]}" --lib --release
CARGO_TARGET_DIR="$tdir" "${cargo_cmd[@]}" build --locked -p colophon-ffi "${native_features[@]}" --features bindgen --bin uniffi-bindgen
case "$(uname -s)" in
  Darwin) library=libcolophon_ffi.dylib ;;
  Linux) library=libcolophon_ffi.so ;;
  *) echo "Unsupported host for native binding generation" >&2; exit 1 ;;
esac
for language in $languages; do
  if [[ "$language" == swift ]]; then out="$swift_generated"; else out="$kotlin_generated"; fi
  mkdir -p "$out"
  "$tdir/debug/uniffi-bindgen" generate --library "$tdir/release/$library" \
    --language "$language" --config crates/colophon-ffi/uniffi.toml --out-dir "$out" --no-format
done
