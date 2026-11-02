#!/usr/bin/env bash
#
# Builds NetKittyCore.xcframework and its Swift bindings into build/apple/.
#
#   scripts/build-apple.sh
#
# Output:
#   build/apple/NetKittyCore.xcframework   static library and C headers
#   build/apple/swift/netkitty_ffi.swift   Swift bindings, added to the app target
#
# Each entry in SLICES becomes one slice of the xcframework. Adding iOS means adding
# these lines and installing the targets with rustup, and nothing else here changes:
#
#   "ios-arm64:aarch64-apple-ios"
#   "ios-simulator-arm64:aarch64-apple-ios-sim"
#
# A slice with several comma-separated Rust targets is merged with lipo, for example
# "macos-universal:aarch64-apple-darwin,x86_64-apple-darwin".

set -euo pipefail

SLICES=(
  "macos-arm64:aarch64-apple-darwin"
)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/toolchain.sh"
# What the app targets. It applies to our objects and those of C dependencies, and the
# toolchain's own standard library has to be built low enough, which rustup's is.
export MACOSX_DEPLOYMENT_TARGET=14.0
OUT="$ROOT/build/apple"
CRATE="netkitty-ffi"
LIB="libnetkitty_ffi"
FRAMEWORK="NetKittyCore"

cd "$ROOT"
# A deployment target change does not rebuild what is already there.
cargo clean --release --quiet --target aarch64-apple-darwin 2>/dev/null || true
rm -rf "$OUT"
mkdir -p "$OUT/swift" "$OUT/headers" "$OUT/slices"

for slice in "${SLICES[@]}"; do
  for target in $(echo "${slice#*:}" | tr ',' ' '); do
    echo "==> Building $target"
    cargo build --release --package "$CRATE" --lib --target "$target"
  done
done

first_slice="${SLICES[0]}"
first_target="$(echo "${first_slice#*:}" | cut -d, -f1)"

echo "==> Generating Swift bindings"
cargo run --release --quiet --package "$CRATE" --features cli --bin uniffi-bindgen -- \
  generate "target/$first_target/release/$LIB.dylib" \
  --language swift --out-dir "$OUT/swift"

mv "$OUT/swift/"*.h "$OUT/headers/"
mv "$OUT/swift/"*.modulemap "$OUT/headers/module.modulemap"

xcframework_args=()
for slice in "${SLICES[@]}"; do
  name="${slice%%:*}"
  libraries=()
  for target in $(echo "${slice#*:}" | tr ',' ' '); do
    libraries+=("target/$target/release/$LIB.a")
  done
  mkdir -p "$OUT/slices/$name"
  lipo -create "${libraries[@]}" -output "$OUT/slices/$name/$LIB.a"
  xcframework_args+=(-library "$OUT/slices/$name/$LIB.a" -headers "$OUT/headers")
done

echo "==> Assembling $FRAMEWORK.xcframework"
xcodebuild -create-xcframework "${xcframework_args[@]}" -output "$OUT/$FRAMEWORK.xcframework"

rm -rf "$OUT/slices"
echo "Done: $OUT/$FRAMEWORK.xcframework and $OUT/swift/"
