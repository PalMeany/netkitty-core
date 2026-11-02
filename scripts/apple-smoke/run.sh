#!/usr/bin/env bash
#
# Compiles scripts/apple-smoke/main.swift against the output of scripts/build-apple.sh
# and runs it. This is how the Swift surface is verified without an app.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APPLE="$ROOT/build/apple"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ ! -d "$APPLE/NetKittyCore.xcframework" ]; then
  echo "Run scripts/build-apple.sh first." >&2
  exit 1
fi

swiftc -parse-as-library -swift-version 5 -O \
  -I "$APPLE/headers" \
  -Xcc "-fmodule-map-file=$APPLE/headers/module.modulemap" \
  -L "$APPLE/NetKittyCore.xcframework/macos-arm64" -lnetkitty_ffi \
  -framework Security -framework SystemConfiguration -framework CoreFoundation \
  "$APPLE/swift/netkitty_ffi.swift" "$ROOT/scripts/apple-smoke/main.swift" \
  -o "$WORK/smoke"

"$WORK/smoke"
