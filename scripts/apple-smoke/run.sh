#!/usr/bin/env bash
#
# Compiles scripts/apple-smoke/main.swift against the output of scripts/build-apple.sh
# and runs it against the SSH test server. This is how the Swift surface is verified
# without an app.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APPLE="$ROOT/build/apple"
WORK="$(mktemp -d)"
SERVER=""
cleanup() {
  if [ -n "$SERVER" ]; then
    kill "$SERVER" 2>/dev/null || true
    wait "$SERVER" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

if [ ! -d "$APPLE/NetKittyCore.xcframework" ]; then
  echo "Run scripts/build-apple.sh first." >&2
  exit 1
fi

swiftc -parse-as-library -swift-version 5 -O \
  -I "$APPLE/headers" \
  -Xcc "-fmodule-map-file=$APPLE/headers/module.modulemap" \
  -L "$APPLE/NetKittyCore.xcframework/macos-arm64" -lnetkitty_ffi \
  -framework Security -framework SystemConfiguration -framework CoreFoundation -framework IOKit -framework AppKit \
  "$APPLE/swift/netkitty_ffi.swift" "$ROOT/scripts/apple-smoke/main.swift" \
  -o "$WORK/smoke"

cargo build --quiet --manifest-path "$ROOT/Cargo.toml" --package netkitty-ssh --example auth_fixture
"${CARGO_TARGET_DIR:-$ROOT/target}/debug/examples/auth_fixture" > "$WORK/port" &
SERVER=$!
for _ in $(seq 100); do
  [ -s "$WORK/port" ] && break
  sleep 0.05
done

read -r SSH_PORT SILENT_PORT < "$WORK/port"
NETKITTY_SMOKE_SSH_PORT="$SSH_PORT" NETKITTY_SMOKE_SILENT_PORT="$SILENT_PORT" "$WORK/smoke"
