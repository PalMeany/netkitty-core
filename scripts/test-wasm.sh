#!/usr/bin/env bash
#
# Runs what cannot run on the host: the wasm-bindgen tests in Node, then the built package
# through real fetch and WebSocket against the fake server on a loopback port.

set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/wasm-env.sh"

cd "$ROOT"
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
cargo test --package netkitty-wasm --target "$WASM_TARGET"
unset CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER

"$ROOT/scripts/build-wasm.sh" nodejs

(
  unset CARGO_TARGET_DIR
  cargo build --quiet --package netkitty-sync --features testing --example fake_server
)
node "$ROOT/scripts/wasm-smoke.mjs" "$ROOT/target/debug/examples/fake_server"
