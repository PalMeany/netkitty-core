#!/usr/bin/env bash
#
# Builds the web client's package into build/wasm/<target>/, for each wasm-bindgen target
# named on the command line. The default is "bundler", which is what Vite and webpack take.
#
#   scripts/build-wasm.sh            # build/wasm/bundler
#   scripts/build-wasm.sh web nodejs # build/wasm/web and build/wasm/nodejs
#
# Each output directory holds netkitty_wasm.js, netkitty_wasm_bg.wasm and .d.ts files.

set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/wasm-env.sh"

targets=("$@")
if [ "${#targets[@]}" -eq 0 ]; then
  targets=(bundler)
fi

cd "$ROOT"
cargo build --release --package netkitty-wasm --target "$WASM_TARGET"
for target in "${targets[@]}"; do
  wasm-bindgen "$CARGO_TARGET_DIR/$WASM_TARGET/release/netkitty_wasm.wasm" \
    --target "$target" --out-dir "$ROOT/build/wasm/$target"
  echo "Done: build/wasm/$target"
done
