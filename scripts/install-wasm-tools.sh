#!/usr/bin/env bash
#
# Installs what the wasm scripts need, once per machine. Run it again after the
# wasm-bindgen version in Cargo.lock changes. It touches no shell config, and nothing
# needs to go on PATH: scripts/wasm-env.sh finds both of these on its own.
#
#   - a rustup toolchain with the wasm32 target, because Homebrew's Rust has none
#   - wasm-bindgen-cli at the version in Cargo.lock, in a versioned directory under
#     CARGO_HOME, which `cargo clean` leaves alone

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/wasm-paths.sh"

if [ -z "$(wasm_toolchain)" ]; then
  if ! rustup="$(command -v rustup)"; then
    brew list rustup >/dev/null 2>&1 || brew install rustup
    rustup="$(brew --prefix rustup)/bin/rustup"
  fi
  "$rustup" toolchain install stable --profile minimal --target "$WASM_TARGET"
fi

if [ ! -x "$WASM_BINDGEN_HOME/bin/wasm-bindgen" ]; then
  # Any host cargo will do, and the rustup one is there if the shell has none.
  PATH="$PATH:$(wasm_toolchain)/bin" cargo install wasm-bindgen-cli \
    --version "$WASM_BINDGEN_VERSION" --locked --root "$WASM_BINDGEN_HOME"
fi

echo "Done: wasm-bindgen $WASM_BINDGEN_VERSION in $WASM_BINDGEN_HOME/bin"
