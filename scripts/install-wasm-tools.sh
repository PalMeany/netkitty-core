#!/usr/bin/env bash
#
# Installs what the wasm scripts need, once per machine. Run it again after the
# wasm-bindgen version in Cargo.lock changes. It touches no shell config, and nothing
# needs to go on PATH: scripts/wasm-env.sh finds both of these on its own.
#
#   - the toolchain from rust-toolchain.toml, which rustup installs with the wasm32 target
#   - wasm-bindgen-cli at the version in Cargo.lock, in a versioned directory under
#     CARGO_HOME, which `cargo clean` leaves alone

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/wasm-paths.sh"

toolchain="$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$ROOT/rust-toolchain.toml")"
if ! rustup="$(command -v rustup)"; then
  brew list rustup >/dev/null 2>&1 || brew install rustup
  rustup="$(brew --prefix rustup)/bin/rustup"
fi
"$rustup" toolchain install "$toolchain" --profile minimal --target "$WASM_TARGET" \
  --component clippy --component rustfmt

if [ ! -x "$WASM_BINDGEN_HOME/bin/wasm-bindgen" ]; then
  "$rustup" run "$toolchain" cargo install wasm-bindgen-cli \
    --version "$WASM_BINDGEN_VERSION" --locked --root "$WASM_BINDGEN_HOME"
fi

echo "Done: wasm-bindgen $WASM_BINDGEN_VERSION in $WASM_BINDGEN_HOME/bin"
