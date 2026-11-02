# Sourced by the wasm scripts. Finds a toolchain with the wasm32 target, and the
# wasm-bindgen CLI matching the version in Cargo.lock.
#
# Homebrew's Rust has no wasm32 target, so a rustup toolchain is used when needed. rustup
# is keg-only on Homebrew and does not touch the shell:
#
#   brew install rustup
#   "$(brew --prefix rustup)/bin/rustup" toolchain install stable \
#       --profile minimal --target wasm32-unknown-unknown
#
# The CLI goes wherever is convenient, then WASM_BINDGEN_BIN points at its directory if
# that is not on PATH:
#
#   cargo install wasm-bindgen-cli --version <locked version> --locked

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WASM_TARGET="wasm32-unknown-unknown"
export CARGO_TARGET_DIR="$ROOT/target/wasm"

if ! rustc --print target-libdir --target "$WASM_TARGET" 2>/dev/null | xargs test -d; then
  toolchains="${RUSTUP_HOME:-$HOME/.rustup}/toolchains"
  toolchain="$(ls -d "$toolchains"/stable-* 2>/dev/null | head -1)"
  if [ -z "$toolchain" ]; then
    echo "No Rust toolchain with $WASM_TARGET. See scripts/wasm-env.sh." >&2
    exit 1
  fi
  export PATH="$toolchain/bin:$PATH"
fi

if [ -n "${WASM_BINDGEN_BIN:-}" ]; then
  export PATH="$WASM_BINDGEN_BIN:$PATH"
fi

locked="$(grep -A1 'name = "wasm-bindgen"$' "$ROOT/Cargo.lock" | grep version | cut -d'"' -f2)"
installed="$(wasm-bindgen --version 2>/dev/null | cut -d' ' -f2 || true)"
if [ "$locked" != "$installed" ]; then
  echo "Need wasm-bindgen-cli $locked, found '${installed:-none}'. See scripts/wasm-env.sh." >&2
  exit 1
fi
