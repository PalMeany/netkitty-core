# Sourced by the wasm scripts. Finds a toolchain with the wasm32 target, and the
# wasm-bindgen CLI matching the version in Cargo.lock. scripts/install-wasm-tools.sh
# installs both. WASM_BINDGEN_BIN overrides where the CLI comes from.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/wasm-paths.sh"
export CARGO_TARGET_DIR="$ROOT/target/wasm"

if ! rustc --print target-libdir --target "$WASM_TARGET" 2>/dev/null | xargs test -d; then
  toolchain="$(wasm_toolchain)"
  if [ -z "$toolchain" ]; then
    echo "No Rust toolchain with $WASM_TARGET. Run scripts/install-wasm-tools.sh." >&2
    exit 1
  fi
  export PATH="$toolchain/bin:$PATH"
fi

export PATH="${WASM_BINDGEN_BIN:-$WASM_BINDGEN_HOME/bin}:$PATH"
installed="$(wasm-bindgen --version 2>/dev/null | cut -d' ' -f2 || true)"
if [ "$WASM_BINDGEN_VERSION" != "$installed" ]; then
  echo "Need wasm-bindgen-cli $WASM_BINDGEN_VERSION, found '${installed:-none}'." \
    "Run scripts/install-wasm-tools.sh." >&2
  exit 1
fi
