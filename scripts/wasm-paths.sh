# Sourced by the wasm scripts, with ROOT set. Where the wasm tools live.

WASM_TARGET="wasm32-unknown-unknown"
WASM_BINDGEN_VERSION="$(grep -A1 'name = "wasm-bindgen"$' "$ROOT/Cargo.lock" | grep version | cut -d'"' -f2)"
WASM_BINDGEN_HOME="${CARGO_HOME:-$HOME/.cargo}/netkitty-tools/wasm-bindgen-$WASM_BINDGEN_VERSION"

# Prints the first rustup toolchain with the wasm32 target, or nothing.
wasm_toolchain() {
  local toolchain
  for toolchain in "${RUSTUP_HOME:-$HOME/.rustup}"/toolchains/stable-*; do
    if [ -d "$toolchain/lib/rustlib/$WASM_TARGET" ]; then
      echo "$toolchain"
      return
    fi
  done
}
