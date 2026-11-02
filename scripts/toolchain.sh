# Sourced by the build scripts, with ROOT set. Puts the toolchain from rust-toolchain.toml
# first on PATH, because a `cargo` from Homebrew ignores that file. Homebrew's standard
# library is also built for the newest macOS, whatever the deployment target says.

NETKITTY_TOOLCHAIN="$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$ROOT/rust-toolchain.toml")"
if ! toolchain_cargo="$(rustup which --toolchain "$NETKITTY_TOOLCHAIN" cargo 2>/dev/null)"; then
  echo "Need Rust $NETKITTY_TOOLCHAIN. Run: rustup toolchain install $NETKITTY_TOOLCHAIN" >&2
  exit 1
fi
export PATH="$(dirname "$toolchain_cargo"):$PATH"
