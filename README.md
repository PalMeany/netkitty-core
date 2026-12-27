# netkitty-core

## NetKitty repositories

NetKitty is a free SSH client and terminal with an end-to-end encrypted vault and sync: SSH, SFTP,
port forwarding, Telnet, serial and Mosh, with every feature free.

| Repository | What it is |
| --- | --- |
| [netkitty-core](https://github.com/PalMeany/netkitty-core) | Shared Rust core: crypto, vault, sync, SSH/SFTP; UniFFI and WASM bindings |
| [netkitty-macos](https://github.com/PalMeany/netkitty-macos) | Native macOS app (SwiftUI + AppKit) |
| [netkitty-windows](https://github.com/PalMeany/netkitty-windows) | Native Windows app (WinUI 3, .NET 10) |

The clients build the core from source. Clone the repositories side by side:

```sh
git clone https://github.com/PalMeany/netkitty-core
git clone https://github.com/PalMeany/netkitty-macos     # or netkitty-windows
```

Each client pins the core commit it was built and tested against in `CORE_COMMIT`;
check that commit out in `netkitty-core` (`git -C netkitty-core checkout $(cat netkitty-macos/CORE_COMMIT)`).

## Build

Needs [rustup](https://rustup.rs); the exact compiler is pinned in `rust-toolchain.toml` and
installed automatically.

```sh
cargo build --workspace --release
cargo test --workspace --all-features
```

The macOS and Windows apps build the `netkitty-ffi` crate through their own scripts
(`scripts/build-core.sh`, `scripts\build-core.ps1`), so you normally don't build it by hand.


Shared Rust core for NetKitty: cryptography, data model, encrypted local store, sync client, SSH, SFTP and port forwarding, with bindings for every client.

The specs that bind every NetKitty repository live here:

- [Architecture and milestones](docs/ARCHITECTURE.md)
- [Cryptography](docs/crypto.md), with [test vectors](docs/crypto-vectors.json)
- [Sync protocol](docs/sync-protocol.md)
- [Vault schema](docs/vault-schema.md)

## Crates

| Crate | Purpose |
| --- | --- |
| `netkitty-crypto` | Key hierarchy, envelope, KDF rules |
| `netkitty-model` | Item kinds, HLC, forward compatibility |
| `netkitty-store` | Encrypted local SQLite store |
| `netkitty-sync` | API client, sync engine, live updates |
| `netkitty-ssh` | SSH, SFTP, port forwarding, known hosts, FIDO2 security keys, Telnet, serial ports, Mosh bootstrap |
| `netkitty-ffi` | UniFFI surface for Swift, Kotlin and C# |
| `netkitty-wasm` | wasm-bindgen surface for the web client |

## Testing

```sh
cargo fmt --all --check
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace --all-features
```

Native tests are hermetic: SSH runs against an in-process russh server, and sync runs against an in-process implementation of the protocol.

### End-to-end suite

`crates/netkitty-sync/tests/e2e.rs` always runs against the fake server, in-process and over loopback HTTP. To run the same scenarios against a real `netkitty-server`, point it at an instance with open registration, email verification off and rate limits off, because the suite registers many accounts from one address:

```sh
# On the server:
NETKITTY_REGISTRATION=open \
NETKITTY_RATE_PRELOGIN_IP=0 NETKITTY_RATE_PRELOGIN_ACCOUNT=0 \
NETKITTY_RATE_LOGIN_IP=0 NETKITTY_RATE_LOGIN_ACCOUNT=0 \
NETKITTY_RATE_REGISTER_IP=0 NETKITTY_RATE_REGISTER_ACCOUNT=0 \
NETKITTY_RATE_RECOVER_IP=0 NETKITTY_RATE_RECOVER_ACCOUNT=0 \
NETKITTY_RATE_GENERAL_IP=0 NETKITTY_RATE_GENERAL_ACCOUNT=0 \
netkitty-server serve

# Here:
NETKITTY_TEST_SERVER_URL=http://127.0.0.1:8080 \
  cargo test -p netkitty-sync --all-features --test e2e real_server -- --nocapture
```

Without `NETKITTY_TEST_SERVER_URL` the test prints a skip message. Plain http to a host other than loopback also needs `NETKITTY_TEST_ALLOW_INSECURE=1`.

### Real OpenSSH

An opt-in test starts a private, unprivileged sshd and exercises a real PTY, the real `sftp-server` and all three kinds of forwarding:

```sh
NETKITTY_TEST_SSHD=/usr/sbin/sshd cargo test -p netkitty-ssh --test openssh -- --nocapture
```

## Apple build

```sh
scripts/build-apple.sh     # build/apple/NetKittyCore.xcframework and swift/netkitty_ffi.swift
scripts/apple-smoke/run.sh # compiles a Swift program against it and runs it
```

Add the xcframework and `netkitty_ffi.swift` to the app target, and link the `Security`, `SystemConfiguration`, `IOKit` and `AppKit` frameworks. IOKit lists serial ports and reaches FIDO2 security keys over USB HID. A sandboxed app also needs the `com.apple.security.device.serial` entitlement to open a serial port, and `com.apple.security.device.usb` to use a security key. Slices are a list at the top of the script, so iOS is only more entries there.

## WebAssembly build

Homebrew's Rust has no wasm32 target, so the build needs a rustup toolchain and `wasm-bindgen-cli` at the version in `Cargo.lock`. The install script sets up both once per machine, under `~/.rustup` and `~/.cargo/netkitty-tools`, and the other scripts find them with no change to `PATH` or the shell config.

```sh
scripts/install-wasm-tools.sh # once, and again when wasm-bindgen changes in Cargo.lock
scripts/build-wasm.sh         # build/wasm/bundler, for Vite and webpack
scripts/test-wasm.sh          # wasm-bindgen tests in Node, then a real fetch and WebSocket run
```

## License

MIT with the [Commons Clause](https://commonsclause.com/): free to use, change and share, but not to sell. See [LICENSE](LICENSE). Third-party terminal palettes keep their own licenses.
