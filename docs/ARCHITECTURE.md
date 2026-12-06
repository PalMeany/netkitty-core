# NetKitty architecture

NetKitty is a cross-platform SSH client with end-to-end encrypted sync. It is a
free alternative to Termius: **no feature sits behind a paid tier.** The sync
server is a single binary that anyone can self-host.

This document and the three specs next to it are the contract between repositories.
If an implementation needs to differ from a spec, change the spec in the same MR.

| Spec | Covers |
| --- | --- |
| [crypto.md](crypto.md) | Key hierarchy, envelope format, KDF rules (normative) |
| [sync-protocol.md](sync-protocol.md) | HTTP and WebSocket API (normative) |
| [vault-schema.md](vault-schema.md) | Decrypted item formats (normative) |
| [teams.md](teams.md) | Teams, shared hosts and multiplayer sessions (normative, M4) |

## Principles

1. **The server is untrusted.** It stores ciphertext and the minimum metadata needed
   to route it. Nothing about a host, key, username or snippet is readable server-side.
2. **Accounts are optional.** The app works offline with a local vault and no sign-in.
   Signing in later uploads the same vault; it never re-creates it.
3. **The server URL is user-configurable in every client.** Public and self-hosted
   instances run the same binary. No client may hard-code the public instance as the
   only option; it is only the default value of a field.
4. **One core, native UIs.** Protocol, crypto, storage and sync live in `netkitty-core`.
   UI code never reimplements them.
5. **Forward compatible by default.** Older clients must preserve what they do not
   understand (see [vault-schema.md](vault-schema.md#forward-compatibility)).

## Repositories

| Repository | Role | Stack |
| --- | --- | --- |
| `netkitty-core` | Crypto, data model, local store, sync client, SSH, FFI | Rust |
| `netkitty-backend` | Sync server (`netkitty-server`) | Rust, axum, sqlx, PostgreSQL |
| `netkitty-frontend` | Web vault and account management | React, TypeScript, core via WASM |
| `netkitty-macos` | macOS app | SwiftUI + AppKit |
| `netkitty-ios` | iOS app | SwiftUI |
| `netkitty-windows` | Windows app | WinUI 3, C# |
| `netkitty-linux` | Linux app | GTK4 + libadwaita (gtk4-rs) |
| `netkitty-android` | Android app | Kotlin, Jetpack Compose |

The web client has no SSH: browsers cannot open raw TCP sockets, and relaying SSH
through our server would break principle 1.

`netkitty-backend` deliberately does not depend on `netkitty-core`. The server never
touches crypto, so the wire format in `sync-protocol.md` is the only coupling. The
core repository's end-to-end suite runs against a real server to keep the two honest.

## Core layout

`netkitty-core` is a Cargo workspace:

| Crate | Responsibility | wasm32 |
| --- | --- | --- |
| `netkitty-crypto` | KDF, AEAD envelope, key hierarchy | yes |
| `netkitty-model` | Item types, HLC, schema handling | yes |
| `netkitty-store` | Encrypted local SQLite store | no |
| `netkitty-sync` | API client, pull/push engine, conflict resolution | yes (engine) |
| `netkitty-ssh` | SSH sessions, SFTP, port forwarding, known-hosts checks, FIDO2 security keys (`fido2` feature), Telnet, serial ports (`serial` feature), Mosh bootstrap | no |
| `netkitty-ffi` | UniFFI surface for Swift, Kotlin and C# | no |
| `netkitty-wasm` | wasm-bindgen surface for the web client | yes |

Crates that must compile to wasm32 cannot depend on tokio networking, SQLite or
`netkitty-ssh`. Keep platform work behind traits.

## Platform integration

| Client | Core binding | Terminal widget | Secret store |
| --- | --- | --- | --- |
| macOS | UniFFI Swift, xcframework | SwiftTerm | Keychain, Touch ID |
| iOS | UniFFI Swift, xcframework | SwiftTerm | Keychain, Face ID |
| Linux | Rust crates directly | VTE (vte4-rs) | Secret Service (libsecret) |
| Windows | uniffi-bindgen-cs | Decided in M3 | Windows Hello, Credential Locker |
| Android | UniFFI Kotlin | Decided in M3 | Android Keystore, BiometricPrompt |
| Web | wasm-bindgen | None | None: keys stay in memory for the session |

The core exposes terminals as byte streams: bytes out, bytes in, resize. Each client
feeds a platform terminal widget. Terminal emulation is not in the core. An SSH shell, a
Telnet connection and a serial port are the same `TerminalSession` to a client, with the
same `TerminalDelegate`.

Platform capabilities reach the core through foreign traits rather than direct calls:
`SecretStore`, `HostKeyVerifier`, `AuthPrompter`, `SecurityKeyPrompter` and
`TerminalDelegate`.

## Client surface

The surface lives in `crates/netkitty-ffi/src/core.rs` and `crates/netkitty-wasm/src/client.rs`.
These calls are easy to miss, because each exists for a situation a client has to recognise.

| Situation | FFI | WASM |
| --- | --- | --- |
| The server offered KDF settings the device does not know (`KdfChanged`, `kdf_changed`). Ask whether the user changed their password elsewhere | `accept_kdf_change()`, then sign in again | `login(…, savedState, true)` |
| The account left secret key mode on another device and this one still holds a key | `clear_secret_key()` | Nothing is held between sign-ins |
| The vault is stranded: mistyped address, lapsed verification, account deleted elsewhere | `detach_from_server()`, then register | Not needed: no vault exists before an account |
| The verification mail is lost | `resend_verification(email)` | `resendVerification(email)` |
| A picker in change-password or recovery needs a default | `status().security` | `accountSecurity()` |
| Abandoning a registration | Drop the object, which leaves nothing behind | Do nothing |
| A terminal or SFTP open should stop | Pass a `CancelHandle` and cancel it | Not applicable |
| Something a host asks for did not happen: agent forwarding, an environment variable | `SshConnection.connection_log()`, read again after `open_terminal` | Not applicable |
| Importing `~/.ssh/config` or `known_hosts` | Read the file, then `parse_ssh_config(contents)`, or `parse_known_hosts_for_vault(contents)` and `import_known_hosts(entries)` | Not applicable |
| A FIDO2 security key (`*_sk` key) signs in or is made | `set_security_key_prompter(prompter)` once; it gets `on_touch_needed`, `on_touch_finished` and `request_pin`. `generate_security_key(label, type, require_pin)` makes one; `security_keys_supported()` says whether this build can | Not applicable |
| A host's `protocol` is `telnet` | `open_telnet(host_id, …)`, or `open_telnet_direct(details, …)`, which give a `TerminalSession` like `open_terminal` | Not applicable |
| A host's `protocol` is `mosh` | `connect_host`, then `SshConnection.start_mosh(options, cancel)`, then `mosh_client_launch(bootstrap, client_path, lang)` and run that in a local PTY; `find_mosh_client()` says whether one is installed | Not applicable |
| A serial connection | `list_serial_ports()` to pick a device, then `open_serial_host(id, …)` or `open_serial_port(settings, …)`, which give a `TerminalSession` | Not applicable |
| Secrets for one item are needed | Always in the record | `getItem(id, true)` |
| A sync fails with `stale_key`, or the app unlocks: a team key may have rotated | `sync_teams()`; `sync_now()` also runs it | Not available yet |
| `sync_teams()` reports `refused` | A team's key or a member failed a trust check: show it, since the server may be misbehaving | Not available yet |
| Sharing a live terminal | `start_multiplayer`, then feed the terminal's output to `send_output` and write `on_input` to the shell | Not applicable |
| Ending a session with writes neither pushed nor stored (`unsynced_writes`, from `lock`, `logout`, and `login` or a completed flow over an open session) | Not applicable: SQLite keeps them | Sync, or `exportState`, store it and `confirmStateSaved`, or `lock(true)` |

While live sync runs, local writes go up on their own, two seconds after they stop, and a failed
sync is tried again with backoff. A sync the server rate limited is a report with `rate_limited`,
not a failure. A failed live sync carries a stable `code` next to its message.

An SFTP transfer writes a temporary file next to the target and renames it into place, so a
failure leaves the target as it was. A new file takes the source's mode, masked by the receiving
side's umask, and an existing one keeps its mode. Replacing a file makes a new one: other hard
links keep the old content, the owner becomes the signed-in user, and ACLs and extended
attributes are not carried over. A folder that allows no new files fails with a message saying so,
even if the file itself is writable, because writing in place could leave half a file behind. A
name with a control or Unicode format character is listed with `unsafe_name` and cannot be
downloaded. The zero-width joiners U+200C and U+200D are allowed, because Persian words and emoji
sequences need them and they cannot reorder a name. Tag characters stay refused, so a few
regional flag emoji in file names are refused too.

An account usually has one vault, and has two when a second device signed in before the first
had uploaded. Reads cover every vault. New items go to the lowest ID among the vaults the
account owns, so every device picks the same one. Vaults do not merge, since each item is
bound to its vault and another device may still be writing to the old one.

The web client cannot reach a server on IPv6 loopback: `http://[::1]` cannot be written as a
CSP source. Use `http://127.0.0.1` or `http://localhost`.

## Public instance

| Host | Serves |
| --- | --- |
| `netkitty.dev` | Website |
| `app.netkitty.dev` | Web vault |
| `api.netkitty.dev` | Sync server, and the default server URL in every client |

All `.dev` domains are on the browser HSTS preload list, so these hosts must serve HTTPS
from the first deployment.

## Milestones

Every Termius tier is covered; the plan column is what Termius charges for it.

| Feature | Termius plan | NetKitty |
| --- | --- | --- |
| SSH terminal, local vault | Starter | M1 |
| SFTP, port forwarding | Starter | M1 |
| Encrypted cloud vault, cross-device sync | Pro | M1 |
| Web vault | n/a | M1 |
| Self-hosted sync server | n/a | M1 |
| Jump hosts, agent forwarding, OpenSSH config import | see termius.com | M2 |
| Snippets, startup snippets, multi-execution | Pro | M2 |
| Session logs | Pro | M2 |
| Windows, Linux, iOS, Android apps | Starter | M3 |
| Team vault, secure sharing, access control | Team, Business | M4 |
| Real-time collaboration, shared session logs | Team | M4 |
| SSO (OIDC, SAML) | Business add-on, Enterprise | M4 |
| Mosh, Telnet, Serial, FIDO2 keys | see termius.com | M5 |
| Terminal autocomplete | Starter | M5 |

**M1 is the vertical slice:** core, backend, web vault and the macOS app. A user can
create an account, add a host on one device, see it appear on another, and from the
macOS app open an SSH session, browse files over SFTP and forward ports (local, remote
and dynamic). Windows, Linux, iOS and Android follow once the core contract has been
proven by a real client.

## Working in these repositories

- Until M1 ships, commit directly to `main`. After M1, work on `feat/…` or `fix/…`
  branches and open a merge request.
- Commits follow Conventional Commits, in English. Code, docs and identifiers are in
  English because the project is public and self-hosted.
- Crate and dependency versions: use current releases, and never pin from memory.
- Never log secrets, decrypted item contents, or token values. Secret types use
  `zeroize` and do not implement `Debug`.
