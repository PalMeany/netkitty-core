# Security backlog

What is known and left open on purpose, with the reason. Anything here is a decision rather
than an oversight, and each entry says what would end it.

## Accepted advisories

### RUSTSEC-2023-0071: `rsa` timing side channel (Marvin)

The `rsa` crate comes in through russh, at the version in `Cargo.lock`, and the advisory has
no fixed release. It is accepted for now.

- The attack recovers an RSA private key by timing a large number of private-key operations
  that an attacker can trigger and measure.
- NetKitty performs that operation only to sign in with a user's own RSA key: once per
  connection, at a moment the user chose, on the user's device. Nothing can ask for
  signatures in bulk, and a server sees a handful of samples over the network.
- Vault encryption uses no RSA.
- Ed25519 is what NetKitty generates, so an RSA key exists only if a user imported one.

Revisit when a release of `rsa` fixes the advisory, or if NetKitty ever signs without the user
starting a connection, such as with agent forwarding.
