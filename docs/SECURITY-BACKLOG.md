# Security backlog

What is known and left open on purpose, with the reason. Anything here is a decision rather
than an oversight, and each entry says what would end it.

## Deferred

### F5: rollback manifest

A fresh device accepts an old version of an item, and an edit there seals it again under a new
HLC (see `crypto.md`, Threat model). Closing that needs a signed manifest of versions that a
new device can check. Until then, rollback protection holds only on devices that saw the
newer version.

### F6: key rotation

A password change, recovery, mode switch or device revocation leaves `account_key` and
`vault_key` as they are. **Required before M4 team revocation**, since removing a member means
nothing unless the keys they held stop opening new data.

### F23: change-password keeping the caller's tokens

A password change ends other sessions and leaves the caller's in place, so the device making
the change keeps tokens issued under the old password.

## Server residual risks

- **F10.** Memory is bounded per account and not globally, so many accounts can add up. A
  global budget is the next step.
- **F11.** A distributed attacker can still reach the per-email cap, which also blocks the
  owner of that address.
- All rate limits except the mail throttles are per process, so N instances allow N times the
  rate.
- `register` timing with verification on is not equalized.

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
