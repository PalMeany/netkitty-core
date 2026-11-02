# Security backlog

What is known and left open on purpose, with the reason. Anything here is a decision rather
than an oversight, and each entry says what would end it.

## Deferred

### F5: rollback manifest

A fresh device accepts an old version of an item, and an edit there seals it again under a new
HLC (see `crypto.md`, Threat model). Closing that needs a signed manifest of versions that a
new device can check. Until then, rollback protection holds only on devices that saw the
newer version.

Ends when such a manifest ships. That is a change to the format and to the API, so it needs its
own design, and it comes with the key rotation below at the latest.

### F6: key rotation

A password change, recovery, mode switch or device revocation leaves `account_key` and
`vault_key` as they are. **Required before M4 team revocation**, since removing a member means
nothing unless the keys they held stop opening new data.

`detach_from_server` keeps `account_key` too. Registering again wraps the same key for the new
account, so the old recovery code, and the old password with the copy the old server holds,
still open it.

Ends when a rotation exists that wraps new keys for every remaining holder and seals the items
again. Device revocation and detach use it as well, as soon as it does.

### F23: change-password keeping the caller's tokens

A password change ends other sessions and leaves the caller's in place, so the device making
the change keeps tokens issued under the old password. Those tokens open envelopes only, which
hold nothing without the keys, and they rotate at the next refresh.

Ends when `change-password` returns new tokens and revokes the caller's old ones. It answers
`204` today, so that is a wire change, and it goes in with the next change to that endpoint.

### F22: telling a real account from a decoy over time

A decoy from `prelogin` looks like a real account at one glance. Asked twice, it can differ: a
real account's salt changes with a password change or recovery, and a decoy's never does. So
someone watching an address can learn that it has an account, once its owner changes something.

Instances with verification off give the same answer sooner, with `409 conflict` from
`register`. The fix is to turn email verification on for the public instance, which makes
`register` answer the same either way and leaves only this slower way of finding out. The rest
is accepted, because a stable salt for a real account would mean reusing it across passwords.

Ends for the public instance when it runs with verification on. A self-hosted instance chooses
for itself.

## Server residual risks

Each of these ends with the change it names.

- **F10.** Memory is bounded per account and not globally, so many accounts can add up. Ends
  with a global budget.
- **F11.** A distributed attacker can still reach the per-email cap, which also blocks the
  owner of that address. Ends with a limit that tells them apart, such as a proof of work that
  only a client willing to pay for each try gets past.
- All rate limits except the mail throttles are per process, so N instances allow N times the
  rate. Ends with a limiter the instances share, which any deployment of more than one needs.
- `register` timing with verification on is not equalized. Ends when an existing address costs
  the same work as a new one, before the response goes out.

## Accepted risks

### N4: `rev` reuse after a restore can lose an edit with no trace

After a database restore the server hands out `rev` values again. One device can still hold an
item at `rev` 2 from before the restore, while another device takes `rev` 2 for an edit made
after it. When the first device then pushes its own edit, its `base_rev` matches, so the server
takes it over the other device's edit. The second device gets the newer version as an ordinary
pull. Neither records a conflict, so that edit is gone with no trace.

This is accepted, with no epoch added to the protocol:

- It takes a restore, which an operator does on purpose and rarely, and on top of that a device
  that missed part of the history and another that did not, both writing the same item.
- What is lost is one version under last-writer-wins, which the next edit could have replaced
  anyway. No secret leaks, and no device is left on an older version.
- An epoch would change the wire format on both sides, in every request that carries a `rev`,
  for this one case.
- The daily pull finds the rest of what a restore does within a day.

Revisit if restores turn out to be routine for an instance, or when the wire format changes for
another reason, which would make an epoch cheap.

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
