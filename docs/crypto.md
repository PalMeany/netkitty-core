# Cryptography (normative)

The API server must never be able to read vault contents, even if it is fully compromised
or actively malicious. That holds for native clients. The web client is weaker, because
it runs code from a server: see [Threat model](#threat-model). This spec defines how. Do not
add a primitive or change a format without updating this file.

## Primitives

| Purpose | Choice |
| --- | --- |
| Password KDF | Argon2id v1.3, 32-byte output |
| Key derivation | HKDF-SHA-256, empty salt |
| AEAD | XChaCha20-Poly1305 (24-byte nonce, 16-byte tag) |
| Key agreement (M4 sharing) | X25519 |
| Randomness | OS CSPRNG (`getrandom`) |
| Binary in JSON | base64url, no padding |

Use the RustCrypto implementations. Do not write primitives by hand.

## Key hierarchy

```
password ─Argon2id(argon2_salt, params)─▶ stretched_key ─┐
                      secret_key (optional mode) ─┴─▶ master_key
                                      ├─HKDF "netkitty/v1/auth"─▶ auth_key ──▶ sent to server
                                      └─HKDF "netkitty/v1/wrap"─▶ wrap_key
                                                                    │ wraps
recovery_code ─HKDF "netkitty/v1/recovery"─▶ recovery_key ─wraps─▶ account_key (random)
              └HKDF "netkitty/v1/recovery-auth"─▶ recovery_auth     │ wraps
                                                                    ├─▶ vault_key (random, per vault)
                                                                    │     └─encrypts─▶ items, vault metadata
                                                                    └─▶ x25519 private key
```

- `master_key` and `wrap_key` never leave the device and are not persisted.
- `account_key`, each `vault_key` and the X25519 keypair are 32 random bytes generated
  on the client.
- Changing the password re-wraps `account_key` only. No item is re-encrypted.

### Password handling

1. Normalize the password with Unicode NFKC, then encode as UTF-8.
2. Derive `argon2_salt`, the first 16 bytes of
   `SHA-256("netkitty/v1/salt" || normalized_email || kdf.salt)`. `normalized_email` is the
   email trimmed and lowercased, as the server stores it.
3. Derive `stretched_key` with Argon2id using `argon2_salt` and the parameters of the
   account's `kdf` object.
4. Derive `master_key` according to the account's security mode (below).

`kdf.salt` is 16 random bytes, generated at registration. It comes from the server at
sign-in, so the email is mixed in: a server that hands every account the same salt still
cannot precompute one table that covers all of them. The server's identity is deliberately
not mixed in, because that would break moving an account to another server.

The email is therefore an input. Changing it would mean a password change under the new
address, and no flow does that today.

### Security modes

The user picks a mode at registration, and `kdf.secret_key` records it.

| Mode | `kdf.secret_key` | `master_key` |
| --- | --- | --- |
| Password | `false` | `stretched_key` |
| Password and secret key | `true` | `HKDF-SHA-256(ikm = stretched_key \|\| secret_key, info = "netkitty/v1/secret-key", L = 32)` |

Password mode needs only the password on a new device, but a stolen database allows
offline guessing. Secret key mode makes that guessing infeasible, at the cost of moving
the key to every new device.

`secret_key` is 32 random bytes generated on the client at registration and never sent
to the server. It is displayed as Crockford base32 in groups of five with the prefix
`NK1-`, and entered by hand or by QR code on a new device.

The Crockford form encodes most significant bit first, so 32 bytes give 52 symbols with
four zero padding bits at the end, and the last group has two symbols. There is no check
symbol. Display is uppercase. Parsers ignore case, hyphens and whitespace, read `O` as
`0` and `I` or `L` as `1`, reject `U`, and reject non-zero padding bits. The `NK1-` prefix
is optional on input.

Switching mode is a password change: re-derive `master_key` and re-wrap `account_key`.

**`kdf.secret_key` from the server is only a hint.** A malicious server could report
`false` to obtain a password-only `auth_key`, so a client that holds a secret key for
this account must always use it, whatever the flag says, with the one exception under
[KDF pinning](#kdf-pinning). On a new device where the user
has not entered the key yet, the server could at worst try to guess the password from
`auth_key`. The vault stays safe, because `wrap_key` still depends on the secret key.

### KDF parameters and the downgrade check

Default: `m_kib = 65536`, `t = 3`, `p = 1`. Parallelism stays at 1 because the web
client has no threads.

The server supplies `kdf` at login, so **a malicious server could offer weak parameters
to make `auth_key` cheap to brute-force.** Clients must reject parameters outside
these bounds before deriving anything, and show an error rather than falling back:

| Parameter | Minimum | Maximum |
| --- | --- | --- |
| `m_kib` | 65536 | 262144 |
| `t` | 3 | 6 |
| `p` | 1 | 4 |
| salt length | 16 bytes | 32 bytes |

The minimum is the default, since no honest account uses less. The maximum protects clients,
because a server could otherwise make a phone or browser tab run out of memory.

### KDF pinning

Bounds leave a server free to change the salt, or to raise and lower parameters inside them,
so a device remembers the `kdf` object per account. The pin is not secret, and it stays
through a sign-out, except in the web client, which deletes its local data at sign-out, so the
next sign-in there has no pin. A client compares the whole object after `prelogin`, including
`secret_key`, before it derives anything. On a mismatch it stops, and nothing is sent.

A difference is legitimate after a password change or recovery on another device, and a
device cannot tell that from an attack, so the only way past it is the user saying they did
that. This applies to every flow that sends `auth_key`: sign-in, password change and account
deletion.

A device's own password change or recovery adds the new `kdf` to the pin before it is sent.
If the answer gets lost and the change turns out to be live, the device allows it. A
successful sign-in or commit reduces the pin to the parameters in force.

The pin is also what lets a device leave secret key mode. It still holds the key while the
answer is unknown, so when the server offers the newest `kdf` in the pin and it has
`secret_key: false`, the device leaves the key out, and drops it once a sign-in succeeds. A
server cannot reach this by clearing the flag, since the whole object has to match what this
device sent. A device with no pin has nothing to go on, and `clear_secret_key` stays its way out.

The pin protects devices that have signed in before. A new device has nothing to compare
with, and the web client only has one if it is given its saved state.

### Server-side verifier

The server stores `Argon2id(auth_key, random_salt)` as a PHC string with `m = 19456`,
`t = 2`, `p = 1`, and compares in constant time. It treats `auth_key` as a password. It
stores nothing else derived from the password.

### Account enumeration

`prelogin` for an unknown email returns default parameters derived from
`h = HMAC-SHA-256(server_secret, normalized_email)`: `salt = h[0..16]`, and
`secret_key = h[16] < 64`. One response looks like a real account's, and a `true` flag does not
prove that an account exists. Over time it can be told apart: a real account's salt changes with
every password change or recovery, and a decoy's never does. See F22 in
[SECURITY-BACKLOG.md](SECURITY-BACKLOG.md).

## Envelope

Every encrypted value uses the same binary format, then base64url when placed in JSON:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | Version, `0x01` |
| 1 | 24 | Nonce, random per message |
| 25 | n | Ciphertext |
| 25+n | 16 | Poly1305 tag |

Reject unknown versions. Never reuse a nonce: generate one per encryption, never derive
it from a counter stored in the database.

### Associated data

AAD binds a ciphertext to its place in the hierarchy, so the server cannot swap one
ciphertext for another. AAD is the UTF-8 string below, with UUIDs in lowercase hyphenated
form:

| Value | AAD |
| --- | --- |
| `account_key` under `wrap_key` | `netkitty/v1/account-key\|{account_id}` |
| `account_key` under `recovery_key` | `netkitty/v1/recovery-wrap\|{account_id}` |
| X25519 private key | `netkitty/v1/x25519\|{account_id}` |
| `vault_key` under `account_key` | `netkitty/v1/vault-key\|{account_id}\|{vault_id}` |
| Vault metadata | `netkitty/v1/vault-meta\|{vault_id}` |
| Item | `netkitty/v1/item\|{vault_id}\|{item_id}` |
| Team key sealed to a member | `netkitty/v1/team-key\|{team_id}\|{account_id}\|{epoch}` |
| Invite secret under the team key | `netkitty/v1/team-secret\|{team_id}\|{invite_id}\|{epoch}` |
| Invite secret under `account_key` | `netkitty/v1/team-self\|{team_id}\|{account_id}` |
| Terminal session key sealed to an account | `netkitty/v1/term-key\|{share_id}\|{account_id}` |
| Terminal frame | `netkitty/v1/term\|{share_id}\|{direction}\|{sender}\|{seq}` |

Teams (M4) add a sealed box to an X25519 public key and the HKDF labels
`netkitty/v1/sealed-box` and `netkitty/v1/team-proof`; [teams.md](teams.md) specifies them.

### Padding

Item plaintext is padded before encryption so that ciphertext length does not reveal
the item kind: append `0x80`, then `0x00` up to the smallest of these sizes that holds both.

| Padded size | Sealed size | What lands here |
| --- | --- | --- |
| 5888 | 5929 | Hosts, identities, known hosts, groups, snippets, and SSH keys up to RSA 4096 |
| 16128 | 16169 | Items with long notes or scripts |
| 32512 | 32553 | |
| 65280 | 65321 | The largest item that fits the default `max_item_bytes` of 65536 |

Padding is always added, so a plaintext the size of a class moves to the next one. Past the
last class, sizes are multiples of 65280, and such an item stays local unless an instance
allows it. Reject malformed padding on decryption, including a class larger than the
plaintext needs.

A deletion has `data: {}` and pads to 256 bytes, 297 sealed. The server sees the `deleted`
flag anyway, so a large one would hide nothing, and deletions stay around.

**Storage cost.** Most items used to take 297 to 553 bytes sealed, and now take 5929, about ten
times as much. The default `max_account_bytes` of 52428800 holds about 8800 such items, where
it held about 90000 small ones, and a first sync of 500 items moves about 3 MB instead of
0.3 MB. Hiding the kind costs this much because an SSH key sets the size of everything else.

**What padding does not hide:**

- Which class an item is in, so a large item stands out from the common ones.
- How many items an account has, and which of them change and when.
- That an item is a deletion, through both its size and the `deleted` flag.
- What a large item probably is. Above the first class there are few candidates, such as a
  long snippet.

## Replay and deletion

- Each item carries a hybrid logical clock inside the ciphertext (see
  [vault-schema.md](vault-schema.md)). A client must refuse to replace a known item with
  a version whose HLC is older than the one it already has, so the server cannot roll an
  item back on a device that has seen the newer version.
- A deletion is a normal encrypted item with `deleted: true` in the plaintext. The
  server-visible `deleted` flag exists only for garbage collection. **Clients trust the
  plaintext, never the flag**, so a server cannot forge a deletion.

## Recovery code

Generated at registration, shown once, never stored by the client. It is 32 random bytes,
displayed as Crockford base32 in groups of five. Both security modes have one, because
`recovery_key` depends on neither the password nor the secret key. Without it, a
forgotten password or a lost secret key means the vault is unrecoverable. That is the
intended consequence of end-to-end encryption and the UI must say so plainly.

The server stores `SHA-256(recovery_auth)`. A fast hash is correct here because
`recovery_auth` has 256 bits of entropy.

Completing a recovery sets a new password, a new recovery code, and in secret key mode
a new secret key. The user must hold them before they are sent, because nothing can bring
them back if the server's response is lost. See "Issuing credentials" in
[sync-protocol.md](sync-protocol.md).

## Keys on a device

- `account_key`, `secret_key` and tokens go in the platform `SecretStore`, gated by
  biometrics where available. The core never writes key material to disk itself.
- The local SQLite store holds the same envelopes the server holds. Decrypted items exist
  only in memory while unlocked, and are dropped on lock.
- The web client holds keys in memory only, and locks on tab close and on idle. In
  secret key mode it asks for the key at every sign-in.
- A local-only user (no account) has an `account_key` too, generated on first run. It
  stays in the `SecretStore`. Registration later wraps the same key, so nothing is
  re-encrypted.

## Threat model

Protected against: an API server or database compromise reading vault contents, a TLS proxy
reading vault contents, KDF downgrade, ciphertext swapping, item rollback on a device
that has seen a newer version, forged deletions.

Not protected against, in v1:

- **A compromised client device.** Malware with access to an unlocked app can read
  everything.
- **Whoever serves the web client.** "Fully compromised server" above means the API server,
  seen from a native client. Whoever controls the hosting of the web vault, its CDN or its
  deploy pipeline can serve code that captures the password and everything it opens, and no
  client-side measure stops that.
- **Rollback on a device that saw nothing newer.** Replay protection compares with the
  version a device holds. A fresh device has nothing to compare with, so it accepts an old
  version, and an edit there seals that version again under a new HLC, which then reaches the
  other devices as the newest. Protection holds only on devices that saw the newer version.
- **Old key material.** Nothing rotates personal keys. Team keys rotate when a member goes
  ([teams.md](teams.md)), and a removed member keeps what it synced. A password change,
  recovery, mode switch or device revocation leaves `account_key` and `vault_key` as they are. So moving to secret key
  mode does not protect against a server that kept the old wrapped key, because guessing
  the old password against it still opens the same `account_key`. A revoked device that kept
  its keys can still read anything it can get.
- **A TLS proxy that guesses.** A proxy cannot read the vault, but it sees `auth_key`,
  `recovery_auth` and tokens, so it can use a session, and in password mode it can guess
  against `auth_key` offline just as a server can.
- **Weak passwords in password mode.** A stolen database permits offline guessing against
  `wrapped_account_key`. Argon2id slows this down but cannot stop it for a weak password,
  so clients must enforce a strength check at registration. Secret key mode closes this. The
  check is `check_password_strength` in `netkitty-crypto`: at least 10 characters and a zxcvbn
  score of 3 or more, which means at least 10^8 guesses. zxcvbn's dictionaries ship in the
  binary, so nothing is looked up over the network. It adds about 2.6 MB to the WASM file,
  0.9 MB gzipped.
- **Server omission.** The server can withhold updates or show different devices
  different states. There is no signed log in v1. Withholding can also put security state
  back, not only hide it: leaving out a newer `known_host`, or an identity or key change,
  keeps a device on the older one, and leaving out a tombstone keeps a deleted key alive.
- **Metadata.** The server sees the email, device names and platforms, IP addresses,
  item counts, padded sizes and sync timing, plus each item's `rev`, `deleted` flag and
  `updated_at`.

What is left open on purpose is listed in [SECURITY-BACKLOG.md](SECURITY-BACKLOG.md).

### Locking

Locking drops decrypted items, keys, tokens and any registration, recovery or password
change in progress. It does not close open SSH sessions or forwards, because an idle
auto-lock must not kill running jobs, and the UI hides them until unlocked. Their keys are in
memory inside the session, so an open session is outside what a lock protects.

## Implementation requirements

- Use `zeroize` for all key material. No `Debug`, `Display` or `Serialize` on secrets.
- Compare secrets in constant time.
- `netkitty-crypto` publishes `docs/crypto-vectors.json`: fixed inputs and expected
  outputs for KDF, both security modes, HKDF labels, envelope and padding. Any future
  implementation must reproduce them.
