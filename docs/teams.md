# Teams, shared hosts and multiplayer (normative, M4)

This extends [crypto.md](crypto.md), [sync-protocol.md](sync-protocol.md) and
[vault-schema.md](vault-schema.md). The server stays untrusted: it routes ciphertext, enforces
roles, and never holds a team key, an invite secret or a terminal session key.

## Model

A **team** is one shared vault plus a member list. Items in it sync with the ordinary item
protocol (`changes`, `items/batch`), scoped by the team's `vault_id`. The team name is the
vault metadata (`{ "schema": 1, "name": "Ops" }`), so the server never sees it.

| Team role | Vault role | May |
| --- | --- | --- |
| `owner` | `editor` | Everything; delete the team. Exactly one, the creator. Cannot leave |
| `admin` | `editor` | Write items; invite, confirm, remove and re-role `member`/`read_only` |
| `member` | `editor` | Write items |
| `read_only` | `viewer` | Read items. Every write is `403 forbidden` |

Team vaults are never `owner` in `vault_members`, so an older client never picks one as its
personal vault. The owner may also invite, confirm, remove and re-role admins.

A member is `pending` (accepted an invite, has no key yet) or `active`.

## Keys

The team key `K` is a `vault_key` with a **key epoch**, starting at `1`. Every account already
has an X25519 keypair, made at registration and wrapped under `account_key` (crypto.md).
`GET /v1/account` returns `public_key` and `wrapped_private_key`; a client checks that the
unwrapped private key derives the served public key, and refuses the pair otherwise.

### Sealed box

`seal_to(R, aad, m)`: generate an ephemeral X25519 pair `(e, E)`; `s = X25519(e, R)`, refused if
all zero; `k = HKDF-SHA-256(ikm = s, info = "netkitty/v1/sealed-box" || E || R)`; output
`E (32 bytes) || envelope(k, aad, m)`. Opening repeats it with the recipient's private key.

### Invite secret

Every member has a 32-byte **invite secret** `S`, made by whoever invited them (by themselves
for the owner), and an `invite_id`. It travels to the invitee only inside the invite link
fragment, never through the server. From it:

| Value | Stored on the server as | AAD / info |
| --- | --- | --- |
| `S` under `K` | `sealed_secret` on the member or invite | `netkitty/v1/team-secret\|{team_id}\|{invite_id}\|{epoch}` |
| `S` under the member's `account_key` | `self_secret` | `netkitty/v1/team-self\|{team_id}\|{account_id}` |
| Key proof | `key_proof` | HKDF info `netkitty/v1/team-proof\|{team_id}\|{account_id}\|` `\|\|` `public_key`, ikm `S` |
| `K` sealed to the member | `sealed_key` | `netkitty/v1/team-key\|{team_id}\|{account_id}\|{epoch}` |
| `K` under the member's `account_key` | `wrapped_vault_key` in `vault_members` | `vault-key` AAD from crypto.md |

**Trust rules.** These make a substituted key or public key fail without a signature scheme:

1. A member accepts `K` at epoch `n` only if `sealed_secret` opens under `K` to the same `S` as
   its `self_secret`. The server knows neither `S` nor `K`, so it cannot make a `K` that passes.
2. An admin wraps `K` to a member's public key only if `key_proof` is the proof of that key
   under the member's `S` (opened from `sealed_secret`). So the server cannot slip in its own
   public key when an admin confirms a member or rotates.
3. A client remembers the highest epoch it accepted per team and refuses a lower one, so the
   server cannot roll a member back to a key a removed member holds.

### Flows

- **Create**: the owner makes `vault_id`, `K`, `S`, and posts the vault and its own member row
  (`sealed_key`, `sealed_secret`, `self_secret`, `key_proof`, account wrap).
- **Invite**: an admin makes `invite_id` and `S`, posts `email`, `role` and `S` under `K`. The
  server answers with a single-use `token` (7 days). The link is
  `{server}/team-invite#{team_id}.{token}.{S}` (base64url); the inviter shares it out of band.
  No mail is sent.
- **Accept**: the invitee, signed in with the invited email, posts `token`, `key_proof` and
  `self_secret`. It becomes `pending`.
- **Confirm**: an admin's client checks rule 2 and posts `sealed_key` for the current epoch. It
  becomes `active`. Clients of admins confirm on every team sync.
- **Take the key**: the member's client checks rule 1, wraps `K` under its `account_key` and
  posts it. Only then does the vault appear in `GET /v1/vaults`, and ordinary sync starts.
- **Remove and rotate** (one request, atomic on the server): an admin makes `K'` at epoch
  `n + 1`, pulls every item, re-seals each under `K'` (same `rev`, new `seq`), re-seals every
  remaining `S` and every open invite's `S` under `K'`, seals `K'` to each remaining active
  member (checking rule 2), and posts it all with the IDs to remove. The server refuses unless
  the sets of members, invites and items are exactly complete and every `rev` matches. A member
  who leaves, or whose account is deleted, sets `rotation_due`, and the next admin sync rotates.
- **Rekey on other devices**: a client that sees a newer epoch checks rule 1, re-seals its
  local copies under `K'`, and refetches the vault from `0`. Until it posts its new account
  wrap, the server answers that vault's `changes` and `items/batch` with `409 stale_key`, so no
  write under the old key gets in after the rotation.

### Limits (by design)

- **A removed member keeps everything it already synced**, and anything sealed under the old
  key that it can still fetch from a copy. Rotation protects new data and edits only.
- **A removed member colluding with the server** knows the old `K`, so it can open every `S`
  and forge rule 1 and 2 for a key of its choice. Ending that needs member identity keys that
  sign rotations (SECURITY-BACKLOG F24).
- **The invite link is the trust anchor.** Whoever sees the full link before the invitee can
  accept in their place if they control a matching email, or learn `S`. Share it over a channel
  the NetKitty server does not control.
- The server sees team membership, roles, emails of members and invitees, and which accounts
  share a terminal.
- A fresh device has no epoch to compare with (rule 3), as for item rollback (F5).

## Share a host

`share_host(host_id, team_id, with_credentials)` copies a personal host into the team vault as
a new item, with its identity and SSH key as new items when `with_credentials` is true. Without
credentials, the identity keeps only `label` and `username`, and the proxy loses `password`.
`group_id`, `jump_host_ids` and `startup_snippet_id` are left out, because they would point into
a vault the team cannot read. The personal host gets `shared_copies: [{ vault_id, item_id }]`
(an unknown field to older clients, which preserve it) as the link to the team copy. The team
copy is an ordinary team item: an edit there reaches every member.

## Multiplayer (shared terminal)

The owner of a live terminal creates a share; the server relays end-to-end encrypted frames
between the owner and viewers over a WebSocket. Viewers must be signed in to an account on the
same server.

- **Session key** `T`: 32 random bytes from the owner. A link share carries it in the fragment:
  `{server}/terminal-share#{share_id}.{join_token}.{T}`. A grant to a team member carries it as
  a sealed box to that account's public key (AAD `netkitty/v1/term-key|{share_id}|{account_id}`),
  checked with rule 2 against the team's `key_proof`.
- **Frames**: plaintext is a kind byte and a body: `1` terminal bytes, `2` resize (`cols`,
  `rows` as big-endian u16), `3` end. Each frame is an envelope under `T` with AAD
  `netkitty/v1/term|{share_id}|{direction}|{sender}|{seq}`, where `direction` is `out` (owner to
  viewers, sender `owner`) or `in` (viewer to owner, sender the participant ID the server
  assigned). `seq` starts at 1 and must strictly increase per sender; anything else is dropped.
- **Typing** is off for every viewer unless the owner grants it. The server drops `input` from
  viewers without the grant, and the owner's client drops it too, and drops all input when the
  owner has turned input off. Every viewer holds `T`, so a viewer colluding with the server can
  forge input attributed to another viewer; the owner's switch is the hard guarantee.
- **Ending**: the share ends when the owner disconnects, ends it, or it expires (at most
  24 hours). The server closes every viewer with `4410`.
- **Server limits**: 64 KiB per frame, 16 viewers, 200 frames and 2 MiB per second per
  connection, 4 live shares per account. Shares live in the memory of one server process, so a
  deployment with several instances needs sticky routing for `/v1/terminal-shares`.

The wire format of both features is in [sync-protocol.md](sync-protocol.md#teams).
