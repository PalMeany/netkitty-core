# Vault schema (normative)

This is the plaintext inside an encrypted item, serialized as UTF-8 JSON. The server
never sees it. The kind is inside the plaintext so that the server cannot tell a host
from an SSH key.

## Item

```json
{
  "schema": 1,
  "kind": "host",
  "hlc": { "wall_ms": 1793620800000, "counter": 0, "device": "uuid" },
  "deleted": false,
  "data": { }
}
```

`hlc` is a hybrid logical clock. Compare by `wall_ms`, then `counter`, then `device`
as a string. On every local write:

```
wall_ms = max(now, last.wall_ms)
counter = last.counter + 1 if wall_ms == last.wall_ms, else 0
```

`last` is the highest HLC the device has seen, including items received from others.
This keeps ordering correct when device clocks disagree.

A deleted item keeps `kind` and `hlc` and has `data: {}` (see
[crypto.md](crypto.md#replay-and-deletion)).

## Kinds

Optional fields may be absent or `null`. References are item IDs and may dangle, because
items sync independently. Treat a dangling reference as unset.

### `group`

| Field | Type | Notes |
| --- | --- | --- |
| `name` | string | |
| `parent_id` | uuid? | Nested groups |
| `default_identity_id` | uuid? | Inherited by hosts in the group |

### `host`

| Field | Type | Notes |
| --- | --- | --- |
| `label` | string | |
| `address` | string | Hostname or IP |
| `port` | integer | Default 22 |
| `group_id` | uuid? | |
| `identity_id` | uuid? | Falls back to the group default |
| `tags` | string[] | |
| `notes` | string? | |
| `keepalive_secs` | integer? | |
| `jump_host_ids` | uuid[] | Ordered hosts to go through first. See below |
| `agent_forwarding` | boolean | Default false. Forwards the local agent to this host only |
| `startup_snippet_id` | uuid? | M2 |
| `env` | object[] | Ordered `{ "name", "value" }` pairs. Absent when empty |
| `charset` | string? | Terminal character set, such as `UTF-8`, `ISO-8859-1`, `KOI8-R`, `Windows-1251`. Absent means `UTF-8` |
| `backspace` | string? | `del` (sends 0x7f) or `ctrl_h` (sends 0x08). Absent means `del` |
| `proxy` | object? | See below. Absent means a direct connection |
| `protocol` | string? | `ssh`, `telnet` or `mosh`. Absent means `ssh`. See below |
| `telnet_port` | integer? | Port for `telnet`. Absent means 23 |
| `mosh_server` | string? | The command that starts `mosh-server` on the host, for `mosh`. Absent means `mosh-server` |
| `shared_copies` | object[] | `{ "vault_id", "item_id" }` of each team copy made by sharing this host ([teams.md](teams.md)). Absent when never shared |

`jump_host_ids` is a route: the client dials the first host, and reaches each next one,
and finally this host, through the one before with a `direct-tcpip` channel. Each hop signs
in with its own identity and has its own host key check against `known_host` items. The
first jump host's own `jump_host_ids` go in front of it, recursively, as with OpenSSH's
`ProxyJump`; those of later jump hosts are not used, because they are reached from the hop
before them. A route that passes any host twice, including this one, loops and is refused,
as is one with more than 8 jump hosts or one whose reference dangles: skipping a missing
jump host would connect another way than the user set up.

`proxy` is kept per host, as Termius does:

| Field | Type | Notes |
| --- | --- | --- |
| `kind` | string | `socks5` (RFC 1928) or `http` (HTTP `CONNECT`) |
| `host` | string | |
| `port` | integer | |
| `username` | string? | Set to authenticate: RFC 1929 for SOCKS5, Basic for HTTP |
| `password` | string? | A secret, like an identity's `password` |

The proxy carries the TCP connection to the first hop: the first jump host if there are
any, otherwise this host. If this host has no `proxy`, its first jump host's own `proxy` is
used. A client that meets a `kind` it does not know keeps it, and fails the connection with a
message that an update is needed rather than connecting without the proxy. The password
lives only inside the encrypted item, like other secrets: the web client leaves it out of
listings unless asked, and names it `proxy.password` among an item's saved secrets.

With `agent_forwarding`, each shell asks for `auth-agent-req@openssh.com`, and the agent
channels the server opens are relayed to the local agent (`SSH_AUTH_SOCK`). Jump hosts never
get the agent, and a server that opens an agent channel for a host without the setting is
refused. No local agent, or a server that refuses, is a note in the connection log; the
connection goes on without forwarding.

`protocol` is how a client opens the host, and one host has one. `port` stays the SSH
port whatever the protocol, and `telnet_port` is separate, so switching the protocol back
and forth loses nothing; `mosh` uses `port`, since Mosh starts over SSH. A client that
meets a `protocol` it does not know keeps it, and refuses to connect with a message that
an update is needed, rather than falling back to SSH.

- `telnet` connects to `address` and `telnet_port`, through `proxy` if there is one. It
  never goes through `jump_host_ids`: a host with any is refused, because a direct
  connection would not be the route the user set up. Identities are not used, and
  `env`, `agent_forwarding` and `keepalive_secs` do not apply. Telnet is not encrypted.
- `mosh` signs in over SSH exactly as `ssh` does, then starts `mosh-server` and hands its
  UDP port and session key to a local `mosh-client`. See [Mosh](#mosh) below.

`env` goes to the server as `env` requests before the shell starts, in order. A name must
match `[A-Za-z_][A-Za-z0-9_]*`: clients refuse to save any other, and the core skips one
that arrives anyway. A server may refuse any variable (OpenSSH takes only those in
`AcceptEnv`), and that is noted in the connection log, not treated as a failure. `charset`
and `backspace` are for the client's terminal: the core stores them and nothing more. A
client that meets a `backspace` value it does not know keeps it as it is and uses `del`.

#### Mosh

A client runs `mosh_server` (or `mosh-server`) over the SSH connection as
`<command> new -s -c 256 -l 'LANG=<locale>'`, as `mosh` itself does, and reads the line
`MOSH CONNECT <port> <key>`. The key is 22 characters of base64 and is a secret: it goes to
`mosh-client` only in the `MOSH_KEY` environment variable, never on a command line, and is
never logged or stored. `mosh-client` takes the host's IP address and the port. Mosh's UDP
goes straight to the host, so for a host behind a proxy or jump hosts the address is the
host's own, resolved locally, and the connection log says so. The core does not speak the
Mosh protocol itself; the client runs `mosh-client` in a PTY.

### `identity`

| Field | Type | Notes |
| --- | --- | --- |
| `label` | string | |
| `username` | string | |
| `password` | string? | |
| `ssh_key_id` | uuid? | |

Both credentials are optional, and a host can use both. A client signs in with
publickey, then password, then keyboard-interactive, limited to the methods the server
advertises and continuing through partial success. Whatever is not saved, it asks the
user. A saved `password` goes out once at most: to the `password` method, or to the first
keyboard-interactive round if that is exactly one prompt with echo off. It is never sent
after a rejection, and never to a later round.

### `ssh_key`

| Field | Type | Notes |
| --- | --- | --- |
| `label` | string | |
| `algorithm` | string | `ed25519`, `ecdsa`, `rsa`, or `sk-ed25519`, `sk-ecdsa` for a FIDO2 security key |
| `public_openssh` | string | `authorized_keys` format |
| `private_openssh` | string | OpenSSH PEM format |
| `passphrase` | string? | Only if the private key is itself encrypted |
| `fingerprint_sha256` | string | `SHA256:…` |
| `certificate_openssh` | string? | An OpenSSH user certificate for this key, as in a `*-cert.pub` file. Public |

Keys are Ed25519, ECDSA (P-256, P-384, P-521) or RSA (2048 bits and up). Clients generate
them unencrypted, since the vault encrypts every item. An imported key in OpenSSH format is
stored as it is, with `passphrase` if it is encrypted. One in another format (PEM PKCS#1,
PKCS#8, SEC1, PuTTY) is converted to unencrypted OpenSSH format, and its passphrase is not
stored. RSA signs with `rsa-sha2-512` or `rsa-sha2-256`, as the server announces in
`server-sig-algs`.

A FIDO2 security key (`sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`)
is stored the same way: `private_openssh` is the OpenSSH `*_sk` file, which holds the public
key, the application (`ssh:`), flags and the key handle, while the private key never leaves
the token. Signing in asks the token for a CTAP2 assertion over the sign-in data, as OpenSSH
does, with a touch unless the key was made with `no-touch-required`, and with the PIN when
the key was made with `verify-required` or the token asks for it. The key works only with the
token it was made on. Clients make new ones with the same flags as `ssh-keygen -t ed25519-sk`
(touch required, and optionally the PIN), and never as resident keys.

With `certificate_openssh`, signing in tries the certificate first and the plain key after,
as OpenSSH does. A client checks that the certificate is a user certificate for this key
before saving it. A certificate that is not, arriving from another device, is ignored.

### `known_host`

| Field | Type | Notes |
| --- | --- | --- |
| `host` | string | As dialed, from the `address` of a host |
| `port` | integer | |
| `algorithm` | string | SSH name, for example `ssh-ed25519` |
| `public_key` | string | Base64 key blob, as in a `known_hosts` line |
| `fingerprint_sha256` | string | `SHA256:…` |
| `first_seen_at` | timestamp | |

Trust on first use. **A changed key blocks the connection.** The user has to review both
fingerprints and replace the entry explicitly; there is no "connect anyway once" path.
Any key that matches no trusted entry for that host and port counts as changed, even under
another algorithm, so a different key type cannot fall through to the first-use prompt.
Because `known_host` items sync, a key accepted on one device is trusted on all of them.

Importing an OpenSSH `known_hosts` file adds entries and never replaces one. An entry whose
host and port already trust the same key changes nothing. One whose host and port trust a
different key of the same algorithm is a conflict: it is reported and left out, and the
user replaces the trusted key explicitly as for a changed key. A key of an algorithm the
host has no entry for is added. `host` is stored lowercase, `[host]:port` names give the
port, and hashed names (`|1|…`) are read only by matching them against saved hosts.
`@cert-authority` and `@revoked` lines, wildcards and negations are reported and skipped.

### `snippet` (M2)

| Field | Type | Notes |
| --- | --- | --- |
| `label` | string | |
| `script` | string | |
| `tags` | string[] | |
| `target_host_ids` | uuid[] | Ordered. The hosts the snippet runs on. Absent when empty |

A snippet written before `target_host_ids` existed has no such field, and reads as one with
no targets. Writers leave the field out when the list is empty, so saving such a snippet
changes nothing in its JSON.

### `port_forward`

| Field | Type | Notes |
| --- | --- | --- |
| `label` | string | |
| `host_id` | uuid | |
| `kind` | string | `local`, `remote`, `dynamic` |
| `bind_address` | string | Default `127.0.0.1` |
| `bind_port` | integer | |
| `dest_address` | string? | Not used for `dynamic` |
| `dest_port` | integer? | Not used for `dynamic` |

### `serial`

A serial connection, like Termius's Serial hosts: a local device and its line settings.

| Field | Type | Notes |
| --- | --- | --- |
| `label` | string | |
| `path` | string | The device, such as `/dev/cu.usbserial-1410` or `/dev/ttyUSB0` |
| `baud_rate` | integer | Default 9600 |
| `data_bits` | integer | 5 to 8. Default 8 |
| `parity` | string | `none`, `odd` or `even`. Default `none` |
| `stop_bits` | integer | 1 or 2. Default 1 |
| `flow_control` | string | `none`, `software` (XON/XOFF) or `hardware` (RTS/CTS). Default `none` |
| `local_echo` | boolean | Default false. Shows typed bytes, for devices that do not echo. Absent when false |
| `group_id` | uuid? | |
| `tags` | string[] | Absent when empty |
| `notes` | string? | |
| `charset` | string? | As for a host |
| `backspace` | string? | As for a host |

Device paths belong to one machine, but the item syncs like any other, since the same
adapter often has the same path on another machine of the same system. Clients refuse to
save settings outside the ranges above. A `parity` or `flow_control` a client does not know
is kept, and opening the port fails with a message that an update is needed, rather than
opening it with other settings. A port is opened exclusively. On macOS, each device shows
as `/dev/tty.*` and `/dev/cu.*`; clients list and use the `cu` one, which does not wait for
carrier detect.

## Vault metadata

`wrapped_meta` decrypts to `{ "schema": 1, "name": "Personal" }`.

## Forward compatibility

A device on an older version must not destroy data written by a newer one:

- **Unknown fields are preserved.** Parsing keeps them, and they are written back on save.
  In Rust, use `#[serde(flatten)]` into a map. `tests` must cover a round trip.
- **Unknown kinds are stored and synced, but not shown.** Never drop them, and never
  fail a sync because of one.
- **A higher `schema` is preserved too.** The client treats that item as read-only and
  shows that an update is needed.
