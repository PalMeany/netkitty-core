Throwaway keys for the in-process SSH test server. They were generated for these tests
and are not used anywhere else.

The `pem_*` keys exist only to test import formats: PKCS#1 from `ssh-keygen -m PEM`
(plain, and AES-128-CBC encrypted), SEC1 from `ssh-keygen -m PEM -t ecdsa`, and PKCS#8
from `openssl genpkey` (plain RSA, EC and Ed25519, and an AES-256-CBC encrypted EC key).
`pem_ecdsa_pkcs8_explicit_curve` is what `ssh-keygen -m PKCS8 -t ecdsa` writes with
OpenSSL 3 and later: explicit curve parameters, which the key parser does not read. The
passphrase of every encrypted fixture is `fixture passphrase`.
