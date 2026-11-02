use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::rng::random_bytes;
use crate::{CryptoError, Result, b64};

pub const KDF_ALG: &str = "argon2id";
pub const DEFAULT_M_KIB: u32 = 65536;
pub const DEFAULT_T: u32 = 3;
pub const DEFAULT_P: u32 = 1;

// The floor is the default: no honest account uses less, and anything below it only helps a
// server that wants a cheap `auth_key` to guess against.
pub const MIN_M_KIB: u32 = DEFAULT_M_KIB;
pub const MAX_M_KIB: u32 = 262144;
pub const MIN_T: u32 = DEFAULT_T;
pub const MAX_T: u32 = 6;
pub const MIN_P: u32 = 1;
pub const MAX_P: u32 = 4;
pub const MIN_SALT_LEN: usize = 16;
pub const MAX_SALT_LEN: usize = 32;
const ARGON2_SALT_LEN: usize = 16;
const SALT_DOMAIN: &[u8] = b"netkitty/v1/salt";

/// The form of an email the salt depends on, which is the server's: trimmed and lowercased.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// The account's `kdf` object. Public by design: the server stores and returns it.
///
/// Deserialization does not validate, because the value comes from the untrusted server.
/// [`stretch_password`](crate::stretch_password) calls [`KdfParams::validate`] before
/// doing any work, so out-of-bounds values cannot reach Argon2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub alg: String,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    #[serde(with = "b64::serde_bytes")]
    pub salt: Vec<u8>,
    pub secret_key: bool,
}

impl KdfParams {
    /// Default parameters with a fresh 16-byte salt, for registration or a password change.
    pub fn generate(secret_key: bool) -> Result<Self> {
        Ok(Self {
            alg: KDF_ALG.to_owned(),
            m_kib: DEFAULT_M_KIB,
            t: DEFAULT_T,
            p: DEFAULT_P,
            salt: random_bytes::<MIN_SALT_LEN>()?.to_vec(),
            secret_key,
        })
    }

    /// The downgrade check. A malicious server could otherwise offer weak parameters to
    /// make `auth_key` cheap to brute-force, so callers show this error, never fall back.
    pub fn validate(&self) -> Result<()> {
        if self.alg != KDF_ALG {
            return Err(CryptoError::UnsupportedKdf);
        }
        let out_of_bounds = |name| CryptoError::KdfOutOfBounds { name };
        if !(MIN_M_KIB..=MAX_M_KIB).contains(&self.m_kib) {
            return Err(out_of_bounds("m_kib"));
        }
        if !(MIN_T..=MAX_T).contains(&self.t) {
            return Err(out_of_bounds("t"));
        }
        if !(MIN_P..=MAX_P).contains(&self.p) {
            return Err(out_of_bounds("p"));
        }
        if !(MIN_SALT_LEN..=MAX_SALT_LEN).contains(&self.salt.len()) {
            return Err(out_of_bounds("salt"));
        }
        Ok(())
    }

    /// The salt Argon2 runs with. It mixes in the email, so a server handing every account
    /// the same `salt` still cannot precompute one table for all of them.
    pub fn argon2_salt(&self, email: &str) -> [u8; ARGON2_SALT_LEN] {
        let digest = Sha256::new()
            .chain_update(SALT_DOMAIN)
            .chain_update(normalize_email(email).as_bytes())
            .chain_update(&self.salt)
            .finalize();
        let mut salt = [0; ARGON2_SALT_LEN];
        salt.copy_from_slice(&digest[..ARGON2_SALT_LEN]);
        salt
    }
}

/// What a device remembers of an account's KDF, so that a server cannot quietly hand it new
/// parameters at the next sign-in. Parameters the device chose itself are added before they
/// are sent, so an answer that gets lost cannot lock the device out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfPin {
    email: String,
    accepted: Vec<KdfParams>,
}

impl KdfPin {
    pub fn new(email: &str, kdf: KdfParams) -> Self {
        Self {
            email: normalize_email(email),
            accepted: vec![kdf],
        }
    }

    /// Whether a server may offer `kdf` for `email`. A pin says nothing about other accounts.
    pub fn allows(&self, email: &str, kdf: &KdfParams) -> bool {
        self.email != normalize_email(email) || self.accepted.contains(kdf)
    }

    /// Whether `kdf` is the newest set this device put in force itself, and has no secret key.
    /// Only then may a held key be left out. It covers a device that left secret key mode
    /// and lost the answer: it still holds the key, and using it would refuse every
    /// password. A server cannot get here by clearing the flag, since the whole object has
    /// to match, and the entry has to be the newest, so that a move into secret key mode
    /// with its outcome unknown does not send a password-only `auth_key` for the new password.
    pub fn is_own_keyless(&self, email: &str, kdf: &KdfParams) -> bool {
        !kdf.secret_key
            && self.email == normalize_email(email)
            && self.accepted.last().is_some_and(|newest| newest == kdf)
    }

    /// Whether the account uses a secret key, as far as this device saw at its last sign-in
    /// or registration. It came with parameters that opened the account, so this is more
    /// than the server's word.
    pub fn uses_secret_key(&self) -> bool {
        self.accepted.first().is_some_and(|kdf| kdf.secret_key)
    }

    /// Adds parameters this device is about to put in force.
    pub fn expect(&mut self, kdf: KdfParams) {
        if !self.accepted.contains(&kdf) {
            self.accepted.push(kdf);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> KdfParams {
        KdfParams {
            alg: KDF_ALG.to_owned(),
            m_kib: DEFAULT_M_KIB,
            t: DEFAULT_T,
            p: DEFAULT_P,
            salt: vec![1; 16],
            secret_key: false,
        }
    }

    #[test]
    fn accepts_defaults_and_inclusive_bounds() {
        params().validate().unwrap();
        KdfParams::generate(true).unwrap().validate().unwrap();
        for p in [
            KdfParams {
                m_kib: MIN_M_KIB,
                t: MIN_T,
                p: MIN_P,
                salt: vec![0; MIN_SALT_LEN],
                ..params()
            },
            KdfParams {
                m_kib: MAX_M_KIB,
                t: MAX_T,
                p: MAX_P,
                salt: vec![0; MAX_SALT_LEN],
                ..params()
            },
        ] {
            p.validate().unwrap();
        }
    }

    #[test]
    fn rejects_each_out_of_bounds_parameter() {
        let cases = [
            (
                KdfParams {
                    m_kib: MIN_M_KIB - 1,
                    ..params()
                },
                "m_kib",
            ),
            (
                KdfParams {
                    m_kib: MAX_M_KIB + 1,
                    ..params()
                },
                "m_kib",
            ),
            (
                KdfParams {
                    t: MIN_T - 1,
                    ..params()
                },
                "t",
            ),
            (
                KdfParams {
                    t: MAX_T + 1,
                    ..params()
                },
                "t",
            ),
            (
                KdfParams {
                    p: MIN_P - 1,
                    ..params()
                },
                "p",
            ),
            (
                KdfParams {
                    p: MAX_P + 1,
                    ..params()
                },
                "p",
            ),
            (
                KdfParams {
                    salt: vec![0; MIN_SALT_LEN - 1],
                    ..params()
                },
                "salt",
            ),
            (
                KdfParams {
                    salt: vec![0; MAX_SALT_LEN + 1],
                    ..params()
                },
                "salt",
            ),
        ];
        for (case, name) in cases {
            assert_eq!(case.validate(), Err(CryptoError::KdfOutOfBounds { name }));
        }
    }

    #[test]
    fn the_salt_depends_on_the_email_and_not_on_its_spelling() {
        let kdf = params();
        assert_eq!(
            kdf.argon2_salt("user@example.com"),
            kdf.argon2_salt("  User@Example.COM\n")
        );
        assert_ne!(
            kdf.argon2_salt("user@example.com"),
            kdf.argon2_salt("other@example.com")
        );
    }

    #[test]
    fn a_pin_allows_only_what_it_holds_for_that_account() {
        let other = KdfParams {
            salt: vec![2; 16],
            ..params()
        };
        let mut pin = KdfPin::new("user@example.com", params());
        assert!(pin.allows("USER@example.com", &params()));
        assert!(!pin.allows("user@example.com", &other));
        assert!(pin.allows("someone.else@example.com", &other));

        pin.expect(other.clone());
        assert!(pin.allows("user@example.com", &other));
        assert!(pin.allows("user@example.com", &params()));
    }

    #[test]
    fn only_the_newest_keyless_entry_lets_a_held_key_go() {
        let keyed = KdfParams {
            salt: vec![2; 16],
            secret_key: true,
            ..params()
        };
        let mut leaving = KdfPin::new("user@example.com", keyed.clone());
        leaving.expect(params());
        assert!(leaving.is_own_keyless("USER@example.com", &params()));
        assert!(!leaving.is_own_keyless("user@example.com", &keyed));
        assert!(!leaving.is_own_keyless("other@example.com", &params()));

        let mut entering = KdfPin::new("user@example.com", params());
        entering.expect(keyed);
        assert!(!entering.is_own_keyless("user@example.com", &params()));
    }

    #[test]
    fn a_pin_covers_every_field() {
        let pin = KdfPin::new("user@example.com", params());
        for changed in [
            KdfParams {
                t: DEFAULT_T + 1,
                ..params()
            },
            KdfParams {
                secret_key: true,
                ..params()
            },
        ] {
            assert!(!pin.allows("user@example.com", &changed));
        }
    }

    #[test]
    fn rejects_other_algorithms() {
        let weak = KdfParams {
            alg: "argon2i".to_owned(),
            ..params()
        };
        assert_eq!(weak.validate(), Err(CryptoError::UnsupportedKdf));
    }

    #[test]
    fn json_shape_matches_the_spec() {
        let json = serde_json::to_value(params()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "alg": "argon2id",
                "m_kib": 65536,
                "t": 3,
                "p": 1,
                "salt": "AQEBAQEBAQEBAQEBAQEBAQ",
                "secret_key": false,
            })
        );
    }
}
