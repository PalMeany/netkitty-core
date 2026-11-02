use serde::{Deserialize, Serialize};

use crate::rng::random_bytes;
use crate::{CryptoError, Result, b64};

pub const KDF_ALG: &str = "argon2id";
pub const DEFAULT_M_KIB: u32 = 65536;
pub const DEFAULT_T: u32 = 3;
pub const DEFAULT_P: u32 = 1;

pub const MIN_M_KIB: u32 = 32768;
pub const MAX_M_KIB: u32 = 1048576;
pub const MIN_T: u32 = 2;
pub const MAX_T: u32 = 10;
pub const MIN_P: u32 = 1;
pub const MAX_P: u32 = 8;
pub const MIN_SALT_LEN: usize = 16;
pub const MAX_SALT_LEN: usize = 32;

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
