use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::{hkdf_32, secret_32};
use crate::rng::random_bytes;
use crate::{AccountKey, CryptoError, KEY_LEN, Result, aad, b64, crockford, envelope};

const INFO_RECOVERY: &[u8] = b"netkitty/v1/recovery";
const INFO_RECOVERY_AUTH: &[u8] = b"netkitty/v1/recovery-auth";

secret_32!(
    /// Generated at registration, shown once, never stored by the client.
    RecoveryCode
);
secret_32!(
    /// Wraps `account_key` independently of the password and the secret key.
    RecoveryKey
);
secret_32!(
    /// Sent to the server to start a recovery. The server stores only its SHA-256.
    RecoveryAuth
);

impl RecoveryCode {
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }

    /// Crockford base32 in groups of five.
    pub fn to_display_string(&self) -> Zeroizing<String> {
        crockford::encode_grouped(&self.0)
    }

    pub fn parse(text: &str) -> Result<Self> {
        Ok(Self(*crockford::decode_grouped(text)?))
    }

    pub fn recovery_key(&self) -> Result<RecoveryKey> {
        Ok(RecoveryKey(hkdf_32(&self.0, INFO_RECOVERY)?))
    }

    pub fn recovery_auth(&self) -> Result<RecoveryAuth> {
        Ok(RecoveryAuth(hkdf_32(&self.0, INFO_RECOVERY_AUTH)?))
    }
}

impl RecoveryKey {
    pub fn wrap_account_key(&self, account_id: &Uuid, key: &AccountKey) -> Result<Vec<u8>> {
        envelope::seal(
            &self.0,
            &aad::recovery_wrap_aad(account_id),
            key.expose_secret(),
        )
    }

    pub fn unwrap_account_key(&self, account_id: &Uuid, wrapped: &[u8]) -> Result<AccountKey> {
        let bytes = envelope::open(&self.0, &aad::recovery_wrap_aad(account_id), wrapped)?;
        AccountKey::from_slice(&bytes).map_err(|_| CryptoError::Decrypt)
    }
}

impl RecoveryAuth {
    /// The base64url form sent to the server.
    pub fn to_b64(&self) -> Zeroizing<String> {
        Zeroizing::new(b64::encode(self.0))
    }

    /// What the server stores. Public so that it can appear in the test vectors.
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(self.0).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_round_trip() {
        let code = RecoveryCode::generate().unwrap();
        let shown = code.to_display_string();
        assert!(!shown.starts_with("NK1"));
        assert_eq!(
            RecoveryCode::parse(&shown).unwrap().expose_secret(),
            code.expose_secret()
        );
    }

    #[test]
    fn wraps_the_account_key_with_its_own_aad() {
        let account = Uuid::from_u128(9);
        let code = RecoveryCode::generate().unwrap();
        let key = code.recovery_key().unwrap();
        let account_key = AccountKey::generate().unwrap();
        let wrapped = key.wrap_account_key(&account, &account_key).unwrap();
        assert_eq!(
            key.unwrap_account_key(&account, &wrapped)
                .unwrap()
                .expose_secret(),
            account_key.expose_secret()
        );
        assert!(
            key.unwrap_account_key(&Uuid::from_u128(10), &wrapped)
                .is_err()
        );
        assert_ne!(
            code.recovery_auth().unwrap().expose_secret(),
            key.expose_secret()
        );
    }
}
