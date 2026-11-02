use hkdf::Hkdf;
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::rng::random_bytes;
use crate::x25519::X25519Keypair;
use crate::{CryptoError, KEY_LEN, KdfParams, Result, aad, b64, crockford, envelope, padding};

const INFO_SECRET_KEY: &[u8] = b"netkitty/v1/secret-key";
const INFO_AUTH: &[u8] = b"netkitty/v1/auth";
const INFO_WRAP: &[u8] = b"netkitty/v1/wrap";

const SECRET_KEY_PREFIX: &str = "NK1";

/// Defines a 32-byte secret. `Debug`, `Display`, `Serialize` and `Clone` are deliberately
/// absent; a copy has to be asked for with `duplicate`.
macro_rules! secret_32 {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Zeroize, ZeroizeOnDrop)]
        #[allow(missing_debug_implementations)]
        pub struct $name(pub(crate) [u8; KEY_LEN]);

        impl $name {
            /// Wraps raw bytes, for example read back from the platform `SecretStore`.
            pub fn from_bytes(mut bytes: [u8; KEY_LEN]) -> Self {
                let key = Self(bytes);
                bytes.zeroize();
                key
            }

            /// Wraps a slice, rejecting any length other than 32 bytes.
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                let bytes: [u8; KEY_LEN] =
                    bytes.try_into().map_err(|_| CryptoError::InvalidLength)?;
                Ok(Self::from_bytes(bytes))
            }

            /// Raw key bytes. Callers must not log or persist them outside `SecretStore`.
            pub fn expose_secret(&self) -> &[u8; KEY_LEN] {
                &self.0
            }

            /// An explicit copy, zeroized independently on drop.
            pub fn duplicate(&self) -> Self {
                Self(self.0)
            }
        }

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> Choice {
                self.0.ct_eq(&other.0)
            }
        }
    };
}
pub(crate) use secret_32;

pub(crate) fn hkdf_32(ikm: &[u8], info: &[u8]) -> Result<[u8; KEY_LEN]> {
    let mut out = [0u8; KEY_LEN];
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info, &mut out)
        .map_err(|_| CryptoError::Kdf)?;
    Ok(out)
}

secret_32!(
    /// Argon2id output, before the security mode is applied.
    StretchedKey
);
secret_32!(
    /// Root of the password-derived keys. Never leaves the device and is never persisted.
    MasterKey
);
secret_32!(
    /// Sent to the server as the login credential.
    AuthKey
);
secret_32!(
    /// Wraps `account_key`. Never leaves the device and is never persisted.
    WrapKey
);
secret_32!(
    /// 32 random bytes, held on the device and never sent to the server.
    SecretKey
);
secret_32!(
    /// Wraps vault keys and the X25519 private key.
    AccountKey
);
secret_32!(
    /// Encrypts items and vault metadata.
    VaultKey
);

/// Normalizes the password with NFKC and runs Argon2id. Bounds are checked first, so
/// parameters from the server cannot reach Argon2 unvalidated.
pub fn stretch_password(password: &str, email: &str, kdf: &KdfParams) -> Result<StretchedKey> {
    kdf.validate()?;
    let normalized = Zeroizing::new(password.nfkc().collect::<String>());
    let params = argon2::Params::new(kdf.m_kib, kdf.t, kdf.p, Some(KEY_LEN))
        .map_err(|_| CryptoError::Kdf)?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = StretchedKey([0u8; KEY_LEN]);
    argon
        .hash_password_into(normalized.as_bytes(), &kdf.argon2_salt(email), &mut out.0)
        .map_err(|_| CryptoError::Kdf)?;
    Ok(out)
}

/// Applies the security mode. `None` is password mode; `Some` is password and secret key.
pub fn derive_master_key(
    stretched: &StretchedKey,
    secret: Option<&SecretKey>,
) -> Result<MasterKey> {
    match secret {
        None => Ok(MasterKey(stretched.0)),
        Some(secret) => {
            let mut ikm = Zeroizing::new([0u8; KEY_LEN * 2]);
            ikm[..KEY_LEN].copy_from_slice(&stretched.0);
            ikm[KEY_LEN..].copy_from_slice(&secret.0);
            Ok(MasterKey(hkdf_32(ikm.as_slice(), INFO_SECRET_KEY)?))
        }
    }
}

/// Derives the master key for a sign-in.
///
/// `kdf.secret_key` from the server is only a hint: a held secret key is always used,
/// whatever the flag says. Without a held key, a `true` flag asks the user for it.
pub fn derive_login_keys(
    password: &str,
    email: &str,
    kdf: &KdfParams,
    held_secret_key: Option<&SecretKey>,
) -> Result<MasterKey> {
    kdf.validate()?;
    if kdf.secret_key && held_secret_key.is_none() {
        return Err(CryptoError::SecretKeyRequired);
    }
    let stretched = stretch_password(password, email, kdf)?;
    derive_master_key(&stretched, held_secret_key)
}

impl MasterKey {
    pub fn auth_key(&self) -> Result<AuthKey> {
        Ok(AuthKey(hkdf_32(&self.0, INFO_AUTH)?))
    }

    pub fn wrap_key(&self) -> Result<WrapKey> {
        Ok(WrapKey(hkdf_32(&self.0, INFO_WRAP)?))
    }
}

impl AuthKey {
    /// The base64url form sent to the server.
    pub fn to_b64(&self) -> Zeroizing<String> {
        Zeroizing::new(b64::encode(self.0))
    }
}

impl WrapKey {
    pub fn wrap_account_key(&self, account_id: &Uuid, key: &AccountKey) -> Result<Vec<u8>> {
        envelope::seal(&self.0, &aad::account_key_aad(account_id), &key.0)
    }

    pub fn unwrap_account_key(&self, account_id: &Uuid, wrapped: &[u8]) -> Result<AccountKey> {
        let bytes = envelope::open(&self.0, &aad::account_key_aad(account_id), wrapped)?;
        AccountKey::from_slice(&bytes)
    }
}

impl SecretKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }

    /// The `NK1-XXXXX-…` form shown to the user.
    pub fn to_display_string(&self) -> Zeroizing<String> {
        let body = crockford::encode_grouped(&self.0);
        Zeroizing::new(format!("{SECRET_KEY_PREFIX}-{}", body.as_str()))
    }

    /// Parses user input, with or without the `NK1-` prefix.
    pub fn parse(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        let body = match trimmed.get(..4) {
            Some(prefix) if prefix.eq_ignore_ascii_case("NK1-") => &trimmed[4..],
            _ => trimmed,
        };
        let bytes = crockford::decode_grouped(body)?;
        Ok(Self(*bytes))
    }
}

impl AccountKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }

    pub fn wrap_vault_key(
        &self,
        account_id: &Uuid,
        vault_id: &Uuid,
        key: &VaultKey,
    ) -> Result<Vec<u8>> {
        envelope::seal(&self.0, &aad::vault_key_aad(account_id, vault_id), &key.0)
    }

    pub fn unwrap_vault_key(
        &self,
        account_id: &Uuid,
        vault_id: &Uuid,
        wrapped: &[u8],
    ) -> Result<VaultKey> {
        let bytes = envelope::open(&self.0, &aad::vault_key_aad(account_id, vault_id), wrapped)?;
        VaultKey::from_slice(&bytes)
    }

    pub fn wrap_x25519(&self, account_id: &Uuid, keypair: &X25519Keypair) -> Result<Vec<u8>> {
        envelope::seal(
            &self.0,
            &aad::x25519_aad(account_id),
            keypair.private_bytes().as_slice(),
        )
    }

    pub fn unwrap_x25519(&self, account_id: &Uuid, wrapped: &[u8]) -> Result<X25519Keypair> {
        let bytes = envelope::open(&self.0, &aad::x25519_aad(account_id), wrapped)?;
        X25519Keypair::from_private_slice(&bytes)
    }
}

impl VaultKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }

    /// Pads and encrypts item plaintext, bound to its vault and item IDs.
    pub fn seal_item(&self, vault_id: &Uuid, item_id: &Uuid, plaintext: &[u8]) -> Result<Vec<u8>> {
        let padded = padding::pad(plaintext);
        envelope::seal(&self.0, &aad::item_aad(vault_id, item_id), &padded)
    }

    /// [`Self::seal_item`] for a deletion, which is padded to less.
    pub fn seal_tombstone(
        &self,
        vault_id: &Uuid,
        item_id: &Uuid,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let padded = padding::pad_tombstone(plaintext);
        envelope::seal(&self.0, &aad::item_aad(vault_id, item_id), &padded)
    }

    /// Decrypts an item and removes its padding.
    pub fn open_item(
        &self,
        vault_id: &Uuid,
        item_id: &Uuid,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let padded = envelope::open(&self.0, &aad::item_aad(vault_id, item_id), sealed)?;
        Ok(Zeroizing::new(padding::unpad(&padded)?.to_vec()))
    }

    pub fn seal_meta(&self, vault_id: &Uuid, plaintext: &[u8]) -> Result<Vec<u8>> {
        envelope::seal(&self.0, &aad::vault_meta_aad(vault_id), plaintext)
    }

    pub fn open_meta(&self, vault_id: &Uuid, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        envelope::open(&self.0, &aad::vault_meta_aad(vault_id), sealed)
    }
}

#[cfg(test)]
mod tests {
    use static_assertions::assert_not_impl_any;

    use super::*;
    use crate::RecoveryCode;
    use crate::RecoveryKey;

    assert_not_impl_any!(
        MasterKey: core::fmt::Debug, core::fmt::Display, serde::Serialize, Clone
    );
    assert_not_impl_any!(
        StretchedKey: core::fmt::Debug, core::fmt::Display, serde::Serialize, Clone
    );
    assert_not_impl_any!(AuthKey: core::fmt::Debug, core::fmt::Display, serde::Serialize, Clone);
    assert_not_impl_any!(WrapKey: core::fmt::Debug, core::fmt::Display, serde::Serialize, Clone);
    assert_not_impl_any!(SecretKey: core::fmt::Debug, core::fmt::Display, serde::Serialize, Clone);
    assert_not_impl_any!(AccountKey: core::fmt::Debug, core::fmt::Display, serde::Serialize, Clone);
    assert_not_impl_any!(VaultKey: core::fmt::Debug, core::fmt::Display, serde::Serialize, Clone);
    assert_not_impl_any!(
        RecoveryCode: core::fmt::Debug, core::fmt::Display, serde::Serialize, Clone
    );
    assert_not_impl_any!(
        RecoveryKey: core::fmt::Debug, core::fmt::Display, serde::Serialize, Clone
    );

    const EMAIL: &str = "user@example.com";

    fn kdf(secret_key: bool) -> KdfParams {
        KdfParams {
            secret_key,
            salt: vec![9; 16],
            ..KdfParams::generate(false).unwrap()
        }
    }

    #[test]
    fn the_same_password_and_salt_differ_between_accounts() {
        let a = stretch_password("a password", EMAIL, &kdf(false)).unwrap();
        let b = stretch_password("a password", "other@example.com", &kdf(false)).unwrap();
        assert_ne!(a.expose_secret(), b.expose_secret());
    }

    #[test]
    fn nfkc_equivalent_passwords_derive_the_same_key() {
        // U+FB01 LATIN SMALL LIGATURE FI normalizes to "fi" under NFKC.
        let a = stretch_password("\u{fb01}sh password", EMAIL, &kdf(false)).unwrap();
        let b = stretch_password("fish password", EMAIL, &kdf(false)).unwrap();
        assert_eq!(a.expose_secret(), b.expose_secret());
    }

    #[test]
    fn out_of_bounds_parameters_are_rejected_before_deriving() {
        let weak = KdfParams {
            m_kib: 8,
            t: 1,
            ..kdf(false)
        };
        assert!(matches!(
            stretch_password("password", EMAIL, &weak),
            Err(CryptoError::KdfOutOfBounds { name: "m_kib" })
        ));
        assert!(matches!(
            derive_login_keys("password", EMAIL, &weak, None),
            Err(CryptoError::KdfOutOfBounds { name: "m_kib" })
        ));
    }

    #[test]
    fn password_mode_master_key_is_the_stretched_key() {
        let stretched = StretchedKey::from_bytes([4; 32]);
        let master = derive_master_key(&stretched, None).unwrap();
        assert_eq!(master.expose_secret(), stretched.expose_secret());
    }

    #[test]
    fn a_held_secret_key_is_used_whatever_the_server_flag_says() {
        let secret = SecretKey::from_bytes([1; 32]);
        let honest = derive_login_keys("password one", EMAIL, &kdf(true), Some(&secret)).unwrap();
        // A malicious server reports `false` to obtain a password-only auth_key.
        let lied_to = derive_login_keys("password one", EMAIL, &kdf(false), Some(&secret)).unwrap();
        assert_eq!(honest.expose_secret(), lied_to.expose_secret());
        let password_only = derive_login_keys("password one", EMAIL, &kdf(false), None).unwrap();
        assert_ne!(lied_to.expose_secret(), password_only.expose_secret());
    }

    #[test]
    fn a_true_flag_without_a_held_key_asks_for_it() {
        assert!(matches!(
            derive_login_keys("password one", EMAIL, &kdf(true), None),
            Err(CryptoError::SecretKeyRequired)
        ));
    }

    #[test]
    fn auth_and_wrap_keys_differ() {
        let master = MasterKey::from_bytes([3; 32]);
        assert_ne!(
            master.auth_key().unwrap().expose_secret(),
            master.wrap_key().unwrap().expose_secret()
        );
    }

    #[test]
    fn secret_key_display_round_trip() {
        let key = SecretKey::generate().unwrap();
        let shown = key.to_display_string();
        assert!(shown.starts_with("NK1-"));
        let with_prefix = SecretKey::parse(&shown).unwrap();
        let without = SecretKey::parse(&shown[4..]).unwrap();
        let lower = SecretKey::parse(&shown.to_lowercase()).unwrap();
        for parsed in [with_prefix, without, lower] {
            assert_eq!(parsed.expose_secret(), key.expose_secret());
        }
    }

    #[test]
    fn hierarchy_round_trip_and_aad_binding() {
        let account = Uuid::from_u128(1);
        let other_account = Uuid::from_u128(2);
        let vault = Uuid::from_u128(3);
        let other_vault = Uuid::from_u128(4);
        let item = Uuid::from_u128(5);
        let other_item = Uuid::from_u128(6);

        let wrap = MasterKey::from_bytes([3; 32]).wrap_key().unwrap();
        let account_key = AccountKey::generate().unwrap();
        let wrapped = wrap.wrap_account_key(&account, &account_key).unwrap();
        let unwrapped = wrap.unwrap_account_key(&account, &wrapped).unwrap();
        assert_eq!(unwrapped.expose_secret(), account_key.expose_secret());
        assert!(wrap.unwrap_account_key(&other_account, &wrapped).is_err());

        let vault_key = VaultKey::generate().unwrap();
        let wrapped = account_key
            .wrap_vault_key(&account, &vault, &vault_key)
            .unwrap();
        let unwrapped = account_key
            .unwrap_vault_key(&account, &vault, &wrapped)
            .unwrap();
        assert_eq!(unwrapped.expose_secret(), vault_key.expose_secret());
        assert!(
            account_key
                .unwrap_vault_key(&account, &other_vault, &wrapped)
                .is_err()
        );

        let sealed = vault_key.seal_item(&vault, &item, b"{}").unwrap();
        assert_eq!(sealed.len(), 1 + 24 + 5888 + 16);
        assert_eq!(
            vault_key
                .open_item(&vault, &item, &sealed)
                .unwrap()
                .as_slice(),
            b"{}"
        );
        // A server cannot swap one item's ciphertext for another.
        assert_eq!(
            vault_key
                .open_item(&vault, &other_item, &sealed)
                .map(|_| ()),
            Err(CryptoError::Decrypt)
        );

        let meta = vault_key.seal_meta(&vault, b"{\"schema\":1}").unwrap();
        assert_eq!(
            vault_key.open_meta(&vault, &meta).unwrap().as_slice(),
            b"{\"schema\":1}"
        );
        assert!(vault_key.open_meta(&other_vault, &meta).is_err());
    }

    #[test]
    fn x25519_wrap_round_trip() {
        let account = Uuid::from_u128(1);
        let account_key = AccountKey::generate().unwrap();
        let pair = X25519Keypair::generate().unwrap();
        let wrapped = account_key.wrap_x25519(&account, &pair).unwrap();
        let unwrapped = account_key.unwrap_x25519(&account, &wrapped).unwrap();
        assert_eq!(unwrapped.public_bytes(), pair.public_bytes());
    }

    #[test]
    fn constant_time_equality() {
        let a = AccountKey::from_bytes([1; 32]);
        let b = AccountKey::from_bytes([1; 32]);
        let c = AccountKey::from_bytes([2; 32]);
        assert!(bool::from(a.ct_eq(&b)));
        assert!(!bool::from(a.ct_eq(&c)));
    }

    #[test]
    fn from_slice_rejects_wrong_lengths() {
        assert!(matches!(
            AccountKey::from_slice(&[0; 31]),
            Err(CryptoError::InvalidLength)
        ));
    }
}
