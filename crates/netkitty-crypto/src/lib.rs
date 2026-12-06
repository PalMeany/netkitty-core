//! NetKitty cryptography, as specified in `docs/crypto.md`.
//!
//! The server is untrusted: everything here exists so that a fully compromised server
//! cannot read vault contents. Secret types are zeroized on drop, compare in constant
//! time, and deliberately implement none of `Debug`, `Display` or `Serialize`.

mod aad;
pub mod b64;
mod crockford;
mod envelope;
mod error;
mod kdf;
mod keys;
mod padding;
mod recovery;
mod rng;
mod strength;
mod team;
mod x25519;

pub use aad::{
    account_key_aad, item_aad, recovery_wrap_aad, vault_key_aad, vault_meta_aad, x25519_aad,
};
pub use envelope::{ENVELOPE_VERSION, MIN_ENVELOPE_LEN, NONCE_LEN, TAG_LEN, open, seal};
pub use error::{CryptoError, Result};
pub use kdf::{
    DEFAULT_M_KIB, DEFAULT_P, DEFAULT_T, KDF_ALG, KdfParams, KdfPin, MAX_M_KIB, MAX_P,
    MAX_SALT_LEN, MAX_T, MIN_M_KIB, MIN_P, MIN_SALT_LEN, MIN_T, normalize_email,
};
pub use keys::{
    AccountKey, AuthKey, MasterKey, SecretKey, StretchedKey, VaultKey, WrapKey, derive_login_keys,
    derive_master_key, stretch_password,
};
pub use padding::{PADDING_CLASSES, TOMBSTONE_PADDED_LEN, pad, pad_tombstone, unpad};
pub use recovery::{RecoveryAuth, RecoveryCode, RecoveryKey};
pub use rng::random_uuid;
pub use strength::{MIN_PASSWORD_CHARS, check_password_strength};
pub use team::{
    FrameDirection, InviteSecret, SEALED_BOX_OVERHEAD, TerminalKey, seal_to, team_key_aad,
    team_secret_aad, team_self_aad, terminal_frame_aad, terminal_key_aad,
};
pub use x25519::{X25519Keypair, X25519PublicKey};

/// Length in bytes of every symmetric key and secret in the hierarchy.
pub const KEY_LEN: usize = 32;

#[doc(hidden)]
pub mod internals {
    //! Deterministic entry points used only to reproduce `docs/crypto-vectors.json`.
    //! Production code must never fix a nonce; see `crypto.md` ("Never reuse a nonce").
    pub use crate::envelope::seal_with_nonce;
}
