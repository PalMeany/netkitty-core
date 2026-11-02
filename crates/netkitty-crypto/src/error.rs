use thiserror::Error;

pub type Result<T> = core::result::Result<T, CryptoError>;

/// Errors never carry key material or plaintext.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("unsupported KDF algorithm")]
    UnsupportedKdf,
    #[error("KDF parameter {name} is outside the accepted range")]
    KdfOutOfBounds { name: &'static str },
    #[error("the KDF failed")]
    Kdf,
    #[error("this account needs its secret key")]
    SecretKeyRequired,
    #[error("the envelope is too short")]
    TruncatedEnvelope,
    #[error("unknown envelope version {0}")]
    UnknownEnvelopeVersion(u8),
    #[error("decryption failed")]
    Decrypt,
    #[error("encryption failed")]
    Encrypt,
    #[error("malformed padding")]
    BadPadding,
    #[error("invalid encoding")]
    InvalidEncoding,
    #[error("invalid length")]
    InvalidLength,
    #[error("the operating system random source failed")]
    Rng,
    #[error("password is too weak: {0}")]
    WeakPassword(&'static str),
}
