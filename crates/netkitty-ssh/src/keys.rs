use core::fmt;
use std::sync::Arc;

use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, decode_secret_key};
use zeroize::{Zeroize, Zeroizing};

use crate::{Result, SshError};

/// The public facts of a private key, for building an `ssh_key` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// `ed25519`, `ecdsa` or `rsa`.
    pub algorithm: String,
    /// `authorized_keys` format.
    pub public_openssh: String,
    /// `SHA256:…`
    pub fingerprint_sha256: String,
}

/// A newly generated key. `private_openssh` is wiped on drop.
pub struct GeneratedKey {
    pub info: KeyInfo,
    pub private_openssh: Zeroizing<String>,
}

impl fmt::Debug for GeneratedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedKey")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

pub(crate) fn parse_key(pem: &str, passphrase: Option<&str>) -> Result<PrivateKey> {
    decode_secret_key(pem, passphrase).map_err(|_| SshError::InvalidKey)
}

fn key_info(key: &PrivateKey) -> Result<KeyInfo> {
    let algorithm = match key.algorithm() {
        Algorithm::Ed25519 => "ed25519",
        Algorithm::Ecdsa { .. } => "ecdsa",
        Algorithm::Rsa { .. } => "rsa",
        other => return Err(SshError::UnsupportedKey(other.as_str().to_owned())),
    };
    let public_openssh = key
        .public_key()
        .to_openssh()
        .map_err(|_| SshError::InvalidKey)?;
    Ok(KeyInfo {
        algorithm: algorithm.to_owned(),
        public_openssh,
        fingerprint_sha256: key.public_key().fingerprint(HashAlg::Sha256).to_string(),
    })
}

/// Reads a private key, to validate an import and fill in the public fields.
pub fn inspect_private_key(pem: &str, passphrase: Option<&str>) -> Result<KeyInfo> {
    key_info(&parse_key(pem, passphrase)?)
}

/// Generates an unencrypted ed25519 key. The vault encrypts it, so a passphrase is not
/// needed to protect it at rest.
pub fn generate_ed25519(comment: &str) -> Result<GeneratedKey> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| SshError::InvalidKey)?;
    let keypair = Ed25519Keypair::from_seed(&seed);
    seed.zeroize();
    let key = PrivateKey::new(KeypairData::Ed25519(keypair), comment)
        .map_err(|_| SshError::InvalidKey)?;
    Ok(GeneratedKey {
        info: key_info(&key)?,
        private_openssh: key
            .to_openssh(LineEnding::LF)
            .map_err(|_| SshError::InvalidKey)?,
    })
}

/// Pairs a key with a signature hash. RSA uses the best hash the server supports.
pub(crate) fn with_hash(
    key: PrivateKey,
    rsa_hash: Option<Option<HashAlg>>,
) -> PrivateKeyWithHashAlg {
    PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash.flatten())
}
