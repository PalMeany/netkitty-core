use core::fmt;
use std::sync::Arc;

use russh::keys::ssh_encoding::Encode;
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair};
use russh::keys::ssh_key::{LineEnding, Signature};
use russh::keys::{
    Algorithm, Certificate, EcdsaCurve, HashAlg, PrivateKey, PrivateKeyWithHashAlg,
    decode_secret_key,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{Result, SshError};

/// The public facts of a private key, for building an `ssh_key` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// `ed25519`, `ecdsa`, `rsa`, or `sk-ed25519` or `sk-ecdsa` for a FIDO2 security key.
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

/// The kinds of key this client generates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Ed25519,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
}

/// The format a private key was imported from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFormat {
    /// `BEGIN OPENSSH PRIVATE KEY`, kept as it was, with its passphrase if encrypted.
    OpenSsh,
    /// PEM PKCS#1 (`BEGIN RSA PRIVATE KEY`), PKCS#8 (`BEGIN PRIVATE KEY` or
    /// `BEGIN ENCRYPTED PRIVATE KEY`), SEC1 (`BEGIN EC PRIVATE KEY`) or PuTTY. Converted to
    /// unencrypted OpenSSH format, since the vault encrypts it.
    Converted,
}

/// A private key ready to store. `private_openssh` is always OpenSSH format, and
/// `passphrase` is only set when that text is itself encrypted.
pub struct ImportedKey {
    pub info: KeyInfo,
    pub format: KeyFormat,
    pub private_openssh: Zeroizing<String>,
    pub passphrase: Option<Zeroizing<String>>,
}

impl fmt::Debug for ImportedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportedKey")
            .field("info", &self.info)
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

/// The public facts of an OpenSSH certificate (`*-cert.pub`), for showing to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    /// The certificate type, for example `ssh-ed25519-cert-v01@openssh.com`.
    pub algorithm: String,
    /// `true` for a user certificate, which is the only kind that signs in.
    pub is_user: bool,
    pub key_id: String,
    pub serial: u64,
    /// Empty means any principal.
    pub principals: Vec<String>,
    /// Seconds since the epoch.
    pub valid_after: u64,
    /// Seconds since the epoch; `u64::MAX` means forever.
    pub valid_before: u64,
    /// The fingerprint of the key the certificate is for.
    pub key_fingerprint_sha256: String,
    /// The fingerprint of the CA that signed it.
    pub ca_fingerprint_sha256: String,
}

pub(crate) fn parse_key(pem: &str, passphrase: Option<&str>) -> Result<PrivateKey> {
    decode_secret_key(pem, passphrase).map_err(|_| SshError::InvalidKey)
}

pub(crate) fn key_info(key: &PrivateKey) -> Result<KeyInfo> {
    let algorithm = match key.algorithm() {
        Algorithm::Ed25519 => "ed25519",
        Algorithm::Ecdsa { .. } => "ecdsa",
        Algorithm::Rsa { .. } => "rsa",
        Algorithm::SkEd25519 => "sk-ed25519",
        Algorithm::SkEcdsaSha2NistP256 => "sk-ecdsa",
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

/// Reads a private key in any supported format, and gives it back in OpenSSH format. See
/// [`KeyFormat`] for what is kept and what is converted.
pub fn import_private_key(text: &str, passphrase: Option<&str>) -> Result<ImportedKey> {
    let key = parse_key(text, passphrase)?;
    let info = key_info(&key)?;
    if text
        .lines()
        .any(|line| line.trim() == "-----BEGIN OPENSSH PRIVATE KEY-----")
    {
        let encrypted = PrivateKey::from_openssh(text.trim())
            .map(|raw| raw.is_encrypted())
            .unwrap_or(true);
        return Ok(ImportedKey {
            info,
            format: KeyFormat::OpenSsh,
            private_openssh: Zeroizing::new(text.to_owned()),
            passphrase: passphrase
                .filter(|_| encrypted)
                .map(|text| Zeroizing::new(text.to_owned())),
        });
    }
    Ok(ImportedKey {
        info,
        format: KeyFormat::Converted,
        private_openssh: key
            .to_openssh(LineEnding::LF)
            .map_err(|_| SshError::InvalidKey)?,
        passphrase: None,
    })
}

fn finish(key: PrivateKey) -> Result<GeneratedKey> {
    Ok(GeneratedKey {
        info: key_info(&key)?,
        private_openssh: key
            .to_openssh(LineEnding::LF)
            .map_err(|_| SshError::InvalidKey)?,
    })
}

/// Generates an unencrypted key. The vault encrypts it, so a passphrase is not needed to
/// protect it at rest. RSA 4096 takes a few seconds, so call this off the UI thread.
pub fn generate_key(kind: KeyType, comment: &str) -> Result<GeneratedKey> {
    let failed = |_| SshError::InvalidKey;
    let mut rng = russh::keys::key::safe_rng();
    let data = match kind {
        KeyType::Ed25519 => KeypairData::Ed25519(Ed25519Keypair::random(&mut rng)),
        KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
            let bits = match kind {
                KeyType::Rsa2048 => 2048,
                KeyType::Rsa3072 => 3072,
                _ => 4096,
            };
            KeypairData::Rsa(RsaKeypair::random(&mut rng, bits).map_err(failed)?)
        }
        KeyType::EcdsaP256 | KeyType::EcdsaP384 | KeyType::EcdsaP521 => {
            let curve = match kind {
                KeyType::EcdsaP256 => EcdsaCurve::NistP256,
                KeyType::EcdsaP384 => EcdsaCurve::NistP384,
                _ => EcdsaCurve::NistP521,
            };
            KeypairData::Ecdsa(EcdsaKeypair::random(&mut rng, curve).map_err(failed)?)
        }
    };
    finish(PrivateKey::new(data, comment).map_err(failed)?)
}

/// Generates an unencrypted ed25519 key.
pub fn generate_ed25519(comment: &str) -> Result<GeneratedKey> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| SshError::InvalidKey)?;
    let keypair = Ed25519Keypair::from_seed(&seed);
    seed.zeroize();
    finish(
        PrivateKey::new(KeypairData::Ed25519(keypair), comment)
            .map_err(|_| SshError::InvalidKey)?,
    )
}

pub(crate) fn parse_certificate(text: &str) -> Result<Certificate> {
    Certificate::from_openssh(text.trim()).map_err(|error| {
        SshError::InvalidCertificate(format!("not an OpenSSH certificate: {error}"))
    })
}

/// Reads an OpenSSH certificate, as in a `*-cert.pub` file.
pub fn inspect_certificate(text: &str) -> Result<CertificateInfo> {
    let certificate = parse_certificate(text)?;
    let fingerprint = |data: &russh::keys::ssh_key::public::KeyData| {
        data.fingerprint(HashAlg::Sha256).to_string()
    };
    Ok(CertificateInfo {
        algorithm: certificate.algorithm().to_certificate_type().to_owned(),
        is_user: certificate.cert_type() == CertType::User,
        key_id: certificate.key_id().to_owned(),
        serial: certificate.serial(),
        principals: certificate.valid_principals().to_vec(),
        valid_after: certificate.valid_after(),
        valid_before: certificate.valid_before(),
        key_fingerprint_sha256: fingerprint(certificate.public_key()),
        ca_fingerprint_sha256: fingerprint(certificate.signature_key()),
    })
}

/// Checks that a certificate is a user certificate for this private key.
pub fn check_certificate_for_key(
    certificate: &str,
    private_openssh: &str,
    passphrase: Option<&str>,
) -> Result<CertificateInfo> {
    let info = inspect_certificate(certificate)?;
    let parsed = parse_certificate(certificate)?;
    let key = parse_key(private_openssh, passphrase)?;
    if parsed.public_key() != key.public_key().key_data() {
        return Err(SshError::InvalidCertificate(
            "the certificate is for another key".to_owned(),
        ));
    }
    if !info.is_user {
        return Err(SshError::InvalidCertificate(
            "this is a host certificate, which cannot sign in".to_owned(),
        ));
    }
    Ok(info)
}

/// Pairs a key with a signature hash. RSA uses the best hash the server supports.
pub(crate) fn with_hash(
    key: Arc<PrivateKey>,
    rsa_hash: Option<Option<HashAlg>>,
) -> PrivateKeyWithHashAlg {
    PrivateKeyWithHashAlg::new(key, rsa_hash.flatten())
}

/// Signs certificate authentication with a private key held here.
pub(crate) struct LocalSigner(pub Arc<PrivateKey>);

impl LocalSigner {
    fn sign(
        &self,
        hash: Option<HashAlg>,
        data: &[u8],
    ) -> core::result::Result<Vec<u8>, russh::keys::ssh_key::Error> {
        use russh::keys::signature::Signer;
        let signature: Signature = match self.0.key_data() {
            KeypairData::Rsa(rsa) => Signer::try_sign(&(rsa, hash), data)?,
            other => Signer::try_sign(other, data)?,
        };
        Ok(signature.encode_vec()?)
    }
}

impl russh::Signer for LocalSigner {
    type Error = russh::AgentAuthError;

    #[allow(clippy::manual_async_fn)]
    fn auth_sign(
        &mut self,
        _key: &russh::keys::agent::AgentIdentity,
        hash_alg: Option<HashAlg>,
        mut to_sign: Vec<u8>,
    ) -> impl Future<Output = core::result::Result<Vec<u8>, Self::Error>> + Send {
        let signed = self
            .sign(hash_alg, &to_sign)
            .and_then(|signature| {
                signature.as_slice().encode(&mut to_sign)?;
                Ok(to_sign)
            })
            .map_err(|error| russh::AgentAuthError::Key(error.into()));
        async move { signed }
    }
}
