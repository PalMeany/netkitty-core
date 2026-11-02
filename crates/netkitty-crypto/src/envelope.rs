//! The binary envelope: version, 24-byte nonce, ciphertext, 16-byte Poly1305 tag.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::rng::random_bytes;
use crate::{CryptoError, KEY_LEN, Result};

pub const ENVELOPE_VERSION: u8 = 0x01;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const MIN_ENVELOPE_LEN: usize = 1 + NONCE_LEN + TAG_LEN;

/// Encrypts under a fresh random nonce. Nonces are never derived or reused.
pub fn seal(key: &[u8; KEY_LEN], aad: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce = random_bytes::<NONCE_LEN>()?;
    seal_with_nonce(key, &nonce, aad, plaintext)
}

/// Fixed-nonce encryption, reachable only through `internals` for test vectors.
pub fn seal_with_nonce(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let sealed = cipher
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + sealed.len());
    out.push(ENVELOPE_VERSION);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Decrypts an envelope, rejecting unknown versions before touching the key.
pub fn open(key: &[u8; KEY_LEN], aad: &str, envelope: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let Some(&version) = envelope.first() else {
        return Err(CryptoError::TruncatedEnvelope);
    };
    if version != ENVELOPE_VERSION {
        return Err(CryptoError::UnknownEnvelopeVersion(version));
    }
    if envelope.len() < MIN_ENVELOPE_LEN {
        return Err(CryptoError::TruncatedEnvelope);
    }
    let (nonce, sealed) = envelope[1..].split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::InvalidLength)?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: sealed,
                aad: aad.as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    #[test]
    fn layout_and_round_trip() {
        let sealed = seal(&KEY, "aad", b"hello").unwrap();
        assert_eq!(sealed.len(), 1 + NONCE_LEN + 5 + TAG_LEN);
        assert_eq!(sealed[0], ENVELOPE_VERSION);
        assert_eq!(open(&KEY, "aad", &sealed).unwrap().as_slice(), b"hello");
    }

    #[test]
    fn nonces_differ_per_message() {
        let a = seal(&KEY, "aad", b"same").unwrap();
        let b = seal(&KEY, "aad", b"same").unwrap();
        assert_ne!(a[1..25], b[1..25]);
    }

    #[test]
    fn rejects_wrong_aad_key_and_tampering() {
        let sealed = seal(&KEY, "aad", b"hello").unwrap();
        assert_eq!(open(&KEY, "other", &sealed), Err(CryptoError::Decrypt));
        assert_eq!(open(&[8; 32], "aad", &sealed), Err(CryptoError::Decrypt));
        let mut flipped = sealed.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert_eq!(open(&KEY, "aad", &flipped), Err(CryptoError::Decrypt));
    }

    #[test]
    fn rejects_unknown_versions_and_truncation() {
        let mut sealed = seal(&KEY, "aad", b"hello").unwrap();
        assert_eq!(
            open(&KEY, "aad", &sealed[..MIN_ENVELOPE_LEN - 1]),
            Err(CryptoError::TruncatedEnvelope)
        );
        assert_eq!(open(&KEY, "aad", &[]), Err(CryptoError::TruncatedEnvelope));
        sealed[0] = 0x02;
        assert_eq!(
            open(&KEY, "aad", &sealed),
            Err(CryptoError::UnknownEnvelopeVersion(2))
        );
    }
}
