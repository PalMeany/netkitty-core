use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::rng::random_bytes;
use crate::{CryptoError, KEY_LEN, Result};

/// The public half, which the server stores.
pub type X25519PublicKey = [u8; KEY_LEN];

/// The account keypair reserved for M4 sharing. `StaticSecret` zeroizes on drop.
#[allow(missing_debug_implementations)]
pub struct X25519Keypair {
    secret: StaticSecret,
    public: PublicKey,
}

impl X25519Keypair {
    pub fn generate() -> Result<Self> {
        let bytes = Zeroizing::new(random_bytes::<KEY_LEN>()?);
        Ok(Self::from_private_bytes(*bytes))
    }

    pub fn from_private_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub(crate) fn from_private_slice(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; KEY_LEN] = bytes.try_into().map_err(|_| CryptoError::InvalidLength)?;
        Ok(Self::from_private_bytes(bytes))
    }

    pub fn public_bytes(&self) -> X25519PublicKey {
        self.public.to_bytes()
    }

    pub(crate) fn private_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    /// X25519 Diffie-Hellman, for tests now and for M4 sharing later.
    pub fn diffie_hellman(&self, their_public: &X25519PublicKey) -> Zeroizing<[u8; KEY_LEN]> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*their_public));
        Zeroizing::new(shared.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypairs_agree() {
        let a = X25519Keypair::generate().unwrap();
        let b = X25519Keypair::generate().unwrap();
        assert_ne!(a.public_bytes(), b.public_bytes());
        assert_eq!(
            *a.diffie_hellman(&b.public_bytes()),
            *b.diffie_hellman(&a.public_bytes())
        );
    }

    #[test]
    fn rfc7748_public_key_vector() {
        let private =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap();
        let pair = X25519Keypair::from_private_slice(&private).unwrap();
        assert_eq!(
            hex::encode(pair.public_bytes()),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }
}
