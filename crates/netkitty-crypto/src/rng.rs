use uuid::Uuid;

use crate::{CryptoError, Result};

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| CryptoError::Rng)?;
    Ok(out)
}

/// A random (version 4) UUID from the OS CSPRNG, for account, vault, item and device IDs.
pub fn random_uuid() -> Result<Uuid> {
    Ok(uuid::Builder::from_random_bytes(random_bytes::<16>()?).into_uuid())
}
