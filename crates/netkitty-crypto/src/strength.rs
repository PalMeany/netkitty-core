use std::collections::HashSet;

use unicode_normalization::UnicodeNormalization;

use crate::{CryptoError, Result};

pub const MIN_PASSWORD_CHARS: usize = 10;

/// The strength check `crypto.md` requires at registration in password mode, shared here
/// so that no client reimplements it. It is a floor against the worst passwords, not an
/// entropy estimate; a client may apply a stricter check of its own.
pub fn check_password_strength(password: &str) -> Result<()> {
    let normalized: Vec<char> = password.nfkc().collect();
    if normalized.len() < MIN_PASSWORD_CHARS {
        return Err(CryptoError::WeakPassword("too short"));
    }
    let distinct: HashSet<char> = normalized.iter().copied().collect();
    if distinct.len() < 5 {
        return Err(CryptoError::WeakPassword("too repetitive"));
    }
    let ascending = normalized
        .windows(2)
        .all(|pair| u32::from(pair[1]) == u32::from(pair[0]) + 1);
    let descending = normalized
        .windows(2)
        .all(|pair| u32::from(pair[0]) == u32::from(pair[1]) + 1);
    if ascending || descending {
        return Err(CryptoError::WeakPassword("a simple sequence"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_reasonable_passphrase() {
        check_password_strength("correct horse battery").unwrap();
    }

    #[test]
    fn rejects_weak_passwords() {
        for weak in [
            "short",
            "aaaaaaaaaaaa",
            "abababababab",
            "0123456789",
            "abcdefghijk",
            "zyxwvutsrqp",
        ] {
            assert!(check_password_strength(weak).is_err(), "{weak}");
        }
    }
}
