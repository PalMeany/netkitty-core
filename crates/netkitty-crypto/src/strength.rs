use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;
use zxcvbn::{Score, zxcvbn};

use crate::{CryptoError, Result};

pub const MIN_PASSWORD_CHARS: usize = 10;
/// zxcvbn's "at least 10^8 guesses". Below it are the names, words and keyboard walks that
/// come first in any guessing list.
const MIN_SCORE: Score = Score::Three;

/// The strength check `crypto.md` requires at registration in password mode, shared here
/// so that no client reimplements it. It runs zxcvbn, whose dictionaries ship in the
/// binary, so a password never leaves the device. A client may apply a stricter check of its
/// own.
pub fn check_password_strength(password: &str) -> Result<()> {
    let normalized = Zeroizing::new(password.nfkc().collect::<String>());
    if normalized.chars().count() < MIN_PASSWORD_CHARS {
        return Err(CryptoError::WeakPassword("too short"));
    }
    if zxcvbn(&normalized, &[]).score() < MIN_SCORE {
        return Err(CryptoError::WeakPassword("too easy to guess"));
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
            "1234567890",
            "password123",
            "qwertyuiop",
            "Password1!",
            "Qwerty12345",
            "iloveyou2024",
            "letmeinletmein",
        ] {
            assert!(check_password_strength(weak).is_err(), "{weak}");
        }
    }

    #[test]
    fn accepts_passwords_that_are_hard_to_guess() {
        for strong in [
            "correct horse battery staple",
            "kT9#vLq2!xZp",
            "purple otter mows lightning",
        ] {
            check_password_strength(strong).unwrap();
        }
    }

    #[test]
    fn judges_the_normalized_password() {
        let error = check_password_strength("１２３４５６７８９０").unwrap_err();
        assert!(matches!(
            error,
            CryptoError::WeakPassword("too easy to guess")
        ));
    }
}
