use zeroize::Zeroizing;

use crate::{CryptoError, Result};

/// What padded item plaintext can measure. Hosts, identities, known hosts and SSH keys up to
/// RSA 4096 all fit the first class, so their kind does not show in the ciphertext. The last
/// class stays within a `max_item_bytes` of 65536 with the 41 bytes of the envelope.
pub const PADDING_CLASSES: [usize; 4] = [5888, 16128, 32512, 65280];
/// A deletion's size, since the server already sees the `deleted` flag.
pub const TOMBSTONE_PADDED_LEN: usize = 256;

const LARGEST_CLASS: usize = PADDING_CLASSES[PADDING_CLASSES.len() - 1];

/// The length that holds `len` plaintext bytes and the marker. Past the last class, which no
/// server with the default limit accepts, sizes are multiples of it.
fn padded_len(len: usize) -> usize {
    PADDING_CLASSES
        .into_iter()
        .find(|class| len < *class)
        .unwrap_or_else(|| (len + 1).div_ceil(LARGEST_CLASS) * LARGEST_CLASS)
}

fn pad_to(plaintext: &[u8], padded_len: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(padded_len));
    out.extend_from_slice(plaintext);
    out.push(0x80);
    out.resize(padded_len, 0x00);
    out
}

/// Appends `0x80`, then `0x00` up to the smallest class that holds them. Padding is always
/// added, so a plaintext the size of a class moves to the next one.
pub fn pad(plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    pad_to(plaintext, padded_len(plaintext.len()))
}

/// [`pad`] for a deletion. It hides nothing to make these large, and they stay around.
pub fn pad_tombstone(plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    if plaintext.len() < TOMBSTONE_PADDED_LEN {
        pad_to(plaintext, TOMBSTONE_PADDED_LEN)
    } else {
        pad(plaintext)
    }
}

/// Removes padding, rejecting anything [`pad`] and [`pad_tombstone`] could not have produced.
pub fn unpad(padded: &[u8]) -> Result<&[u8]> {
    let zeros = padded.iter().rev().take_while(|byte| **byte == 0).count();
    let marker = padded
        .len()
        .checked_sub(zeros + 1)
        .ok_or(CryptoError::BadPadding)?;
    if padded[marker] != 0x80 {
        return Err(CryptoError::BadPadding);
    }
    if padded.len() != padded_len(marker) && padded.len() != TOMBSTONE_PADDED_LEN {
        return Err(CryptoError::BadPadding);
    }
    Ok(&padded[..marker])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MIN_ENVELOPE_LEN;

    #[test]
    fn padding_lengths() {
        for (len, padded) in [
            (0, 5888),
            (1, 5888),
            (5887, 5888),
            (5888, 16128),
            (16127, 16128),
            (16128, 32512),
            (32512, 65280),
            (65279, 65280),
            (65280, 130560),
        ] {
            let plaintext = vec![0xaa; len];
            let out = pad(&plaintext);
            assert_eq!(out.len(), padded, "plaintext length {len}");
            assert_eq!(unpad(&out).unwrap(), plaintext.as_slice());
        }
    }

    #[test]
    fn the_largest_class_fits_the_default_item_limit_once_sealed() {
        const { assert!(LARGEST_CLASS + MIN_ENVELOPE_LEN <= 65536) };
    }

    #[test]
    fn a_deletion_is_small_unless_it_cannot_be() {
        let small = pad_tombstone(&[1; 255]);
        assert_eq!(small.len(), 256);
        assert_eq!(unpad(&small).unwrap(), [1; 255]);
        let large = pad_tombstone(&[1; 256]);
        assert_eq!(large.len(), 5888);
        assert_eq!(unpad(&large).unwrap(), [1; 256]);
    }

    #[test]
    fn preserves_trailing_zero_bytes_in_plaintext() {
        let plaintext = [1u8, 0, 0, 0];
        assert_eq!(unpad(&pad(&plaintext)).unwrap(), plaintext);
    }

    #[test]
    fn rejects_malformed_padding() {
        assert_eq!(unpad(&[]), Err(CryptoError::BadPadding));
        assert_eq!(unpad(&[0x80; 255]), Err(CryptoError::BadPadding));
        assert_eq!(unpad(&[0u8; 256]), Err(CryptoError::BadPadding));
        let mut wrong_marker = vec![0u8; 256];
        wrong_marker[10] = 0x81;
        assert_eq!(unpad(&wrong_marker), Err(CryptoError::BadPadding));
        // Not a class.
        let mut no_class = vec![0u8; 512];
        no_class[255] = 0x80;
        assert_eq!(unpad(&no_class), Err(CryptoError::BadPadding));
        // A class, but pad() would have used a smaller one.
        let mut too_long = vec![0u8; 16128];
        too_long[255] = 0x80;
        assert_eq!(unpad(&too_long), Err(CryptoError::BadPadding));
    }
}
