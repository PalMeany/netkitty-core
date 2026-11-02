use zeroize::Zeroizing;

use crate::{CryptoError, Result};

/// Padded item plaintext is always a multiple of this many bytes.
pub const PADDING_BLOCK: usize = 256;

/// Appends `0x80`, then `0x00` until the length is a multiple of 256. Padding is always
/// added, so a plaintext already on a block boundary grows by a full block.
pub fn pad(plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    let padded_len = (plaintext.len() + 1).div_ceil(PADDING_BLOCK) * PADDING_BLOCK;
    let mut out = Zeroizing::new(Vec::with_capacity(padded_len));
    out.extend_from_slice(plaintext);
    out.push(0x80);
    out.resize(padded_len, 0x00);
    out
}

/// Removes padding, rejecting anything [`pad`] could not have produced.
pub fn unpad(padded: &[u8]) -> Result<&[u8]> {
    if padded.is_empty() || !padded.len().is_multiple_of(PADDING_BLOCK) {
        return Err(CryptoError::BadPadding);
    }
    let zeros = padded.iter().rev().take_while(|byte| **byte == 0).count();
    if zeros >= PADDING_BLOCK || zeros == padded.len() {
        return Err(CryptoError::BadPadding);
    }
    let marker = padded.len() - zeros - 1;
    if padded[marker] != 0x80 {
        return Err(CryptoError::BadPadding);
    }
    Ok(&padded[..marker])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_lengths() {
        for (len, padded) in [(0, 256), (1, 256), (255, 256), (256, 512), (257, 512)] {
            let plaintext = vec![0xaa; len];
            let out = pad(&plaintext);
            assert_eq!(out.len(), padded, "plaintext length {len}");
            assert_eq!(unpad(&out).unwrap(), plaintext.as_slice());
        }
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
        // Longer than pad() would ever add: 0x80 followed by a whole block of zeros.
        let mut too_long = vec![0u8; 512];
        too_long[255] = 0x80;
        assert_eq!(unpad(&too_long), Err(CryptoError::BadPadding));
    }
}
