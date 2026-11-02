//! Crockford base32 for the secret key and recovery code display form: most significant
//! bit first, four zero padding bits at the end of a 32-byte value, no check symbol.

use zeroize::Zeroizing;

use crate::{CryptoError, KEY_LEN, Result};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const GROUP: usize = 5;
/// 256 bits at five bits per symbol, rounded up.
const SYMBOLS: usize = 52;

/// Encodes uppercase, hyphenated in groups of five. The last group has two symbols.
pub(crate) fn encode_grouped(bytes: &[u8; KEY_LEN]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(SYMBOLS + SYMBOLS / GROUP));
    let mut buffer = 0u16;
    let mut bits = 0u8;
    let mut written = 0usize;
    let mut push = |symbol: u16, out: &mut String| {
        if written > 0 && written.is_multiple_of(GROUP) {
            out.push('-');
        }
        out.push(ALPHABET[usize::from(symbol)] as char);
        written += 1;
    };
    for byte in bytes {
        buffer = (buffer << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            push((buffer >> bits) & 0x1f, &mut out);
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        push((buffer << (5 - bits)) & 0x1f, &mut out);
    }
    out
}

fn symbol_value(symbol: char) -> Option<u8> {
    match symbol.to_ascii_uppercase() {
        'O' => Some(0),
        'I' | 'L' => Some(1),
        upper => ALPHABET
            .iter()
            .position(|candidate| *candidate as char == upper)
            .map(|index| index as u8),
    }
}

/// Decodes user input: case-insensitive, hyphens and whitespace ignored, and the Crockford
/// look-alikes `O`, `I` and `L` read as `0`, `1` and `1`.
pub(crate) fn decode_grouped(text: &str) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    let mut buffer = 0u16;
    let mut bits = 0u8;
    let mut index = 0usize;
    let mut symbols = 0usize;
    for symbol in text.chars() {
        if symbol == '-' || symbol.is_whitespace() {
            continue;
        }
        let value = symbol_value(symbol).ok_or(CryptoError::InvalidEncoding)?;
        symbols += 1;
        if symbols > SYMBOLS {
            return Err(CryptoError::InvalidLength);
        }
        buffer = (buffer << 5) | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[index] = (buffer >> bits) as u8;
            index += 1;
            buffer &= (1 << bits) - 1;
        }
    }
    if symbols != SYMBOLS {
        return Err(CryptoError::InvalidLength);
    }
    // Four padding bits remain, and they must be zero for a canonical encoding.
    if buffer != 0 {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_groups() {
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(37);
        }
        let text = encode_grouped(&bytes);
        assert_eq!(text.len(), 52 + 10);
        assert!(text.split('-').take(10).all(|group| group.len() == 5));
        assert_eq!(text.split('-').next_back().unwrap().len(), 2);
        assert_eq!(*decode_grouped(&text).unwrap(), bytes);
    }

    #[test]
    fn known_value() {
        let mut bytes = [0u8; 32];
        bytes[0] = 0b1000_0100;
        bytes[1] = 0b0010_0000;
        let text = encode_grouped(&bytes);
        assert!(text.starts_with("GGG00"), "{}", text.as_str());
    }

    #[test]
    fn accepts_forgiving_input() {
        let bytes = [0xab; 32];
        let text = encode_grouped(&bytes);
        let lower = text.to_lowercase().replace('-', " ");
        assert_eq!(*decode_grouped(&lower).unwrap(), bytes);
        let zero = encode_grouped(&[0u8; 32]);
        assert_eq!(*decode_grouped(&zero.replace('0', "O")).unwrap(), [0u8; 32]);
    }

    #[test]
    fn rejects_bad_input() {
        let text = encode_grouped(&[0x11; 32]);
        assert_eq!(
            decode_grouped(&format!("U{}", &text[1..])).map(|_| ()),
            Err(CryptoError::InvalidEncoding)
        );
        assert_eq!(
            decode_grouped(&text[..20]).map(|_| ()),
            Err(CryptoError::InvalidLength)
        );
        assert_eq!(
            decode_grouped(&format!("{}0", text.as_str())).map(|_| ()),
            Err(CryptoError::InvalidLength)
        );
        // Non-zero padding bits in the final symbol.
        let mut tampered = encode_grouped(&[0u8; 32]).to_string();
        tampered.pop();
        tampered.push('1');
        assert_eq!(
            decode_grouped(&tampered).map(|_| ()),
            Err(CryptoError::InvalidEncoding)
        );
    }
}
