//! Base64 (RFC 4648 section 4) for SDES keys: 30 bytes of key and salt.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Each byte's value in the alphabet, or 0xff for none.
const VALUES: [u8; 256] = {
    let mut values = [0xff; 256];
    let mut index = 0;
    while index < 64 {
        values[ALPHABET[index] as usize] = index as u8;
        index += 1;
    }
    values
};

/// Appends the base64 form of `bytes`, with `=` padding.
pub fn encode(bytes: &[u8], out: &mut String) {
    for chunk in bytes.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(ALPHABET[(value >> (18 - 6 * index) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
}

/// Decodes `text` into `out` and returns how many bytes it wrote. Padding is
/// optional, as RFC 4568 6.1 discards it. `None` for any other character, for
/// leftover bits that are not zero, or if `out` is too small.
pub fn decode(text: &str, out: &mut [u8]) -> Option<usize> {
    let text = text.trim_end_matches('=');
    let mut written = 0;
    let mut bits = 0u32;
    let mut count = 0;
    for byte in text.bytes() {
        let value = VALUES[usize::from(byte)];
        if value == 0xff {
            return None;
        }
        let value = u32::from(value);
        bits = (bits << 6) | value;
        count += 6;
        if count >= 8 {
            count -= 8;
            *out.get_mut(written)? = (bits >> count) as u8;
            written += 1;
            bits &= (1 << count) - 1;
        }
    }
    (bits == 0 && count < 6).then_some(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_rfc_4648_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            let mut out = String::new();
            encode(plain.as_bytes(), &mut out);
            assert_eq!(out, encoded);
            let mut back = [0u8; 8];
            let length = decode(encoded, &mut back).unwrap();
            assert_eq!(&back[..length], plain.as_bytes());
        }
    }

    #[test]
    fn refuses_bad_input() {
        let mut out = [0u8; 8];
        assert_eq!(decode("Zm9v!", &mut out), None);
        // "Zh" leaves non-zero bits where "Zg" leaves none.
        assert_eq!(decode("Zh", &mut out), None);
        assert_eq!(decode("Zm9vYmFyYmF6", &mut out[..4]), None);
    }
}
