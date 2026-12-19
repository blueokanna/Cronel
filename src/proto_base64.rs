//! RFC 4648 Base64, unpadded Base64url and RFC 7468 text envelopes.

use alloc::{string::String, vec::Vec};

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn encode(input: &[u8]) -> String {
    encode_with(input, STANDARD, true)
}

/// Encode DER with a fixed PEM label and 64-character lines.
pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let mut output = alloc::format!("-----BEGIN {label}-----\n");
    for line in der.chunks(48) {
        output.push_str(&encode(line));
        output.push('\n');
    }
    output.push_str(&alloc::format!("-----END {label}-----\n"));
    output
}

pub fn encode_url(input: &[u8]) -> String {
    encode_with(input, URL_SAFE, false)
}

fn encode_with(input: &[u8], alphabet: &[u8; 64], padded: bool) -> String {
    let mut output = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    let digit = |value: u8| char::from(alphabet[usize::from(value)]);
    let (groups, tail) = input.as_chunks::<3>();
    for &[a, b, c] in groups {
        output.push(digit(a >> 2));
        output.push(digit((a & 3) << 4 | b >> 4));
        output.push(digit((b & 15) << 2 | c >> 6));
        output.push(digit(c & 63));
    }
    match *tail {
        [a, b] => {
            output.push(digit(a >> 2));
            output.push(digit((a & 3) << 4 | b >> 4));
            output.push(digit((b & 15) << 2));
            if padded {
                output.push('=');
            }
        }
        [a] => {
            output.push(digit(a >> 2));
            output.push(digit((a & 3) << 4));
            if padded {
                output.push_str("==");
            }
        }
        _ => {}
    }
    output
}

pub fn decode_url(input: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len().div_ceil(4) * 3);
    let mut bits = 0;
    let mut accumulator = 0u16;
    for &byte in input {
        accumulator = (accumulator << 6) | u16::from(digit(byte, b'-', b'_')?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
        }
    }
    (bits < 6 && accumulator & ((1 << bits) - 1) == 0).then_some(output)
}

fn digit(byte: u8, penultimate: u8, last: u8) -> Option<u8> {
    Some(match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        _ if byte == penultimate => 62,
        _ if byte == last => 63,
        _ => return None,
    })
}

/// Retain the v1 payload format's tolerance for whitespace and unused bits.
pub fn decode(input: &[u8]) -> Option<Vec<u8>> {
    decode_standard(input, false)
}

/// For credentials and handshake fields, require exactly one canonical spelling.
pub fn decode_canonical(input: &[u8]) -> Option<Vec<u8>> {
    decode_standard(input, true)
}

fn decode_standard(input: &[u8], strict: bool) -> Option<Vec<u8>> {
    let standard_digit = |byte| digit(byte, b'+', b'/');
    let mut bytes = input
        .iter()
        .copied()
        .filter(|byte| strict || !byte.is_ascii_whitespace());
    let mut output = Vec::with_capacity(input.len() / 4 * 3);
    while let Some(a) = bytes.next() {
        let a = standard_digit(a)?;
        let b = standard_digit(bytes.next()?)?;
        let c = bytes.next()?;
        let d = bytes.next()?;
        output.push(a << 2 | b >> 4);
        if c == b'=' {
            return (d == b'=' && (!strict || b & 15 == 0) && bytes.next().is_none())
                .then_some(output);
        }
        let c = standard_digit(c)?;
        output.push(b << 4 | c >> 2);
        if d == b'=' {
            return ((!strict || c & 3 == 0) && bytes.next().is_none()).then_some(output);
        }
        output.push(c << 6 | standard_digit(d)?);
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        for (plain, encoded) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain), encoded);
            assert_eq!(decode(encoded.as_bytes()).unwrap(), plain);
        }
    }

    #[test]
    fn url_safe_output_omits_padding_and_rejects_noncanonical_input() {
        assert_eq!(encode_url(b"\xfb\xff\xff"), "-___");
        assert_eq!(
            decode_url(b"-___").as_deref(),
            Some(b"\xfb\xff\xff".as_slice())
        );
        for bytes in [b"".as_slice(), b"f", b"fo", b"foo", b"foobar"] {
            let encoded = encode_url(bytes);
            assert!(!encoded.contains('='));
            assert_eq!(decode_url(encoded.as_bytes()).as_deref(), Some(bytes));
        }
        for encoded in [b"A".as_slice(), b"Zh", b"Zm9", b"Zg==", b" Zg", b"+///"] {
            assert!(decode_url(encoded).is_none());
        }
    }

    #[test]
    fn canonical_credentials_reject_alternate_encodings() {
        for invalid in ["Zh==", "Zm9=", "Zg==\n", " Zm8=", "Zg", "Zg==Zg=="] {
            assert!(decode_canonical(invalid.as_bytes()).is_none());
        }
        for n in 0..=255 {
            let original: Vec<_> = (0..n).collect();
            assert_eq!(
                decode_canonical(encode(&original).as_bytes()),
                Some(original)
            );
        }
    }

    #[test]
    fn rejects_malformed() {
        assert!(decode(b"Zg=").is_none());
        assert!(decode(b"Zg===").is_none());
        assert!(decode(b"!!!!").is_none());
        assert!(decode(b"Zg==Zm8=").is_none());
        assert_eq!(decode(b" \tZh==\r\n").as_deref(), Some(b"f".as_slice()));
    }
}
