use sha2::{Digest, Sha256};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[must_use]
pub fn encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let (Some(&c1), Some(&c2)) = (HEX_LOWER.get(hi), HEX_LOWER.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    encode_lower(digest.as_slice())
}

#[must_use]
pub fn sha256_hex_pair(first: &[u8], sep: &[u8], second: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(first);
    hasher.update(sep);
    hasher.update(second);
    let digest = hasher.finalize();
    encode_lower(digest.as_slice())
}

#[must_use]
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[must_use]
pub fn is_valid_nonce_hex(s: &str) -> bool {
    s.len() >= 32
        && s.len() <= 128
        && s.len().is_multiple_of(2)
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Best-effort constant-time comparison for equal-length hex digests without extra crate dependency.
/// Uses `std::hint::black_box` to deter branch short-circuiting by LLVM.
#[must_use]
pub fn ct_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (ba, bb) in a.bytes().zip(b.bytes()) {
        diff |= ba ^ bb;
        diff = std::hint::black_box(diff);
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn ct_eq_checks_equal_and_distinct_full_digests() {
        let h1 = sha256_hex(b"malo-1");
        let h2 = sha256_hex(b"malo-2");
        assert!(ct_eq_hex(&h1, &h1));
        assert!(!ct_eq_hex(&h1, &h2));
        assert!(!ct_eq_hex(&h1, "deadbeef"));
        assert!(is_valid_sha256_hex(&h1));
        assert!(!is_valid_sha256_hex(&h1.to_ascii_uppercase()));
        assert!(is_valid_nonce_hex("0123456789abcdef0123456789abcdef"));
        assert!(!is_valid_nonce_hex(""));
        assert!(!is_valid_nonce_hex("abcd"));
    }
}
