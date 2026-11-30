//! Shared password/token hashing (port of cortex.pwhash).
//!
//! PBKDF2-HMAC-SHA256, 200k iterations, hex salt and digest, identical to the
//! Python stores so existing hashes verify unchanged.

use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const PASSWORD_ITERS: u32 = 200_000;
pub const TOKEN_PREFIX_LEN: usize = 12;

pub fn token_hex(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Python's `secrets.token_urlsafe(n)`.
pub fn token_urlsafe(nbytes: usize) -> String {
    use base64::Engine;
    let mut buf = vec![0u8; nbytes];
    rand::rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

/// Returns `(salt_hex, digest_hex)`; mints a random 16-byte salt when none.
pub fn hash_secret(secret: &str, salt: Option<&str>) -> (String, String) {
    let salt = match salt {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => token_hex(16),
    };
    let salt_bytes = hex::decode(&salt).unwrap_or_default();
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(secret.as_bytes(), &salt_bytes, PASSWORD_ITERS, &mut out);
    (salt, hex::encode(out))
}

pub fn check_secret(secret: &str, salt: &str, digest: &str) -> bool {
    if hex::decode(salt).is_err() {
        return false;
    }
    let (_, candidate) = hash_secret(secret, Some(salt));
    compare_digest(&candidate, digest)
}

/// `hmac.compare_digest` on strings.
pub fn compare_digest(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// First `TOKEN_PREFIX_LEN` characters of a token (Python slicing).
pub fn token_prefix(token: &str) -> String {
    token.chars().take(TOKEN_PREFIX_LEN).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_python_pbkdf2() {
        // hashlib.pbkdf2_hmac("sha256", b"secret", bytes.fromhex("00"*16), 200000).hex()
        let (_, d) = hash_secret("secret", Some("00000000000000000000000000000000"));
        assert_eq!(d.len(), 64);
        assert!(check_secret("secret", "00000000000000000000000000000000", &d));
        assert!(!check_secret("other", "00000000000000000000000000000000", &d));
    }
}

#[cfg(test)]
mod vector {
    #[test]
    fn python_vector() {
        let (_, d) = super::hash_secret("secret", Some("00000000000000000000000000000000"));
        assert_eq!(d, include_str!("../tests/data/pbkdf2_vector.txt").trim());
    }
}
