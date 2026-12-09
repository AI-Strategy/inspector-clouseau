//! Length-prefixed canonical hash/MAC preimage encoding and constant-time digest comparison.
//!
//! Eliminates `|` delimiter and un-delimited concatenation collisions across all SHA-256,
//! BLAKE3, and HMAC-SHA256 computations in `inspector-clouseau`.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Trait for feeding domain-separated, length-prefixed canonical fields into a cryptographic
/// hasher or MAC without intermediate heap allocations.
pub trait CanonicalFeed {
    /// Feeds raw fixed-width bytes directly into the underlying state.
    fn feed_raw(&mut self, bytes: &[u8]);

    /// Feeds a length-prefixed domain separation tag.
    fn feed_domain(&mut self, domain: &[u8]) {
        self.feed_bytes(domain);
    }

    /// Feeds a `u64` little-endian length prefix followed by the raw bytes.
    fn feed_bytes(&mut self, bytes: &[u8]) {
        self.feed_raw(&(bytes.len() as u64).to_le_bytes());
        self.feed_raw(bytes);
    }

    /// Feeds a `u64` little-endian length prefix followed by UTF-8 string bytes.
    fn feed_str(&mut self, text: &str) {
        self.feed_bytes(text.as_bytes());
    }

    /// Feeds a fixed-width `u64` in little-endian byte order.
    fn feed_u64(&mut self, value: u64) {
        self.feed_raw(&value.to_le_bytes());
    }

    /// Feeds a fixed-width `u16` in little-endian byte order.
    fn feed_u16(&mut self, value: u16) {
        self.feed_raw(&value.to_le_bytes());
    }

    /// Feeds a fixed-width `i128` in little-endian byte order.
    fn feed_i128(&mut self, value: i128) {
        self.feed_raw(&value.to_le_bytes());
    }

    /// Feeds a 1-byte canonical boolean (`0` or `1`).
    fn feed_bool(&mut self, value: bool) {
        self.feed_raw(&[u8::from(value)]);
    }

    /// Feeds a tagged optional string (`0` for `None`, `1 || len || bytes` for `Some`).
    fn feed_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(s) => {
                self.feed_raw(&[1u8]);
                self.feed_str(s);
            }
            None => {
                self.feed_raw(&[0u8]);
            }
        }
    }
}

impl CanonicalFeed for Sha256 {
    fn feed_raw(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

impl CanonicalFeed for blake3::Hasher {
    fn feed_raw(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

impl CanonicalFeed for Hmac<Sha256> {
    fn feed_raw(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

/// Lockstep dual SHA-256 + BLAKE3 streaming hasher for zero-allocation receipt hashing.
pub struct DualHasher {
    sha256: Sha256,
    blake3: blake3::Hasher,
}

impl Default for DualHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl DualHasher {
    #[must_use]
    pub fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            blake3: blake3::Hasher::new(),
        }
    }

    #[must_use]
    pub fn finalize_hex(self) -> (String, String) {
        let sha_hex = hex::encode(self.sha256.finalize());
        let b3_hex = self.blake3.finalize().to_hex().to_string();
        (sha_hex, b3_hex)
    }
}

impl CanonicalFeed for DualHasher {
    fn feed_raw(&mut self, bytes: &[u8]) {
        self.sha256.update(bytes);
        self.blake3.update(bytes);
    }
}

/// Constant-time comparison of two ASCII/hex digest strings (case-insensitive for ASCII letters).
#[must_use]
pub fn ct_eq_digest_ignore_ascii_case(lhs: &str, rhs: &str) -> bool {
    let a = lhs.as_bytes();
    let b = rhs.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    if a.len() <= 128 {
        let mut a_buf = [0u8; 128];
        let mut b_buf = [0u8; 128];
        for (dst, &src) in a_buf.iter_mut().zip(a.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        for (dst, &src) in b_buf.iter_mut().zip(b.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        a_buf[..a.len()].ct_eq(&b_buf[..b.len()]).into()
    } else {
        let a_low: Vec<u8> = a.iter().map(u8::to_ascii_lowercase).collect();
        let b_low: Vec<u8> = b.iter().map(u8::to_ascii_lowercase).collect();
        a_low.as_slice().ct_eq(b_low.as_slice()).into()
    }
}
