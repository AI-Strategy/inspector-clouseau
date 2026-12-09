//! Ed25519 Receipt & Merkle Tree Head Signing (`signed-receipts` feature).
//!
//! Uses `ed25519-dalek` with `verify_strict` to prevent signature malleability and small-subgroup
//! torsion attacks, and zeroizes private signing key material on drop.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::{ClouseauError, canonical::CanonicalFeed};

const RECEIPT_SIG_DOMAIN: &[u8] = b"INSPECTOR_CLOUSEAU_RECEIPT_SIG_V1";
const MERKLE_STH_SIG_DOMAIN: &[u8] = b"INSPECTOR_CLOUSEAU_MERKLE_STH_SIG_V1";
const ENVELOPE_SIG_DOMAIN: &[u8] = b"INSPECTOR_CLOUSEAU_ENVELOPE_SIG_V1";

fn envelope_signing_message(envelope_hash_sha256: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.feed_domain(ENVELOPE_SIG_DOMAIN);
    hasher.feed_bytes(envelope_hash_sha256);
    hasher.finalize().into()
}

fn receipt_signing_message(sha256_hex: &str, blake3_hex: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.feed_domain(RECEIPT_SIG_DOMAIN);
    hasher.feed_str(sha256_hex);
    hasher.feed_str(blake3_hex);
    hasher.finalize().into()
}

fn merkle_sth_signing_message(
    tree_size: u64,
    root_hash_sha256: &[u8; 32],
    timestamp_rfc3339: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.feed_domain(MERKLE_STH_SIG_DOMAIN);
    hasher.feed_u64(tree_size);
    hasher.feed_bytes(root_hash_sha256);
    hasher.feed_str(timestamp_rfc3339);
    hasher.finalize().into()
}

/// Private Ed25519 signing key for sealing WORM receipts and RFC 9162 Merkle Tree Heads.
///
/// Underlying `SigningKey` is zeroized on drop via `ed25519-dalek`'s `zeroize` feature.
pub struct ReceiptSigningKey {
    inner: SigningKey,
}

impl ReceiptSigningKey {
    /// Constructs a signing key from a 32-byte seed, rejecting all-identical/all-zero seeds.
    pub fn from_bytes(seed: [u8; 32]) -> Result<Self, ClouseauError> {
        if seed.iter().all(|&b| b == seed[0]) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        Ok(Self {
            inner: SigningKey::from_bytes(&seed),
        })
    }

    /// Returns the corresponding public [`ReceiptVerifyingKey`].
    #[must_use]
    pub fn verifying_key(&self) -> ReceiptVerifyingKey {
        ReceiptVerifyingKey {
            inner: self.inner.verifying_key(),
        }
    }

    /// Signs a receipt's dual `(sha256_hex, blake3_hex)` digests and returns lowercase hex.
    #[must_use]
    pub fn sign_receipt_digests(&self, sha256_hex: &str, blake3_hex: &str) -> String {
        let msg = receipt_signing_message(sha256_hex, blake3_hex);
        let sig: Signature = self.inner.sign(&msg);
        hex::encode(sig.to_bytes())
    }

    /// Signs an RFC 9162 Merkle Tree Head and returns lowercase hex.
    #[must_use]
    pub fn sign_merkle_tree_head(
        &self,
        tree_size: u64,
        root_hash_sha256: &[u8; 32],
        timestamp_rfc3339: &str,
    ) -> String {
        let msg = merkle_sth_signing_message(tree_size, root_hash_sha256, timestamp_rfc3339);
        let sig: Signature = self.inner.sign(&msg);
        hex::encode(sig.to_bytes())
    }

    /// Signs a sealed envelope's SHA-256 digest and returns lowercase hex.
    #[must_use]
    pub fn sign_envelope_digest(&self, envelope_hash_sha256: &[u8; 32]) -> String {
        let msg = envelope_signing_message(envelope_hash_sha256);
        let sig: Signature = self.inner.sign(&msg);
        hex::encode(sig.to_bytes())
    }
}

/// Public Ed25519 verifying key for offline verification of receipts and Merkle checkpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptVerifyingKey {
    inner: VerifyingKey,
}

impl ReceiptVerifyingKey {
    /// Parses a 32-byte Ed25519 public key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, ClouseauError> {
        let inner = VerifyingKey::from_bytes(bytes)
            .map_err(|e| ClouseauError::InvalidSignature(format!("invalid Ed25519 key: {e}")))?;
        Ok(Self { inner })
    }

    /// Parses a 64-char hex-encoded Ed25519 public key.
    pub fn from_hex(hex_str: &str) -> Result<Self, ClouseauError> {
        let raw = hex::decode(hex_str.trim())
            .map_err(|e| ClouseauError::InvalidSignature(format!("invalid key hex: {e}")))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| ClouseauError::InvalidSignature("Ed25519 key must be 32 bytes".into()))?;
        Self::from_bytes(&arr)
    }

    /// Encodes the public key as lowercase hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.inner.to_bytes())
    }

    /// Strictly verifies an Ed25519 signature over `(sha256_hex, blake3_hex)`.
    pub fn verify_receipt_digests(
        &self,
        sha256_hex: &str,
        blake3_hex: &str,
        signature_hex: &str,
    ) -> Result<bool, ClouseauError> {
        let sig = decode_signature_hex(signature_hex)?;
        let msg = receipt_signing_message(sha256_hex, blake3_hex);
        Ok(self.inner.verify_strict(&msg, &sig).is_ok())
    }

    /// Strictly verifies an Ed25519 signature over an RFC 9162 Merkle Tree Head.
    pub fn verify_merkle_tree_head(
        &self,
        tree_size: u64,
        root_hash_sha256: &[u8; 32],
        timestamp_rfc3339: &str,
        signature_hex: &str,
    ) -> Result<bool, ClouseauError> {
        let sig = decode_signature_hex(signature_hex)?;
        let msg = merkle_sth_signing_message(tree_size, root_hash_sha256, timestamp_rfc3339);
        Ok(self.inner.verify_strict(&msg, &sig).is_ok())
    }

    /// Strictly verifies an Ed25519 signature over a sealed envelope's SHA-256 digest.
    pub fn verify_envelope_digest(
        &self,
        envelope_hash_sha256: &[u8; 32],
        signature_hex: &str,
    ) -> Result<bool, ClouseauError> {
        let sig = decode_signature_hex(signature_hex)?;
        let msg = envelope_signing_message(envelope_hash_sha256);
        Ok(self.inner.verify_strict(&msg, &sig).is_ok())
    }
}

fn decode_signature_hex(sig_hex: &str) -> Result<Signature, ClouseauError> {
    let raw = hex::decode(sig_hex.trim())
        .map_err(|e| ClouseauError::InvalidSignature(format!("invalid signature hex: {e}")))?;
    let arr: [u8; 64] = raw.try_into().map_err(|_| {
        ClouseauError::InvalidSignature("Ed25519 signature must be 64 bytes".into())
    })?;
    Ok(Signature::from_bytes(&arr))
}
