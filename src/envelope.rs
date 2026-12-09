//! Write-Only Asymmetric Sealed Forensic Envelopes & Constant-Shape Framing (`sealed-reporting`).
//!
//! Provides post-compromise and transit-interception confidentiality for `SECURITY_ADMIN_ONLY`
//! forensic payloads using ephemeral-static X25519 + HKDF-SHA256 + ChaCha20-Poly1305 AEAD:
//! - **Write-only confidentiality**: `InspectorClouseauEngine` / [`EnvelopeSealer`] holds ONLY
//!   [`SecurityAdminPublicKey`]. Even full host compromise or RAM scraping cannot decrypt past or
//!   in-flight envelopes; [`SecurityAdminUnsealKey`] lives exclusively offline or in an HSM.
//! - **Traffic-analysis resistance**: Every envelope is padded with CSPRNG bytes to an exact
//!   fixed [`SealedFrameSize`] (`4096` B or `8192` B), making `ChaffHeartbeat`, `NothingToSeeHere`,
//!   and `BrassWhistleAndon` frames bit-length identical on the wire.
//! - **Priority-preserving truncation**: Before fitting into a fixed frame, discrepancies are
//!   sorted `S0 > S1 > S2` and `truncated_discrepancy_count` is recorded so low-severity noise can
//!   never evict an `S0` canary breach.
//! - **Anti-suppression & anti-forged-chaff**: Every envelope header carries monotonic
//!   `envelope_seq_no`, `prev_envelope_hash_sha256`, and mandatory sender authentication
//!   (`Ed25519` when `signed-receipts` is enabled or a zero-dep `HMAC-SHA256` `witness_auth_mac`),
//!   allowing an external [`EnvelopeChainVerifier`] (`clouseau-witness`) to verify liveness and
//!   continuity without any decryption key.

use std::fmt;

use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit as AeadKeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as MacKeyInit, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{
    ClouseauError, TriggerScrubAndDateShiftCanaryReceipt,
    canonical::{CanonicalFeed, ct_eq_digest_ignore_ascii_case},
    reporting::{
        ForensicCasePayload, WitnessLivenessContract, WitnessVerdict, priority_sort_discrepancies,
    },
};

#[cfg(feature = "signed-receipts")]
use crate::signing::{ReceiptSigningKey, ReceiptVerifyingKey};

type HmacSha256 = Hmac<Sha256>;

/// Envelope wire format version.
pub const SEALED_ENVELOPE_VERSION: u8 = 1;

/// Poly1305 authentication tag size in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Fixed binary header size (excluding variable-scheme auth tag) for wire-length accounting:
/// `version(1) + recipient_key_id(8) + seq(8) + emitted_ms(8) + eph_pk(32) + prev_hash(32) + frame_size(4) = 93`.
pub const SEALED_HEADER_FIXED_WIRE_LEN: usize = 93;

const ADMIN_PK_ID_DOMAIN: &[u8] = b"INSPECTOR_CLOUSEAU_ADMIN_PK_ID_V1";
const SEALED_ENVELOPE_HKDF_SALT: &[u8] = b"INSPECTOR_CLOUSEAU_SEALED_ENVELOPE_V1";
const SEALED_ENVELOPE_AAD_DOMAIN: &[u8] = b"INSPECTOR_CLOUSEAU_SEALED_AAD_V1";
const SEALED_ENVELOPE_HASH_DOMAIN: &[u8] = b"INSPECTOR_CLOUSEAU_ENVELOPE_HASH_V1";
const WITNESS_AUTH_KEY_DOMAIN: &[u8] = b"INSPECTOR_CLOUSEAU_WITNESS_AUTH_KEY_V1";
const WITNESS_AUTH_MAC_DOMAIN: &[u8] = b"INSPECTOR_CLOUSEAU_WITNESS_AUTH_MAC_V1";

/// Known Curve25519 low-order points (masked to 255 bits) that must be rejected as recipient keys.
const CURVE25519_LOW_ORDER_POINTS: [[u8; 32]; 7] = [
    [0x00; 32],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

fn is_low_order_x25519_point(bytes: &[u8; 32]) -> bool {
    let mut masked = *bytes;
    masked[31] &= 0x7f;
    CURVE25519_LOW_ORDER_POINTS
        .iter()
        .any(|p| bool::from(masked.ct_eq(p)))
}

fn derive_admin_key_id(admin_pk_bytes: &[u8; 32]) -> [u8; 8] {
    let mut hasher = blake3::Hasher::new();
    hasher.feed_domain(ADMIN_PK_ID_DOMAIN);
    hasher.feed_bytes(admin_pk_bytes);
    let digest = hasher.finalize();
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&digest.as_bytes()[..8]);
    key_id
}

/// Write-only X25519 public key belonging to the offline human `SecurityAdmin`.
///
/// `InspectorClouseauEngine` and [`EnvelopeSealer`] only ever hold this public key, ensuring
/// compromised hosts cannot decrypt past or in-flight forensic reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAdminPublicKey {
    key_id: [u8; 8],
    bytes: [u8; 32],
}

impl SecurityAdminPublicKey {
    /// Parses and validates a 32-byte X25519 recipient public key, rejecting all-identical and
    /// Curve25519 small-order points, and deterministically deriving `key_id`.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, ClouseauError> {
        if bytes.iter().all(|&b| b == bytes[0]) || is_low_order_x25519_point(&bytes) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        let key_id = derive_admin_key_id(&bytes);
        Ok(Self { key_id, bytes })
    }

    /// Parses a 64-character hex-encoded X25519 public key.
    pub fn from_hex(hex_str: &str) -> Result<Self, ClouseauError> {
        let raw = hex::decode(hex_str.trim()).map_err(|e| {
            ClouseauError::InvalidInput(format!("invalid recipient pubkey hex: {e}"))
        })?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| {
            ClouseauError::InvalidInput("X25519 recipient public key must be 32 bytes".to_string())
        })?;
        Self::from_bytes(arr)
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.bytes)
    }

    #[must_use]
    pub const fn key_id(&self) -> [u8; 8] {
        self.key_id
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// Offline `SecurityAdmin` X25519 private decryption key (zeroized on drop, never serialized).
pub struct SecurityAdminUnsealKey(Zeroizing<[u8; 32]>);

impl fmt::Debug for SecurityAdminUnsealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecurityAdminUnsealKey([REDACTED])")
    }
}

impl SecurityAdminUnsealKey {
    /// Generates a fresh random X25519 private unseal key using OS CSPRNG.
    pub fn generate() -> Result<Self, ClouseauError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(raw.as_mut());
        Self::from_bytes(*raw)
    }

    /// Constructs an unseal key from 32 raw bytes, rejecting all-zero/all-identical material.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, ClouseauError> {
        if bytes.iter().all(|&b| b == bytes[0]) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// Parses a 64-character hex-encoded X25519 private key.
    pub fn from_hex(hex_str: &str) -> Result<Self, ClouseauError> {
        let raw =
            Zeroizing::new(hex::decode(hex_str.trim()).map_err(|e| {
                ClouseauError::InvalidInput(format!("invalid unseal key hex: {e}"))
            })?);
        let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
            ClouseauError::InvalidInput("X25519 unseal key must be 32 bytes".to_string())
        })?;
        Self::from_bytes(arr)
    }

    /// Derives the corresponding [`SecurityAdminPublicKey`].
    pub fn public_key(&self) -> Result<SecurityAdminPublicKey, ClouseauError> {
        let secret = StaticSecret::from(*self.0);
        let pk = PublicKey::from(&secret);
        SecurityAdminPublicKey::from_bytes(pk.to_bytes())
    }
}

/// Symmetric key shared strictly between Clouseau and `clouseau-witness` for authenticating
/// envelope headers when `signed-receipts` (Ed25519) is not active. Grants zero decryption power.
#[derive(Clone)]
pub struct WitnessAuthKey(Zeroizing<[u8; 32]>);

impl fmt::Debug for WitnessAuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WitnessAuthKey([REDACTED])")
    }
}

impl WitnessAuthKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, ClouseauError> {
        if bytes.iter().all(|&b| b == bytes[0]) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn from_master_secret(raw_secret: &[u8]) -> Result<Self, ClouseauError> {
        if raw_secret.len() < 16 || raw_secret.iter().all(|&b| b == raw_secret[0]) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        let mut hasher = Sha256::new();
        hasher.feed_domain(WITNESS_AUTH_KEY_DOMAIN);
        hasher.feed_bytes(raw_secret);
        let derived: Zeroizing<[u8; 32]> = Zeroizing::new(hasher.finalize().into());
        Self::from_bytes(*derived)
    }

    #[must_use]
    pub fn authenticate_digest(&self, envelope_hash_sha256: &[u8; 32]) -> String {
        match HmacSha256::new_from_slice(self.0.as_ref()) {
            Ok(mut mac) => {
                mac.feed_domain(WITNESS_AUTH_MAC_DOMAIN);
                mac.feed_bytes(envelope_hash_sha256);
                hex::encode(mac.finalize().into_bytes())
            }
            Err(_) => String::new(),
        }
    }

    #[must_use]
    pub fn verify_digest(&self, envelope_hash_sha256: &[u8; 32], tag_hex: &str) -> bool {
        let expected = self.authenticate_digest(envelope_hash_sha256);
        !expected.is_empty() && ct_eq_digest_ignore_ascii_case(&expected, tag_hex.trim())
    }
}

/// Mandatory sender authentication scheme preventing forged-chaff substitution against
/// `clouseau-witness`.
pub enum EnvelopeAuthScheme {
    /// Zero-dependency HMAC-SHA256 witness authentication tag.
    WitnessHmacSha256(WitnessAuthKey),
    /// Asymmetric Ed25519 signature verifiable publicly by `clouseau-witness`.
    #[cfg(feature = "signed-receipts")]
    Ed25519(ReceiptSigningKey),
}

impl EnvelopeAuthScheme {
    fn scheme_name(&self) -> &'static str {
        match self {
            Self::WitnessHmacSha256(_) => "hmac-sha256",
            #[cfg(feature = "signed-receipts")]
            Self::Ed25519(_) => "ed25519",
        }
    }

    fn authenticate(&self, envelope_hash_sha256: &[u8; 32]) -> String {
        match self {
            Self::WitnessHmacSha256(key) => key.authenticate_digest(envelope_hash_sha256),
            #[cfg(feature = "signed-receipts")]
            Self::Ed25519(signing_key) => signing_key.sign_envelope_digest(envelope_hash_sha256),
        }
    }
}

/// Verification key held by an external `clouseau-witness` (never holds any decryption key).
pub enum WitnessVerifyKey {
    WitnessHmacSha256(WitnessAuthKey),
    #[cfg(feature = "signed-receipts")]
    Ed25519(ReceiptVerifyingKey),
}

impl WitnessVerifyKey {
    fn expected_scheme_name(&self) -> &'static str {
        match self {
            Self::WitnessHmacSha256(_) => "hmac-sha256",
            #[cfg(feature = "signed-receipts")]
            Self::Ed25519(_) => "ed25519",
        }
    }

    fn verify(&self, envelope_hash_sha256: &[u8; 32], auth_scheme: &str, tag_hex: &str) -> bool {
        if auth_scheme != self.expected_scheme_name() {
            return false;
        }
        match self {
            Self::WitnessHmacSha256(key) => key.verify_digest(envelope_hash_sha256, tag_hex),
            #[cfg(feature = "signed-receipts")]
            Self::Ed25519(vk) => vk
                .verify_envelope_digest(envelope_hash_sha256, tag_hex)
                .unwrap_or(false),
        }
    }
}

/// Fixed plaintext body size for traffic-analysis-resistant constant-shape framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SealedFrameSize {
    #[default]
    Bytes4096,
    Bytes8192,
}

impl SealedFrameSize {
    #[must_use]
    pub const fn body_len(self) -> usize {
        match self {
            Self::Bytes4096 => 4096,
            Self::Bytes8192 => 8192,
        }
    }

    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        self.body_len() + AEAD_TAG_LEN
    }
}

/// Plaintext forensic or chaff payload sealed inside a [`SealedForensicEnvelope`].
///
/// Uses externally tagged serde encoding (not internally tagged) so `i128` fields inside
/// `ClouseauDiscrepancy::NumericFactMismatch` deserialize directly without `serde::Content`
/// buffering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealedPayloadKind {
    ForensicCase(Box<ForensicCasePayload>),
    TriggerScrub(Box<TriggerScrubAndDateShiftCanaryReceipt>),
    ChaffHeartbeat { nonce: [u8; 16] },
}

/// Authenticated cleartext header accompanying every [`SealedForensicEnvelope`].
///
/// Bound as ChaCha20-Poly1305 AAD and covered by `envelope_hash_sha256` + mandatory
/// `witness_auth_tag_hex` so an interceptor cannot alter sequence numbers, swap recipients,
/// replay frames, or substitute forged chaff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEnvelopeHeader {
    pub version: u8,
    pub recipient_key_id: [u8; 8],
    pub envelope_seq_no: u64,
    pub emitted_at_epoch_ms: u64,
    pub ephemeral_pk: [u8; 32],
    pub prev_envelope_hash_sha256: [u8; 32],
    pub frame_size_bytes: u32,
    pub auth_scheme: String,
    pub witness_auth_tag_hex: String,
}

/// Constant-shape, write-only encrypted forensic envelope emitted by [`EnvelopeSealer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedForensicEnvelope {
    pub header: SealedEnvelopeHeader,
    pub ciphertext_and_tag: Vec<u8>,
    pub envelope_hash_sha256: [u8; 32],
}

impl SealedForensicEnvelope {
    /// Exact constant wire byte length for traffic-analysis verification.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        let auth_tag_bytes = self.header.witness_auth_tag_hex.len() / 2;
        SEALED_HEADER_FIXED_WIRE_LEN + self.ciphertext_and_tag.len() + auth_tag_bytes
    }
}

fn build_header_aad(
    version: u8,
    recipient_key_id: &[u8; 8],
    envelope_seq_no: u64,
    emitted_at_epoch_ms: u64,
    ephemeral_pk: &[u8; 32],
    prev_envelope_hash_sha256: &[u8; 32],
    frame_size_bytes: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SEALED_ENVELOPE_AAD_DOMAIN.len() + 128);
    aad.extend_from_slice(&(SEALED_ENVELOPE_AAD_DOMAIN.len() as u64).to_le_bytes());
    aad.extend_from_slice(SEALED_ENVELOPE_AAD_DOMAIN);
    aad.push(version);
    aad.extend_from_slice(recipient_key_id);
    aad.extend_from_slice(&envelope_seq_no.to_le_bytes());
    aad.extend_from_slice(&emitted_at_epoch_ms.to_le_bytes());
    aad.extend_from_slice(ephemeral_pk);
    aad.extend_from_slice(prev_envelope_hash_sha256);
    aad.extend_from_slice(&frame_size_bytes.to_le_bytes());
    aad
}

fn compute_envelope_hash(aad: &[u8], ciphertext_and_tag: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.feed_domain(SEALED_ENVELOPE_HASH_DOMAIN);
    hasher.feed_bytes(aad);
    hasher.feed_bytes(ciphertext_and_tag);
    hasher.finalize().into()
}

type AeadKeyAndNonce = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>);

fn derive_aead_key_and_nonce(
    shared_secret: &[u8; 32],
    recipient_key_id: &[u8; 8],
    ephemeral_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
    envelope_seq_no: u64,
    version: u8,
) -> Result<AeadKeyAndNonce, ClouseauError> {
    let hk = Hkdf::<Sha256>::new(Some(SEALED_ENVELOPE_HKDF_SALT), shared_secret);
    let mut info = Vec::with_capacity(8 + 32 + 32 + 8 + 1);
    info.extend_from_slice(recipient_key_id);
    info.extend_from_slice(ephemeral_pk);
    info.extend_from_slice(recipient_pk);
    info.extend_from_slice(&envelope_seq_no.to_le_bytes());
    info.push(version);

    let mut okm = Zeroizing::new([0u8; 44]);
    hk.expand(&info, okm.as_mut())
        .map_err(|_| ClouseauError::InvalidInput("HKDF-SHA256 expansion failed".to_string()))?;

    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = Zeroizing::new([0u8; 12]);
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..44]);
    Ok((key, nonce))
}

fn serialize_with_priority_truncation(
    payload: &SealedPayloadKind,
    max_payload_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, ClouseauError> {
    match payload {
        SealedPayloadKind::ForensicCase(forensic) => {
            let mut bounded = (**forensic).clone();
            priority_sort_discrepancies(&mut bounded.receipt.discrepancies);

            loop {
                let encoded =
                    serde_json::to_vec(&SealedPayloadKind::ForensicCase(Box::new(bounded.clone())))
                        .map_err(|e| {
                            ClouseauError::InvalidInput(format!("failed to serialize payload: {e}"))
                        })?;
                if encoded.len() <= max_payload_bytes {
                    return Ok(Zeroizing::new(encoded));
                }
                // First drop the optional self-healing plan (SecurityAdmin can reconstruct it from receipt).
                if bounded.self_healing_plan.is_some() {
                    bounded.self_healing_plan = None;
                    continue;
                }
                // Next drop lowest-priority discrepancies from the tail (S2 before S1 before S0).
                if bounded.receipt.discrepancies.len() > 1 {
                    bounded.receipt.discrepancies.pop();
                    bounded.truncated_discrepancy_count =
                        bounded.truncated_discrepancy_count.saturating_add(1);
                    continue;
                }
                return Err(ClouseauError::InvalidInput(format!(
                    "forensic payload ({} bytes) exceeds fixed frame budget ({max_payload_bytes} bytes) even after truncation",
                    encoded.len()
                )));
            }
        }
        other => {
            let encoded = serde_json::to_vec(other).map_err(|e| {
                ClouseauError::InvalidInput(format!("failed to serialize payload: {e}"))
            })?;
            if encoded.len() > max_payload_bytes {
                return Err(ClouseauError::InvalidInput(format!(
                    "sealed payload ({} bytes) exceeds fixed frame budget ({max_payload_bytes} bytes)",
                    encoded.len()
                )));
            }
            Ok(Zeroizing::new(encoded))
        }
    }
}

/// Stateful, write-only envelope sealer held by Inspector Clouseau.
///
/// Never possesses [`SecurityAdminUnsealKey`]; chains `envelope_seq_no` and
/// `prev_envelope_hash_sha256` monotonically across every emitted frame.
pub struct EnvelopeSealer {
    recipient_pk: SecurityAdminPublicKey,
    frame_size: SealedFrameSize,
    auth_scheme: EnvelopeAuthScheme,
    envelope_seq_no: u64,
    prev_envelope_hash_sha256: [u8; 32],
}

impl EnvelopeSealer {
    #[must_use]
    pub fn new(
        recipient_pk: SecurityAdminPublicKey,
        frame_size: SealedFrameSize,
        auth_scheme: EnvelopeAuthScheme,
    ) -> Self {
        Self {
            recipient_pk,
            frame_size,
            auth_scheme,
            envelope_seq_no: 0,
            prev_envelope_hash_sha256: [0u8; 32],
        }
    }

    #[must_use]
    pub const fn frame_size(&self) -> SealedFrameSize {
        self.frame_size
    }

    #[must_use]
    pub const fn recipient_public_key(&self) -> SecurityAdminPublicKey {
        self.recipient_pk
    }

    #[must_use]
    pub const fn last_sequence_no(&self) -> u64 {
        self.envelope_seq_no
    }

    /// Generates a fresh random chaff heartbeat payload.
    #[must_use]
    pub fn generate_chaff_payload() -> SealedPayloadKind {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        SealedPayloadKind::ChaffHeartbeat { nonce }
    }

    /// Seals `payload` into a fixed-size, authenticated, hash-chained [`SealedForensicEnvelope`].
    pub fn seal(
        &mut self,
        payload: &SealedPayloadKind,
        emitted_at_epoch_ms: u64,
    ) -> Result<SealedForensicEnvelope, ClouseauError> {
        let next_seq = self.envelope_seq_no.checked_add(1).ok_or_else(|| {
            ClouseauError::InvalidInput("envelope_seq_no overflowed u64::MAX".to_string())
        })?;

        let body_len = self.frame_size.body_len();
        let max_payload_bytes = body_len.saturating_sub(4);
        let serialized = serialize_with_priority_truncation(payload, max_payload_bytes)?;

        let mut frame_buf = Zeroizing::new(vec![0u8; body_len]);
        let payload_len_u32 = u32::try_from(serialized.len()).map_err(|_| {
            ClouseauError::InvalidInput("payload length exceeds u32::MAX".to_string())
        })?;
        frame_buf[..4].copy_from_slice(&payload_len_u32.to_be_bytes());
        frame_buf[4..4 + serialized.len()].copy_from_slice(&serialized);
        OsRng.fill_bytes(&mut frame_buf[4 + serialized.len()..]);

        let eph_sk = EphemeralSecret::random_from_rng(OsRng);
        let eph_pk = PublicKey::from(&eph_sk);
        let admin_pk = PublicKey::from(*self.recipient_pk.as_bytes());
        let shared = eph_sk.diffie_hellman(&admin_pk);
        if !shared.was_contributory() {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }

        let eph_pk_bytes = eph_pk.to_bytes();
        let (aead_key, aead_nonce) = derive_aead_key_and_nonce(
            shared.as_bytes(),
            &self.recipient_pk.key_id(),
            &eph_pk_bytes,
            self.recipient_pk.as_bytes(),
            next_seq,
            SEALED_ENVELOPE_VERSION,
        )?;

        let frame_size_bytes = u32::try_from(body_len).map_err(|_| {
            ClouseauError::InvalidInput("frame_size_bytes exceeds u32::MAX".to_string())
        })?;
        let aad = build_header_aad(
            SEALED_ENVELOPE_VERSION,
            &self.recipient_pk.key_id(),
            next_seq,
            emitted_at_epoch_ms,
            &eph_pk_bytes,
            &self.prev_envelope_hash_sha256,
            frame_size_bytes,
        );

        let cipher = ChaCha20Poly1305::new(aead_key.as_ref().into());
        let nonce = Nonce::from_slice(aead_nonce.as_ref());
        let ciphertext_and_tag = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: frame_buf.as_slice(),
                    aad: aad.as_slice(),
                },
            )
            .map_err(|_| ClouseauError::InvalidInput("AEAD encryption failed".to_string()))?;

        let envelope_hash_sha256 = compute_envelope_hash(&aad, &ciphertext_and_tag);
        let witness_auth_tag_hex = self.auth_scheme.authenticate(&envelope_hash_sha256);

        let header = SealedEnvelopeHeader {
            version: SEALED_ENVELOPE_VERSION,
            recipient_key_id: self.recipient_pk.key_id(),
            envelope_seq_no: next_seq,
            emitted_at_epoch_ms,
            ephemeral_pk: eph_pk_bytes,
            prev_envelope_hash_sha256: self.prev_envelope_hash_sha256,
            frame_size_bytes,
            auth_scheme: self.auth_scheme.scheme_name().to_string(),
            witness_auth_tag_hex,
        };

        self.envelope_seq_no = next_seq;
        self.prev_envelope_hash_sha256 = envelope_hash_sha256;

        Ok(SealedForensicEnvelope {
            header,
            ciphertext_and_tag,
            envelope_hash_sha256,
        })
    }
}

/// Offline `SecurityAdmin` unsealer holding [`SecurityAdminUnsealKey`].
pub struct EnvelopeUnsealer {
    unseal_key: SecurityAdminUnsealKey,
    public_key: SecurityAdminPublicKey,
}

impl EnvelopeUnsealer {
    pub fn new(unseal_key: SecurityAdminUnsealKey) -> Result<Self, ClouseauError> {
        let public_key = unseal_key.public_key()?;
        Ok(Self {
            unseal_key,
            public_key,
        })
    }

    #[must_use]
    pub const fn public_key(&self) -> SecurityAdminPublicKey {
        self.public_key
    }

    /// Verifies AAD, envelope digest, and AEAD tag, then decrypts and unpads `envelope`.
    pub fn unseal(
        &self,
        envelope: &SealedForensicEnvelope,
    ) -> Result<SealedPayloadKind, ClouseauError> {
        let h = &envelope.header;
        if h.version != SEALED_ENVELOPE_VERSION {
            return Err(ClouseauError::InvalidInput(format!(
                "unsupported sealed envelope version {}",
                h.version
            )));
        }
        if !bool::from(h.recipient_key_id.ct_eq(&self.public_key.key_id())) {
            return Err(ClouseauError::InvalidSignature(
                "recipient_key_id does not match this unseal key".to_string(),
            ));
        }

        let expected_ct_len = (h.frame_size_bytes as usize).saturating_add(AEAD_TAG_LEN);
        if envelope.ciphertext_and_tag.len() != expected_ct_len {
            return Err(ClouseauError::InvalidSignature(
                "ciphertext length does not match declared frame_size_bytes".to_string(),
            ));
        }

        let aad = build_header_aad(
            h.version,
            &h.recipient_key_id,
            h.envelope_seq_no,
            h.emitted_at_epoch_ms,
            &h.ephemeral_pk,
            &h.prev_envelope_hash_sha256,
            h.frame_size_bytes,
        );
        let expected_hash = compute_envelope_hash(&aad, &envelope.ciphertext_and_tag);
        if !bool::from(expected_hash.ct_eq(&envelope.envelope_hash_sha256)) {
            return Err(ClouseauError::InvalidSignature(
                "envelope_hash_sha256 mismatch".to_string(),
            ));
        }

        if is_low_order_x25519_point(&h.ephemeral_pk) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        let secret = StaticSecret::from(*self.unseal_key.0);
        let eph_pk = PublicKey::from(h.ephemeral_pk);
        let shared = secret.diffie_hellman(&eph_pk);
        if !shared.was_contributory() {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }

        let (aead_key, aead_nonce) = derive_aead_key_and_nonce(
            shared.as_bytes(),
            &self.public_key.key_id(),
            &h.ephemeral_pk,
            self.public_key.as_bytes(),
            h.envelope_seq_no,
            h.version,
        )?;

        let cipher = ChaCha20Poly1305::new(aead_key.as_ref().into());
        let nonce = Nonce::from_slice(aead_nonce.as_ref());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: envelope.ciphertext_and_tag.as_slice(),
                        aad: aad.as_slice(),
                    },
                )
                .map_err(|_| {
                    ClouseauError::InvalidSignature(
                        "sealed envelope AEAD authentication failed".to_string(),
                    )
                })?,
        );

        if plaintext.len() < 4 {
            return Err(ClouseauError::InvalidInput(
                "unsealed frame shorter than 4-byte length prefix".to_string(),
            ));
        }
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&plaintext[..4]);
        let payload_len = u32::from_be_bytes(len_bytes) as usize;
        if 4_usize.saturating_add(payload_len) > plaintext.len() {
            return Err(ClouseauError::InvalidInput(
                "unsealed payload length prefix exceeds frame size".to_string(),
            ));
        }

        serde_json::from_slice(&plaintext[4..4 + payload_len]).map_err(|e| {
            ClouseauError::InvalidInput(format!("failed to deserialize unsealed payload: {e}"))
        })
    }
}

/// External `clouseau-witness` verifier enforcing sequence continuity, hash chaining,
/// fixed frame size, mandatory sender authentication, and dead-man's-switch liveness
/// **without** holding any decryption key.
pub struct EnvelopeChainVerifier {
    expected_frame_size: SealedFrameSize,
    contract: WitnessLivenessContract,
    verify_key: WitnessVerifyKey,
    expected_seq_no: u64,
    expected_prev_hash: [u8; 32],
    last_arrival_epoch_ms: Option<u64>,
}

impl EnvelopeChainVerifier {
    #[must_use]
    pub fn new(
        expected_frame_size: SealedFrameSize,
        contract: WitnessLivenessContract,
        verify_key: WitnessVerifyKey,
    ) -> Self {
        Self {
            expected_frame_size,
            contract,
            verify_key,
            expected_seq_no: 1,
            expected_prev_hash: [0u8; 32],
            last_arrival_epoch_ms: None,
        }
    }

    /// Checks dead-man's-switch liveness when polling between arrivals.
    #[must_use]
    pub fn check_liveness(&self, now_epoch_ms: u64) -> WitnessVerdict {
        match self.last_arrival_epoch_ms {
            Some(last_seen) => self.contract.check_silence(last_seen, now_epoch_ms),
            None => WitnessVerdict::Healthy,
        }
    }

    /// Verifies an incoming [`SealedForensicEnvelope`] without decrypting its contents.
    pub fn verify_envelope(
        &mut self,
        envelope: &SealedForensicEnvelope,
        arrived_at_epoch_ms: u64,
    ) -> WitnessVerdict {
        let h = &envelope.header;
        let expected_body_len = self.expected_frame_size.body_len();
        let expected_ct_len = self.expected_frame_size.ciphertext_len();
        if h.frame_size_bytes as usize != expected_body_len
            || envelope.ciphertext_and_tag.len() != expected_ct_len
        {
            return WitnessVerdict::InvalidFrameSize {
                expected: expected_ct_len,
                observed: envelope.ciphertext_and_tag.len(),
            };
        }

        let aad = build_header_aad(
            h.version,
            &h.recipient_key_id,
            h.envelope_seq_no,
            h.emitted_at_epoch_ms,
            &h.ephemeral_pk,
            &h.prev_envelope_hash_sha256,
            h.frame_size_bytes,
        );
        let expected_hash = compute_envelope_hash(&aad, &envelope.ciphertext_and_tag);
        if !bool::from(expected_hash.ct_eq(&envelope.envelope_hash_sha256)) {
            return WitnessVerdict::ChainBroken;
        }

        if !self.verify_key.verify(
            &envelope.envelope_hash_sha256,
            &h.auth_scheme,
            &h.witness_auth_tag_hex,
        ) {
            return WitnessVerdict::InvalidAuthentication;
        }

        if h.envelope_seq_no < self.expected_seq_no {
            return WitnessVerdict::ReplayDetected {
                sequence_no: h.envelope_seq_no,
            };
        }
        if h.envelope_seq_no > self.expected_seq_no {
            return WitnessVerdict::SequenceGap {
                expected: self.expected_seq_no,
                observed: h.envelope_seq_no,
            };
        }

        if !bool::from(h.prev_envelope_hash_sha256.ct_eq(&self.expected_prev_hash)) {
            return WitnessVerdict::ChainBroken;
        }

        if let Some(last_seen) = self.last_arrival_epoch_ms {
            let silence_verdict = self.contract.check_silence(last_seen, arrived_at_epoch_ms);
            if silence_verdict != WitnessVerdict::Healthy {
                return silence_verdict;
            }
        }

        let delay_verdict = self
            .contract
            .check_transit_delay(h.emitted_at_epoch_ms, arrived_at_epoch_ms);
        if delay_verdict != WitnessVerdict::Healthy {
            return delay_verdict;
        }

        self.expected_seq_no = self.expected_seq_no.saturating_add(1);
        self.expected_prev_hash = envelope.envelope_hash_sha256;
        self.last_arrival_epoch_ms = Some(arrived_at_epoch_ms);
        WitnessVerdict::Healthy
    }
}
