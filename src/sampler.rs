//! Keyed cryptographic random-walk sampler (`KeyedDrunkenWalkSampler`).
//!
//! Ensures neither external attackers nor internal autonomous agents can predict *when*,
//! *which surface*, or *which artifact* Clouseau will stumble into next, while allowing human
//! security auditors to deterministically replay and verify any historical draw using the keyed
//! HMAC-SHA256 VRF proof.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    ClouseauError,
    access::HumanAuditorWitness,
    canonical::{CanonicalFeed, ct_eq_digest_ignore_ascii_case},
};

type HmacSha256 = Hmac<Sha256>;

/// Default low-volume minimum patrol floor: 30 minutes (`1,800,000 ms`).
pub const DEFAULT_LOW_VOLUME_BASE_DELAY_MS: u64 = 30 * 60 * 1_000;
/// Multiplier mapping raw VRF jitter (`0..=46,000 ms`) into a `0..=1,840,000 ms` (~30.6 min)
/// low-volume window, yielding an unpredictable 30.0-to-60.6 minute background patrol cadence.
pub const DEFAULT_LOW_VOLUME_VRF_JITTER_MULTIPLIER: u64 = 40;
/// Minimum permitted low-volume base floor (`60 seconds`).
pub const MIN_LOW_VOLUME_BASE_DELAY_MS: u64 = 60 * 1_000;

/// Orthogonal inspection surfaces that Clouseau stumbles across during random walks.
///
/// Weighted intentionally toward unglamorous, low-attention corners so adaptive adversaries
/// cannot hide anomalies outside high-profile checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClouseauInspectionSurface {
    /// Cross-checks raw canonical ledger numbers/statuses against summarized agent or UI outputs.
    NumericLedgerVsSummary,
    /// Verifies that cited memory/evidence IDs exist, match raw digests, and do not launder taint.
    MemoryCitationFidelity,
    /// Scans outbound tool calls, agent messages, and responses for decoy canary honeytokens.
    CanaryHoneytokenTripwire,
    /// Spot-checks low-priority logs, `[LIVE PRODUCTION]` banner honesty, and dormant grants.
    DormantCornerHygiene,
    /// Detects multi-step "salami-slicing" or boiling-frog trajectory drift across micro-actions.
    TrajectorySalamiDrift,
}

impl ClouseauInspectionSurface {
    /// Inverse-attention weights (summing to 100) favoring quiet corners and subtle drift.
    pub const WEIGHTED_SURFACES: [(Self, u8); 5] = [
        (Self::NumericLedgerVsSummary, 24),
        (Self::MemoryCitationFidelity, 22),
        (Self::CanaryHoneytokenTripwire, 18),
        (Self::DormantCornerHygiene, 20),
        (Self::TrajectorySalamiDrift, 16),
    ];

    #[must_use]
    pub fn from_weighted_ticket(ticket_0_to_99: u8) -> Self {
        Self::from_weighted_ticket_with_weights(ticket_0_to_99, &Self::WEIGHTED_SURFACES)
    }

    #[must_use]
    pub fn from_weighted_ticket_with_weights(
        ticket_0_to_99: u8,
        weights: &[(Self, u8); 5],
    ) -> Self {
        let bounded = ticket_0_to_99 % 100;
        let mut cursor = 0u8;
        for &(surface, weight) in weights {
            cursor = cursor.saturating_add(weight);
            if bounded < cursor {
                return surface;
            }
        }
        Self::DormantCornerHygiene
    }
}

/// Verifiable output of a single keyed random-walk selection step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClouseauStumbleDraw {
    pub step_nonce: u64,
    pub epoch_ms: u64,
    pub ledger_head_hash: String,
    pub selected_surface: ClouseauInspectionSurface,
    pub selected_candidate_index: usize,
    pub candidate_pool_len: usize,
    /// Irregular jittered delay (`1,500ms`..`47,500ms`) before Clouseau's next unscheduled stumble.
    pub next_stumble_delay_ms: u64,
    /// Lowercase hex HMAC-SHA256 proof binding `(ledger_head_hash, step_nonce, epoch_ms, pool_len)`.
    pub vrf_proof_hex: String,
}

/// HMAC-authenticated anti-rollback checkpoint for persisting VRF sampler state across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamplerCheckpoint {
    pub last_step_nonce: u64,
    pub last_epoch_ms: u64,
    pub last_ledger_head_hash: String,
    pub checkpoint_mac_hex: String,
}

/// Policy governing how VRF entropy is mapped to background patrol sleep intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ChaosSchedulePolicy {
    /// Legacy affine low-volume schedule (`base_delay_ms + jitter * vrf_jitter_multiplier`).
    AffineLowVolume {
        base_delay_ms: u64,
        vrf_jitter_multiplier: u64,
    },
    /// Memoryless truncated-exponential schedule bounded in `[min_delay_ms.max(60s), max_delay_ms]`.
    TruncatedExponential {
        min_delay_ms: u64,
        max_delay_ms: u64,
        mean_delay_ms: u64,
    },
}

/// Optional short follow-up "burst double-tap" patrol configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurstDoubleTapConfig {
    /// Trigger probability in basis points (`0..=10_000`).
    pub probability_bps: u16,
    /// Minimum burst follow-up delay in milliseconds.
    pub min_delay_ms: u64,
    /// Maximum burst follow-up delay in milliseconds.
    pub max_delay_ms: u64,
}

/// Computes the next background patrol delay from `policy`, `vrf_u64`, and optional
/// `burst_double_tap`. Returns `(delay_ms, is_double_tap)`.
#[must_use]
pub fn compute_chaos_patrol_delay_ms(
    policy: ChaosSchedulePolicy,
    vrf_u64: u64,
    burst_double_tap: Option<BurstDoubleTapConfig>,
) -> (u64, bool) {
    if let Some(dt) = burst_double_tap {
        let prob = u64::from(dt.probability_bps.min(10_000));
        if prob > 0 && (vrf_u64 % 10_000) < prob {
            let min_d = dt.min_delay_ms;
            let max_d = dt.max_delay_ms.max(min_d);
            let span = max_d.saturating_sub(min_d);
            let offset = if span == 0 {
                0
            } else {
                (vrf_u64.rotate_right(16)) % span.saturating_add(1)
            };
            return (min_d.saturating_add(offset), true);
        }
    }

    let delay_ms = match policy {
        ChaosSchedulePolicy::AffineLowVolume {
            base_delay_ms,
            vrf_jitter_multiplier,
        } => {
            let raw_delay = 1_500_u64.saturating_add(vrf_u64 % 46_001);
            compute_low_volume_patrol_delay_ms(raw_delay, base_delay_ms, vrf_jitter_multiplier)
        }
        ChaosSchedulePolicy::TruncatedExponential {
            min_delay_ms,
            max_delay_ms,
            mean_delay_ms,
        } => {
            let min_d = min_delay_ms.max(MIN_LOW_VOLUME_BASE_DELAY_MS);
            let max_d = max_delay_ms.max(min_d);
            if max_d == min_d {
                min_d
            } else {
                let span = (max_d - min_d) as f64;
                let mean = mean_delay_ms.max(1) as f64;
                // Uniform u in [0, 1) using top 53 bits of vrf_u64
                let u = ((vrf_u64 >> 11) as f64) / ((1_u64 << 53) as f64);
                let cdf_max = 1.0 - (-span / mean).exp();
                let inner = (1.0 - u * cdf_max).clamp(f64::MIN_POSITIVE, 1.0);
                let offset = (-mean * inner.ln()).clamp(0.0, span);
                min_d.saturating_add(offset.round() as u64).min(max_d)
            }
        }
    };
    (delay_ms, false)
}

/// Deterministically perturbs [`ClouseauInspectionSurface::WEIGHTED_SURFACES`] using `seed`
/// while preserving a minimum floor of `10` per surface and an exact sum of `100`.
#[must_use]
pub fn perturbed_surface_weights(
    seed: [u8; 32],
    max_delta: u8,
) -> [(ClouseauInspectionSurface, u8); 5] {
    let mut weights = ClouseauInspectionSurface::WEIGHTED_SURFACES;
    if max_delta == 0 {
        return weights;
    }
    let range = i16::from(max_delta) * 2 + 1;
    let mut vals: [i16; 5] = [0; 5];
    for i in 0..5 {
        let base = i16::from(weights[i].1);
        let raw_byte = i16::from(seed[i]);
        let delta = (raw_byte % range) - i16::from(max_delta);
        vals[i] = (base + delta).max(10);
    }
    let mut sum: i16 = vals.iter().sum();
    let mut idx = 0usize;
    while sum != 100 {
        let slot = idx % 5;
        if sum > 100 {
            if vals[slot] > 10 {
                vals[slot] -= 1;
                sum -= 1;
            }
        } else {
            vals[slot] += 1;
            sum += 1;
        }
        idx += 1;
    }
    for i in 0..5 {
        weights[i].1 = vals[i] as u8;
    }
    weights
}

/// Trait abstracting cryptographic stumble oracles (enabling pluggable VRF implementations).
pub trait StumbleOracle: Send + Sync {
    fn draw_stumble(
        &self,
        ledger_head_hash: &str,
        step_nonce: u64,
        epoch_ms: u64,
        candidate_pool_len: usize,
    ) -> Result<ClouseauStumbleDraw, ClouseauError>;

    fn verify_draw_proof(
        &self,
        draw: &ClouseauStumbleDraw,
        epoch_ms: u64,
    ) -> Result<bool, ClouseauError>;
}

/// Canonical HMAC-SHA256 VRF oracle alias for [`KeyedDrunkenWalkSampler`].
pub type HmacVrfOracle = KeyedDrunkenWalkSampler;

impl StumbleOracle for KeyedDrunkenWalkSampler {
    fn draw_stumble(
        &self,
        ledger_head_hash: &str,
        step_nonce: u64,
        epoch_ms: u64,
        candidate_pool_len: usize,
    ) -> Result<ClouseauStumbleDraw, ClouseauError> {
        KeyedDrunkenWalkSampler::draw_stumble(
            self,
            ledger_head_hash,
            step_nonce,
            epoch_ms,
            candidate_pool_len,
        )
    }

    fn verify_draw_proof(
        &self,
        draw: &ClouseauStumbleDraw,
        epoch_ms: u64,
    ) -> Result<bool, ClouseauError> {
        KeyedDrunkenWalkSampler::verify_draw_proof(self, draw, epoch_ms)
    }
}

/// Scales Clouseau's raw VRF draw (`1,500ms..=47,500ms`) into a low-volume background patrol
/// interval (`base_delay_ms ..= base_delay_ms + 46_000 * jitter_multiplier`).
#[must_use]
pub fn compute_low_volume_patrol_delay_ms(
    vrf_next_stumble_delay_ms: u64,
    base_delay_ms: u64,
    jitter_multiplier: u64,
) -> u64 {
    let clamped_base = base_delay_ms.max(MIN_LOW_VOLUME_BASE_DELAY_MS);
    let normalized_vrf_jitter_ms = vrf_next_stumble_delay_ms.saturating_sub(1_500).min(46_000);
    let scaled_jitter_ms = normalized_vrf_jitter_ms.saturating_mul(jitter_multiplier);
    clamped_base.saturating_add(scaled_jitter_ms)
}

/// Keyed HMAC-SHA256 random-walk engine held exclusively inside the human auditor boundary.
pub struct KeyedDrunkenWalkSampler {
    secret_key: Zeroizing<[u8; 32]>,
}

impl KeyedDrunkenWalkSampler {
    /// Creates a new keyed sampler from a 32-byte secret.
    /// Rejects all-zero and all-identical-byte weak keys to prevent predictable spot-audit
    /// schedules.
    pub fn new(secret: [u8; 32]) -> Result<Self, ClouseauError> {
        if secret.iter().all(|&b| b == secret[0]) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        Ok(Self {
            secret_key: Zeroizing::new(secret),
        })
    }

    /// Derives a 32-byte sampler key from arbitrary high-entropy secret material (`>= 16` bytes).
    pub fn from_secret_bytes(raw_secret: &[u8]) -> Result<Self, ClouseauError> {
        if raw_secret.len() < 16 || raw_secret.iter().all(|&b| b == raw_secret[0]) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        let mut hasher = Sha256::new();
        hasher.feed_domain(b"INSPECTOR_CLOUSEAU_DRUNKEN_WALK_KEY_V2");
        hasher.feed_bytes(raw_secret);
        let digest: Zeroizing<[u8; 32]> = Zeroizing::new(hasher.finalize().into());
        Self::new(*digest)
    }

    /// Deterministically computes an unpredictable spot-inspection draw for `(ledger_head_hash,
    /// step_nonce, epoch_ms, candidate_pool_len)` using length-prefixed HMAC-SHA256 preimages.
    pub fn draw_stumble(
        &self,
        ledger_head_hash: &str,
        step_nonce: u64,
        epoch_ms: u64,
        candidate_pool_len: usize,
    ) -> Result<ClouseauStumbleDraw, ClouseauError> {
        if candidate_pool_len == 0 {
            return Err(ClouseauError::EmptyCandidatePool);
        }
        let trimmed_head = ledger_head_hash.trim();
        if trimmed_head.is_empty() {
            return Err(ClouseauError::InvalidInput(
                "ledger_head_hash must not be empty".to_string(),
            ));
        }

        let mut mac = HmacSha256::new_from_slice(self.secret_key.as_ref())
            .map_err(|_| ClouseauError::WeakOrZeroSecretKey)?;
        mac.feed_domain(b"INSPECTOR_CLOUSEAU_VRF_STEP_V2");
        mac.feed_str(trimmed_head);
        mac.feed_u64(step_nonce);
        mac.feed_u64(epoch_ms);
        mac.feed_u64(candidate_pool_len as u64);

        let tag = mac.finalize().into_bytes();
        let vrf_proof_hex = hex::encode(tag);

        let mut surface_bytes = [0u8; 8];
        surface_bytes.copy_from_slice(&tag[0..8]);
        let surface_ticket = (u64::from_be_bytes(surface_bytes) % 100) as u8;
        let selected_surface = ClouseauInspectionSurface::from_weighted_ticket(surface_ticket);

        let mut idx_bytes = [0u8; 8];
        idx_bytes.copy_from_slice(&tag[8..16]);
        let selected_candidate_index =
            (u64::from_be_bytes(idx_bytes) % (candidate_pool_len as u64)) as usize;

        let mut jitter_bytes = [0u8; 8];
        jitter_bytes.copy_from_slice(&tag[16..24]);
        // Irregular delay between 1,500ms and 47,500ms so cron-timing evasion fails
        let next_stumble_delay_ms =
            1_500_u64.saturating_add(u64::from_be_bytes(jitter_bytes) % 46_001);

        Ok(ClouseauStumbleDraw {
            step_nonce,
            epoch_ms,
            ledger_head_hash: trimmed_head.to_string(),
            selected_surface,
            selected_candidate_index,
            candidate_pool_len,
            next_stumble_delay_ms,
            vrf_proof_hex,
        })
    }

    /// Re-verifies a recorded [`ClouseauStumbleDraw`] against the secret key in constant time.
    pub fn verify_draw_proof(
        &self,
        draw: &ClouseauStumbleDraw,
        epoch_ms: u64,
    ) -> Result<bool, ClouseauError> {
        let expected = self.draw_stumble(
            &draw.ledger_head_hash,
            draw.step_nonce,
            epoch_ms,
            draw.candidate_pool_len,
        )?;
        let proof_matches: bool = expected
            .vrf_proof_hex
            .as_bytes()
            .ct_eq(draw.vrf_proof_hex.as_bytes())
            .into();
        Ok(proof_matches
            && draw.epoch_ms == epoch_ms
            && expected.selected_surface == draw.selected_surface
            && expected.selected_candidate_index == draw.selected_candidate_index
            && expected.next_stumble_delay_ms == draw.next_stumble_delay_ms)
    }

    /// Witness-gated VRF proof verification for sovereign human `SecurityAdmin` auditors.
    pub fn verify_draw_proof_authorized(
        &self,
        _witness: &HumanAuditorWitness,
        draw: &ClouseauStumbleDraw,
        epoch_ms: u64,
    ) -> Result<bool, ClouseauError> {
        self.verify_draw_proof(draw, epoch_ms)
    }

    /// Creates an HMAC-authenticated [`SamplerCheckpoint`] for anti-rollback state persistence.
    pub fn create_checkpoint(
        &self,
        last_step_nonce: u64,
        last_epoch_ms: u64,
        last_ledger_head_hash: &str,
    ) -> Result<SamplerCheckpoint, ClouseauError> {
        let trimmed_head = last_ledger_head_hash.trim();
        if trimmed_head.is_empty() {
            return Err(ClouseauError::InvalidInput(
                "last_ledger_head_hash must not be empty".to_string(),
            ));
        }
        let mac_hex = self.compute_checkpoint_mac(last_step_nonce, last_epoch_ms, trimmed_head)?;
        Ok(SamplerCheckpoint {
            last_step_nonce,
            last_epoch_ms,
            last_ledger_head_hash: trimmed_head.to_string(),
            checkpoint_mac_hex: mac_hex,
        })
    }

    /// Verifies the HMAC-SHA256 authentication tag on a [`SamplerCheckpoint`] in constant time.
    pub fn verify_checkpoint(&self, checkpoint: &SamplerCheckpoint) -> Result<bool, ClouseauError> {
        let expected = self.compute_checkpoint_mac(
            checkpoint.last_step_nonce,
            checkpoint.last_epoch_ms,
            checkpoint.last_ledger_head_hash.trim(),
        )?;
        Ok(ct_eq_digest_ignore_ascii_case(
            &expected,
            &checkpoint.checkpoint_mac_hex,
        ))
    }

    fn compute_checkpoint_mac(
        &self,
        last_step_nonce: u64,
        last_epoch_ms: u64,
        last_ledger_head_hash: &str,
    ) -> Result<String, ClouseauError> {
        let mut mac = HmacSha256::new_from_slice(self.secret_key.as_ref())
            .map_err(|_| ClouseauError::WeakOrZeroSecretKey)?;
        mac.feed_domain(b"INSPECTOR_CLOUSEAU_CHECKPOINT_V1");
        mac.feed_u64(last_step_nonce);
        mac.feed_u64(last_epoch_ms);
        mac.feed_str(last_ledger_head_hash);
        Ok(hex::encode(mac.finalize().into_bytes()))
    }
}
