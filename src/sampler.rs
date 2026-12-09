//! Keyed cryptographic random-walk sampler (`KeyedDrunkenWalkSampler`).
//!
//! Ensures neither external attackers nor internal autonomous agents can predict *when*,
//! *which surface*, or *which artifact* Clouseau will stumble into next, while allowing human
//! security auditors to deterministically replay and verify any historical draw using the keyed
//! HMAC-SHA256 VRF proof.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::ClouseauError;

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
        let bounded = ticket_0_to_99 % 100;
        let mut cursor = 0u8;
        for (surface, weight) in Self::WEIGHTED_SURFACES {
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
    /// Rejects all-zero weak keys to prevent predictable spot-audit schedules.
    pub fn new(secret: [u8; 32]) -> Result<Self, ClouseauError> {
        if secret.iter().all(|&b| b == 0) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        Ok(Self {
            secret_key: Zeroizing::new(secret),
        })
    }

    /// Derives a 32-byte sampler key from arbitrary high-entropy secret material (`>= 16` bytes).
    pub fn from_secret_bytes(raw_secret: &[u8]) -> Result<Self, ClouseauError> {
        if raw_secret.len() < 16 {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        use sha2::Digest;
        use zeroize::Zeroize;
        let mut hasher = Sha256::new();
        hasher.update(b"INSPECTOR_CLOUSEAU_DRUNKEN_WALK_KEY_V1|");
        hasher.update(raw_secret);
        let mut digest = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
        let result = Self::new(key);
        key.zeroize();
        result
    }

    /// Deterministically computes an unpredictable spot-inspection draw for `(ledger_head_hash,
    /// step_nonce, epoch_ms, candidate_pool_len)`.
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
        mac.update(b"INSPECTOR_CLOUSEAU_VRF_STEP_V1|");
        mac.update(trimmed_head.as_bytes());
        mac.update(b"|");
        mac.update(&step_nonce.to_be_bytes());
        mac.update(b"|");
        mac.update(&epoch_ms.to_be_bytes());
        mac.update(b"|");
        mac.update(&(candidate_pool_len as u64).to_be_bytes());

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
        use subtle::ConstantTimeEq;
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
}
