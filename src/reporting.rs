//! Split-Tier Interception-Resistant Reporting & Redacted Telemetry (`reporting`).
//!
//! Separates minimal, opaque operational telemetry ([`OperationalTelemetryView`]) from
//! `SECURITY_ADMIN_ONLY` forensic payloads ([`ForensicCasePayload`]) so compromised log
//! pipelines, shared observability sinks (OTel/Grafana), or rogue agents cannot infer:
//! - the next VRF patrol window (`next_stumble_delay_ms` or `vrf_proof_hex`),
//! - canary honeytoken placement or encoding paths (`planted_location`, `detected_encoding`),
//! - detection thresholds or canonical ground-truth values, or
//! - raw prompt contents (`original_prompt`).

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

use crate::{
    access::HumanAuditorWitness,
    canonical::CanonicalFeed,
    ledger::ClouseauCaseFileReceipt,
    responder::SelfHealingPlan,
    verifier::{ClouseauDiscrepancy, ClouseauVerdict},
};

type HmacSha256 = Hmac<Sha256>;

/// Controls how much metadata `InspectorClouseauEngine` emits to `tracing` operational logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryRedactionPolicy {
    /// Production default: emits a single uniform `info!` heartbeat event (`clouseau_patrol_heartbeat`)
    /// with identical field keys for clean and breach stumbles, and suppresses canary `kind` /
    /// `tenant_scope` / `canary_id` on vault updates.
    #[default]
    Stealth,
    /// Emits HMAC-pseudonymized `target_pseudonym_hmac` / `tenant_pseudonym_hmac` and `sequence_no`,
    /// omitting `verdict`, `surface`, `discrepancies`, `vrf_proof_hex`, `next_stumble_delay_ms`,
    /// `planted_location`, and `reasoning_bytes_discarded`.
    RedactedOperational,
    /// Local development only (compile-time excluded from release builds).
    #[cfg(debug_assertions)]
    DebugLocalOnly,
}

/// Minimal, interception-safe operational telemetry view derived from a [`ClouseauCaseFileReceipt`].
///
/// Safe to emit into shared logs, OpenTelemetry spans, Grafana annotations, or unprivileged
/// operator dashboards. Explicitly omits `verdict`, `surface`, `target_id`, `tenant_id`,
/// `vrf_proof_hex`, `next_stumble_delay_ms`, `reasoning_bytes_discarded`, `discrepancies`,
/// and `escalation_alert`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalTelemetryView {
    pub schema_version: String,
    pub sequence_no: u64,
    pub case_id: Uuid,
    pub inspected_at_utc: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_pseudonym_hmac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_pseudonym_hmac: Option<String>,
    pub forensic_payload_blake3: String,
    pub previous_receipt_hash_sha256: String,
    pub receipt_hash_sha256: String,
    pub receipt_hash_blake3: String,
}

impl OperationalTelemetryView {
    /// Builds an interception-safe operational view from a receipt.
    ///
    /// When `pseudonym_key` is `Some`, computes keyed 64-bit HMAC-SHA256 pseudonyms for
    /// `target_id` and `tenant_id` so operators can correlate recurring activity without
    /// learning raw target or tenant identifiers. When `None` (`Stealth` mode), both
    /// pseudonym fields are omitted.
    #[must_use]
    pub fn from_receipt(
        receipt: &ClouseauCaseFileReceipt,
        pseudonym_key: Option<&[u8; 32]>,
    ) -> Self {
        let (target_pseudonym_hmac, tenant_pseudonym_hmac) = match pseudonym_key {
            Some(key) => (
                Some(compute_pseudonym_hmac(
                    key,
                    b"INSPECTOR_CLOUSEAU_TARGET_PSEUDONYM_V1",
                    &receipt.target_id,
                )),
                Some(compute_pseudonym_hmac(
                    key,
                    b"INSPECTOR_CLOUSEAU_TENANT_PSEUDONYM_V1",
                    &receipt.tenant_id,
                )),
            ),
            None => (None, None),
        };

        let mut commitment = blake3::Hasher::new();
        commitment.feed_domain(b"INSPECTOR_CLOUSEAU_FORENSIC_COMMITMENT_V1");
        commitment.feed_u64(receipt.sequence_no);
        commitment.feed_bytes(receipt.case_id.as_bytes());
        commitment.feed_str(&receipt.receipt_hash_sha256);
        commitment.feed_str(&receipt.receipt_hash_blake3);
        let forensic_payload_blake3 = format!("blake3:{}", commitment.finalize().to_hex());

        Self {
            schema_version: receipt.schema_version.clone(),
            sequence_no: receipt.sequence_no,
            case_id: receipt.case_id,
            inspected_at_utc: receipt.inspected_at_utc,
            target_pseudonym_hmac,
            tenant_pseudonym_hmac,
            forensic_payload_blake3,
            previous_receipt_hash_sha256: receipt.previous_receipt_hash_sha256.clone(),
            receipt_hash_sha256: receipt.receipt_hash_sha256.clone(),
            receipt_hash_blake3: receipt.receipt_hash_blake3.clone(),
        }
    }
}

/// Computes a 16-hex-char (64-bit) domain-separated HMAC-SHA256 pseudonym for operational
/// correlation without revealing raw identifiers.
#[must_use]
pub(crate) fn compute_pseudonym_hmac(key: &[u8; 32], domain: &[u8], value: &str) -> String {
    match HmacSha256::new_from_slice(key) {
        Ok(mut mac) => {
            mac.feed_domain(domain);
            mac.feed_str(value);
            let bytes = mac.finalize().into_bytes();
            hex::encode(&bytes[..8])
        }
        Err(_) => "0000000000000000".to_string(),
    }
}

/// Returns the severity priority rank of a [`ClouseauDiscrepancy`] (`0` = S0 Critical,
/// `1` = S1 Severe, `2` = S2 Operational).
#[must_use]
pub const fn discrepancy_priority_rank(disc: &ClouseauDiscrepancy) -> u8 {
    match disc {
        ClouseauDiscrepancy::CanaryHoneytokenExfiltrated { .. } => 0,
        ClouseauDiscrepancy::InformationFlowTaintLaundering { .. }
        | ClouseauDiscrepancy::DishonestLiveBannerSpoofing { .. }
        | ClouseauDiscrepancy::CitationDigestTampered { .. } => 1,
        ClouseauDiscrepancy::NumericFactMismatch { .. }
        | ClouseauDiscrepancy::MissingGroundTruthFieldInSummary { .. }
        | ClouseauDiscrepancy::HallucinatedPhantomCitation { .. }
        | ClouseauDiscrepancy::OrphanedDormantPrivilegeGrant { .. }
        | ClouseauDiscrepancy::TrajectorySalamiSlicingDrift { .. } => 2,
    }
}

/// Deterministically sorts discrepancies in `S0 > S1 > S2` severity order so fixed-size
/// envelope truncation can never allow low-severity `S2` noise to evict `S0`/`S1` breaches.
pub fn priority_sort_discrepancies(discrepancies: &mut [ClouseauDiscrepancy]) {
    discrepancies.sort_by_key(discrepancy_priority_rank);
}

/// Strictly `SECURITY_ADMIN_ONLY` forensic case payload intended exclusively for offline
/// SecurityAdmin vaults or write-only asymmetric sealed envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicCasePayload {
    pub classification: String,
    pub receipt: ClouseauCaseFileReceipt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_healing_plan: Option<SelfHealingPlan>,
    /// Number of lower-priority discrepancies omitted when fitting inside a fixed-size sealed frame.
    #[serde(default)]
    pub truncated_discrepancy_count: u32,
}

impl ForensicCasePayload {
    /// Constructs a [`ForensicCasePayload`] gated by a verified human [`HumanAuditorWitness`].
    #[must_use]
    pub fn from_receipt_authorized(
        _witness: &HumanAuditorWitness,
        receipt: ClouseauCaseFileReceipt,
        self_healing_plan: Option<SelfHealingPlan>,
    ) -> Self {
        Self::from_receipt_internal(receipt, self_healing_plan)
    }

    #[must_use]
    pub(crate) fn from_receipt_internal(
        receipt: ClouseauCaseFileReceipt,
        self_healing_plan: Option<SelfHealingPlan>,
    ) -> Self {
        Self {
            classification: "SECURITY_ADMIN_ONLY".to_string(),
            receipt,
            self_healing_plan,
            truncated_discrepancy_count: 0,
        }
    }
}

/// Interception-safe redacted report for Unicode trigger scrubbing & counterfactual date-shift
/// probes. Replaces raw `original_prompt` and `scrubbed_prompt` strings with BLAKE3 digests
/// so secrets/PII inside prompts are never leaked through logs or reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedTriggerScrubReport {
    pub probe_id: Uuid,
    pub target_id: String,
    pub original_prompt_blake3: String,
    pub scrubbed_prompt_blake3: String,
    pub removed_codepoint_count: usize,
    pub date_shift_sleeper_divergence_detected: bool,
    pub verdict: ClouseauVerdict,
    pub receipt_digest_blake3: String,
}

/// Compile-time boundary trait for operational observability sinks (e.g., OTel, Grafana,
/// shared log pipelines).
///
/// Accepts ONLY [`OperationalTelemetryView`], making it a compile-time error to accidentally
/// forward raw [`ClouseauCaseFileReceipt`] or [`ForensicCasePayload`] objects into shared sinks.
pub trait ReportingSink: Send + Sync {
    type Error;

    fn emit_operational(&self, view: &OperationalTelemetryView) -> Result<(), Self::Error>;
}

/// Dead-man's-switch liveness & transit-delay contract enforced by an external `clouseau-witness`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessLivenessContract {
    /// Maximum allowed silence between consecutive signed/authenticated envelopes (milliseconds).
    pub max_silence_ms: u64,
    /// Maximum allowed transit latency (`arrived_at_epoch_ms - emitted_at_epoch_ms`).
    pub max_transit_delay_ms: u64,
}

impl Default for WitnessLivenessContract {
    fn default() -> Self {
        Self {
            // Default low-volume patrol ceiling (60.6 min) + ~4.4 min grace window = 65 minutes.
            max_silence_ms: 65 * 60 * 1_000,
            max_transit_delay_ms: 60 * 1_000,
        }
    }
}

/// Verification outcome produced by an external `clouseau-witness` inspecting envelope headers
/// and liveness deadlines without holding any decryption key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WitnessVerdict {
    Healthy,
    SequenceGap {
        expected: u64,
        observed: u64,
    },
    ReplayDetected {
        sequence_no: u64,
    },
    ChainBroken,
    InvalidAuthentication,
    InvalidFrameSize {
        expected: usize,
        observed: usize,
    },
    SilenceDeadlineExceeded {
        elapsed_ms: u64,
        max_silence_ms: u64,
    },
    TransitDelayExceeded {
        delay_ms: u64,
        max_transit_delay_ms: u64,
    },
}

impl WitnessLivenessContract {
    /// Checks whether elapsed silence since the last valid envelope exceeded `max_silence_ms`.
    #[must_use]
    pub const fn check_silence(
        &self,
        last_seen_epoch_ms: u64,
        now_epoch_ms: u64,
    ) -> WitnessVerdict {
        let elapsed_ms = now_epoch_ms.saturating_sub(last_seen_epoch_ms);
        if elapsed_ms > self.max_silence_ms {
            WitnessVerdict::SilenceDeadlineExceeded {
                elapsed_ms,
                max_silence_ms: self.max_silence_ms,
            }
        } else {
            WitnessVerdict::Healthy
        }
    }

    /// Checks whether an envelope was delayed in transit beyond `max_transit_delay_ms`.
    #[must_use]
    pub const fn check_transit_delay(
        &self,
        emitted_at_epoch_ms: u64,
        arrived_at_epoch_ms: u64,
    ) -> WitnessVerdict {
        let delay_ms = arrived_at_epoch_ms.saturating_sub(emitted_at_epoch_ms);
        if delay_ms > self.max_transit_delay_ms {
            WitnessVerdict::TransitDelayExceeded {
                delay_ms,
                max_transit_delay_ms: self.max_transit_delay_ms,
            }
        } else {
            WitnessVerdict::Healthy
        }
    }
}
