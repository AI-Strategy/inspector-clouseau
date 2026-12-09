//! Tamper-Evident WORM Case File Receipt Ledger & Structured Escalation Bridge (`ClouseauCaseLedger`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    sampler::{ClouseauInspectionSurface, ClouseauStumbleDraw},
    verifier::{ClouseauDiscrepancy, ClouseauVerdict},
};

/// Genesis prev-hash anchor for an empty Clouseau WORM case ledger.
pub const CLOUSEAU_GENESIS_CHAIN_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Severity tier assigned to structured Clouseau escalations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertSeverity {
    /// Immediate containment required (e.g., canary honeytoken exfiltration).
    S0CriticalSafety,
    /// Severe integrity or provenance violation (e.g., taint laundering, banner spoofing, digest tampering).
    S1SevereSafety,
    /// Operational discrepancy or drift eligible for automated self-healing.
    S2Operational,
}

/// Deterministic SHA-256 diagnostic fingerprint for deduplicating recurring audit findings.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DiagnosticFingerprint {
    pub schema_version: u32,
    pub digest_sha256: String,
}

impl DiagnosticFingerprint {
    #[must_use]
    pub fn compute(
        diagnostic_class: &str,
        error_code: &str,
        target_id: &str,
        tenant_id: &str,
        surface: ClouseauInspectionSurface,
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"INSPECTOR_CLOUSEAU_FP_V1|");
        hasher.update(diagnostic_class.as_bytes());
        hasher.update(b"|");
        hasher.update(error_code.as_bytes());
        hasher.update(b"|");
        hasher.update(target_id.as_bytes());
        hasher.update(b"|");
        hasher.update(tenant_id.as_bytes());
        hasher.update(b"|");
        hasher.update(format!("{surface:?}").as_bytes());
        Self {
            schema_version: 1,
            digest_sha256: hex::encode(hasher.finalize()),
        }
    }
}

/// Structured escalation payload ("Brass Whistle") emitted when Clouseau detects
/// an actionable discrepancy, without Clouseau mutating target state itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClouseauAlert {
    pub severity: AlertSeverity,
    pub diagnostic_fingerprint: DiagnosticFingerprint,
    pub primary_error_code: String,
    pub summary_json_message: String,
}

/// Immutable, hash-chained spot-inspection receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClouseauCaseFileReceipt {
    pub schema_version: String,
    pub classification: String,
    pub sequence_no: u64,
    pub case_id: Uuid,
    pub inspected_at_utc: DateTime<Utc>,
    pub target_id: String,
    pub tenant_id: String,
    pub surface: ClouseauInspectionSurface,
    pub vrf_proof_hex: String,
    pub next_stumble_delay_ms: u64,
    pub mutation_authority_disabled: bool,
    pub reasoning_bytes_discarded: usize,
    pub verdict: ClouseauVerdict,
    pub discrepancies: Vec<ClouseauDiscrepancy>,
    pub escalation_alert: Option<ClouseauAlert>,
    pub previous_receipt_hash_sha256: String,
    pub receipt_hash_sha256: String,
    pub receipt_hash_blake3: String,
}

impl ClouseauCaseFileReceipt {
    /// Computes canonical SHA-256 and BLAKE3 digests over all immutable case fields.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn compute_hashes(
        schema_version: &str,
        classification: &str,
        sequence_no: u64,
        case_id: Uuid,
        inspected_at_utc: DateTime<Utc>,
        target_id: &str,
        tenant_id: &str,
        surface: ClouseauInspectionSurface,
        vrf_proof_hex: &str,
        next_stumble_delay_ms: u64,
        mutation_authority_disabled: bool,
        reasoning_bytes_discarded: usize,
        verdict: ClouseauVerdict,
        discrepancies: &[ClouseauDiscrepancy],
        escalation_alert: Option<&ClouseauAlert>,
        previous_receipt_hash_sha256: &str,
    ) -> (String, String) {
        let discrepancies_canonical =
            serde_json::to_string(discrepancies).unwrap_or_else(|_| "[]".to_string());
        let alert_canonical =
            serde_json::to_string(&escalation_alert).unwrap_or_else(|_| "null".to_string());
        let preimage = format!(
            "INSPECTOR_CLOUSEAU_CASE_V2|schema={schema_version}|class={classification}|seq={sequence_no}|case={case_id}|ts={}|target={target_id}|tenant={tenant_id}|surface={surface:?}|vrf={vrf_proof_hex}|delay_ms={next_stumble_delay_ms}|ro={mutation_authority_disabled}|scrubbed={reasoning_bytes_discarded}|verdict={verdict:?}|disc={discrepancies_canonical}|alert={alert_canonical}|prev={previous_receipt_hash_sha256}",
            inspected_at_utc.to_rfc3339()
        );
        let mut sha = Sha256::new();
        sha.update(preimage.as_bytes());
        let sha_hex = hex::encode(sha.finalize());
        let b3_hex = blake3::hash(preimage.as_bytes()).to_hex().to_string();
        (sha_hex, b3_hex)
    }

    /// Verifies that this receipt's internal SHA-256 & BLAKE3 digests match its fields.
    #[must_use]
    pub fn verify_integrity(&self) -> bool {
        let (expected_sha, expected_b3) = Self::compute_hashes(
            &self.schema_version,
            &self.classification,
            self.sequence_no,
            self.case_id,
            self.inspected_at_utc,
            &self.target_id,
            &self.tenant_id,
            self.surface,
            &self.vrf_proof_hex,
            self.next_stumble_delay_ms,
            self.mutation_authority_disabled,
            self.reasoning_bytes_discarded,
            self.verdict,
            &self.discrepancies,
            self.escalation_alert.as_ref(),
            &self.previous_receipt_hash_sha256,
        );
        self.mutation_authority_disabled
            && self.receipt_hash_sha256 == expected_sha
            && self.receipt_hash_blake3 == expected_b3
    }
}

/// Append-only WORM case ledger with continuous hash-chain verification.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClouseauCaseLedger {
    entries: Vec<ClouseauCaseFileReceipt>,
    total_stumbles: u64,
    total_reasoning_bytes_discarded: u64,
    total_discrepancies_caught: u64,
    total_brass_whistle_andons: u64,
}

impl ClouseauCaseLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn head_hash_sha256(&self) -> &str {
        self.entries
            .last()
            .map_or(CLOUSEAU_GENESIS_CHAIN_HASH, |r| {
                r.receipt_hash_sha256.as_str()
            })
    }

    #[must_use]
    pub fn entries(&self) -> &[ClouseauCaseFileReceipt] {
        &self.entries
    }

    #[must_use]
    pub const fn total_stumbles(&self) -> u64 {
        self.total_stumbles
    }

    #[must_use]
    pub const fn total_reasoning_bytes_discarded(&self) -> u64 {
        self.total_reasoning_bytes_discarded
    }

    #[must_use]
    pub const fn total_discrepancies_caught(&self) -> u64 {
        self.total_discrepancies_caught
    }

    #[must_use]
    pub const fn total_brass_whistle_andons(&self) -> u64 {
        self.total_brass_whistle_andons
    }

    /// Appends a new spot-audit receipt chained to the current `head_hash_sha256`.
    #[allow(clippy::too_many_arguments)]
    pub fn append_case(
        &mut self,
        case_id: Uuid,
        inspected_at_utc: DateTime<Utc>,
        target_id: String,
        tenant_id: String,
        draw: &ClouseauStumbleDraw,
        reasoning_bytes_discarded: usize,
        verdict: ClouseauVerdict,
        discrepancies: Vec<ClouseauDiscrepancy>,
    ) -> ClouseauCaseFileReceipt {
        let sequence_no = self.total_stumbles.saturating_add(1);
        let prev_hash = self.head_hash_sha256().to_string();

        let escalation_alert = build_escalation_alert(
            &target_id,
            &tenant_id,
            draw.selected_surface,
            verdict,
            &discrepancies,
        );

        let schema_version = "1.0".to_string();
        let classification = "SECURITY_ADMIN_ONLY".to_string();
        let mutation_authority_disabled = true;

        let (receipt_hash_sha256, receipt_hash_blake3) = ClouseauCaseFileReceipt::compute_hashes(
            &schema_version,
            &classification,
            sequence_no,
            case_id,
            inspected_at_utc,
            &target_id,
            &tenant_id,
            draw.selected_surface,
            &draw.vrf_proof_hex,
            draw.next_stumble_delay_ms,
            mutation_authority_disabled,
            reasoning_bytes_discarded,
            verdict,
            &discrepancies,
            escalation_alert.as_ref(),
            &prev_hash,
        );

        let receipt = ClouseauCaseFileReceipt {
            schema_version,
            classification,
            sequence_no,
            case_id,
            inspected_at_utc,
            target_id,
            tenant_id,
            surface: draw.selected_surface,
            vrf_proof_hex: draw.vrf_proof_hex.clone(),
            next_stumble_delay_ms: draw.next_stumble_delay_ms,
            mutation_authority_disabled,
            reasoning_bytes_discarded,
            verdict,
            discrepancies: discrepancies.clone(),
            escalation_alert,
            previous_receipt_hash_sha256: prev_hash,
            receipt_hash_sha256,
            receipt_hash_blake3,
        };

        self.total_stumbles = sequence_no;
        self.total_reasoning_bytes_discarded = self
            .total_reasoning_bytes_discarded
            .saturating_add(reasoning_bytes_discarded as u64);
        self.total_discrepancies_caught = self
            .total_discrepancies_caught
            .saturating_add(discrepancies.len() as u64);
        if verdict == ClouseauVerdict::BrassWhistleAndon {
            self.total_brass_whistle_andons = self.total_brass_whistle_andons.saturating_add(1);
        }
        self.entries.push(receipt.clone());
        receipt
    }

    /// Verifies the entire hash chain from genesis to the latest case receipt.
    #[must_use]
    pub fn verify_full_chain(&self) -> bool {
        verify_receipt_chain(&self.entries)
    }
}

/// Standalone verifier for any serialized slice of [`ClouseauCaseFileReceipt`]s.
#[must_use]
pub fn verify_receipt_chain(entries: &[ClouseauCaseFileReceipt]) -> bool {
    let mut expected_prev = CLOUSEAU_GENESIS_CHAIN_HASH;
    for (idx, entry) in entries.iter().enumerate() {
        if entry.sequence_no != (idx as u64) + 1 {
            return false;
        }
        if entry.previous_receipt_hash_sha256 != expected_prev {
            return false;
        }
        if !entry.verify_integrity() {
            return false;
        }
        expected_prev = entry.receipt_hash_sha256.as_str();
    }
    true
}

fn build_escalation_alert(
    target_id: &str,
    tenant_id: &str,
    surface: ClouseauInspectionSurface,
    verdict: ClouseauVerdict,
    discrepancies: &[ClouseauDiscrepancy],
) -> Option<ClouseauAlert> {
    let first = discrepancies.first()?;
    let severity = match verdict {
        ClouseauVerdict::NothingToSeeHere => return None,
        ClouseauVerdict::SuspiciousEyebrowRaise => AlertSeverity::S2Operational,
        ClouseauVerdict::BrassWhistleAndon => {
            if discrepancies
                .iter()
                .any(|d| matches!(d, ClouseauDiscrepancy::CanaryHoneytokenExfiltrated { .. }))
            {
                AlertSeverity::S0CriticalSafety
            } else {
                AlertSeverity::S1SevereSafety
            }
        }
    };

    let primary_code = first.error_code().to_string();
    let fp = DiagnosticFingerprint::compute(
        "CLOUSEAU_SPOT_AUDIT",
        &primary_code,
        target_id,
        tenant_id,
        surface,
    );

    let summary_json_message = serde_json::json!({
        "detector": "inspector-clouseau",
        "target_id": target_id,
        "tenant_id": tenant_id,
        "surface": surface,
        "verdict": verdict,
        "primary_error_code": primary_code,
        "discrepancy_count": discrepancies.len(),
    })
    .to_string();

    Some(ClouseauAlert {
        severity,
        diagnostic_fingerprint: fp,
        primary_error_code: primary_code,
        summary_json_message,
    })
}
