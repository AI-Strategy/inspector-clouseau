//! Tamper-Evident WORM Case File Receipt Ledger & Structured Escalation Bridge (`ClouseauCaseLedger`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    ClouseauError,
    canonical::{CanonicalFeed, DualHasher, ct_eq_digest_ignore_ascii_case},
    sampler::{ClouseauInspectionSurface, ClouseauStumbleDraw},
    verifier::{ClouseauDiscrepancy, ClouseauVerdict},
};

#[cfg(feature = "signed-receipts")]
use crate::{
    merkle::{MerkleConsistencyProof, MerkleInclusionProof, MerkleTreeHead, MerkleWormTree},
    signing::{ReceiptSigningKey, ReceiptVerifyingKey},
};

/// Genesis prev-hash anchor for an empty Clouseau WORM case ledger.
pub const CLOUSEAU_GENESIS_CHAIN_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

fn default_genesis_hash() -> String {
    CLOUSEAU_GENESIS_CHAIN_HASH.to_string()
}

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
        hasher.feed_domain(b"INSPECTOR_CLOUSEAU_FP_V2");
        hasher.feed_str(diagnostic_class);
        hasher.feed_str(error_code);
        hasher.feed_str(target_id);
        hasher.feed_str(tenant_id);
        hasher.feed_str(&format!("{surface:?}"));
        Self {
            schema_version: 2,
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
    #[cfg(feature = "signed-receipts")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_ed25519_hex: Option<String>,
}

impl ClouseauCaseFileReceipt {
    /// Computes canonical SHA-256 and BLAKE3 digests over all immutable case fields.
    ///
    /// - `schema_version == "1.0"` dispatches to the legacy `V2` verifier for backward
    ///   compatibility with archived v0.1.x ledgers.
    /// - `schema_version >= "2.0"` streams length-prefixed fields (`INSPECTOR_CLOUSEAU_CASE_V3`)
    ///   directly into SHA-256 and BLAKE3 with zero intermediate `String` preimage allocation.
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
        let ts_rfc3339 = inspected_at_utc.to_rfc3339();

        if schema_version == "1.0" {
            let preimage = format!(
                "INSPECTOR_CLOUSEAU_CASE_V2|schema={schema_version}|class={classification}|seq={sequence_no}|case={case_id}|ts={ts_rfc3339}|target={target_id}|tenant={tenant_id}|surface={surface:?}|vrf={vrf_proof_hex}|delay_ms={next_stumble_delay_ms}|ro={mutation_authority_disabled}|scrubbed={reasoning_bytes_discarded}|verdict={verdict:?}|disc={discrepancies_canonical}|alert={alert_canonical}|prev={previous_receipt_hash_sha256}"
            );
            let mut sha = Sha256::new();
            sha.update(preimage.as_bytes());
            let sha_hex = hex::encode(sha.finalize());
            let b3_hex = blake3::hash(preimage.as_bytes()).to_hex().to_string();
            return (sha_hex, b3_hex);
        }

        let mut dual = DualHasher::new();
        dual.feed_domain(b"INSPECTOR_CLOUSEAU_CASE_V3");
        dual.feed_str(schema_version);
        dual.feed_str(classification);
        dual.feed_u64(sequence_no);
        dual.feed_bytes(case_id.as_bytes());
        dual.feed_str(&ts_rfc3339);
        dual.feed_str(target_id);
        dual.feed_str(tenant_id);
        dual.feed_str(&format!("{surface:?}"));
        dual.feed_str(vrf_proof_hex);
        dual.feed_u64(next_stumble_delay_ms);
        dual.feed_bool(mutation_authority_disabled);
        dual.feed_u64(reasoning_bytes_discarded as u64);
        dual.feed_str(&format!("{verdict:?}"));
        dual.feed_str(&discrepancies_canonical);
        dual.feed_str(&alert_canonical);
        dual.feed_str(previous_receipt_hash_sha256);
        dual.finalize_hex()
    }

    /// Verifies that this receipt's internal SHA-256 & BLAKE3 digests match its fields in
    /// constant time.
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
            && ct_eq_digest_ignore_ascii_case(&self.receipt_hash_sha256, &expected_sha)
            && ct_eq_digest_ignore_ascii_case(&self.receipt_hash_blake3, &expected_b3)
    }

    /// Attaches an Ed25519 signature over `(receipt_hash_sha256, receipt_hash_blake3)`.
    #[cfg(feature = "signed-receipts")]
    pub fn sign_with(&mut self, signing_key: &ReceiptSigningKey) {
        self.signature_ed25519_hex = Some(
            signing_key.sign_receipt_digests(&self.receipt_hash_sha256, &self.receipt_hash_blake3),
        );
    }

    /// Strictly verifies the Ed25519 signature AND internal SHA-256/BLAKE3 receipt integrity.
    #[cfg(feature = "signed-receipts")]
    pub fn verify_signature(
        &self,
        verifying_key: &ReceiptVerifyingKey,
    ) -> Result<bool, ClouseauError> {
        if !self.verify_integrity() {
            return Ok(false);
        }
        let Some(sig_hex) = self.signature_ed25519_hex.as_deref() else {
            return Ok(false);
        };
        verifying_key.verify_receipt_digests(
            &self.receipt_hash_sha256,
            &self.receipt_hash_blake3,
            sig_hex,
        )
    }
}

/// Append-only WORM case ledger with continuous hash-chain verification and optional bounded
/// in-memory retention.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClouseauCaseLedger {
    entries: Vec<ClouseauCaseFileReceipt>,
    total_stumbles: u64,
    total_reasoning_bytes_discarded: u64,
    total_discrepancies_caught: u64,
    total_brass_whistle_andons: u64,
    #[serde(default)]
    max_retained_entries: Option<usize>,
    #[serde(default = "default_genesis_hash")]
    archived_anchor_hash: String,
    #[serde(default)]
    archived_base_sequence_no: u64,
    #[cfg(feature = "signed-receipts")]
    #[serde(skip)]
    merkle_tree: MerkleWormTree,
}

impl Default for ClouseauCaseLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl ClouseauCaseLedger {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            total_stumbles: 0,
            total_reasoning_bytes_discarded: 0,
            total_discrepancies_caught: 0,
            total_brass_whistle_andons: 0,
            max_retained_entries: None,
            archived_anchor_hash: CLOUSEAU_GENESIS_CHAIN_HASH.to_string(),
            archived_base_sequence_no: 0,
            #[cfg(feature = "signed-receipts")]
            merkle_tree: MerkleWormTree::new(),
        }
    }

    /// Creates a WORM ledger that retains at most `max_entries` receipts in RAM while preserving
    /// hash-chain continuity via `archived_anchor_hash`.
    #[must_use]
    pub fn with_max_retained_entries(max_entries: usize) -> Self {
        let mut ledger = Self::new();
        ledger.max_retained_entries = Some(max_entries.max(1));
        ledger
    }

    /// Configures (or disables with `None`) the maximum number of receipts retained in memory.
    pub fn set_max_retained_entries(&mut self, max_entries: Option<usize>) {
        self.max_retained_entries = max_entries.map(|m| m.max(1));
        self.enforce_retention_bound();
    }

    #[must_use]
    pub fn archived_anchor_hash(&self) -> &str {
        &self.archived_anchor_hash
    }

    #[must_use]
    pub const fn archived_base_sequence_no(&self) -> u64 {
        self.archived_base_sequence_no
    }

    pub(crate) fn restore_anchor(&mut self, base_sequence_no: u64, anchor_hash: String) {
        self.entries.clear();
        self.total_stumbles = base_sequence_no;
        self.archived_base_sequence_no = base_sequence_no;
        self.archived_anchor_hash = anchor_hash;
    }

    #[must_use]
    pub fn head_hash_sha256(&self) -> &str {
        self.entries
            .last()
            .map_or(self.archived_anchor_hash.as_str(), |r| {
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

    fn enforce_retention_bound(&mut self) {
        if let Some(limit) = self.max_retained_entries {
            while self.entries.len() > limit {
                let evicted = self.entries.remove(0);
                self.archived_anchor_hash = evicted.receipt_hash_sha256;
                self.archived_base_sequence_no = evicted.sequence_no;
            }
        }
    }

    /// Appends a new spot-audit receipt chained to the current `head_hash_sha256`, failing cleanly
    /// if `sequence_no` would overflow `u64::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_append_case(
        &mut self,
        case_id: Uuid,
        inspected_at_utc: DateTime<Utc>,
        target_id: String,
        tenant_id: String,
        draw: &ClouseauStumbleDraw,
        reasoning_bytes_discarded: usize,
        verdict: ClouseauVerdict,
        discrepancies: Vec<ClouseauDiscrepancy>,
    ) -> Result<ClouseauCaseFileReceipt, ClouseauError> {
        let sequence_no = self.total_stumbles.checked_add(1).ok_or_else(|| {
            ClouseauError::InvalidInput("ledger sequence_no overflowed u64::MAX".to_string())
        })?;
        let prev_hash = self.head_hash_sha256().to_string();

        let escalation_alert = build_escalation_alert(
            &target_id,
            &tenant_id,
            draw.selected_surface,
            verdict,
            &discrepancies,
        );

        let schema_version = "2.0".to_string();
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

        #[cfg(feature = "signed-receipts")]
        self.merkle_tree
            .push_receipt_digests(&receipt_hash_sha256, &receipt_hash_blake3);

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
            #[cfg(feature = "signed-receipts")]
            signature_ed25519_hex: None,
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
        self.enforce_retention_bound();
        Ok(receipt)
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
        match self.try_append_case(
            case_id,
            inspected_at_utc,
            target_id.clone(),
            tenant_id.clone(),
            draw,
            reasoning_bytes_discarded,
            verdict,
            discrepancies.clone(),
        ) {
            Ok(receipt) => receipt,
            Err(_) => {
                // Only reachable at sequence_no == u64::MAX; return latest head receipt if present.
                if let Some(last) = self.entries.last() {
                    last.clone()
                } else {
                    ClouseauCaseFileReceipt {
                        schema_version: "2.0".to_string(),
                        classification: "SECURITY_ADMIN_ONLY".to_string(),
                        sequence_no: u64::MAX,
                        case_id,
                        inspected_at_utc,
                        target_id,
                        tenant_id,
                        surface: draw.selected_surface,
                        vrf_proof_hex: draw.vrf_proof_hex.clone(),
                        next_stumble_delay_ms: draw.next_stumble_delay_ms,
                        mutation_authority_disabled: true,
                        reasoning_bytes_discarded,
                        verdict,
                        discrepancies,
                        escalation_alert: None,
                        previous_receipt_hash_sha256: self.head_hash_sha256().to_string(),
                        receipt_hash_sha256: self.head_hash_sha256().to_string(),
                        receipt_hash_blake3: String::new(),
                        #[cfg(feature = "signed-receipts")]
                        signature_ed25519_hex: None,
                    }
                }
            }
        }
    }

    #[cfg(feature = "signed-receipts")]
    pub(crate) fn attach_last_signature(&mut self, sig_hex: String) {
        if let Some(last) = self.entries.last_mut() {
            last.signature_ed25519_hex = Some(sig_hex);
        }
    }

    /// Verifies the retained hash chain from `archived_anchor_hash` to the latest case receipt.
    #[must_use]
    pub fn verify_full_chain(&self) -> bool {
        verify_receipt_chain_from_anchor(
            &self.entries,
            &self.archived_anchor_hash,
            self.archived_base_sequence_no,
        )
    }

    /// Produces an RFC 9162 [`MerkleTreeHead`] checkpoint (optionally Ed25519-signed).
    #[cfg(feature = "signed-receipts")]
    #[must_use]
    pub fn merkle_checkpoint(
        &self,
        timestamp_utc: DateTime<Utc>,
        signing_key: Option<&ReceiptSigningKey>,
    ) -> MerkleTreeHead {
        self.merkle_tree.checkpoint(timestamp_utc, signing_key)
    }

    /// Generates an `O(log N)` RFC 9162 inclusion proof for 0-based `leaf_index`.
    #[cfg(feature = "signed-receipts")]
    pub fn merkle_inclusion_proof(
        &self,
        leaf_index: usize,
    ) -> Result<MerkleInclusionProof, ClouseauError> {
        self.merkle_tree.inclusion_proof(leaf_index)
    }

    /// Generates an `O(log N)` RFC 9162 append-only consistency proof from `first_size` to current.
    #[cfg(feature = "signed-receipts")]
    pub fn merkle_consistency_proof(
        &self,
        first_size: usize,
    ) -> Result<MerkleConsistencyProof, ClouseauError> {
        self.merkle_tree.consistency_proof(first_size)
    }
}

/// Standalone verifier for any serialized slice of [`ClouseauCaseFileReceipt`]s starting from
/// genesis (`sequence_no == 1`).
#[must_use]
pub fn verify_receipt_chain(entries: &[ClouseauCaseFileReceipt]) -> bool {
    verify_receipt_chain_from_anchor(entries, CLOUSEAU_GENESIS_CHAIN_HASH, 0)
}

/// Verifies a slice of [`ClouseauCaseFileReceipt`]s starting from an archived anchor hash and
/// `base_sequence_no` in constant time.
#[must_use]
pub fn verify_receipt_chain_from_anchor(
    entries: &[ClouseauCaseFileReceipt],
    anchor_hash_sha256: &str,
    base_sequence_no: u64,
) -> bool {
    let mut expected_prev = anchor_hash_sha256;
    for (idx, entry) in entries.iter().enumerate() {
        let Some(expected_seq) = base_sequence_no
            .checked_add(idx as u64)
            .and_then(|v| v.checked_add(1))
        else {
            return false;
        };
        if entry.sequence_no != expected_seq {
            return false;
        }
        if !ct_eq_digest_ignore_ascii_case(&entry.previous_receipt_hash_sha256, expected_prev) {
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
