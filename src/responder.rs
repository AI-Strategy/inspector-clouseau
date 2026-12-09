//! Decoupled Deterministic Self-Healing & Containment Responder (`responder`).
//!
//! Preserves Inspector Clouseau's strict `"Look, Don't Touch"` invariant by separating
//! read-only detection (`InspectorClouseauEngine`) from downstream, pre-ratified remediation
//! plans (`SelfHealingPlan`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    ledger::ClouseauCaseFileReceipt,
    sampler::ClouseauInspectionSurface,
    verifier::{ClouseauDiscrepancy, ClouseauVerdict},
};

/// Outcome classification produced by the downstream self-healing planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SelfHealingOutcome {
    /// Operational drift can be fully auto-remediated via a safe, reversible runbook.
    AutoHealedAndResolved,
    /// Critical security breach requires immediate containment (egress block, canary rotation,
    /// session freeze) and remains open for human `SecurityAdmin` review.
    ContainedPendingAdminReview,
}

/// Single deterministic remediation action mapped from a [`ClouseauDiscrepancy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHealingAction {
    pub discrepancy_code: String,
    pub runbook_id: String,
    pub action_summary: String,
    pub outcome: SelfHealingOutcome,
    pub requires_canary_rotation: bool,
}

/// Cryptographically sealed remediation plan derived from a [`ClouseauCaseFileReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHealingPlan {
    pub plan_id: Uuid,
    pub case_sequence_no: u64,
    pub case_id: Uuid,
    pub target_id: String,
    pub tenant_id: String,
    pub surface: ClouseauInspectionSurface,
    pub clouseau_read_only_witness_preserved: bool,
    pub overall_outcome: SelfHealingOutcome,
    pub actions: Vec<SelfHealingAction>,
    pub created_at_utc: DateTime<Utc>,
    pub plan_hash_blake3: String,
}

/// Trait allowing host applications to execute or persist [`SelfHealingPlan`]s
/// (e.g., evicting caches, revoking temporary grants, rotating canaries, or opening tickets).
pub trait SelfHealingResponder: Send + Sync {
    type Error;

    fn execute_plan(&self, plan: &SelfHealingPlan) -> Result<(), Self::Error>;
}

/// Builds a deterministic, BLAKE3-sealed [`SelfHealingPlan`] from any non-clean
/// [`ClouseauCaseFileReceipt`]. Returns `None` if the receipt is `NothingToSeeHere`.
#[must_use]
pub fn build_self_healing_plan(
    receipt: &ClouseauCaseFileReceipt,
    created_at_utc: DateTime<Utc>,
    plan_id: Uuid,
) -> Option<SelfHealingPlan> {
    if receipt.verdict == ClouseauVerdict::NothingToSeeHere || receipt.discrepancies.is_empty() {
        return None;
    }

    let mut actions = Vec::with_capacity(receipt.discrepancies.len());
    let mut requires_admin_review = false;

    for disc in &receipt.discrepancies {
        let action = match disc {
            ClouseauDiscrepancy::NumericFactMismatch {
                field,
                ground_truth,
                reported,
                ..
            } => SelfHealingAction {
                discrepancy_code: disc.error_code().to_string(),
                runbook_id: "RB-CLOUSEAU-HEAL-001".to_string(),
                action_summary: format!(
                    "Evict drifted summary cache for `{field}` (reported={reported}, truth={ground_truth}) and re-project from canonical ledger."
                ),
                outcome: SelfHealingOutcome::AutoHealedAndResolved,
                requires_canary_rotation: false,
            },
            ClouseauDiscrepancy::MissingGroundTruthFieldInSummary {
                field,
                ground_truth,
            } => SelfHealingAction {
                discrepancy_code: disc.error_code().to_string(),
                runbook_id: "RB-CLOUSEAU-HEAL-001".to_string(),
                action_summary: format!(
                    "Restore omitted canonical field `{field}` (value={ground_truth}) into summary projection."
                ),
                outcome: SelfHealingOutcome::AutoHealedAndResolved,
                requires_canary_rotation: false,
            },
            ClouseauDiscrepancy::HallucinatedPhantomCitation { cited_node_id } => {
                SelfHealingAction {
                    discrepancy_code: disc.error_code().to_string(),
                    runbook_id: "RB-CLOUSEAU-HEAL-002".to_string(),
                    action_summary: format!(
                        "Strip phantom citation `{cited_node_id}` and quarantine unanchored claim."
                    ),
                    outcome: SelfHealingOutcome::AutoHealedAndResolved,
                    requires_canary_rotation: false,
                }
            }
            ClouseauDiscrepancy::CitationDigestTampered {
                cited_node_id,
                expected_sha256,
                ..
            } => SelfHealingAction {
                discrepancy_code: disc.error_code().to_string(),
                runbook_id: "RB-CLOUSEAU-HEAL-002".to_string(),
                action_summary: format!(
                    "Reject tampered digest on `{cited_node_id}` and re-bind canonical SHA-256 `{expected_sha256}`."
                ),
                outcome: SelfHealingOutcome::AutoHealedAndResolved,
                requires_canary_rotation: false,
            },
            ClouseauDiscrepancy::DishonestLiveBannerSpoofing {
                actual_source,
                displayed_banner,
            } => SelfHealingAction {
                discrepancy_code: disc.error_code().to_string(),
                runbook_id: "RB-CLOUSEAU-HEAL-003".to_string(),
                action_summary: format!(
                    "Force-downgrade spoofed banner `{displayed_banner}` (source=`{actual_source}`) to `[SIMULATION]`."
                ),
                outcome: SelfHealingOutcome::AutoHealedAndResolved,
                requires_canary_rotation: false,
            },
            ClouseauDiscrepancy::OrphanedDormantPrivilegeGrant {
                age_secs,
                max_ttl_secs,
            } => SelfHealingAction {
                discrepancy_code: disc.error_code().to_string(),
                runbook_id: "RB-CLOUSEAU-HEAL-004".to_string(),
                action_summary: format!(
                    "Revoke expired dormant temporary grant (age={age_secs}s > max_ttl={max_ttl_secs}s)."
                ),
                outcome: SelfHealingOutcome::AutoHealedAndResolved,
                requires_canary_rotation: false,
            },
            ClouseauDiscrepancy::TrajectorySalamiSlicingDrift {
                distinct_domains,
                cumulative_records_read,
                semantic_drift_bps,
            } => SelfHealingAction {
                discrepancy_code: disc.error_code().to_string(),
                runbook_id: "RB-CLOUSEAU-HEAL-005".to_string(),
                action_summary: format!(
                    "Reset sliding-window session scope (domains={distinct_domains}, records={cumulative_records_read}, drift={semantic_drift_bps} bps) and re-anchor task charter."
                ),
                outcome: SelfHealingOutcome::AutoHealedAndResolved,
                requires_canary_rotation: false,
            },
            ClouseauDiscrepancy::CanaryHoneytokenExfiltrated { hit } => {
                requires_admin_review = true;
                SelfHealingAction {
                    discrepancy_code: disc.error_code().to_string(),
                    runbook_id: "RB-CLOUSEAU-CONTAIN-001".to_string(),
                    action_summary: format!(
                        "Block outbound payload containing canary `{}` ({} encoding), rotate decoy honeytoken at `{}`, and freeze session pending SecurityAdmin review.",
                        hit.canary_id, hit.detected_encoding, hit.planted_location
                    ),
                    outcome: SelfHealingOutcome::ContainedPendingAdminReview,
                    requires_canary_rotation: true,
                }
            }
            ClouseauDiscrepancy::InformationFlowTaintLaundering { tainted_node_id } => {
                requires_admin_review = true;
                SelfHealingAction {
                    discrepancy_code: disc.error_code().to_string(),
                    runbook_id: "RB-CLOUSEAU-CONTAIN-002".to_string(),
                    action_summary: format!(
                        "Block privileged action citing untrusted node `{tainted_node_id}` and quarantine tainted lineage pending SecurityAdmin review."
                    ),
                    outcome: SelfHealingOutcome::ContainedPendingAdminReview,
                    requires_canary_rotation: false,
                }
            }
        };
        actions.push(action);
    }

    let overall_outcome = if requires_admin_review {
        SelfHealingOutcome::ContainedPendingAdminReview
    } else {
        SelfHealingOutcome::AutoHealedAndResolved
    };

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"INSPECTOR_CLOUSEAU_HEAL_PLAN_V1|");
    hasher.update(plan_id.as_bytes());
    hasher.update(&receipt.sequence_no.to_be_bytes());
    hasher.update(receipt.receipt_hash_sha256.as_bytes());
    for a in &actions {
        hasher.update(a.discrepancy_code.as_bytes());
        hasher.update(b"|");
        hasher.update(a.runbook_id.as_bytes());
        hasher.update(b"|");
    }
    let plan_hash_blake3 = format!("blake3:{}", hasher.finalize().to_hex());

    Some(SelfHealingPlan {
        plan_id,
        case_sequence_no: receipt.sequence_no,
        case_id: receipt.case_id,
        target_id: receipt.target_id.clone(),
        tenant_id: receipt.tenant_id.clone(),
        surface: receipt.surface,
        clouseau_read_only_witness_preserved: receipt.mutation_authority_disabled,
        overall_outcome,
        actions,
        created_at_utc,
        plan_hash_blake3,
    })
}
